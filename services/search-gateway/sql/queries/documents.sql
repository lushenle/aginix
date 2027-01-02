-- name: HealthCheck :one
SELECT 1::int AS ok;

-- name: SearchChunksFTS :many
WITH top_chunks AS (
    SELECT
        c.id AS chunk_id,
        c.document_id,
        c.chunk_index,
        c.heading_path,
        c.content,
        d.title,
        d.sensitivity,
        d.metadata,
        COALESCE(d.index_version, '')::text AS index_version,
        d.space_id,
        d.folder_id,
        d.source_url,
        COALESCE(ts_rank_cd(c.content_tsv, plainto_tsquery('simple', sqlc.arg(ts_query)::text)), 0.0)::double precision AS score
    FROM document_chunks c
    JOIN documents d ON d.id = c.document_id AND d.tenant_id = c.tenant_id
    LEFT JOIN knowledge_folders f ON f.folder_id = d.folder_id AND f.tenant_id = d.tenant_id
    WHERE c.tenant_id = sqlc.arg(tenant_id)::text
      AND c.data_scope = ANY(sqlc.arg(data_scopes)::text[])
      AND (sqlc.narg(space_id)::text IS NULL OR d.space_id = sqlc.narg(space_id)::text)
      AND (
          sqlc.narg(folder_path_prefix)::text IS NULL
          OR f.path = sqlc.narg(folder_path_prefix)::text
          OR f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\'
      )
      AND c.content_tsv @@ plainto_tsquery('simple', sqlc.arg(ts_query)::text)
    ORDER BY score DESC, c.id ASC
    LIMIT sqlc.arg(top_k)::int
)
SELECT
    tc.chunk_id,
    tc.document_id,
    tc.chunk_index,
    tc.heading_path,
    tc.content,
    tc.title,
    tc.sensitivity,
    tc.metadata,
    tc.index_version,
    tc.space_id,
    tc.folder_id,
    tc.source_url,
    tc.score
FROM top_chunks tc
ORDER BY tc.score DESC, tc.chunk_id ASC;

-- name: SearchChunksVector :many
WITH top_chunks AS (
    SELECT
        c.id AS chunk_id,
        c.document_id,
        c.chunk_index,
        c.heading_path,
        c.content,
        d.title,
        d.sensitivity,
        d.metadata,
        COALESCE(d.index_version, '')::text AS index_version,
        d.space_id,
        d.folder_id,
        d.source_url,
        (c.embedding <=> sqlc.arg(query_vector)::text::vector)::double precision AS distance
    FROM document_chunks c
    JOIN documents d ON d.id = c.document_id AND d.tenant_id = c.tenant_id
    LEFT JOIN knowledge_folders f ON f.folder_id = d.folder_id AND f.tenant_id = d.tenant_id
    WHERE c.tenant_id = sqlc.arg(tenant_id)::text
      AND c.data_scope = ANY(sqlc.arg(data_scopes)::text[])
      AND (sqlc.narg(space_id)::text IS NULL OR d.space_id = sqlc.narg(space_id)::text)
      AND (
          sqlc.narg(folder_path_prefix)::text IS NULL
          OR f.path = sqlc.narg(folder_path_prefix)::text
          OR f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\'
      )
      AND c.embedding IS NOT NULL
    ORDER BY c.embedding <=> sqlc.arg(query_vector)::text::vector ASC
    LIMIT sqlc.arg(top_k)::int
)
SELECT
    tc.chunk_id,
    tc.document_id,
    tc.chunk_index,
    tc.heading_path,
    tc.content,
    tc.title,
    tc.sensitivity,
    tc.metadata,
    tc.index_version,
    tc.space_id,
    tc.folder_id,
    tc.source_url,
    tc.distance
FROM top_chunks tc
ORDER BY tc.distance ASC, tc.chunk_id ASC;

-- name: UpsertDocument :execrows
INSERT INTO documents (
    id,
    tenant_id,
    data_scope,
    title,
    content,
    sensitivity,
    metadata,
    index_version,
    embedding,
    updated_at
)
VALUES (
    sqlc.arg(id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(data_scope)::text,
    sqlc.arg(title)::text,
    sqlc.arg(content)::text,
    sqlc.arg(sensitivity)::text,
    sqlc.arg(metadata_json)::text::jsonb,
    sqlc.arg(index_version)::text,
    sqlc.narg(embedding)::text::vector,
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    data_scope = EXCLUDED.data_scope,
    title = EXCLUDED.title,
    content = EXCLUDED.content,
    sensitivity = EXCLUDED.sensitivity,
    metadata = EXCLUDED.metadata,
    index_version = EXCLUDED.index_version,
    embedding = COALESCE(EXCLUDED.embedding, documents.embedding),
    updated_at = NOW()
WHERE documents.tenant_id = EXCLUDED.tenant_id
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR documents.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: DeleteDocument :execrows
DELETE FROM documents
WHERE id = sqlc.arg(id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: ListDocumentsByTenant :many
SELECT
    d.id,
    d.tenant_id,
    d.data_scope,
    d.space_id,
    d.folder_id,
    d.source_id,
    d.external_id,
    d.source_url,
    d.title,
    LEFT(d.content, 240)::text AS content_preview,
    d.sensitivity,
    d.metadata,
    COALESCE(d.index_version, '')::text AS index_version,
    (d.embedding IS NOT NULL)::boolean AS has_embedding,
    COALESCE(vector_dims(d.embedding), 0)::int AS embedding_dims,
    d.created_at,
    d.updated_at
FROM documents d
LEFT JOIN knowledge_folders f ON f.folder_id = d.folder_id AND f.tenant_id = d.tenant_id
WHERE d.tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR d.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR d.data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(space_id)::text IS NULL OR d.space_id = sqlc.narg(space_id)::text)
  AND (sqlc.narg(folder_id)::text IS NULL OR d.folder_id = sqlc.narg(folder_id)::text)
  AND (
      sqlc.narg(folder_path_prefix)::text IS NULL
      OR f.path = sqlc.narg(folder_path_prefix)::text
      OR f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\'
  )
  AND (sqlc.narg(source_id)::text IS NULL OR d.source_id = sqlc.narg(source_id)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR d.sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR d.id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  )
  AND (
      sqlc.narg(cursor_updated_at)::timestamptz IS NULL
      OR d.updated_at < sqlc.narg(cursor_updated_at)::timestamptz
      OR (
          d.updated_at = sqlc.narg(cursor_updated_at)::timestamptz
          AND d.id > sqlc.arg(cursor_id)::text
      )
  )
ORDER BY d.updated_at DESC, d.id ASC
LIMIT sqlc.arg(page_limit)::int;

-- name: CountDocumentsByTenant :one
SELECT COUNT(*)::bigint AS total_count
FROM documents d
LEFT JOIN knowledge_folders f ON f.folder_id = d.folder_id AND f.tenant_id = d.tenant_id
WHERE d.tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR d.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR d.data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(space_id)::text IS NULL OR d.space_id = sqlc.narg(space_id)::text)
  AND (sqlc.narg(folder_id)::text IS NULL OR d.folder_id = sqlc.narg(folder_id)::text)
  AND (
      sqlc.narg(folder_path_prefix)::text IS NULL
      OR f.path = sqlc.narg(folder_path_prefix)::text
      OR f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\'
  )
  AND (sqlc.narg(source_id)::text IS NULL OR d.source_id = sqlc.narg(source_id)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR d.sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR d.id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  );

-- name: ListDocumentsByTenantOffset :many
SELECT
    d.id,
    d.tenant_id,
    d.data_scope,
    d.space_id,
    d.folder_id,
    d.source_id,
    d.external_id,
    d.source_url,
    d.title,
    LEFT(d.content, 240)::text AS content_preview,
    d.sensitivity,
    d.metadata,
    COALESCE(d.index_version, '')::text AS index_version,
    (d.embedding IS NOT NULL)::boolean AS has_embedding,
    COALESCE(vector_dims(d.embedding), 0)::int AS embedding_dims,
    d.created_at,
    d.updated_at
FROM documents d
LEFT JOIN knowledge_folders f ON f.folder_id = d.folder_id AND f.tenant_id = d.tenant_id
WHERE d.tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR d.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR d.data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(space_id)::text IS NULL OR d.space_id = sqlc.narg(space_id)::text)
  AND (sqlc.narg(folder_id)::text IS NULL OR d.folder_id = sqlc.narg(folder_id)::text)
  AND (
      sqlc.narg(folder_path_prefix)::text IS NULL
      OR f.path = sqlc.narg(folder_path_prefix)::text
      OR f.path LIKE sqlc.narg(folder_path_like)::text || '/%' ESCAPE '\'
  )
  AND (sqlc.narg(source_id)::text IS NULL OR d.source_id = sqlc.narg(source_id)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR d.sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR d.id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR d.content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  )
ORDER BY d.updated_at DESC, d.id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;

-- name: GetDocumentByTenant :one
SELECT
    id,
    tenant_id,
    data_scope,
    space_id,
    folder_id,
    source_id,
    external_id,
    source_url,
    title,
    content,
    sensitivity,
    metadata,
    COALESCE(index_version, '')::text AS index_version,
    (embedding IS NOT NULL)::boolean AS has_embedding,
    COALESCE(vector_dims(embedding), 0)::int AS embedding_dims,
    created_at,
    updated_at
FROM documents
WHERE id = sqlc.arg(id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: CountDocumentsByScope :many
SELECT
    data_scope,
    COUNT(*)::bigint AS total_count,
    COUNT(embedding)::bigint AS embedded_count
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
GROUP BY data_scope
ORDER BY data_scope ASC;

-- name: CountDocumentsBySensitivity :many
SELECT
    sensitivity,
    COUNT(*)::bigint AS total_count
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
GROUP BY sensitivity
ORDER BY sensitivity ASC;

-- name: CountDocumentChunksByDocument :one
SELECT
    COUNT(*)::int AS total_count,
    COUNT(embedding)::int AS embedded_count
FROM document_chunks
WHERE document_id = sqlc.arg(document_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;

-- name: ListDocumentChunksByDocument :many
SELECT
    id,
    chunk_index,
    heading_path,
    content,
    char_length(content)::int AS char_count,
    (embedding IS NOT NULL)::boolean AS has_embedding
FROM document_chunks
WHERE document_id = sqlc.arg(document_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
ORDER BY chunk_index ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;

-- name: SelectDocumentForUpdate :one
SELECT tenant_id, data_scope, space_id, folder_id, content_hash, ingest_status, chunk_count
FROM documents
WHERE id = sqlc.arg(id)::text
FOR UPDATE;

-- name: SelectDocumentContentHash :one
SELECT content_hash, ingest_status
FROM documents
WHERE id = sqlc.arg(id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND data_scope = sqlc.arg(data_scope)::text
  AND chunk_count > 0
  AND (sqlc.narg(allowed_scopes)::text[] IS NULL OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[]));

-- name: UpdateDocumentMetadataOnHashHit :execrows
UPDATE documents
SET sensitivity = sqlc.arg(sensitivity)::text,
    metadata = sqlc.arg(metadata)::text::jsonb,
    index_version = sqlc.arg(index_version)::text,
    updated_at = NOW()
WHERE id = sqlc.arg(id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND data_scope = sqlc.arg(data_scope)::text
  AND (sqlc.narg(allowed_scopes)::text[] IS NULL OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[]));

-- name: UpsertParentDocument :execrows
INSERT INTO documents (
    id,
    tenant_id,
    data_scope,
    space_id,
    folder_id,
    source_id,
    external_id,
    source_url,
    title,
    content,
    sensitivity,
    metadata,
    index_version,
    content_hash,
    source_format,
    chunk_count,
    ingest_status,
    embedding,
    updated_at
)
VALUES (
    sqlc.arg(id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(data_scope)::text,
    sqlc.arg(space_id)::text,
    sqlc.narg(folder_id)::text,
    sqlc.narg(source_id)::text,
    sqlc.narg(external_id)::text,
    sqlc.narg(source_url)::text,
    sqlc.arg(title)::text,
    sqlc.arg(content)::text,
    sqlc.arg(sensitivity)::text,
    sqlc.arg(metadata)::text::jsonb,
    sqlc.arg(index_version)::text,
    sqlc.arg(content_hash)::text,
    sqlc.arg(source_format)::text,
    sqlc.arg(chunk_count)::int,
    'ready',
    sqlc.narg(embedding)::text::vector,
    NOW()
)
ON CONFLICT (id) DO UPDATE SET
    data_scope = EXCLUDED.data_scope,
    space_id = EXCLUDED.space_id,
    folder_id = EXCLUDED.folder_id,
    source_id = COALESCE(EXCLUDED.source_id, documents.source_id),
    external_id = COALESCE(EXCLUDED.external_id, documents.external_id),
    source_url = COALESCE(EXCLUDED.source_url, documents.source_url),
    title = EXCLUDED.title,
    content = EXCLUDED.content,
    sensitivity = EXCLUDED.sensitivity,
    metadata = EXCLUDED.metadata,
    index_version = EXCLUDED.index_version,
    content_hash = EXCLUDED.content_hash,
    source_format = EXCLUDED.source_format,
    chunk_count = EXCLUDED.chunk_count,
    ingest_status = 'ready',
    embedding = CASE
        WHEN EXCLUDED.embedding IS NOT NULL THEN EXCLUDED.embedding
        WHEN documents.content_hash IS DISTINCT FROM EXCLUDED.content_hash THEN NULL
        ELSE documents.embedding
    END,
    updated_at = NOW()
WHERE documents.tenant_id = EXCLUDED.tenant_id
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR documents.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: FindDocumentIDBySourceExternalID :one
SELECT id
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND source_id = sqlc.arg(source_id)::text
  AND external_id = sqlc.arg(external_id)::text;

-- name: MoveDocumentLocation :execrows
UPDATE documents
SET data_scope = sqlc.arg(data_scope)::text,
    space_id = sqlc.arg(space_id)::text,
    folder_id = sqlc.narg(folder_id)::text,
    updated_at = NOW()
WHERE id = sqlc.arg(id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: UpdateDocumentChunksDataScope :exec
UPDATE document_chunks
SET data_scope = sqlc.arg(data_scope)::text,
    updated_at = NOW()
WHERE document_id = sqlc.arg(document_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;

-- name: DeleteDocumentChunks :exec
DELETE FROM document_chunks
WHERE document_id = sqlc.arg(document_id)::text;

-- name: InsertDocumentChunk :exec
INSERT INTO document_chunks (
    id,
    document_id,
    tenant_id,
    data_scope,
    chunk_index,
    heading_path,
    content,
    content_tsv,
    embedding,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(id)::text,
    sqlc.arg(document_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(data_scope)::text,
    sqlc.arg(chunk_index)::int,
    sqlc.arg(heading_path)::text,
    sqlc.arg(content)::text,
    to_tsvector('simple', sqlc.arg(tokenized_text)::text),
    sqlc.narg(embedding)::text::vector,
    NOW(),
    NOW()
);
