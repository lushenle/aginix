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
        COALESCE(ts_rank_cd(c.content_tsv, plainto_tsquery('simple', sqlc.arg(ts_query)::text)), 0.0)::double precision AS score
    FROM document_chunks c
    WHERE c.tenant_id = sqlc.arg(tenant_id)::text
      AND c.data_scope = ANY(sqlc.arg(data_scopes)::text[])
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
    d.title,
    d.sensitivity,
    d.metadata,
    COALESCE(d.index_version, '')::text AS index_version,
    tc.score
FROM top_chunks tc
JOIN documents d ON d.id = tc.document_id AND d.tenant_id = sqlc.arg(tenant_id)::text
ORDER BY tc.score DESC, tc.chunk_id ASC;

-- name: SearchChunksVector :many
WITH top_chunks AS (
    SELECT
        c.id AS chunk_id,
        c.document_id,
        c.chunk_index,
        c.heading_path,
        c.content,
        (c.embedding <=> sqlc.arg(query_vector)::text::vector)::double precision AS distance
    FROM document_chunks c
    WHERE c.tenant_id = sqlc.arg(tenant_id)::text
      AND c.data_scope = ANY(sqlc.arg(data_scopes)::text[])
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
    d.title,
    d.sensitivity,
    d.metadata,
    COALESCE(d.index_version, '')::text AS index_version,
    tc.distance
FROM top_chunks tc
JOIN documents d ON d.id = tc.document_id AND d.tenant_id = sqlc.arg(tenant_id)::text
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

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id
)
VALUES (
    sqlc.arg(event_id)::text,
    sqlc.arg(kind)::text,
    sqlc.arg(outcome)::text,
    sqlc.arg(request_id)::text,
    sqlc.arg(trace_id)::text,
    sqlc.narg(tenant_fingerprint)::text,
    sqlc.narg(subject_fingerprint)::text,
    sqlc.narg(policy_version)::text,
    sqlc.arg(operation)::text,
    sqlc.arg(reason)::text,
    sqlc.narg(related_event_id)::text
)
ON CONFLICT (event_id) DO NOTHING;

-- name: ListDocumentsByTenant :many
SELECT
    id,
    tenant_id,
    data_scope,
    title,
    LEFT(content, 240)::text AS content_preview,
    sensitivity,
    metadata,
    COALESCE(index_version, '')::text AS index_version,
    (embedding IS NOT NULL)::boolean AS has_embedding,
    COALESCE(vector_dims(embedding), 0)::int AS embedding_dims,
    created_at,
    updated_at
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  )
  AND (
      sqlc.narg(cursor_updated_at)::timestamptz IS NULL
      OR updated_at < sqlc.narg(cursor_updated_at)::timestamptz
      OR (
          updated_at = sqlc.narg(cursor_updated_at)::timestamptz
          AND id > sqlc.arg(cursor_id)::text
      )
  )
ORDER BY updated_at DESC, id ASC
LIMIT sqlc.arg(page_limit)::int;

-- name: CountDocumentsByTenant :one
SELECT COUNT(*)::bigint AS total_count
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  );

-- name: ListDocumentsByTenantOffset :many
SELECT
    id,
    tenant_id,
    data_scope,
    title,
    LEFT(content, 240)::text AS content_preview,
    sensitivity,
    metadata,
    COALESCE(index_version, '')::text AS index_version,
    (embedding IS NOT NULL)::boolean AS has_embedding,
    COALESCE(vector_dims(embedding), 0)::int AS embedding_dims,
    created_at,
    updated_at
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR data_scope = sqlc.narg(data_scope)::text)
  AND (sqlc.narg(sensitivity)::text IS NULL OR sensitivity = sqlc.narg(sensitivity)::text)
  AND (
      sqlc.narg(like_pattern)::text IS NULL
      OR id ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR title ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
      OR content ILIKE sqlc.narg(like_pattern)::text ESCAPE '\'
  )
ORDER BY updated_at DESC, id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;

-- name: GetDocumentByTenant :one
SELECT
    id,
    tenant_id,
    data_scope,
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

-- name: ListAuditEvents :many
SELECT
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id,
    created_at
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text)
  AND (
      sqlc.narg(cursor_created_at)::timestamptz IS NULL
      OR created_at < sqlc.narg(cursor_created_at)::timestamptz
      OR (
          created_at = sqlc.narg(cursor_created_at)::timestamptz
          AND event_id > sqlc.arg(cursor_event_id)::text
      )
  )
ORDER BY created_at DESC, event_id ASC
LIMIT sqlc.arg(page_limit)::int;

-- name: CountAuditEvents :one
SELECT COUNT(*)::bigint AS total_count
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text);

-- name: ListAuditEventsOffset :many
SELECT
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id,
    created_at
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text)
ORDER BY created_at DESC, event_id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;
