-- name: ListKnowledgeSpaces :many
SELECT
    s.space_id,
    s.tenant_id,
    s.data_scope,
    s.name,
    s.description,
    s.is_default,
    s.default_sensitivity,
    s.default_chunk_max_chars,
    s.default_chunk_overlap_chars,
    s.revision,
    s.created_at,
    s.updated_at,
    (SELECT COUNT(*)::bigint FROM documents d WHERE d.tenant_id = s.tenant_id AND d.space_id = s.space_id) AS document_count,
    (SELECT COUNT(*)::bigint FROM knowledge_folders f WHERE f.tenant_id = s.tenant_id AND f.space_id = s.space_id) AS folder_count
FROM knowledge_spaces s
WHERE s.tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR s.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  )
  AND (sqlc.narg(data_scope)::text IS NULL OR s.data_scope = sqlc.narg(data_scope)::text)
ORDER BY s.data_scope ASC, s.is_default DESC, s.name ASC;

-- name: GetKnowledgeSpace :one
SELECT
    s.space_id,
    s.tenant_id,
    s.data_scope,
    s.name,
    s.description,
    s.is_default,
    s.default_sensitivity,
    s.default_chunk_max_chars,
    s.default_chunk_overlap_chars,
    s.revision,
    s.created_at,
    s.updated_at,
    (SELECT COUNT(*)::bigint FROM documents d WHERE d.tenant_id = s.tenant_id AND d.space_id = s.space_id) AS document_count,
    (SELECT COUNT(*)::bigint FROM knowledge_folders f WHERE f.tenant_id = s.tenant_id AND f.space_id = s.space_id) AS folder_count
FROM knowledge_spaces s
WHERE s.space_id = sqlc.arg(space_id)::text
  AND s.tenant_id = sqlc.arg(tenant_id)::text
  AND (
      sqlc.narg(allowed_scopes)::text[] IS NULL
      OR s.data_scope = ANY(sqlc.narg(allowed_scopes)::text[])
  );

-- name: GetDefaultKnowledgeSpace :one
SELECT
    space_id,
    tenant_id,
    data_scope,
    name,
    description,
    is_default,
    default_sensitivity,
    default_chunk_max_chars,
    default_chunk_overlap_chars,
    revision,
    created_at,
    updated_at
FROM knowledge_spaces
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND data_scope = sqlc.arg(data_scope)::text
  AND is_default = TRUE;

-- name: InsertDefaultKnowledgeSpaceIgnoreConflict :exec
INSERT INTO knowledge_spaces (
    space_id,
    tenant_id,
    data_scope,
    name,
    description,
    is_default,
    default_sensitivity,
    revision,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(space_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(data_scope)::text,
    sqlc.arg(name)::text,
    sqlc.arg(description)::text,
    TRUE,
    'internal',
    1,
    NOW(),
    NOW()
)
ON CONFLICT DO NOTHING;

-- name: InsertKnowledgeSpace :one
INSERT INTO knowledge_spaces (
    space_id,
    tenant_id,
    data_scope,
    name,
    description,
    is_default,
    default_sensitivity,
    default_chunk_max_chars,
    default_chunk_overlap_chars,
    revision,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(space_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(data_scope)::text,
    sqlc.arg(name)::text,
    sqlc.arg(description)::text,
    sqlc.arg(is_default)::boolean,
    sqlc.arg(default_sensitivity)::text,
    sqlc.narg(default_chunk_max_chars)::int,
    sqlc.narg(default_chunk_overlap_chars)::int,
    1,
    NOW(),
    NOW()
)
RETURNING space_id, tenant_id, data_scope, name, description, is_default,
          default_sensitivity, default_chunk_max_chars, default_chunk_overlap_chars,
          revision, created_at, updated_at;

-- name: LockKnowledgeSpaceForUpdate :one
SELECT
    space_id,
    tenant_id,
    data_scope,
    name,
    description,
    is_default,
    default_sensitivity,
    default_chunk_max_chars,
    default_chunk_overlap_chars,
    revision,
    created_at,
    updated_at
FROM knowledge_spaces
WHERE space_id = sqlc.arg(space_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
FOR UPDATE;

-- name: UpdateKnowledgeSpace :one
UPDATE knowledge_spaces
SET name = sqlc.arg(name)::text,
    description = sqlc.arg(description)::text,
    default_sensitivity = sqlc.arg(default_sensitivity)::text,
    default_chunk_max_chars = sqlc.narg(default_chunk_max_chars)::int,
    default_chunk_overlap_chars = sqlc.narg(default_chunk_overlap_chars)::int,
    revision = revision + 1,
    updated_at = NOW()
WHERE space_id = sqlc.arg(space_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
RETURNING space_id, tenant_id, data_scope, name, description, is_default,
          default_sensitivity, default_chunk_max_chars, default_chunk_overlap_chars,
          revision, created_at, updated_at;

-- name: CountDocumentsInSpace :one
SELECT COUNT(*)::bigint AS total_count
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text;

-- name: CountFoldersInSpace :one
SELECT COUNT(*)::bigint AS total_count
FROM knowledge_folders
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text;

-- name: DeleteKnowledgeSpace :execrows
DELETE FROM knowledge_spaces
WHERE space_id = sqlc.arg(space_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;

-- name: ListKnowledgeFoldersBySpace :many
SELECT
    f.folder_id,
    f.tenant_id,
    f.space_id,
    f.parent_id,
    f.name,
    f.path,
    f.depth,
    f.created_at,
    f.updated_at,
    (SELECT COUNT(*)::bigint FROM documents d WHERE d.tenant_id = f.tenant_id AND d.folder_id = f.folder_id) AS document_count
FROM knowledge_folders f
WHERE f.tenant_id = sqlc.arg(tenant_id)::text
  AND f.space_id = sqlc.arg(space_id)::text
ORDER BY f.path ASC;

-- name: GetKnowledgeFolder :one
SELECT
    folder_id,
    tenant_id,
    space_id,
    parent_id,
    name,
    path,
    depth,
    created_at,
    updated_at
FROM knowledge_folders
WHERE folder_id = sqlc.arg(folder_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text;

-- name: GetKnowledgeFolderByPath :one
SELECT
    folder_id,
    tenant_id,
    space_id,
    parent_id,
    name,
    path,
    depth,
    created_at,
    updated_at
FROM knowledge_folders
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text
  AND path = sqlc.arg(path)::text;

-- name: LockKnowledgeFolderForUpdate :one
SELECT
    folder_id,
    tenant_id,
    space_id,
    parent_id,
    name,
    path,
    depth,
    created_at,
    updated_at
FROM knowledge_folders
WHERE folder_id = sqlc.arg(folder_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text
FOR UPDATE;

-- name: InsertKnowledgeFolder :one
INSERT INTO knowledge_folders (
    folder_id,
    tenant_id,
    space_id,
    parent_id,
    name,
    path,
    depth,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(folder_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(space_id)::text,
    sqlc.narg(parent_id)::text,
    sqlc.arg(name)::text,
    sqlc.arg(path)::text,
    sqlc.arg(depth)::int,
    NOW(),
    NOW()
)
RETURNING folder_id, tenant_id, space_id, parent_id, name, path, depth, created_at, updated_at;

-- name: InsertKnowledgeFolderIgnoreConflict :exec
INSERT INTO knowledge_folders (
    folder_id,
    tenant_id,
    space_id,
    parent_id,
    name,
    path,
    depth,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(folder_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(space_id)::text,
    sqlc.narg(parent_id)::text,
    sqlc.arg(name)::text,
    sqlc.arg(path)::text,
    sqlc.arg(depth)::int,
    NOW(),
    NOW()
)
ON CONFLICT (space_id, path) DO NOTHING;

-- name: RenameKnowledgeFolder :one
UPDATE knowledge_folders
SET name = sqlc.arg(new_name)::text,
    path = sqlc.arg(new_path)::text,
    updated_at = NOW()
WHERE folder_id = sqlc.arg(folder_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text
RETURNING folder_id, tenant_id, space_id, parent_id, name, path, depth, created_at, updated_at;

-- name: CascadeRenameChildFolderPaths :exec
UPDATE knowledge_folders
SET path = sqlc.arg(new_prefix)::text || substring(path FROM char_length(sqlc.arg(old_prefix)::text) + 1),
    updated_at = NOW()
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text
  AND path LIKE sqlc.arg(old_prefix_like)::text || '/%' ESCAPE '\';

-- name: CountChildFolders :one
SELECT COUNT(*)::bigint AS total_count
FROM knowledge_folders
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text
  AND parent_id = sqlc.arg(folder_id)::text;

-- name: CountDocumentsInFolder :one
SELECT COUNT(*)::bigint AS total_count
FROM documents
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND folder_id = sqlc.arg(folder_id)::text;

-- name: DeleteKnowledgeFolder :execrows
DELETE FROM knowledge_folders
WHERE folder_id = sqlc.arg(folder_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
  AND space_id = sqlc.arg(space_id)::text;
