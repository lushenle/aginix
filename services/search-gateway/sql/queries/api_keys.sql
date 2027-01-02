-- name: ListAPIKeys :many
SELECT key_id, tenant_id, name, key_prefix, key_hash,
       permissions, data_scopes, status, expires_at, last_used_at,
       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
FROM tenant_api_keys
WHERE (sqlc.arg(tenant_id)::text = '' OR tenant_id = sqlc.arg(tenant_id)::text)
ORDER BY created_at DESC, key_id ASC;

-- name: GetAPIKey :one
SELECT key_id, tenant_id, name, key_prefix, key_hash,
       permissions, data_scopes, status, expires_at, last_used_at,
       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
FROM tenant_api_keys
WHERE key_id = sqlc.arg(key_id)::text;

-- name: LockTenantStatusForShare :one
SELECT status
FROM tenants
WHERE tenant_id = sqlc.arg(tenant_id)::text
FOR SHARE;

-- name: InsertAPIKey :one
INSERT INTO tenant_api_keys (
    key_id, tenant_id, name, key_prefix, key_hash,
    permissions, data_scopes, status, expires_at,
    created_by_fp, revision, created_at
)
VALUES (
    sqlc.arg(key_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(name)::text,
    sqlc.arg(key_prefix)::text,
    sqlc.arg(key_hash)::text,
    sqlc.arg(permissions)::text[],
    sqlc.arg(data_scopes)::text[],
    'active',
    sqlc.narg(expires_at)::timestamptz,
    sqlc.arg(created_by_fp)::text,
    1,
    NOW()
)
RETURNING key_id, tenant_id, name, key_prefix, key_hash,
          permissions, data_scopes, status, expires_at, last_used_at,
          created_by_fp, revoked_by_fp, revoked_at, revision, created_at;

-- name: LockAPIKeyForUpdate :one
SELECT key_id, tenant_id, name, key_prefix, key_hash,
       permissions, data_scopes, status, expires_at, last_used_at,
       created_by_fp, revoked_by_fp, revoked_at, revision, created_at
FROM tenant_api_keys
WHERE key_id = sqlc.arg(key_id)::text
FOR UPDATE;

-- name: LockAPIKeyTenantAndRevision :one
SELECT tenant_id, revision
FROM tenant_api_keys
WHERE key_id = sqlc.arg(key_id)::text
FOR UPDATE;

-- name: RevokeAPIKeyOnRotate :one
UPDATE tenant_api_keys
SET status = 'revoked',
    revoked_by_fp = sqlc.arg(revoked_by_fp)::text,
    revoked_at = NOW(),
    revision = revision + 1
WHERE key_id = sqlc.arg(key_id)::text
RETURNING key_id, tenant_id, name, key_prefix, key_hash,
          permissions, data_scopes, status, expires_at, last_used_at,
          created_by_fp, revoked_by_fp, revoked_at, revision, created_at;

-- name: RevokeAPIKey :one
UPDATE tenant_api_keys
SET status = 'revoked',
    revoked_by_fp = sqlc.arg(revoked_by_fp)::text,
    revoked_at = COALESCE(revoked_at, NOW()),
    revision = revision + 1
WHERE key_id = sqlc.arg(key_id)::text
RETURNING key_id, tenant_id, name, key_prefix, key_hash,
          permissions, data_scopes, status, expires_at, last_used_at,
          created_by_fp, revoked_by_fp, revoked_at, revision, created_at;
