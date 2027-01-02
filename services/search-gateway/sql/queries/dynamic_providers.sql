-- name: ListDynamicModelProviders :many
SELECT
    provider_id,
    display_name,
    endpoint,
    allowed_hosts,
    default_model,
    allowed_models,
    timeout_secs,
    api_key_ciphertext,
    enabled,
    revision,
    updated_at
FROM dynamic_model_providers
ORDER BY provider_id ASC;

-- name: LockDynamicModelProvider :one
SELECT revision, api_key_ciphertext
FROM dynamic_model_providers
WHERE provider_id = sqlc.arg(provider_id)::text
FOR UPDATE;

-- name: UpsertDynamicModelProvider :one
INSERT INTO dynamic_model_providers (
    provider_id,
    display_name,
    endpoint,
    allowed_hosts,
    default_model,
    allowed_models,
    timeout_secs,
    api_key_ciphertext,
    enabled,
    revision,
    updated_at
)
VALUES (
    sqlc.arg(provider_id)::text,
    sqlc.arg(display_name)::text,
    sqlc.arg(endpoint)::text,
    sqlc.arg(allowed_hosts)::text[],
    sqlc.arg(default_model)::text,
    sqlc.arg(allowed_models)::text[],
    sqlc.arg(timeout_secs)::int,
    sqlc.arg(api_key_ciphertext)::text,
    sqlc.arg(enabled)::boolean,
    sqlc.arg(revision)::bigint,
    NOW()
)
ON CONFLICT (provider_id) DO UPDATE SET
    display_name = EXCLUDED.display_name,
    endpoint = EXCLUDED.endpoint,
    allowed_hosts = EXCLUDED.allowed_hosts,
    default_model = EXCLUDED.default_model,
    allowed_models = EXCLUDED.allowed_models,
    timeout_secs = EXCLUDED.timeout_secs,
    api_key_ciphertext = EXCLUDED.api_key_ciphertext,
    enabled = EXCLUDED.enabled,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING provider_id, display_name, endpoint, allowed_hosts, default_model, allowed_models, timeout_secs, api_key_ciphertext, enabled, revision, updated_at;

-- name: DeleteDynamicModelProvider :execrows
DELETE FROM dynamic_model_providers
WHERE provider_id = sqlc.arg(provider_id)::text;

-- name: ListDynamicOidcProviders :many
SELECT
    provider_id,
    display_name,
    issuer,
    client_id,
    client_secret_ciphertext,
    redirect_uri,
    allowed_hosts,
    scopes,
    groups_claim,
    enabled,
    revision,
    updated_at
FROM dynamic_oidc_providers
ORDER BY provider_id ASC;

-- name: LockDynamicOidcProvider :one
SELECT revision, client_secret_ciphertext
FROM dynamic_oidc_providers
WHERE provider_id = sqlc.arg(provider_id)::text
FOR UPDATE;

-- name: UpsertDynamicOidcProvider :one
INSERT INTO dynamic_oidc_providers (
    provider_id,
    display_name,
    issuer,
    client_id,
    client_secret_ciphertext,
    redirect_uri,
    allowed_hosts,
    scopes,
    groups_claim,
    enabled,
    revision,
    updated_at
)
VALUES (
    sqlc.arg(provider_id)::text,
    sqlc.arg(display_name)::text,
    sqlc.arg(issuer)::text,
    sqlc.arg(client_id)::text,
    sqlc.arg(client_secret_ciphertext)::text,
    sqlc.arg(redirect_uri)::text,
    sqlc.arg(allowed_hosts)::text[],
    sqlc.arg(scopes)::text[],
    sqlc.arg(groups_claim)::text,
    sqlc.arg(enabled)::boolean,
    sqlc.arg(revision)::bigint,
    NOW()
)
ON CONFLICT (provider_id) DO UPDATE SET
    display_name = EXCLUDED.display_name,
    issuer = EXCLUDED.issuer,
    client_id = EXCLUDED.client_id,
    client_secret_ciphertext = EXCLUDED.client_secret_ciphertext,
    redirect_uri = EXCLUDED.redirect_uri,
    allowed_hosts = EXCLUDED.allowed_hosts,
    scopes = EXCLUDED.scopes,
    groups_claim = EXCLUDED.groups_claim,
    enabled = EXCLUDED.enabled,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING provider_id, display_name, issuer, client_id, client_secret_ciphertext, redirect_uri, allowed_hosts, scopes, groups_claim, enabled, revision, updated_at;

-- name: DeleteDynamicOidcProvider :execrows
DELETE FROM dynamic_oidc_providers
WHERE provider_id = sqlc.arg(provider_id)::text;
