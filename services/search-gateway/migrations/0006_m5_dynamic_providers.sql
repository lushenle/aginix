CREATE TABLE IF NOT EXISTS dynamic_model_providers (
    provider_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    allowed_hosts TEXT[] NOT NULL,
    default_model TEXT NOT NULL,
    allowed_models TEXT[] NOT NULL,
    timeout_secs INT NOT NULL DEFAULT 30 CHECK (timeout_secs BETWEEN 1 AND 120),
    api_key_ciphertext TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dynamic_oidc_providers (
    provider_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_ciphertext TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    allowed_hosts TEXT[] NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT ARRAY['openid', 'profile', 'email'],
    groups_claim TEXT NOT NULL DEFAULT 'groups',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE control_plane_revisions
    DROP CONSTRAINT IF EXISTS control_plane_revisions_kind_check;

ALTER TABLE control_plane_revisions
    ADD CONSTRAINT control_plane_revisions_kind_check
    CHECK (kind IN (
        'tenant',
        'org_mapping',
        'tenant_policy',
        'prompt_profile',
        'api_key',
        'model_pricing',
        'observability_settings',
        'model_provider',
        'oidc_provider'
    ));
