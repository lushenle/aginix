ALTER TABLE org_tenant_mappings
    ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT 'github';

DO $$
DECLARE
    pk_name TEXT;
    pk_cols TEXT[];
BEGIN
    SELECT c.conname,
           ARRAY(
               SELECT a.attname::TEXT
               FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
               JOIN pg_attribute a
                 ON a.attrelid = c.conrelid AND a.attnum = k.attnum
               ORDER BY k.ord
           )
    INTO pk_name, pk_cols
    FROM pg_constraint c
    WHERE c.conrelid = 'org_tenant_mappings'::regclass
      AND c.contype = 'p';

    IF pk_name IS NOT NULL AND pk_cols IS DISTINCT FROM ARRAY['provider', 'organization'] THEN
        EXECUTE format('ALTER TABLE org_tenant_mappings DROP CONSTRAINT %I', pk_name);
        pk_name := NULL;
    END IF;

    IF pk_name IS NULL THEN
        ALTER TABLE org_tenant_mappings
            ADD CONSTRAINT org_tenant_mappings_pkey PRIMARY KEY (provider, organization);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS tenant_api_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    permissions TEXT[] NOT NULL,
    data_scopes TEXT[] NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'revoked')),
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_by_fp TEXT NOT NULL,
    revoked_by_fp TEXT,
    revoked_at TIMESTAMPTZ,
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_tenant
    ON tenant_api_keys (tenant_id, status);

ALTER TABLE control_plane_revisions
    DROP CONSTRAINT IF EXISTS control_plane_revisions_kind_check;

ALTER TABLE control_plane_revisions
    ADD CONSTRAINT control_plane_revisions_kind_check
    CHECK (kind IN ('tenant', 'org_mapping', 'tenant_policy', 'prompt_profile', 'api_key'));
