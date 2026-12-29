ALTER TABLE tenant_policies
    ADD COLUMN IF NOT EXISTS chat_fallback_models JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS daily_token_limit BIGINT CHECK (daily_token_limit IS NULL OR daily_token_limit >= 1),
    ADD COLUMN IF NOT EXISTS monthly_token_limit BIGINT CHECK (monthly_token_limit IS NULL OR monthly_token_limit >= 1),
    ADD COLUMN IF NOT EXISTS daily_cost_limit_micros BIGINT CHECK (daily_cost_limit_micros IS NULL OR daily_cost_limit_micros >= 1),
    ADD COLUMN IF NOT EXISTS monthly_cost_limit_micros BIGINT CHECK (monthly_cost_limit_micros IS NULL OR monthly_cost_limit_micros >= 1),
    ADD COLUMN IF NOT EXISTS budget_warn_percent INT NOT NULL DEFAULT 80 CHECK (budget_warn_percent BETWEEN 1 AND 99),
    ADD COLUMN IF NOT EXISTS budget_exceeded_action TEXT NOT NULL DEFAULT 'degrade_to_retrieval'
        CHECK (budget_exceeded_action IN ('degrade_to_retrieval', 'reject_429'));

CREATE TABLE IF NOT EXISTS model_pricing (
    provider_id TEXT NOT NULL,
    model TEXT NOT NULL,
    input_cost_per_million_micros BIGINT NOT NULL DEFAULT 0 CHECK (input_cost_per_million_micros >= 0),
    output_cost_per_million_micros BIGINT NOT NULL DEFAULT 0 CHECK (output_cost_per_million_micros >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider_id, model)
);

CREATE TABLE IF NOT EXISTS token_usage_ledger (
    request_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    model TEXT NOT NULL,
    input_tokens BIGINT NOT NULL CHECK (input_tokens >= 0),
    output_tokens BIGINT NOT NULL CHECK (output_tokens >= 0),
    cost_micros BIGINT NOT NULL CHECK (cost_micros >= 0),
    estimated BOOLEAN NOT NULL DEFAULT FALSE,
    usage_date DATE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_token_usage_ledger_tenant_date
    ON token_usage_ledger (tenant_id, usage_date DESC);

ALTER TABLE control_plane_revisions
    DROP CONSTRAINT IF EXISTS control_plane_revisions_kind_check;

ALTER TABLE control_plane_revisions
    ADD CONSTRAINT control_plane_revisions_kind_check
    CHECK (kind IN ('tenant', 'org_mapping', 'tenant_policy', 'prompt_profile', 'api_key', 'model_pricing'));
