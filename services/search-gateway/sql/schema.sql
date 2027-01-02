CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version BIGINT PRIMARY KEY,
    dirty BOOLEAN NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    space_id TEXT NOT NULL,
    folder_id TEXT NULL,
    source_id TEXT NULL,
    external_id TEXT NULL,
    source_url TEXT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    sensitivity TEXT NOT NULL DEFAULT 'internal'
        CHECK (sensitivity IN ('public', 'internal', 'confidential', 'restricted')),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    index_version TEXT NOT NULL DEFAULT 'pgvector-v1',
    content_hash TEXT NOT NULL DEFAULT '',
    source_format TEXT NOT NULL DEFAULT 'json',
    chunk_count INT NOT NULL DEFAULT 0,
    ingest_status TEXT NOT NULL DEFAULT 'ready',
    content_tsv TSVECTOR GENERATED ALWAYS AS (
        to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(content, ''))
    ) STORED,
    embedding vector,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant_scope
    ON documents (tenant_id, data_scope);

CREATE INDEX IF NOT EXISTS idx_documents_tsv
    ON documents USING GIN (content_tsv);

CREATE TABLE IF NOT EXISTS document_chunks (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    chunk_index INT NOT NULL,
    heading_path TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    content_tsv TSVECTOR NOT NULL,
    embedding vector(1536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_chunks_tenant_scope
    ON document_chunks (tenant_id, data_scope);

CREATE INDEX IF NOT EXISTS idx_chunks_document
    ON document_chunks (document_id, chunk_index);

CREATE INDEX IF NOT EXISTS idx_chunks_tsv
    ON document_chunks USING GIN (content_tsv);

CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw
    ON document_chunks USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL
        CHECK (kind IN ('authorization', 'denial', 'confirmation', 'mutation', 'release')),
    outcome TEXT NOT NULL
        CHECK (outcome IN ('allowed', 'denied', 'succeeded', 'failed')),
    request_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    tenant_fingerprint TEXT,
    subject_fingerprint TEXT,
    policy_version TEXT,
    operation TEXT NOT NULL,
    reason TEXT NOT NULL,
    related_event_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
    ON audit_events (created_at);

CREATE INDEX IF NOT EXISTS idx_audit_events_request_id
    ON audit_events (request_id);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_created
    ON audit_events (tenant_fingerprint, created_at DESC);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended')),
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS org_tenant_mappings (
    provider TEXT NOT NULL DEFAULT 'github',
    organization TEXT NOT NULL,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    permissions TEXT[] NOT NULL,
    data_scopes TEXT[] NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, organization)
);

CREATE INDEX IF NOT EXISTS idx_org_tenant_mappings_tenant
    ON org_tenant_mappings (tenant_id);

CREATE TABLE IF NOT EXISTS prompt_profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    system_prompt TEXT NOT NULL,
    temperature REAL NOT NULL DEFAULT 0.1
        CHECK (temperature >= 0.0 AND temperature <= 1.0),
    max_context_chars INT NOT NULL DEFAULT 12000
        CHECK (max_context_chars >= 500 AND max_context_chars <= 200000),
    min_citations INT NOT NULL DEFAULT 1
        CHECK (min_citations >= 1 AND min_citations <= 10),
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_policies (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    quota_window_secs INT CHECK (quota_window_secs IS NULL OR quota_window_secs >= 1),
    quota_max_requests INT CHECK (quota_max_requests IS NULL OR quota_max_requests >= 1),
    quota_max_active INT CHECK (quota_max_active IS NULL OR quota_max_active >= 1),
    max_iterations INT CHECK (max_iterations IS NULL OR max_iterations >= 1),
    max_tasks INT CHECK (max_tasks IS NULL OR max_tasks >= 1),
    max_candidates INT CHECK (max_candidates IS NULL OR max_candidates >= 1),
    max_limit INT CHECK (max_limit IS NULL OR max_limit >= 1),
    default_answer_mode BOOLEAN NOT NULL DEFAULT FALSE,
    require_grounding BOOLEAN NOT NULL DEFAULT TRUE,
    max_sensitivity TEXT NOT NULL DEFAULT 'internal'
        CHECK (max_sensitivity IN ('public', 'internal', 'confidential')),
    allowed_metadata_fields TEXT[] NOT NULL DEFAULT ARRAY['source', 'topic'],
    chat_provider_id TEXT,
    chat_model TEXT,
    chat_fallback_models JSONB NOT NULL DEFAULT '[]'::jsonb,
    prompt_profile_id TEXT REFERENCES prompt_profiles(profile_id) ON DELETE SET NULL,
    daily_token_limit BIGINT CHECK (daily_token_limit IS NULL OR daily_token_limit >= 1),
    monthly_token_limit BIGINT CHECK (monthly_token_limit IS NULL OR monthly_token_limit >= 1),
    daily_cost_limit_micros BIGINT CHECK (daily_cost_limit_micros IS NULL OR daily_cost_limit_micros >= 1),
    monthly_cost_limit_micros BIGINT CHECK (monthly_cost_limit_micros IS NULL OR monthly_cost_limit_micros >= 1),
    budget_warn_percent INT NOT NULL DEFAULT 80 CHECK (budget_warn_percent BETWEEN 1 AND 99),
    budget_exceeded_action TEXT NOT NULL DEFAULT 'degrade_to_retrieval'
        CHECK (budget_exceeded_action IN ('degrade_to_retrieval', 'reject_429')),
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS control_plane_revisions (
    revision BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL
        CHECK (kind IN ('tenant', 'org_mapping', 'tenant_policy', 'prompt_profile', 'api_key', 'model_pricing')),
    target_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    change_summary TEXT NOT NULL,
    actor_subject_fp TEXT NOT NULL,
    audit_event_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cp_revisions_kind_target
    ON control_plane_revisions (kind, target_id, revision DESC);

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

CREATE TABLE IF NOT EXISTS embedding_jobs (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    data_scope TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('missing_only', 'reindex_all')),
    target_model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    total_docs INT NOT NULL DEFAULT 0,
    processed_docs INT NOT NULL DEFAULT 0,
    failed_docs INT NOT NULL DEFAULT 0,
    last_error_code TEXT,
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    next_run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    cursor_chunk_id TEXT NOT NULL DEFAULT '',
    created_by_fp TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_embedding_jobs_tenant_created
    ON embedding_jobs (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_embedding_jobs_sched
    ON embedding_jobs (status, next_run_at, lease_expires_at);

CREATE TABLE IF NOT EXISTS trace_spans (
    trace_id TEXT NOT NULL,
    span_id TEXT NOT NULL,
    parent_span_id TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL,
    operation_name TEXT NOT NULL,
    span_kind TEXT NOT NULL DEFAULT 'internal',
    tenant_fp TEXT NOT NULL DEFAULT '',
    status_code TEXT NOT NULL DEFAULT 'ok',
    http_status INTEGER,
    start_time_us BIGINT NOT NULL,
    duration_us BIGINT NOT NULL,
    attributes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (trace_id, span_id)
);

CREATE INDEX IF NOT EXISTS idx_trace_spans_created
    ON trace_spans (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_trace_spans_tenant_created
    ON trace_spans (tenant_fp, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_trace_spans_request_id
    ON trace_spans (request_id) WHERE request_id <> '';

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

-- Migration 0005: tenant reranker/chunking governance & runtime observability settings
ALTER TABLE tenant_policies
    ADD COLUMN IF NOT EXISTS reranker_enabled BOOLEAN,
    ADD COLUMN IF NOT EXISTS reranker_top_n INT CHECK (reranker_top_n IS NULL OR reranker_top_n BETWEEN 1 AND 100),
    ADD COLUMN IF NOT EXISTS chunk_max_chars INT CHECK (chunk_max_chars IS NULL OR chunk_max_chars BETWEEN 100 AND 4000),
    ADD COLUMN IF NOT EXISTS chunk_overlap_chars INT CHECK (chunk_overlap_chars IS NULL OR chunk_overlap_chars BETWEEN 0 AND 1000);

CREATE TABLE IF NOT EXISTS runtime_observability_settings (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    trace_sample_ratio DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (trace_sample_ratio >= 0.0 AND trace_sample_ratio <= 1.0),
    slow_query_threshold_ms INT NOT NULL DEFAULT 1000 CHECK (slow_query_threshold_ms BETWEEN 50 AND 60000),
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Migration 0006: encrypted dynamic model & OIDC providers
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

-- Migration 0007: tenant-isolated evaluation datasets & historical runs
CREATE TABLE IF NOT EXISTS eval_datasets (
    dataset_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    cases_json JSONB NOT NULL,
    case_count INT NOT NULL CHECK (case_count BETWEEN 1 AND 100),
    revision BIGINT NOT NULL DEFAULT 1,
    created_by_fp TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eval_datasets_tenant_updated
    ON eval_datasets (tenant_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS eval_runs (
    run_id TEXT PRIMARY KEY,
    dataset_id TEXT NULL,
    tenant_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    experiment_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_json JSONB NOT NULL,
    case_outcomes_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed', 'partial', 'failed')),
    created_by_fp TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eval_runs_tenant_created
    ON eval_runs (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_eval_runs_tenant_dataset_created
    ON eval_runs (tenant_id, dataset_id, created_at DESC);

-- Migration 0008: knowledge spaces (multiple per data_scope) & materialized-path folders
CREATE TABLE IF NOT EXISTS knowledge_spaces (
    space_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    data_scope TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    default_sensitivity TEXT NOT NULL DEFAULT 'internal'
        CHECK (default_sensitivity IN ('public', 'internal', 'confidential', 'restricted')),
    default_chunk_max_chars INT NULL
        CHECK (default_chunk_max_chars IS NULL OR (default_chunk_max_chars >= 200 AND default_chunk_max_chars <= 8000)),
    default_chunk_overlap_chars INT NULL
        CHECK (default_chunk_overlap_chars IS NULL OR (default_chunk_overlap_chars >= 0 AND default_chunk_overlap_chars <= 4000)),
    revision BIGINT NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS knowledge_folders (
    folder_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    space_id TEXT NOT NULL REFERENCES knowledge_spaces(space_id) ON DELETE RESTRICT,
    parent_id TEXT NULL REFERENCES knowledge_folders(folder_id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    path TEXT NOT NULL,
    depth INT NOT NULL CHECK (depth >= 1 AND depth <= 5),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
