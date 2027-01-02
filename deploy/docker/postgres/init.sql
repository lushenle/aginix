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
    -- Unconstrained `vector` accepts any embedding model dimension (e.g. 768, 1024, 1536, 3072).
    -- Chunk-level fixed-dimension HNSW search runs against `document_chunks.embedding vector(1536)`.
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

INSERT INTO schema_migrations (version, dirty)
VALUES (1, FALSE), (2, FALSE), (3, FALSE), (4, FALSE), (5, FALSE), (6, FALSE), (7, FALSE)
ON CONFLICT (version) DO NOTHING;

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

INSERT INTO runtime_observability_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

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

INSERT INTO tenants (tenant_id, display_name, status, revision)
VALUES ('tenant-local', 'Local Default Tenant', 'active', 1)
ON CONFLICT (tenant_id) DO NOTHING;

INSERT INTO prompt_profiles (profile_id, name, system_prompt, temperature, max_context_chars, min_citations)
VALUES (
    'default-grounded',
    'Default Grounded Assistant',
    'Answer accurately and concisely using only the provided tenant search context. Cite every factual claim with the exact retrieved document IDs.',
    0.1,
    12000,
    1
)
ON CONFLICT (profile_id) DO NOTHING;

-- Initial sample documents stored in PostgreSQL so local verification works immediately.
-- Add or update your own documents anytime via POST /v1/documents on search-gateway or psql.
INSERT INTO documents (id, tenant_id, data_scope, title, content, sensitivity, metadata, index_version)
VALUES
    (
        'doc-aginix-runtime',
        'tenant-local',
        'docs',
        'Aginix 异步运行时架构',
        'Aginix is a Rust async runtime built on Tokio and Axum with hard deadline cancellation, bounded concurrency, and Redis distributed quotas. 支持高并发异步检索编排。',
        'internal',
        '{"source":"architecture","topic":"runtime"}'::jsonb,
        'pgvector-v1'
    ),
    (
        'doc-aginix-security',
        'tenant-local',
        'docs',
        '会话加密与租户 ACL 下推',
        'Sessions use HMAC-SHA256 keys and AES-256-GCM authenticated encryption. 检索阶段在 PostgreSQL SQL 层强制下推 tenant_id 与 data_scopes 过滤。',
        'internal',
        '{"source":"security","topic":"auth"}'::jsonb,
        'pgvector-v1'
    ),
    (
        'doc-aginix-grounding',
        'tenant-local',
        'wiki',
        '大模型引用溯源与 Grounding',
        'OpenAI-compatible synthesis receives document_id, backend, and index_version tags so every citation is verified against retrieved PostgreSQL hits.',
        'public',
        '{"source":"wiki","topic":"synthesis"}'::jsonb,
        'pgvector-v1'
    ),
    (
        'doc-other-tenant-secret',
        'tenant-other',
        'docs',
        'Isolated Other Tenant Document',
        'This document belongs to tenant-other and must never be returned to tenant-local queries.',
        'confidential',
        '{"source":"isolation-check"}'::jsonb,
        'pgvector-v1'
    )
ON CONFLICT (id) DO NOTHING;

-- Session-scoped pure-SQL tokenizer matching services/search-gateway/internal/tokenizer/cjk.go
-- (lowercased ASCII alphanumeric words + CJK unigrams and overlapping bigrams) so CJK seed
-- documents are immediately searchable via plainto_tsquery('simple', ...) without extra extensions.
CREATE OR REPLACE FUNCTION pg_temp.aginix_tokenize_for_index(input TEXT)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE
STRICT
AS $$
WITH runs AS (
    SELECT m[1] AS token, ord
    FROM regexp_matches(
        input,
        '[A-Za-z0-9]+|[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF]+',
        'g'
    ) WITH ORDINALITY AS t(m, ord)
),
expanded AS (
    SELECT
        ord,
        1 AS sub_ord,
        lower(token) AS tok
    FROM runs
    WHERE token ~ '^[A-Za-z0-9]+$'
    UNION ALL
    SELECT
        ord,
        i * 2 AS sub_ord,
        substr(token, i, 1) AS tok
    FROM runs,
         LATERAL generate_series(1, char_length(token)) AS i
    WHERE token !~ '^[A-Za-z0-9]+$'
    UNION ALL
    SELECT
        ord,
        i * 2 + 1 AS sub_ord,
        substr(token, i, 2) AS tok
    FROM runs,
         LATERAL generate_series(1, char_length(token) - 1) AS i
    WHERE token !~ '^[A-Za-z0-9]+$'
      AND char_length(token) > 1
)
SELECT COALESCE(string_agg(tok, ' ' ORDER BY ord, sub_ord), '')
FROM expanded;
$$;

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
SELECT
    d.id || '#0',
    d.id,
    d.tenant_id,
    d.data_scope,
    0,
    '',
    d.content,
    to_tsvector('simple', pg_temp.aginix_tokenize_for_index(coalesce(d.title, '') || ' ' || coalesce(d.content, ''))),
    NULL,
    d.created_at,
    d.updated_at
FROM documents d
WHERE NOT EXISTS (
    SELECT 1 FROM document_chunks c WHERE c.document_id = d.id
)
ON CONFLICT (id) DO NOTHING;

UPDATE documents
SET chunk_count = (
    SELECT COUNT(*) FROM document_chunks c WHERE c.document_id = documents.id
)
WHERE chunk_count = 0;
