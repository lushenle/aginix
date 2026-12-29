CREATE EXTENSION IF NOT EXISTS vector;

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
    organization TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    permissions TEXT[] NOT NULL,
    data_scopes TEXT[] NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
    prompt_profile_id TEXT REFERENCES prompt_profiles(profile_id) ON DELETE SET NULL,
    revision BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS control_plane_revisions (
    revision BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind TEXT NOT NULL
        CHECK (kind IN ('tenant', 'org_mapping', 'tenant_policy', 'prompt_profile')),
    target_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    change_summary TEXT NOT NULL,
    actor_subject_fp TEXT NOT NULL,
    audit_event_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cp_revisions_kind_target
    ON control_plane_revisions (kind, target_id, revision DESC);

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
    created_by_fp TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_embedding_jobs_tenant_created
    ON embedding_jobs (tenant_id, created_at DESC);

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
