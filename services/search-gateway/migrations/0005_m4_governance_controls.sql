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

ALTER TABLE control_plane_revisions
    DROP CONSTRAINT IF EXISTS control_plane_revisions_kind_check;

ALTER TABLE control_plane_revisions
    ADD CONSTRAINT control_plane_revisions_kind_check
    CHECK (kind IN ('tenant', 'org_mapping', 'tenant_policy', 'prompt_profile', 'api_key', 'model_pricing', 'observability_settings'));
