-- name: GetObservabilitySettings :one
SELECT trace_sample_ratio, slow_query_threshold_ms, revision, updated_at
FROM runtime_observability_settings
WHERE id = 1;

-- name: LockObservabilitySettingsRevision :one
SELECT revision
FROM runtime_observability_settings
WHERE id = 1
FOR UPDATE;

-- name: UpsertObservabilitySettings :one
INSERT INTO runtime_observability_settings (id, trace_sample_ratio, slow_query_threshold_ms, revision, updated_at)
VALUES (1, sqlc.arg(trace_sample_ratio)::double precision, sqlc.arg(slow_query_threshold_ms)::int, sqlc.arg(revision)::bigint, NOW())
ON CONFLICT (id) DO UPDATE SET
    trace_sample_ratio = EXCLUDED.trace_sample_ratio,
    slow_query_threshold_ms = EXCLUDED.slow_query_threshold_ms,
    revision = EXCLUDED.revision,
    updated_at = NOW()
RETURNING trace_sample_ratio, slow_query_threshold_ms, revision, updated_at;
