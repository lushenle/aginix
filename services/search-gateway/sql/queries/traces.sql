-- name: ListTraceSpansByTraceID :many
SELECT
    trace_id,
    span_id,
    parent_span_id,
    request_id,
    service_name,
    operation_name,
    span_kind,
    tenant_fp,
    status_code,
    http_status,
    start_time_us,
    duration_us,
    attributes_json
FROM trace_spans
WHERE trace_id = sqlc.arg(trace_id)::text
ORDER BY start_time_us ASC, span_id ASC
LIMIT sqlc.arg(page_limit)::int;

-- name: DeleteExpiredTraceSpans :execrows
DELETE FROM trace_spans
WHERE created_at < sqlc.arg(cutoff)::timestamptz;

-- name: InsertTraceSpansBatch :batchexec
INSERT INTO trace_spans (
    trace_id, span_id, parent_span_id, request_id,
    service_name, operation_name, span_kind, tenant_fp,
    status_code, http_status, start_time_us, duration_us,
    attributes_json
)
VALUES (
    sqlc.arg(trace_id)::text,
    sqlc.arg(span_id)::text,
    sqlc.arg(parent_span_id)::text,
    sqlc.arg(request_id)::text,
    sqlc.arg(service_name)::text,
    sqlc.arg(operation_name)::text,
    sqlc.arg(span_kind)::text,
    sqlc.arg(tenant_fp)::text,
    sqlc.arg(status_code)::text,
    sqlc.narg(http_status)::int,
    sqlc.arg(start_time_us)::bigint,
    sqlc.arg(duration_us)::bigint,
    sqlc.arg(attributes_json)::jsonb
)
ON CONFLICT (trace_id, span_id) DO NOTHING;

-- name: ListTraces :many
WITH all_grouped AS MATERIALIZED (
    SELECT
        trace_id,
        COALESCE(MAX(NULLIF(request_id, '')), '')::text AS request_id,
        COALESCE(MAX(NULLIF(tenant_fp, '')), '')::text AS tenant_fp,
        MIN(start_time_us)::bigint AS start_time_us,
        GREATEST(0, MAX(start_time_us + duration_us) - MIN(start_time_us))::bigint AS duration_us,
        COUNT(*)::int AS span_count,
        (COUNT(*) FILTER (WHERE status_code <> 'ok'))::int AS error_count,
        ARRAY_AGG(DISTINCT service_name ORDER BY service_name)::text[] AS services
    FROM trace_spans
    WHERE (sqlc.narg(from_ts)::timestamptz IS NULL OR created_at >= sqlc.narg(from_ts)::timestamptz)
      AND (sqlc.narg(to_ts)::timestamptz IS NULL OR created_at <= sqlc.narg(to_ts)::timestamptz)
      AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
      AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
      AND (
          sqlc.narg(tenant_fp)::text IS NULL
          OR trace_id IN (
              SELECT DISTINCT ts_sub.trace_id
              FROM trace_spans ts_sub
              WHERE ts_sub.tenant_fp = sqlc.narg(tenant_fp)::text
                AND (sqlc.narg(from_ts)::timestamptz IS NULL OR ts_sub.created_at >= sqlc.narg(from_ts)::timestamptz)
                AND (sqlc.narg(to_ts)::timestamptz IS NULL OR ts_sub.created_at <= sqlc.narg(to_ts)::timestamptz)
          )
      )
    GROUP BY trace_id
    HAVING (sqlc.narg(service_name)::text IS NULL OR sqlc.narg(service_name)::text = ANY(ARRAY_AGG(DISTINCT service_name)))
       AND (
           sqlc.narg(status_code)::text IS NULL
           OR (sqlc.narg(status_code)::text = 'error' AND COUNT(*) FILTER (WHERE status_code <> 'ok') > 0)
           OR (sqlc.narg(status_code)::text = 'ok' AND COUNT(*) FILTER (WHERE status_code <> 'ok') = 0)
       )
       AND (sqlc.narg(min_duration_us)::bigint IS NULL OR (MAX(start_time_us + duration_us) - MIN(start_time_us)) >= sqlc.narg(min_duration_us)::bigint)
),
total_cnt AS (
    SELECT COUNT(*)::bigint AS total_count FROM all_grouped
),
paged AS (
    SELECT *
    FROM all_grouped
    ORDER BY start_time_us DESC
    LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int
)
SELECT
    tc.total_count::bigint AS total_count,
    p.trace_id,
    COALESCE(p.request_id, '')::text AS request_id,
    COALESCE(r.service_name, '')::text AS root_service,
    COALESCE(r.operation_name, '')::text AS root_operation,
    COALESCE(p.tenant_fp, '')::text AS tenant_fp,
    (CASE WHEN COALESCE(p.error_count, 0) > 0 THEN 'error' ELSE 'ok' END)::text AS status_code,
    r.http_status,
    COALESCE(p.start_time_us, 0)::bigint AS start_time_us,
    COALESCE(p.duration_us, 0)::bigint AS duration_us,
    COALESCE(p.span_count, 0)::int AS span_count,
    COALESCE(p.error_count, 0)::int AS error_count,
    COALESCE(p.services, ARRAY[]::text[])::text[] AS services
FROM total_cnt tc
LEFT JOIN paged p ON TRUE
LEFT JOIN LATERAL (
    SELECT s.service_name, s.operation_name, s.http_status
    FROM trace_spans s
    WHERE s.trace_id = p.trace_id
    ORDER BY (s.parent_span_id = '') DESC, s.start_time_us ASC
    LIMIT 1
) r ON p.trace_id IS NOT NULL
ORDER BY p.start_time_us DESC NULLS LAST;
