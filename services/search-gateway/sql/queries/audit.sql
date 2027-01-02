-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id
)
VALUES (
    sqlc.arg(event_id)::text,
    sqlc.arg(kind)::text,
    sqlc.arg(outcome)::text,
    sqlc.arg(request_id)::text,
    sqlc.arg(trace_id)::text,
    sqlc.narg(tenant_fingerprint)::text,
    sqlc.narg(subject_fingerprint)::text,
    sqlc.narg(policy_version)::text,
    sqlc.arg(operation)::text,
    sqlc.arg(reason)::text,
    sqlc.narg(related_event_id)::text
)
ON CONFLICT (event_id) DO NOTHING;

-- name: ListAuditEvents :many
SELECT
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id,
    created_at
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text)
  AND (
      sqlc.narg(cursor_created_at)::timestamptz IS NULL
      OR created_at < sqlc.narg(cursor_created_at)::timestamptz
      OR (
          created_at = sqlc.narg(cursor_created_at)::timestamptz
          AND event_id > sqlc.arg(cursor_event_id)::text
      )
  )
ORDER BY created_at DESC, event_id ASC
LIMIT sqlc.arg(page_limit)::int;

-- name: CountAuditEvents :one
SELECT COUNT(*)::bigint AS total_count
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text);

-- name: ListAuditEventsOffset :many
SELECT
    event_id,
    kind,
    outcome,
    request_id,
    trace_id,
    tenant_fingerprint,
    subject_fingerprint,
    policy_version,
    operation,
    reason,
    related_event_id,
    created_at
FROM audit_events
WHERE created_at >= sqlc.arg(from_ts)::timestamptz
  AND created_at <= sqlc.arg(to_ts)::timestamptz
  AND (sqlc.narg(tenant_fingerprint)::text IS NULL OR tenant_fingerprint = sqlc.narg(tenant_fingerprint)::text)
  AND (sqlc.narg(request_id)::text IS NULL OR request_id = sqlc.narg(request_id)::text)
  AND (sqlc.narg(trace_id)::text IS NULL OR trace_id = sqlc.narg(trace_id)::text)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(outcome)::text IS NULL OR outcome = sqlc.narg(outcome)::text)
ORDER BY created_at DESC, event_id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;
