-- name: CountEvalDatasetsByTenant :one
SELECT COUNT(*)::int AS total_count
FROM eval_datasets
WHERE tenant_id = sqlc.arg(tenant_id)::text;

-- name: ListEvalDatasetsByTenant :many
SELECT
    dataset_id,
    tenant_id,
    name,
    description,
    cases_json,
    case_count,
    revision,
    created_by_fp,
    created_at,
    updated_at
FROM eval_datasets
WHERE tenant_id = sqlc.arg(tenant_id)::text
ORDER BY updated_at DESC, dataset_id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;

-- name: LockEvalDataset :one
SELECT tenant_id, revision
FROM eval_datasets
WHERE dataset_id = sqlc.arg(dataset_id)::text
FOR UPDATE;

-- name: GetEvalDatasetOwner :one
SELECT tenant_id
FROM eval_datasets
WHERE dataset_id = sqlc.arg(dataset_id)::text;

-- name: InsertEvalDataset :one
INSERT INTO eval_datasets (
    dataset_id,
    tenant_id,
    name,
    description,
    cases_json,
    case_count,
    revision,
    created_by_fp,
    created_at,
    updated_at
)
VALUES (
    sqlc.arg(dataset_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(name)::text,
    sqlc.arg(description)::text,
    sqlc.arg(cases_json)::jsonb,
    sqlc.arg(case_count)::int,
    1,
    sqlc.arg(created_by_fp)::text,
    NOW(),
    NOW()
)
RETURNING dataset_id, tenant_id, name, description, case_count, revision, created_by_fp, created_at, updated_at;

-- name: UpdateEvalDataset :one
UPDATE eval_datasets
SET
    name = sqlc.arg(name)::text,
    description = sqlc.arg(description)::text,
    cases_json = sqlc.arg(cases_json)::jsonb,
    case_count = sqlc.arg(case_count)::int,
    revision = revision + 1,
    updated_at = NOW()
WHERE dataset_id = sqlc.arg(dataset_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text
RETURNING dataset_id, tenant_id, name, description, case_count, revision, created_by_fp, created_at, updated_at;

-- name: DeleteEvalDataset :execrows
DELETE FROM eval_datasets
WHERE dataset_id = sqlc.arg(dataset_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;

-- name: CountEvalRunsByTenant :one
SELECT COUNT(*)::int AS total_count
FROM eval_runs
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (sqlc.narg(dataset_id)::text IS NULL OR dataset_id = sqlc.narg(dataset_id)::text);

-- name: ListEvalRunsByTenant :many
SELECT
    run_id,
    COALESCE(dataset_id, '')::text AS dataset_id,
    tenant_id,
    label,
    experiment_config_json,
    summary_json,
    status,
    created_by_fp,
    created_at
FROM eval_runs
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (sqlc.narg(dataset_id)::text IS NULL OR dataset_id = sqlc.narg(dataset_id)::text)
ORDER BY created_at DESC, run_id ASC
LIMIT sqlc.arg(page_limit)::int OFFSET sqlc.arg(page_offset)::int;

-- name: GetEvalRunByTenant :one
SELECT
    run_id,
    COALESCE(dataset_id, '')::text AS dataset_id,
    tenant_id,
    label,
    experiment_config_json,
    summary_json,
    case_outcomes_json,
    status,
    created_by_fp,
    created_at
FROM eval_runs
WHERE run_id = sqlc.arg(run_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;

-- name: InsertEvalRun :one
INSERT INTO eval_runs (
    run_id,
    dataset_id,
    tenant_id,
    label,
    experiment_config_json,
    summary_json,
    case_outcomes_json,
    status,
    created_by_fp,
    created_at
)
VALUES (
    sqlc.arg(run_id)::text,
    sqlc.narg(dataset_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.arg(label)::text,
    sqlc.arg(experiment_config_json)::jsonb,
    sqlc.arg(summary_json)::jsonb,
    sqlc.arg(case_outcomes_json)::jsonb,
    sqlc.arg(status)::text,
    sqlc.arg(created_by_fp)::text,
    NOW()
)
RETURNING run_id, COALESCE(dataset_id, '')::text AS dataset_id, tenant_id, label, status, created_by_fp, created_at;

-- name: DeleteEvalRun :execrows
DELETE FROM eval_runs
WHERE run_id = sqlc.arg(run_id)::text
  AND tenant_id = sqlc.arg(tenant_id)::text;
