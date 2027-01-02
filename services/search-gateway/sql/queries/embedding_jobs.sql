-- name: CreateEmbeddingJob :one
INSERT INTO embedding_jobs (
    job_id, tenant_id, data_scope, mode, target_model, status,
    total_docs, processed_docs, failed_docs,
    attempt, max_attempts, next_run_at, cursor_chunk_id,
    created_by_fp, created_at, updated_at
)
VALUES (
    sqlc.arg(job_id)::text,
    sqlc.arg(tenant_id)::text,
    sqlc.narg(data_scope)::text,
    sqlc.arg(mode)::text,
    sqlc.arg(target_model)::text,
    sqlc.arg(status)::text,
    sqlc.arg(total_docs)::int,
    0,
    0,
    0,
    sqlc.arg(max_attempts)::int,
    NOW(),
    '',
    sqlc.arg(created_by_fp)::text,
    NOW(),
    NOW()
)
RETURNING job_id, tenant_id, data_scope, mode, target_model, status,
          total_docs, processed_docs, failed_docs, last_error_code,
          lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
          created_by_fp, created_at, updated_at, finished_at;

-- name: GetEmbeddingJob :one
SELECT job_id, tenant_id, data_scope, mode, target_model, status,
       total_docs, processed_docs, failed_docs, last_error_code,
       lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
       created_by_fp, created_at, updated_at, finished_at
FROM embedding_jobs
WHERE job_id = sqlc.arg(job_id)::text;

-- name: ListEmbeddingJobs :many
SELECT job_id, tenant_id, data_scope, mode, target_model, status,
       total_docs, processed_docs, failed_docs, last_error_code,
       lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
       created_by_fp, created_at, updated_at, finished_at
FROM embedding_jobs
WHERE (sqlc.arg(tenant_id)::text = '' OR tenant_id = sqlc.arg(tenant_id)::text)
ORDER BY created_at DESC
LIMIT sqlc.arg(page_limit)::int;

-- name: CancelEmbeddingJob :exec
UPDATE embedding_jobs
SET status = 'cancelled',
    lease_owner = NULL,
    lease_expires_at = NULL,
    updated_at = NOW(),
    finished_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
  AND status IN ('queued', 'running');

-- name: RecoverInterruptedEmbeddingJobs :execrows
UPDATE embedding_jobs
SET status = 'queued',
    lease_owner = NULL,
    lease_expires_at = NULL,
    next_run_at = NOW(),
    updated_at = NOW()
WHERE status = 'running'
  AND lease_expires_at IS NULL;

-- name: FailExpiredMaxAttemptEmbeddingJobs :exec
UPDATE embedding_jobs
SET status = 'failed',
    lease_owner = NULL,
    lease_expires_at = NULL,
    last_error_code = COALESCE(NULLIF(last_error_code, ''), 'lease_expired_max_attempts'),
    finished_at = NOW(),
    updated_at = NOW()
WHERE job_id IN (
    SELECT job_id
    FROM embedding_jobs
    WHERE status = 'running'
      AND (lease_expires_at IS NULL OR lease_expires_at < NOW())
      AND attempt >= max_attempts
    FOR UPDATE SKIP LOCKED
);

-- name: PickNextClaimableEmbeddingJob :one
SELECT job_id
FROM embedding_jobs
WHERE (
    (status = 'queued' AND next_run_at <= NOW())
    OR (status = 'running' AND (lease_expires_at IS NULL OR lease_expires_at < NOW()))
)
  AND attempt < max_attempts
ORDER BY created_at ASC, job_id ASC
FOR UPDATE SKIP LOCKED
LIMIT 1;

-- name: ClaimEmbeddingJob :one
UPDATE embedding_jobs
SET status = 'running',
    lease_owner = sqlc.arg(worker_id)::text,
    lease_expires_at = NOW() + (sqlc.arg(lease_ms)::bigint * INTERVAL '1 millisecond'),
    attempt = attempt + 1,
    updated_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
RETURNING job_id, tenant_id, data_scope, mode, target_model, status,
          total_docs, processed_docs, failed_docs, last_error_code,
          lease_owner, lease_expires_at, attempt, max_attempts, next_run_at, cursor_chunk_id,
          created_by_fp, created_at, updated_at, finished_at;

-- name: RenewEmbeddingJobLease :execrows
UPDATE embedding_jobs
SET lease_expires_at = NOW() + (sqlc.arg(lease_ms)::bigint * INTERVAL '1 millisecond'),
    updated_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
  AND status = 'running'
  AND lease_owner = sqlc.arg(worker_id)::text
  AND attempt = sqlc.arg(attempt)::int
  AND lease_expires_at > NOW();

-- name: CountChunksForEmbedding :one
SELECT COUNT(*)::int AS total_count
FROM document_chunks
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND (sqlc.arg(data_scope)::text = '' OR data_scope = sqlc.arg(data_scope)::text)
  AND (sqlc.arg(mode)::text = 'reindex_all' OR embedding IS NULL);

-- name: ListChunksForEmbeddingBatch :many
SELECT c.id, c.document_id, c.chunk_index, c.heading_path, d.title, c.content
FROM document_chunks c
JOIN documents d ON d.id = c.document_id AND d.tenant_id = c.tenant_id
WHERE c.tenant_id = sqlc.arg(tenant_id)::text
  AND (sqlc.arg(data_scope)::text = '' OR c.data_scope = sqlc.arg(data_scope)::text)
  AND (sqlc.arg(mode)::text = 'reindex_all' OR c.embedding IS NULL)
  AND c.id > sqlc.arg(cursor_chunk_id)::text
ORDER BY c.id ASC
LIMIT sqlc.arg(batch_size)::int;

-- name: LockActiveEmbeddingJobForUpdate :one
SELECT job_id
FROM embedding_jobs
WHERE job_id = sqlc.arg(job_id)::text
  AND status = 'running'
  AND lease_owner = sqlc.arg(worker_id)::text
  AND attempt = sqlc.arg(attempt)::int
  AND lease_expires_at > NOW()
FOR UPDATE;

-- name: UpdateDocumentEmbedding :exec
UPDATE documents
SET embedding = sqlc.arg(embedding)::text::vector,
    updated_at = NOW()
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND id = sqlc.arg(id)::text;

-- name: UpdateDocumentEmbeddingIfNull :exec
UPDATE documents
SET embedding = sqlc.arg(embedding)::text::vector,
    updated_at = NOW()
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND id = sqlc.arg(id)::text
  AND embedding IS NULL;

-- name: UpdateChunkEmbedding :exec
UPDATE document_chunks
SET embedding = sqlc.arg(embedding)::text::vector,
    updated_at = NOW()
WHERE tenant_id = sqlc.arg(tenant_id)::text
  AND id = sqlc.arg(id)::text;

-- name: AdvanceEmbeddingJobProgress :execrows
UPDATE embedding_jobs
SET processed_docs = processed_docs + sqlc.arg(processed_delta)::int,
    failed_docs = failed_docs + sqlc.arg(failed_delta)::int,
    total_docs = GREATEST(total_docs, processed_docs + sqlc.arg(processed_delta)::int + failed_docs + sqlc.arg(failed_delta)::int),
    cursor_chunk_id = sqlc.arg(cursor_chunk_id)::text,
    last_error_code = COALESCE(sqlc.narg(last_error_code)::text, last_error_code),
    updated_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
  AND status = 'running'
  AND lease_owner = sqlc.arg(worker_id)::text
  AND attempt = sqlc.arg(attempt)::int
  AND lease_expires_at > NOW();

-- name: CompleteEmbeddingJob :execrows
UPDATE embedding_jobs
SET status = CASE WHEN failed_docs > 0 AND processed_docs = 0 THEN 'failed' ELSE 'completed' END,
    lease_owner = NULL,
    lease_expires_at = NULL,
    updated_at = NOW(),
    finished_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
  AND status = 'running'
  AND lease_owner = sqlc.arg(worker_id)::text
  AND attempt = sqlc.arg(attempt)::int
  AND lease_expires_at > NOW();

-- name: RescheduleOrFailEmbeddingJob :execrows
UPDATE embedding_jobs
SET status = CASE WHEN attempt >= max_attempts THEN 'failed' ELSE 'queued' END,
    last_error_code = sqlc.arg(last_error_code)::text,
    lease_owner = NULL,
    lease_expires_at = NULL,
    next_run_at = CASE WHEN attempt >= max_attempts THEN next_run_at ELSE NOW() + (sqlc.arg(backoff_ms)::bigint * INTERVAL '1 millisecond') END,
    finished_at = CASE WHEN attempt >= max_attempts THEN NOW() ELSE NULL END,
    updated_at = NOW()
WHERE job_id = sqlc.arg(job_id)::text
  AND status = 'running'
  AND lease_owner = sqlc.arg(worker_id)::text
  AND attempt = sqlc.arg(attempt)::int
  AND lease_expires_at > NOW();
