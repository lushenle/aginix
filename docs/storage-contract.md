# Shared Storage Contract

**English** | [简体中文](zh-CN/storage-contract.md)

This document defines the shared persistence contracts for Aginix. `DurableTaskStore` remains an
intentionally vendor-neutral logical contract (no task-store schema or SQL is wired to PostgreSQL
in this repository yet), while the quota backend, PostgreSQL `audit_events` sink, and Redis GitHub
revoke outbox have concrete production adapters documented below.

## Task Store

`DurableTaskStore` is still a vendor-neutral contract not yet wired to PostgreSQL in this
repository. An approved database adapter implementing `DurableTaskStore` must provide atomic
operations for:

- task acceptance keyed by `(tenant_id, idempotency_key)` and request fingerprint conflict detection;
- task snapshots containing policy version, lifecycle state, attempt, fencing token, terminal result
  reference, and persisted wall-clock timestamps;
- lease acquisition, heartbeat, expiry recovery, fencing, and terminal completion;
- append-only transition records with actor/owner, state before/after, attempt, fencing token and
  event time;
- an outbox with claim, lease expiry, fencing and acknowledgement semantics.

The implementation must use one transaction or an equivalent atomic protocol for each state
mutation. It must never persist raw credentials, raw queries, document content, model prompts or
unbounded payloads. Result references are opaque bounded identifiers into approved protected
storage.

## Migration Requirements

`search-gateway` ships an embedded versioned PostgreSQL migration engine
(`services/search-gateway/migrations/*.sql` via `//go:embed`, `internal/store/migrate.go`):

- **Execution & locking**: `search-gateway migrate --config <gateway.toml>` acquires a session-level
  PostgreSQL advisory lock (`pg_advisory_lock`), disables `statement_timeout` on the migration
  session for DDL/HNSW index builds, substitutes `[vector].embedding_dims` (default `1536`,
  range `64..=2000`), and records each version atomically in `schema_migrations(version, dirty, applied_at)`.
- **Direct PostgreSQL requirement**: migrations MUST connect directly to PostgreSQL with
  `[database].pgbouncer_compat = false` (transaction-pooled PgBouncer cannot hold session advisory
  locks safely). In Kubernetes, the standalone job manifest
  `deploy/k8s/jobs/db-migrate/job-db-migrate.yaml` (applied via
  `kubectl apply -k deploy/k8s/jobs/db-migrate`, deleting any completed prior Job before rerunning)
  runs this command before rolling out application pods.
- **Startup schema gate**: on normal startup, `search-gateway` runs `VerifySchemaVersion` and fails
  closed if `schema_migrations` is missing, `dirty = true`, or does not match `TargetSchemaVersion`
  (currently `7`: `0001_baseline`, `0002_m1_chunks_hnsw_jobs`, `0003_m2_oidc_api_keys`,
  `0004_m3_fallback_token_ledger`, `0005_m4_governance_controls`, `0006_m5_dynamic_providers`,
  `0007_m6_eval_persistence`).

### Document Chunks & HNSW Vector Index (`document_chunks`)

- `documents` stores parent document metadata plus `content_hash`, `source_format`, `chunk_count`,
  and `ingest_status`.
- `document_chunks` stores heading-aware child chunks (`id`, `document_id` FK `ON DELETE CASCADE`,
  `tenant_id`, `data_scope`, `chunk_index`, `heading_path`, `content`, pre-tokenized CJK+Latin
  `content_tsv TSVECTOR`, and fixed-dimension `embedding vector(N)`).
- Indexed by `(tenant_id, data_scope)`, `(document_id, chunk_index)`, `GIN (content_tsv)`, and
  `HNSW (embedding vector_cosine_ops)` (`idx_chunks_embedding_hnsw`).
- Migration `0002` idempotently backfills existing `documents` rows into `document_chunks`
  (`id || '#0'`) and preserves matching-dimension embeddings.

### Logical `DurableTaskStore` Migration Requirements

The host database migration must define separate logical records for:

1. `tasks`: stable task identity, tenant, idempotency key/fingerprint, policy snapshot, state,
   attempt, fencing token, result reference and wall-clock timestamps.
2. `task_transitions`: append-only state transitions with a unique per-task sequence.
3. `task_outbox`: event ID, task ID, event kind, fencing token, publication status and claim data.
4. `audit_events`: immutable audit event ID, correlation IDs, policy metadata, outcome and durable
   write timestamp.

Required constraints include a unique tenant-scoped idempotency key, unique task transition
sequence, unique outbox event ID, bounded identifier columns, and indexes for task lookup,
idempotency lookup, unpublished outbox claims and audit retention scans.

## Quota Backend

`DistributedQuotaBackend` is the shared quota contract. The backend must atomically enforce the
tenant rate window, request cost and active concurrency limit. Reservation IDs must be opaque,
release must be idempotent, and a backend outage must fail closed. Redis/Tair or a database-backed
implementation must provide its own atomic script/transaction and lease recovery tests.

### Token & Cost Budget State (Redis + PostgreSQL Ledger)

- **Real-time Redis enforcer (`src/token_budget.rs`)**: uses single-slot Cluster hash tag
  `{<prefix>:tbudget:<tenant>}` with atomic Lua scripts (`redis.replicate_commands()`) for daily
  (UTC date) and monthly (UTC year-month) token and micro-USD cost pre-checks, post-call
  reconciliation, and single-fire 80% warning deduplication. Billing applies strictly to LLM
  synthesis usage and never charges retrieval-only (`answer_mode: false`) requests or pre-delta
  synthesis failures. Redis failures fail closed according
  to `budget_exceeded_action` (`degrade_to_retrieval` or `reject_429`).
- **PostgreSQL usage ledger & pricing (`0004_m3_fallback_token_ledger.sql`)**:
  - `model_pricing(provider_id, model, input_cost_per_million_micros, output_cost_per_million_micros, updated_at)`
    stores integer micro-USD (`1e-6` USD) per million tokens to avoid floating-point drift.
  - `token_usage_ledger(request_id PRIMARY KEY, tenant_id, provider_id, model, input_tokens, output_tokens, cost_micros, estimated, usage_date, created_at)`
    receives bounded asynchronous batch flushes via `POST /internal/v1/usage/batch` with
    `ON CONFLICT (request_id) DO NOTHING` idempotency and is indexed on `(tenant_id, usage_date DESC)`.

## Audit Backend

`AuditSink` and `AsyncAuditSink` define the durable audit boundary. A production implementation must
provide durable write semantics for authorization, denial, confirmation, mutation, and release
events, event-ID deduplication, readiness, retention, and access-controlled query/export.
`FileAuditSink` (adapted for async hosts via `SyncAuditSinkAdapter`) is only a single-process
contract backend and is not a shared multi-replica audit platform.

For stateless multi-replica deployments, this repository implements a shared PostgreSQL audit path:

- **PostgreSQL `audit_events` schema** (`deploy/docker/postgres/init.sql` and
  `services/search-gateway/sql/schema.sql`): stores `event_id TEXT PRIMARY KEY`, `kind`
  (`authorization|denial|confirmation|mutation|release`), `outcome`
  (`allowed|denied|succeeded|failed`), `request_id`, `trace_id`, nullable `tenant_fingerprint`,
  nullable `subject_fingerprint`, nullable `policy_version`, `operation`, `reason`, nullable
  `related_event_id`, and `created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`, indexed on `created_at`
  and `request_id`.
- **Idempotent isolated write path (`search-gateway`)**: `PostgresAuditStore` runs on a dedicated
  small `pgxpool` (`audit.pool_min..audit.pool_max`, `audit.statement_timeout_ms`, independent of
  the search pool and semaphore) behind `POST /internal/v1/audit` with a distinct Bearer credential,
  executing `INSERT INTO audit_events (...) VALUES (...) ON CONFLICT (event_id) DO NOTHING` so
  retried deliveries with the same `event_id` succeed idempotently without duplicating rows.
- **Async HTTP sink (`aginix-server`)**: `ReqwestHttpAuditSink` implements `AsyncAuditSink` with
  strict HTTPS, exact host allowlists, optional private CA trust (`ca_cert_path`), optional
  `http1_only` / `pool_idle_timeout_secs`, circuit breaking, and fail-closed readiness aggregated
  into `/readyz`.
- **Cross-replica consistent identifier redaction**: `tenant_fingerprint` and `subject_fingerprint`
  are computed with keyed `HMAC-SHA256` (never `DefaultHasher`). All `aginix-server` replicas share
  either an explicit 32-byte key from `[audit].redaction_hmac_key_ref` or a key deterministically
  derived from `github_oauth.session_hmac_key_ref` (`derive_redaction_key`), producing identical
  redacted fingerprints across replicas without persisting raw tenant or subject identifiers.

## GitHub Revoke Outbox

`GitHubRevokeOutbox` guarantees that GitHub OAuth session revocation never loses remote token
revocation intent across process restarts or pod evictions:

- **Persist-intent-before-local-session-delete ordering**: `GitHubOAuthFlow::revoke_session`
  first persists an encrypted revocation record via `enqueue(&GitHubAccessToken) -> Result<String>`
  (failing closed without deleting the local session if enqueue fails), then deletes the local
  session from `GitHubSessionStore`, then attempts immediate remote GitHub token revocation and
  calls `acknowledge(&record_id)` when GitHub accepts it; if remote revocation fails, the local
  session is already invalidated while the durable encrypted intent remains queued for retry.
- **Multi-replica Redis implementation (`RedisGitHubRevokeOutbox`)**: configured via
  `[github_oauth.revoke_outbox] backend = "redis"` (mutually exclusive with local file
  `revoke_outbox_path` / `backend = "file"`). All Redis keys share the single-slot Cluster hash tag
  `{<key_prefix>:revoke}` so multi-key Lua scripts execute atomically on Standalone, Sentinel, and
  Redis Cluster. Every write Lua script begins with `redis.replicate_commands()`, validates Unix
  millisecond timestamps against `<= 2^53 - 1`, and fails closed when pending count reaches
  `max_pending`.
- **Encryption, lease fencing, and poison-pill DLQ**: payloads are encrypted with AES-256-GCM using
  `session_aes_key` and dedicated AAD
  `github-revoke-outbox-v2|<key_prefix>|<record_id>|<enqueued_ms>`. Atomic claim scripts recover
  expired leases (`lease_ttl_secs`) and issue monotonic lease fencing tokens that prevent stale
  workers from rescheduling or dead-lettering reassigned records (`'stale_lease'`), while
  `acknowledge`/`complete` is unconditional and idempotent once remote GitHub revocation has
  succeeded. Failed revocations retry with bounded exponential backoff (`base_backoff_ms` ..
  `max_backoff_secs`); corrupted/poison-pill payloads or records reaching `retry_max_attempts`
  (`attempt >= retry_max_attempts`) are moved into a bounded dead-letter sorted set
  (`dead_letter_ttl_secs`, `dead_letter_max_items`) and increment
  `aginix_revoke_outbox_dead_letters_total`.
- **Managed worker lifecycle (`GitHubRevokeWorker`)**: spawned by `ServerRuntimeAssembly` when the
  Redis outbox backend is selected and attached to `AxumServer` via `GitHubRevokeWorkerHandle`.
  Shutdown signals cancel the worker immediately and await bounded exit within
  `force_stop_timeout_secs`, with `Drop` aborting any remaining background task cleanly.

## Redacted Trace Spans (`trace_spans`)

For built-in trace exploration without requiring an external tracing backend (and alongside
optional OTLP/HTTP export), `search-gateway` auto-initializes and manages a PostgreSQL
`trace_spans` table (`deploy/docker/postgres/init.sql` and
`services/search-gateway/internal/store/traces.go`):

- **Schema & retention**: primary key `(trace_id, span_id)` with 32-lowercase-hex W3C `trace_id`,
  16-lowercase-hex `span_id`, `parent_span_id`, `request_id`, `service_name`, `operation_name`,
  `span_kind`, `tenant_fp`, `status_code`, nullable `http_status`, `start_time_us`, `duration_us`,
  redacted `attributes_json JSONB`, and `created_at TIMESTAMPTZ`. Indexed on `(created_at DESC)`,
  `request_id`, and `(tenant_fp, created_at DESC)`, with background TTL pruning (default 7 days).
- **Storage-boundary redaction & noise filtering**: `ValidateTraceSpan` enforces an explicit
  allowlist of safe persisted attribute keys and caps string attribute values to 128 runes, ensuring
  raw queries, prompts, document bodies, tokens, and PII are never persisted. Healthy high-frequency
  internal probes and control-plane snapshot polls are excluded from `trace_spans` (errors remain
  recorded).
- **Tenant isolation**: `/internal/v1/traces` and BFF `/api/traces` require the server-derived
  `tenant_fp` for non-platform-admin callers and scope tenant subqueries by `created_at` range.

## Control Plane Persistence

Dynamic multi-tenant configuration managed through `web-console` and synced incrementally by
`aginix-server` (`src/control_plane.rs`) is persisted in PostgreSQL (`deploy/docker/postgres/init.sql`
and `services/search-gateway/sql/schema.sql`, managed by migrations `0001..0004`):

- `tenants` and `org_tenant_mappings`: tenant registry, lifecycle status, and composite
  `(provider, organization)` role/permission/data-scope mappings supporting both GitHub OAuth
  (`provider = 'github'`) and OIDC SSO providers (`provider = '<provider_id>'`).
- `prompt_profiles`, `tenant_policies`, `model_pricing`, and `control_plane_revisions`: versioned
  tenant search limits, grounding/synthesis policy overrides, ordered `chat_fallback_models` JSONB
  chains, daily/monthly token & micro-USD cost budget settings (`budget_warn_percent`,
  `budget_exceeded_action`), and monotonic revision snapshots served via
  `/internal/v1/control-plane/snapshot`.
- `tenant_api_keys`: tenant-scoped programmatic credentials storing only `key_prefix` and
  unique `HMAC-SHA256` `key_hash` (keyed by shared `[control_plane].api_key_hmac_key_ref`),
  `permissions`, `data_scopes`, `status` (`active|revoked`), optional `expires_at`, and actor
  fingerprints; revocations are also pushed to Redis for `< 1s` cross-replica invalidation.
- `embedding_jobs`: durable multi-replica PostgreSQL job queue (`lease_owner`, `lease_expires_at`,
  `attempt`, `max_attempts`, `next_run_at`, `cursor_chunk_id`, indexed on
  `(status, next_run_at, lease_expires_at)`) claimed atomically via `FOR UPDATE SKIP LOCKED` with
  periodic lease renewal, lease-fenced chunk batch writes (`ErrJobLeaseLost` on expiry/steal),
  keyset cursor resume across restarts, and bounded retry backoff.

## Required Verification

Before traffic enablement, the deployment must attach evidence for transaction isolation, crash
recovery, duplicate requests, stale lease fencing, outbox redelivery, audit deduplication,
retention/deletion, encryption, backup/restore, and cross-instance concurrency. Core repository
tests verify these invariants offline; live PostgreSQL/Redis interoperability, retention, and
backup/restore checks remain deployment-owned.
