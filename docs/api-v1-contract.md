# Aginix API v1 Contract

**English** | [简体中文](zh-CN/api-v1-contract.md)

## Scope

This document defines the framework-independent contract that an HTTP or RPC Delivery adapter must
implement. It does not authorize a production endpoint, provider call, or deployment.

## Endpoints

| Method | Path | Purpose | Success |
|---|---|---|---|
| POST | /v1/search | Authenticated bounded search (Bearer v2 Session or `agx_` Tenant API Key) | 200 or 206 |
| POST | /v1/search/stream | Authenticated SSE streaming search (`text/event-stream`, `X-Accel-Buffering: no`) | 200 |
| GET | /v1/auth/providers | Public enabled authentication provider metadata (GitHub OAuth + configured OIDC providers, redacted) | 200 |
| GET | /v1/auth/me | Authenticated redacted identity, `available_tenants`, & expiry introspection (`Cache-Control: no-store`) | 200 |
| GET | /v1/admin/quota | Read-only tenant quota snapshot (`quota:read`, `ZCOUNT` excluding expired leases) | 200 |
| GET | /v1/admin/status | Read-only structured component readiness & failure categories (`ops:read`) | 200 |
| GET | /v1/admin/config | Read-only secret-redacted effective configuration summary (`policy:read`) | 200 |
| POST | /v1/admin/api-keys/:key_id/revoke | Writes immediate Redis revocation entry for a tenant API key (`tenant:write` for own tenant, or non-`api_key` session with `policy:write` for cross-tenant revocation; fail-closed on Redis error) | 200 |
| POST | /v1/admin/fingerprint-ids | Computes keyed HMAC-SHA256 redacted document ID fingerprints (`h:<32-hex>`) for `1..=500` IDs (`eval:run`) | 200 |
| GET/POST | /v1/documents | Tenant-scoped document list/upsert proxy (server injects verified `tenant_id` & `allowed_data_scopes`, pre-write audit) | 200 |
| POST | /v1/documents/upload | Tenant-scoped multipart unstructured document upload proxy (PDF/DOCX/MD/HTML/TXT, 10 MiB max file size inside a 12 MiB multipart envelope at the proxy/BFF boundary, server-injected ACL + pre-write audit) | 200 |
| GET/DELETE | /v1/documents/:id | Tenant-scoped document detail/delete proxy (server injects verified `tenant_id` & `data_scopes`, pre-write audit on delete) | 200 |
| POST | /auth/github/tenant-selection | Read-only peek of candidate tenants for an active `selection_token` without consuming it (`Cache-Control: no-store`) | 200 |
| POST | /auth/github/select-tenant | Atomically consumes one-time `selection_token` and issues a single-tenant session (`Cache-Control: no-store`) | 200 |
| POST | /auth/github/switch-tenant | Re-verifies live GitHub membership and rotates the Bearer session to another authorized tenant (`Cache-Control: no-store`) | 200 |
| GET | /auth/oidc/:provider/start | Starts PKCE OIDC SSO flow using isolated Redis state `{<prefix>:oidc_state}` and `provider_id`-bound AES-GCM AAD | 302 or 200 |
| GET | /auth/oidc/:provider/callback | Validates state/PKCE/nonce and asymmetric JWKS ID token (`RS256`/`ES256`/`EdDSA`, rejecting `none`/`HS*`), issues v2 session or `tenant_selection_required` | 200 |
| POST | /auth/oidc/{tenant-selection,select-tenant,switch-tenant,logout} | OIDC multi-tenant selection, tenant switch, and session logout (`Cache-Control: no-store`, isolated from GitHub tokens) | 200 |
| GET | /healthz | Process liveness only | 200 |
| GET | /readyz | Dependency and configuration readiness | 200 or 503 |
| GET | /metrics | Prometheus 0.0.4 & OpenMetrics 1.0.0 metrics exposition with Exemplars (unauthenticated on primary port) | 200 or 404 |

## Request

POST /v1/search accepts a JSON or IDL equivalent with:

- query: required UTF-8 string, bounded by DeliveryRequestPolicy.max_query_bytes;
- limit: optional positive integer, bounded by DeliveryRequestPolicy.max_limit (defaults to
  `10.min(max_limit).max(1)` when omitted);
- answer_mode: optional boolean (`true`/`false`); when explicitly `false`, skips answer synthesis even if a synthesizer is configured on the runtime; when omitted or `true`, synthesis runs only when configured and required by policy;
- budget: optional bounded request override (partial fields allowed; omitted fields default to
  `Budget::default()`), whose effective value is the minimum of service, tenant, request, and
  adapter policies;
- request_id and trace_id: `X-Request-Id` is validated as a printable bounded token (or auto-generated
  as `req-<16hex>`). Distributed trace correlation follows W3C Trace Context (`traceparent:
  00-<32hex>-<16hex>-<flags>`); valid `traceparent` or 32-lowercase-hex `X-Trace-Id` headers are
  propagated across `web-console`, `aginix-server`, and `search-gateway`, malformed/all-zero headers
  are replaced with a fresh 128-bit W3C `trace_id`, and responses echo `X-Request-Id`, `X-Trace-Id`,
  and `traceparent`;
- deadline: absolute deadline issued from `DeliveryRequestPolicy.max_timeout` (`policy.max_timeout_secs`);

The Delivery layer must authenticate and authorize before constructing or passing a verified
policy context. Raw bearer tokens, authorization headers, and credentials must never enter Core.

## Response

The Delivery adapter must construct PublicSearchResponse.from_core and must not serialize the raw
SearchResponse directly. The public response contains:

- request_id and trace_id;
- projected hits (default governance metadata allowlist includes `source`, `topic`, `parent_document_id`, `chunk_index`, and `heading_path`);
- optional answer;
- citations and grounding;
- terminal status and stop reason;
- optional `synthesis_model`, `fallback_used` (`bool`), `budget_degraded` (`bool`), and `resource_usage` (`cost_units`, `input_tokens`, `output_tokens`);
- optional PublicError with stable code and retryability.

### SSE Streaming Search (`POST /v1/search/stream`)

`POST /v1/search/stream` accepts the same JSON request schema and authentication/quota/deadline
admission as `POST /v1/search`, returning `Content-Type: text/event-stream; charset=utf-8`,
`Cache-Control: no-cache, no-store`, and `X-Accel-Buffering: no`. Edge proxies and Kubernetes
Ingresses MUST disable proxy buffering (`nginx.ingress.kubernetes.io/proxy-buffering: "off"`) and
extend read timeouts (`180s`) on `/v1/search/stream`, `/api/search/stream`, and
`/api/v1/search/stream`.

Events are emitted in strict lifecycle order:

1. `event: meta` — `{"request_id": "...", "trace_id": "..."}`.
2. `event: hits` — `{"hits": [...]}` wrapping projected `PublicSearchHit[]`
   (`{id, title, content, metadata, score}`) returned immediately after retrieval + optional
   reranking before LLM synthesis begins.
3. `event: delta` (zero or more) — incremental grounded text chunks (`{"text": "..."}`) screened
   through `InlineCitationGuard`, which validates `[n]` markers against the bounded numbered
   `<source index="1">` retrieval context and maps them back to authoritative `Citation` records.
4. Terminal event — one of:
   - `event: done` —
     `{"status", "stop_reason", "grounding", "citations", "synthesis_model", "fallback_used", "resource_usage", "budget_degraded"}`
     (with `citations` items `{document_id, backend}` and optional `resource_usage`
     `{cost_units, input_tokens, output_tokens}`).
   - `event: grounding_rejected` —
     `{"reason", "status", "stop_reason", "grounding", "synthesis_model", "resource_usage"}`,
     emitted when `require_grounding = true` and the streamed output fails citation/grounding
     verification; clients MUST withdraw previously rendered `delta` text and retain only verified
     `hits`.
   - `event: error` — `{"error": {"code": "...", "retryable": bool}}` (`PublicError`) on mid-stream
     timeout, dependency error, or failure.

When a client disconnects mid-stream, Axum drops the SSE stream future, cancelling the upstream
OpenAI streaming call immediately, estimating partial tokens via `ceil(chars / 3)` for token-budget
reconciliation, and deterministically releasing `QuotaLease`.

SearchResponse.error is an internal diagnostic field and must never be serialized externally.
Document metadata and source IDs are safe to return only after DataGovernancePolicy projection.

## Status Mapping

| Core condition | HTTP status | Retry |
|---|---:|---|
| Completed | 200 | No |
| Partial | 206 | Adapter policy |
| InvalidRequest / InvalidToolCall | 400 | No |
| Unauthorized | 403 | No |
| Request body read timeout | 408 | Yes, bounded |
| Request body exceeds `max_body_bytes` | 413 | No |
| Unstructured PDF upload has no extractable text (`ocr_not_supported`) | 422 | No |
| BudgetExceeded (request quota or token budget with `budget_exceeded_action = "reject_429"`) | 429 | After caller policy |
| Timeout | 504 | Yes, bounded |
| DependencyFailure | 503 | Yes, bounded |
| InternalFailure | 500 | No |
| Cancelled | 499 | No |

Retry must not replay non-idempotent tool effects. Retry-After may be added by the Delivery adapter
only when the dependency classification and quota policy allow it.

## Health and Readiness

healthz reports process liveness and must not depend on external services. readyz reports whether the
service can accept new traffic. Readiness failures use only the fixed ReadinessFailure categories:
Configuration, IdentityProvider, QuotaBackend, SearchBackend, ModelProvider, AuditSink, and
Draining.

Readiness must be false when a required tenant-scope enforcement capability, identity issuer,
fail-closed quota backend, search backend, enabled model provider, or audit sink is unavailable. A
draining process remains live but not ready. The built-in Delivery service now checks lifecycle,
identity, quota and runtime retrieval/model readiness; host-owned audit and additional dependency
probes must still be aggregated by the service host.

The core exposes framework-independent contracts for this boundary:

- `DeliveryEndpoint` routes parsed `/healthz`, `/readyz`, and `/v1/search` requests for either HTTP
  or RPC hosts, checks TLS/mTLS/authority facts, and maps failures to safe public status codes. It
  does not parse JSON/IDL, terminate TLS, issue certificates, or bind a listener.

- `DeliveryAdmissionPolicy` validates encoded body size, bounded quota cost, verified identity,
  correlation IDs, and absolute deadline before Core invocation.
- `QuotaLimiter` returns an atomic admission result; `QuotaLease` releases active concurrency on
  drop. `InMemoryQuota` is only a single-process contract fake and must not be used as a
  distributed production limiter.
- `ReadinessProbe` values are aggregated into the fixed `ReadinessFailure` categories.
- `DeliveryLifecycle` rejects new requests after `begin_draining()` while leases for accepted
  requests remain counted until completion.

`DeliveryService` is the concrete framework-independent handler for a parsed request. It performs
credential verification through `IdentityProvider`, checks the required permission, constructs the
verified Core request, acquires lifecycle/quota leases, invokes the runtime, and returns the public
data-governed projection. It intentionally does not parse HTTP/RPC bodies, issue credentials, or
implement a distributed quota protocol.

`DeliveryService::new` fails closed unless the `AsyncAgentRuntime` was validated with
`require_production_retriever`. That check enforces retrieval ACL pushdown, bounded
pagination/decoding, and provenance before the service can be constructed, preventing a local
compatibility retriever from being attached to an externally served endpoint even when the request
carries a verified identity.

## Built-In Adapters

The repository provides a unified asynchronous Axum/Tokio HTTP stack:

- `AxumServer` and `CompositeServerRouter` serve HTTP/1.1 Keep-Alive and HTTP/2 over Tokio with
  transport-security checks enforced before body ingestion, bounded and read-timed request bodies
  (`max_body_bytes` returning `413` JSON, `read_timeout` returning `408` JSON), bounded active
  concurrency (`Semaphore`), standard multi-value HTTP header support, client-disconnect
  cancellation propagation, redacted single-line JSON access logs on stdout, and graceful draining
  on `SIGINT`/`SIGTERM`. When `pre_drain_delay_secs` (`0..=300`, default `0`) is positive,
  receiving `SIGINT`/`SIGTERM` invokes the pre-drain hook immediately so `GET /readyz` flips to
  `503` while the server continues accepting and serving residual traffic during the pre-drain
  window (allowing Kubernetes `EndpointSlice`/kube-proxy propagation to finish) before stopping
  accept and draining in-flight requests within `drain_timeout_secs`.
- `JsonRpcDeliveryHandler` accepts JSON-RPC 2.0 at `POST /rpc` with method
  `aginix.v1.Search`; it shares the exact same `DeliveryEndpoint`, policy timeout, default limit,
  partial budget override, and correlation-ID generation as `POST /v1/search`.
- Operational probes (`GET`/`HEAD` `/healthz`, `/readyz`, `/metrics`) always bypass both
  reverse-proxy header checks and the business `max_connections` concurrency semaphore so local,
  container, Kubernetes, and Prometheus probes remain responsive even when business traffic is
  saturated.
- `[trusted_proxy]` (`TrustedProxyPolicy`) is optional: when omitted, direct HTTP works out of the
  box for internal VPC or local deployments; when configured, business and OAuth routes validate the
  proxy source CIDR, single-hop `X-Forwarded-Proto` / `X-Forwarded-Host`, and exact authority
  allowlist. Public TLS termination remains owned by the front-end reverse proxy or ingress gateway.

`GitHubOAuthConfig` and `GitHubOAuthFlow` implement endpoint validation, server-owned TTL state,
session binding, atomic one-time callback consumption, PKCE, and secret-provider injection.
Standard OIDC SSO (`[oidc]` + `[[oidc.providers]]`, `src/oidc_auth.rs`) extends the same boundary
with HTTPS discovery, PKCE, cached JWKS asymmetric signature verification (`RS256`, `ES256`,
`EdDSA`; `none` and `HS*` algorithms are rejected), `groups_claim` mapping against
`DynamicOrgMapping(provider, organization)`, and an isolated Redis state namespace
`{<prefix>:oidc_state}` with `provider_id`-bound AES-256-GCM AAD to prevent cross-protocol replay.

Programmatic multi-tenant integrations may authenticate with `Authorization: Bearer agx_<prefix>_<secret>`
Tenant API Keys (`src/api_key_auth.rs`):

- `search-gateway` and `aginix-server` share a dedicated 32-byte `[control_plane].api_key_hmac_key_ref`
  (strictly distinct from all OAuth symmetric keys and `[audit].redaction_hmac_key_ref`).
- `tenant_api_keys` stores only `key_prefix` and `HMAC-SHA256(key)`, never plaintext secrets.
- Revocation writes to both PostgreSQL (`status = 'revoked'`) and a Redis instant-revocation
  blacklist (`POST /v1/admin/api-keys/:key_id/revoke`) so revoked keys fail within `< 1s` across
  all replicas; Redis outages fail closed for API key authentication. Cross-tenant instant revocation
  requires a non-`api_key` session holding `policy:write`.
- In the Web Console BFF, API keys may never request platform-admin scopes (`policy:*`, `ops:*`,
  `model:*`). Tenant-scoped `tenant:write` admins without `policy:write` are strictly bounded to
  their own `tenant_id` and to subsets of their own `permissions` and `data_scopes` on both key
  creation and rotation (including inherited scopes when omitted on rotate).
`GitHubSessionIdentityProvider` accepts only Aginix-issued session credentials. The GitHub access
token is confined to the OAuth/session adapter and must not become the public API credential.
`ReqwestGitHubOAuthTransport` provides the concrete rustls HTTPS exchange, user/org/team claims
fetch, bounded pagination, retry/circuit policy and token revocation. `RedisOAuthStateStore` and
`RedisGitHubSessionStore` provide the shared encrypted state/session option; a production
deployment must still configure the approved secret source, Redis topology and revoke outbox. A
missing organization mapping is unauthorized. Multiple matched mappings targeting the same
`tenant_id` merge deduplicated `permissions` and `data_scopes`; multiple matched mappings spanning
distinct `tenant_id`s return `tenant_selection_required` with a short-lived one-time AES-256-GCM
AAD-bound `selection_token` (isolated from business session keys) that must be exchanged via
`POST /auth/github/select-tenant` before any business session is issued.

Both stores write authenticated `v2` records: the full session payload and the OAuth verifier are
encrypted with AES-256-GCM, and the additional authenticated data binds the record purpose, Redis
key and expiry. Legacy `v1` records are rejected, so a deployment must let existing sessions
re-authenticate and in-flight OAuth callbacks restart rather than reading plaintext metadata.

`RedisConnectionConfig` validates standalone, Sentinel and Cluster topology declarations.
`RedisCommandClientAdapter` provides the asynchronous `redis-rs` client boundary backed by
multiplexed/pooled connections (`ConnectionManager` for Standalone and Sentinel with automatic
reconnect and credential refresh on auth/transport failure; `ClusterConnection` with `retries(0)`
for Cluster) over `rustls` TLS. `RedisQuotaBackend` emits atomic Lua acquire/release commands
through this boundary, and `DeliveryService` deterministically awaits `QuotaLease::release()`
before returning (with an async `Drop` fallback on cancellation);
reservation release is idempotent and Redis command failure is fail-closed. Acquire commands are
not automatically retried after an ambiguous transport failure without a reservation idempotency
key.

`ReqwestOpenAiHttpSender` is the concrete rustls HTTPS sender for `OpenAiWireTransport`; its
constructor requires an explicit exact host allowlist and `send` revalidates every endpoint.
`ModelProviderCatalog` supports ordered per-tenant fallback routing (`chat_fallback_models`, up to
4 allowlisted `{provider_id, model}` entries) for both synchronous and SSE streaming synthesis.
Fallback triggers only on circuit-open, HTTP `429`, HTTP `5xx`, transport/connect errors, or
per-attempt timeout, only when remaining request deadline is `>= 1s`, and for SSE streaming strictly
before the first `delta` event has been emitted; actual routed `synthesis_model`, `fallback_used`,
`aginix_model_fallback_total`, and span attribute `aginix.model.fallback_used` record the switch.

Optional cross-encoder reranking (`[reranker]`, `ReqwestRerankerClient` + `FallbackReranker`) runs
over strict HTTPS with an exact host allowlist, zero redirects, optional `ca_cert_path`, bounded
responses, and an independent circuit breaker. Any timeout, HTTP error, malformed payload, or open
circuit fails safe to the upstream RRF order and increments `aginix_rerank_degraded_total`.

Per-tenant token and cost budgets (`src/token_budget.rs`) run pre-check and atomic post-synthesis
reconciliation in Redis via Cluster-safe `{<prefix>:tbudget:<tenant>}` Lua scripts against daily
and monthly limits (`daily_token_limit`, `monthly_token_limit`, `daily_cost_limit_micros`,
`monthly_cost_limit_micros`). Token budgets bill synthesis-only LLM usage and never charge
retrieval-only requests (`answer_mode: false`) or pre-delta synthesis failures. Crossing
`budget_warn_percent` (default `80%`) emits a single
deduplicated warning per window (`aginix_token_budget_warnings_total`); reaching `100%` executes
`budget_exceeded_action`—either `degrade_to_retrieval` (default: skips LLM synthesis, returns HTTP
`200` with verified hits and `budget_degraded: true`, increments `aginix_token_budget_degraded_total`)
or `reject_429` (`aginix_token_budget_rejected_total`). Redis budget outages fail closed according
to the configured policy, and completed/estimated usage batches flush asynchronously to
`search-gateway` `POST /internal/v1/usage/batch`.
`ReqwestSearchBackend` is the concrete allowlisted HTTPS JSON retrieval adapter and optionally
supports `http1_only` and `pool_idle_timeout_secs` for clean load rebalancing behind L4 Kubernetes
`ClusterIP` services. `ReqwestHttpAuditSink` implements `AsyncAuditSink` over the same allowlisted
rustls HTTPS boundary with optional private CA trust, circuit breaking, and fail-closed readiness.
All three enforce bounded responses, shared async connection pooling, deadline/cancellation
enforcement, and provider-safe error classification. External provider interoperability tests
remain deployment-owned.

The `IdentityProvider` boundary receives only a borrowed credential and returns authenticated
claims; the core `authenticate` function converts them into an opaque `VerifiedPolicyContext`.
Credential verification and the controlled issuer implementation remain Delivery-owned; callers
must not construct verified contexts from permission strings.

## Metrics and Audit

Operational metrics use fixed categories and bounded latency buckets. `OperationalMetrics` renders
Prometheus-compatible counters (including `aginix_revoke_outbox_dead_letters_total`), a gauge, and
the `aginix_request_duration_seconds` histogram with only fixed `outcome` labels. `DeliveryService`
records received requests, successful admissions, terminal outcomes and latency automatically.
`GET /metrics` is enabled by default on the primary HTTP port without mandatory mTLS or
authentication so Prometheus or sidecars can scrape directly; public-facing deployments should
restrict external access to `/metrics` at the reverse proxy or network layer. Raw queries,
credentials,
complete authorization headers, document content, and dynamic tenant identifiers must not become
metric labels or telemetry payloads. Telemetry may be dropped under backpressure and must never
block the search request path.

Authorization, denial, confirmation, mutation, and release records are audit events rather than
sampled telemetry. Required audit operations must use a sink whose declared durability and
readiness match the configured `AuditFailurePolicy` (`AsyncAuditSink` via `ReqwestHttpAuditSink` for
multi-replica deployments, or `FileAuditSink` adapted via `SyncAuditSinkAdapter` for single-node
hosts); `NoopAuditSink` and in-memory buffers are local compatibility components and are not
production audit storage.

## Search Gateway Operational and API Contract

The standalone HTTPS `search-gateway` service (`services/search-gateway/`) implements the retrieval,
document management, operational probe, and isolated audit ingestion contract on TLS 1.2+:

| Method | Path | Auth & Isolation | Contract |
|---|---|---|---|
| GET | `/healthz` | None; bypasses auth and concurrency caps | Pure process liveness (`200`), independent of database health and draining state. |
| GET | `/readyz` | None; bypasses auth and concurrency caps | Returns `200` when not draining and both the search PostgreSQL pool and (when enabled) the isolated audit PostgreSQL pool pass `HealthCheck`; returns `503` when draining (`reason: "draining"`) or any configured pool is unavailable. |
| GET | `/metrics` | None; bypasses auth and concurrency caps | Prometheus 0.0.4 text exposition with fixed low-cardinality route/status-class counters (`search_gateway_http_requests_total`), duration summary, search/audit in-flight gauges, embedding fallback counter, and search/audit `pgxpool` connection gauges. |
| POST | `/v1/query` | Search Bearer (`auth.api_key_ref`); search semaphore (`server.max_concurrency`) | Tenant and `data_scopes` ACL-pushed dual-path Top-K full-text (`tsvector` + CJK hybrid tokenizer, no `ILIKE`) + fixed-dimension `vector(N)` HNSW retrieval on `document_chunks` fused via RRF with parent-document deduplication and `page_size`/`offset` pagination; embedding failures automatically degrade to full-text (`200`). |
| POST | `/v1/documents/upload` | Search Bearer (`auth.api_key_ref`); dedicated `ingestSem` semaphore (`ingest.max_concurrency`) | Multipart native-text PDF/DOCX/MD/HTML/TXT bounded parser & heading-aware chunker (`max_file_bytes` default `10 MiB` within a `12 MiB` proxy/BFF multipart envelope, `max_zip_expand_ratio`, `max_zip_uncompressed_bytes`, `max_pages`, `max_chunks`, `parse_timeout_secs`), `content_hash` incremental skip, transactional parent+chunk upsert (`200`), and `422 ocr_not_supported` when a PDF contains no extractable text. |
| GET | `/v1/documents?tenant_id=<tenant>` | Search Bearer (`auth.api_key_ref`); search semaphore | Keyset-paginated tenant document summaries (`limit <= 100`, optional `data_scope`/`sensitivity`/`q`/`cursor`, plus optional `data_scopes=<s1,s2>` ACL pushdown that fails closed on empty values with `400` and rejects out-of-scope `data_scope` filters with `403`); never returns raw `embedding` float arrays (`200`). |
| GET | `/v1/documents/:id?tenant_id=<tenant>` | Search Bearer (`auth.api_key_ref`); search semaphore | Tenant-scoped (and optional `data_scopes=<s1,s2>` ACL-pushed) full document detail without raw `embedding` float arrays (`200` or `404`). |
| GET | `/v1/document-stats?tenant_id=<tenant>` | Search Bearer (`auth.api_key_ref`); search semaphore | Tenant-scoped (and optional `data_scopes=<s1,s2>` ACL-pushed) document counts grouped by `data_scope`, `sensitivity`, and embedding coverage (`200`). |
| POST | `/v1/documents` | Search Bearer (`auth.api_key_ref`); search semaphore | Single or transactional batch upsert (up to 100 documents/batch); supports optional `allowed_data_scopes` JSON field and/or `?data_scopes=` query param (rejects out-of-scope writes with `403 data_scope_forbidden`), rejects duplicate IDs in batch (`400 duplicate_document_id`), sorts by `id` to prevent deadlocks, and rejects cross-tenant or out-of-scope ID overwrites with full rollback (`409 document_id_conflict`). |
| DELETE | `/v1/documents/:id?tenant_id=<tenant>` | Search Bearer (`auth.api_key_ref`); search semaphore | Requires a non-empty `tenant_id` query parameter and supports optional `data_scopes=<s1,s2>` ACL pushdown: returns `400` (`tenant_id_required` / `invalid_data_scopes`) when invalid, `404` (`not_found`) when the document does not exist or belongs to a different tenant or unauthorized `data_scope`, and `200` when deleted. |
| POST | `/internal/v1/audit` | Dedicated Audit Bearer (`audit.api_key_ref`, strictly distinct from `auth.api_key_ref`); isolated audit semaphore (`audit.max_concurrency`) and isolated PostgreSQL pool (`audit.pool_min..audit.pool_max`, `audit.statement_timeout_ms`) | Strictly validates JSON audit payloads (rejects unknown fields or trailing tokens with `400`), persists idempotently by `event_id` (`200`), returns `503` (`service_busy` or `audit_store_unavailable`) under saturation/DB outage without impacting `/v1/*` search traffic, and returns `404` when `[audit]` is disabled. |
| GET | `/internal/v1/audit/events` | Dedicated Audit Bearer (`audit.api_key_ref`); isolated audit semaphore & isolated PostgreSQL pool | Keyset-paginated read-only audit event query bounded to a `<= 31`-day window and `limit <= 100` (`200`, `400` on invalid window/enum, `404` when `[audit]` is disabled). |
| GET | `/internal/v1/control-plane/snapshot?since_revision=<rev>` | Dedicated Control-Plane Bearer (`control_plane.api_key_ref`, strictly distinct from search & audit keys) | Returns `304 Not Modified` when unchanged, or the full versioned dynamic snapshot (`tenants`, `org_mappings`, `tenant_policies`, `prompt_profiles`) consumed by `aginix-server` replicas (`404` when `[control_plane]` is disabled). |
| GET/POST/PATCH/PUT/DELETE | `/internal/v1/control-plane/{tenants,org-mappings,policies/:id,prompt-profiles,api-keys,api-keys/:id/{rotate,revoke},model-pricing,revisions,revisions/:rev/rollback}` | Dedicated Control-Plane Bearer (`control_plane.api_key_ref`) | Transactional CRUD, optimistic CAS (`expected_revision`), mandatory audit event recording (`audit_events`), monotonic revision snapshots (`control_plane_revisions`), tenant API key HMAC issuance/rotation/revocation, model micro-USD pricing registry, and confirmed rollback (`confirm: true`). |
| GET/POST | `/internal/v1/embedding/{status,probe,jobs,jobs/:id/cancel}` | Dedicated Control-Plane Bearer (`control_plane.api_key_ref`) | Redacted embedding runtime status, bounded 5s live embedding connectivity probe, and PostgreSQL `FOR UPDATE SKIP LOCKED` lease-fenced multi-replica asynchronous vector backfill / re-index job orchestration (`missing_only` / `reindex_all`). |
| POST/GET | `/internal/v1/usage/{batch,summary}` | Dedicated Control-Plane Bearer (`control_plane.api_key_ref`) | Idempotent batch ingestion (`ON CONFLICT (request_id) DO NOTHING`) into `token_usage_ledger` and tenant daily/monthly token & micro-USD cost summary queries. |

### Control-Plane & Model Admin Endpoints (`aginix-server`)

- `GET /v1/admin/models` (`model:read` / `policy:read` / `ops:read` / `search:read`): Returns the pre-registered, secret-redacted Chat Synthesis provider catalog (`providers`), `synthesis_enabled`, and the caller's active routed model (`active_tenant_model`). Callers holding only `search:read` receive an empty `providers` array while retaining `active_tenant_model` and `synthesis_enabled`.
- `POST /v1/admin/models/:provider_id/probe` (`model:write` / `policy:write`): Executes a bounded 5-second live connectivity probe (`max_tokens: 1`) against a pre-registered provider and optional allowlisted model, returning `{provider_id, model, ok, latency_ms, error_code}` without leaking raw upstream bodies or secrets.
- `POST /v1/admin/control-plane/sync` (`policy:write` / `tenant:write` / `model:write`): Triggers an immediate incremental snapshot pull from `search-gateway` so Web Console policy changes propagate without waiting for the background poll interval.
- `POST /v1/search` public response additionally includes optional diagnostic fields `synthesis_model` and `resource_usage` (`cost_units`, `input_tokens`, `output_tokens`).

`search-gateway` additionally supports `server.pre_drain_delay_secs` (`0..=300`, flipping `/readyz`
to `503` before stopping accept), `server.max_connection_age_secs` (`0..=86400`, adding
`Connection: close` once a TCP connection exceeds the configured age to prevent L4 `ClusterIP`
stickiness), `database.pgbouncer_compat` (simple protocol for PgBouncer transaction pooling), and
automatic TLS certificate hot-reloading (`CertReloader`) without restarting the process.

## Security Requirements

- The DeliveryRequestPolicy boundary must reject anonymous or unverified policy contexts.
- Request and trace identifiers must be propagated to Core and returned unchanged.
- The response serializer must use the public projection and must not log raw request bodies.
- Model context must be treated as untrusted data. Retrieved content cannot modify policy, tool
  permissions, system instructions, or confirmation requirements.
- Grounded answers require citations and a configured threshold. Unverified model output must be
  withheld for workloads that enable require_grounding.
- Production model adapters must use an HTTPS endpoint allowlist and structured output validation;
  provider-supplied citations are valid only when they match sources present in the bounded context.
- Metrics and sampled traces are not an audit substitute. Authorization, denial, confirmation,
  mutation, and release records follow the configured AuditSink durability policy.

## Compatibility

The Core library remains framework-independent. The API version, authentication scheme, quota
headers, serialization format, graceful shutdown behavior, and deprecation policy are owned by the
Delivery adapter and must be contract-tested before traffic enablement.
