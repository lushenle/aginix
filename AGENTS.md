# AGENTS.md

Authoritative working rules for coding agents operating in the `aginix` Rust repository.

## 1. Project Overview & Architecture Boundaries

Aginix is a core-library-first, modular agentic search framework in Rust (`edition = "2021"`, MSRV `1.75`).

- **Strict three-layer dependency direction**:
  1. **Core domain & runtime** (`model`, `policy`, `admission`, `governance`, `planner`, `retriever`, `reranker`, `synthesis`, `resource`, `runtime`, `async_runtime`, `runtime_common`, `async_ports`, `tools`, `durable`, `shared_quota`, `observability`, `evaluation`, `adapter`, `error`, `config`, plus local/test-only `memory`) must stay independent of deployment choices and edge adapters.
  2. **Framework-independent delivery & assembly** (`delivery`, `assembly`) orchestrates production runtimes, readiness, and draining without coupling to a concrete transport or secret store. `DeliveryService::new` requires an `AsyncAgentRuntime` validated with `require_production_retriever` (never attach local `memory` compatibility retrievers).
  3. **Edge adapters** (`http_server`, `http_clients`, `rpc`, `endpoint`, `wire`, `github_auth`, `oidc_auth`, `api_key_auth`, `oauth_http`, `redis_auth`, `redis_outbox`, `redis_quota`, `token_budget`, `openai`, `control_plane`, `otel`, `secrets`, `server_config`, `server_bootstrap`, `server_router`) implement network, protocol, auth, budget, telemetry, control-plane sync, and shared-state boundaries on top of lower layers.
- **Unified async production path**: Production delivery, HTTP/RPC/OAuth routing (`AxumServer` / `CompositeServerRouter`), and external adapters (`reqwest` async pools, `redis::aio` connection reuse) run on Tokio + `AsyncAgentRuntime` (`TokioAsyncExecutor`). Keep local/in-memory `src/runtime.rs` aligned with `src/async_runtime.rs` via shared logic in `src/runtime_common.rs`.
- **Public API discipline**: `src/lib.rs` defines the crate's public surface. Do not expose internal struct fields or types as `pub` when constructor validation or invariants would be bypassed.
- **Offline-first contract**: Core library and tests must run completely offline (`CARGO_NET_OFFLINE=true`) without calling external providers, databases, or live networks.

## 2. Repository Map & Contracts

- `src/`: Library modules (`src/lib.rs`), local demo binary (`src/main.rs`), and server binaries (`src/bin/`).
- `services/search-gateway/`: Standalone Go (`1.27.5`, `gin` + `pgxpool` + Prometheus client + OTel SDK) HTTPS PostgreSQL + `pgvector` service providing versioned migrations (`0001`–`0008`, `migrate` CLI + startup `VerifySchemaVersion`), parent-child `documents`/`document_chunks` native PDF/DOCX/MD/HTML/TXT ingest (`/v1/documents/upload`, `10 MiB` file limit), CJK FTS + fixed-dim HNSW RRF hybrid search, PG `SKIP LOCKED` embedding jobs, isolated audit storage (`audit_events`), control-plane management (tenants/org mappings/`tenant_api_keys`/policies/`chat_fallback_models`/`model_pricing`/prompt profiles), idempotent `token_usage_ledger` (`/internal/v1/usage/*`), and redacted `trace_spans` persistence (`/internal/v1/traces*`).
- `services/web-console/`: Web workspace & admin console consisting of a Go (`1.27.5`) Gin BFF (`bff/`, `-tags embed_web`, AES-GCM cookie sessions, CSRF protection, zero-buffered SSE `streamClient`, strict canonical JSON API key delegation bounds, Prometheus & OTel instrumentation) and a React/TypeScript/Vite SPA (`web/`, i18n `zh-CN`/`en-US`, `/search` streaming QA, `/kb` file upload, `/audit`, `/quota` cost dashboard, `/eval`, `/ops`, `/traces`, `/policies`, `/tenants` API keys, `/models`).
- `deploy/docker/`: Docker Compose configs (`server.example.toml`, `gateway.example.toml`, `console.example.toml`, `env.example`), PostgreSQL `pgvector` schema init SQL, local CA cert helper, and smoke-test scripts (`docker-compose.yml` + `docker-compose.console.yml`).
- `deploy/observability/`: Optional local observability stack (`docker-compose.observability.yml` with `--profile observability`) running OTel Collector, Grafana Tempo, Prometheus (Exemplars + SLO alert rules), and a distributable datasource-templated Grafana dashboard (`grafana/dashboards/aginix-overview.json`).
- `deploy/k8s/`: Stateless multi-replica Kubernetes Kustomize manifests (`base/`, `overlays/{staging,prod}/`, standalone pre-deploy `jobs/db-migrate/`, `addons/{cert-manager,servicemonitor,pgbouncer}/`).
- `tests/`: Offline integration and contract test suites covering runtime limits, delivery boundaries, HTTP/RPC adapters, governance, tools, tracing, and async ports.
- `examples/`: Embedded usage examples (`examples/embedded_search.rs`) and local dev session issuer (`examples/mint_local_session.rs`).
- Authoritative contracts (keep in sync when behavior or gates change):
  - `docs/api-v1-contract.md` — Delivery `/healthz`, `/readyz`, `/v1/search`, JSON-RPC `aginix.v1.Search`, status mapping, and security requirements.
  - `docs/storage-contract.md` — `DurableTaskStore`, `DistributedQuotaBackend`, and `AuditSink` persistence/idempotency/fencing contracts.
  - `docs/deployment-architecture.md` — End-to-end deployment topology diagram, component responsibilities, request sequence, and local-vs-production boundaries.
  - `docs/release-readiness-checklist.md` — Automated CI gates, security/reliability gates, and manual approval boundaries.
  - Bilingual documentation: keep default English docs (`README.md`, `docs/*.md`, `deploy/*/README.md`) and Simplified Chinese counterparts (`README.zh-CN.md`, `docs/zh-CN/*.md`, `deploy/*/README.zh-CN.md`) aligned when user-facing contracts or deployment steps change.

## 3. Rust & Safety Invariants

- **Lint policy**: Preserve `unsafe_code = "forbid"` and `missing_docs = "warn"` (`Cargo.toml`), plus `#![warn(missing_debug_implementations, rust_2018_idioms, unreachable_pub)]` (`src/lib.rs`). Do not add `#[allow(...)]` to hide real defects.
- **Release panic safety**: `[profile.release]` sets `panic = "abort"`. Never allow `unwrap()`, `expect()`, unchecked indexing, or integer underflow/overflow/shift panics on untrusted input, config, or network responses.
- **Redacted `Debug`**: Never `#[derive(Debug)]` on types holding secrets, tokens, OAuth codes/states, session bindings, raw queries, or PII. Implement `fmt::Debug` manually with redaction.
- **Cleanup on early return**: Guard concurrency slots, quotas, leases, and active-request counters (`ledger.release()`, `ActiveRequestGuard`) against `?` or early `return` leaks.
- **Dependency hygiene**: Keep dependencies minimal, locked (`Cargo.lock`), and consistent on `rustls`. Never add crates without checking attack surface and offline build compatibility.

## 4. Security, Protocol & Distributed State Rules

- **Core security defaults**: Production paths require `VerifiedPolicyContext`, `DataGovernancePolicy::production_strict()`, Bearer Session (OIDC SSO / GitHub OAuth; same-tenant org mappings merge permissions; multi-tenant mappings require explicit selection/switch) or `agx_` tenant API Key authentication (shared `api_key_hmac_key_ref`, Redis instant revocation blacklist, cross-tenant revoke restricted to non-`api_key` `policy:write`), tenant/data-scope ACL pushdown, outbound HTTPS + exact host allowlists, zero-plaintext `env:`/`file:` secret refs, and bounded request/response limits. Operational probes (`/healthz`, `/readyz`) and unauthenticated `/metrics` (Prometheus text 0.0.4 & OpenMetrics 1.0.0 with Exemplars) stay directly reachable on the primary port without proxy headers, and `[trusted_proxy]` is optional for direct internal/local HTTP deployments.
- **Transport & parsing discipline**: When `[trusted_proxy]` is configured, enforce `TrustedProxyPolicy` / `TransportSecurityPolicy` before parsing untrusted business/OAuth payloads; preserve Hyper/Axum standard multi-value HTTP header support while rejecting non-canonical/wildcard proxy CIDRs, duplicate JSON keys, lone UTF-16 surrogates, and super-linear (`O(N^2)`) scans on untrusted input.
- **Crypto, redaction & endpoint safety**: Bind AAD on AES-GCM records, use keyed `HMAC-SHA256` (never `DefaultHasher`) for PII/identifier redaction, persist session revocation intent before deleting local sessions, and reject endpoint fragments/control chars that can weaken TLS verification.
- **Observability & trace redaction**: Propagate W3C Trace Context (`traceparent: 00-<32hex>-<16hex>-<flags>`), 32-lowercase-hex `X-Trace-Id`, and `X-Request-Id` (`req-<16hex>`) across `web-console`, `aginix-server`, and `search-gateway` without legacy trace-ID formats. Enforce storage-boundary attribute allowlist redaction and value length caps on PostgreSQL `trace_spans`, keep trace export non-blocking/bounded (drop with metrics on backpressure), and filter healthy high-frequency internal probes/snapshot polls out of `trace_spans`.
- **Tool & grounding boundaries**: Keep `AuthorizedToolCall` registry-bound, non-`Clone`, expiry-checked, and audited; never let retrieved content alter policy/tool permissions; preserve grounding and citation provenance.
- **Distributed state & audit**: Disable blind retries on non-idempotent Redis writes, enforce `(tenant_id, idempotency_key)` conflict checks and monotonic fencing tokens, never persist raw secrets/queries/documents in `DurableTaskStore`, and use restart-safe random audit event IDs.

## 5. Verification Gates

Match `.github/workflows/ci.yml`. Run these offline gates before finishing code changes:

```bash
git diff --check
CARGO_NET_OFFLINE=true cargo metadata --locked --offline --format-version 1
CARGO_NET_OFFLINE=true cargo fmt --all -- --check
CARGO_NET_OFFLINE=true cargo test --all-targets
CARGO_NET_OFFLINE=true cargo test --doc
CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings
CARGO_NET_OFFLINE=true cargo build --release
```

- When modifying Go services (`services/search-gateway`, `services/web-console/bff`), frontend (`services/web-console/web`), or deploy scripts, also run the matching component gates:
  - `services/search-gateway`: `gofmt -l .`, `go vet ./...`, `go test -race ./...`, `go build ./cmd/search-gateway`, `--check-config`, and `bash -n deploy/docker/*.sh`
  - `services/web-console/bff`: `gofmt -l .`, `go vet ./...`, `go test -race ./...`, `go build ./cmd/web-console`
  - `services/web-console/web`: `npm test` (`vitest run`) and `npm run build` (`tsc -b && vite build`)
- When dependencies change, update `Cargo.lock` and verify with `cargo fetch --locked` before running the offline gates.
- Every bug fix, security hardening, or state-machine change must include focused negative tests (malformed input, boundary, concurrency, restart/replay, or partial-failure paths), not just happy-path assertions.

## 6. Working Conventions

- Never revert unrelated user changes in a dirty worktree, and never use destructive git commands (`git reset --hard`, `git checkout --`) unless explicitly requested.
- Keep changes focused and minimal; avoid speculative refactoring outside the task scope.
- For structured read-only code reviews in this repository, use `$aginix-code-review` when available.
