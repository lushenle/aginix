# Aginix Deployment Architecture & Component Guide

**English** | [简体中文](zh-CN/deployment-architecture.md)

This document describes the end-to-end Aginix deployment topology for local Docker Compose and multi-replica Kubernetes production clusters, including component boundaries, request flow, configuration/secret layering, and failure degradation.

## 1. End-to-End Deployment Topology

```mermaid
flowchart TB
    subgraph Clients["Clients & Operational Entry"]
        Browser["Browser Users<br/>Web Console · OIDC / GitHub SSO"]
        Caller["Applications & SDKs<br/>v2 Session / agx_ API Key<br/>POST /v1/search · /v1/search/stream · /v1/documents* · /rpc"]
        Ops["K8s / LB Probes & Prometheus<br/>GET /healthz · /readyz · /metrics"]
    end

    Proxy["Edge Reverse Proxy / Ingress (Required in Prod, Optional Locally)<br/>Public HTTPS TLS · SSE Zero-Buffering · 12m Upload Route · Block Public /metrics"]

    subgraph ComposeNet["Core Service Stack (Docker Compose / Private VPC)"]
        Console["web-console (Go BFF + React SPA · :8090)<br/>AES-GCM Cookie · CSRF · Zero-Buffered SSE Proxy<br/>Search · KB Upload · API Keys · Cost/Quota · Control Plane · Traces"]

        subgraph AginixBox["aginix-server (Rust · Tokio + Axum · :8080)"]
            Router["CompositeServerRouter<br/>REST / SSE / RPC · /v1/documents* Tenant Proxy<br/>OIDC SSO · GitHub OAuth · Access Logs · Bounded Concurrency & Body"]
            Delivery["DeliveryService<br/>Multi-Source Bearer Auth (Session + agx_) · Quota Leases<br/>Real-Time Token Budget · Async Usage Flush · Graceful Draining"]
            Runtime["AsyncAgentRuntime<br/>Multi-Step Planning · Parallel Retrieval · Fail-Safe Reranker<br/>Governance Projection · Grounding / InlineCitationGuard · Model Fallback"]
        end

        Redis[("Redis 7 (:6379 · Standalone / Sentinel / Cluster)<br/>Lua Quota · OAuth/OIDC State · Encrypted v2 Session<br/>API Key Revocation Blacklist · Token Budget · Revoke Outbox")]

        subgraph GatewayBox["search-gateway (Go · Gin + pgxpool · :8443 HTTPS)"]
            GWAPI["HTTPS API (TLS 1.2+ · Isolated Semaphores)<br/>searchSem Retrieval · ingestSem File Parsing & Chunking<br/>Control Plane CRUD · Audit / Usage Ledger / Trace Persistence"]
            GWSQL["Engine & Job Scheduler<br/>CJK FTS + Fixed-Dim HNSW RRF Fusion (SQL ACL Pushdown)<br/>Embedded migrate CLI · SKIP LOCKED Embedding Worker"]
        end

        PG[("PostgreSQL 16 + pgvector (:5432)<br/>schema_migrations · documents / document_chunks (GIN + HNSW)<br/>Control Plane & tenant_api_keys · token_usage_ledger · audit_events · trace_spans")]
    end

    subgraph External["Optional External Upstreams (Strict HTTPS + Exact Host Allowlist)"]
        LLM["Chat LLM Pool (Primary + Fallback)<br/>POST /v1/chat/completions (sync / stream)"]
        Rerank["Cross-Encoder Reranker<br/>POST /v1/rerank (Fail-Safe)"]
        Embed["Embedding API<br/>POST /v1/embeddings (Degrades to FTS)"]
        IdP["Standard OIDC IdP / GitHub OAuth"]
        Obs["Observability Stack (Optional)<br/>OTel Collector · Tempo · Prometheus · Grafana"]
    end

    Browser -->|"HTTPS"| Proxy
    Caller -->|"HTTPS (Prod) or Direct HTTP (Local)"| Proxy
    Proxy -->|"Console / BFF Routes"| Console
    Proxy -->|"HTTP + TrustedProxy CIDR Check"| Router
    Ops -->|"Internal Direct HTTP (Bypasses Proxy Check)"| Router
    Ops -->|"Internal Direct HTTPS"| GWAPI

    Console -->|"SSE / REST / Auth"| Router
    Console -->|"HTTPS + Bearer Key (Control Plane / KB / Audit / Usage)"| GWAPI
    Router --> Delivery --> Runtime
    Router -->|"OIDC/OAuth State · Instant Revoke"| Redis
    Delivery -->|"Lua Quota / Token Budget / Session / Blacklist"| Redis
    Router -->|"HTTPS Proxy /v1/documents* · Control-Plane Sync"| GWAPI
    Runtime -->|"HTTPS POST /v1/query"| GWAPI
    Delivery -.->|"Async Audit / Usage Batches / Traces"| GWAPI
    GWAPI --> GWSQL -->|"pgxpool Parameterized SQL"| PG

    Runtime -.->|"Sync / Stream Synthesis + Fallback"| LLM
    Runtime -.->|"Optional Rerank"| Rerank
    GWSQL -.->|"Optional Query / Chunk Embeddings"| Embed
    Router -.->|"SSO Token Exchange / JWKS Verify"| IdP
    Console -.->|"OTLP / Metrics"| Obs
    AginixBox -.->|"OTLP / Metrics"| Obs
    GatewayBox -.->|"OTLP / Metrics"| Obs
```

## 2. Component Responsibilities

| Component | Stack & Port | Role | Core Capabilities | Config & Secret Sources |
| --- | --- | --- | --- | --- |
| **Reverse Proxy / Ingress** | Nginx / Envoy / Cloud LB | Public TLS & edge boundary | Terminates public HTTPS/mTLS, blocks external `/metrics`, disables `proxy-buffering` on SSE routes, allows `12m` KB multipart uploads, injects single-hop `X-Forwarded-*` | Infrastructure-owned; matched by `aginix-server` `[trusted_proxy]` CIDR & exact authority allowlist |
| **`aginix-server`** | Rust (Tokio + Axum 0.7 + Reqwest + async Redis), `:8080` | **Search orchestration, governance & delivery server** (stateless, zero PVC) | Serves `/v1/search`, `/v1/search/stream` (SSE + `InlineCitationGuard`), `/v1/documents*` tenant proxy, `/rpc`, OIDC/GitHub auth, and direct `/healthz`/`/readyz`/`/metrics`; enforces v2 Session + `agx_` API key auth, optional fail-safe `[reranker]`, per-tenant `chat_fallback_models`, synthesis-only real-time token budgets, Redis revoke outbox, and remote HTTPS audit | Local: `deploy/docker/server.toml`; K8s: `configmap-server.yaml` + `/run/secrets/*` (`env:`/`file:` only) |
| **`web-console`** | Go 1.27.5 Gin BFF (embedded React/TS/Vite SPA), `:8090` | **Search workspace & multi-tenant admin console** (stateless, read-only rootfs) | Same-domain OIDC/GitHub login with AES-GCM cookies & CSRF protection; no-timeout `streamClient` SSE proxy; server-enforced tenant isolation; covers `/search`, `/kb` (`10 MiB` native PDF/DOCX/MD/HTML/TXT upload), `/audit`, `/quota` (token/USD cost dashboard), `/ops`, `/traces`, `/eval`, `/policies`, `/tenants` (strict canonical JSON API key delegation), and `/models` (`zh-CN`/`en-US` i18n) | Local: `deploy/docker/console.toml`; K8s: `configmap-web-console.yaml` + `/run/secrets/*` |
| **`search-gateway`** | Go 1.27.5 (Gin + `pgxpool` + TLS 1.2+), `:8443` HTTPS | **Storage adapter, migration, retrieval, ingest & control-plane gateway** | Embedded versioned migrations (`migrate` CLI + startup `VerifySchemaVersion`); dual-path CJK FTS + fixed-dim `vector(N)` HNSW + RRF (SQL ACL pushdown); isolated `ingestSem` safe document parsing & chunking; `SKIP LOCKED` durable embedding worker; control-plane CRUD, isolated audit pool, token usage ledger, redacted trace storage, `CertReloader` TLS hot reload, and `pgbouncer_compat` | Local: `deploy/docker/gateway.toml`; K8s: `configmap-gateway.yaml` + `/run/secrets/*` |
| **`postgres`** | PostgreSQL 16 + `pgvector`, `:5432` | **Hybrid search, control-plane, usage ledger, audit & trace store** | Persists `schema_migrations`, parent-child `documents`/`document_chunks` (GIN + HNSW), `tenants`/`org_tenant_mappings`/`tenant_api_keys`/`tenant_policies`/`model_pricing`/`embedding_jobs`, `token_usage_ledger`, `audit_events`, and `trace_spans` (`DurableTaskStore` remains a vendor-neutral core contract) | Managed by `search-gateway migrate` (embedded migrations); local dev seeded via `deploy/docker/postgres/init.sql` |
| **`redis`** | Redis 7 (Standalone / Sentinel / Cluster), `:6379` | **Distributed quota, encrypted sessions, budgets & revocation state** | Atomic Lua rate/concurrency leases, OAuth/`{prefix:oidc_state}` replay protection, encrypted v2 sessions, `{prefix:apikey:revoked}` instant blacklist, `{prefix:tbudget:<tenant>}` real-time token budgets, and `{prefix:revoke}` distributed outbox; fail-closed in `/readyz` | Password via `env:`/`file:`; topology in `server.toml` `[redis]` |
| **Optional Upstreams & Observability** | Chat LLM / Reranker / Embedding / OIDC·GitHub / OTel+Tempo+Prom+Grafana | **Synthesis, reranking, embeddings, SSO & telemetry** | Strict HTTPS + exact host allowlists: sync/SSE LLM with fallback chains; fail-safe Reranker & Embedding fallback to RRF/FTS; optional OTLP tracing, OpenMetrics Exemplars, SLO alerts, and portable Grafana dashboard | Configured in `server.toml`, `gateway.toml`, `deploy/observability/`, and Secrets |

## 3. Core Request Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Client as Caller / Web Console
    participant Aginix as aginix-server (:8080)
    participant Redis as Redis (:6379)
    participant GW as search-gateway (:8443 HTTPS)
    participant PG as PostgreSQL + pgvector (:5432)
    participant Rerank as Reranker (Optional)
    participant LLM as Chat LLM Pool (Optional)

    Client->>Aginix: POST /v1/search or /v1/search/stream (Bearer Session / agx_ Key)
    Aginix->>Aginix: 1. Optional TrustedProxy check -> bounded body read & W3C traceparent binding
    Aginix->>Redis: 2. Verify v2 Session or agx_ HMAC + check {prefix:apikey:revoked} -> VerifiedPolicyContext
    Aginix->>Redis: 3. Token budget pre-check (80% warn / 100% degrade or 429) + EVAL QuotaLease
    Aginix->>GW: 4. HTTPS POST /v1/query (push down tenant_id + data_scopes)
    GW->>PG: 5. Dual-path Top-K CJK FTS + HNSW vector search & RRF fusion (parent dedup)
    PG-->>GW: 6. Return matched chunks & parent metadata
    GW-->>Aginix: 7. Return RetrievalPage JSON (chunk_id / heading_path / provenance)
    opt [reranker] enabled (Fail-Safe)
        Aginix->>Rerank: 8. HTTPS POST /v1/rerank (falls back to RRF on timeout/fault)
        Rerank-->>Aginix: 9. Return reranked scores
    end
    Aginix->>Aginix: 10. DataGovernancePolicy redaction projection (stream emits SSE meta + hits first)
    opt Synthesis enabled & not budget_degraded & answer_mode != false
        Aginix->>LLM: 11. HTTPS POST /v1/chat/completions (ordered per-tenant fallback chain)
        LLM-->>Aginix: 12. Sync JSON verify or streamed delta + InlineCitationGuard (grounding_rejected on failure)
        Aginix->>Redis: 13. Atomic Lua synthesis token/cost reconciliation (async batch to /internal/v1/usage/batch)
    end
    Aginix->>Redis: 14. Deterministic QuotaLease::release() (disconnect cancels upstream & releases)
    Aginix-->>Client: 15. Return PublicSearchResponse or SSE done (with request_id / trace_id)
```

## 4. Configuration & Secret Layering

Local runtime configuration is split across four gitignored files initialized from tracked `*.example.*` templates:

- `deploy/docker/server.toml` (from `server.example.toml`): `aginix-server` listener, policies, Redis topology, search backend, control-plane sync, OAuth/OIDC, optional Chat LLM/Reranker, and `[observability]`.
- `deploy/docker/gateway.toml` (from `gateway.example.toml`): `search-gateway` listener, concurrency/timeouts, PostgreSQL pools, `statement_timeout`, control plane, `[vector]`/`[ingest]`, optional `[embedding]`, and `[observability]`.
- `deploy/docker/console.toml` (from `console.example.toml`): `web-console` BFF upstream URLs, cookie/origin security, Prometheus URL, and `[observability]`.
- `deploy/docker/.env` (from `env.example`): secrets and optional build mirrors (`CARGO_MIRROR`/`GOPROXY`/`APT_MIRROR`), referenced from TOML via `env:<VAR>` (or `file:/run/secrets/...` in Kubernetes).

## 5. Multi-Replica Kubernetes Topology (`deploy/k8s/`)

`deploy/k8s/` provides native Kubernetes Kustomize manifests with zero third-party CRDs and zero PVCs:

- `deploy/k8s/base/`: `Namespace`, `ConfigMap` (`server.toml` / `gateway.toml` / `console.toml`), stateless `Deployment`s (non-root UID `10001`, read-only rootfs, multi-AZ `topologySpreadConstraints`), `Service`s, four-part shared-domain `Ingress` (`aginix-search-stream` with `proxy-buffering: "off"` and `180s` read timeout; `web-console-kb-upload` with `12m` multipart envelope for `10 MiB` files; public `/metrics` blocked), `HPA`, `PDB`, and zero-trust `NetworkPolicy`.
- `deploy/k8s/jobs/db-migrate/`: standalone pre-deploy database migration `Job` (`job-db-migrate.yaml`, direct PostgreSQL `pgbouncer_compat = false`), decoupled from `base/` and `overlays/` so repeated `kubectl apply -k` never collides with immutable `Job` specs.
- `deploy/k8s/overlays/staging/` & `deploy/k8s/overlays/prod/`: environment-specific replica counts, domains, resource limits, PDBs, and DB-connection-bounded HPA limits (Prod starts at 3 replicas, `PDB minAvailable: 2`, `HPA maxReplicas: 10`).
- `deploy/k8s/addons/`: optional `cert-manager/`, `servicemonitor/`, and end-to-end TLS `pgbouncer/` transaction pooling.

```mermaid
flowchart TB
    Client["Public Callers / Browsers"] -->|"HTTPS"| Ingress["Four-Part Shared-Domain Ingress<br/>Public TLS · SSE proxy-buffering=off · 12m Upload · Block /metrics"]
    Prom["Prometheus / ServiceMonitor"] -.->|"Internal /metrics"| SvcConsole
    Prom -.->|"Internal /metrics"| SvcAginix
    Prom -.->|"Internal HTTPS /metrics"| SvcGW

    Ingress -->|"Console / BFF / SSO"| SvcConsole["Service: web-console (:8090)"]
    Ingress -->|"/v1/* · /rpc · /auth/*"| SvcAginix["Service: aginix-server (:8080)"]

    subgraph ConsolePods["Deployment: web-console (Stateless Multi-Replica · HPA + PDB)"]
        C1["web-console Pod 1..K<br/>Read-Only Rootfs · Cookie AES Key<br/>Zero-Buffered SSE streamClient"]
    end

    subgraph AginixPods["Deployment: aginix-server (Stateless Multi-Replica · Zero PVC · HPA + PDB)"]
        A1["aginix-server Pod 1..N<br/>Shared Symmetric Secrets incl. api_key_hmac.key (/run/secrets/)<br/>pre_drain=5s · http1_only=true · pool_idle=30s<br/>Token Budget Flusher · GitHubRevokeWorker"]
    end

    SvcConsole --> C1
    C1 -->|"REST / SSE"| SvcAginix
    C1 -->|"HTTPS Control Plane / KB / Audit / Usage"| SvcGW
    SvcAginix --> A1
    A1 -->|"TLS rediss:// (Quota · Session · OIDC · Revocation · Budget · Outbox)"| RedisHA[("Redis Sentinel / Cluster (TLS)")]
    A1 -->|"HTTPS + Internal CA<br/>/v1/query · /v1/documents* · /internal/v1/*"| SvcGW["Service: search-gateway (:8443 L4 ClusterIP)"]
    A1 -.->|"HTTPS Allowlist"| ExtLLM["External LLM / Reranker / OIDC IdP"]

    subgraph GWPods["Deployment: search-gateway (Stateless Multi-Replica · HPA + PDB)"]
        G1["search-gateway Pod 1..M<br/>CertReloader TLS · max_conn_age=60s · VerifySchemaVersion<br/>Isolated searchSem / ingestSem / auditPool · SKIP LOCKED Worker"]
    end

    MigrateJob["Standalone Pre-Deploy Job (deploy/k8s/jobs/db-migrate)<br/>search-gateway migrate · pgbouncer_compat=false"] -->|"Direct DDL + Advisory Lock"| PGHA
    SvcGW --> G1
    G1 -->|"TLS (Direct or addons/pgbouncer)"| PgBouncer["Optional PgBouncer (pool_mode=transaction)"]
    PgBouncer --> PGHA[("HA PostgreSQL 16 + pgvector<br/>schema_migrations · documents/chunks (HNSW)<br/>control-plane · usage_ledger · audit · traces")]
```

Key multi-replica operational invariants:

- **Stateless, zero PVC**: `aginix-server` uses `[github_oauth.revoke_outbox] backend = "redis"` and `[audit.http]`, creating no local `.lock` files; all containers run non-root with read-only root filesystems.
- **Shared symmetric secrets & key isolation**: replicas mount distinct 32-byte keys under `/run/secrets/` (4 OAuth State/Session HMAC/AES keys, `audit_redaction_hmac.key`, shared `aginix_api_key_hmac.key`, and `web_console_cookie_aes.key`); `aginix_search_api_key`, `aginix_audit_api_key`, and `aginix_control_plane_api_key` must be strictly distinct.
- **Migrate before rollout**: run `kubectl apply -k deploy/k8s/jobs/db-migrate` (deleting any prior completed Job first) directly against PostgreSQL (`pgbouncer_compat = false`) before rolling out `search-gateway` and `aginix-server`.
- **Zero-downtime TLS rotation & L4 rebalancing**: `CertReloader` reloads updated TLS certificates without Pod restarts; `http1_only = true` + `pool_idle_timeout_secs = 30` on `aginix-server` paired with `max_connection_age_secs = 60` on `search-gateway` prevent L4 `ClusterIP` stickiness.
- **Graceful pre-drain budgets**: `aginix-server` (`5s + 30s + 5s = 40s < 45s`) and `search-gateway` (`5s + 20s = 25s < 35s`) flip `/readyz` to `503` immediately on `SIGTERM` before draining in-flight work.
- **Database connection budget**: each `search-gateway` replica uses at most `database.pool_max + audit.pool_max` connections (default `16 + 4 = 20`); enable `addons/pgbouncer` (`pgbouncer_compat = true`) when scaling beyond PostgreSQL `max_connections`.

## 6. Local Docker Compose vs. Kubernetes Production

| Dimension | Local Docker Compose | Multi-Replica Kubernetes (`deploy/k8s/`) |
| --- | --- | --- |
| **Public Entry & Proxy** | `[trusted_proxy]` omitted; direct HTTP on `127.0.0.1:8080` (or local Nginx `:8444`) | Ingress / Envoy terminates public HTTPS, overwrites single-hop `X-Forwarded-*`, strips `Forwarded`, enforces `[trusted_proxy]` CIDR/authority allowlist, and blocks external `/metrics` |
| **Internal Service TLS** | `gen-certs.sh` local CA with strict `ca_cert_path` verification | Internal CA (`aginix-internal-ca` Secret + optional `addons/cert-manager`) with `CertReloader` hot reload |
| **Revoke Outbox & Audit** | Local volume `/var/lib/aginix` (file outbox + `[audit.file]`) or Redis + HTTP audit | Stateless zero PVC: Redis outbox (`backend = "redis"`) + `[audit.http]` to PostgreSQL `audit_events` |
| **Redis** | Single `redis:7-alpine` (`tls = false`) | Managed Redis Sentinel or Cluster (`tls = true`, `rediss://`) |
| **PostgreSQL** | Single `pgvector/pgvector:pg16` (`up.sh` runs `migrate` automatically) | Managed HA PostgreSQL + `pgvector` (pre-deploy `jobs/db-migrate` creates fixed-dim `vector(N)` HNSW indexes; optional `addons/pgbouncer` with `pgbouncer_compat = true`) |
| **Image Target** | `Dockerfile` `local-dev` stage (includes `mint_local_session` & `curl`) | `Dockerfile` `runtime` stage (non-root, read-only rootfs, pinned immutable tag/digest) |

> **Single-node crash recovery**: only local file outbox / `[audit.file]` modes create `/var/lib/aginix/*.lock` single-writer lock files. If a single-node container terminates abruptly (`SIGKILL`/OOM) leaving stale `.lock` files, verify no writer process is running and clean them up per [deploy/docker/README.md](../deploy/docker/README.md).
