# Aginix

**English** | [简体中文](README.zh-CN.md)

Aginix is a core-library-first, modular enterprise agentic search framework and service stack
written in Rust (`aginix-server`), Go (`search-gateway`, `web-console` BFF), and React/TypeScript
(`web-console` SPA). It separates query planning, hybrid retrieval, reranking, grounded synthesis,
governance, and edge delivery so applications can either embed the offline Rust core directly or
deploy the full multi-tenant stack on Docker Compose and Kubernetes.

> **Live Demo**: [https://aginix.shingaku.org](https://aginix.shingaku.org) (also reachable at [https://shingaku.org](https://shingaku.org) and [https://www.shingaku.org](https://www.shingaku.org))

## Architecture

Aginix enforces a strict three-layer Rust core (`Core Domain & Runtime` <- `Delivery & Assembly` <-
`Edge Adapters`) and deploys as a stateless three-service stack backed by PostgreSQL (`pgvector`)
and Redis:

### System Architecture

![Aginix System Architecture](docs/architecture/aginix-system-architecture.png)

### Service Topology & Request Flow

```mermaid
flowchart TB
    subgraph Clients["Clients & Operators"]
        Browser["Browser Users<br/>Web Console · OIDC / GitHub SSO"]
        API["External Apps & SDKs<br/>Bearer v2 Session / agx_ API Key"]
        Ops["K8s Probes & Prometheus<br/>/healthz · /readyz · /metrics"]
    end

    Edge["Ingress / Reverse Proxy<br/>Public TLS · SSE Zero-Buffering · Block Public /metrics"]

    subgraph Stack["Stateless Application Stack"]
        Console["web-console (Go BFF + React SPA · :8090)<br/>AES-GCM Cookie · CSRF · SSE Proxy<br/>Search · KB Upload · API Keys · Cost/Quota · Traces"]

        subgraph Server["aginix-server (Rust · Tokio + Axum · :8080)"]
            EdgeLayer["Edge Adapters<br/>REST / SSE / JSON-RPC · /v1/documents* Proxy<br/>OIDC SSO · GitHub OAuth · agx_ Auth · Token Budget"]
            DeliveryLayer["Delivery & Assembly<br/>VerifiedPolicyContext · Quota Lease · Draining"]
            CoreLayer["Core Runtime (Offline-First Library)<br/>Planner · Bounded Retrieval · Rerank · Governance<br/>Grounded Synthesis · InlineCitationGuard · Tools"]
        end

        Gateway["search-gateway (Go · Gin + pgxpool · :8443 HTTPS)<br/>Versioned Migrate CLI · Native PDF/DOCX/MD/HTML/TXT Ingest<br/>CJK FTS + HNSW Vector RRF · SKIP LOCKED Jobs<br/>Control Plane · Usage Ledger · Audit · Traces"]
    end

    subgraph Data["Shared State & Storage"]
        Redis[("Redis 7 (Standalone / Sentinel / Cluster)<br/>Lua Quota · v2 Session · OIDC State<br/>API Key Revocation · Token Budget · Revoke Outbox")]
        PG[("PostgreSQL 16 + pgvector<br/>schema_migrations · documents / document_chunks<br/>Control Plane · token_usage_ledger · audit_events · trace_spans")]
    end

    subgraph External["Optional External Upstreams (HTTPS + Exact Host Allowlist)"]
        LLM["Chat LLM Providers (Primary + Fallback)"]
        Rerank["Cross-Encoder Reranker (Fail-Safe)"]
        Embed["Embedding API (Fallback to FTS)"]
        IdP["OIDC IdP / GitHub OAuth"]
        Obs["Observability (Optional)<br/>OTel Collector · Tempo · Prometheus · Grafana"]
    end

    Browser --> Edge
    API --> Edge
    Edge --> Console
    Edge --> EdgeLayer
    Ops -.->|"Internal Direct"| EdgeLayer
    Ops -.->|"Internal Direct"| Gateway

    Console -->|"SSE / REST / Auth"| EdgeLayer
    Console -->|"Control Plane / KB / Audit / Usage"| Gateway
    EdgeLayer --> DeliveryLayer --> CoreLayer

    EdgeLayer --> Redis
    DeliveryLayer --> Redis
    CoreLayer -->|"HTTPS + CA"| Gateway
    EdgeLayer -->|"HTTPS + CA (Documents / Sync / Audit / Usage)"| Gateway
    Gateway --> PG

    CoreLayer -.-> LLM
    CoreLayer -.-> Rerank
    Gateway -.-> Embed
    EdgeLayer -.-> IdP
    Console -.->|"OTLP / Metrics"| Obs
    Server -.->|"OTLP / Metrics"| Obs
    Gateway -.->|"OTLP / Metrics"| Obs
```

## Key Capabilities

- **Core Runtime & Governance (`src/`)**: Sync (`AgentRuntime`) and Tokio-backed async
  (`AsyncAgentRuntime`) bounded search orchestration with replaceable `QueryPlanner`, `Retriever`,
  `Reranker`, and `AnswerSynthesizer` ports, strict `AdmissionPolicy`, `ResourceLedger`,
  `DataGovernancePolicy::production_strict()`, `VerifiedPolicyContext`, redacted `SearchTrace`,
  grounded citation verification, `ToolRegistry` write confirmation/idempotency, and offline
  Recall/MRR `Evaluator`.
- **Hybrid Retrieval & Built-In Document Ingest (`services/search-gateway/`)**: Embedded versioned
  PostgreSQL migrations (`0001`–`0004`, `search-gateway migrate` + startup `VerifySchemaVersion`),
  parent-child `documents`/`document_chunks` tables, native zero-sidecar PDF/DOCX/Markdown/HTML/TXT
  parsing & heading-aware chunking (`POST /v1/documents/upload`, `10 MiB` file limit, `422
  ocr_not_supported` for scanned PDFs), zero-extension mixed CJK/ASCII FTS + fixed-dimension
  `vector(N)` HNSW + RRF fusion with SQL-level tenant/data-scope ACL pushdown, and PostgreSQL
  `FOR UPDATE SKIP LOCKED` durable embedding jobs.
- **Enterprise Auth & Multi-Tenancy**: Standard OIDC SSO (`RS256`/`ES256`/`EdDSA`, PKCE + `nonce`,
  isolated `{prefix:oidc_state}` AAD) alongside GitHub OAuth compatibility, same-tenant permission
  merging, explicit cross-tenant selection/switch, tenant-scoped `agx_` API keys (HMAC-SHA256 hash
  storage + Redis instant revocation blacklist + strict BFF delegation bounds), and
  `aginix-server` `/v1/documents*` tenant-enforced proxy.
- **Streaming QA, Fallback & Cost Governance**: `POST /v1/search/stream` SSE (hits-first,
  `InlineCitationGuard` real-time citation filtering, terminal `grounding_rejected` retraction,
  disconnect cancellation), optional fail-safe HTTPS `[reranker]`, per-tenant ordered
  `chat_fallback_models` chains, and synthesis-only Redis Lua + PostgreSQL `token_usage_ledger`
  budgets (80% alert, 100% default `budget_degraded` retrieval fallback or optional `429`).
- **Web Console & Observability (`services/web-console/`, `deploy/observability/`)**: Go Gin BFF
  with embedded React/TypeScript/Vite SPA (`zh-CN`/`en-US`), AES-GCM cookie sessions, CSRF defense,
  zero-buffered SSE streaming, drag-and-drop KB upload, API key management, cost/quota dashboards,
  policy/fallback/pricing administration, W3C `traceparent` propagation, OpenMetrics 1.0.0 with
  Exemplars, built-in PostgreSQL `/traces`, and optional OTel Collector + Tempo + Prometheus +
  portable Grafana dashboard.

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `src/` | Rust core library (`src/lib.rs`), local demo (`src/main.rs`), and `aginix-server` (`src/bin/`) |
| `services/search-gateway/` | Go HTTPS PostgreSQL + `pgvector` retrieval, ingest, migration, control-plane, audit, usage, and trace gateway |
| `services/web-console/` | Go Gin BFF (`bff/`) + React/TypeScript/Vite SPA (`web/`) workspace and admin console |
| `deploy/docker/` | Local real-dependency Docker Compose stack, example configs, PostgreSQL init SQL, cert & smoke scripts |
| `deploy/k8s/` | Stateless multi-replica Kubernetes Kustomize manifests (`base/`, `overlays/{staging,prod}/`, `jobs/db-migrate/`, `addons/`) |
| `deploy/observability/` | Optional local OTel Collector, Tempo, Prometheus (Exemplars + SLO alerts), and Grafana template stack |
| `tests/`, `examples/` | Offline contract/integration test suites and embedded/local-dev examples |

## Quick Start

### 1. Offline Rust Core Verification & Demo

Core library builds and tests run completely offline without external providers or databases:

```bash
CARGO_NET_OFFLINE=true cargo fmt --all -- --check
CARGO_NET_OFFLINE=true cargo test --all-targets
CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings
cargo run -- "Rust retrieval"
cargo run --example embedded_search -- "rust"
```

### 2. Local Docker Compose Stack (Real PostgreSQL `pgvector` + Redis)

```bash
./deploy/docker/up.sh
./deploy/docker/smoke-test.sh
```

To launch the full stack with Web Console (`https://localhost:8444`) and Observability
(`http://127.0.0.1:3000/d/aginix-overview`), see [deploy/docker/README.md](deploy/docker/README.md)
and [deploy/observability/README.md](deploy/observability/README.md). For multi-replica Kubernetes
deployment, see [deploy/k8s/README.md](deploy/k8s/README.md).

## Embedding the Core Library

Applications can embed the Rust core directly without adopting `aginix-server`:

```rust,no_run
use aginix::{AgentRuntime, MemoryRetrieverBuilder, SearchRequest};

let runtime = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
    .admission_policy(aginix::AdmissionPolicy::default())
    .build()
    .expect("valid runtime");
let response = runtime.search(SearchRequest::new("rust retrieval"))?;
# Ok::<(), aginix::AginixError>(())
```

For production delivery boundaries, implement the `Async*` ports and validate your runtime with
`build_production` / `require_production_retriever`.
`DeliveryService::new` rejects runtimes not validated with `require_production_retriever`,
ensuring no local compatibility retriever can be attached to an externally served endpoint
without tenant/data-scope ACL pushdown.

## Documentation

| Document | Scope |
| --- | --- |
| [docs/deployment-architecture.md](docs/deployment-architecture.md) | End-to-end topology diagrams, request sequence, component matrix, and local-vs-K8s boundaries |
| [docs/api-v1-contract.md](docs/api-v1-contract.md) | `/healthz`, `/readyz`, `/metrics`, `/v1/search`, `/v1/search/stream`, `/v1/documents*`, `/rpc`, OIDC/GitHub auth, and security rules |
| [docs/storage-contract.md](docs/storage-contract.md) | PostgreSQL migrations, `documents`/`document_chunks`, `DurableTaskStore`, `DistributedQuotaBackend`, `token_usage_ledger`, and `AuditSink` |
| [docs/release-readiness-checklist.md](docs/release-readiness-checklist.md) | Offline CI gates, security/reliability gates, and manual release approval boundaries |
| [deploy/docker/README.md](deploy/docker/README.md) | Local Docker Compose setup, smoke tests, LLM/Embedding/OAuth config, and troubleshooting |
| [deploy/k8s/README.md](deploy/k8s/README.md) | Stateless multi-replica Kustomize overlays, pre-deploy `jobs/db-migrate`, and optional addons |
| [deploy/observability/README.md](deploy/observability/README.md) | OTel Collector, Tempo, Prometheus Exemplars, and distributable Grafana dashboard template |
