# Aginix

[English](README.md) | **简体中文**

Aginix 是一个核心库优先、模块化的企业级 Agentic Search 框架与服务栈，由 Rust（`aginix-server`）、Go（`search-gateway`、`web-console` BFF）和 React/TypeScript（`web-console` SPA）构建。它将查询规划、混合检索、重排、可溯源答案合成、数据治理与边缘交付解耦，既支持直接嵌入离线 Rust 核心库，也支持通过 Docker Compose 与 Kubernetes 部署完整的多租户企业服务栈。

> **在线演示（Live Demo）**：[https://aginix.shingaku.org](https://aginix.shingaku.org)（同时支持通过 [https://shingaku.org](https://shingaku.org) 与 [https://www.shingaku.org](https://www.shingaku.org) 访问）

## 架构设计

Aginix 在 Rust 内核严格执行三层单向依赖（`Core Domain & Runtime` ← `Delivery & Assembly` ← `Edge Adapters`），服务层采用基于 PostgreSQL（`pgvector`）与 Redis 的无状态三服务拓扑：

### 系统架构

![Aginix 系统架构](docs/architecture/aginix-system-architecture.png)

### 服务拓扑与请求流转

```mermaid
flowchart TB
    subgraph Clients["客户端与运维入口"]
        Browser["浏览器用户<br/>Web Console · OIDC / GitHub SSO"]
        API["业务系统与 SDK<br/>Bearer v2 Session / agx_ API Key"]
        Ops["K8s 探针与 Prometheus<br/>/healthz · /readyz · /metrics"]
    end

    Edge["Ingress / 反向代理<br/>公网 TLS · SSE 零缓冲 · 屏蔽公网 /metrics"]

    subgraph Stack["无状态应用服务栈"]
        Console["web-console (Go BFF + React SPA · :8090)<br/>AES-GCM Cookie · CSRF · 零缓冲 SSE 代理<br/>检索 · 文件上传 · API Key · 费用配额 · 链路"]

        subgraph Server["aginix-server (Rust · Tokio + Axum · :8080)"]
            EdgeLayer["边缘适配层<br/>REST / SSE / JSON-RPC · /v1/documents* 代理<br/>OIDC SSO · GitHub OAuth · agx_ 鉴权 · Token 预算"]
            DeliveryLayer["交付与装配层<br/>VerifiedPolicyContext · 配额租约 · 优雅排空"]
            CoreLayer["核心运行时（离线优先库）<br/>查询规划 · 有界召回 · 重排 · 数据治理<br/>可溯源合成 · InlineCitationGuard · 工具契约"]
        end

        Gateway["search-gateway (Go · Gin + pgxpool · :8443 HTTPS)<br/>版本化迁移 CLI · 原生 PDF/DOCX/MD/HTML/TXT 解析<br/>CJK FTS + HNSW 向量 RRF · SKIP LOCKED 任务<br/>控制面 · 用量账本 · 审计 · 链路存储"]
    end

    subgraph Data["共享状态与持久化存储"]
        Redis[("Redis 7 (Standalone / Sentinel / Cluster)<br/>Lua 配额 · v2 Session · OIDC State<br/>API Key 吊销 · Token 预算 · 撤销 Outbox")]
        PG[("PostgreSQL 16 + pgvector<br/>schema_migrations · documents / document_chunks<br/>控制面 · token_usage_ledger · audit_events · trace_spans")]
    end

    subgraph External["可选外部上游（HTTPS + 精确 Host 白名单）"]
        LLM["Chat LLM 模型池（主 + 备）"]
        Rerank["Cross-Encoder 精排器（Fail-Safe）"]
        Embed["Embedding API（异常降级全文）"]
        IdP["OIDC IdP / GitHub OAuth"]
        Obs["可观测栈（可选）<br/>OTel Collector · Tempo · Prometheus · Grafana"]
    end

    Browser --> Edge
    API --> Edge
    Edge --> Console
    Edge --> EdgeLayer
    Ops -.->|"内网直连"| EdgeLayer
    Ops -.->|"内网直连"| Gateway

    Console -->|"SSE / REST / 认证"| EdgeLayer
    Console -->|"控制面 / 知识库 / 审计 / 用量"| Gateway
    EdgeLayer --> DeliveryLayer --> CoreLayer

    EdgeLayer --> Redis
    DeliveryLayer --> Redis
    CoreLayer -->|"HTTPS + CA"| Gateway
    EdgeLayer -->|"HTTPS + CA（文档 / 同步 / 审计 / 用量）"| Gateway
    Gateway --> PG

    CoreLayer -.-> LLM
    CoreLayer -.-> Rerank
    Gateway -.-> Embed
    EdgeLayer -.-> IdP
    Console -.->|"OTLP / Metrics"| Obs
    Server -.->|"OTLP / Metrics"| Obs
    Gateway -.->|"OTLP / Metrics"| Obs
```

## 核心能力

- **核心运行时与安全治理（`src/`）**：提供同步（`AgentRuntime`）与 Tokio 异步（`AsyncAgentRuntime`）有界检索编排，支持可插拔 `QueryPlanner`、`Retriever`、`Reranker`、`AnswerSynthesizer` 端口，内置 `AdmissionPolicy`、`ResourceLedger`、`DataGovernancePolicy::production_strict()`、`VerifiedPolicyContext`、脱敏 `SearchTrace`、严格引用校验、`ToolRegistry` 写确认/幂等契约以及离线 Recall/MRR `Evaluator`。
- **混合检索与内置文档入库（`services/search-gateway/`）**：内嵌版本化 PostgreSQL 迁移引擎（`search-gateway migrate` + 启动 `VerifySchemaVersion` 门禁）、父子表 `documents`/`document_chunks`、零外部 Sidecar 原生 PDF/DOCX/Markdown/HTML/TXT 安全解析与标题感知切片（`POST /v1/documents/upload`，单文件上限 `10 MiB`，扫描件返回 `422 ocr_not_supported`）、零非标扩展中英文混合分词 FTS + 定维 `vector(N)` HNSW + RRF 融合（SQL 层强制下推租户/数据域 ACL）以及 PostgreSQL `FOR UPDATE SKIP LOCKED` 持久化补向量队列。
- **企业认证与多租户隔离**：支持标准 OIDC SSO（`RS256`/`ES256`/`EdDSA`、PKCE + `nonce`、独立 `{prefix:oidc_state}` AAD）并兼容 GitHub OAuth，支持同租户权限合并与跨租户显式选择/切换、租户级 `agx_` API Key（HMAC-SHA256 哈希落库 + Redis 秒级吊销黑名单 + BFF 严格规范 JSON 委派边界）以及 `aginix-server` `/v1/documents*` 租户强制代理。
- **流式问答、模型容灾与成本治理**：提供 `POST /v1/search/stream` SSE（首屏先推 `hits`、`InlineCitationGuard` 实时引用过滤、终态 `grounding_rejected` 撤回降级、断连自动取消上游）、可选 fail-safe HTTPS `[reranker]`、按租户有序 `chat_fallback_models` 主备切备链，以及仅对 LLM 合成计费的 Redis Lua + PostgreSQL `token_usage_ledger` 预算治理（80% 预警，100% 默认降级纯检索 `budget_degraded` 或可选 `429`）。
- **Web 控制台与全链路可观测（`services/web-console/`、`deploy/observability/`）**：Go Gin BFF 内嵌 React/TypeScript/Vite SPA（`zh-CN`/`en-US` 双语），支持 AES-GCM Cookie 会话、CSRF 防护、零缓冲 SSE 流式问答、文件拖放上传、API Key 管理、Token 费用与配额看板、策略/主备模型/单价管理、W3C `traceparent` 全链路透传、OpenMetrics 1.0.0 + Exemplars、内置 PostgreSQL `/traces` 瀑布图以及可选 OTel Collector + Tempo + Prometheus + 可分发 Grafana 模板大盘。

## 仓库目录

| 路径 | 职责 |
| --- | --- |
| `src/` | Rust 核心库（`src/lib.rs`）、本地演示（`src/main.rs`）与 `aginix-server`（`src/bin/`） |
| `services/search-gateway/` | Go HTTPS PostgreSQL + `pgvector` 检索、解析切片、迁移、控制面、审计、用量与追踪网关 |
| `services/web-console/` | Go Gin BFF（`bff/`）+ React/TypeScript/Vite SPA（`web/`）使用工作台与管理后台 |
| `deploy/docker/` | 本地真实依赖 Docker Compose 编排、示例配置、PostgreSQL 初始化 SQL、证书与冒烟脚本 |
| `deploy/k8s/` | 无状态多副本 Kubernetes Kustomize 清单（`base/`、`overlays/{staging,prod}/`、`jobs/db-migrate/`、`addons/`） |
| `deploy/observability/` | 可选本地 OTel Collector、Tempo、Prometheus（Exemplars + SLO 告警）与 Grafana 模板栈 |
| `tests/`、`examples/` | 离线契约/集成测试套件以及内嵌库与本地开发示例 |

## 快速开始

### 1. 离线验证 Rust 核心库与本地演示

核心库构建与测试完全离线运行，不依赖外部模型或数据库：

```bash
CARGO_NET_OFFLINE=true cargo fmt --all -- --check
CARGO_NET_OFFLINE=true cargo test --all-targets
CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings
cargo run -- "Rust retrieval"
cargo run --example embedded_search -- "rust"
```

### 2. 本地 Docker Compose 全栈（真实 PostgreSQL `pgvector` + Redis）

```bash
./deploy/docker/up.sh
./deploy/docker/smoke-test.sh
```

如需同时启动 Web 控制台（`https://localhost:8444`）与可观测栈（`http://127.0.0.1:3000/d/aginix-overview`），请参阅 [deploy/docker/README.zh-CN.md](deploy/docker/README.zh-CN.md) 与 [deploy/observability/README.zh-CN.md](deploy/observability/README.zh-CN.md)。多副本 Kubernetes 部署请参阅 [deploy/k8s/README.zh-CN.md](deploy/k8s/README.zh-CN.md)。

## 嵌入核心库

宿主应用可直接嵌入 Rust 核心库而无需引入 `aginix-server`：

```rust,no_run
use aginix::{AgentRuntime, MemoryRetrieverBuilder, SearchRequest};

let runtime = AgentRuntime::builder(MemoryRetrieverBuilder::new().build())
    .admission_policy(aginix::AdmissionPolicy::default())
    .build()
    .expect("valid runtime");
let response = runtime.search(SearchRequest::new("rust retrieval"))?;
# Ok::<(), aginix::AginixError>(())
```

面向生产交付边界时，请实现 `Async*` 异步端口并通过 `build_production` / `require_production_retriever` 校验运行时。`DeliveryService::new` 会拒绝未通过 `require_production_retriever` 校验的运行时，确保不会将缺少租户/数据域 ACL 下推能力的本地兼容检索器挂接到对外服务端点。

## 文档索引

| 文档 | 说明 |
| --- | --- |
| [docs/zh-CN/deployment-architecture.md](docs/zh-CN/deployment-architecture.md) | 端到端部署拓扑图、请求时序、组件职责矩阵与本地/K8s 生产边界 |
| [docs/zh-CN/api-v1-contract.md](docs/zh-CN/api-v1-contract.md) | `/healthz`、`/readyz`、`/metrics`、`/v1/search`、`/v1/search/stream`、`/v1/documents*`、`/rpc`、OIDC/GitHub 认证与安全要求 |
| [docs/zh-CN/storage-contract.md](docs/zh-CN/storage-contract.md) | PostgreSQL 迁移、`documents`/`document_chunks`、`DurableTaskStore`、`DistributedQuotaBackend`、`token_usage_ledger` 与 `AuditSink` |
| [docs/zh-CN/release-readiness-checklist.md](docs/zh-CN/release-readiness-checklist.md) | 自动化离线 CI 门禁、安全/可靠性门禁与人工发布审批边界 |
| [deploy/docker/README.zh-CN.md](deploy/docker/README.zh-CN.md) | 本地 Docker Compose 部署、冒烟与全链路验收 SOP、大模型/Embedding/OAuth 接入及排障 |
| [deploy/k8s/README.zh-CN.md](deploy/k8s/README.zh-CN.md) | 无状态多副本 Kustomize 覆盖、独立预发布 `jobs/db-migrate`、可选 Addons 与发布验收/回滚 SOP |
| [deploy/observability/README.zh-CN.md](deploy/observability/README.zh-CN.md) | OTel Collector、Tempo、Prometheus Exemplars 与可分发 Grafana 模板大盘 |
