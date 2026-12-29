# Aginix 部署架构与组件说明

[English](../deployment-architecture.md) | **简体中文**

本文档描述 Aginix 在本地 Docker Compose 与生产环境中的整体部署拓扑、各组件职责边界、对外协议、配置分离方式以及故障降级机制。

## 1. 整体部署架构图

```mermaid
flowchart TB
    subgraph Clients["调用方与运维入口"]
        Browser["浏览器用户<br/>Web Console · OIDC / GitHub SSO"]
        Caller["业务系统 / API 客户端<br/>v2 Session / agx_ API Key<br/>POST /v1/search · /v1/search/stream · /v1/documents* · /rpc"]
        Ops["K8s / LB 探针 & Prometheus<br/>GET /healthz · /readyz · /metrics"]
    end

    Proxy["前置反向代理 / Ingress（生产必需，本地可选）<br/>公网 HTTPS 终结 · SSE 零缓冲 · 12m 上传路由 · 屏蔽公网 /metrics"]

    subgraph ComposeNet["核心服务栈（Docker Compose / 生产 VPC 内网）"]
        Console["web-console (Go BFF + React SPA · :8090)<br/>AES-GCM Cookie · CSRF · 零缓冲 SSE 透传<br/>工作台 / 知识库上传 / API Key / 费用配额 / 控制面 / 链路"]

        subgraph AginixBox["aginix-server (Rust · Tokio + Axum · :8080)"]
            Router["CompositeServerRouter<br/>REST / SSE / RPC · /v1/documents* 租户代理<br/>OIDC SSO · GitHub OAuth · 访问日志 · 并发与体长上限"]
            Delivery["DeliveryService<br/>多源 Bearer 鉴权（Session + agx_）· 限流配额<br/>Token 实时预算 · 异步用量上报 · 优雅排空"]
            Runtime["AsyncAgentRuntime<br/>多轮规划 · 并行召回 · Fail-Safe Reranker<br/>脱敏投影 · Grounding / InlineCitationGuard · 模型 Fallback"]
        end

        Redis[("Redis 7 (:6379 · Standalone / Sentinel / Cluster)<br/>Lua 限流配额 · OAuth/OIDC State · 加密 v2 Session<br/>API Key 吊销黑名单 · Token 预算 · Revoke Outbox")]

        subgraph GatewayBox["search-gateway (Go · Gin + pgxpool · :8443 HTTPS)"]
            GWAPI["HTTPS API (TLS 1.2+ · 独立隔离信号量)<br/>searchSem 检索 · ingestSem 文件解析切片<br/>控制面 CRUD · 审计 / 用量账本 / 追踪落库"]
            GWSQL["引擎与任务调度<br/>CJK FTS + 定维 HNSW RRF 融合（ACL 下推）<br/>versioned migrate CLI · SKIP LOCKED 补向量队列"]
        end

        PG[("PostgreSQL 16 + pgvector (:5432)<br/>schema_migrations · documents / document_chunks (GIN + HNSW)<br/>控制面与 tenant_api_keys · token_usage_ledger · audit_events · trace_spans")]
    end

    subgraph External["外部可选上游（均为严格 HTTPS + 精确 Host 白名单）"]
        LLM["Chat LLM 主/备模型池<br/>POST /v1/chat/completions (sync / stream)"]
        Rerank["Cross-Encoder Reranker<br/>POST /v1/rerank (Fail-Safe)"]
        Embed["Embedding API<br/>POST /v1/embeddings (降级 FTS)"]
        IdP["标准 OIDC IdP / GitHub OAuth"]
        Obs["可观测栈（可选）<br/>OTel Collector · Tempo · Prometheus · Grafana"]
    end

    Browser -->|"HTTPS"| Proxy
    Caller -->|"HTTPS（生产）或直连 HTTP（本地）"| Proxy
    Proxy -->|"Console / API 路由"| Console
    Proxy -->|"HTTP + TrustedProxy CIDR 校验"| Router
    Ops -->|"内网直连 HTTP（跳过反代校验）"| Router
    Ops -->|"内网直连 HTTPS"| GWAPI

    Console -->|"SSE / REST / Auth"| Router
    Console -->|"HTTPS + Bearer Key（控制面/KB/审计/用量）"| GWAPI
    Router --> Delivery --> Runtime
    Router -->|"OIDC/OAuth State · 吊销写入"| Redis
    Delivery -->|"Lua 配额 / Token 预算 / Session / 黑名单"| Redis
    Router -->|"HTTPS 代理 /v1/documents* · 控制面同步"| GWAPI
    Runtime -->|"HTTPS POST /v1/query"| GWAPI
    Delivery -.->|"异步审计 / 用量批次 / Trace"| GWAPI
    GWAPI --> GWSQL -->|"pgxpool 参数化 SQL"| PG

    Runtime -.->|"同步/流式合成 + Fallback"| LLM
    Runtime -.->|"可选精排"| Rerank
    GWSQL -.->|"可选查询/切片向量化"| Embed
    Router -.->|"SSO 换 Token / JWKS 验签"| IdP
    Console -.->|"OTLP / Metrics"| Obs
    AginixBox -.->|"OTLP / Metrics"| Obs
    GatewayBox -.->|"OTLP / Metrics"| Obs
```

## 2. 各组件角色与能力明细

| 组件 | 技术栈与定位 | 承担的角色 | 提供的核心能力 | 配置文件与密钥来源 |
| --- | --- | --- | --- | --- |
| **前置反向代理 / Ingress** | Nginx / Envoy / 云 LB（生产必需，本地可省略） | 公网流量入口与 TLS 边界 | 终结公网 HTTPS/mTLS、屏蔽公网 `/metrics`、SSE 路由关闭 `proxy-buffering`、KB 上传放宽至 `12m`，向下游传递单跳 `X-Forwarded-*` | 基础设施管理；`aginix-server` 在 `[trusted_proxy]` 配置 CIDR 与域名白名单 |
| **`aginix-server`** | Rust（Tokio + Axum 0.7 + Reqwest + 异步 Redis），`:8080` | **检索编排、治理与交付主服务**（无状态、零 PVC） | 承接 `/v1/search`、`/v1/search/stream`（SSE + `InlineCitationGuard`）、`/v1/documents*` 租户代理、`/rpc`、OIDC/GitHub 认证与直通 `/healthz`/`/readyz`/`/metrics`；支持 Session + `agx_` 多源鉴权、可选 Fail-Safe `[reranker]`、按租户 `chat_fallback_models`、合成态 Token 实时预算、Redis Outbox 与远程 HTTPS 审计 | 本地：`deploy/docker/server.toml`；K8s：`configmap-server.yaml` + `/run/secrets/*`（仅 `env:`/`file:`） |
| **`web-console`** | Go 1.27.5 Gin BFF（内嵌 React/TS/Vite SPA），`:8090` | **工作台与多租户管理入口**（无状态、只读根文件系统） | OIDC/GitHub 同域登录与 AES-GCM Cookie + CSRF 防护；无超时 `streamClient` SSE 透传；服务端强注租户隔离；覆盖 `/search`、`/kb`（`10 MiB` 原生 PDF/DOCX/MD/HTML/TXT 上传）、`/audit`、`/quota`（Token/USD 费用看板）、`/ops`、`/traces`、`/eval`、`/policies`、`/tenants`（API Key 强类型规范 JSON 委派防提权）与 `/models`（双语 `zh-CN`/`en-US`） | 本地：`deploy/docker/console.toml`；K8s：`configmap-web-console.yaml` + `/run/secrets/*` |
| **`search-gateway`** | Go 1.27.5（Gin + `pgxpool` + TLS 1.2+），`:8443` HTTPS | **存储适配、迁移、检索、解析与控制面网关** | 内嵌版本化迁移（`migrate` CLI + 启动 `VerifySchemaVersion`）；双路 CJK FTS + 定维 `vector(N)` HNSW + RRF（SQL ACL 下推）；独立 `ingestSem` 安全解析切片；`SKIP LOCKED` 多副本补向量队列；控制面、集中式审计、Token 用量账本与脱敏追踪接口；`CertReloader` 证书热轮转与 `pgbouncer_compat` | 本地：`deploy/docker/gateway.toml`；K8s：`configmap-gateway.yaml` + `/run/secrets/*` |
| **`postgres`** | PostgreSQL 16 + `pgvector`，`:5432` | **混合检索、控制面、账本、审计与链路持久化** | 持久化 `schema_migrations`、父子表 `documents`/`document_chunks`（GIN + HNSW）、`tenants`/`org_tenant_mappings`/`tenant_api_keys`/`tenant_policies`/`model_pricing`/`embedding_jobs`、`token_usage_ledger`、`audit_events` 与 `trace_spans`（`DurableTaskStore` 保持存储无关契约） | `search-gateway migrate`（内嵌 `0001..0004`）；本地初始化由 `deploy/docker/postgres/init.sql` 同步 |
| **`redis`** | Redis 7（Standalone / Sentinel / Cluster），`:6379` | **分布式配额、加密会话、预算与吊销状态** | 原子 Lua 限流配额与并发租约、OAuth/`{prefix:oidc_state}` 防重放、加密 `v2` Session、`{prefix:apikey:revoked}` 秒级吊销黑名单、`{prefix:tbudget:<tenant>}` 实时 Token 预算与 `{prefix:revoke}` 分布式 Outbox；接入 `/readyz` fail-closed | 密码通过 `env:`/`file:` 注入；拓扑在 `server.toml` `[redis]` 配置 |
| **可选上游与可观测** | Chat LLM / Reranker / Embedding / OIDC·GitHub / OTel+Tempo+Prom+Grafana | **答案合成、精排、向量化、SSO 与可观测** | 均强制 HTTPS + 精确 Host 白名单：LLM 支持同步/SSE 与主备切备；Reranker/Embedding 异常自动降级 RRF/纯全文；可观测栈提供 OTLP 链路、Exemplars 与无硬编码 UID 的 Grafana 模板大盘 | 分别配置于 `server.toml`、`gateway.toml`、`deploy/observability/` 与 Secret |

## 3. 核心请求链路时序

```mermaid
sequenceDiagram
    autonumber
    participant Client as 调用方 / Web Console
    participant Aginix as aginix-server (:8080)
    participant Redis as Redis (:6379)
    participant GW as search-gateway (:8443 HTTPS)
    participant PG as PostgreSQL + pgvector (:5432)
    participant Rerank as Reranker（可选）
    participant LLM as Chat LLM 主/备池（可选）

    Client->>Aginix: POST /v1/search 或 /v1/search/stream (Bearer Session / agx_ Key)
    Aginix->>Aginix: 1. TrustedProxy 校验（可选）→ 限时/限长读体与 W3C traceparent 绑定
    Aginix->>Redis: 2. 验证 v2 Session 或 agx_ HMAC + 检查 {prefix:apikey:revoked} → VerifiedPolicyContext
    Aginix->>Redis: 3. Token 预算预检（80% 预警 / 100% 降级纯检索或 429）+ EVAL 申请 QuotaLease
    Aginix->>GW: 4. HTTPS POST /v1/query（强制下推 tenant_id + data_scopes）
    GW->>PG: 5. 双路 Top-K CJK FTS + HNSW 向量召回与 RRF 融合（父文档去重）
    PG-->>GW: 6. 返回命中切片与父文档元数据
    GW-->>Aginix: 7. 返回 RetrievalPage JSON（含 chunk_id / heading_path / provenance）
    opt 开启 [reranker]（Fail-Safe）
        Aginix->>Rerank: 8. HTTPS POST /v1/rerank（超时/异常自动回退 RRF）
        Rerank-->>Aginix: 9. 返回重排分数
    end
    Aginix->>Aginix: 10. DataGovernancePolicy 脱敏投影（流式模式先下发 SSE meta + hits）
    opt 开启合成且未 budget_degraded / answer_mode != false
        Aginix->>LLM: 11. HTTPS POST /v1/chat/completions（按租户主备 Fallback 链）
        LLM-->>Aginix: 12. 同步 JSON 校验 或 流式 delta + InlineCitationGuard（不达标下发 grounding_rejected）
        Aginix->>Redis: 13. Lua 记账合成态 Token/费用（异步批报 GW /internal/v1/usage/batch）
    end
    Aginix->>Redis: 14. 确定性释放 QuotaLease（断连自动取消上游并释放）
    Aginix-->>Client: 15. 返回 PublicSearchResponse 或 SSE done（附 request_id / trace_id）
```

## 4. 配置与密钥分层原则

为兼顾本地易用性与零明文密钥底线，本地运行配置拆分为四份互不耦合的文件（运行时文件全部列入 `.gitignore`，仅入库 `*.example.*` 模板）：

- `deploy/docker/server.toml`（模板 `server.example.toml`）：集中管理 `aginix-server` 的监听、策略、Redis 拓扑、检索后端、控制面增量同步、GitHub OAuth、可选 Chat LLM 与 `[observability]` 非敏感参数。
- `deploy/docker/gateway.toml`（模板 `gateway.example.toml`）：集中管理 `search-gateway` 的监听、并发/超时、PostgreSQL 连接池、SQL `statement_timeout`、控制面、可选 Embedding 模型与 `[observability]` 参数。
- `deploy/docker/console.toml`（模板 `console.example.toml`）：集中管理 `web-console` BFF 的上游地址、Cookie/Origin 安全策略、Prometheus 地址与 `[observability]` 参数。
- `deploy/docker/.env`（模板 `env.example`）：仅作为密钥与可选构建代理（`CARGO_MIRROR`/`GOPROXY`/`APT_MIRROR`）补充，由三份 TOML 文件通过 `env:<VAR>`（生产亦支持 `file:/run/secrets/...`）引用。

## 5. Kubernetes 多副本生产拓扑（`deploy/k8s/`）

仓库在 `deploy/k8s/` 提供纯原生 Kubernetes Kustomize 编排（无第三方 CRD、无 PVC）：

- `deploy/k8s/base/`：`Namespace`、`ConfigMap`（`server.toml` / `gateway.toml` / `console.toml`）、无状态 `Deployment`（非 root、只读根文件系统、跨节点/AZ `topologySpreadConstraints`）、`Service`、共域名四段式 `Ingress`（`aginix-search-stream` 为 `/v1/search/stream`、`/api/search/stream`、`/api/v1/search/stream` 关闭 `proxy-buffering` 并将读超时放宽至 `180s`，`web-console-kb-upload` 为 `10 MiB` 单文件预留 `12m` multipart 封包上限，同时屏蔽公网 `/metrics`）、`HPA`、`PDB` 与零信任 `NetworkPolicy`。
- `deploy/k8s/jobs/db-migrate/`：独立数据库版本化迁移 `Job`（`job-db-migrate.yaml`，非 root UID `10001`、只读根文件系统、直连 PostgreSQL `pgbouncer_compat = false`），与 `base/` / `overlays/` 解耦以避免重复 `kubectl apply -k` 触发不可变 Job spec 冲突。
- `deploy/k8s/overlays/staging/` 与 `deploy/k8s/overlays/prod/`：分环境副本数、域名、资源配额、PDB 与受数据库连接预算约束的 HPA 上限（Prod 3 副本起步、`PDB minAvailable: 2`、`HPA maxReplicas: 10`）。
- `deploy/k8s/addons/`：按需挂载的可选扩展——`cert-manager/`（内部 CA 自动签发/续期 `search-gateway-tls`）、`servicemonitor/`（Prometheus Operator 采集两端 `/metrics`）与 `pgbouncer/`（无状态端到端 TLS 事务池化代理）。

```mermaid
flowchart TB
    Client["公网调用方 / 浏览器"] -->|"HTTPS"| Ingress["共域名四段式 Ingress<br/>公网 TLS · SSE proxy-buffering=off · 12m 上传 · 屏蔽 /metrics"]
    Prom["Prometheus / ServiceMonitor"] -.->|"内网抓取 /metrics"| SvcConsole
    Prom["Prometheus / ServiceMonitor"] -.->|"内网抓取 /metrics"| SvcAginix
    Prom -.->|"内网 HTTPS 抓取 /metrics"| SvcGW

    Ingress -->|"Console / BFF / SSO"| SvcConsole["Service: web-console (:8090)"]
    Ingress -->|"/v1/* · /rpc · /auth/*"| SvcAginix["Service: aginix-server (:8080)"]

    subgraph ConsolePods["Deployment: web-console (无状态多副本 · HPA + PDB)"]
        C1["web-console Pod 1..K<br/>只读根文件系统 · Cookie AES 密钥<br/>零缓冲 SSE streamClient"]
    end

    subgraph AginixPods["Deployment: aginix-server (无状态多副本 · 零 PVC · HPA + PDB)"]
        A1["aginix-server Pod 1..N<br/>共享对称密钥含 api_key_hmac.key (/run/secrets/)<br/>pre_drain=5s · http1_only=true · pool_idle=30s<br/>Token 预算刷盘 · GitHubRevokeWorker"]
    end

    SvcConsole --> C1
    C1 -->|"REST / SSE"| SvcAginix
    C1 -->|"HTTPS 控制面 / KB / 审计 / 用量"| SvcGW
    SvcAginix --> A1
    A1 -->|"TLS rediss:// (配额 · Session · OIDC · 吊销 · 预算 · Outbox)"| RedisHA[("Redis Sentinel / Cluster (TLS)")]
    A1 -->|"HTTPS + 内部 CA<br/>/v1/query · /v1/documents* · /internal/v1/*"| SvcGW["Service: search-gateway (:8443 L4 ClusterIP)"]
    A1 -.->|"HTTPS 白名单"| ExtLLM["外部 LLM / Reranker / OIDC IdP"]

    subgraph GWPods["Deployment: search-gateway (无状态多副本 · HPA + PDB)"]
        G1["search-gateway Pod 1..M<br/>CertReloader 热轮转 · max_conn_age=60s · VerifySchemaVersion<br/>独立 searchSem / ingestSem / auditPool · SKIP LOCKED Worker"]
    end

    MigrateJob["独立预发布 Job (deploy/k8s/jobs/db-migrate)<br/>search-gateway migrate · pgbouncer_compat=false"] -->|"直连 DDL + advisory lock"| PGHA
    SvcGW --> G1
    G1 -->|"TLS (直连或 addons/pgbouncer)"| PgBouncer["可选 PgBouncer (pool_mode=transaction)"]
    PgBouncer --> PGHA[("高可用 PostgreSQL 16 + pgvector<br/>schema_migrations · documents/chunks (HNSW)<br/>control-plane · usage_ledger · audit · traces")]
```

多副本 Kubernetes 部署必须满足以下运行不变式：

- **纯无状态、零 PVC**：`aginix-server` 禁用本地文件 Outbox 与本地文件审计，统一使用 `[github_oauth.revoke_outbox] backend = "redis"` 与 `[audit.http]`，不创建任何 `.lock` 文件；两端容器以非 root 运行且挂载只读根文件系统。
- **共享对称密钥与凭证隔离**：所有 `aginix-server`、`search-gateway` 与 `web-console` 副本通过只读 Secret 卷（`/run/secrets/`）共享互不相同的 32 字节对称密钥（4 个 OAuth State/Session HMAC/AES 密钥、`audit_redaction_hmac.key`、由 `aginix-server` 与 `search-gateway` 共同挂载的 `aginix_api_key_hmac.key` 以及 `web_console_cookie_aes.key`）；`aginix_search_api_key`、`aginix_audit_api_key` 与 `aginix_control_plane_api_key` 三者必须互不相同。
- **数据库先迁移后发布**：升级前先通过 `kubectl apply -k deploy/k8s/jobs/db-migrate` 执行独立迁移 Job `deploy/k8s/jobs/db-migrate/job-db-migrate.yaml`（重复执行前需先 `kubectl -n aginix delete job search-gateway-db-migrate --ignore-not-found`；运行 `search-gateway migrate --config /etc/aginix/gateway.toml`，直连 PostgreSQL `pgbouncer_compat = false`），待 `schema_migrations` 到达目标版本后再滚动更新 `search-gateway` 与 `aginix-server`（网关启动时强制执行 `VerifySchemaVersion` 门禁）。
- **TLS 证书热轮转**：`search-gateway` 内置 `CertReloader`，在 `search-gateway-tls` Secret 更新（或由 `addons/cert-manager` 自动续期）后无需重启 Pod 即可无缝切换新证书。
- **L4 ClusterIP 负载均衡与连接轮换**：`aginix-server` 对 `search-gateway`（检索与审计）启用 `http1_only = true` 与 `pool_idle_timeout_secs = 30`，同时 `search-gateway` 启用 `max_connection_age_secs = 60` 主动返回 `Connection: close`，防止扩容或滚动升级后长连接黏连旧 Pod。
- **零中断排空预算**：`aginix-server`（`pre_drain 5s + drain 30s + force_stop 5s = 40s < terminationGracePeriodSeconds 45s`）与 `search-gateway`（`pre_drain 5s + drain 20s = 25s < terminationGracePeriodSeconds 35s`）在 `SIGTERM` 后先置 `/readyz = 503` 等待 EndpointSlice 摘流，再排空在途请求；两端探针与 `/metrics` 均穿透业务并发上限。
- **数据库连接预算与 PgBouncer**：每个 `search-gateway` 副本最大占用 `database.pool_max + audit.pool_max` 条连接（默认 `16 + 4 = 20`）；`HPA maxReplicas` 乘以单副本连接上限必须低于 PostgreSQL `max_connections`（Prod `10 * 20 = 200`），更大副本规模时启用 `addons/pgbouncer` 并设置 `[database].pgbouncer_compat = true`（关闭服务端 prepared statement 缓存）。

## 6. 本地 Docker Compose 与生产部署差异

| 维度 | 本地 Docker Compose（开箱测试） | Kubernetes 多副本生产部署（`deploy/k8s/`） |
| --- | --- | --- |
| **公网入口与反代** | 省略 `[trusted_proxy]`，直接 HTTP 访问 `127.0.0.1:8080` | 前置 Ingress / Envoy 终结 HTTPS，覆写单跳 `X-Forwarded-*` 并清除 `Forwarded`，配置 `[trusted_proxy]` 精确 CIDR + 域名白名单，且屏蔽公网访问 `/metrics` |
| **内部服务通信 TLS** | `gen-certs.sh` 生成本地 CA，通过 `ca_cert_path` 保持真证书+域名校验 | 使用内部 CA（`aginix-internal-ca` Secret + 可选 `addons/cert-manager`），`search-gateway` 通过 `CertReloader` 自动热轮转证书 |
| **撤销 Outbox 与审计** | 本地卷 `/var/lib/aginix`（文件 Outbox + `[audit.file]`，带 `.lock` 单写者锁） | 纯无状态零 PVC：`[github_oauth.revoke_outbox] backend = "redis"` + `[audit.http]` 写入 `search-gateway` PostgreSQL `audit_events` |
| **Redis** | 单节点 `redis:7-alpine`（`tls = false`） | 托管 Redis Sentinel 或 Cluster（`tls = true`，`rediss://`），同时承接配额、加密会话与 `{<prefix>:revoke}` Outbox |
| **PostgreSQL** | 单容器 `pgvector/pgvector:pg16`（`up.sh` 自动执行 `migrate`） | 托管高可用 PostgreSQL + `pgvector`（发布前运行独立 `jobs/db-migrate` 直连建表与定维 `vector(N)` HNSW 索引）；大副本数运行期接入 `addons/pgbouncer` + `pgbouncer_compat = true` |
| **镜像阶段与权限** | `Dockerfile` `local-dev` 阶段（额外带 `mint_local_session` 和 `curl`） | `Dockerfile` 默认 `runtime` 阶段（非 root、只读根文件系统、固定不可变镜像 tag/digest） |

> **单机文件模式异常崩溃恢复提示**：仅在使用本地文件 Outbox / `[audit.file]` 时才存在 `/var/lib/aginix/*.lock` 单写者锁（Kubernetes Redis Outbox + HTTP 审计模式下无任何 `.lock` 文件）。正常 `SIGTERM` 停机时 `aginix-server` 会自动释放锁；若单机部署因 `SIGKILL`/OOM/掉电导致陈旧 `.lock` 残留，需确认无存活写者进程后清理陈旧锁文件再拉起实例（见 [deploy/docker/README.zh-CN.md](../../deploy/docker/README.zh-CN.md)）。
