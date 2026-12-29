# Aginix API v1 契约

[English](../api-v1-contract.md) | **简体中文**

## 适用范围

本文档定义 HTTP 与 RPC 交付适配层必须实现的框架无关契约。文档本身不代表生产上线授权、外部上游调用许可或部署审批。

## 端点一览

| Method | Path | 用途 | 成功状态码 |
| --- | --- | --- | --- |
| POST | `/v1/search` | 鉴权有界检索（Bearer v2 Session 或 `agx_` 租户 API Key） | 200 或 206 |
| POST | `/v1/search/stream` | 鉴权 SSE 流式检索问答（`text/event-stream`，`X-Accel-Buffering: no`） | 200 |
| GET | `/v1/auth/providers` | 公开查询已启用认证方式元数据（GitHub OAuth 与已配置 OIDC Provider，脱敏） | 200 |
| GET | `/v1/auth/me` | 鉴权身份自省、`available_tenants` 与会话过期时间（`Cache-Control: no-store`） | 200 |
| GET | `/v1/admin/quota` | 只读租户配额快照（`quota:read`，`ZCOUNT` 剔除过期租约） | 200 |
| GET | `/v1/admin/status` | 只读分组件就绪状态与故障分类（`ops:read`） | 200 |
| GET | `/v1/admin/config` | 只读脱敏生效配置摘要（`policy:read`） | 200 |
| POST | `/v1/admin/api-keys/:key_id/revoke` | 写入租户 API Key Redis 即时吊销黑名单（本租户需 `tenant:write`；跨租户仅限非 `api_key` 且具备 `policy:write` 的会话；Redis 异常 fail-closed） | 200 |
| POST | `/v1/admin/fingerprint-ids` | 计算 `1..=500` 个文档 ID 的 keyed `HMAC-SHA256` 脱敏指纹（`h:<32-hex>`，`eval:run`） | 200 |
| GET/POST | `/v1/documents` | 租户文档列表与单条/批量写入代理（服务端强制注入 `tenant_id` 与 `allowed_data_scopes`，写前审计） | 200 |
| POST | `/v1/documents/upload` | 租户非结构化文档上传代理（原生 PDF/DOCX/MD/HTML/TXT，单文件上限 `10 MiB`、代理/BFF multipart 封包上限 `12 MiB`，服务端注入 ACL + 写前审计） | 200 |
| GET/DELETE | `/v1/documents/:id` | 租户文档详情与删除代理（服务端注入 `tenant_id` 与 `data_scopes`，删前审计） | 200 |
| POST | `/auth/github/tenant-selection` | 只读查看有效 `selection_token` 对应的候选租户列表（不消费 token，`Cache-Control: no-store`） | 200 |
| POST | `/auth/github/select-tenant` | 原子消费一次性 `selection_token` 并签发单租户会话（`Cache-Control: no-store`） | 200 |
| POST | `/auth/github/switch-tenant` | 实时复核 GitHub 组织成员并轮换 Bearer 会话至其他已授权租户（`Cache-Control: no-store`） | 200 |
| GET | `/auth/oidc/:provider/start` | 启动 PKCE OIDC SSO 流程，使用独立 Redis 状态命名空间 `{<prefix>:oidc_state}` 与绑定 `provider_id` 的 AES-GCM AAD | 302 或 200 |
| GET | `/auth/oidc/:provider/callback` | 校验 state/PKCE/nonce 与缓存 JWKS 非对称签名 ID Token（仅允许 `RS256`/`ES256`/`EdDSA`，拒绝 `none`/`HS*`），签发 v2 会话或返回 `tenant_selection_required` | 200 |
| POST | `/auth/oidc/{tenant-selection,select-tenant,switch-tenant,logout}` | OIDC 多租户选择、租户切换与会话登出（`Cache-Control: no-store`，与 GitHub 凭证严格隔离） | 200 |
| GET | `/healthz` | 纯进程存活探针 | 200 |
| GET | `/readyz` | 依赖与配置就绪探针 | 200 或 503 |
| GET | `/metrics` | Prometheus 0.0.4 与 OpenMetrics 1.0.0（含 Exemplars）指标暴露（主端口免鉴权） | 200 或 404 |

## 请求契约

`POST /v1/search` 接收 JSON（或等价 IDL）请求体：

- `query`：必填 UTF-8 字符串，受 `DeliveryRequestPolicy.max_query_bytes` 上限约束；
- `limit`：可选正整数，受 `DeliveryRequestPolicy.max_limit` 约束（缺省时默认为 `10.min(max_limit).max(1)`）；
- `answer_mode`：可选布尔值（`true`/`false`）；显式为 `false` 时跳过答案合成（仅纯检索）；省略或 `true` 时按运行时配置与策略决定是否合成；
- `budget`：可选有界预算覆写（支持部分字段，未填项沿用 `Budget::default()`），最终生效值取服务、租户、请求与适配器四者的最小值；
- `request_id` 与 `trace_id`：`X-Request-Id` 校验为有界可打印令牌（缺失时自动生成 `req-<16hex>`）。分布式追踪遵循 W3C Trace Context（`traceparent: 00-<32hex>-<16hex>-<flags>`）；合法的 `traceparent` 或 32 位小写十六进制 `X-Trace-Id` 在 `web-console`、`aginix-server`、`search-gateway` 全链路透传，非法或全零头会被替换为新的 128 位 W3C `trace_id`，并在响应头回写 `X-Request-Id`、`X-Trace-Id` 与 `traceparent`；
- `deadline`：由 `DeliveryRequestPolicy.max_timeout`（`policy.max_timeout_secs`）生成的绝对截止时间。

交付层必须在构造并传入 `VerifiedPolicyContext` 前完成鉴权与授权；原始 Bearer Token、Authorization 头与密钥绝不得进入 Core。

## 响应契约

交付层必须通过 `PublicSearchResponse::from_core` 投影输出，严禁直接序列化原始 `SearchResponse`。公开响应包含：

- `request_id` 与 `trace_id`；
- 经治理投影的 `hits`（默认元数据白名单包含 `source`、`topic`、`parent_document_id`、`chunk_index` 与 `heading_path`）；
- 可选 `answer`、`citations` 与 `grounding`；
- 终态 `status` 与 `stop_reason`；
- 可选 `synthesis_model`、`fallback_used`（`bool`）、`budget_degraded`（`bool`）与 `resource_usage`（`cost_units`、`input_tokens`、`output_tokens`）；
- 可选脱敏 `PublicError`（含稳定错误码与 `retryable` 标记）。

### SSE 流式检索问答（`POST /v1/search/stream`）

`POST /v1/search/stream` 沿用与 `POST /v1/search` 相同的 JSON 请求格式、鉴权、配额与截止时间校验，返回 `Content-Type: text/event-stream; charset=utf-8`、`Cache-Control: no-cache, no-store` 与 `X-Accel-Buffering: no`。边缘代理与 Kubernetes Ingress 必须在 `/v1/search/stream`、`/api/search/stream` 与 `/api/v1/search/stream` 关闭代理缓冲（`nginx.ingress.kubernetes.io/proxy-buffering: "off"`）并将读超时放宽至 `180s`。

事件按严格生命周期顺序推送：

1. `event: meta` — `{"request_id": "...", "trace_id": "..."}`。
2. `event: hits` — `{"hits": [...]}`，在检索与可选重排完成后、LLM 合成开始前立即下发脱敏后的 `PublicSearchHit[]`（`{id, title, content, metadata, score}`）。
3. `event: delta`（0 条或多条）— 经 `InlineCitationGuard` 实时过滤的增量文本分片（`{"text": "..."}`），对照编号检索上下文 `<source index="1">` 校验 `[n]` 引用并映射回权威 `Citation`。
4. 终态事件（三选一）：
   - `event: done` — `{"status", "stop_reason", "grounding", "citations", "synthesis_model", "fallback_used", "resource_usage", "budget_degraded"}`；
   - `event: grounding_rejected` — `{"reason", "status", "stop_reason", "grounding", "synthesis_model", "resource_usage"}`；当 `require_grounding = true` 且流式正文未通过引用/溯源校验时下发，客户端必须撤回此前已渲染的 `delta` 正文并仅保留已验证的 `hits`；
   - `event: error` — `{"error": {"code": "...", "retryable": bool}}`（流中途超时、上游异常或内部故障）。

客户端中途断开连接时，Axum 丢弃 SSE Stream Future，立即取消上游 LLM 流式请求，按 `ceil(chars / 3)` 估算已下发分片的 Token 补记预算，并确定性释放 `QuotaLease`。

## HTTP 状态码映射

| Core 条件 | HTTP 状态码 | 是否可重试 |
| --- | ---: | --- |
| Completed | 200 | 否 |
| Partial | 206 | 按适配策略 |
| InvalidRequest / InvalidToolCall | 400 | 否 |
| Unauthorized | 403 | 否 |
| 请求体读取超时 | 408 | 是（有界） |
| 请求体超过 `max_body_bytes` | 413 | 否 |
| 上传 PDF 无可提取文本层（`ocr_not_supported`） | 422 | 否 |
| BudgetExceeded（请求配额或 `budget_exceeded_action = "reject_429"` 的 Token 预算） | 429 | 按调用方策略 |
| Timeout | 504 | 是（有界） |
| DependencyFailure | 503 | 是（有界） |
| InternalFailure | 500 | 否 |
| Cancelled | 499 | 否 |

## 健康检查、就绪与内置适配器

- **`/healthz` 与 `/readyz`**：`/healthz` 仅反映进程存活；`/readyz` 聚合固定分类的 `ReadinessFailure`（`Configuration`、`IdentityProvider`、`QuotaBackend`、`SearchBackend`、`ModelProvider`、`AuditSink`、`Draining`），任一必需依赖不可用或处于排空期即返回 `503`。
- **严格运行时门禁**：`DeliveryService::new` 在 `AsyncAgentRuntime` 未通过 `require_production_retriever` 校验时强制 fail-closed，防止本地内存兼容检索器被挂接到对外服务端点。
- **统一异步服务栈**：`AxumServer` 与 `CompositeServerRouter` 基于 Tokio + Axum/Hyper 提供 HTTP/1.1 Keep-Alive 与 HTTP/2、有界请求体/超时/并发、多值 Header、客户端断连取消、单行脱敏访问日志以及 `pre_drain_delay_secs` 优雅排空；`JsonRpcDeliveryHandler` 在 `POST /rpc` 提供 `aginix.v1.Search`；探针与 `/metrics` 绕过反代头校验和业务并发上限；`[trusted_proxy]` 可按部署场景选配。
- **多源认证与 API Key 边界**：支持 GitHub OAuth、标准 OIDC SSO（独立 `{<prefix>:oidc_state}` 与 `provider_id` AAD 隔离）及 `agx_` 租户 API Key（共享 32 字节 `[control_plane].api_key_hmac_key_ref`、零明文存储、Redis 秒级吊销黑名单、Redis 故障 fail-closed）；Web Console BFF 严格使用规范 JSON 解码并禁止签发/轮换继承 `policy:*`/`ops:*`/`model:*` 平台作用域，非 `policy:write` 的 `tenant:write` 仅可委派本租户权限与数据域子集。
- **可选重排、主备切备与合成态预算**：`[reranker]` 异常自动 fail-safe 回退 RRF 并递增 `aginix_rerank_degraded_total`；`ModelProviderCatalog` 按租户有序 `chat_fallback_models`（最多 4 项）仅在熔断/`429`/`5xx`/网络错/超时、剩余 deadline `>= 1s` 且流式未发首字前切备；`src/token_budget.rs` 通过 Redis Cluster 安全 Lua 仅对合成 LLM 用量计费（纯检索 `answer_mode: false` 与首字前失败零计费），80% 单次预警，100% 默认降级纯检索（`budget_degraded: true`）或 `429`，并异步批报至 `search-gateway` `/internal/v1/usage/batch`。

## `search-gateway` 运维与 API 契约

| Method | Path | 鉴权与隔离 | 契约说明 |
| --- | --- | --- | --- |
| GET | `/healthz` | 无鉴权，穿透所有信号量 | 纯进程存活探针（`200`）。 |
| GET | `/readyz` | 无鉴权，穿透所有信号量 | 非排空且主检索池与可选审计池均通过 `HealthCheck` 返回 `200`，否则 `503`。 |
| GET | `/metrics` | 无鉴权，穿透所有信号量 | Prometheus 0.0.4 / OpenMetrics 1.0.0 指标暴露（低基数路由与连接池指标）。 |
| POST | `/v1/query` | 检索 Bearer + `searchSem` | 强制下推 `tenant_id`/`data_scopes` 的双路 Top-K CJK 全文 + 定维 `vector(N)` HNSW 召回与 RRF 融合（父文档去重 + 分页）；Embedding 异常自动降级纯全文。 |
| POST | `/v1/documents/upload` | 检索 Bearer + 独立 `ingestSem` | 原生 PDF/DOCX/MD/HTML/TXT 安全解析与标题切片（默认单文件 `10 MiB`，代理/BFF multipart 封包 `12 MiB`）、`content_hash` 增量跳过、扫描件返回 `422 ocr_not_supported`。 |
| GET | `/v1/documents`、`/v1/documents/:id`、`/v1/document-stats` | 检索 Bearer + `searchSem` | 强制 `tenant_id` 与可选 `data_scopes` 下推，绝不返回 `embedding` 浮点数组。 |
| POST | `/v1/documents` | 检索 Bearer + `searchSem` | 单条或事务批量（`<= 100`）写入，批内重复 ID 返回 `400`，按 ID 排序防死锁，跨租户/越权 ID 冲突整批回滚返回 `409`。 |
| DELETE | `/v1/documents/:id?tenant_id=<tenant>` | 检索 Bearer + `searchSem` | 必传非空 `tenant_id` 及可选 `data_scopes`，跨租户/不存在返回 `404`。 |
| POST / GET | `/internal/v1/audit`、`/internal/v1/audit/events` | 独立审计 Bearer + 独立信号量与连接池 | 严格 JSON 校验、按 `event_id` 幂等写入与 `<= 31` 天分页查询；未启用 `[audit]` 返回 `404`。 |
| GET/POST/PATCH/PUT/DELETE | `/internal/v1/control-plane/*` | 独立控制面 Bearer | 增量快照（`304`）、租户/映射/策略/提示词/API Key/模型单价/修订回滚 CRUD，强制乐观锁与审计。 |
| GET/POST | `/internal/v1/embedding/{status,probe,jobs,jobs/:id/cancel}` | 独立控制面 Bearer | 脱敏状态、5s 连通探针与基于 PostgreSQL `SKIP LOCKED` 的多副本异步向量回填任务编排。 |
| POST/GET | `/internal/v1/usage/{batch,summary}` | 独立控制面 Bearer | 按 `request_id` 幂等写入 `token_usage_ledger` 与按租户/模型日/月汇总查询。 |

### `aginix-server` 控制面与模型管理端点

- `GET /v1/admin/models`（`model:read`/`policy:read`/`ops:read`/`search:read`）：返回脱敏后的已注册 Chat 模型目录、`synthesis_enabled` 与当前租户路由模型。
- `POST /v1/admin/models/:provider_id/probe`（`model:write`/`policy:write`）：有界 5 秒连通性探测（`max_tokens: 1`），不泄露原始上游响应体或密钥。
- `POST /v1/admin/control-plane/sync`（`policy:write`/`tenant:write`/`model:write`）：立即触发控制面增量快照同步。

## 安全要求与兼容性

- 拒绝匿名或未验证策略上下文；请求与追踪 ID 全链路透传；不记录原始请求正文、查询词或凭据。
- 检索召回内容一律视为不可信数据，不得修改策略、工具权限、系统指令或写确认要求。
- 启用 `require_grounding` 时，引用未命中白名单上下文或不足阈值的模型输出必须被拦截或撤回。
- 指标与采样链路不能替代强持久审计。Core 库保持框架无关，API 版本与交付契约由交付适配层负责演进与测试。
