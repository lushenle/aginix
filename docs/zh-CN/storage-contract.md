# 共享存储契约

[English](../storage-contract.md) | **简体中文**

本文档定义 Aginix 的共享持久化存储契约。其中 `DurableTaskStore` 保持存储无关的逻辑契约（本仓库暂未将其接入 PostgreSQL 表），而分布式配额、PostgreSQL 集中式 `audit_events` 审计存储、Redis GitHub 撤销 Outbox、脱敏 `trace_spans`、控制面与 `token_usage_ledger` 均已提供完整生产适配器。

## 1. 任务存储（`DurableTaskStore`）

`DurableTaskStore` 是与数据库厂商解耦的逻辑契约。生产实现必须对以下操作保证单事务或等价原子语义，且严禁持久化明文凭据、原始查询词、文档正文、模型 Prompt 或无界载荷：

- 按 `(tenant_id, idempotency_key)` 幂等受理并检测请求指纹冲突；
- 保存包含策略版本、生命周期状态、重试次数、单调 fencing token、有界结果引用与墙钟时间的任务快照；
- 原子认领租约、心跳续租、过期接管、fencing 防陈旧写入与终态不可逆；
- 追加式状态迁移记录（`task_transitions`）与带认领/过期/确认语义的 `task_outbox`。

## 2. 数据库版本化迁移（`search-gateway migrate`）

`search-gateway` 内嵌版本化 PostgreSQL 迁移引擎（`services/search-gateway/migrations/*.sql`，经 `//go:embed` 打入二进制）：

- **执行与加锁**：`search-gateway migrate --config <gateway.toml>` 获取会话级 `pg_advisory_lock`，在迁移事务内临时关闭 `statement_timeout`（兼容大表 DDL 与 HNSW 建索引），将 `[vector].embedding_dims`（默认 `1536`，范围 `64..=2000`）渲染进迁移脚本，并在 `schema_migrations(version, dirty, applied_at)` 中原子记录状态。
- **直连 PostgreSQL 要求**：迁移必须直连 PostgreSQL（`[database].pgbouncer_compat = false`），不得经过事务池化 PgBouncer。Kubernetes 中通过独立预发布清单 `deploy/k8s/jobs/db-migrate/job-db-migrate.yaml`（`kubectl apply -k deploy/k8s/jobs/db-migrate`，重复运行前先删除旧 Job）在应用滚动升级前执行。
- **启动门禁**：服务正常启动时强制执行 `VerifySchemaVersion`，若 `schema_migrations` 缺失、`dirty = true` 或版本不等于 `TargetSchemaVersion`（当前为 `7`：`0001`–`0007`），立即 fail-closed 退出。

### 父子文档表与 HNSW 向量索引（`documents` / `document_chunks`）

- `documents` 存储父文档元数据及 `content_hash`、`source_format`、`chunk_count`、`ingest_status`。
- `document_chunks` 存储标题感知子切片（`id`、`document_id` 外键 `ON DELETE CASCADE`、冗余 `(tenant_id, data_scope)`、`chunk_index`、`heading_path`、`content`、预分词中英文 `content_tsv TSVECTOR` 与定维 `embedding vector(N)`）。
- 建有 `(tenant_id, data_scope)`、`(document_id, chunk_index)`、`GIN (content_tsv)` 与 `HNSW (embedding vector_cosine_ops)`（`idx_chunks_embedding_hnsw`）索引；迁移 `0002` 会幂等回填存量 `documents` 切片、执行中英文分词回填并保留维数匹配的既有向量。

## 3. 分布式配额与 Token 成本账本

- **`DistributedQuotaBackend`**：原子执行租户固定窗口限流、请求开销与活跃并发租约；租约 ID  opaque、释放幂等、后端不可用 fail-closed。
- **Redis 实时 Token 预算（`src/token_budget.rs`）**：使用单槽 Cluster hash tag `{<prefix>:tbudget:<tenant>}` 与原子 Lua（`redis.replicate_commands()`）执行 UTC 日/月 Token 与微美元（`micros`）预检、调用后修正与 80% 单次预警去重。仅对 LLM 合成计费，纯检索（`answer_mode: false`）与首字前流失败零计费；Redis 故障按 `budget_exceeded_action`（`degrade_to_retrieval` 或 `reject_429`）fail-closed。
- **PostgreSQL 定价与用量账本**：
  - `model_pricing` 以整数微美元（`1e-6 USD` / 百万 Token）存储模型输入/输出单价，避免浮点误差；
  - `token_usage_ledger`（`request_id PRIMARY KEY`）通过 `POST /internal/v1/usage/batch` 接收有界异步批量上报，按 `ON CONFLICT (request_id) DO NOTHING` 幂等落库并按 `(tenant_id, usage_date DESC)` 建索引。

## 4. 集中式审计存储（`audit_events`）

`AuditSink` 与 `AsyncAuditSink` 定义强持久审计边界（`FileAuditSink` 仅用于单机；`NoopAuditSink` 与内存缓冲仅用于本地测试）。无状态多副本部署采用共享 PostgreSQL 审计链路：

- **表结构**：`audit_events` 以 `event_id TEXT PRIMARY KEY` 持久化 `kind`、`outcome`、`request_id`、`trace_id`、`tenant_fingerprint`、`subject_fingerprint`、`policy_version`、`operation`、`reason`、`related_event_id` 与 `created_at`，并建有时间、请求与租户指纹索引。
- **隔离写入池**：`search-gateway` 使用独立小连接池（`audit.pool_min..pool_max`）、独立信号量与独立 Bearer Key 承接 `POST /internal/v1/audit`，按 `ON CONFLICT (event_id) DO NOTHING` 幂等写入，不与在线检索互相干扰。
- **跨副本一致脱敏指纹**：`tenant_fingerprint` 与 `subject_fingerprint` 统一使用 keyed `HMAC-SHA256`（绝不使用 `DefaultHasher`），所有 `aginix-server` 副本共享 `[audit].redaction_hmac_key_ref`（或由 `session_hmac_key` 域分离派生）。

## 5. GitHub 撤销 Outbox（`RedisGitHubRevokeOutbox`）

- **先写意图再删本地会话**：`revoke_session` 先调用 `enqueue` 持久化加密撤销意图（失败则 fail-closed 不删本地会话），再删除本地会话，再同步撤销远端 GitHub Token 并 `acknowledge`；远端失败时本地会话已立即失效，意图留在 Outbox 由后台重试。
- **多副本 Redis 实现**：配置 `[github_oauth.revoke_outbox] backend = "redis"`，全部键共享 `{<key_prefix>:revoke}` Cluster hash tag，AES-256-GCM 密文绑定独立 AAD `github-revoke-outbox-v2|<key_prefix>|<record_id>|<enqueued_ms>`，受单调租约 fencing、有界指数退避与毒丸死信队列（`aginix_revoke_outbox_dead_letters_total`）保护，停机时 `GitHubRevokeWorker` 有界退出。

## 6. 脱敏链路存储（`trace_spans`）

- `trace_spans` 以 `(trace_id, span_id)` 为主键，存储 W3C 32-hex `trace_id`、16-hex `span_id`、父 Span、请求 ID、服务/操作名、租户指纹、状态与脱敏属性 JSONB，后台按 TTL（默认 7 天）自动清理。
- `ValidateTraceSpan` 在落库边界执行属性键白名单与 128 字符截断，过滤健康高频探针与控制面轮询噪声，并在查询侧按服务端推导的 `tenant_fp` 严格隔离。

## 7. 控制面与持久化任务表

- `tenants`、`org_tenant_mappings`（`(provider, organization)` 同时支持 GitHub 与 OIDC）、`prompt_profiles`、`tenant_policies`（含 `chat_fallback_models` 与预算字段）、`model_pricing`、`control_plane_revisions`。
- `tenant_api_keys`：仅存 `key_prefix` 与唯一 `HMAC-SHA256` `key_hash`（绝无明文），吊销同步写入 Redis 黑名单实现秒级跨副本失效。
- `embedding_jobs`：基于 PostgreSQL `FOR UPDATE SKIP LOCKED`、心跳续租、单调 `attempt` fencing 与 keyset 游标续跑的多副本持久化向量化任务表。

## 8. 上线前存储验证要求

正式放量前须补充真实 PostgreSQL/Redis 环境的事务隔离、崩溃恢复、重复请求幂等、过期租约 fencing、Outbox 重投、审计去重、保留/清理策略、加密与备份恢复验证证据。
