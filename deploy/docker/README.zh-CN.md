# Aginix 本地 Docker Compose 部署与测试指南（PostgreSQL + pgvector + Redis）

[English](README.md) | **简体中文**

完整的系统部署架构图、请求时序与各组件能力明细请参阅 [docs/zh-CN/deployment-architecture.md](../../docs/zh-CN/deployment-architecture.md)。

```mermaid
flowchart LR
    Client["调用方 / 探针"] -->|"HTTP :8080"| Aginix["aginix-server (Rust)"]
    Browser["浏览器 (可选)"] -->|"HTTPS :8444"| Nginx["Nginx + web-console (:8090)"]
    Nginx --> Aginix
    Nginx --> GW
    Aginix -->|"Redis :6379"| Redis[("Redis 7")]
    Aginix -->|"HTTPS :8443"| GW["search-gateway (Go)"]
    GW -->|"SQL :5432"| PG[("PostgreSQL 16 + pgvector")]
    Aginix -.->|"可选 HTTPS"| LLM["Chat LLM / Reranker / OIDC"]
    GW -.->|"可选 HTTPS"| Embed["Embedding API"]
```

本目录提供无 Mock 的本地真实依赖 Docker Compose 环境，默认包含 4 个核心容器：

- `redis`（`redis:7-alpine`）：承载分布式限流配额、OAuth/OIDC State、加密 `v2` Session、API Key 即时吊销黑名单与 Token 实时预算计数。
- `postgres`（`pgvector/pgvector:pg16`）：真实 PostgreSQL 16 + `pgvector`，由 `init.sql` 与 `search-gateway migrate` 初始化 `schema_migrations`、父子表 `documents`/`document_chunks`（CJK 分词 GIN + 定维 `vector(N)` HNSW）、控制面表、`token_usage_ledger`、`audit_events` 与 `trace_spans`。
- `search-gateway`（`services/search-gateway/`，Go + Gin + `pgxpool`）：HTTPS 检索与解析网关，提供双路 CJK FTS + HNSW RRF 融合（SQL ACL 下推）、`POST /v1/documents`、原生 PDF/DOCX/MD/HTML/TXT 上传切片 `POST /v1/documents/upload`（`10 MiB` 单文件上限）、`SKIP LOCKED` 补向量队列及控制面/审计/用量/追踪接口。
- `aginix`（根目录 `Dockerfile` `local-dev` 阶段）：运行真实 `aginix-server`，提供 `/healthz`、`/readyz`、`/metrics`、`/v1/search`、SSE `/v1/search/stream`、`/v1/documents*` 租户代理、`/rpc` 与 OIDC/GitHub 认证。

此外，仓库还通过 Compose Profile 与扩展编排文件提供两套可选本地栈：

- **Web 控制台栈（`--profile console` + `docker-compose.console.yml`）**：启动 `web-console`（`:8090`，Go BFF + 内嵌 React SPA）与 `nginx`（`https://localhost:8444`），支持 GitHub OAuth 或 Dev Session 登录，覆盖 `/search`、`/kb`、`/audit`、`/quota`、`/eval`、`/ops`、`/traces`、`/policies`、`/tenants`、`/models`。
- **外部可观测栈（`--profile observability` + `docker-compose.observability.yml`）**：启动 `otel-collector`（`:4317`/`:4318`）、`tempo`（`:3200`）、`prometheus`（`:9090`，开启 Exemplars 与 SLO 告警规则）与 `grafana`（`http://127.0.0.1:3000/d/aginix-overview`，预置可分发、可选 Prometheus/Tempo 数据源的模板大盘）。详见 [deploy/observability/README.zh-CN.md](../observability/README.zh-CN.md)。

## 快速开始

1. 启动 Docker Desktop，然后在仓库根目录执行一键启动脚本：

```bash
./deploy/docker/up.sh
```

脚本会自动完成：
- 若缺少本地运行文件，自动从模板复制（三者均已加入 `.gitignore`，本地自由修改不污染仓库）：
  - `deploy/docker/server.example.toml` → `deploy/docker/server.toml`（主服务 `aginix-server` 完整配置，含 Chat LLM `[synthesis.openai]` 与 GitHub OAuth）；
  - `deploy/docker/gateway.example.toml` → `deploy/docker/gateway.toml`（检索网关 `search-gateway` 完整配置，含连接池、超时与可选 `[embedding]`）；
  - `deploy/docker/env.example` → `deploy/docker/.env`（仅作密钥与可选构建镜像加速 `CARGO_MIRROR`/`GOPROXY` 补充）。
- 若缺少 `deploy/docker/certs/`，调用 `openssl` 为内部 `search-gateway` 生成本地 CA 与 SAN 证书（保持完整 HTTPS 证书+域名校验）；
- 启动 `redis`、`postgres`，自动执行 `search-gateway migrate` 对齐数据库 Schema 版本，再拉起 `search-gateway` 与 `aginix`，等待 `http://127.0.0.1:8080/readyz` 就绪。

2. 运行端到端冒烟测试：

```bash
./deploy/docker/smoke-test.sh
```

冒烟测试会验证 `/healthz`、`/readyz`、`/metrics`、未鉴权 403、向 Redis 签发真实加密 Session、调用 `/v1/search` 与 `/rpc` 查出 PostgreSQL 文档且严格隔离 `tenant-other` 跨租户文档。

3. 启动完整本地栈（含 Web 控制台 + 完整可观测栈）：

若需要把 OTLP 链路同时上报到 `otel-collector` / Tempo，在 `deploy/docker/server.toml`、`gateway.toml`、`console.toml` 中取消 `[observability]` 下 `otlp_endpoint = "http://otel-collector:4318/v1/traces"` 的注释，然后执行：

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.console.yml \
  -f docker-compose.observability.yml \
  --env-file deploy/docker/.env \
  --profile console \
  --profile observability \
  up -d
```

常用本地入口：
- Web 控制台：`https://localhost:8444`（经 Nginx）或 `http://127.0.0.1:8090`；开发模式可用以下命令生成临时管理员 Session Token：
  `docker compose -f docker-compose.yml -f docker-compose.console.yml --env-file deploy/docker/.env exec -T aginix /usr/local/bin/mint_local_session --config /etc/aginix/server.toml`
- Grafana 模板大盘：`http://127.0.0.1:3000/d/aginix-overview`（默认匿名只读，编辑账号 `admin` / `admin`）
- Prometheus：`http://127.0.0.1:9090`（抓取目标 `/targets`，SLO 告警 `/alerts`）

4. 写入、上传文件或删除自定义文档（亦可携带 `agx_` 租户 API Key 经 `aginix-server` `/v1/documents*` 代理调用）：

```bash
# 写入单条（或传入 {"documents": [...]} 批量写入，最多 100 条/批）
curl -fsS --cacert deploy/docker/certs/ca.pem -X POST https://localhost:8443/v1/documents \
  -H "Authorization: Bearer local-dev-search-key" \
  -H "Content-Type: application/json" \
  -d '{"id":"doc-custom-1","tenant_id":"tenant-local","data_scope":"docs","title":"自定义知识库文档","content":"写入真实 PostgreSQL 供 Aginix 实时检索"}'

# 上传原生 PDF / DOCX / MD / HTML / TXT（单文件 <= 10 MiB，自动按标题切片）
curl -fsS --cacert deploy/docker/certs/ca.pem -X POST https://localhost:8443/v1/documents/upload \
  -H "Authorization: Bearer local-dev-search-key" \
  -F "tenant_id=tenant-local" -F "data_scope=docs" -F "file=@README.md"

# 删除文档
curl -fsS --cacert deploy/docker/certs/ca.pem -X DELETE "https://localhost:8443/v1/documents/doc-custom-1?tenant_id=tenant-local" \
  -H "Authorization: Bearer local-dev-search-key"
```

## 数据库迁移与镜像重建 SOP

当需要更新镜像或按自定义 Embedding 维度对齐本地 PostgreSQL 时，请按以下顺序操作：

1. **先核对存量向量维度（关键）**：

```bash
docker compose --env-file deploy/docker/.env exec -T postgres \
  psql -U aginix -d aginix -c "SELECT count(*) AS docs, array_agg(DISTINCT vector_dims(embedding)) AS dims FROM documents;"
```

- 若使用的是非 1536 维 Embedding 模型（如阿里云 `text-embedding-v4` 默认 `1024` 维），务必在迁移前于 `deploy/docker/gateway.toml` 添加 `[vector] embedding_dims = 1024`，否则 `0002` 迁移将按默认 `1536` 维建 HNSW 索引并清空不匹配的存量向量。

2. **补齐增量配置键（保留你的已有定制）**：
   - 在 `deploy/docker/server.toml` 与 `deploy/docker/gateway.toml` 的 `[control_plane]` 下均补齐 `api_key_hmac_key_ref = "env:AGINIX_API_KEY_HMAC_KEY"`；
   - 在 `deploy/docker/console.toml` 的 `[upstream.search_gateway]` 下补齐 `max_kb_upload_bytes = 12582912`。
3. **重编镜像、执行版本化迁移并强制重建应用与 Nginx（使最新 SSE / 上传 / OIDC 路由生效）**：

```bash
COMPOSE_CMD="docker compose -f docker-compose.yml -f docker-compose.console.yml -f docker-compose.observability.yml --env-file deploy/docker/.env --profile console --profile observability"
$COMPOSE_CMD build search-gateway web-console aginix
$COMPOSE_CMD run --rm search-gateway migrate --config /etc/search-gateway/gateway.toml
$COMPOSE_CMD up -d --force-recreate search-gateway aginix web-console nginx
```

4. **校验迁移与切片回填结果**：确认 `schema_migrations` 为 `version = 4, dirty = f` 且存量向量无损：

```bash
docker compose --env-file deploy/docker/.env exec -T postgres \
  psql -U aginix -d aginix -c "SELECT * FROM schema_migrations ORDER BY version;" \
  -c "SELECT count(*) AS chunks, count(embedding) AS embedded, array_agg(DISTINCT vector_dims(embedding)) AS dims FROM document_chunks;"
```

## 端到端功能验收 SOP

> 若终端设置了全局 `HTTP_PROXY`/`HTTPS_PROXY`，对 `127.0.0.1` / `localhost` 的 `curl` 请附加 `--noproxy '*'`。

1. **基础健康与同步检索 / RPC 冒烟**：

```bash
./deploy/docker/smoke-test.sh
curl --noproxy '*' -fsSk https://localhost:8444/api/v1/auth/config
curl --noproxy '*' -fsS http://127.0.0.1:8080/v1/auth/providers
curl --noproxy '*' -fsS http://127.0.0.1:8090/readyz
```

2. **SSE 流式问答验证（经 Nginx `:8444`，确认 `text/event-stream` 与分阶段事件顺序）**：

```bash
SESSION_TOK="$(docker compose --env-file deploy/docker/.env exec -T aginix /usr/local/bin/mint_local_session --config /etc/aginix/server.toml)"
curl --noproxy '*' -fsSk -N -X POST https://localhost:8444/v1/search/stream \
  -H "Authorization: Bearer $SESSION_TOK" \
  -H "Content-Type: application/json" \
  -d '{"query":"PostgreSQL 检索","limit":3,"answer_mode":false}'
# 预期按序输出: event: meta -> event: hits -> event: done（去掉 answer_mode:false 时会额外流式输出 event: delta）
```

3. **租户 `agx_` API Key + 文件上传切片 + Redis 即时吊销闭环**：

```bash
CP_KEY="${AGINIX_CONTROL_PLANE_API_KEY:-local-dev-control-plane-key}"

# (a) 确保 tenant-local 已在控制面注册（未注册直接签发 API Key 会返回 404 tenant_not_found）
curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem -X POST https://127.0.0.1:8443/internal/v1/control-plane/tenants \
  -H "Authorization: Bearer $CP_KEY" -H "Content-Type: application/json" \
  -d '{"tenant_id":"tenant-local","display_name":"Local Dev Tenant","status":"active"}'

# (b) 签发最小权限租户 API Key（等待 <= sync_interval_secs=5s 同步至 aginix-server）
KEY_JSON="$(curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem -X POST https://127.0.0.1:8443/internal/v1/control-plane/api-keys \
  -H "Authorization: Bearer $CP_KEY" -H "Content-Type: application/json" \
  -d '{"tenant_id":"tenant-local","name":"sop-verify-key","permissions":["search:read","documents:read","documents:write","documents:delete"],"data_scopes":["docs"]}')"
KEY_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["api_key"]["key_id"])' "$KEY_JSON")"
API_KEY="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["plaintext_key"])' "$KEY_JSON")"
sleep 6

# (c) 通过 aginix-server /v1/documents/upload 上传并验证中文检索、删除与秒级吊销 403
curl --noproxy '*' -fsS -X POST http://127.0.0.1:8080/v1/documents/upload \
  -H "Authorization: Bearer $API_KEY" -F "id=doc-sop-test" -F "data_scope=docs" -F "file=@README.md"
curl --noproxy '*' -fsS -X POST http://127.0.0.1:8080/v1/search \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"query":"Aginix","limit":3,"answer_mode":false}'
curl --noproxy '*' -fsS -X DELETE http://127.0.0.1:8080/v1/documents/doc-sop-test \
  -H "Authorization: Bearer $API_KEY"
curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem -X POST "https://127.0.0.1:8443/internal/v1/control-plane/api-keys/${KEY_ID}/revoke" \
  -H "Authorization: Bearer $CP_KEY" -H "Content-Type: application/json" -d '{}'
curl --noproxy '*' -fsS -X POST "http://127.0.0.1:8080/v1/admin/api-keys/${KEY_ID}/revoke" \
  -H "Authorization: Bearer $SESSION_TOK" -H "Content-Type: application/json" -d '{}'
# 再次调用必须立即返回 HTTP 403
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8080/v1/search \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" -d '{"query":"test","answer_mode":false}'
```

4. **Token 用量账本汇总校验**（仅统计实际合成 LLM 调用，`answer_mode: false` 纯检索不计费）：

```bash
curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem \
  "https://127.0.0.1:8443/internal/v1/usage/summary?tenant_id=tenant-local&days=1" \
  -H "Authorization: Bearer ${AGINIX_CONTROL_PLANE_API_KEY:-local-dev-control-plane-key}"
```

## 接入真实 OpenAI 兼容大模型、Reranker、Embedding 与 OIDC

- **Chat LLM（主/备）**：取消 `deploy/docker/server.toml` 中 `[synthesis.openai]`（及可选 `[synthesis.providers.*]`）注释并填入真实 `endpoint`、`allowed_hosts`、`model`，密钥写入 `deploy/docker/.env` 的 `AGINIX_OPENAI_API_KEY`。
- **Reranker（可选，Fail-Safe）**：取消 `deploy/docker/server.toml` 中 `[reranker]` 注释并配置 HTTPS 精排地址、白名单域名与密钥引用。
- **标准 OIDC SSO（可选）**：取消 `deploy/docker/server.toml` 中 `[[oidc.providers]]` 注释并配置 `issuer_url`、`client_id`、`client_secret_ref` 与 `groups_claim`。
- **Embedding（可选）**：取消 `deploy/docker/gateway.toml` 中 `[embedding]` 注释并填入 `endpoint`、`model`，密钥写入 `deploy/docker/.env` 的 `EMBEDDING_API_KEY`。
- 重启生效（无需重编镜像）：

```bash
docker compose --env-file deploy/docker/.env up -d aginix search-gateway
```

## 创建真实 GitHub OAuth App 指南

1. 登录 GitHub，打开 **Settings -> Developer settings -> OAuth Apps -> New OAuth App**（`https://github.com/settings/developers`）。
2. 填写表单：
   - **Application name**：`Aginix Local Dev`（任意名称）
   - **Homepage URL**：`https://<你的域名或本地反代域名>`（本地若暂未配 HTTPS 反代，可先填 `https://localhost:8080`；完整浏览器回调需通过 HTTPS 入口转发到 `aginix:8080`）
   - **Authorization callback URL**：与 `deploy/docker/server.toml` 中 `[github_oauth].redirect_uri` **完全一致**，例如 `https://<你的域名>/auth/github/callback`
3. 点击 **Register application**，记录 **Client ID**，点击 **Generate a new client secret** 生成 **Client Secret**（只显示一次）。
4. 确认你的 GitHub 账号属于某个 GitHub Organization（若没有可在 GitHub 免费新建一个组织），用于权限映射。
5. 将配置填入本地文件：
   - `deploy/docker/.env`：`AGINIX_GITHUB_CLIENT_SECRET=<你的 Client Secret>`
   - `deploy/docker/server.toml`：`[github_oauth]` 下的 `client_id`、`redirect_uri` 以及 `[[github_oauth.organization_mappings]]` 下的 `organization` 改成你的组织名。
6. 重启 `aginix` 后，浏览器访问 `GET /auth/github/start` 即可走完真实 GitHub 登录并换取 Session Token。

## 停止与清理

```bash
docker compose --env-file deploy/docker/.env logs -f aginix
./deploy/docker/down.sh            # 停止容器（保留 Redis、PostgreSQL 与审计卷）
./deploy/docker/down.sh --volumes  # 停止并清理全部本地数据卷
```

## 故障排查：异常崩溃后 `.lock` 锁文件残留

正常执行 `./deploy/docker/down.sh`（`SIGTERM`）时，`aginix-server` 会自动删除 `/var/lib/aginix` 下的 `github-revoke-outbox.log.lock` 与 `audit.log.lock`。如果因 `docker kill`、OOM 或 Docker Desktop 异常重启导致残留陈旧 `.lock` 文件而出现容器重启循环，请先确认 `aginix` 容器已停止，再执行一次性清理或清卷重建：

```bash
docker compose --env-file deploy/docker/.env stop aginix
docker compose --env-file deploy/docker/.env run --rm --entrypoint sh aginix -c 'rm -f /var/lib/aginix/*.lock'
docker compose --env-file deploy/docker/.env up -d aginix
```

## 构建生产精简镜像

```bash
docker build --target runtime -t aginix-server:local .
```
