# Aginix Kubernetes 分布式部署指南（纯原生 Kustomize）

[English](README.md) | **简体中文**

本目录提供 `aginix-server`、`search-gateway` 与 `web-console` 的无状态多副本 Kubernetes Kustomize 编排清单。默认底座（`base/` 与 `overlays/{staging,prod}/`）仅使用标准原生 Kubernetes API（`v1`、`apps/v1`、`networking.k8s.io/v1`、`autoscaling/v2`、`policy/v1`），不包含任何第三方 CRD、不包含 `PersistentVolumeClaim`，也不包含任何明文密钥。

## 目录结构

- `base/`：核心原生 K8s 底座，包含 `Namespace`、`ConfigMap`（`server.toml` / `gateway.toml` / `console.toml`）、无状态 `Deployment`（`aginix-server` / `search-gateway` / `web-console`）、`Service`、共域名四段式 `Ingress`（含 SSE 零缓冲流式入口并屏蔽公网 `/metrics`）、`HPA`、`PDB` 与零信任 `NetworkPolicy`。
- `jobs/db-migrate/`：独立数据库版本化迁移 `Job`（`job-db-migrate.yaml`），与长期演进的 `base/` / `overlays/` 解耦，避免重复 `kubectl apply -k` 触发不可变 `Job.spec.template` 冲突。
- `overlays/staging/`：预发环境覆盖（2 副本、域名 `search-staging.example.com`、较低资源与 HPA 上限）。
- `overlays/prod/`：生产环境覆盖（3 副本起步、域名 `search.example.com`、`PDB minAvailable: 2`、更高资源与受 DB 连接预算约束的 HPA 上限）。
- `addons/cert-manager/`：可选 `cert-manager` 内部 CA `Issuer` 与 `search-gateway-tls` 自动签发/续期 `Certificate`。
- `addons/servicemonitor/`：可选 Prometheus Operator `ServiceMonitor`（分别采集 `aginix-server` HTTP `/metrics` 与 `search-gateway` HTTPS `/metrics`）。
- `addons/pgbouncer/`：可选无状态 `PgBouncer` 事务池化（`pool_mode = transaction`）部署清单。

## 前置依赖

1. **PostgreSQL + `pgvector`**：需先运行独立版本化迁移 Job（`deploy/k8s/jobs/db-migrate/job-db-migrate.yaml`，通过 `kubectl apply -k deploy/k8s/jobs/db-migrate` 执行 `search-gateway migrate --config /etc/aginix/gateway.toml`；重复执行前需先删除旧 Job），确保 `schema_migrations` 处于目标版本（v4，`dirty = false`）。迁移必须直连 PostgreSQL（`pgbouncer_compat = false`），不得经由事务池化 PgBouncer。
2. **Redis Sentinel 或 Redis Cluster（推荐开启 TLS）**：用于分布式配额、GitHub OAuth State/Session 与多副本加密撤销 Outbox（`[github_oauth.revoke_outbox] backend = "redis"`）。
3. **Ingress Controller**：在边界终结 HTTPS，仅暴露业务 API、SSE 流式问答、OAuth/OIDC 与 Web Console 路由，屏蔽公网 `/metrics`，并覆写单跳 `X-Forwarded-Proto`/`X-Forwarded-Host` 头（禁止透传客户端伪造的 `Forwarded` 头）。同时确认 `NetworkPolicy` 中的 `ingress-nginx` / `monitoring` 命名空间标签与集群实际一致。

### Web Console 共域名四段式 Ingress 路由表

Web Console 与 API 共用同一公网域名（如 `search.example.com`，零 CORS），通过四个独立 `Ingress` 资源拆分路由：

| Ingress 名称 | Path 前缀 | 后端 Service | 说明 |
|---|---|---|---|
| `aginix-server` | `/v1/search`、`/v1/documents`、`/v1/auth/providers`、`/rpc`、`/auth/github/logout`、`/auth/oidc/logout` | `aginix-server:8080` | 程序化 REST / JSON-RPC / 文档管理 API 与登出（`proxy-body-size: 256k`） |
| `aginix-search-stream` | `/v1/search/stream`（`aginix-server`）、`/api/search/stream` 与 `/api/v1/search/stream`（`web-console`） | `aginix-server:8080` / `web-console:8090` | SSE 流式问答专用入口：强制 `proxy-buffering: "off"` 与 `proxy-read-timeout: "180"` |
| `web-console` | `/auth/github/start`、`/auth/github/callback`、`/auth/oidc`、`/api`、`/` | `web-console:8090` | 浏览器 GitHub OAuth / OIDC SSO 入口、BFF API 与 React SPA（`proxy-body-size: 256k`） |
| `web-console-kb-upload` | `/api/kb/documents`、`/api/kb/upload`、`/api/v1/kb/upload`（`web-console`）、`/v1/documents/upload`（`aginix-server`） | `web-console:8090` / `aginix-server:8080` | 知识库批量导入与非结构化文件（PDF/DOCX/MD/HTML/TXT）上传专用入口（`proxy-body-size: 12m`） |

> **重要**：当 `aginix-server` 启用 `[trusted_proxy]` 时，`web-console` BFF 会以单跳代理方式向 `aginix-server` 透传 `X-Forwarded-Proto: https` 与 `X-Forwarded-Host`。请确保 `base/configmap-server.yaml` 中 `[trusted_proxy].allowed_networks` 覆盖集群内 `web-console` Pod 所在网段（以及 Ingress Controller Pod CIDR）。

### Ingress Controller 转发头配置（`[trusted_proxy]` 对齐）

`aginix-server` 在 `[trusted_proxy]` 模式下要求仅接收来自单跳可信边缘代理覆写的 `X-Forwarded-Proto` 与 `X-Forwarded-Host`，并拒绝不可信的 RFC 7239 `Forwarded` 头。由于 `use-forwarded-headers` 是 `ingress-nginx` **Controller 级 ConfigMap** 键而非单 Ingress 注解，请在集群的 `ingress-nginx` Controller ConfigMap（例如 `ingress-nginx/ingress-nginx-controller`）中显式配置：

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  # 禁止信任客户端透传的 X-Forwarded-* 头，始终由 Ingress Controller 注入单跳
  # X-Forwarded-Proto / X-Forwarded-Host。
  use-forwarded-headers: "false"
  compute-full-forwarded-for: "false"
  # 引用自定义请求头 ConfigMap，清除客户端伪造的 RFC 7239 `Forwarded` 头。
  proxy-set-headers: "ingress-nginx/aginix-custom-headers"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: aginix-custom-headers
  namespace: ingress-nginx
data:
  # 置空 `Forwarded`（对应 nginx `proxy_set_header Forwarded "";`），确保不向上游透传。
  Forwarded: ""
```

若集群使用 **Envoy Gateway**，请通过等效策略配置单跳 `X-Forwarded-Proto`/`X-Forwarded-Host` 覆写（如在 `ClientTrafficPolicy` 中禁用多跳客户端 XFF 信任）并通过 `HTTPRoute` 的 `RequestHeaderModifier` 移除客户端传入的 `Forwarded` 请求头。

## 1. 准备 Kubernetes Secrets

全部敏感凭据均通过只读 Secret 卷挂载至 `/run/secrets/`，严禁写入 ConfigMap 或 Git 仓库。注意：

- `aginix_search_api_key`、`aginix_audit_api_key`、`aginix_control_plane_api_key` 与 `ingest_agent_api_key` **四者必须互不相同**（`search-gateway` 启动强制校验前三个密钥隔离）。
- 8 组 32 字节对称密钥（`oauth_state_hmac.key`、`oauth_state_aes.key`、`oauth_session_hmac.key`、`oauth_session_aes.key`、`audit_redaction_hmac.key`、`aginix_api_key_hmac.key`、`web_console_cookie_aes.key`、`ingest_agent_secret_aes.key`）必须为 **互不相同的 64 位十六进制编码（32 字节）**；其中 `aginix_api_key_hmac.key` 由 `aginix-server` 与 `search-gateway` 共同挂载用于 `agx_` 租户 API Key HMAC-SHA256 校验。
- 可选能力凭据：若在 `deploy/k8s/base/configmap-server.yaml` 中启用 `[reranker]` 或 `[[oidc.providers]]`（例如 `provider_id = "okta"`），需在 `aginix-secrets` 中补充对应的 `aginix_rerank_api_key`、`oidc_okta_client_secret` 键，并取消注释 `deploy/k8s/base/deployment-aginix-server.yaml` 中 `volumes[name=secrets].secret.items` 对应的挂载项，使其分别挂载至 `/run/secrets/aginix_rerank_api_key` 与 `/run/secrets/oidc_okta_client_secret`。

```bash
kubectl create namespace aginix --dry-run=client -o yaml | kubectl apply -f -

# 1) 应用与密钥 Secret（生产环境建议使用 External Secrets Operator / KMS 注入同名 Secret）
kubectl -n aginix create secret generic aginix-secrets \
  --from-literal=aginix_search_api_key="$(openssl rand -hex 24)" \
  --from-literal=aginix_audit_api_key="$(openssl rand -hex 24)" \
  --from-literal=aginix_control_plane_api_key="$(openssl rand -hex 24)" \
  --from-literal=aginix_redis_password="REPLACE_WITH_REDIS_PASSWORD" \
  --from-literal=aginix_github_client_secret="REPLACE_WITH_GITHUB_CLIENT_SECRET" \
  --from-literal=oauth_state_hmac.key="$(openssl rand -hex 32)" \
  --from-literal=oauth_state_aes.key="$(openssl rand -hex 32)" \
  --from-literal=oauth_session_hmac.key="$(openssl rand -hex 32)" \
  --from-literal=oauth_session_aes.key="$(openssl rand -hex 32)" \
  --from-literal=audit_redaction_hmac.key="$(openssl rand -hex 32)" \
  --from-literal=aginix_api_key_hmac.key="$(openssl rand -hex 32)" \
  --from-literal=web_console_cookie_aes.key="$(openssl rand -hex 32)" \
  --from-literal=ingest_agent_api_key="$(openssl rand -hex 24)" \
  --from-literal=ingest_agent_secret_aes.key="$(openssl rand -hex 32)" \
  --from-literal=database_url="postgresql://aginix@postgres.database.svc.cluster.local:5432/aginix?sslmode=require" \
  --from-literal=postgres_password="REPLACE_WITH_POSTGRES_PASSWORD"

# 可选：启用 [reranker] 或 [[oidc.providers]] 时，在上述命令中追加：
#   --from-literal=aginix_rerank_api_key="REPLACE_WITH_RERANK_API_KEY" \
#   --from-literal=oidc_okta_client_secret="REPLACE_WITH_OIDC_CLIENT_SECRET"
#
# 2) 内部 CA 证书（aginix-server 校验 search-gateway HTTPS 证书）
kubectl -n aginix create secret generic aginix-internal-ca \
  --from-file=ca.pem=./ca.pem

# 3) search-gateway 服务端 TLS 证书（SAN 需包含 search-gateway.aginix.svc.cluster.local）
#    若启用 addons/cert-manager，可由 cert-manager 自动维护此 Secret；网关支持证书文件热轮转。
kubectl -n aginix create secret tls search-gateway-tls \
  --cert=./gateway.crt \
  --key=./gateway.key

# 4) 公网 Ingress TLS 证书（匹配 search-staging.example.com 或 search.example.com）
kubectl -n aginix create secret tls aginix-public-tls \
  --cert=./public.crt \
  --key=./public.key
```

## 2. 离线渲染与 `--check-config` 预检

在变更 ConfigMap 或升级镜像前，先渲染清单并对配置模板执行离线校验：

```bash
# 渲染基础与各环境清单（无需集群连接）
kubectl kustomize deploy/k8s/base > /dev/null
kubectl kustomize deploy/k8s/overlays/staging > /dev/null
kubectl kustomize deploy/k8s/overlays/prod > /dev/null
kubectl kustomize deploy/k8s/jobs/db-migrate > /dev/null

# 离线校验服务端与网关配置（在挂载目标 Secret 与 CA 的环境中执行）
aginix-server --config /etc/aginix/server.toml --check-config
search-gateway --config /etc/search-gateway/gateway.toml --check-config
```

## 3. 部署与可选 Addons

> **首次部署与升级顺序说明**：`deploy/k8s/jobs/db-migrate` 中的迁移 Job 会同时挂载 `ConfigMap`（`search-gateway-config`）与 `Secret`（`aginix-secrets`）。
> - **全新集群首次安装**：需先确保 `Namespace`（`aginix`）、第 1 节创建的 `Secret`（`aginix-secrets`）以及 `ConfigMap`（`search-gateway-config`，可先执行 `kubectl apply -f deploy/k8s/base/configmap-gateway.yaml` 或提前下发对应环境 overlay 中的 `search-gateway-config` ConfigMap）均已存在，再应用 `deploy/k8s/jobs/db-migrate` 并等待迁移完成，随后部署环境 overlay。
> - **已有集群升级**：若 `search-gateway-config` 与 `aginix-secrets` 已存在于集群中，可直接先执行 `deploy/k8s/jobs/db-migrate` 完成数据库迁移，再滚动应用目标环境 overlay。
> - **存量向量维度核对**：若集群 PostgreSQL 已有存量 `documents.embedding`，运行 `jobs/db-migrate` 前务必确认 `configmap-gateway.yaml` 中 `[vector] embedding_dims` 与存量向量及当前 Embedding 模型维度一致（范围 `64..=2000`，默认 `1536`）。

```bash
# 全新集群首次安装：在执行 db-migrate 前先确保 search-gateway-config 已创建（已有集群升级可跳过）
kubectl apply -f deploy/k8s/base/configmap-gateway.yaml

# 升级前先执行独立数据库迁移 Job（重复运行前先删除同名旧 Job，避免不可变 Job spec 冲突）
kubectl -n aginix delete job search-gateway-db-migrate --ignore-not-found
kubectl apply -k deploy/k8s/jobs/db-migrate
kubectl -n aginix wait --for=condition=complete job/search-gateway-db-migrate --timeout=600s

# 部署 Staging 或 Prod 底座（生产部署请在 overlay 的 Kustomize `images:` 中固定不可变版本标签或镜像摘要，避免使用 `:latest`）
kubectl apply -k deploy/k8s/overlays/staging
# 或
kubectl apply -k deploy/k8s/overlays/prod

# 可选：在已安装 cert-manager 的集群启用内部证书自动续期
# 需先创建包含 CA 证书与私钥的 Secret `aginix-internal-ca-keypair`
kubectl apply -k deploy/k8s/addons/cert-manager

# 可选：在已安装 Prometheus Operator 的集群启用指标采集
kubectl apply -k deploy/k8s/addons/servicemonitor

# 可选：在高副本数场景部署无状态 PgBouncer
# 需先创建包含 `userlist.txt` 的 Secret `pgbouncer-auth` 以及服务端 TLS Secret `pgbouncer-tls`（SAN 需包含 pgbouncer.aginix.svc.cluster.local）
kubectl -n aginix create secret generic pgbouncer-auth --from-file=userlist.txt=./userlist.txt
kubectl -n aginix create secret tls pgbouncer-tls --cert=./pgbouncer.crt --key=./pgbouncer.key
kubectl apply -k deploy/k8s/addons/pgbouncer
```

启用 `addons/pgbouncer` 后，PgBouncer 通过 `pgbouncer-tls`（`client_tls_sslmode = require`）与上游 `server_tls_sslmode = require` 保持端到端 TLS 加密，因此 `database_url` 指向 `pgbouncer.aginix.svc.cluster.local:6432` 时可继续保留 `?sslmode=require`，并在 `gateway.toml` 中设置 `[database] pgbouncer_compat = true`（关闭 `pgxpool` 服务端 prepared statement 缓存以兼容事务池化模式）。该 addon 已内置配套的 `NetworkPolicy`（`name: pgbouncer`），在 `base/` 的 `default-deny-all` 基础上仅允许 `aginix` 命名空间内的 `search-gateway` Pod 访问 TCP `6432`，且仅放行 DNS（UDP/TCP `53`）与 PostgreSQL（TCP `5432`）出站流量。

在正式发布前，请务必在环境 overlay 的 `kustomization.yaml` 中使用 Kustomize `images:` 字段（或 `kustomize edit set image`）将 `aginix-server`、`search-gateway`（以及可选 `pgbouncer`）固定到具体的不可变版本标签或 `@sha256:...` 镜像摘要。

## 4. 滚动升级、优雅排空与容量预算

- **零中断滚动发布**：两端 `Deployment` 均配置 `maxUnavailable: 0, maxSurge: 1`，并配合 `PDB`（Prod `minAvailable: 2`）与跨 AZ/节点 `topologySpreadConstraints`。
- **优雅排空时序预算**：
  - `aginix-server`：`pre_drain_delay_secs (5s)` + `drain_timeout_secs (30s)` + `force_stop_timeout_secs (5s)` = `40s` < `terminationGracePeriodSeconds (45s)`。收到 `SIGTERM` 后先令 `/readyz` 返回 `503` 等待 kube-proxy/EndpointSlice 摘流，再停止接收新连接并排空在途请求。
  - `search-gateway`：`pre_drain_delay_secs (5s)` + `drain_timeout_secs (20s)` = `25s` < `terminationGracePeriodSeconds (35s)`。
- **L4 ClusterIP 负载均衡**：`aginix-server` 对 `search-gateway` 启用 `http1_only = true` 与 `pool_idle_timeout_secs = 30`，同时 `search-gateway` 配置 `max_connection_age_secs = 60` 主动响应 `Connection: close`，防止扩容后长连接黏连旧 Pod。
- **TLS 证书热轮转**：更新 `search-gateway-tls` Secret 后，kubelet 原子刷新 `/certs/tls.crt` 与 `/certs/tls.key`，`search-gateway` 自动热加载新证书，无需重启 Pod。
- **数据库连接池预算**：每个 `search-gateway` 副本最多占用 `database.pool_max + audit.pool_max` 条连接（默认 `16 + 4 = 20`）。在 Prod 覆盖下 `HPA maxReplicas = 10` 时，总连接上限为 `10 * 20 = 200`，请确保小于 PostgreSQL `max_connections`（或接入 `addons/pgbouncer`）。

## 5. 发布后验收与回滚 SOP

### 发布后验收清单

```bash
# 1) 确认迁移 Job 成功且三个无状态 Deployment 全部 Ready
kubectl -n aginix get job search-gateway-db-migrate
kubectl -n aginix rollout status deployment/search-gateway --timeout=180s
kubectl -n aginix rollout status deployment/aginix-server --timeout=180s
kubectl -n aginix rollout status deployment/web-console --timeout=180s

# 2) 确认公网入口探针/登录配置正常，且公网 /metrics 已屏蔽（应返回 404/403）
DOMAIN="search-staging.example.com"
curl -fsS "https://${DOMAIN}/api/v1/auth/config"
curl -fsS "https://${DOMAIN}/v1/auth/providers"
curl -sS -o /dev/null -w "public /metrics HTTP %{http_code}\n" "https://${DOMAIN}/metrics"

# 3) 使用有效 Bearer Token 验证同步检索与 SSE 零缓冲流式输出（应逐帧返回 meta -> hits -> delta/done）
curl -fsS -N -X POST "https://${DOMAIN}/v1/search/stream" \
  -H "Authorization: Bearer ${AGINIX_TEST_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"query":"smoke","limit":3,"answer_mode":false}'
```

- 若配置了 `addons/servicemonitor`，在 Prometheus `/targets` 确认 `aginix-server`、`search-gateway`、`web-console` 均为 `UP`，且 `aginix_readyz_status == 1`。
- 在 Web Console `/kb` 上传小体积 `.md`/`.pdf` 验证 `web-console-kb-upload` Ingress 正常，在 `/tenants` 验证租户 API Key 创建与即时吊销，在 `/quota` 与 `/traces` 确认用量账本与 W3C 链路正常入库。

### 回滚指引

- **应用层回滚**：三个服务均为无状态镜像，可直接回退对应 Deployment：
  ```bash
  kubectl -n aginix rollout undo deployment/web-console
  kubectl -n aginix rollout undo deployment/aginix-server
  kubectl -n aginix rollout undo deployment/search-gateway
  ```
- **数据库迁移注意**：`search-gateway migrate` 为前向演进迁移；若新版本包含 Schema 变更（如 `0002`–`0004`），升级前须保留 PostgreSQL 快照/PITR 备份，切勿在未评估兼容性前直接回退 `search-gateway` 到不匹配 `TargetSchemaVersion` 的旧镜像（旧版或新版启动均会校验 `schema_migrations` 门禁）。
