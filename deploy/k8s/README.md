# Aginix Kubernetes Multi-Replica Deployment Guide (Native Kustomize)

**English** | [简体中文](README.zh-CN.md)

This directory contains stateless multi-replica Kubernetes Kustomize manifests for `aginix-server`, `search-gateway`, and `web-console`. The core stack (`base/` and `overlays/{staging,prod}/`) uses standard native Kubernetes APIs only (`v1`, `apps/v1`, `networking.k8s.io/v1`, `autoscaling/v2`, `policy/v1`), with zero third-party CRDs, zero PVCs, and zero plaintext secrets.

## Directory Layout

- `base/`: core Kubernetes manifests — `Namespace`, `ConfigMap` (`server.toml` / `gateway.toml` / `console.toml`), stateless `Deployment`s, `Service`s, four-part shared-domain `Ingress` (with SSE zero-buffering and blocked public `/metrics`), `HPA`, `PDB`, and zero-trust `NetworkPolicy`.
- `jobs/db-migrate/`: standalone pre-deploy database migration `Job` (`job-db-migrate.yaml`), decoupled from `base/` and `overlays/` so repeated `kubectl apply -k` runs never collide on immutable `Job.spec.template`.
- `overlays/staging/`: staging overlay (2 replicas, `search-staging.example.com`, lower resource & HPA bounds).
- `overlays/prod/`: production overlay (3 replicas minimum, `search.example.com`, `PDB minAvailable: 2`, DB-connection-bounded HPA).
- `addons/cert-manager/`: optional `cert-manager` internal CA `Issuer` & auto-renewing `search-gateway-tls` `Certificate`.
- `addons/servicemonitor/`: optional Prometheus Operator `ServiceMonitor` resources for `/metrics`.
- `addons/pgbouncer/`: optional stateless end-to-end TLS `PgBouncer` (`pool_mode = transaction`).

## Prerequisites

1. **PostgreSQL + `pgvector`**: run the standalone migration Job (`kubectl apply -k deploy/k8s/jobs/db-migrate`, deleting any prior completed Job before re-running) directly against PostgreSQL (`pgbouncer_compat = false`) so `schema_migrations` reaches version `4` (`dirty = false`).
2. **Redis Sentinel or Cluster (TLS recommended)**: hosts distributed quota, OAuth/OIDC state, encrypted v2 sessions, API key revocation blacklist, real-time token budgets, and distributed GitHub revoke outbox (`backend = "redis"`).
3. **Ingress Controller**: terminates public HTTPS, exposes business/SSE/OAuth/OIDC/Console routes only, blocks public `/metrics`, and overwrites single-hop `X-Forwarded-Proto` / `X-Forwarded-Host` while stripping client-supplied `Forwarded`. Verify `NetworkPolicy` namespace labels (`ingress-nginx`, `monitoring`) match your cluster.

### Shared-Domain Four-Part Ingress Routing

| Ingress Name | Path Prefixes | Backend Service | Notes |
| --- | --- | --- | --- |
| `aginix-server` | `/v1/search`, `/v1/documents`, `/v1/auth/providers`, `/rpc`, `/auth/github/logout`, `/auth/oidc/logout` | `aginix-server:8080` | Programmatic REST / JSON-RPC / document APIs (`proxy-body-size: 256k`) |
| `aginix-search-stream` | `/v1/search/stream` (`aginix-server`), `/api/search/stream` & `/api/v1/search/stream` (`web-console`) | `aginix-server:8080` / `web-console:8090` | Dedicated SSE streaming entry: `proxy-buffering: "off"`, `proxy-read-timeout: "180"` |
| `web-console` | `/auth/github/start`, `/auth/github/callback`, `/auth/oidc`, `/api`, `/` | `web-console:8090` | Browser OAuth/OIDC SSO, BFF APIs, and React SPA (`proxy-body-size: 256k`) |
| `web-console-kb-upload` | `/api/kb/documents`, `/api/kb/upload`, `/api/v1/kb/upload` (`web-console`), `/v1/documents/upload` (`aginix-server`) | `web-console:8090` / `aginix-server:8080` | KB batch import & `10 MiB` unstructured file upload (`proxy-body-size: 12m`) |

> **Important**: when `[trusted_proxy]` is enabled on `aginix-server`, ensure `base/configmap-server.yaml` `[trusted_proxy].allowed_networks` covers both the Ingress Controller Pod CIDR and the `web-console` Pod CIDR.

### Ingress Controller Forwarded Header Alignment

Configure `ingress-nginx` at the **Controller ConfigMap** level so clients cannot spoof `X-Forwarded-*` or RFC 7239 `Forwarded`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  use-forwarded-headers: "false"
  compute-full-forwarded-for: "false"
  proxy-set-headers: "ingress-nginx/aginix-custom-headers"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: aginix-custom-headers
  namespace: ingress-nginx
data:
  Forwarded: ""
```

On **Envoy Gateway**, apply the equivalent single-hop `X-Forwarded-*` rewrite policy and strip inbound `Forwarded` headers via `HTTPRoute` `RequestHeaderModifier`.

## 1. Create Kubernetes Secrets

All credentials mount read-only under `/run/secrets/`. Enforce strict key isolation:

- `aginix_search_api_key`, `aginix_audit_api_key`, `aginix_control_plane_api_key`, and `ingest_agent_api_key` **must be distinct**.
- All eight 32-byte symmetric keys (`oauth_state_hmac.key`, `oauth_state_aes.key`, `oauth_session_hmac.key`, `oauth_session_aes.key`, `audit_redaction_hmac.key`, `aginix_api_key_hmac.key`, `web_console_cookie_aes.key`, `ingest_agent_secret_aes.key`) **must be distinct 64-hex values**. `aginix_api_key_hmac.key` is shared between `aginix-server` and `search-gateway` for `agx_` API key verification.
- Optional `[reranker]` / `[[oidc.providers]]`: add `aginix_rerank_api_key` / `oidc_okta_client_secret` to `aginix-secrets` and uncomment the matching `secret.items` entries in `deploy/k8s/base/deployment-aginix-server.yaml`.

```bash
kubectl create namespace aginix --dry-run=client -o yaml | kubectl apply -f -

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

kubectl -n aginix create secret generic aginix-internal-ca --from-file=ca.pem=./ca.pem
kubectl -n aginix create secret tls search-gateway-tls --cert=./gateway.crt --key=./gateway.key
kubectl -n aginix create secret tls aginix-public-tls --cert=./public.crt --key=./public.key
```

## 2. Offline Kustomize Render & Config Preflight

```bash
kubectl kustomize deploy/k8s/base > /dev/null
kubectl kustomize deploy/k8s/overlays/staging > /dev/null
kubectl kustomize deploy/k8s/overlays/prod > /dev/null
kubectl kustomize deploy/k8s/jobs/db-migrate > /dev/null

aginix-server --config /etc/aginix/server.toml --check-config
search-gateway --config /etc/search-gateway/gateway.toml --check-config
```

## 3. Deploy & Optional Addons

> **Ordering & dimension alignment**:
> - **Fresh cluster install**: ensure `Namespace` (`aginix`), `Secret` (`aginix-secrets`), and `ConfigMap` (`search-gateway-config`) exist before applying `deploy/k8s/jobs/db-migrate`.
> - **Existing cluster upgrade**: run `deploy/k8s/jobs/db-migrate` first, then apply the target overlay.
> - **Vector dimensions**: confirm `[vector] embedding_dims` in `configmap-gateway.yaml` matches your embedding model and any existing `documents.embedding` rows (`64..=2000`, default `1536`) before running migrations.

```bash
# Fresh cluster only: ensure search-gateway-config exists before migrating
kubectl apply -f deploy/k8s/base/configmap-gateway.yaml

# Run standalone pre-deploy database migration Job
kubectl -n aginix delete job search-gateway-db-migrate --ignore-not-found
kubectl apply -k deploy/k8s/jobs/db-migrate
kubectl -n aginix wait --for=condition=complete job/search-gateway-db-migrate --timeout=600s

# Deploy environment overlay (pin immutable image tags or @sha256 digests in overlay `images:`)
kubectl apply -k deploy/k8s/overlays/staging
# or
kubectl apply -k deploy/k8s/overlays/prod

# Optional addons
kubectl apply -k deploy/k8s/addons/cert-manager
kubectl apply -k deploy/k8s/addons/servicemonitor
# For high-replica PostgreSQL connection pooling (set [database].pgbouncer_compat = true):
kubectl -n aginix create secret generic pgbouncer-auth --from-file=userlist.txt=./userlist.txt
kubectl -n aginix create secret tls pgbouncer-tls --cert=./pgbouncer.crt --key=./pgbouncer.key
kubectl apply -k deploy/k8s/addons/pgbouncer
```

## 4. Rolling Upgrades, Graceful Draining & Connection Budgets

- **Zero-downtime rollouts**: `maxUnavailable: 0, maxSurge: 1`, `PDB`, and multi-AZ `topologySpreadConstraints`.
- **Pre-drain timing budgets**: `aginix-server` (`5s + 30s + 5s = 40s < 45s`) and `search-gateway` (`5s + 20s = 25s < 35s`) flip `/readyz` to `503` immediately on `SIGTERM` before stopping accept.
- **L4 ClusterIP rebalancing & TLS hot reload**: `http1_only = true` + `pool_idle_timeout_secs = 30` on `aginix-server` with `max_connection_age_secs = 60` and `CertReloader` on `search-gateway`.
- **PostgreSQL connection budget**: each `search-gateway` replica uses at most `database.pool_max + audit.pool_max` connections (default `20`). Prod `HPA maxReplicas = 10` caps total connections at `200`; enable `addons/pgbouncer` for larger scale.

## 5. Post-Deploy Verification & Rollback SOP

### Verification Checklist

```bash
kubectl -n aginix get job search-gateway-db-migrate
kubectl -n aginix rollout status deployment/search-gateway --timeout=180s
kubectl -n aginix rollout status deployment/aginix-server --timeout=180s
kubectl -n aginix rollout status deployment/web-console --timeout=180s

DOMAIN="search-staging.example.com"
curl -fsS "https://${DOMAIN}/api/v1/auth/config"
curl -fsS "https://${DOMAIN}/v1/auth/providers"
curl -sS -o /dev/null -w "public /metrics HTTP %{http_code}\n" "https://${DOMAIN}/metrics"  # expect 404/403

curl -fsS -N -X POST "https://${DOMAIN}/v1/search/stream" \
  -H "Authorization: Bearer ${AGINIX_TEST_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"query":"smoke","limit":3,"answer_mode":false}'
```

Verify Prometheus `/targets` (`aginix_readyz_status == 1`), file upload on `/kb`, tenant API key issuance/revocation on `/tenants`, and usage/trace ingestion on `/quota` and `/traces`.

### Rollback Procedure

- **Stateless application rollback**:
  ```bash
  kubectl -n aginix rollout undo deployment/web-console
  kubectl -n aginix rollout undo deployment/aginix-server
  kubectl -n aginix rollout undo deployment/search-gateway
  ```
- **Schema migrations**: `search-gateway migrate` is forward-only; always retain a PostgreSQL snapshot/PITR backup before schema upgrades and never roll `search-gateway` back to a binary whose `TargetSchemaVersion` does not match `schema_migrations`.
