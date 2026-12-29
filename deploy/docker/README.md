# Aginix Local Docker Compose Deployment & Verification Guide

**English** | [简体中文](README.zh-CN.md)

For full system architecture, request sequences, and component details, see [docs/deployment-architecture.md](../../docs/deployment-architecture.md).

```mermaid
flowchart LR
    Client["Callers / Probes"] -->|"HTTP :8080"| Aginix["aginix-server (Rust)"]
    Browser["Browser (Optional)"] -->|"HTTPS :8444"| Nginx["Nginx + web-console (:8090)"]
    Nginx --> Aginix
    Nginx --> GW
    Aginix -->|"Redis :6379"| Redis[("Redis 7")]
    Aginix -->|"HTTPS :8443"| GW["search-gateway (Go)"]
    GW -->|"SQL :5432"| PG[("PostgreSQL 16 + pgvector")]
    Aginix -.->|"Optional HTTPS"| LLM["Chat LLM / Reranker / OIDC"]
    GW -.->|"Optional HTTPS"| Embed["Embedding API"]
```

This directory provides a real-dependency (zero-mock) local Docker Compose stack with four core containers:

- **`redis`** (`redis:7-alpine`): distributed quota leases, OAuth/OIDC state, encrypted v2 sessions, API key instant-revocation blacklist, and real-time token budget counters.
- **`postgres`** (`pgvector/pgvector:pg16`): PostgreSQL 16 + `pgvector` initialized via `init.sql` and `search-gateway migrate` with `schema_migrations`, parent-child `documents`/`document_chunks` (CJK GIN + fixed-dim `vector(N)` HNSW), control-plane tables, `token_usage_ledger`, `audit_events`, and `trace_spans`.
- **`search-gateway`** (`services/search-gateway/`, Go + Gin + `pgxpool`): HTTPS retrieval and ingest gateway providing dual-path CJK FTS + HNSW RRF fusion (SQL ACL pushdown), `POST /v1/documents`, native PDF/DOCX/MD/HTML/TXT upload & heading chunking (`POST /v1/documents/upload`, `10 MiB` max file size), `SKIP LOCKED` embedding jobs, and control-plane/audit/usage/trace APIs.
- **`aginix`** (root `Dockerfile` `local-dev` stage): runs `aginix-server` with `/healthz`, `/readyz`, `/metrics`, `/v1/search`, SSE `/v1/search/stream`, `/v1/documents*` tenant proxy, `/rpc`, and OIDC/GitHub auth.

Two optional local profiles are also included:

- **Web Console (`--profile console` + `docker-compose.console.yml`)**: starts `web-console` (`:8090`, Go BFF + embedded React SPA) and `nginx` (`https://localhost:8444`) with OIDC/GitHub or Dev Session login covering `/search`, `/kb`, `/audit`, `/quota`, `/eval`, `/ops`, `/traces`, `/policies`, `/tenants`, and `/models`.
- **Observability Stack (`--profile observability` + `docker-compose.observability.yml`)**: starts `otel-collector` (`:4317`/`:4318`), `tempo` (`:3200`), `prometheus` (`:9090` with Exemplars + SLO alerts), and `grafana` (`http://127.0.0.1:3000/d/aginix-overview`). See [deploy/observability/README.md](../observability/README.md).

## Quick Start

1. Start Docker Desktop and run the bootstrap script from the repository root:

```bash
./deploy/docker/up.sh
```

The script automatically:
- Copies missing gitignored runtime configs from `*.example.*` templates (`server.toml`, `gateway.toml`, `.env`);
- Generates a local CA and SAN TLS certificate in `deploy/docker/certs/` so `aginix-server` <-> `search-gateway` preserves strict HTTPS certificate and hostname verification;
- Starts `redis` and `postgres`, runs `search-gateway migrate` to align schema version, starts `search-gateway` and `aginix`, and waits for `http://127.0.0.1:8080/readyz`.

2. Run the end-to-end smoke test:

```bash
./deploy/docker/smoke-test.sh
```

This verifies `/healthz`, `/readyz`, `/metrics`, unauthenticated `403`, minting an encrypted v2 Redis session, `/v1/search`, and Chinese multi-term `/rpc` retrieval while isolating `tenant-other`.

3. Start the full local stack (including Web Console and Observability):

To also export OTLP traces to `otel-collector` / Tempo, uncomment `otlp_endpoint = "http://otel-collector:4318/v1/traces"` under `[observability]` in `server.toml`, `gateway.toml`, and `console.toml`, then run:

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

Local entry points:
- Web Console: `https://localhost:8444` (via Nginx) or `http://127.0.0.1:8090`. Mint a temporary local admin Dev Session token with:
  `docker compose -f docker-compose.yml -f docker-compose.console.yml --env-file deploy/docker/.env exec -T aginix /usr/local/bin/mint_local_session --config /etc/aginix/server.toml`
- Grafana dashboard: `http://127.0.0.1:3000/d/aginix-overview` (anonymous read-only; edit credentials `admin` / `admin`)
- Prometheus: `http://127.0.0.1:9090` (`/targets`, `/alerts`)

4. Write, upload, or delete documents (also accessible via `aginix-server` `/v1/documents*` with an `agx_` tenant API key):

```bash
# Upsert one document (or {"documents": [...]} up to 100/batch)
curl -fsS --cacert deploy/docker/certs/ca.pem -X POST https://localhost:8443/v1/documents \
  -H "Authorization: Bearer local-dev-search-key" \
  -H "Content-Type: application/json" \
  -d '{"id":"doc-custom-1","tenant_id":"tenant-local","data_scope":"docs","title":"Custom Knowledge Doc","content":"Indexed in PostgreSQL for Aginix hybrid retrieval"}'

# Upload native PDF / DOCX / MD / HTML / TXT (<= 10 MiB, heading-chunked)
curl -fsS --cacert deploy/docker/certs/ca.pem -X POST https://localhost:8443/v1/documents/upload \
  -H "Authorization: Bearer local-dev-search-key" \
  -F "tenant_id=tenant-local" -F "data_scope=docs" -F "file=@README.md"

# Delete document
curl -fsS --cacert deploy/docker/certs/ca.pem -X DELETE "https://localhost:8443/v1/documents/doc-custom-1?tenant_id=tenant-local" \
  -H "Authorization: Bearer local-dev-search-key"
```

## Database Migration & Rebuild SOP

When updating images or aligning a local PostgreSQL instance with a custom embedding dimension:

1. **Verify existing embedding dimensions before running migrations**:

```bash
docker compose --env-file deploy/docker/.env exec -T postgres \
  psql -U aginix -d aginix -c "SELECT count(*) AS docs, array_agg(DISTINCT vector_dims(embedding)) AS dims FROM documents;"
```

- If your embedding model uses a non-1536 dimension (for example `1024`), set `[vector] embedding_dims = 1024` in `deploy/docker/gateway.toml` before running `search-gateway migrate` so HNSW indexes and backfilled chunks preserve all vectors cleanly.

2. **Ensure shared HMAC & upload settings are present**:
   - Configure `api_key_hmac_key_ref = "env:AGINIX_API_KEY_HMAC_KEY"` under `[control_plane]` in both `server.toml` and `gateway.toml`.
   - Set `max_kb_upload_bytes = 12582912` under `[upstream.search_gateway]` in `console.toml`.

3. **Rebuild images, run migrations, and recreate app + Nginx containers**:

```bash
COMPOSE_CMD="docker compose -f docker-compose.yml -f docker-compose.console.yml -f docker-compose.observability.yml --env-file deploy/docker/.env --profile console --profile observability"
$COMPOSE_CMD build search-gateway web-console aginix
$COMPOSE_CMD run --rm search-gateway migrate --config /etc/search-gateway/gateway.toml
$COMPOSE_CMD up -d --force-recreate search-gateway aginix web-console nginx
```

4. **Verify schema version and chunk backfill** (`version = 4, dirty = f`):

```bash
docker compose --env-file deploy/docker/.env exec -T postgres \
  psql -U aginix -d aginix -c "SELECT * FROM schema_migrations ORDER BY version;" \
  -c "SELECT count(*) AS chunks, count(embedding) AS embedded, array_agg(DISTINCT vector_dims(embedding)) AS dims FROM document_chunks;"
```

## End-to-End Verification SOP

> If your shell exports `HTTP_PROXY` / `HTTPS_PROXY`, pass `--noproxy '*'` to `curl` for `127.0.0.1` / `localhost` requests.

1. **Health, auth config & sync search/RPC smoke**:

```bash
./deploy/docker/smoke-test.sh
curl --noproxy '*' -fsSk https://localhost:8444/api/v1/auth/config
curl --noproxy '*' -fsS http://127.0.0.1:8080/v1/auth/providers
curl --noproxy '*' -fsS http://127.0.0.1:8090/readyz
```

2. **SSE streaming search via Nginx `:8444`**:

```bash
SESSION_TOK="$(docker compose --env-file deploy/docker/.env exec -T aginix /usr/local/bin/mint_local_session --config /etc/aginix/server.toml)"
curl --noproxy '*' -fsSk -N -X POST https://localhost:8444/v1/search/stream \
  -H "Authorization: Bearer $SESSION_TOK" \
  -H "Content-Type: application/json" \
  -d '{"query":"PostgreSQL retrieval","limit":3,"answer_mode":false}'
# Expected order: event: meta -> event: hits -> event: done (plus event: delta when answer_mode != false)
```

3. **Tenant `agx_` API key, file upload proxy & instant Redis revocation (`403`)**:

```bash
CP_KEY="${AGINIX_CONTROL_PLANE_API_KEY:-local-dev-control-plane-key}"

# (a) Register tenant-local in control plane (required before issuing API keys)
curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem -X POST https://127.0.0.1:8443/internal/v1/control-plane/tenants \
  -H "Authorization: Bearer $CP_KEY" -H "Content-Type: application/json" \
  -d '{"tenant_id":"tenant-local","display_name":"Local Dev Tenant","status":"active"}'

# (b) Issue a least-privilege tenant API key and allow snapshot sync (<= sync_interval_secs)
KEY_JSON="$(curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem -X POST https://127.0.0.1:8443/internal/v1/control-plane/api-keys \
  -H "Authorization: Bearer $CP_KEY" -H "Content-Type: application/json" \
  -d '{"tenant_id":"tenant-local","name":"sop-verify-key","permissions":["search:read","documents:read","documents:write","documents:delete"],"data_scopes":["docs"]}')"
KEY_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["api_key"]["key_id"])' "$KEY_JSON")"
API_KEY="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["plaintext_key"])' "$KEY_JSON")"
sleep 6

# (c) Upload, search, delete, revoke, and verify immediate HTTP 403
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
curl --noproxy '*' -sS -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8080/v1/search \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" -d '{"query":"test","answer_mode":false}'
```

4. **Token usage ledger summary** (bills synthesis LLM calls only; `answer_mode: false` is never billed):

```bash
curl --noproxy '*' -fsS --cacert deploy/docker/certs/ca.pem \
  "https://127.0.0.1:8443/internal/v1/usage/summary?tenant_id=tenant-local&days=1" \
  -H "Authorization: Bearer ${AGINIX_CONTROL_PLANE_API_KEY:-local-dev-control-plane-key}"
```

## Connecting Real LLM, Reranker, Embedding & OIDC Providers

- **Chat LLM (Primary + Fallback)**: uncomment `[synthesis.openai]` (and optional `[synthesis.providers.*]`) in `deploy/docker/server.toml` and set `AGINIX_OPENAI_API_KEY` in `deploy/docker/.env`.
- **Reranker (Optional, Fail-Safe)**: uncomment `[reranker]` in `deploy/docker/server.toml` with HTTPS endpoint, exact `allowed_hosts`, and secret ref.
- **Standard OIDC SSO (Optional)**: uncomment `[[oidc.providers]]` in `deploy/docker/server.toml` with `issuer`, `discovery_url`, `client_id`, `client_secret_ref`, and `groups_claim`.
- **Embedding (Optional)**: uncomment `[embedding]` in `deploy/docker/gateway.toml` and set `EMBEDDING_API_KEY` in `deploy/docker/.env`.
- Restart without rebuilding images:

```bash
docker compose --env-file deploy/docker/.env up -d aginix search-gateway
```

## Creating a GitHub OAuth App

1. Open GitHub **Settings -> Developer settings -> OAuth Apps -> New OAuth App** (`https://github.com/settings/developers`).
2. Set **Authorization callback URL** to match `[github_oauth].redirect_uri` in `deploy/docker/server.toml` exactly (for example `https://localhost:8444/auth/github/callback`).
3. Ensure your GitHub account belongs to a GitHub Organization for role mapping.
4. Put `AGINIX_GITHUB_CLIENT_SECRET` in `deploy/docker/.env`, update `client_id`, `redirect_uri`, and `[[github_oauth.organization_mappings]]` in `deploy/docker/server.toml`, and restart `aginix`.

## Stopping, Cleanup & Troubleshooting

```bash
docker compose --env-file deploy/docker/.env logs -f aginix
./deploy/docker/down.sh            # Stop containers (keep volumes)
./deploy/docker/down.sh --volumes  # Stop and wipe local data volumes
```

**Stale `.lock` recovery (file outbox / file audit mode only)**: if `docker kill` or OOM leaves stale `/var/lib/aginix/*.lock` files, confirm `aginix` is stopped and clear them once:

```bash
docker compose --env-file deploy/docker/.env stop aginix
docker compose --env-file deploy/docker/.env run --rm --entrypoint sh aginix -c 'rm -f /var/lib/aginix/*.lock'
docker compose --env-file deploy/docker/.env up -d aginix
```

**Build production slim image**:

```bash
docker build --target runtime -t aginix-server:local .
```
