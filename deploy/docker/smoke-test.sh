#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

PORT="8080"
if [[ -f "$ENV_FILE" ]]; then
  P="$(grep -E '^AGINIX_PORT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- | tr -d "\"'\r " || true)"
  PORT="${P:-8080}"
fi
BASE_URL="${AGINIX_BASE_URL:-http://127.0.0.1:${PORT}}"

echo "[1/7] GET /healthz"
curl -fsS "${BASE_URL}/healthz" | grep -q '"status":"ok"'

echo "[2/7] GET /readyz"
curl -fsS "${BASE_URL}/readyz" | grep -q '"status":"ready"'

echo "[3/7] GET /metrics"
curl -fsS "${BASE_URL}/metrics" | grep -q 'aginix_requests_started_total'

echo "[4/7] POST /v1/search without token must return 403"
UNAUTH_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/v1/search" \
  -H 'Content-Type: application/json' \
  -d '{"query":"Rust async runtime"}')"
if [[ "$UNAUTH_CODE" != "403" ]]; then
  echo "expected 403 for unauthenticated search, got $UNAUTH_CODE" >&2
  exit 1
fi

echo "[5/7] Minting local encrypted v2 session in Redis"
cd "$REPO_ROOT"
COMPOSE_ARGS=()
if [[ -f "$ENV_FILE" ]]; then
  COMPOSE_ARGS+=(--env-file "$ENV_FILE")
fi
SESSION_TOKEN="$(docker compose "${COMPOSE_ARGS[@]}" exec -T aginix /usr/local/bin/mint_local_session --config /etc/aginix/server.toml)"
if [[ -z "$SESSION_TOKEN" ]]; then
  echo "failed to mint local session token" >&2
  exit 1
fi

echo "[6/7] POST /v1/search (authenticated, PostgreSQL + pgvector retrieval)"
SEARCH_RESP="$(curl -fsS -X POST "${BASE_URL}/v1/search" \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  -d '{"query":"Rust async runtime","limit":5}')"
python3 - "$SEARCH_RESP" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data["status"] == "completed", f"unexpected status: {data}"
assert data["request_id"].startswith("req-"), f"missing auto request_id: {data}"
assert len(data["trace_id"]) == 32 and all(c in "0123456789abcdef" for c in data["trace_id"]), f"expected W3C 32-hex trace_id: {data}"
assert len(data["hits"]) >= 1, f"expected hits: {data}"
hit_ids = [h["id"] for h in data["hits"]]
assert "doc-other-tenant-secret" not in hit_ids, f"tenant isolation violated: {hit_ids}"
print(f"  search ok: hits={len(data['hits'])} grounding={data['grounding']} citations={len(data['citations'])} request_id={data['request_id']}")
PY

echo "[7/7] POST /rpc (aginix.v1.Search, Chinese multi-term query)"
RPC_RESP="$(curl -fsS -X POST "${BASE_URL}/rpc" \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${SESSION_TOKEN}" \
  -d '{"jsonrpc":"2.0","id":"smoke-1","method":"aginix.v1.Search","params":{"query":"会话加密 租户"}}')"
python3 - "$RPC_RESP" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data["jsonrpc"] == "2.0" and data["id"] == "smoke-1", f"unexpected envelope: {data}"
result = data["result"]
assert result["status"] == "completed" and len(result["hits"]) >= 1, f"unexpected rpc result: {data}"
print(f"  rpc ok: hits={len(result['hits'])} grounding={result['grounding']}")
PY

echo "all Docker Compose smoke checks passed!"
