#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

if ! docker info >/dev/null 2>&1; then
  echo "error: Docker daemon is not running. Start Docker Desktop first." >&2
  exit 1
fi

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$SCRIPT_DIR/env.example" "$ENV_FILE"
  echo "created $ENV_FILE from env.example"
fi

if [[ ! -f "$SCRIPT_DIR/server.toml" ]]; then
  cp "$SCRIPT_DIR/server.example.toml" "$SCRIPT_DIR/server.toml"
  echo "created $SCRIPT_DIR/server.toml from server.example.toml"
fi

if [[ ! -f "$SCRIPT_DIR/gateway.toml" ]]; then
  cp "$SCRIPT_DIR/gateway.example.toml" "$SCRIPT_DIR/gateway.toml"
  echo "created $SCRIPT_DIR/gateway.toml from gateway.example.toml"
fi

"$SCRIPT_DIR/gen-certs.sh" "$SCRIPT_DIR/certs"

cd "$REPO_ROOT"
docker compose --env-file "$ENV_FILE" build search-gateway aginix
docker compose --env-file "$ENV_FILE" up -d postgres redis
echo "running database schema migrations via search-gateway migrate ..."
docker compose --env-file "$ENV_FILE" run --rm search-gateway migrate --config /etc/search-gateway/gateway.toml
docker compose --env-file "$ENV_FILE" up -d

PORT="$(grep -E '^AGINIX_PORT=' "$ENV_FILE" | tail -n 1 | cut -d= -f2- | tr -d "\"'\r " || true)"
PORT="${PORT:-8080}"

echo "waiting for http://127.0.0.1:${PORT}/readyz ..."
for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${PORT}/readyz" >/dev/null 2>&1; then
    echo "aginix-server is ready at http://127.0.0.1:${PORT}"
    exit 0
  fi
  sleep 1
done

echo "error: aginix-server did not become ready in time. Recent logs:" >&2
docker compose --env-file "$ENV_FILE" logs --tail=50 aginix >&2
echo "hint: if a previous crash left stale .lock files in aginix-data, see deploy/docker/README.md" >&2
exit 1
