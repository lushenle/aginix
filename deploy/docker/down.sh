#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV_FILE="$SCRIPT_DIR/.env"

cd "$REPO_ROOT"
ARGS=()
if [[ -f "$ENV_FILE" ]]; then
  ARGS+=(--env-file "$ENV_FILE")
fi

if [[ "${1:-}" == "--volumes" ]]; then
  docker compose "${ARGS[@]}" down -v
else
  docker compose "${ARGS[@]}" down
fi
