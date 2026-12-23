#!/usr/bin/env bash
# Cross-platform local launcher for macOS and Linux (auto-detects Docker or Podman).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/compose.local.yml"

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  CMD=(docker compose)
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  CMD=(podman compose)
elif command -v podman-compose >/dev/null 2>&1; then
  CMD=(podman-compose)
else
  echo "Error: neither 'docker compose' nor 'podman compose' was found on PATH." >&2
  exit 1
fi

echo "Starting MCP Gateway via ${CMD[*]} on http://127.0.0.1:8080 ..."
exec "${CMD[@]}" -f "${COMPOSE_FILE}" up --build "$@"
