#!/usr/bin/env bash
set -euo pipefail
APP="mcp"
docker compose -p "${APP}" \
  -f "/mnt/user/appdata/${APP}/src/ops/compose.yml" \
  --env-file "/mnt/user/appdata/${APP}/env/${APP}.env" \
  up -d --build
