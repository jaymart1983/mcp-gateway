# Setup & Multi-Target Deployment Guide — MCP Gateway

## Option 1: Local Docker or Podman (Windows, macOS, Linux)
Runs the full container + PostgreSQL 16 on `http://127.0.0.1:8080` with local dev login (`AUTH_DEV_LOGIN=1`) and named volumes:
- **macOS / Linux:** `./ops/local-up.sh` (auto-detects `docker compose` or `podman compose`)
- **Windows (PowerShell):** `./ops/local-up.ps1` (auto-detects Docker Desktop or Podman Desktop)

## Option 2: Unraid (Always-On Homelab + Cloudflare Tunnel)
1. Create a dedicated Google OAuth 2.0 Web Client with redirect URI `https://mcp.<your-domain>/auth/google/callback`.
2. Create a dedicated Cloudflare Tunnel routing `mcp.<your-domain>` to `http://app:8080` with cache bypass on `/mcp`, `/auth/*`, `/authorize`, `/token`, `/register`, `/.well-known/*`, `/api/*`.
3. Populate `/mnt/user/appdata/mcp/env/mcp.env` (`chmod 600`) from `ops/env/app.env.example`.
4. Run `ops/deploy.sh`.

## Option 3: Cloudflare Workers + Containers (Scale-to-Zero Cloud)
1. Provision an external PostgreSQL database (`DATABASE_URL`) and an R2 bucket (`MEDIA_BACKEND=s3`).
2. From `ops/cloudflare/`, run `npm install` and set secrets via `npx wrangler secret put <KEY>` (`APP_PUBLIC_ORIGIN`, `APP_SESSION_KEY`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `AUTH_ALLOWED_EMAILS`, `DATABASE_URL`, `S3_*`, `JOB_CRON_SECRET`).
3. Run `npx wrangler deploy` and bind your custom domain in Cloudflare Workers.

## Option 4: Generic Cloud Container (Google Cloud Run / AWS ECS)
Deploy the root `Dockerfile` directly (`PORT` env is auto-detected; health check on `GET /healthz`).
