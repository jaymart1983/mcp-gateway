# MCP Gateway — Access & Operations Guide

*(Human-readable operations guide synced to the app's Google Drive folder — NEVER paste actual secret values here.)*

## 1. Live URLs & Deployment Targets
- **Canonical Slug:** `mcp`
- **Production UI:** `https://mcp.<domain>`
- **Preview UI:** `https://mcp-preview.<domain>`
- **Unified MCP Endpoint (Connect Gemini Once):** `https://mcp.<domain>/mcp`
- **Public Ed25519 JWKS (for Downstream Trusted SSO):** `https://mcp.<domain>/.well-known/jwks.json`
- **OAuth Callback (for Upstream OAuth 2.1 Broker):** `https://mcp.<domain>/api/gateway/oauth/callback`
- **Health Check:** `https://mcp.<domain>/healthz`
- **Local Dev (Docker/Podman):** `http://127.0.0.1:8080` (`./ops/local-up.sh` or `./ops/local-up.ps1`)

## 2. UI Routes & Capabilities
| Route | Purpose |
|---|---|
| `/` | Upstream Apps dashboard — copy single Gemini MCP URL, quick-add household apps or custom MCP servers, 1-click OAuth connect / PAT token / Google SSO status, per-user enable/pause, and Sync |
| `/tools` | Searchable catalog of all aggregated tools & `ui://` MCP Apps, per-tool enable/disable switches, and interactive live tool tester |
| `/activity` | Proxied tool call latency/status log + live Ed25519 JWKS public key & copyable `MCP_GATEWAY_ISSUER` snippet for downstream apps |
| `/settings` | Profile & Avatar (crop/28 preset icons), Account Security (WebAuthn Passkeys, TOTP Authenticator QR + 8 recovery codes, Sessions), Notifications, Connected AI Clients (OAuth 2.1 revocation), Personal Access Tokens (`mcp_pat_*`), and Light/Dark/Accent theme controls |

## 3. Two-Hop Per-User Authentication (Google as Central Authority)
1. **Gemini / Claude / Antigravity → MCP Gateway:**
   - Connect **once** to `https://mcp.<domain>/mcp`.
   - Authenticate via **Sign in with Google (OIDC)** and click **Approve & Connect** (OAuth 2.1 + PKCE `S256` + pending-until-approved DCR).
2. **MCP Gateway → Downstream Apps (3 Per-User Modes):**
   - **Google SSO (`gateway_jwt` — Recommended for `mwap v0.5.0+` apps):** Set `<APP>_MCP_GATEWAY_ISSUER=https://mcp.<domain>` on any downstream app. The Gateway mints 60-second Ed25519 JWTs carrying the user's verified immutable Google `sub` and email; the downstream app verifies the signature via `/.well-known/jwks.json` and enforces its own allowlist. Zero per-app linking!
   - **Per-User OAuth 2.1 Broker (`oauth2`):** Works immediately with any existing app before redeploying AND with external OAuth 2.1 MCP servers. Users click **Connect (1-Click)** once inside the Gateway UI; tokens are AES-256-GCM encrypted at rest in schema `auth` and auto-refreshed silently.
   - **Personal Access Token (`bearer`):** Fallback for `homes` or static-token servers, AES-256-GCM encrypted per-user (with optional admin-shared fallback).

## 4. Google Cloud OAuth Setup
- Uses the **single shared Homelab Google OAuth 2.0 Web Client** (`HOMELAB_GOOGLE_CLIENT_ID` / `HOMELAB_GOOGLE_CLIENT_SECRET`).
- Add these Authorized Redirect URIs to the shared client:
  - Prod: `https://mcp.<domain>/auth/google/callback`
  - Preview: `https://mcp-preview.<domain>/auth/google/callback`

## 5. Cloudflare Tunnel & Edge Checklist
- Dedicated `cloudflared` sidecar (`MCP_CLOUDFLARE_TUNNEL_TOKEN`) routing `mcp.<domain>` → `http://app:8080` (zero published host ports; isolated `mcp_data` + `mcp_edge` Docker networks).
- Bypass cache for: `/mcp`, `/auth/*`, `/authorize`, `/token`, `/register`, `/revoke`, `/.well-known/*`, `/api/*`, `/api/events/stream`.
- Cloudflare Access, WAF challenges, and Turnstile **OFF** on `/mcp`, `/.well-known/*`, `/register`, `/token`, `/revoke`, `/healthz` (human Turnstile applies only to `/auth/google/start` & web sign-in).

## 6. Hub Monitoring & Management API (`hub.<domain>`)
Authenticated via browser session cookie OR server-side Bearer PAT (`Authorization: Bearer mcp_pat_*`, never exposed to browsers):
- `GET /api/hub/status` (`read` scope) — Gateway health, endpoint map + `waf_turnstile_exempt_paths`, Ed25519 JWKS kid, aggregate connector/tool/AI client counts, and recent proxy call metrics.
- `GET /api/hub/connectors` (`read` scope) — Full upstream connector catalog (status, connected user count, tool/resource counts, `ui://` flag, last sync/error) + available household presets.
- `GET /api/hub/clients` (`read` scope) — Active connected AI OAuth 2.1 clients and caller's active PAT summaries (zero secret hashes).
- `POST /api/hub/connectors/{id}/sync` & `POST /api/hub/sync-all` (`admin` + `write` scope) — Trigger live upstream catalog discovery.
- `PATCH /api/hub/connectors/{id}` (`admin` + `write` scope) — Enable/disable or edit an upstream connector.
- `DELETE /api/hub/clients/{id}` (`admin` + `write` scope) — Revoke a connected AI OAuth client and its tokens.

## 7. Required Host Environment Variables (Names Only — Never Paste Values)
Store in `/mnt/user/appdata/mcp/env/mcp.env` (`chmod 600`, seed allowlist from `/path/to/shared-allowlist.env`):
- `MCP_APP_URL` → `APP_PUBLIC_ORIGIN`
- `MCP_SESSION_SECRET` → `APP_SESSION_KEY` (≥ 32 random bytes; also derives the Ed25519 JWKS keypair & AES-256-GCM credential key)
- `HOMELAB_GOOGLE_CLIENT_ID` → `GOOGLE_CLIENT_ID` *(shared Homelab Google OIDC client)*
- `HOMELAB_GOOGLE_CLIENT_SECRET` → `GOOGLE_CLIENT_SECRET` *(shared Homelab Google OIDC client)*
- `MCP_AUTH_ALLOWED_EMAILS` → `AUTH_ALLOWED_EMAILS`
- `MCP_AUTH_ADMIN_EMAILS` → `AUTH_ADMIN_EMAILS`
- `MCP_AUTH_GOOGLE_ENABLED` → `AUTH_GOOGLE_ENABLED` *(optional; default `1` — toggle Google OIDC sign-in; overridable live via Central Auth Policy)*
- `MCP_AUTH_PASSKEY_ENABLED` → `AUTH_PASSKEY_ENABLED` *(optional; default `1` — discoverable WebAuthn passkeys)*
- `MCP_AUTH_EMAIL_OTP_ENABLED` → `AUTH_EMAIL_OTP_ENABLED` *(optional; default `1` — passwordless Email OTP when email sender is configured)*
- `MCP_AUTH_SMS_OTP_ENABLED` → `AUTH_SMS_OTP_ENABLED` *(optional; default `0` — passwordless SMS OTP when SMS sender is configured)*
- `MCP_AUTH_TOTP_ENABLED` → `AUTH_TOTP_ENABLED` *(optional; default `1` — RFC 6238 TOTP authenticator app + 8 recovery codes)*
- `AUTH_POLICY_HUB_URL` / `AUTH_POLICY_TOKEN` *(optional; live Central Auth Policy consumer on `platform/v0.13.0+` with 30s background poll + instant `POST /internal/auth/policy-refresh` webhook; fail-safe `.env` fallback)*
- `MCP_AUTH_DEFAULT_ROLE` → `AUTH_DEFAULT_ROLE` *(default `member`; first provisioned user is promoted to `admin`, subsequent users get `member`)*
- `MCP_AUTH_PROFILE_FIELDS` → `AUTH_PROFILE_FIELDS` *(optional comma-separated user profile fields, default `about_me,phone,address,timezone`; allowed: `phone,address,about_me,timezone`)*
- `MCP_AUTH_SESSION_DAYS` → `AUTH_SESSION_DAYS` (default `60`)
- `MCP_DB_PASSWORD` → Postgres `mcp_owner` password
- `MCP_DB_APP_PASSWORD` → Postgres `mcp_app` runtime password
- `MCP_CLOUDFLARE_TUNNEL_TOKEN` → `TUNNEL_TOKEN` (Unraid `cloudflared` sidecar)
- `MCP_AUTH_SSO_TRUSTED_ISSUERS` → `AUTH_SSO_TRUSTED_ISSUERS` *(optional; e.g. `https://hub.<domain>,https://www.<domain>` for seamless Ed25519 SSO Handoff)*
- `MCP_AUTH_SSO_ALLOWED_TARGETS` → `AUTH_SSO_ALLOWED_TARGETS` *(optional; peer app origins allowed for backend `/auth/sso/launch`)*
- `MCP_AUTH_SSO_APPS` → `AUTH_SSO_APPS` *(optional; JSON array of federated peer apps for backend `/auth/sso/launch`)*
- `MCP_AUTH_SSO_ISSUER_ENABLED` → `AUTH_SSO_ISSUER_ENABLED` *(optional; `1` to publish both `gw-*` and `sso-*` Ed25519 keys on `/.well-known/jwks.json`)*
- `MCP_TURNSTILE_SITE_KEY` / `MCP_TURNSTILE_SECRET_KEY` → `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` *(optional; human web login only — `/mcp`, `/.well-known/*`, `/register`, `/token`, `/revoke`, `/healthz`, and Bearer-PAT `/api/hub/*` stay strictly exempt)*

## 8. Unraid Paths & Smoke Tests
- Compose & env: `/mnt/user/appdata/mcp/src/ops/compose.yml`, `/mnt/user/appdata/mcp/env/mcp.env`
- Deploy command: `docker compose -p mcp -f /mnt/user/appdata/mcp/src/ops/compose.yml --env-file /mnt/user/appdata/mcp/env/mcp.env up -d --build`
- Postgres NVMe data: `/mnt/cache/appdata/mcp/pgdata`
- Backups: `/mnt/main/backups/mcp/` (30-day rolling `pg_dump`)
- Smoke tests:
  - `curl -fsS https://mcp.<domain>/healthz`
  - `curl -fsS https://mcp.<domain>/.well-known/jwks.json | jq .`
  - `curl -si -X POST https://mcp.<domain>/mcp -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"initialize"}' | grep -iE 'HTTP/|WWW-Authenticate'`
