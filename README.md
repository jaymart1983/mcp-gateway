# MCP Gateway

Unified, self-hosted **Model Context Protocol (MCP) Gateway** built on [`modular-web-app-platform`](https://github.com/jaymart1983/modular-web-app-platform) (`v0.5.0`, Go 1.26 + embedded SvelteKit 5 PWA + PostgreSQL 16 + dedicated `cloudflared` sidecar).

Connect **Gemini**, **Claude**, or **Antigravity** to **one** `/mcp` endpoint instead of registering every app separately.

## Highlights
- **Per-User Identity with Google as Central Authority:**
  - **Hop 1 (AI Client → Gateway):** 1-click Google OIDC → OAuth 2.1 + PKCE (`S256`) + pending-until-approved RFC 7591 DCR + scoped PATs (`mcp_pat_*`).
  - **Hop 2 (Gateway → Upstream Apps):** Supports 3 per-user modes per upstream server:
    1. **`gateway_jwt` (Zero-Click Google-`sub` SSO):** Mints 60-second, audience-scoped Ed25519 JWT assertions verified by downstream `mwap v0.5.0+` apps via `GET /.well-known/jwks.json` (`MCP_GATEWAY_ISSUER`). Downstream apps still enforce their own `AUTH_ALLOWED_EMAILS` and immutable `google_sub` pinning.
    2. **`oauth2` (Per-User OAuth 2.1 Broker):** Works immediately with any existing OAuth 2.1 MCP server (RFC 9728 + RFC 8414 + RFC 7591 DCR + PKCE), encrypting tokens at rest with AES-256-GCM in schema `auth` and refreshing transparently under a per-connection lock.
    3. **`bearer` (Per-User or Admin-Shared PAT / Token):** AES-256-GCM encrypted fallback for static-token MCP servers.
- **Live Tool Discovery & `ui://` MCP App Passthrough:** Automatically discovers upstream tools (`<app>__<tool>`) and interactive `ui://` MCP App views (`io.modelcontextprotocol/ui`, `_meta.ui.resourceUri`, `structuredContent`, `resources/list`, `resources/read`) so new tools built in any app surface automatically.
- **Per-User Control & Live Tool Tester:** Pause/enable individual apps or tools per user, run live test calls from `/tools`, and monitor latency in `/activity`.

## Local Development & Verification

```bash
go vet -mod=vendor ./cmd/... ./internal/...
go test -mod=vendor -race ./cmd/... ./internal/...
npm --prefix web run lint && npm --prefix web run check && npm --prefix web run build
```

Run locally with Docker or Podman:
```bash
./ops/local-up.sh
```
