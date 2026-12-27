# Agent Guide — MCP Gateway

Built on `homelab-ops/platform` (`v0.10.2`, Go 1.26 + `@mwap/ui` + CSS `@layer` + SvelteKit 5 + PostgreSQL 16 + dedicated `cloudflared` sidecar) — deployable identically to **Unraid**, **Cloudflare Containers**, **Cloud Run / AWS ECS**, or **local Docker / Podman**.

## Invariants
- Never commit personal emails, personal domains, OAuth secrets, tunnel tokens, or `.env` files.
- Never use `{@html}`, `innerHTML`, `outerHTML`, or `insertAdjacentHTML` in `web/src/`.
- Keep encrypted upstream credentials strictly inside schema `auth` (`auth.upstream_connections`, `auth.upstream_oauth_flows`) with zero privileges for `mcp_readonly` and `mcp_explorer`.
- Keep platform plumbing inside `homelab-ops/platform`; put custom gateway logic in `internal/domain/` and `web/src/routes/`.
- Update `docs/DRIVE_ACCESS_GUIDE.md` and sync it to the app's Google Drive folder whenever UI routes or access instructions change.

## Local Checks
```bash
go vet -mod=vendor ./cmd/... ./internal/...
go test -mod=vendor -race ./cmd/... ./internal/...
npm --prefix web run lint && npm --prefix web run check && npm --prefix web run build
```
