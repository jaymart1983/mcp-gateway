-- migrate:up
-- MCP Gateway domain schema: upstream server registry, per-user encrypted upstream
-- connections (in schema auth so readonly/explorer have zero access), OAuth PKCE flows,
-- per-user tool overrides, and proxy call telemetry.

CREATE TABLE core.upstream_servers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9_-]{0,31}$'),
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    mcp_url TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT 'gateway_jwt' CHECK (auth_mode IN ('gateway_jwt', 'oauth2', 'bearer')),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    shared_credential_allowed BOOLEAN NOT NULL DEFAULT FALSE,
    icon_url TEXT NOT NULL DEFAULT '',
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE core.upstream_servers OWNER TO mcp_owner;
COMMENT ON TABLE core.upstream_servers IS 'Registered upstream MCP servers proxied by the MCP Gateway.';
COMMENT ON COLUMN core.upstream_servers.slug IS 'Short lowercase namespace prefix used to expose tools as <slug>__<tool>.';
COMMENT ON COLUMN core.upstream_servers.mcp_url IS 'Streamable HTTP MCP endpoint URL (e.g. https://boxes.example.com/mcp).';
COMMENT ON COLUMN core.upstream_servers.auth_mode IS 'Upstream auth strategy: gateway_jwt (Ed25519 Google-sub SSO), oauth2 (per-user OAuth 2.1 broker), or bearer (PAT/token).';

CREATE TABLE auth.upstream_connections (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES core.upstream_servers(id) ON DELETE CASCADE,
    is_shared BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'needs_auth' CHECK (status IN ('connected', 'needs_auth', 'error', 'disabled')),
    oauth_client_id TEXT NOT NULL DEFAULT '',
    oauth_client_secret_enc TEXT NOT NULL DEFAULT '',
    oauth_token_endpoint TEXT NOT NULL DEFAULT '',
    oauth_revocation_endpoint TEXT NOT NULL DEFAULT '',
    access_token_enc TEXT NOT NULL DEFAULT '',
    refresh_token_enc TEXT NOT NULL DEFAULT '',
    token_expires_at TIMESTAMPTZ,
    bearer_token_enc TEXT NOT NULL DEFAULT '',
    scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    last_sync_at TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    cached_server_info JSONB NOT NULL DEFAULT '{}'::jsonb,
    cached_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    cached_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((is_shared = TRUE AND user_id IS NULL) OR (is_shared = FALSE AND user_id IS NOT NULL))
);
ALTER TABLE auth.upstream_connections OWNER TO mcp_owner;
COMMENT ON TABLE auth.upstream_connections IS 'Per-user (or admin-shared) encrypted upstream MCP credentials and cached tool/resource catalogs. Zero privileges for readonly/explorer roles.';
CREATE UNIQUE INDEX idx_upstream_conn_user_server ON auth.upstream_connections(user_id, server_id) WHERE is_shared = FALSE;
CREATE UNIQUE INDEX idx_upstream_conn_shared_server ON auth.upstream_connections(server_id) WHERE is_shared = TRUE;

CREATE TABLE auth.upstream_oauth_flows (
    state_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES core.upstream_servers(id) ON DELETE CASCADE,
    is_shared BOOLEAN NOT NULL DEFAULT FALSE,
    code_verifier_enc TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_enc TEXT NOT NULL DEFAULT '',
    token_endpoint TEXT NOT NULL,
    revocation_endpoint TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE auth.upstream_oauth_flows OWNER TO mcp_owner;
COMMENT ON TABLE auth.upstream_oauth_flows IS 'Short-lived PKCE state for in-flight OAuth 2.1 upstream MCP connections.';

CREATE TABLE core.user_tool_overrides (
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    server_id UUID NOT NULL REFERENCES core.upstream_servers(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, server_id, tool_name)
);
ALTER TABLE core.user_tool_overrides OWNER TO mcp_owner;
COMMENT ON TABLE core.user_tool_overrides IS 'Per-user enable/disable overrides for upstream servers (tool_name = *) or individual tools.';

CREATE TABLE core.proxy_call_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    server_slug TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    auth_mode TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('ok', 'error')),
    latency_ms INTEGER NOT NULL DEFAULT 0,
    error_summary TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE core.proxy_call_logs OWNER TO mcp_owner;
COMMENT ON TABLE core.proxy_call_logs IS 'Privacy-safe proxy call telemetry (zero arguments or secrets persisted).';
CREATE INDEX idx_proxy_call_logs_user_created ON core.proxy_call_logs(user_id, created_at DESC);

-- Least-privilege role grants
GRANT SELECT, INSERT, UPDATE, DELETE ON auth.upstream_connections, auth.upstream_oauth_flows TO mcp_app;
REVOKE ALL ON auth.upstream_connections, auth.upstream_oauth_flows FROM PUBLIC, mcp_explorer, mcp_readonly;

GRANT SELECT, INSERT, UPDATE, DELETE ON core.upstream_servers, core.user_tool_overrides, core.proxy_call_logs TO mcp_app, mcp_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA core TO mcp_app, mcp_worker;
GRANT SELECT ON core.upstream_servers, core.proxy_call_logs TO mcp_explorer, mcp_readonly;

-- migrate:down
DROP TABLE IF EXISTS core.proxy_call_logs;
DROP TABLE IF EXISTS core.user_tool_overrides;
DROP TABLE IF EXISTS auth.upstream_oauth_flows;
DROP TABLE IF EXISTS auth.upstream_connections;
DROP TABLE IF EXISTS core.upstream_servers;
