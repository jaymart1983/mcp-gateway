package domain

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore persists MCP Gateway servers, encrypted connections, OAuth flows,
// tool overrides, and proxy logs in PostgreSQL 16.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore creates a Postgres-backed gateway store.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (p *PostgresStore) ListServers(ctx context.Context) ([]*UpstreamServer, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT id::text, slug, name, description, mcp_url, auth_mode, enabled,
		       shared_credential_allowed, icon_url, COALESCE(created_by::text, ''), created_at, updated_at
		FROM core.upstream_servers
		ORDER BY slug ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpstreamServer
	for rows.Next() {
		var s UpstreamServer
		if err := rows.Scan(&s.ID, &s.Slug, &s.Name, &s.Description, &s.MCPURL, &s.AuthMode, &s.Enabled,
			&s.SharedCredentialAllowed, &s.IconURL, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetServerByID(ctx context.Context, id string) (*UpstreamServer, error) {
	var s UpstreamServer
	err := p.pool.QueryRow(ctx, `
		SELECT id::text, slug, name, description, mcp_url, auth_mode, enabled,
		       shared_credential_allowed, icon_url, COALESCE(created_by::text, ''), created_at, updated_at
		FROM core.upstream_servers WHERE id = $1::uuid`, id).
		Scan(&s.ID, &s.Slug, &s.Name, &s.Description, &s.MCPURL, &s.AuthMode, &s.Enabled,
			&s.SharedCredentialAllowed, &s.IconURL, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (p *PostgresStore) GetServerBySlug(ctx context.Context, slug string) (*UpstreamServer, error) {
	var s UpstreamServer
	err := p.pool.QueryRow(ctx, `
		SELECT id::text, slug, name, description, mcp_url, auth_mode, enabled,
		       shared_credential_allowed, icon_url, COALESCE(created_by::text, ''), created_at, updated_at
		FROM core.upstream_servers WHERE slug = $1`, slug).
		Scan(&s.ID, &s.Slug, &s.Name, &s.Description, &s.MCPURL, &s.AuthMode, &s.Enabled,
			&s.SharedCredentialAllowed, &s.IconURL, &s.CreatedBy, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (p *PostgresStore) CreateServer(ctx context.Context, s *UpstreamServer) (*UpstreamServer, error) {
	var createdBy any
	if strings.TrimSpace(s.CreatedBy) != "" {
		createdBy = s.CreatedBy
	}
	var out UpstreamServer
	err := p.pool.QueryRow(ctx, `
		INSERT INTO core.upstream_servers
			(slug, name, description, mcp_url, auth_mode, enabled, shared_credential_allowed, icon_url, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id::text, slug, name, description, mcp_url, auth_mode, enabled,
		          shared_credential_allowed, icon_url, COALESCE(created_by::text, ''), created_at, updated_at`,
		s.Slug, s.Name, s.Description, s.MCPURL, s.AuthMode, s.Enabled,
		s.SharedCredentialAllowed, s.IconURL, createdBy).
		Scan(&out.ID, &out.Slug, &out.Name, &out.Description, &out.MCPURL, &out.AuthMode, &out.Enabled,
			&out.SharedCredentialAllowed, &out.IconURL, &out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
	if isUniqueViolation(err) {
		return nil, ErrAlreadyExists
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (p *PostgresStore) UpdateServer(ctx context.Context, s *UpstreamServer) (*UpstreamServer, error) {
	var out UpstreamServer
	err := p.pool.QueryRow(ctx, `
		UPDATE core.upstream_servers
		SET slug = $2, name = $3, description = $4, mcp_url = $5, auth_mode = $6,
		    enabled = $7, shared_credential_allowed = $8, icon_url = $9, updated_at = now()
		WHERE id = $1::uuid
		RETURNING id::text, slug, name, description, mcp_url, auth_mode, enabled,
		          shared_credential_allowed, icon_url, COALESCE(created_by::text, ''), created_at, updated_at`,
		s.ID, s.Slug, s.Name, s.Description, s.MCPURL, s.AuthMode,
		s.Enabled, s.SharedCredentialAllowed, s.IconURL).
		Scan(&out.ID, &out.Slug, &out.Name, &out.Description, &out.MCPURL, &out.AuthMode, &out.Enabled,
			&out.SharedCredentialAllowed, &out.IconURL, &out.CreatedBy, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if isUniqueViolation(err) {
		return nil, ErrAlreadyExists
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (p *PostgresStore) DeleteServer(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM core.upstream_servers WHERE id = $1::uuid`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scanConnection(row pgx.Row) (*UpstreamConnection, error) {
	var c UpstreamConnection
	var infoRaw, toolsRaw, resRaw []byte
	err := row.Scan(
		&c.ID, &c.UserID, &c.ServerID, &c.IsShared, &c.Status,
		&c.OAuthClientID, &c.OAuthClientSecretEnc, &c.OAuthTokenEndpoint, &c.OAuthRevocationEndpoint,
		&c.AccessTokenEnc, &c.RefreshTokenEnc, &c.TokenExpiresAt, &c.BearerTokenEnc,
		&c.Scopes, &c.LastSyncAt, &c.LastError,
		&infoRaw, &toolsRaw, &resRaw,
		&c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(infoRaw) > 0 {
		_ = json.Unmarshal(infoRaw, &c.CachedServerInfo)
	}
	if len(toolsRaw) > 0 {
		_ = json.Unmarshal(toolsRaw, &c.CachedTools)
	}
	if len(resRaw) > 0 {
		_ = json.Unmarshal(resRaw, &c.CachedResources)
	}
	if c.CachedTools == nil {
		c.CachedTools = []CachedTool{}
	}
	if c.CachedResources == nil {
		c.CachedResources = []CachedResource{}
	}
	return &c, nil
}

const connSelectCols = `
	id::text, COALESCE(user_id::text, ''), server_id::text, is_shared, status,
	oauth_client_id, oauth_client_secret_enc, oauth_token_endpoint, oauth_revocation_endpoint,
	access_token_enc, refresh_token_enc, token_expires_at, bearer_token_enc,
	scopes, last_sync_at, last_error,
	cached_server_info, cached_tools, cached_resources,
	created_at, updated_at`

func (p *PostgresStore) GetConnection(ctx context.Context, userID, serverID string, isShared bool) (*UpstreamConnection, error) {
	if isShared {
		return scanConnection(p.pool.QueryRow(ctx,
			`SELECT `+connSelectCols+` FROM auth.upstream_connections WHERE server_id = $1::uuid AND is_shared = TRUE`,
			serverID))
	}
	return scanConnection(p.pool.QueryRow(ctx,
		`SELECT `+connSelectCols+` FROM auth.upstream_connections WHERE user_id = $1::uuid AND server_id = $2::uuid AND is_shared = FALSE`,
		userID, serverID))
}

func (p *PostgresStore) ListConnectionsForUser(ctx context.Context, userID string) ([]*UpstreamConnection, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+connSelectCols+` FROM auth.upstream_connections WHERE is_shared = TRUE OR user_id = $1::uuid`,
		userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpstreamConnection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListAllConnections(ctx context.Context) ([]*UpstreamConnection, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+connSelectCols+` FROM auth.upstream_connections`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UpstreamConnection
	for rows.Next() {
		c, err := scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertConnection(ctx context.Context, c *UpstreamConnection) (*UpstreamConnection, error) {
	infoJSON, _ := json.Marshal(c.CachedServerInfo)
	tools := c.CachedTools
	if tools == nil {
		tools = []CachedTool{}
	}
	toolsJSON, _ := json.Marshal(tools)
	res := c.CachedResources
	if res == nil {
		res = []CachedResource{}
	}
	resJSON, _ := json.Marshal(res)
	scopes := c.Scopes
	if scopes == nil {
		scopes = []string{}
	}

	if c.IsShared {
		return scanConnection(p.pool.QueryRow(ctx, `
			INSERT INTO auth.upstream_connections
				(user_id, server_id, is_shared, status, oauth_client_id, oauth_client_secret_enc,
				 oauth_token_endpoint, oauth_revocation_endpoint, access_token_enc, refresh_token_enc,
				 token_expires_at, bearer_token_enc, scopes, last_sync_at, last_error,
				 cached_server_info, cached_tools, cached_resources)
			VALUES (NULL, $1::uuid, TRUE, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, $15::jsonb, $16::jsonb)
			ON CONFLICT (server_id) WHERE is_shared = TRUE DO UPDATE SET
				status = EXCLUDED.status,
				oauth_client_id = EXCLUDED.oauth_client_id,
				oauth_client_secret_enc = EXCLUDED.oauth_client_secret_enc,
				oauth_token_endpoint = EXCLUDED.oauth_token_endpoint,
				oauth_revocation_endpoint = EXCLUDED.oauth_revocation_endpoint,
				access_token_enc = EXCLUDED.access_token_enc,
				refresh_token_enc = EXCLUDED.refresh_token_enc,
				token_expires_at = EXCLUDED.token_expires_at,
				bearer_token_enc = EXCLUDED.bearer_token_enc,
				scopes = EXCLUDED.scopes,
				last_sync_at = EXCLUDED.last_sync_at,
				last_error = EXCLUDED.last_error,
				cached_server_info = EXCLUDED.cached_server_info,
				cached_tools = EXCLUDED.cached_tools,
				cached_resources = EXCLUDED.cached_resources,
				updated_at = now()
			RETURNING `+connSelectCols,
			c.ServerID, c.Status, c.OAuthClientID, c.OAuthClientSecretEnc,
			c.OAuthTokenEndpoint, c.OAuthRevocationEndpoint, c.AccessTokenEnc, c.RefreshTokenEnc,
			c.TokenExpiresAt, c.BearerTokenEnc, scopes, c.LastSyncAt, c.LastError,
			string(infoJSON), string(toolsJSON), string(resJSON)))
	}

	return scanConnection(p.pool.QueryRow(ctx, `
		INSERT INTO auth.upstream_connections
			(user_id, server_id, is_shared, status, oauth_client_id, oauth_client_secret_enc,
			 oauth_token_endpoint, oauth_revocation_endpoint, access_token_enc, refresh_token_enc,
			 token_expires_at, bearer_token_enc, scopes, last_sync_at, last_error,
			 cached_server_info, cached_tools, cached_resources)
		VALUES ($1::uuid, $2::uuid, FALSE, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15::jsonb, $16::jsonb, $17::jsonb)
		ON CONFLICT (user_id, server_id) WHERE is_shared = FALSE DO UPDATE SET
			status = EXCLUDED.status,
			oauth_client_id = EXCLUDED.oauth_client_id,
			oauth_client_secret_enc = EXCLUDED.oauth_client_secret_enc,
			oauth_token_endpoint = EXCLUDED.oauth_token_endpoint,
			oauth_revocation_endpoint = EXCLUDED.oauth_revocation_endpoint,
			access_token_enc = EXCLUDED.access_token_enc,
			refresh_token_enc = EXCLUDED.refresh_token_enc,
			token_expires_at = EXCLUDED.token_expires_at,
			bearer_token_enc = EXCLUDED.bearer_token_enc,
			scopes = EXCLUDED.scopes,
			last_sync_at = EXCLUDED.last_sync_at,
			last_error = EXCLUDED.last_error,
			cached_server_info = EXCLUDED.cached_server_info,
			cached_tools = EXCLUDED.cached_tools,
			cached_resources = EXCLUDED.cached_resources,
			updated_at = now()
		RETURNING `+connSelectCols,
		c.UserID, c.ServerID, c.Status, c.OAuthClientID, c.OAuthClientSecretEnc,
		c.OAuthTokenEndpoint, c.OAuthRevocationEndpoint, c.AccessTokenEnc, c.RefreshTokenEnc,
		c.TokenExpiresAt, c.BearerTokenEnc, scopes, c.LastSyncAt, c.LastError,
		string(infoJSON), string(toolsJSON), string(resJSON)))
}

func (p *PostgresStore) DeleteConnection(ctx context.Context, userID, serverID string, isShared bool) error {
	var (
		tag pgconn.CommandTag
		err error
	)
	if isShared {
		tag, err = p.pool.Exec(ctx, `DELETE FROM auth.upstream_connections WHERE server_id = $1::uuid AND is_shared = TRUE`, serverID)
	} else {
		tag, err = p.pool.Exec(ctx, `DELETE FROM auth.upstream_connections WHERE user_id = $1::uuid AND server_id = $2::uuid AND is_shared = FALSE`, userID, serverID)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) PutOAuthFlow(ctx context.Context, f *OAuthPendingFlow) error {
	_, _ = p.pool.Exec(ctx, `DELETE FROM auth.upstream_oauth_flows WHERE expires_at < now()`)
	_, err := p.pool.Exec(ctx, `
		INSERT INTO auth.upstream_oauth_flows
			(state_hash, user_id, server_id, is_shared, code_verifier_enc, client_id, client_secret_enc,
			 token_endpoint, revocation_endpoint, redirect_uri, resource, expires_at)
		VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		f.StateHash, f.UserID, f.ServerID, f.IsShared, f.CodeVerifierEnc, f.ClientID, f.ClientSecretEnc,
		f.TokenEndpoint, f.RevocationEndpoint, f.RedirectURI, f.Resource, f.ExpiresAt)
	return err
}

func (p *PostgresStore) ConsumeOAuthFlow(ctx context.Context, stateHash string) (*OAuthPendingFlow, error) {
	var f OAuthPendingFlow
	err := p.pool.QueryRow(ctx, `
		DELETE FROM auth.upstream_oauth_flows
		WHERE state_hash = $1 AND expires_at > now()
		RETURNING state_hash, user_id::text, server_id::text, is_shared, code_verifier_enc,
		          client_id, client_secret_enc, token_endpoint, revocation_endpoint,
		          redirect_uri, resource, expires_at`, stateHash).
		Scan(&f.StateHash, &f.UserID, &f.ServerID, &f.IsShared, &f.CodeVerifierEnc,
			&f.ClientID, &f.ClientSecretEnc, &f.TokenEndpoint, &f.RevocationEndpoint,
			&f.RedirectURI, &f.Resource, &f.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (p *PostgresStore) ListToolOverrides(ctx context.Context, userID string) ([]*ToolOverride, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT user_id::text, server_id::text, tool_name, enabled, updated_at
		FROM core.user_tool_overrides WHERE user_id = $1::uuid`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ToolOverride
	for rows.Next() {
		var o ToolOverride
		if err := rows.Scan(&o.UserID, &o.ServerID, &o.ToolName, &o.Enabled, &o.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SetToolOverride(ctx context.Context, userID, serverID, toolName string, enabled bool) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO core.user_tool_overrides (user_id, server_id, tool_name, enabled)
		VALUES ($1::uuid, $2::uuid, $3, $4)
		ON CONFLICT (user_id, server_id, tool_name) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			updated_at = now()`,
		userID, serverID, toolName, enabled)
	return err
}

func (p *PostgresStore) RecordProxyCall(ctx context.Context, entry *ProxyCallLog) error {
	var uid any
	if strings.TrimSpace(entry.UserID) != "" {
		uid = entry.UserID
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO core.proxy_call_logs (user_id, server_slug, tool_name, auth_mode, status, latency_ms, error_summary)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		uid, entry.ServerSlug, entry.ToolName, entry.AuthMode, entry.Status, entry.LatencyMS, entry.ErrorSummary)
	return err
}

func (p *PostgresStore) ListProxyCalls(ctx context.Context, userID string, limit int) ([]*ProxyCallLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var (
		rows pgx.Rows
		err  error
	)
	if strings.TrimSpace(userID) == "" {
		rows, err = p.pool.Query(ctx, `
			SELECT id, COALESCE(user_id::text, ''), server_slug, tool_name, auth_mode, status, latency_ms, error_summary, created_at
			FROM core.proxy_call_logs
			ORDER BY created_at DESC
			LIMIT $1`, limit)
	} else {
		rows, err = p.pool.Query(ctx, `
			SELECT id, COALESCE(user_id::text, ''), server_slug, tool_name, auth_mode, status, latency_ms, error_summary, created_at
			FROM core.proxy_call_logs
			WHERE user_id = $1::uuid
			ORDER BY created_at DESC
			LIMIT $2`, userID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ProxyCallLog
	for rows.Next() {
		var l ProxyCallLog
		if err := rows.Scan(&l.ID, &l.UserID, &l.ServerSlug, &l.ToolName, &l.AuthMode, &l.Status, &l.LatencyMS, &l.ErrorSummary, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}

// Keep unused time import check satisfied when time fields are scanned.
var _ = time.UTC
