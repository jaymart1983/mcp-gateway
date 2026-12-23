// Package domain implements the unified MCP Gateway: upstream server registry,
// per-user Ed25519 JWKS SSO, OAuth 2.1 DCR+PKCE token broker, PAT storage,
// live tool/resource discovery, and full ui:// MCP App passthrough.
package domain

import (
	"context"
	"errors"
	"time"
)

const (
	AuthModeGatewayJWT = "gateway_jwt"
	AuthModeOAuth2     = "oauth2"
	AuthModeBearer     = "bearer"

	ConnStatusConnected = "connected"
	ConnStatusNeedsAuth = "needs_auth"
	ConnStatusError     = "error"
	ConnStatusDisabled  = "disabled"
)

var (
	ErrNotFound             = errors.New("not found")
	ErrAlreadyExists        = errors.New("already exists")
	ErrUpstreamUnauthorized = errors.New("upstream returned 401 unauthorized")
	ErrUpstreamNotConnected = errors.New("upstream server is not connected for this user")
)

// UpstreamServer represents a registered downstream MCP server.
type UpstreamServer struct {
	ID                      string    `json:"id"`
	Slug                    string    `json:"slug"`
	Name                    string    `json:"name"`
	Description             string    `json:"description"`
	MCPURL                  string    `json:"mcp_url"`
	AuthMode                string    `json:"auth_mode"` // gateway_jwt | oauth2 | bearer
	Enabled                 bool      `json:"enabled"`
	SharedCredentialAllowed bool      `json:"shared_credential_allowed"`
	IconURL                 string    `json:"icon_url,omitempty"`
	CreatedBy               string    `json:"created_by,omitempty"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// CachedServerInfo holds upstream initialize serverInfo metadata.
type CachedServerInfo struct {
	Name         string `json:"name,omitempty"`
	Title        string `json:"title,omitempty"`
	Version      string `json:"version,omitempty"`
	Description  string `json:"description,omitempty"`
	WebsiteURL   string `json:"websiteUrl,omitempty"`
	Instructions string `json:"instructions,omitempty"`
	HasUIApps    bool   `json:"has_ui_apps,omitempty"`
}

// CachedTool stores a single upstream tool definition discovered via tools/list.
type CachedTool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	Meta         map[string]any `json:"_meta,omitempty"`
}

// CachedResource stores a single upstream resource discovered via resources/list.
type CachedResource struct {
	URI         string         `json:"uri"`
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	MIMEType    string         `json:"mimeType,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}

// UpstreamConnection stores per-user (or admin-shared) encrypted credentials and cached catalog.
// Encrypted fields are never serialized to JSON responses.
type UpstreamConnection struct {
	ID                      string           `json:"id"`
	UserID                  string           `json:"user_id,omitempty"`
	ServerID                string           `json:"server_id"`
	IsShared                bool             `json:"is_shared"`
	Status                  string           `json:"status"`
	OAuthClientID           string           `json:"oauth_client_id,omitempty"`
	OAuthClientSecretEnc    string           `json:"-"`
	OAuthTokenEndpoint      string           `json:"-"`
	OAuthRevocationEndpoint string           `json:"-"`
	AccessTokenEnc          string           `json:"-"`
	RefreshTokenEnc         string           `json:"-"`
	TokenExpiresAt          *time.Time       `json:"token_expires_at,omitempty"`
	BearerTokenEnc          string           `json:"-"`
	Scopes                  []string         `json:"scopes,omitempty"`
	LastSyncAt              *time.Time       `json:"last_sync_at,omitempty"`
	LastError               string           `json:"last_error,omitempty"`
	CachedServerInfo        CachedServerInfo `json:"cached_server_info"`
	CachedTools             []CachedTool     `json:"cached_tools"`
	CachedResources         []CachedResource `json:"cached_resources"`
	CreatedAt               time.Time        `json:"created_at"`
	UpdatedAt               time.Time        `json:"updated_at"`
}

// OAuthPendingFlow tracks a short-lived PKCE transaction while linking an upstream OAuth 2.1 app.
type OAuthPendingFlow struct {
	StateHash          string
	UserID             string
	ServerID           string
	IsShared           bool
	CodeVerifierEnc    string
	ClientID           string
	ClientSecretEnc    string
	TokenEndpoint      string
	RevocationEndpoint string
	RedirectURI        string
	Resource           string
	ExpiresAt          time.Time
}

// ToolOverride represents a per-user enable/disable preference for a server ("*") or tool.
type ToolOverride struct {
	UserID    string    `json:"user_id"`
	ServerID  string    `json:"server_id"`
	ToolName  string    `json:"tool_name"`
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ProxyCallLog records privacy-safe telemetry for proxied MCP tool invocations.
type ProxyCallLog struct {
	ID           int64     `json:"id"`
	UserID       string    `json:"user_id,omitempty"`
	ServerSlug   string    `json:"server_slug"`
	ToolName     string    `json:"tool_name"`
	AuthMode     string    `json:"auth_mode"`
	Status       string    `json:"status"` // ok | error
	LatencyMS    int       `json:"latency_ms"`
	ErrorSummary string    `json:"error_summary,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Store abstracts persistence for the MCP Gateway (PostgreSQL in production, Memory in dev/tests).
type Store interface {
	ListServers(ctx context.Context) ([]*UpstreamServer, error)
	GetServerByID(ctx context.Context, id string) (*UpstreamServer, error)
	GetServerBySlug(ctx context.Context, slug string) (*UpstreamServer, error)
	CreateServer(ctx context.Context, s *UpstreamServer) (*UpstreamServer, error)
	UpdateServer(ctx context.Context, s *UpstreamServer) (*UpstreamServer, error)
	DeleteServer(ctx context.Context, id string) error

	GetConnection(ctx context.Context, userID, serverID string, isShared bool) (*UpstreamConnection, error)
	ListConnectionsForUser(ctx context.Context, userID string) ([]*UpstreamConnection, error)
	ListAllConnections(ctx context.Context) ([]*UpstreamConnection, error)
	UpsertConnection(ctx context.Context, c *UpstreamConnection) (*UpstreamConnection, error)
	DeleteConnection(ctx context.Context, userID, serverID string, isShared bool) error

	PutOAuthFlow(ctx context.Context, f *OAuthPendingFlow) error
	ConsumeOAuthFlow(ctx context.Context, stateHash string) (*OAuthPendingFlow, error)

	ListToolOverrides(ctx context.Context, userID string) ([]*ToolOverride, error)
	SetToolOverride(ctx context.Context, userID, serverID, toolName string, enabled bool) error

	RecordProxyCall(ctx context.Context, entry *ProxyCallLog) error
	ListProxyCalls(ctx context.Context, userID string, limit int) ([]*ProxyCallLog, error)
}
