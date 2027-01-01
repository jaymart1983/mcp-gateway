package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jaymart1983/homelab-ops/platform/pkg/auth"
	"github.com/jaymart1983/homelab-ops/platform/pkg/config"
	"github.com/jaymart1983/homelab-ops/platform/pkg/mcp"
	"github.com/jaymart1983/homelab-ops/platform/pkg/security"
	"github.com/jaymart1983/homelab-ops/platform/pkg/sse"
)

const (
	catalogStaleAfter = 10 * time.Minute
	discoveryTimeout  = 8 * time.Second
)

var (
	slugRe     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	toolCharRe = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
)

// Service orchestrates the MCP Gateway: upstream registry, per-user credential resolution,
// Ed25519 JWKS SSO signing, OAuth 2.1 token brokering, and DynamicProvider passthrough.
type Service struct {
	cfg          *config.Config
	store        Store
	authStore    auth.Store
	authSvc      *auth.Service
	mcpSrv       *mcp.Server
	mcpStore     mcp.Store
	signer       *mcp.GatewaySigner
	upstream     *UpstreamClient
	httpClient   *http.Client
	sseBroker    *sse.Broker
	logger       *slog.Logger
	refreshLocks sync.Map // map[connID]*sync.Mutex
}

// NewService creates and wires the MCP Gateway domain service.
func NewService(
	cfg *config.Config,
	store Store,
	authStore auth.Store,
	authSvc *auth.Service,
	mcpSrv *mcp.Server,
	sseBroker *sse.Broker,
	logger *slog.Logger,
) (*Service, error) {
	signer, err := mcp.NewGatewaySigner(cfg.PublicOrigin, cfg.SessionKey)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	httpClient := &http.Client{Timeout: 25 * time.Second}
	svc := &Service{
		cfg:        cfg,
		store:      store,
		authStore:  authStore,
		authSvc:    authSvc,
		mcpSrv:     mcpSrv,
		signer:     signer,
		upstream:   NewUpstreamClient(httpClient),
		httpClient: httpClient,
		sseBroker:  sseBroker,
		logger:     logger,
	}

	mcpSrv.SetServerInfo(mcp.ServerInfo{
		Name:        cfg.AppSlug,
		Title:       cfg.AppName,
		Version:     "1.0.0",
		Description: "Unified MCP Gateway aggregating household apps with per-user Google-backed SSO and ui:// MCP App passthrough.",
		WebsiteURL:  cfg.PublicOrigin,
		Icons: []mcp.Icon{
			{Src: cfg.PublicOrigin + "/mcp-icon.png", MIMEType: "image/png", Sizes: []string{"512x512"}},
			{Src: cfg.PublicOrigin + "/logo.svg", MIMEType: "image/svg+xml"},
		},
		Instructions: "You are connected to the unified MCP Gateway. Tools from each connected app are namespaced as <app>__<tool> " +
			"(for example boxes__search_inventory, budget__get_financial_overview, email__list_threads, homes__search_listings). " +
			"Call gateway__list_servers to check connected apps or gateway__refresh_catalog if a newly added tool does not appear yet.",
	})
	mcpSrv.SetDynamicProvider(svc)
	svc.registerBuiltinTools()
	return svc, nil
}

// SetHTTPClient overrides the HTTP client used for upstream MCP and OAuth requests (ideal for tests).
func (s *Service) SetHTTPClient(c *http.Client) {
	if c == nil {
		return
	}
	s.httpClient = c
	s.upstream = NewUpstreamClient(c)
}

// SetMCPStore attaches the platform MCP store so Hub monitoring & management endpoints
// can authenticate Bearer PATs and summarize/revoke connected AI OAuth clients.
func (s *Service) SetMCPStore(store mcp.Store) {
	s.mcpStore = store
}

// Signer returns the gateway's Ed25519 JWKS signer.
func (s *Service) Signer() *mcp.GatewaySigner {
	return s.signer
}

func (s *Service) registerBuiltinTools() {
	s.mcpSrv.RegisterTool(mcp.ToolDefinition{
		Name:          "gateway__list_servers",
		Title:         "List Gateway Apps",
		Description:   "[MCP Gateway] List all upstream apps configured in the gateway, their connection status for the current user, tool count, and ui:// MCP App availability.",
		RequiredScope: mcp.ScopeRead,
		Annotations:   map[string]any{"readOnlyHint": true, "openWorldHint": false},
		Handler: func(ctx context.Context, p *mcp.Principal, _ json.RawMessage) (any, error) {
			user, err := s.authStore.GetUserByID(ctx, p.UserID)
			if err != nil {
				return nil, errors.New("user not found")
			}
			servers, err := s.store.ListServers(ctx)
			if err != nil {
				return nil, err
			}
			conns, _ := s.store.ListConnectionsForUser(ctx, user.ID)
			connBySrv := indexEffectiveConnections(conns, servers)
			overrides, _ := s.store.ListToolOverrides(ctx, user.ID)
			ovMap := indexOverrides(overrides)

			type item struct {
				Slug         string `json:"slug"`
				Name         string `json:"name"`
				MCPURL       string `json:"mcp_url"`
				AuthMode     string `json:"auth_mode"`
				Status       string `json:"status"`
				Enabled      bool   `json:"enabled"`
				ToolCount    int    `json:"tool_count"`
				HasUIApps    bool   `json:"has_ui_apps"`
				LastError    string `json:"last_error,omitempty"`
				Instructions string `json:"instructions,omitempty"`
			}
			out := make([]item, 0, len(servers))
			for _, srv := range servers {
				c := connBySrv[srv.ID]
				status := ConnStatusNeedsAuth
				if srv.AuthMode == AuthModeGatewayJWT {
					status = ConnStatusConnected
				}
				toolCount := 0
				hasUI := false
				lastErr := ""
				instr := ""
				if c != nil {
					status = c.Status
					toolCount = len(c.CachedTools)
					hasUI = c.CachedServerInfo.HasUIApps
					lastErr = c.LastError
					instr = c.CachedServerInfo.Instructions
				}
				userEnabled := srv.Enabled && isServerEnabledForUser(srv.ID, ovMap)
				out = append(out, item{
					Slug:         srv.Slug,
					Name:         srv.Name,
					MCPURL:       srv.MCPURL,
					AuthMode:     srv.AuthMode,
					Status:       status,
					Enabled:      userEnabled,
					ToolCount:    toolCount,
					HasUIApps:    hasUI,
					LastError:    lastErr,
					Instructions: instr,
				})
			}
			return map[string]any{
				"gateway_url": s.cfg.MCPResourceURL(),
				"user_email":  user.Email,
				"servers":     out,
			}, nil
		},
	})

	s.mcpSrv.RegisterTool(mcp.ToolDefinition{
		Name:          "gateway__refresh_catalog",
		Title:         "Refresh Gateway Tool Catalog",
		Description:   "[MCP Gateway] Re-discover tools and ui:// MCP App resources from all connected upstream apps (or a specific app slug) right now.",
		RequiredScope: mcp.ScopeRead,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"server_slug": map[string]any{
					"type":        "string",
					"description": "Optional specific app slug to refresh (e.g. boxes, budget). Omit to refresh all connected apps.",
				},
			},
		},
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
		Handler: func(ctx context.Context, p *mcp.Principal, rawArgs json.RawMessage) (any, error) {
			var args struct {
				ServerSlug string `json:"server_slug"`
			}
			_ = json.Unmarshal(rawArgs, &args)
			user, err := s.authStore.GetUserByID(ctx, p.UserID)
			if err != nil {
				return nil, errors.New("user not found")
			}
			results := s.SyncAllForUser(ctx, user, strings.TrimSpace(args.ServerSlug))
			return map[string]any{"refreshed": results}, nil
		},
	})
}

// --- Credential resolution ---

func (s *Service) resolveUpstreamAuth(
	ctx context.Context,
	user *auth.User,
	principal *mcp.Principal,
	server *UpstreamServer,
	conn *UpstreamConnection,
) (token string, canRefresh bool, err error) {
	switch server.AuthMode {
	case AuthModeGatewayJWT:
		sub := strings.TrimSpace(user.GoogleSub)
		if sub == "" && s.cfg.DevLogin {
			sub = "dev:" + strings.ToLower(strings.TrimSpace(user.Email))
		}
		if sub == "" {
			return "", false, errors.New("user has no verified Google sub for gateway SSO")
		}
		scopes := []string{mcp.ScopeRead, mcp.ScopeWrite}
		azp := "web-ui"
		if principal != nil {
			if len(principal.Scopes) > 0 {
				scopes = principal.Scopes
			}
			if principal.ClientID != "" {
				azp = principal.ClientID
			}
		}
		jwtTok, err := s.signer.MintAssertion(server.MCPURL, sub, user.Email, user.DisplayName, azp, scopes, 60*time.Second)
		if err != nil {
			return "", false, err
		}
		return jwtTok, false, nil

	case AuthModeOAuth2:
		if conn == nil {
			return "", false, ErrUpstreamNotConnected
		}
		needsRefresh := conn.AccessTokenEnc == "" || (conn.TokenExpiresAt != nil && time.Until(*conn.TokenExpiresAt) < 2*time.Minute)
		if needsRefresh {
			refreshed, err := s.refreshOAuthConnection(ctx, conn, server, conn.AccessTokenEnc)
			if err != nil {
				return "", false, err
			}
			return refreshed, false, nil
		}
		plain, err := security.DecryptSecret(s.cfg.SessionKey, encPurposeCreds, conn.AccessTokenEnc)
		if err != nil {
			return "", false, ErrUpstreamNotConnected
		}
		return string(plain), conn.RefreshTokenEnc != "", nil

	case AuthModeBearer:
		if conn == nil || conn.BearerTokenEnc == "" {
			return "", false, ErrUpstreamNotConnected
		}
		plain, err := security.DecryptSecret(s.cfg.SessionKey, encPurposeCreds, conn.BearerTokenEnc)
		if err != nil {
			return "", false, ErrUpstreamNotConnected
		}
		return string(plain), false, nil

	default:
		return "", false, fmt.Errorf("unsupported auth_mode %q", server.AuthMode)
	}
}

// --- Catalog Sync ---

// SyncResult summarizes one upstream discovery attempt.
type SyncResult struct {
	Slug          string `json:"slug"`
	Status        string `json:"status"`
	ToolCount     int    `json:"tool_count"`
	ResourceCount int    `json:"resource_count"`
	Error         string `json:"error,omitempty"`
}

// SyncServerForUser discovers tools and ui:// resources from a single upstream server for user.
func (s *Service) SyncServerForUser(ctx context.Context, user *auth.User, server *UpstreamServer) (*UpstreamConnection, error) {
	conn, err := s.effectiveConnection(ctx, user.ID, server)
	if err != nil && server.AuthMode != AuthModeGatewayJWT {
		return nil, ErrUpstreamNotConnected
	}
	if conn == nil {
		conn = &UpstreamConnection{
			UserID:   user.ID,
			ServerID: server.ID,
			IsShared: false,
			Status:   ConnStatusConnected,
		}
	}

	syncCtx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()

	tok, canRefresh, err := s.resolveUpstreamAuth(syncCtx, user, nil, server, conn)
	if err != nil {
		return nil, err
	}

	disc, err := s.upstream.Discover(syncCtx, server.MCPURL, tok)
	if errors.Is(err, ErrUpstreamUnauthorized) && canRefresh {
		if refreshed, refErr := s.refreshOAuthConnection(syncCtx, conn, server, conn.AccessTokenEnc); refErr == nil {
			disc, err = s.upstream.Discover(syncCtx, server.MCPURL, refreshed)
		}
	}

	now := time.Now().UTC()
	if err != nil {
		conn.LastSyncAt = &now
		conn.LastError = err.Error()
		if errors.Is(err, ErrUpstreamUnauthorized) && server.AuthMode != AuthModeGatewayJWT {
			conn.Status = ConnStatusNeedsAuth
		} else {
			conn.Status = ConnStatusError
		}
		saved, _ := s.store.UpsertConnection(ctx, conn)
		return saved, err
	}

	conn.Status = ConnStatusConnected
	conn.LastSyncAt = &now
	conn.LastError = ""
	conn.CachedServerInfo = disc.ServerInfo
	conn.CachedTools = disc.Tools
	conn.CachedResources = disc.Resources
	saved, err := s.store.UpsertConnection(ctx, conn)
	if err != nil {
		return nil, err
	}
	if s.sseBroker != nil {
		s.sseBroker.Publish(user.ID, sse.Event{
			Type: "gateway.synced",
			Data: map[string]any{
				"server_id":      server.ID,
				"slug":           server.Slug,
				"status":         saved.Status,
				"tool_count":     len(saved.CachedTools),
				"resource_count": len(saved.CachedResources),
			},
		})
	}
	return saved, nil
}

// SyncAllForUser refreshes all enabled upstreams (or one matching filterSlug) concurrently.
func (s *Service) SyncAllForUser(ctx context.Context, user *auth.User, filterSlug string) []SyncResult {
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil
	}
	var targets []*UpstreamServer
	for _, srv := range servers {
		if !srv.Enabled {
			continue
		}
		if filterSlug != "" && srv.Slug != filterSlug {
			continue
		}
		targets = append(targets, srv)
	}

	results := make([]SyncResult, len(targets))
	var wg sync.WaitGroup
	for i, srv := range targets {
		wg.Add(1)
		go func(idx int, server *UpstreamServer) {
			defer wg.Done()
			c, err := s.SyncServerForUser(ctx, user, server)
			if err != nil {
				st := ConnStatusError
				if errors.Is(err, ErrUpstreamNotConnected) {
					st = ConnStatusNeedsAuth
				}
				results[idx] = SyncResult{Slug: server.Slug, Status: st, Error: err.Error()}
				return
			}
			results[idx] = SyncResult{
				Slug:          server.Slug,
				Status:        c.Status,
				ToolCount:     len(c.CachedTools),
				ResourceCount: len(c.CachedResources),
			}
		}(i, srv)
	}
	wg.Wait()
	return results
}

// BackgroundSyncJob refreshes stale connected catalogs across active connections.
func (s *Service) BackgroundSyncJob(ctx context.Context) error {
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return err
	}
	srvMap := make(map[string]*UpstreamServer, len(servers))
	for _, srv := range servers {
		if srv.Enabled {
			srvMap[srv.ID] = srv
		}
	}
	conns, err := s.store.ListAllConnections(ctx)
	if err != nil {
		return err
	}
	for _, c := range conns {
		srv := srvMap[c.ServerID]
		if srv == nil || c.Status == ConnStatusNeedsAuth || c.Status == ConnStatusDisabled {
			continue
		}
		if c.LastSyncAt != nil && time.Since(*c.LastSyncAt) < catalogStaleAfter {
			continue
		}
		if c.UserID == "" {
			continue
		}
		user, err := s.authStore.GetUserByID(ctx, c.UserID)
		if err != nil {
			continue
		}
		_, _ = s.SyncServerForUser(ctx, user, srv)
	}
	return nil
}

// --- mcp.DynamicProvider Implementation ---

type resolvedUpstream struct {
	server *UpstreamServer
	conn   *UpstreamConnection
}

func (s *Service) loadActiveUpstreams(ctx context.Context, user *auth.User, syncStale bool) ([]resolvedUpstream, map[string]bool) {
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, nil
	}
	conns, _ := s.store.ListConnectionsForUser(ctx, user.ID)
	connBySrv := indexEffectiveConnections(conns, servers)
	overrides, _ := s.store.ListToolOverrides(ctx, user.ID)
	ovMap := indexOverrides(overrides)

	var stale []*UpstreamServer
	for _, srv := range servers {
		if !srv.Enabled || !isServerEnabledForUser(srv.ID, ovMap) {
			continue
		}
		c := connBySrv[srv.ID]
		if syncStale {
			if srv.AuthMode == AuthModeGatewayJWT && (c == nil || c.LastSyncAt == nil || time.Since(*c.LastSyncAt) > catalogStaleAfter) {
				stale = append(stale, srv)
			} else if c != nil && c.Status == ConnStatusConnected && (c.LastSyncAt == nil || time.Since(*c.LastSyncAt) > catalogStaleAfter) {
				stale = append(stale, srv)
			}
		}
	}

	if len(stale) > 0 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, srv := range stale {
			wg.Add(1)
			go func(server *UpstreamServer) {
				defer wg.Done()
				if updated, err := s.SyncServerForUser(ctx, user, server); err == nil && updated != nil {
					mu.Lock()
					connBySrv[server.ID] = updated
					mu.Unlock()
				}
			}(srv)
		}
		wg.Wait()
	}

	var out []resolvedUpstream
	for _, srv := range servers {
		if !srv.Enabled || !isServerEnabledForUser(srv.ID, ovMap) {
			continue
		}
		c := connBySrv[srv.ID]
		if c == nil || (c.Status != ConnStatusConnected && len(c.CachedTools) == 0 && len(c.CachedResources) == 0) {
			continue
		}
		out = append(out, resolvedUpstream{server: srv, conn: c})
	}
	return out, ovMap
}

// ListTools aggregates all enabled upstream tools for the calling user with clean namespacing and ui:// metadata rewriting.
func (s *Service) ListTools(ctx context.Context, principal *mcp.Principal) ([]mcp.DynamicTool, error) {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return nil, nil
	}
	upstreams, ovMap := s.loadActiveUpstreams(ctx, user, true)
	var out []mcp.DynamicTool
	for _, u := range upstreams {
		for _, t := range u.conn.CachedTools {
			if !isToolEnabledForUser(u.server.ID, t.Name, ovMap) {
				continue
			}
			exposed := exposeToolName(u.server.Slug, t.Name, u.conn.CachedTools)
			desc := strings.TrimSpace(t.Description)
			prefix := "[" + u.server.Name + "]"
			if !strings.HasPrefix(desc, prefix) {
				if desc == "" {
					desc = prefix + " " + t.Name
				} else {
					desc = prefix + " " + desc
				}
			}
			out = append(out, mcp.DynamicTool{
				Name:         exposed,
				Title:        t.Title,
				Description:  desc,
				InputSchema:  t.InputSchema,
				OutputSchema: t.OutputSchema,
				Annotations:  t.Annotations,
				Meta:         rewriteToolMetaURIs(u.server.Slug, t.Meta),
			})
		}
	}
	return out, nil
}

// CallTool routes a namespaced tool invocation to the owning upstream app using the calling user's credentials.
func (s *Service) CallTool(ctx context.Context, principal *mcp.Principal, name string, args json.RawMessage) (*mcp.ToolResult, bool, error) {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return nil, false, nil
	}
	upstreams, ovMap := s.loadActiveUpstreams(ctx, user, false)

	var targetServer *UpstreamServer
	var targetConn *UpstreamConnection
	var rawToolName string

	for _, u := range upstreams {
		for _, t := range u.conn.CachedTools {
			if exposeToolName(u.server.Slug, t.Name, u.conn.CachedTools) == name {
				if !isToolEnabledForUser(u.server.ID, t.Name, ovMap) {
					return nil, false, nil
				}
				targetServer = u.server
				targetConn = u.conn
				rawToolName = t.Name
				break
			}
		}
		if targetServer != nil {
			break
		}
	}

	// Fallback: allow direct "<slug>__<rawName>" routing even if cache hasn't been synced yet.
	if targetServer == nil {
		if slug, suffix, ok := strings.Cut(name, "__"); ok {
			if srv, err := s.store.GetServerBySlug(ctx, slug); err == nil && srv.Enabled && isServerEnabledForUser(srv.ID, ovMap) {
				if isToolEnabledForUser(srv.ID, suffix, ovMap) {
					targetServer = srv
					targetConn, _ = s.effectiveConnection(ctx, user.ID, srv)
					rawToolName = suffix
				}
			}
		}
	}
	if targetServer == nil {
		return nil, false, nil
	}

	return s.invokeUpstreamTool(ctx, user, principal, targetServer, targetConn, rawToolName, args)
}

func (s *Service) invokeUpstreamTool(
	ctx context.Context,
	user *auth.User,
	principal *mcp.Principal,
	server *UpstreamServer,
	conn *UpstreamConnection,
	rawToolName string,
	args json.RawMessage,
) (*mcp.ToolResult, bool, error) {
	start := time.Now()
	tok, canRefresh, err := s.resolveUpstreamAuth(ctx, user, principal, server, conn)
	if err != nil {
		_ = s.store.RecordProxyCall(ctx, &ProxyCallLog{
			UserID:       user.ID,
			ServerSlug:   server.Slug,
			ToolName:     rawToolName,
			AuthMode:     server.AuthMode,
			Status:       "error",
			LatencyMS:    int(time.Since(start).Milliseconds()),
			ErrorSummary: truncateStr(err.Error(), 200),
		})
		return nil, true, fmt.Errorf("%s authentication required: %w", server.Name, err)
	}

	res, err := s.upstream.CallTool(ctx, server.MCPURL, tok, rawToolName, args)
	if errors.Is(err, ErrUpstreamUnauthorized) && canRefresh && conn != nil {
		if refreshed, refErr := s.refreshOAuthConnection(ctx, conn, server, conn.AccessTokenEnc); refErr == nil {
			res, err = s.upstream.CallTool(ctx, server.MCPURL, refreshed, rawToolName, args)
		}
	}

	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		_ = s.store.RecordProxyCall(ctx, &ProxyCallLog{
			UserID:       user.ID,
			ServerSlug:   server.Slug,
			ToolName:     rawToolName,
			AuthMode:     server.AuthMode,
			Status:       "error",
			LatencyMS:    latency,
			ErrorSummary: truncateStr(err.Error(), 200),
		})
		return nil, true, fmt.Errorf("%s (%s): %w", server.Name, rawToolName, err)
	}

	_ = s.store.RecordProxyCall(ctx, &ProxyCallLog{
		UserID:     user.ID,
		ServerSlug: server.Slug,
		ToolName:   rawToolName,
		AuthMode:   server.AuthMode,
		Status:     "ok",
		LatencyMS:  latency,
	})
	return res, true, nil
}

// ListResources aggregates all upstream resources (including ui:// MCP Apps) for the calling user.
func (s *Service) ListResources(ctx context.Context, principal *mcp.Principal) ([]mcp.ResourceDefinition, error) {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return nil, nil
	}
	upstreams, _ := s.loadActiveUpstreams(ctx, user, true)
	var out []mcp.ResourceDefinition
	for _, u := range upstreams {
		for _, r := range u.conn.CachedResources {
			out = append(out, mcp.ResourceDefinition{
				URI:         exposeResourceURI(u.server.Slug, r.URI),
				Name:        r.Name,
				Title:       r.Title,
				Description: r.Description,
				MIMEType:    r.MIMEType,
				Meta:        r.Meta,
			})
		}
	}
	return out, nil
}

// ReadResource proxies a ui:// MCP App or other resource read back to the owning upstream server.
func (s *Service) ReadResource(ctx context.Context, principal *mcp.Principal, uri string) (*mcp.ResourceContent, bool, error) {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return nil, false, nil
	}
	upstreams, _ := s.loadActiveUpstreams(ctx, user, false)
	for _, u := range upstreams {
		for _, r := range u.conn.CachedResources {
			if exposeResourceURI(u.server.Slug, r.URI) != uri {
				continue
			}
			tok, canRefresh, err := s.resolveUpstreamAuth(ctx, user, principal, u.server, u.conn)
			if err != nil {
				return nil, true, err
			}
			content, err := s.upstream.ReadResource(ctx, u.server.MCPURL, tok, r.URI)
			if errors.Is(err, ErrUpstreamUnauthorized) && canRefresh && u.conn != nil {
				if refreshed, refErr := s.refreshOAuthConnection(ctx, u.conn, u.server, u.conn.AccessTokenEnc); refErr == nil {
					content, err = s.upstream.ReadResource(ctx, u.server.MCPURL, refreshed, r.URI)
				}
			}
			if err != nil {
				return nil, true, err
			}
			content.URI = uri
			return content, true, nil
		}
	}
	return nil, false, nil
}

// HasUIApps reports whether any active upstream exposes ui:// MCP App views.
func (s *Service) HasUIApps(ctx context.Context, principal *mcp.Principal) bool {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return false
	}
	upstreams, _ := s.loadActiveUpstreams(ctx, user, true)
	for _, u := range upstreams {
		if u.conn.CachedServerInfo.HasUIApps {
			return true
		}
		for _, r := range u.conn.CachedResources {
			if strings.HasPrefix(r.URI, "ui://") {
				return true
			}
		}
	}
	return false
}

// Instructions builds a compact summary of connected apps and their guidance for Gemini.
func (s *Service) Instructions(ctx context.Context, principal *mcp.Principal) string {
	user, err := s.authStore.GetUserByID(ctx, principal.UserID)
	if err != nil {
		return ""
	}
	upstreams, _ := s.loadActiveUpstreams(ctx, user, false)
	if len(upstreams) == 0 {
		return "No upstream apps are connected yet. Sign in to the MCP Gateway web UI to connect your apps."
	}
	var b strings.Builder
	b.WriteString("Connected apps:\n")
	for _, u := range upstreams {
		fmt.Fprintf(&b, "- %s (%s__*): %d tools", u.server.Name, u.server.Slug, len(u.conn.CachedTools))
		if u.conn.CachedServerInfo.HasUIApps {
			b.WriteString(", supports interactive ui:// MCP Apps")
		}
		if u.server.Description != "" {
			fmt.Fprintf(&b, " — %s", u.server.Description)
		}
		b.WriteByte('\n')
	}
	return strings.TrimSpace(b.String())
}

// --- Helpers ---

func (s *Service) effectiveConnection(ctx context.Context, userID string, server *UpstreamServer) (*UpstreamConnection, error) {
	if c, err := s.store.GetConnection(ctx, userID, server.ID, false); err == nil {
		return c, nil
	}
	if server.SharedCredentialAllowed {
		if c, err := s.store.GetConnection(ctx, "", server.ID, true); err == nil {
			return c, nil
		}
	}
	return nil, ErrNotFound
}

func indexEffectiveConnections(conns []*UpstreamConnection, servers []*UpstreamServer) map[string]*UpstreamConnection {
	sharedAllowed := make(map[string]bool, len(servers))
	for _, srv := range servers {
		sharedAllowed[srv.ID] = srv.SharedCredentialAllowed
	}
	out := make(map[string]*UpstreamConnection, len(conns))
	for _, c := range conns {
		if c.IsShared {
			if !sharedAllowed[c.ServerID] {
				continue
			}
			if _, hasPersonal := out[c.ServerID]; !hasPersonal {
				out[c.ServerID] = c
			}
			continue
		}
		out[c.ServerID] = c
	}
	return out
}

func indexOverrides(list []*ToolOverride) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, o := range list {
		out[o.ServerID+"::"+o.ToolName] = o.Enabled
	}
	return out
}

func isServerEnabledForUser(serverID string, ov map[string]bool) bool {
	if enabled, ok := ov[serverID+"::*"]; ok {
		return enabled
	}
	return true
}

func isToolEnabledForUser(serverID, toolName string, ov map[string]bool) bool {
	if !isServerEnabledForUser(serverID, ov) {
		return false
	}
	if enabled, ok := ov[serverID+"::"+toolName]; ok {
		return enabled
	}
	return true
}

func exposeToolName(serverSlug, rawName string, siblingTools []CachedTool) string {
	clean := rawName
	prefix := serverSlug + "_"
	if strings.HasPrefix(rawName, prefix) {
		short := strings.TrimPrefix(rawName, prefix)
		collision := false
		for _, sib := range siblingTools {
			if sib.Name == short {
				collision = true
				break
			}
		}
		if !collision && short != "" {
			clean = short
		}
	}
	out := serverSlug + "__" + toolCharRe.ReplaceAllString(clean, "_")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func exposeResourceURI(serverSlug, rawURI string) string {
	if strings.HasPrefix(rawURI, "ui://") {
		rest := strings.TrimPrefix(rawURI, "ui://")
		host, _, _ := strings.Cut(rest, "/")
		if strings.EqualFold(host, serverSlug) {
			return rawURI
		}
		return "ui://" + serverSlug + "/" + rest
	}
	return rawURI
}

func rewriteToolMetaURIs(serverSlug string, meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	cp := make(map[string]any, len(meta))
	for k, v := range meta {
		cp[k] = v
	}
	if legacy, ok := cp["ui/resourceUri"].(string); ok && legacy != "" {
		cp["ui/resourceUri"] = exposeResourceURI(serverSlug, legacy)
	}
	if uiMap, ok := cp["ui"].(map[string]any); ok {
		uiCopy := make(map[string]any, len(uiMap))
		for k, v := range uiMap {
			uiCopy[k] = v
		}
		if ruri, ok := uiCopy["resourceUri"].(string); ok && ruri != "" {
			uiCopy["resourceUri"] = exposeResourceURI(serverSlug, ruri)
		}
		cp["ui"] = uiCopy
	}
	return cp
}

func validateMCPURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("mcp_url must be a valid http(s) URL")
	}
	return strings.TrimRight(raw, "/"), nil
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// deriveBaseDomain extracts the parent domain from APP_PUBLIC_ORIGIN so built-in app presets
// adapt cleanly to any deployment domain without hardcoding personal domains in source code.
func deriveBaseDomain(publicOrigin string) string {
	u, err := url.Parse(publicOrigin)
	if err != nil || u.Hostname() == "" {
		return "example.com"
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "127.0.0.1" {
		return "example.com"
	}
	parts := strings.Split(host, ".")
	if len(parts) >= 3 {
		return strings.Join(parts[1:], ".")
	}
	return host
}

// PresetApp defines a quick-add template for common household platform apps.
type PresetApp struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MCPURL      string `json:"mcp_url"`
	AuthMode    string `json:"auth_mode"`
}

func (s *Service) presetApps() []PresetApp {
	base := deriveBaseDomain(s.cfg.PublicOrigin)
	presets := []PresetApp{
		{Slug: "boxes", Name: "Boxes", Description: "Moving & storage inventory, locations, photos, and dispositions", MCPURL: "https://boxes." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "budget", Name: "Budget", Description: "Household finances, bills, accounts, calculators, and ui:// financial apps", MCPURL: "https://budget." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "calendar", Name: "Calendar", Description: "Household calendar, free-slot search, AI triage, booking links & contributor availability", MCPURL: "https://calendar." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "chat", Name: "Chat", Description: "Household AI chat, Antigravity threads, @Gru escalations, and approval inbox", MCPURL: "https://chat." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "closet", Name: "Closet", Description: "AI wardrobe, outfit stylist, smart packing lists, and wear tracking", MCPURL: "https://closet." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "email", Name: "Email", Description: "Personal domain mailboxes, threads, search, drafts, and sending", MCPURL: "https://email." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "fitness", Name: "Fitness", Description: "Workouts, nutrition, sleep, and coaching metrics", MCPURL: "https://fitness." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "homes", Name: "Homes", Description: "Real estate search, areas, saved listings, and market research", MCPURL: "https://homes." + base + "/mcp", AuthMode: AuthModeBearer},
		{Slug: "hub", Name: "Homelab Hub", Description: "Control plane, homelab bus status, and federated app launcher", MCPURL: "https://hub." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "media", Name: "Media", Description: "Media discovery, requests, library status, transcode queue & media audit", MCPURL: "https://media." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
		{Slug: "www", Name: "Website", Description: "Household front door & showcase portal", MCPURL: "https://www." + base + "/mcp", AuthMode: AuthModeGatewayJWT},
	}
	sort.Slice(presets, func(i, j int) bool { return presets[i].Slug < presets[j].Slug })
	return presets
}
