package domain

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jaymart1983/homelab-ops/platform/pkg/auth"
	"github.com/jaymart1983/homelab-ops/platform/pkg/mcp"
	"github.com/jaymart1983/homelab-ops/platform/pkg/security"
)

// RegisterRoutes mounts the combined JWKS endpoint and all /api/gateway/* and /api/hub/* routes onto mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	// Public Ed25519 JWKS combining MCP Gateway key (for MCP_GATEWAY_ISSUER) and optional SSO Handoff key.
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleCombinedJWKS)

	// Authenticated Gateway management APIs.
	mux.Handle("GET /api/gateway/overview", s.authSvc.RequireAuth(http.HandlerFunc(s.handleOverview)))
	mux.Handle("POST /api/gateway/servers", s.authSvc.RequireAuth(http.HandlerFunc(s.handleCreateServer)))
	mux.Handle("PATCH /api/gateway/servers/{id}", s.authSvc.RequireAuth(http.HandlerFunc(s.handleUpdateServer)))
	mux.Handle("DELETE /api/gateway/servers/{id}", s.authSvc.RequireAuth(http.HandlerFunc(s.handleDeleteServer)))

	mux.Handle("POST /api/gateway/servers/{id}/sync", s.authSvc.RequireAuth(http.HandlerFunc(s.handleSyncServer)))
	mux.Handle("POST /api/gateway/sync-all", s.authSvc.RequireAuth(http.HandlerFunc(s.handleSyncAll)))

	mux.Handle("POST /api/gateway/servers/{id}/oauth/start", s.authSvc.RequireAuth(http.HandlerFunc(s.handleOAuthStart)))
	mux.Handle("GET /api/gateway/oauth/callback", http.HandlerFunc(s.handleOAuthCallback))
	mux.Handle("POST /api/gateway/servers/{id}/bearer", s.authSvc.RequireAuth(http.HandlerFunc(s.handleSaveBearer)))
	mux.Handle("DELETE /api/gateway/servers/{id}/connection", s.authSvc.RequireAuth(http.HandlerFunc(s.handleDisconnect)))

	mux.Handle("PUT /api/gateway/servers/{id}/overrides", s.authSvc.RequireAuth(http.HandlerFunc(s.handleSetOverride)))
	mux.Handle("GET /api/gateway/tools", s.authSvc.RequireAuth(http.HandlerFunc(s.handleListTools)))
	mux.Handle("POST /api/gateway/tools/test", s.authSvc.RequireAuth(http.HandlerFunc(s.handleTestTool)))
	mux.Handle("GET /api/gateway/activity", s.authSvc.RequireAuth(http.HandlerFunc(s.handleActivity)))

	// Hub monitoring & management metadata APIs (session cookie or Bearer PAT).
	s.registerHubRoutes(mux)
}

type serverView struct {
	*UpstreamServer
	ConnectionStatus string           `json:"connection_status"`
	ConnectionShared bool             `json:"connection_shared"`
	HasCredentials   bool             `json:"has_credentials"`
	UserEnabled      bool             `json:"user_enabled"`
	ToolCount        int              `json:"tool_count"`
	EnabledToolCount int              `json:"enabled_tool_count"`
	ResourceCount    int              `json:"resource_count"`
	HasUIApps        bool             `json:"has_ui_apps"`
	LastSyncAt       *time.Time       `json:"last_sync_at,omitempty"`
	LastError        string           `json:"last_error,omitempty"`
	ServerInfo       CachedServerInfo `json:"server_info"`
}

func (s *Service) handleOverview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, _ := auth.UserFromContext(r.Context())

	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_servers_failed"})
		return
	}
	conns, _ := s.store.ListConnectionsForUser(r.Context(), user.ID)
	connBySrv := indexEffectiveConnections(conns, servers)
	overrides, _ := s.store.ListToolOverrides(r.Context(), user.ID)
	ovMap := indexOverrides(overrides)

	existingSlugs := make(map[string]bool, len(servers))
	views := make([]serverView, 0, len(servers))
	totalTools := 0
	totalUIApps := 0
	connectedCount := 0

	for _, srv := range servers {
		existingSlugs[srv.Slug] = true
		c := connBySrv[srv.ID]
		userEnabled := isServerEnabledForUser(srv.ID, ovMap)

		v := serverView{
			UpstreamServer:   srv,
			ConnectionStatus: ConnStatusNeedsAuth,
			UserEnabled:      userEnabled,
		}
		if srv.AuthMode == AuthModeGatewayJWT {
			v.HasCredentials = true
			v.ConnectionStatus = ConnStatusConnected
		}
		if c != nil {
			v.ConnectionStatus = c.Status
			v.ConnectionShared = c.IsShared
			v.LastSyncAt = c.LastSyncAt
			v.LastError = c.LastError
			v.ServerInfo = c.CachedServerInfo
			v.ToolCount = len(c.CachedTools)
			v.ResourceCount = len(c.CachedResources)
			v.HasUIApps = c.CachedServerInfo.HasUIApps
			if c.AccessTokenEnc != "" || c.BearerTokenEnc != "" || srv.AuthMode == AuthModeGatewayJWT {
				v.HasCredentials = true
			}
			for _, t := range c.CachedTools {
				if srv.Enabled && isToolEnabledForUser(srv.ID, t.Name, ovMap) {
					v.EnabledToolCount++
				}
			}
			for _, res := range c.CachedResources {
				if strings.HasPrefix(res.URI, "ui://") {
					v.HasUIApps = true
					if srv.Enabled && userEnabled {
						totalUIApps++
					}
				}
			}
		}
		if srv.Enabled && userEnabled && v.ConnectionStatus == ConnStatusConnected {
			connectedCount++
			totalTools += v.EnabledToolCount
		}
		views = append(views, v)
	}

	var availablePresets []PresetApp
	for _, p := range s.presetApps() {
		if !existingSlugs[p.Slug] {
			availablePresets = append(availablePresets, p)
		}
	}
	if availablePresets == nil {
		availablePresets = []PresetApp{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"gateway_mcp_url":  s.cfg.MCPResourceURL(),
		"gateway_issuer":   s.cfg.PublicOrigin,
		"gateway_jwks_url": s.cfg.PublicOrigin + "/.well-known/jwks.json",
		"signing_kid":      s.signer.KeyID(),
		"stats": map[string]int{
			"total_servers":     len(views),
			"connected_servers": connectedCount,
			"exposed_tools":     totalTools,
			"ui_apps":           totalUIApps,
		},
		"servers": views,
		"presets": availablePresets,
	})
}

func (s *Service) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	var req struct {
		Slug                    string `json:"slug"`
		Name                    string `json:"name"`
		Description             string `json:"description"`
		MCPURL                  string `json:"mcp_url"`
		AuthMode                string `json:"auth_mode"`
		SharedCredentialAllowed bool   `json:"shared_credential_allowed"`
		IconURL                 string `json:"icon_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if !slugRe.MatchString(slug) || slug == "gateway" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "slug must match ^[a-z][a-z0-9_-]{0,31}$ and cannot be 'gateway'"})
		return
	}
	mcpURL, err := validateMCPURL(req.MCPURL)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.ToUpper(slug[:1]) + slug[1:]
	}
	authMode := strings.ToLower(strings.TrimSpace(req.AuthMode))
	if authMode == "" {
		authMode = AuthModeGatewayJWT
	}
	if authMode != AuthModeGatewayJWT && authMode != AuthModeOAuth2 && authMode != AuthModeBearer {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "auth_mode must be gateway_jwt, oauth2, or bearer"})
		return
	}
	sharedAllowed := req.SharedCredentialAllowed && user.Role == "admin"

	created, err := s.store.CreateServer(r.Context(), &UpstreamServer{
		Slug:                    slug,
		Name:                    name,
		Description:             strings.TrimSpace(req.Description),
		MCPURL:                  mcpURL,
		AuthMode:                authMode,
		Enabled:                 true,
		SharedCredentialAllowed: sharedAllowed,
		IconURL:                 strings.TrimSpace(req.IconURL),
		CreatedBy:               user.ID,
	})
	if errors.Is(err, ErrAlreadyExists) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "server slug already exists"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "create_server_failed"})
		return
	}

	// For gateway_jwt, attempt an immediate live discovery so tools appear instantly if the downstream already trusts us.
	var syncErr string
	if created.AuthMode == AuthModeGatewayJWT {
		if _, err := s.SyncServerForUser(r.Context(), user, created); err != nil {
			syncErr = err.Error()
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"server":     created,
		"sync_error": syncErr,
	})
}

func (s *Service) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	srv, err := s.store.GetServerByID(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_failed"})
		return
	}

	var req struct {
		Name                    *string `json:"name"`
		Description             *string `json:"description"`
		MCPURL                  *string `json:"mcp_url"`
		AuthMode                *string `json:"auth_mode"`
		Enabled                 *bool   `json:"enabled"`
		SharedCredentialAllowed *bool   `json:"shared_credential_allowed"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		srv.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		srv.Description = strings.TrimSpace(*req.Description)
	}
	if req.MCPURL != nil {
		u, err := validateMCPURL(*req.MCPURL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		srv.MCPURL = u
	}
	if req.AuthMode != nil {
		m := strings.ToLower(strings.TrimSpace(*req.AuthMode))
		if m != AuthModeGatewayJWT && m != AuthModeOAuth2 && m != AuthModeBearer {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid auth_mode"})
			return
		}
		srv.AuthMode = m
	}
	if req.Enabled != nil {
		srv.Enabled = *req.Enabled
	}
	if req.SharedCredentialAllowed != nil && user.Role == "admin" {
		srv.SharedCredentialAllowed = *req.SharedCredentialAllowed
	}

	updated, err := s.store.UpdateServer(r.Context(), srv)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "update_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"server": updated})
}

func (s *Service) handleDeleteServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteServer(r.Context(), id); errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "delete_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleSyncServer(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	srv, err := s.store.GetServerByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_failed"})
		return
	}
	conn, syncErr := s.SyncServerForUser(r.Context(), user, srv)
	if syncErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"error":      syncErr.Error(),
			"connection": conn,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"tool_count":     len(conn.CachedTools),
		"resource_count": len(conn.CachedResources),
		"connection":     conn,
	})
}

func (s *Service) handleSyncAll(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	results := s.SyncAllForUser(r.Context(), user, "")
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Service) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	srv, err := s.store.GetServerByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	var req struct {
		IsShared bool `json:"is_shared"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)

	authURL, err := s.StartOAuthFlow(r.Context(), user, srv, req.IsShared)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorize_url": authURL})
}

func (s *Service) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, err := s.authSvc.AuthenticateRequest(r)
	if err != nil {
		http.Redirect(w, r, "/auth/google/start?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		http.Redirect(w, r, "/?oauth_error="+url.QueryEscape(errParam), http.StatusSeeOther)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	if state == "" || code == "" {
		http.Redirect(w, r, "/?oauth_error=missing_code", http.StatusSeeOther)
		return
	}
	srv, err := s.CompleteOAuthCallback(r.Context(), user, state, code)
	if err != nil {
		http.Redirect(w, r, "/?oauth_error="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?connected="+url.QueryEscape(srv.Slug), http.StatusSeeOther)
}

func (s *Service) handleSaveBearer(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	srv, err := s.store.GetServerByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	var req struct {
		Token    string `json:"token"`
		IsShared bool   `json:"is_shared"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	rawTok := strings.TrimSpace(req.Token)
	if rawTok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "token is required"})
		return
	}
	if req.IsShared && user.Role != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_required"})
		return
	}

	encTok, err := security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(rawTok))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "encrypt_failed"})
		return
	}
	uid := user.ID
	if req.IsShared {
		uid = ""
	}
	conn := &UpstreamConnection{
		UserID:         uid,
		ServerID:       srv.ID,
		IsShared:       req.IsShared,
		Status:         ConnStatusConnected,
		BearerTokenEnc: encTok,
	}
	if _, err := s.store.UpsertConnection(r.Context(), conn); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "save_failed"})
		return
	}

	// Ensure server auth_mode is bearer if it was previously unset or user explicitly saved a bearer token.
	synced, syncErr := s.SyncServerForUser(r.Context(), user, srv)
	errStr := ""
	if syncErr != nil {
		errStr = syncErr.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         syncErr == nil,
		"sync_error": errStr,
		"connection": synced,
	})
}

func (s *Service) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	id := r.PathValue("id")
	isShared := r.URL.Query().Get("shared") == "1"
	if isShared && user.Role != "admin" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_required"})
		return
	}
	_ = s.store.DeleteConnection(r.Context(), user.ID, id, isShared)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleSetOverride(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	serverID := r.PathValue("id")
	var req struct {
		ToolName string `json:"tool_name"`
		Enabled  bool   `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	toolName := strings.TrimSpace(req.ToolName)
	if toolName == "" {
		toolName = "*"
	}
	if err := s.store.SetToolOverride(r.Context(), user.ID, serverID, toolName, req.Enabled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "save_override_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleListTools(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, _ := auth.UserFromContext(r.Context())

	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_failed"})
		return
	}
	conns, _ := s.store.ListConnectionsForUser(r.Context(), user.ID)
	connBySrv := indexEffectiveConnections(conns, servers)
	overrides, _ := s.store.ListToolOverrides(r.Context(), user.ID)
	ovMap := indexOverrides(overrides)

	type toolItem struct {
		ServerID    string         `json:"server_id"`
		ServerSlug  string         `json:"server_slug"`
		ServerName  string         `json:"server_name"`
		RawName     string         `json:"raw_name"`
		ExposedName string         `json:"exposed_name"`
		Title       string         `json:"title,omitempty"`
		Description string         `json:"description"`
		Enabled     bool           `json:"enabled"`
		InputSchema map[string]any `json:"inputSchema,omitempty"`
		Annotations map[string]any `json:"annotations,omitempty"`
		UIResource  string         `json:"ui_resource,omitempty"`
	}
	type resItem struct {
		ServerID    string `json:"server_id"`
		ServerSlug  string `json:"server_slug"`
		ServerName  string `json:"server_name"`
		URI         string `json:"uri"`
		Name        string `json:"name"`
		Title       string `json:"title,omitempty"`
		Description string `json:"description,omitempty"`
		MIMEType    string `json:"mimeType,omitempty"`
		IsUIApp     bool   `json:"is_ui_app"`
	}

	tools := []toolItem{}
	resources := []resItem{}

	for _, srv := range servers {
		c := connBySrv[srv.ID]
		if c == nil {
			continue
		}
		for _, t := range c.CachedTools {
			meta := rewriteToolMetaURIs(srv.Slug, t.Meta)
			uiURI := ""
			if meta != nil {
				if uiMap, ok := meta["ui"].(map[string]any); ok {
					uiURI, _ = uiMap["resourceUri"].(string)
				}
				if uiURI == "" {
					uiURI, _ = meta["ui/resourceUri"].(string)
				}
			}
			tools = append(tools, toolItem{
				ServerID:    srv.ID,
				ServerSlug:  srv.Slug,
				ServerName:  srv.Name,
				RawName:     t.Name,
				ExposedName: exposeToolName(srv.Slug, t.Name, c.CachedTools),
				Title:       t.Title,
				Description: t.Description,
				Enabled:     srv.Enabled && isToolEnabledForUser(srv.ID, t.Name, ovMap),
				InputSchema: t.InputSchema,
				Annotations: t.Annotations,
				UIResource:  uiURI,
			})
		}
		for _, res := range c.CachedResources {
			uri := exposeResourceURI(srv.Slug, res.URI)
			resources = append(resources, resItem{
				ServerID:    srv.ID,
				ServerSlug:  srv.Slug,
				ServerName:  srv.Name,
				URI:         uri,
				Name:        res.Name,
				Title:       res.Title,
				Description: res.Description,
				MIMEType:    res.MIMEType,
				IsUIApp:     strings.HasPrefix(uri, "ui://"),
			})
		}
	}

	sort.Slice(tools, func(i, j int) bool { return tools[i].ExposedName < tools[j].ExposedName })
	sort.Slice(resources, func(i, j int) bool { return resources[i].URI < resources[j].URI })

	writeJSON(w, http.StatusOK, map[string]any{
		"tools":     tools,
		"resources": resources,
	})
}

func (s *Service) handleTestTool(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	var req struct {
		ServerID  string          `json:"server_id"`
		ToolName  string          `json:"tool_name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	srv, err := s.store.GetServerByID(r.Context(), req.ServerID)
	if errors.Is(err, ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "server_not_found"})
		return
	}
	conn, _ := s.effectiveConnection(r.Context(), user.ID, srv)
	principal := &mcp.Principal{
		UserID:    user.ID,
		ClientID:  "gateway-ui-tester",
		Scopes:    []string{mcp.ScopeRead, mcp.ScopeWrite},
		TokenKind: "ui",
	}
	res, _, err := s.invokeUpstreamTool(r.Context(), user, principal, srv, conn, strings.TrimSpace(req.ToolName), req.Arguments)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Service) handleActivity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, _ := auth.UserFromContext(r.Context())
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	logs, err := s.store.ListProxyCalls(r.Context(), user.ID, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_activity_failed"})
		return
	}
	if logs == nil {
		logs = []*ProxyCallLog{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":             logs,
		"jwks":             s.CombinedJWKS(),
		"gateway_issuer":   s.cfg.PublicOrigin,
		"gateway_jwks_url": s.cfg.PublicOrigin + "/.well-known/jwks.json",
	})
}

// CombinedJWKS returns the RFC 7517 JWKS containing the MCP Gateway's Ed25519 key
// plus (when outbound web SSO is enabled) the platform SSO handoff Ed25519 key.
func (s *Service) CombinedJWKS() map[string]any {
	keys := make([]map[string]any, 0, 2)
	if gwDoc := s.signer.JWKS(); gwDoc != nil {
		if gwKeys, ok := gwDoc["keys"].([]map[string]any); ok {
			keys = append(keys, gwKeys...)
		}
	}
	if s.authSvc != nil {
		if ssoSigner := s.authSvc.SSOSigner(); ssoSigner != nil {
			keys = append(keys, ssoSigner.JWK())
		}
	}
	return auth.CombineJWKS(keys...)
}

func (s *Service) handleCombinedJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, s.CombinedJWKS())
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
