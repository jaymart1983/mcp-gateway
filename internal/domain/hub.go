package domain

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jaymart1983/modular-web-app-platform/pkg/auth"
	"github.com/jaymart1983/modular-web-app-platform/pkg/mcp"
	"github.com/jaymart1983/modular-web-app-platform/pkg/security"
)

const gatewayVersion = "1.0.0"

// wafTurnstileExemptPaths enumerates AI/MCP protocol and liveness paths that must
// never be gated behind Cloudflare WAF challenges, Cloudflare Access, or Turnstile.
var wafTurnstileExemptPaths = []string{
	"/mcp",
	"/.well-known/*",
	"/register",
	"/token",
	"/revoke",
	"/healthz",
}

// registerHubRoutes mounts /api/hub/* monitoring and management endpoints for hub.<domain>.
func (s *Service) registerHubRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/hub/status", s.requireHubAuth(false, http.HandlerFunc(s.handleHubStatus)))
	mux.Handle("GET /api/hub/connectors", s.requireHubAuth(false, http.HandlerFunc(s.handleHubConnectors)))
	mux.Handle("GET /api/hub/clients", s.requireHubAuth(false, http.HandlerFunc(s.handleHubClients)))

	mux.Handle("POST /api/hub/connectors/{id}/sync", s.requireHubAuth(true, http.HandlerFunc(s.handleHubSyncConnector)))
	mux.Handle("POST /api/hub/sync-all", s.requireHubAuth(true, http.HandlerFunc(s.handleHubSyncAll)))
	mux.Handle("PATCH /api/hub/connectors/{id}", s.requireHubAuth(true, http.HandlerFunc(s.handleHubPatchConnector)))
	mux.Handle("DELETE /api/hub/clients/{id}", s.requireHubAuth(true, http.HandlerFunc(s.handleHubRevokeClient)))
}

// requireHubAuth authenticates requests via either a browser session cookie or a server-side
// Bearer Personal Access Token (mcp_pat_*). When requireAdminWrite is true, the resolved user
// must hold role "admin" and (if using a PAT) the token must carry "write" or "admin" scope.
func (s *Service) requireHubAuth(requireAdminWrite bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")

		var (
			user   *auth.User
			scopes []string
			viaPAT bool
		)

		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(hdr, "Bearer ") {
			raw := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
			if raw == "" || s.mcpStore == nil {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
				return
			}
			hash := security.HashToken(s.cfg.SessionKey, raw)
			pat, err := s.mcpStore.GetPATByHash(r.Context(), hash)
			if err != nil || pat == nil || pat.RevokedAt != nil || (pat.ExpiresAt != nil && time.Now().UTC().After(*pat.ExpiresAt)) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
				return
			}
			u, err := s.authStore.GetUserByID(r.Context(), pat.UserID)
			if err != nil || u == nil || !u.Active {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
				return
			}
			_ = s.mcpStore.TouchPAT(r.Context(), pat.ID)
			user = u
			scopes = pat.Scopes
			viaPAT = true
		} else {
			u, err := s.authSvc.AuthenticateRequest(r)
			if err != nil || u == nil || !u.Active {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "authentication_required"})
				return
			}
			user = u
		}

		if viaPAT {
			p := &mcp.Principal{UserID: user.ID, Scopes: scopes, TokenKind: "pat"}
			if requireAdminWrite {
				if user.Role != "admin" || !p.HasScope(mcp.ScopeWrite) {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_write_scope_required"})
					return
				}
			} else if !p.HasScope(mcp.ScopeRead) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "read_scope_required"})
				return
			}
		} else if requireAdminWrite && user.Role != "admin" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "admin_required"})
			return
		}

		next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), user)))
	})
}

type hubConnectorSummary struct {
	ID                      string           `json:"id"`
	Slug                    string           `json:"slug"`
	Name                    string           `json:"name"`
	Description             string           `json:"description"`
	MCPURL                  string           `json:"mcp_url"`
	AuthMode                string           `json:"auth_mode"`
	Enabled                 bool             `json:"enabled"`
	SharedCredentialAllowed bool             `json:"shared_credential_allowed"`
	IconURL                 string           `json:"icon_url,omitempty"`
	Status                  string           `json:"status"` // connected | needs_auth | error | disabled
	ConnectedUsers          int              `json:"connected_users"`
	ErrorConnections        int              `json:"error_connections"`
	HasSharedConnection     bool             `json:"has_shared_connection"`
	ToolCount               int              `json:"tool_count"`
	ResourceCount           int              `json:"resource_count"`
	HasUIApps               bool             `json:"has_ui_apps"`
	LastSyncAt              *time.Time       `json:"last_sync_at,omitempty"`
	LastError               string           `json:"last_error,omitempty"`
	ServerInfo              CachedServerInfo `json:"server_info"`
	UpdatedAt               time.Time        `json:"updated_at"`
}

func aggregateHubConnectors(servers []*UpstreamServer, allConns []*UpstreamConnection) []hubConnectorSummary {
	connsByServer := make(map[string][]*UpstreamConnection, len(servers))
	for _, c := range allConns {
		connsByServer[c.ServerID] = append(connsByServer[c.ServerID], c)
	}

	out := make([]hubConnectorSummary, 0, len(servers))
	for _, srv := range servers {
		item := hubConnectorSummary{
			ID:                      srv.ID,
			Slug:                    srv.Slug,
			Name:                    srv.Name,
			Description:             srv.Description,
			MCPURL:                  srv.MCPURL,
			AuthMode:                srv.AuthMode,
			Enabled:                 srv.Enabled,
			SharedCredentialAllowed: srv.SharedCredentialAllowed,
			IconURL:                 srv.IconURL,
			Status:                  ConnStatusNeedsAuth,
			UpdatedAt:               srv.UpdatedAt,
		}
		if !srv.Enabled {
			item.Status = ConnStatusDisabled
		} else if srv.AuthMode == AuthModeGatewayJWT {
			item.Status = ConnStatusConnected
		}

		for _, c := range connsByServer[srv.ID] {
			if c.IsShared {
				item.HasSharedConnection = true
			}
			switch c.Status {
			case ConnStatusConnected:
				item.ConnectedUsers++
			case ConnStatusError:
				item.ErrorConnections++
			}
			if len(c.CachedTools) > item.ToolCount {
				item.ToolCount = len(c.CachedTools)
			}
			if len(c.CachedResources) > item.ResourceCount {
				item.ResourceCount = len(c.CachedResources)
			}
			if c.CachedServerInfo.HasUIApps {
				item.HasUIApps = true
			}
			for _, res := range c.CachedResources {
				if strings.HasPrefix(res.URI, "ui://") {
					item.HasUIApps = true
					break
				}
			}
			if c.LastSyncAt != nil && (item.LastSyncAt == nil || c.LastSyncAt.After(*item.LastSyncAt)) {
				ts := *c.LastSyncAt
				item.LastSyncAt = &ts
				if c.CachedServerInfo.Name != "" || c.CachedServerInfo.Version != "" {
					item.ServerInfo = c.CachedServerInfo
				}
			}
			if c.LastError != "" && item.LastError == "" {
				item.LastError = c.LastError
			}
		}

		if srv.Enabled {
			if item.ConnectedUsers > 0 {
				item.Status = ConnStatusConnected
			} else if item.ErrorConnections > 0 {
				item.Status = ConnStatusError
			} else if srv.AuthMode == AuthModeGatewayJWT {
				item.Status = ConnStatusConnected
			} else {
				item.Status = ConnStatusNeedsAuth
			}
		}

		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

func (s *Service) handleHubStatus(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	now := time.Now().UTC()

	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"service":    "mcp-gateway",
			"slug":       s.cfg.AppSlug,
			"status":     "degraded",
			"checked_at": now,
			"error":      "database_unavailable",
		})
		return
	}
	allConns, _ := s.store.ListAllConnections(r.Context())
	connectors := aggregateHubConnectors(servers, allConns)

	enabledCount := 0
	connectedCount := 0
	errorCount := 0
	needsAuthCount := 0
	totalTools := 0
	totalUIApps := 0
	for _, c := range connectors {
		if c.Enabled {
			enabledCount++
		}
		switch c.Status {
		case ConnStatusConnected:
			connectedCount++
		case ConnStatusError:
			errorCount++
		case ConnStatusNeedsAuth:
			needsAuthCount++
		}
		totalTools += c.ToolCount
		if c.HasUIApps {
			totalUIApps++
		}
	}

	activeClients := 0
	activePATs := 0
	if s.mcpStore != nil {
		if clients, err := s.mcpStore.ListActiveClients(r.Context()); err == nil {
			activeClients = len(clients)
		}
		if pats, err := s.mcpStore.ListPATsByUser(r.Context(), user.ID); err == nil {
			for _, pat := range pats {
				if pat.RevokedAt == nil && (pat.ExpiresAt == nil || now.Before(*pat.ExpiresAt)) {
					activePATs++
				}
			}
		}
	}

	const callWindow = 50
	recentLogs, _ := s.store.ListProxyCalls(r.Context(), "", callWindow)
	okCalls := 0
	errCalls := 0
	totalLatency := 0
	for _, l := range recentLogs {
		if l.Status == "ok" {
			okCalls++
		} else {
			errCalls++
		}
		totalLatency += l.LatencyMS
	}
	avgLatency := 0
	if len(recentLogs) > 0 {
		avgLatency = totalLatency / len(recentLogs)
	}

	exempt := append([]string(nil), wafTurnstileExemptPaths...)
	writeJSON(w, http.StatusOK, map[string]any{
		"service":    "mcp-gateway",
		"slug":       s.cfg.AppSlug,
		"name":       s.cfg.AppName,
		"status":     "ok",
		"version":    gatewayVersion,
		"checked_at": now,
		"endpoints": map[string]any{
			"public_origin":              s.cfg.PublicOrigin,
			"healthz":                    s.cfg.PublicOrigin + "/healthz",
			"mcp":                        s.cfg.MCPResourceURL(),
			"jwks":                       s.cfg.PublicOrigin + "/.well-known/jwks.json",
			"oauth_protected_resource":   s.cfg.PublicOrigin + "/.well-known/oauth-protected-resource/mcp",
			"oauth_authorization_server": s.cfg.PublicOrigin + "/.well-known/oauth-authorization-server",
			"register":                   s.cfg.PublicOrigin + "/register",
			"token":                      s.cfg.PublicOrigin + "/token",
			"waf_turnstile_exempt_paths": exempt,
		},
		"signing": map[string]any{
			"issuer": s.signer.Issuer(),
			"kid":    s.signer.KeyID(),
			"alg":    "EdDSA",
			"crv":    "Ed25519",
		},
		"summary": map[string]any{
			"connectors_total":      len(connectors),
			"connectors_enabled":    enabledCount,
			"connectors_connected":  connectedCount,
			"connectors_error":      errorCount,
			"connectors_needs_auth": needsAuthCount,
			"tools_total":           totalTools,
			"ui_apps_connectors":    totalUIApps,
			"ai_clients_active":     activeClients,
			"pats_active_caller":    activePATs,
			"recent_calls": map[string]any{
				"window_size":    callWindow,
				"total":          len(recentLogs),
				"ok":             okCalls,
				"error":          errCalls,
				"avg_latency_ms": avgLatency,
			},
		},
	})
}

func (s *Service) handleHubConnectors(w http.ResponseWriter, r *http.Request) {
	servers, err := s.store.ListServers(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_connectors_failed"})
		return
	}
	allConns, _ := s.store.ListAllConnections(r.Context())
	connectors := aggregateHubConnectors(servers, allConns)

	existingSlugs := make(map[string]bool, len(servers))
	for _, srv := range servers {
		existingSlugs[srv.Slug] = true
	}
	availablePresets := make([]PresetApp, 0)
	for _, p := range s.presetApps() {
		if !existingSlugs[p.Slug] {
			availablePresets = append(availablePresets, p)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at":        time.Now().UTC(),
		"gateway_mcp_url":   s.cfg.MCPResourceURL(),
		"connectors":        connectors,
		"available_presets": availablePresets,
	})
}

func (s *Service) handleHubClients(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	now := time.Now().UTC()

	type clientSummary struct {
		ClientID         string     `json:"client_id"`
		ClientName       string     `json:"client_name"`
		RegistrationMode string     `json:"registration_mode"`
		Status           string     `json:"status"`
		ApprovedAt       *time.Time `json:"approved_at,omitempty"`
		LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
		CreatedAt        time.Time  `json:"created_at"`
	}
	type patSummary struct {
		ID            string     `json:"id"`
		Name          string     `json:"name"`
		DisplayPrefix string     `json:"display_prefix"`
		Scopes        []string   `json:"scopes"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty"`
		LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
		CreatedAt     time.Time  `json:"created_at"`
	}

	oauthClients := make([]clientSummary, 0)
	pats := make([]patSummary, 0)

	if s.mcpStore != nil {
		if list, err := s.mcpStore.ListActiveClients(r.Context()); err == nil {
			for _, c := range list {
				oauthClients = append(oauthClients, clientSummary{
					ClientID:         c.ClientID,
					ClientName:       c.ClientName,
					RegistrationMode: c.RegistrationMode,
					Status:           c.Status,
					ApprovedAt:       c.ApprovedAt,
					LastUsedAt:       c.LastUsedAt,
					CreatedAt:        c.CreatedAt,
				})
			}
		}
		if list, err := s.mcpStore.ListPATsByUser(r.Context(), user.ID); err == nil {
			for _, p := range list {
				if p.RevokedAt != nil {
					continue
				}
				if p.ExpiresAt != nil && now.After(*p.ExpiresAt) {
					continue
				}
				scopes := p.Scopes
				if scopes == nil {
					scopes = []string{}
				}
				pats = append(pats, patSummary{
					ID:            p.ID,
					Name:          p.Name,
					DisplayPrefix: p.DisplayPrefix,
					Scopes:        scopes,
					ExpiresAt:     p.ExpiresAt,
					LastUsedAt:    p.LastUsedAt,
					CreatedAt:     p.CreatedAt,
				})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"checked_at": now,
		"mcp_url":    s.cfg.MCPResourceURL(),
		"summary": map[string]int{
			"active_oauth_clients":   len(oauthClients),
			"active_pats_for_caller": len(pats),
		},
		"oauth_clients": oauthClients,
		"pats":          pats,
	})
}

func (s *Service) handleHubSyncConnector(w http.ResponseWriter, r *http.Request) {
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
		status := ConnStatusError
		if conn != nil {
			status = conn.Status
		} else if errors.Is(syncErr, ErrUpstreamNotConnected) {
			status = ConnStatusNeedsAuth
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           false,
			"connector_id": srv.ID,
			"slug":         srv.Slug,
			"status":       status,
			"error":        syncErr.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"connector_id":   srv.ID,
		"slug":           srv.Slug,
		"status":         conn.Status,
		"tool_count":     len(conn.CachedTools),
		"resource_count": len(conn.CachedResources),
	})
}

func (s *Service) handleHubSyncAll(w http.ResponseWriter, r *http.Request) {
	user, _ := auth.UserFromContext(r.Context())
	results := s.SyncAllForUser(r.Context(), user, "")
	if results == nil {
		results = []SyncResult{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	})
}

func (s *Service) handleHubPatchConnector(w http.ResponseWriter, r *http.Request) {
	s.handleUpdateServer(w, r)
}

func (s *Service) handleHubRevokeClient(w http.ResponseWriter, r *http.Request) {
	if s.mcpStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "mcp_store_unavailable"})
		return
	}
	user, _ := auth.UserFromContext(r.Context())
	clientID := strings.TrimSpace(r.PathValue("id"))
	if clientID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "client_id_required"})
		return
	}
	if _, err := s.mcpStore.GetClient(r.Context(), clientID); errors.Is(err, mcp.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "load_failed"})
		return
	}
	_ = s.mcpStore.RevokeClientTokens(r.Context(), clientID)
	if err := s.mcpStore.RevokeClient(r.Context(), clientID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "revoke_failed"})
		return
	}
	_ = s.authStore.RecordAudit(r.Context(), "hub.mcp_client.revoked", user.ID, clientID, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"revoked_client_id": clientID,
	})
}
