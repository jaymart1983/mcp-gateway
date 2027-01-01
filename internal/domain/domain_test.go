package domain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jaymart1983/homelab-ops/platform/pkg/auth"
	"github.com/jaymart1983/homelab-ops/platform/pkg/config"
	"github.com/jaymart1983/homelab-ops/platform/pkg/mcp"
	"github.com/jaymart1983/homelab-ops/platform/pkg/security"
	"github.com/jaymart1983/homelab-ops/platform/pkg/server"
)

type gatewayHarness struct {
	mux       *http.ServeMux
	httpSrv   *httptest.Server
	cfg       *config.Config
	authStore *auth.MemoryStore
	mcpStore  *mcp.MemoryStore
	gwStore   *MemoryStore
	svc       *Service
}

func newGatewayHarness(t *testing.T) *gatewayHarness {
	t.Helper()
	mux := http.NewServeMux()
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":          "mcp",
			"APP_NAME":          "MCP Gateway",
			"APP_PUBLIC_ORIGIN": httpSrv.URL,
			"APP_SESSION_KEY":   strings.Repeat("g", 32),
			"AUTH_DEV_LOGIN":    "1",
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}

	authStore := auth.NewMemoryStore()
	authSvc := auth.NewService(cfg, authStore, nil)
	authSvc.SetDisableJWKSRoute(true)
	mcpStore := mcp.NewMemoryStore()
	mcpSrv := mcp.NewServer(cfg, mcpStore, authSvc, authStore)
	gwStore := NewMemoryStore()
	svc, err := NewService(cfg, gwStore, authStore, authSvc, mcpSrv, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMCPStore(mcpStore)

	authSvc.RegisterRoutes(mux)
	mcpSrv.RegisterRoutes(mux)
	svc.RegisterRoutes(mux)

	return &gatewayHarness{
		mux:       mux,
		httpSrv:   httpSrv,
		cfg:       cfg,
		authStore: authStore,
		mcpStore:  mcpStore,
		gwStore:   gwStore,
		svc:       svc,
	}
}

func (h *gatewayHarness) seedUserAndPAT(t *testing.T, sub, email, role string) (*auth.User, string) {
	t.Helper()
	u, err := h.authStore.UpsertUser(context.Background(), &auth.User{
		GoogleSub:   sub,
		Email:       email,
		DisplayName: email,
		Role:        role,
		Active:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawPAT, err := security.RandomToken(h.cfg.TokenPrefix("pat"), 24)
	if err != nil {
		t.Fatal(err)
	}
	err = h.mcpStore.CreatePAT(context.Background(), &mcp.PersonalAccessToken{
		UserID:        u.ID,
		Name:          "test-pat",
		TokenHash:     security.HashToken(h.cfg.SessionKey, rawPAT),
		DisplayPrefix: security.DisplayPrefix(rawPAT),
		Scopes:        []string{mcp.ScopeRead, mcp.ScopeWrite},
	})
	if err != nil {
		t.Fatal(err)
	}
	return u, rawPAT
}

func (h *gatewayHarness) callGatewayMCP(t *testing.T, pat, body string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.httpSrv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+pat)
	resp, err := h.httpSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("gateway /mcp returned %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestEndToEndGatewayJWKSAndUIAppPassthrough proves true zero-click Google-sub SSO from
// Gateway -> real downstream pkg/mcp.Server + full ui:// MCP App passthrough + per-user isolation.
func TestEndToEndGatewayJWKSAndUIAppPassthrough(t *testing.T) {
	gw := newGatewayHarness(t)

	// Stand up a real downstream mwap MCP server (simulating Budget) trusting gw's JWKS!
	downMux := http.NewServeMux()
	downSrv := httptest.NewServer(downMux)
	t.Cleanup(downSrv.Close)

	downCfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":             "budget",
			"APP_NAME":             "Budget",
			"APP_PUBLIC_ORIGIN":    downSrv.URL,
			"APP_SESSION_KEY":      strings.Repeat("b", 32),
			"GOOGLE_CLIENT_ID":     "gid",
			"GOOGLE_CLIENT_SECRET": "gsec",
			"AUTH_ALLOWED_EMAILS":  "alice@example.com,bob@example.com",
			"AUTH_ADMIN_EMAILS":    "alice@example.com",
			"MCP_GATEWAY_ISSUER":   gw.httpSrv.URL,
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	downAuthStore := auth.NewMemoryStore()
	downAuthSvc := auth.NewService(downCfg, downAuthStore, nil)
	downMCP := mcp.NewServer(downCfg, mcp.NewMemoryStore(), downAuthSvc, downAuthStore)
	downMCP.SetGatewayHTTPClient(gw.httpSrv.Client())
	downMCP.RegisterResource(mcp.ResourceDefinition{
		URI:      "ui://budget/dashboard",
		Name:     "budget_dashboard",
		Title:    "Budget Dashboard",
		MIMEType: "text/html;profile=mcp-app",
		Read: func(_ context.Context, _ *mcp.Principal) (string, error) {
			return "<!doctype html><html><body><h1>Live Budget App</h1></body></html>", nil
		},
	})
	downMCP.RegisterTool(mcp.ToolDefinition{
		Name:          "get_financial_overview",
		Title:         "Financial Overview",
		Description:   "Show household net worth",
		RequiredScope: mcp.ScopeRead,
		Meta: map[string]any{
			"ui": map[string]any{"resourceUri": "ui://budget/dashboard"},
		},
		Handler: func(ctx context.Context, p *mcp.Principal, _ json.RawMessage) (any, error) {
			u, _ := downAuthStore.GetUserByID(ctx, p.UserID)
			return &mcp.ToolResult{
				Content:           []mcp.ContentBlock{{Type: "text", Text: "Overview for " + u.Email}},
				StructuredContent: map[string]any{"caller_email": u.Email, "caller_sub": u.GoogleSub, "net_worth": 500000},
			}, nil
		},
	})
	downMCP.RegisterRoutes(downMux)

	// Register downstream server in gateway using gateway_jwt mode.
	gw.svc.SetHTTPClient(downSrv.Client())
	srv, err := gw.gwStore.CreateServer(context.Background(), &UpstreamServer{
		Slug:     "budget",
		Name:     "Budget",
		MCPURL:   downSrv.URL + "/mcp",
		AuthMode: AuthModeGatewayJWT,
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Two distinct household users with distinct Google subs.
	_, patAlice := gw.seedUserAndPAT(t, "google-sub-alice", "alice@example.com", "admin")
	_, patBob := gw.seedUserAndPAT(t, "google-sub-bob", "bob@example.com", "member")
	_, patMallory := gw.seedUserAndPAT(t, "google-sub-mallory", "mallory@evil.example", "member")

	// 1. initialize advertises io.modelcontextprotocol/ui extension automatically!
	initResp := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	initBytes, _ := json.Marshal(initResp)
	if !strings.Contains(string(initBytes), "io.modelcontextprotocol/ui") {
		t.Fatalf("expected io.modelcontextprotocol/ui capability, got %s", string(initBytes))
	}

	// 2. tools/list returns budget__get_financial_overview with preserved ui://budget/dashboard metadata.
	toolsResp := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	toolsBytes, _ := json.Marshal(toolsResp)
	if !strings.Contains(string(toolsBytes), "budget__get_financial_overview") || !strings.Contains(string(toolsBytes), "ui://budget/dashboard") {
		t.Fatalf("expected proxied tool + ui meta, got %s", string(toolsBytes))
	}

	// 3. Alice calls tool -> downstream receives Alice's immutable Google sub!
	aliceCall := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"budget__get_financial_overview","arguments":{}}}`)
	aliceBytes, _ := json.Marshal(aliceCall)
	if !strings.Contains(string(aliceBytes), "alice@example.com") || !strings.Contains(string(aliceBytes), "google-sub-alice") || !strings.Contains(string(aliceBytes), "500000") {
		t.Fatalf("expected Alice's identity and structuredContent, got %s", string(aliceBytes))
	}

	// 4. Bob calls tool -> downstream receives Bob's immutable Google sub (strict per-user isolation!).
	bobCall := gw.callGatewayMCP(t, patBob, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"budget__get_financial_overview","arguments":{}}}`)
	bobBytes, _ := json.Marshal(bobCall)
	if !strings.Contains(string(bobBytes), "bob@example.com") || !strings.Contains(string(bobBytes), "google-sub-bob") {
		t.Fatalf("expected Bob's identity, got %s", string(bobBytes))
	}

	// 5. Mallory (not in downstream app's allowlist) is rejected by downstream even though gateway signed her JWT!
	malloryCall := gw.callGatewayMCP(t, patMallory, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"budget__get_financial_overview","arguments":{}}}`)
	malloryBytes, _ := json.Marshal(malloryCall)
	if !strings.Contains(string(malloryBytes), `"isError":true`) {
		t.Fatalf("expected downstream rejection for non-allowlisted user, got %s", string(malloryBytes))
	}

	// 6. resources/list & resources/read proxy ui://budget/dashboard HTML seamlessly!
	resList := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":6,"method":"resources/list"}`)
	resListBytes, _ := json.Marshal(resList)
	if !strings.Contains(string(resListBytes), "ui://budget/dashboard") {
		t.Fatalf("expected ui://budget/dashboard in resources/list, got %s", string(resListBytes))
	}
	resRead := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"ui://budget/dashboard"}}`)
	resReadBytes, _ := json.Marshal(resRead)
	if !strings.Contains(string(resReadBytes), "Live Budget App") {
		t.Fatalf("expected proxied UI HTML, got %s", string(resReadBytes))
	}

	// 7. Per-user tool disable hides the tool for Alice without affecting Bob.
	aliceUser, _ := gw.authStore.GetUserByEmail(context.Background(), "alice@example.com")
	if err := gw.gwStore.SetToolOverride(context.Background(), aliceUser.ID, srv.ID, "get_financial_overview", false); err != nil {
		t.Fatal(err)
	}
	aliceToolsAfter := gw.callGatewayMCP(t, patAlice, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`)
	aliceToolsBytes, _ := json.Marshal(aliceToolsAfter)
	if strings.Contains(string(aliceToolsBytes), "budget__get_financial_overview") {
		t.Fatalf("disabled tool should be hidden for Alice: %s", string(aliceToolsBytes))
	}
	bobToolsAfter := gw.callGatewayMCP(t, patBob, `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	bobToolsBytes, _ := json.Marshal(bobToolsAfter)
	if !strings.Contains(string(bobToolsBytes), "budget__get_financial_overview") {
		t.Fatalf("tool should remain visible for Bob: %s", string(bobToolsBytes))
	}
}

// TestOAuth2BrokerAndSSEResponse verifies OAuth 2.1 DCR+PKCE linking, encrypted token storage,
// automatic token refresh on 401, and SSE text/event-stream MCP response decoding.
func TestOAuth2BrokerAndSSEResponse(t *testing.T) {
	gw := newGatewayHarness(t)

	// Mock upstream OAuth 2.1 + SSE Streamable HTTP MCP server.
	var upURL string
	upMux := http.NewServeMux()
	upMux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"resource":              upURL + "/mcp",
			"authorization_servers": []string{upURL},
			"scopes_supported":      []string{"read", "write"},
		})
	})
	upMux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                 upURL,
			"authorization_endpoint": upURL + "/authorize",
			"token_endpoint":         upURL + "/token",
			"registration_endpoint":  upURL + "/register",
		})
	})
	upMux.HandleFunc("POST /register", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, map[string]any{"client_id": "up_client_1"})
	})
	upMux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token":  "up_at_expired",
				"refresh_token": "up_rt_v1",
				"expires_in":    3600,
				"scope":         "read write",
			})
		case "refresh_token":
			if r.Form.Get("refresh_token") != "up_rt_v1" {
				http.Error(w, "invalid refresh", http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token":  "up_at_fresh",
				"refresh_token": "up_rt_v2",
				"expires_in":    3600,
			})
		}
	})
	upMux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if authHdr != "Bearer up_at_fresh" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var rpc struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rpc)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "sess-123")
		var payload map[string]any
		switch rpc.Method {
		case "initialize":
			payload = map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "email", "version": "1.0"},
			}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			payload = map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{
				"tools": []map[string]any{
					{"name": "email_list_threads", "description": "List threads", "inputSchema": map[string]any{"type": "object"}},
				},
			}}
		case "tools/call":
			payload = map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": "3 unread threads"}},
			}}
		}
		b, _ := json.Marshal(payload)
		_, _ = w.Write([]byte("event: message\ndata: " + string(b) + "\n\n"))
	})
	upSrv := httptest.NewServer(upMux)
	t.Cleanup(upSrv.Close)
	upURL = upSrv.URL

	gw.svc.SetHTTPClient(upSrv.Client())
	srv, err := gw.gwStore.CreateServer(context.Background(), &UpstreamServer{
		Slug:     "email",
		Name:     "Email",
		MCPURL:   upURL + "/mcp",
		AuthMode: AuthModeOAuth2,
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	user, pat := gw.seedUserAndPAT(t, "sub-1", "alice@example.com", "admin")

	// Start OAuth 2.1 DCR + PKCE flow.
	authURL, err := gw.svc.StartOAuthFlow(context.Background(), user, srv, false)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsed.Query().Get("state")
	if state == "" || parsed.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected authorize URL: %s", authURL)
	}

	// Complete callback: gets "up_at_expired", initial sync hits 401 -> transparently refreshes to "up_at_fresh"!
	if _, err := gw.svc.CompleteOAuthCallback(context.Background(), user, state, "code-abc"); err != nil {
		t.Fatal(err)
	}

	// Verify redundant prefix deduplication: email_list_threads -> email__list_threads!
	toolsResp := gw.callGatewayMCP(t, pat, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	toolsBytes, _ := json.Marshal(toolsResp)
	if !strings.Contains(string(toolsBytes), `"email__list_threads"`) {
		t.Fatalf("expected deduplicated tool name email__list_threads, got %s", string(toolsBytes))
	}

	// Verify tool call routes through SSE upstream and returns result!
	callResp := gw.callGatewayMCP(t, pat, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"email__list_threads","arguments":{}}}`)
	callBytes, _ := json.Marshal(callResp)
	if !strings.Contains(string(callBytes), "3 unread threads") {
		t.Fatalf("expected proxied SSE result, got %s", string(callBytes))
	}

	// Verify stored tokens are encrypted at rest (no plaintext in store).
	conn, err := gw.gwStore.GetConnection(context.Background(), user.ID, srv.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(conn.AccessTokenEnc, "up_at_fresh") || strings.Contains(conn.RefreshTokenEnc, "up_rt_v2") {
		t.Fatal("upstream tokens must be encrypted at rest")
	}
	if conn.LastSyncAt == nil || time.Since(*conn.LastSyncAt) > time.Minute {
		t.Fatal("expected recent LastSyncAt")
	}
}

func TestExposeHelpers(t *testing.T) {
	if got := exposeResourceURI("budget", "ui://budget/dashboard"); got != "ui://budget/dashboard" {
		t.Fatalf("expected verbatim ui://budget/dashboard, got %q", got)
	}
	if got := exposeResourceURI("extapp", "ui://widget/chart"); got != "ui://extapp/widget/chart" {
		t.Fatalf("expected namespaced ui URI, got %q", got)
	}
	if got := deriveBaseDomain("https://mcp.example.org"); got != "example.org" {
		t.Fatalf("unexpected base domain: %q", got)
	}
}

func TestHubMonitoringAndManagementAPI(t *testing.T) {
	gw := newGatewayHarness(t)

	// Seed admin (read+write PAT), read-only admin PAT, and non-admin member (read+write PAT).
	adminUser, adminWritePAT := gw.seedUserAndPAT(t, "sub-admin", "admin@example.com", "admin")
	memberUser, memberPAT := gw.seedUserAndPAT(t, "sub-member", "member@example.com", "member")

	rawReadPAT, err := security.RandomToken(gw.cfg.TokenPrefix("pat"), 24)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.mcpStore.CreatePAT(context.Background(), &mcp.PersonalAccessToken{
		UserID:        adminUser.ID,
		Name:          "hub-readonly",
		TokenHash:     security.HashToken(gw.cfg.SessionKey, rawReadPAT),
		DisplayPrefix: security.DisplayPrefix(rawReadPAT),
		Scopes:        []string{mcp.ScopeRead},
	}); err != nil {
		t.Fatal(err)
	}

	// Seed an active OAuth AI client (Gemini) and an upstream server with encrypted connection + proxy logs.
	now := time.Now().UTC()
	if err := gw.mcpStore.CreateClient(context.Background(), &mcp.OAuthClient{
		ClientID:         "dcr_gemini_1",
		ClientName:       "Gemini",
		ClientSecretHash: "super-secret-hash-must-not-leak",
		RegistrationMode: "dcr",
		Status:           "active",
		ApprovedByUserID: adminUser.ID,
		ApprovedAt:       &now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := gw.mcpStore.ActivateClient(context.Background(), "dcr_gemini_1", adminUser.ID); err != nil {
		t.Fatal(err)
	}

	srv, err := gw.gwStore.CreateServer(context.Background(), &UpstreamServer{
		Slug:        "budget",
		Name:        "Budget",
		Description: "Household finances",
		MCPURL:      "https://budget.example.com/mcp",
		AuthMode:    AuthModeGatewayJWT,
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.gwStore.UpsertConnection(context.Background(), &UpstreamConnection{
		UserID:         adminUser.ID,
		ServerID:       srv.ID,
		Status:         ConnStatusConnected,
		AccessTokenEnc: "v1:encrypted-secret-must-not-leak",
		LastSyncAt:     &now,
		CachedServerInfo: CachedServerInfo{
			Name:      "budget",
			Version:   "1.2.0",
			HasUIApps: true,
		},
		CachedTools: []CachedTool{
			{Name: "get_overview", Description: "Overview"},
			{Name: "list_bills", Description: "Bills"},
		},
		CachedResources: []CachedResource{
			{URI: "ui://budget/dashboard", Name: "dashboard"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_ = gw.gwStore.RecordProxyCall(context.Background(), &ProxyCallLog{
		UserID:     memberUser.ID,
		ServerSlug: "budget",
		ToolName:   "get_overview",
		AuthMode:   AuthModeGatewayJWT,
		Status:     "ok",
		LatencyMS:  120,
	})
	_ = gw.gwStore.RecordProxyCall(context.Background(), &ProxyCallLog{
		UserID:       adminUser.ID,
		ServerSlug:   "budget",
		ToolName:     "list_bills",
		AuthMode:     AuthModeGatewayJWT,
		Status:       "error",
		LatencyMS:    80,
		ErrorSummary: "timeout",
	})

	doReq := func(method, path, token, body string) *http.Response {
		t.Helper()
		var bodyReader *strings.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		} else {
			bodyReader = strings.NewReader("")
		}
		req, err := http.NewRequest(method, gw.httpSrv.URL+path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := gw.httpSrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Unauthenticated requests are rejected with 401.
	resp := doReq(http.MethodGet, "/api/hub/status", "", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// 2. GET /api/hub/status works with read-only PAT and returns clean metadata + WAF exempt paths.
	resp = doReq(http.MethodGet, "/api/hub/status", rawReadPAT, "")
	var statusBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&statusBody); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 status, got %d", resp.StatusCode)
	}
	rawStatus, _ := json.Marshal(statusBody)
	if strings.Contains(string(rawStatus), "encrypted-secret") || strings.Contains(string(rawStatus), "super-secret-hash") {
		t.Fatalf("status leaked secrets: %s", string(rawStatus))
	}
	summary := statusBody["summary"].(map[string]any)
	if int(summary["connectors_total"].(float64)) != 1 || int(summary["tools_total"].(float64)) != 2 || int(summary["ai_clients_active"].(float64)) != 1 {
		t.Fatalf("unexpected status summary: %v", summary)
	}
	recentCalls := summary["recent_calls"].(map[string]any)
	if int(recentCalls["total"].(float64)) != 2 || int(recentCalls["avg_latency_ms"].(float64)) != 100 {
		t.Fatalf("unexpected recent_calls: %v", recentCalls)
	}

	// 3. GET /api/hub/connectors returns aggregated catalog + presets without secrets.
	resp = doReq(http.MethodGet, "/api/hub/connectors", rawReadPAT, "")
	var connBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&connBody); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 connectors, got %d", resp.StatusCode)
	}
	rawConns, _ := json.Marshal(connBody)
	if strings.Contains(string(rawConns), "encrypted-secret") {
		t.Fatalf("connectors leaked ciphertext: %s", string(rawConns))
	}
	connsList := connBody["connectors"].([]any)
	if len(connsList) != 1 {
		t.Fatalf("expected 1 connector, got %d", len(connsList))
	}
	firstConn := connsList[0].(map[string]any)
	if firstConn["slug"] != "budget" || firstConn["status"] != ConnStatusConnected || int(firstConn["tool_count"].(float64)) != 2 || firstConn["has_ui_apps"] != true {
		t.Fatalf("unexpected connector summary: %v", firstConn)
	}

	// 4. GET /api/hub/clients lists active OAuth clients + caller PATs without hashes.
	resp = doReq(http.MethodGet, "/api/hub/clients", rawReadPAT, "")
	var clientBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&clientBody); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 clients, got %d", resp.StatusCode)
	}
	rawClients, _ := json.Marshal(clientBody)
	if strings.Contains(string(rawClients), "super-secret-hash") {
		t.Fatalf("clients leaked secret hash: %s", string(rawClients))
	}
	oauthClients := clientBody["oauth_clients"].([]any)
	if len(oauthClients) != 1 {
		t.Fatalf("expected 1 active oauth client, got %d", len(oauthClients))
	}

	// 5. Mutating Hub actions reject read-only PAT and non-admin member PAT with 403.
	resp = doReq(http.MethodPatch, "/api/hub/connectors/"+srv.ID, rawReadPAT, `{"enabled":false}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only PAT on PATCH, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPatch, "/api/hub/connectors/"+srv.ID, memberPAT, `{"enabled":false}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member PAT on PATCH, got %d", resp.StatusCode)
	}

	// 6. Admin read+write PAT can toggle connector and revoke OAuth AI client.
	resp = doReq(http.MethodPatch, "/api/hub/connectors/"+srv.ID, adminWritePAT, `{"enabled":false}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for admin PATCH, got %d", resp.StatusCode)
	}
	updatedSrv, err := gw.gwStore.GetServerByID(context.Background(), srv.ID)
	if err != nil || updatedSrv.Enabled {
		t.Fatalf("expected connector to be disabled, got %+v err=%v", updatedSrv, err)
	}

	resp = doReq(http.MethodDelete, "/api/hub/clients/dcr_gemini_1", adminWritePAT, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for admin DELETE client, got %d", resp.StatusCode)
	}
	activeAfter, _ := gw.mcpStore.ListActiveClients(context.Background())
	if len(activeAfter) != 0 {
		t.Fatalf("expected 0 active clients after revoke, got %d", len(activeAfter))
	}
}

func TestCombinedJWKSAndInboundSSOHandoff(t *testing.T) {
	// Stand up a mock trusted SSO issuer (e.g. hub.<domain>) serving its /.well-known/jwks.json.
	var issuerURL string
	var hubSigner *auth.SSOSigner
	hubMux := http.NewServeMux()
	hubMux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		hubSigner.HandleJWKS(w, r)
	})
	hubSrv := httptest.NewServer(hubMux)
	t.Cleanup(hubSrv.Close)
	issuerURL = hubSrv.URL
	var err error
	hubSigner, err = auth.NewSSOSigner(issuerURL, []byte(strings.Repeat("h", 32)))
	if err != nil {
		t.Fatal(err)
	}

	// Stand up MCP Gateway with BOTH outbound SSO issuer enabled AND inbound trusted issuer configured.
	mux := http.NewServeMux()
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":                 "mcp",
			"APP_NAME":                 "MCP Gateway",
			"APP_PUBLIC_ORIGIN":        httpSrv.URL,
			"APP_SESSION_KEY":          strings.Repeat("m", 32),
			"GOOGLE_CLIENT_ID":         "gid",
			"GOOGLE_CLIENT_SECRET":     "gsec",
			"AUTH_ALLOWED_EMAILS":      "alice@example.com",
			"AUTH_ADMIN_EMAILS":        "alice@example.com",
			"AUTH_SSO_ISSUER_ENABLED":  "1",
			"AUTH_SSO_TRUSTED_ISSUERS": issuerURL,
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}

	authStore := auth.NewMemoryStore()
	authSvc := auth.NewService(cfg, authStore, nil)
	authSvc.SetDisableJWKSRoute(true)
	authSvc.SSOVerifier().SetHTTPClient(hubSrv.Client())
	mcpStore := mcp.NewMemoryStore()
	mcpSrv := mcp.NewServer(cfg, mcpStore, authSvc, authStore)
	gwStore := NewMemoryStore()
	svc, err := NewService(cfg, gwStore, authStore, authSvc, mcpSrv, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMCPStore(mcpStore)

	// Must not panic on duplicate GET /.well-known/jwks.json registration!
	authSvc.RegisterRoutes(mux)
	mcpSrv.RegisterRoutes(mux)
	svc.RegisterRoutes(mux)

	// 1. Verify /.well-known/jwks.json publishes BOTH gw-* (MCP Gateway) and sso-* (Web SSO) keys.
	resp, err := httpSrv.Client().Get(httpSrv.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	var jwksDoc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Crv string `json:"crv"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwksDoc); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(jwksDoc.Keys) != 2 {
		t.Fatalf("expected 2 combined JWKS keys, got status=%d keys=%+v", resp.StatusCode, jwksDoc.Keys)
	}
	var hasGW, hasSSO bool
	for _, k := range jwksDoc.Keys {
		if strings.HasPrefix(k.Kid, "gw-") && k.Crv == "Ed25519" {
			hasGW = true
		}
		if strings.HasPrefix(k.Kid, "sso-") && k.Crv == "Ed25519" {
			hasSSO = true
		}
	}
	if !hasGW || !hasSSO {
		t.Fatalf("expected both gw-* and sso-* Ed25519 keys, got %+v", jwksDoc.Keys)
	}

	// 2. Verify inbound SSO handoff mints a valid session cookie and rejects token replay.
	tok, err := hubSigner.MintHandoffToken(httpSrv.URL, "google-sub-alice", "alice@example.com", "Alice", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	handoffURL := httpSrv.URL + "/auth/sso/handoff?token=" + url.QueryEscape(tok) + "&next=/tools"
	resp, err = noRedirectClient.Get(handoffURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/tools" {
		t.Fatalf("expected 303 -> /tools from SSO handoff, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if len(resp.Cookies()) == 0 {
		t.Fatal("expected session cookie to be set by SSO handoff")
	}

	// Replaying the same single-use JTI must be rejected (401/403).
	replayResp, err := noRedirectClient.Get(handoffURL)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode == http.StatusFound || replayResp.StatusCode == http.StatusSeeOther || replayResp.StatusCode == http.StatusOK {
		t.Fatalf("expected replayed SSO token to fail, got %d", replayResp.StatusCode)
	}
}

func TestTurnstileOnHumanLoginNeverBlocksMCPOrHubPAT(t *testing.T) {
	mux := http.NewServeMux()
	var srvURL string
	var handler http.Handler
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(httpSrv.Close)
	srvURL = httpSrv.URL

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":             "mcp",
			"APP_NAME":             "MCP Gateway",
			"APP_PUBLIC_ORIGIN":    srvURL,
			"APP_SESSION_KEY":      strings.Repeat("t", 32),
			"GOOGLE_CLIENT_ID":     "gid",
			"GOOGLE_CLIENT_SECRET": "gsec",
			"AUTH_ALLOWED_EMAILS":  "admin@example.com",
			"AUTH_ADMIN_EMAILS":    "admin@example.com",
			"TURNSTILE_SITE_KEY":   "1x00000000000000000000AA",
			"TURNSTILE_SECRET_KEY": "1x0000000000000000000000000000000AA",
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}

	authStore := auth.NewMemoryStore()
	authSvc := auth.NewService(cfg, authStore, nil)
	authSvc.SetDisableJWKSRoute(true)
	mcpStore := mcp.NewMemoryStore()
	mcpSrv := mcp.NewServer(cfg, mcpStore, authSvc, authStore)
	gwStore := NewMemoryStore()
	svc, err := NewService(cfg, gwStore, authStore, authSvc, mcpSrv, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetMCPStore(mcpStore)

	authSvc.RegisterRoutes(mux)
	mcpSrv.RegisterRoutes(mux)
	svc.RegisterRoutes(mux)
	handler = server.NewHandler(server.Options{
		Config: cfg,
		Mux:    mux,
		WebFS:  os.DirFS("../../web/static"),
	})

	// Seed admin user + PAT for Bearer tests.
	admin, err := authStore.UpsertUser(context.Background(), &auth.User{
		GoogleSub: "sub-admin", Email: "admin@example.com", DisplayName: "Admin", Role: "admin", Active: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawPAT, _ := security.RandomToken(cfg.TokenPrefix("pat"), 24)
	_ = mcpStore.CreatePAT(context.Background(), &mcp.PersonalAccessToken{
		UserID:        admin.ID,
		Name:          "hub-pat",
		TokenHash:     security.HashToken(cfg.SessionKey, rawPAT),
		DisplayPrefix: security.DisplayPrefix(rawPAT),
		Scopes:        []string{mcp.ScopeRead, mcp.ScopeWrite},
	})

	client := httpSrv.Client()
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1a. POST /auth/google/start without Turnstile token must fail closed with 403.
	postResp, err := noRedirectClient.PostForm(srvURL+"/auth/google/start", url.Values{"next": {"/"}})
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /auth/google/start without Turnstile token, got %d", postResp.StatusCode)
	}

	// 1b. Interactive GET /auth/google/start and unauthenticated MCP /authorize redirect cleanly
	// back to SignInCard (/?next=...) so users solve Turnstile before starting OAuth (platform/v0.8.1+).
	getResp, err := noRedirectClient.Get(srvURL + "/auth/google/start?next=/tools")
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusFound || getResp.Header.Get("Location") != "/?next=%2Ftools" {
		t.Fatalf("expected 302 -> /?next=%%2Ftools on GET /auth/google/start, got %d loc=%q", getResp.StatusCode, getResp.Header.Get("Location"))
	}

	authzResp, err := noRedirectClient.Get(srvURL + "/authorize?response_type=code&client_id=test")
	if err != nil {
		t.Fatal(err)
	}
	authzResp.Body.Close()
	if authzResp.StatusCode != http.StatusFound || !strings.HasPrefix(authzResp.Header.Get("Location"), "/?next=%2Fauthorize") {
		t.Fatalf("expected Turnstile-safe 302 -> /?next=%%2Fauthorize on unauthenticated /authorize, got %d loc=%q", authzResp.StatusCode, authzResp.Header.Get("Location"))
	}

	// 2. Public liveness, JWKS, OAuth discovery, DCR /register, /mcp, and Bearer-PAT /api/hub/status MUST remain exempt.
	for _, p := range []string{"/healthz", "/.well-known/jwks.json", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		r, err := client.Get(srvURL + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on Turnstile-exempt %s, got %d", p, r.StatusCode)
		}
	}

	regResp, err := client.Post(srvURL+"/register", "application/json", strings.NewReader(`{"client_name":"TestAI","redirect_uris":["http://127.0.0.1:9999/cb"]}`))
	if err != nil {
		t.Fatal(err)
	}
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on /register when Turnstile is enabled, got %d", regResp.StatusCode)
	}

	mcpReq, _ := http.NewRequest(http.MethodPost, srvURL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Authorization", "Bearer "+rawPAT)
	mcpResp, err := client.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /mcp with Bearer PAT when Turnstile is enabled, got %d", mcpResp.StatusCode)
	}

	hubReq, _ := http.NewRequest(http.MethodGet, srvURL+"/api/hub/status", nil)
	hubReq.Header.Set("Authorization", "Bearer "+rawPAT)
	hubResp, err := client.Do(hubReq)
	if err != nil {
		t.Fatal(err)
	}
	hubResp.Body.Close()
	if hubResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/hub/status with Bearer PAT when Turnstile is enabled, got %d", hubResp.StatusCode)
	}

	// 3. Unauthenticated root branding assets and PWA /sw.js must return 200 OK.
	for _, asset := range []string{"/logo.svg", "/favicon.svg", "/favicon.ico", "/favicon-32x32.png", "/apple-touch-icon.png", "/icon-192.png", "/icon-512.png", "/mcp-icon.png", "/manifest.webmanifest", "/sw.js"} {
		r, err := client.Get(srvURL + asset)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on unauthenticated branding/PWA asset %s, got %d", asset, r.StatusCode)
		}
	}
}

func TestUserProfileAndDefaultRole(t *testing.T) {
	mux := http.NewServeMux()
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":            "mcp",
			"APP_NAME":            "MCP Gateway",
			"APP_PUBLIC_ORIGIN":   httpSrv.URL,
			"APP_SESSION_KEY":     strings.Repeat("p", 32),
			"AUTH_DEV_LOGIN":      "1",
			"AUTH_DEFAULT_ROLE":   "member",
			"AUTH_PROFILE_FIELDS": "about_me,phone,address",
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultUserRole != "member" || !cfg.ProfileFields.AboutMe || !cfg.ProfileFields.Phone || !cfg.ProfileFields.Address || cfg.ProfileFields.Timezone {
		t.Fatalf("unexpected profile/role config: role=%q fields=%+v", cfg.DefaultUserRole, cfg.ProfileFields)
	}

	authStore := auth.NewMemoryStore()
	authSvc := auth.NewService(cfg, authStore, nil)
	authSvc.SetDisableJWKSRoute(true)
	authSvc.RegisterRoutes(mux)

	// Dev login creates a session cookie so we can exercise GET/PATCH /api/me/profile.
	loginResp, err := httpSrv.Client().Post(httpSrv.URL+"/auth/dev/login", "application/json", strings.NewReader(`{"email":"alice@example.com","display_name":"Alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || len(loginResp.Cookies()) == 0 {
		t.Fatalf("expected 200 + session cookie from dev login, got %d", loginResp.StatusCode)
	}
	sessCookie := loginResp.Cookies()[0]

	patchReq, _ := http.NewRequest(http.MethodPatch, httpSrv.URL+"/api/me/profile", strings.NewReader(`{"display_name":"Alice M.","about_me":"Homelab admin","phone":"555-0100"}`))
	patchReq.Header.Set("Content-Type", "application/json")
	patchReq.Header.Set("Origin", httpSrv.URL)
	patchReq.AddCookie(sessCookie)
	patchResp, err := httpSrv.Client().Do(patchReq)
	if err != nil {
		t.Fatal(err)
	}
	var profBody struct {
		User struct {
			DisplayName string            `json:"display_name"`
			Profile     map[string]string `json:"profile"`
		} `json:"user"`
		ProfileFields struct {
			AboutMe bool `json:"about_me"`
			Phone   bool `json:"phone"`
			Address bool `json:"address"`
		} `json:"profile_fields"`
	}
	if err := json.NewDecoder(patchResp.Body).Decode(&profBody); err != nil {
		t.Fatal(err)
	}
	patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on PATCH /api/me/profile, got %d", patchResp.StatusCode)
	}
	if profBody.User.DisplayName != "Alice M." || profBody.User.Profile["about_me"] != "Homelab admin" || !profBody.ProfileFields.AboutMe || !profBody.ProfileFields.Phone || !profBody.ProfileFields.Address {
		t.Fatalf("unexpected profile response: %+v", profBody)
	}

	// Verify platform/v0.9.2 mobile PWA OAuth callback recovery:
	// - Unauthenticated stale callback -> 303 /?auth_error=state_expired
	// - Authenticated duplicate callback -> 303 /
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	staleResp, err := noRedirectClient.Get(httpSrv.URL + "/auth/google/callback?state=expired&code=abc")
	if err != nil {
		t.Fatal(err)
	}
	staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusSeeOther || staleResp.Header.Get("Location") != "/?auth_error=state_expired" {
		t.Fatalf("expected 303 -> /?auth_error=state_expired, got %d loc=%q", staleResp.StatusCode, staleResp.Header.Get("Location"))
	}

	dupReq, _ := http.NewRequest(http.MethodGet, httpSrv.URL+"/auth/google/callback?state=expired&code=abc", nil)
	dupReq.AddCookie(sessCookie)
	dupResp, err := noRedirectClient.Do(dupReq)
	if err != nil {
		t.Fatal(err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusSeeOther || dupResp.Header.Get("Location") != "/" {
		t.Fatalf("expected 303 -> / for authenticated duplicate callback, got %d loc=%q", dupResp.StatusCode, dupResp.Header.Get("Location"))
	}
}

func TestPresetAppsIncludesCalendarAndDerivesBaseDomain(t *testing.T) {
	svc := &Service{
		cfg: &config.Config{
			PublicOrigin: "https://mcp.example.org",
		},
	}

	presets := svc.presetApps()
	bySlug := make(map[string]PresetApp, len(presets))
	for i, p := range presets {
		bySlug[p.Slug] = p
		if i > 0 && presets[i-1].Slug >= p.Slug {
			t.Fatalf("expected presets sorted by slug, got %q before %q", presets[i-1].Slug, p.Slug)
		}
	}

	cal, ok := bySlug["calendar"]
	if !ok {
		t.Fatalf("expected calendar preset in %+v", presets)
	}
	if cal.Name != "Calendar" {
		t.Fatalf("expected calendar name %q, got %q", "Calendar", cal.Name)
	}
	if cal.MCPURL != "https://calendar.example.org/mcp" {
		t.Fatalf("expected derived calendar URL %q, got %q", "https://calendar.example.org/mcp", cal.MCPURL)
	}
	if cal.AuthMode != AuthModeGatewayJWT {
		t.Fatalf("expected calendar auth mode %q, got %q", AuthModeGatewayJWT, cal.AuthMode)
	}
	if !strings.Contains(cal.Description, "Household calendar") {
		t.Fatalf("expected calendar description to describe household calendar, got %q", cal.Description)
	}

	chat, ok := bySlug["chat"]
	if !ok {
		t.Fatalf("expected chat preset in %+v", presets)
	}
	if chat.Name != "Chat" {
		t.Fatalf("expected chat name %q, got %q", "Chat", chat.Name)
	}
	if chat.MCPURL != "https://chat.example.org/mcp" {
		t.Fatalf("expected derived chat URL %q, got %q", "https://chat.example.org/mcp", chat.MCPURL)
	}
	if chat.AuthMode != AuthModeGatewayJWT {
		t.Fatalf("expected chat auth mode %q, got %q", AuthModeGatewayJWT, chat.AuthMode)
	}
	if !strings.Contains(chat.Description, "Household AI chat") {
		t.Fatalf("expected chat description to describe household AI chat, got %q", chat.Description)
	}

	closet, ok := bySlug["closet"]
	if !ok {
		t.Fatalf("expected closet preset in %+v", presets)
	}
	if closet.Name != "Closet" {
		t.Fatalf("expected closet name %q, got %q", "Closet", closet.Name)
	}
	if closet.MCPURL != "https://closet.example.org/mcp" {
		t.Fatalf("expected derived closet URL %q, got %q", "https://closet.example.org/mcp", closet.MCPURL)
	}
	if closet.AuthMode != AuthModeGatewayJWT {
		t.Fatalf("expected closet auth mode %q, got %q", AuthModeGatewayJWT, closet.AuthMode)
	}
	if !strings.Contains(closet.Description, "AI wardrobe") {
		t.Fatalf("expected closet description to describe AI wardrobe, got %q", closet.Description)
	}

	media, ok := bySlug["media"]
	if !ok {
		t.Fatalf("expected media preset in %+v", presets)
	}
	if media.Name != "Media" {
		t.Fatalf("expected media name %q, got %q", "Media", media.Name)
	}
	if media.MCPURL != "https://media.example.org/mcp" {
		t.Fatalf("expected derived media URL %q, got %q", "https://media.example.org/mcp", media.MCPURL)
	}
	if media.AuthMode != AuthModeGatewayJWT {
		t.Fatalf("expected media auth mode %q, got %q", AuthModeGatewayJWT, media.AuthMode)
	}
	if !strings.Contains(media.Description, "Media discovery") {
		t.Fatalf("expected media description to describe media discovery, got %q", media.Description)
	}

	// Localhost falls back to example.com without hardcoding any personal domain.
	localSvc := &Service{
		cfg: &config.Config{
			PublicOrigin: "http://127.0.0.1:8080",
		},
	}
	for _, p := range localSvc.presetApps() {
		if p.Slug == "calendar" && p.MCPURL != "https://calendar.example.com/mcp" {
			t.Fatalf("expected localhost fallback URL https://calendar.example.com/mcp, got %q", p.MCPURL)
		}
		if p.Slug == "chat" && p.MCPURL != "https://chat.example.com/mcp" {
			t.Fatalf("expected localhost fallback URL https://chat.example.com/mcp, got %q", p.MCPURL)
		}
		if p.Slug == "closet" && p.MCPURL != "https://closet.example.com/mcp" {
			t.Fatalf("expected localhost fallback URL https://closet.example.com/mcp, got %q", p.MCPURL)
		}
		if p.Slug == "media" && p.MCPURL != "https://media.example.com/mcp" {
			t.Fatalf("expected localhost fallback URL https://media.example.com/mcp, got %q", p.MCPURL)
		}
	}
}

func TestPlatformV0110PasskeysAndSecurityEndpoints(t *testing.T) {
	mux := http.NewServeMux()
	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	origin := strings.Replace(httpSrv.URL, "127.0.0.1", "localhost", 1)

	cfg, err := config.Load(func(k string) (string, bool) {
		m := map[string]string{
			"APP_SLUG":                 "mcp",
			"APP_NAME":                 "MCP Gateway",
			"APP_PUBLIC_ORIGIN":        origin,
			"APP_SESSION_KEY":          strings.Repeat("q", 32),
			"AUTH_DEV_LOGIN":           "1",
			"AUTH_ALLOW_PUBLIC_SIGNUP": "false",
			"AUTH_PASSWORD_ENABLED":    "false",
			"AUTH_PASSKEY_ENABLED":     "1",
			"AUTH_TOTP_ENABLED":        "1",
		}
		v, ok := m[k]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}

	authStore := auth.NewMemoryStore()
	authSvc := auth.NewService(cfg, authStore, nil)
	authSvc.SetDisableJWKSRoute(true)
	authSvc.RegisterRoutes(mux)

	// 1. GET /auth/config advertises platform v0.13.0 + google/passkey/TOTP flags while keeping public signup & password auth disabled.
	cfgResp, err := httpSrv.Client().Get(origin + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	var authCfg map[string]any
	if err := json.NewDecoder(cfgResp.Body).Decode(&authCfg); err != nil {
		t.Fatal(err)
	}
	cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /auth/config, got %d", cfgResp.StatusCode)
	}
	if authCfg["platform_version"] != "v0.13.0" || authCfg["google_enabled"] != true || authCfg["passkey_enabled"] != true || authCfg["totp_enabled"] != true || authCfg["public_signup_enabled"] != false || authCfg["password_auth_enabled"] != false {
		t.Fatalf("unexpected /auth/config payload: %+v", authCfg)
	}

	// 2. Discoverable passkey login begin returns a WebAuthn challenge + options.
	beginReq, _ := http.NewRequest(http.MethodPost, origin+"/auth/passkey/login/begin", strings.NewReader(`{}`))
	beginReq.Header.Set("Content-Type", "application/json")
	beginReq.Header.Set("Origin", origin)
	beginResp, err := httpSrv.Client().Do(beginReq)
	if err != nil {
		t.Fatal(err)
	}
	var beginBody map[string]any
	if err := json.NewDecoder(beginResp.Body).Decode(&beginBody); err != nil {
		t.Fatal(err)
	}
	beginResp.Body.Close()
	if beginResp.StatusCode != http.StatusOK || beginBody["challenge_id"] == "" || beginBody["publicKey"] == nil {
		t.Fatalf("expected 200 + challenge_id/publicKey from /auth/passkey/login/begin, got %d body=%+v", beginResp.StatusCode, beginBody)
	}

	// 3. Authenticated /api/me/security & /api/me/totp/begin work cleanly.
	loginResp, err := httpSrv.Client().Post(origin+"/auth/dev/login", "application/json", strings.NewReader(`{"email":"alice@example.com","display_name":"Alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || len(loginResp.Cookies()) == 0 {
		t.Fatalf("expected 200 + session cookie from dev login, got %d", loginResp.StatusCode)
	}
	sessCookie := loginResp.Cookies()[0]

	secReq, _ := http.NewRequest(http.MethodGet, origin+"/api/me/security", nil)
	secReq.AddCookie(sessCookie)
	secResp, err := httpSrv.Client().Do(secReq)
	if err != nil {
		t.Fatal(err)
	}
	var secBody map[string]any
	if err := json.NewDecoder(secResp.Body).Decode(&secBody); err != nil {
		t.Fatal(err)
	}
	secResp.Body.Close()
	if secResp.StatusCode != http.StatusOK || secBody["passkey_available"] != true || secBody["totp_available"] != true {
		t.Fatalf("unexpected /api/me/security response: status=%d body=%+v", secResp.StatusCode, secBody)
	}

	totpReq, _ := http.NewRequest(http.MethodPost, origin+"/api/me/totp/begin", strings.NewReader(`{}`))
	totpReq.Header.Set("Content-Type", "application/json")
	totpReq.Header.Set("Origin", origin)
	totpReq.AddCookie(sessCookie)
	totpResp, err := httpSrv.Client().Do(totpReq)
	if err != nil {
		t.Fatal(err)
	}
	var totpBody map[string]any
	if err := json.NewDecoder(totpResp.Body).Decode(&totpBody); err != nil {
		t.Fatal(err)
	}
	totpResp.Body.Close()
	if totpResp.StatusCode != http.StatusOK || totpBody["secret"] == "" || totpBody["qr_svg"] == "" {
		t.Fatalf("unexpected /api/me/totp/begin response: status=%d body=%+v", totpResp.StatusCode, totpBody)
	}
}
