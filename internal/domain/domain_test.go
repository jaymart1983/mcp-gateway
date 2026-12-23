package domain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jaymart1983/modular-web-app-platform/pkg/auth"
	"github.com/jaymart1983/modular-web-app-platform/pkg/config"
	"github.com/jaymart1983/modular-web-app-platform/pkg/mcp"
	"github.com/jaymart1983/modular-web-app-platform/pkg/security"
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
	mcpStore := mcp.NewMemoryStore()
	mcpSrv := mcp.NewServer(cfg, mcpStore, authSvc, authStore)
	gwStore := NewMemoryStore()
	svc, err := NewService(cfg, gwStore, authStore, authSvc, mcpSrv, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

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
