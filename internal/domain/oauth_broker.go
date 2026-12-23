package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jaymart1983/modular-web-app-platform/pkg/auth"
	"github.com/jaymart1983/modular-web-app-platform/pkg/security"
)

const (
	encPurposeCreds     = "mcp-gateway-upstream-creds-v1"
	encPurposeOAuthFlow = "mcp-gateway-oauth-flow-v1"
)

type oauthDiscovery struct {
	Resource              string
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	RegistrationEndpoint  string
	RevocationEndpoint    string
	ScopesSupported       []string
}

func (s *Service) oauthCallbackURL() string {
	return s.cfg.PublicOrigin + "/api/gateway/oauth/callback"
}

func (s *Service) discoverUpstreamOAuth(ctx context.Context, mcpURL string) (*oauthDiscovery, error) {
	u, err := url.Parse(mcpURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream MCP URL %q", mcpURL)
	}
	origin := u.Scheme + "://" + u.Host
	mcpPath := strings.TrimRight(u.Path, "/")

	// 1. Try RFC 9728 Protected Resource Metadata (path form first, then root fallback).
	candidates := []string{
		origin + "/.well-known/oauth-protected-resource" + mcpPath,
		origin + "/.well-known/oauth-protected-resource",
	}
	var authServer string
	resource := mcpURL
	var scopes []string
	for _, prmURL := range candidates {
		var prm struct {
			Resource             string   `json:"resource"`
			AuthorizationServers []string `json:"authorization_servers"`
			ScopesSupported      []string `json:"scopes_supported"`
		}
		if err := s.fetchJSON(ctx, prmURL, &prm); err == nil && len(prm.AuthorizationServers) > 0 {
			authServer = strings.TrimRight(prm.AuthorizationServers[0], "/")
			if prm.Resource != "" {
				resource = prm.Resource
			}
			scopes = prm.ScopesSupported
			break
		}
	}
	if authServer == "" {
		authServer = origin
	}

	// 2. Fetch RFC 8414 Authorization Server Metadata.
	var asMeta struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		RegistrationEndpoint  string   `json:"registration_endpoint"`
		RevocationEndpoint    string   `json:"revocation_endpoint"`
		ScopesSupported       []string `json:"scopes_supported"`
	}
	if err := s.fetchJSON(ctx, authServer+"/.well-known/oauth-authorization-server", &asMeta); err != nil {
		return nil, fmt.Errorf("discover upstream OAuth metadata at %s: %w", authServer, err)
	}
	if asMeta.AuthorizationEndpoint == "" || asMeta.TokenEndpoint == "" {
		return nil, errors.New("upstream OAuth metadata missing authorization_endpoint or token_endpoint")
	}
	if len(scopes) == 0 {
		scopes = asMeta.ScopesSupported
	}
	if len(scopes) == 0 {
		scopes = []string{"read", "write"}
	}
	return &oauthDiscovery{
		Resource:              resource,
		Issuer:                asMeta.Issuer,
		AuthorizationEndpoint: asMeta.AuthorizationEndpoint,
		TokenEndpoint:         asMeta.TokenEndpoint,
		RegistrationEndpoint:  asMeta.RegistrationEndpoint,
		RevocationEndpoint:    asMeta.RevocationEndpoint,
		ScopesSupported:       scopes,
	}, nil
}

func (s *Service) fetchJSON(ctx context.Context, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// StartOAuthFlow discovers upstream OAuth 2.1 metadata, performs RFC 7591 DCR if needed,
// saves a short-lived PKCE flow, and returns the upstream authorization redirect URL.
func (s *Service) StartOAuthFlow(ctx context.Context, user *auth.User, server *UpstreamServer, isShared bool) (string, error) {
	if isShared && user.Role != "admin" {
		return "", errors.New("only admins may configure shared upstream connections")
	}
	meta, err := s.discoverUpstreamOAuth(ctx, server.MCPURL)
	if err != nil {
		return "", err
	}

	redirectURI := s.oauthCallbackURL()
	clientID := ""
	clientSecretEnc := ""

	// Reuse previously registered client_id if one exists for this user/server.
	if existing, err := s.store.GetConnection(ctx, user.ID, server.ID, isShared); err == nil && existing.OAuthClientID != "" {
		clientID = existing.OAuthClientID
		clientSecretEnc = existing.OAuthClientSecretEnc
	}

	// Register dynamically via RFC 7591 if needed.
	if clientID == "" {
		if meta.RegistrationEndpoint == "" {
			return "", errors.New("upstream server does not advertise dynamic client registration (/register); use Bearer PAT mode instead")
		}
		regPayload, _ := json.Marshal(map[string]any{
			"client_name":                s.cfg.AppName,
			"redirect_uris":              []string{redirectURI},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"response_types":             []string{"code"},
			"token_endpoint_auth_method": "none",
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.RegistrationEndpoint, bytes.NewReader(regPayload))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("upstream DCR request failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return "", fmt.Errorf("upstream DCR rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
		}
		var regResp struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&regResp); err != nil || regResp.ClientID == "" {
			return "", errors.New("upstream DCR response missing client_id")
		}
		clientID = regResp.ClientID
		if regResp.ClientSecret != "" {
			clientSecretEnc, err = security.EncryptSecret(s.cfg.SessionKey, encPurposeOAuthFlow, []byte(regResp.ClientSecret))
			if err != nil {
				return "", err
			}
		}
	}

	state, err := security.RandomToken("gwst_", 32)
	if err != nil {
		return "", err
	}
	verifier, err := security.RandomToken("", 48)
	if err != nil {
		return "", err
	}
	verifierEnc, err := security.EncryptSecret(s.cfg.SessionKey, encPurposeOAuthFlow, []byte(verifier))
	if err != nil {
		return "", err
	}

	flow := &OAuthPendingFlow{
		StateHash:          security.HashToken(s.cfg.SessionKey, state),
		UserID:             user.ID,
		ServerID:           server.ID,
		IsShared:           isShared,
		CodeVerifierEnc:    verifierEnc,
		ClientID:           clientID,
		ClientSecretEnc:    clientSecretEnc,
		TokenEndpoint:      meta.TokenEndpoint,
		RevocationEndpoint: meta.RevocationEndpoint,
		RedirectURI:        redirectURI,
		Resource:           meta.Resource,
		ExpiresAt:          time.Now().UTC().Add(15 * time.Minute),
	}
	if err := s.store.PutOAuthFlow(ctx, flow); err != nil {
		return "", err
	}

	// Select standard read/write scopes supported by upstream.
	var reqScopes []string
	for _, sc := range meta.ScopesSupported {
		if sc == "read" || sc == "write" {
			reqScopes = append(reqScopes, sc)
		}
	}
	if len(reqScopes) == 0 {
		reqScopes = []string{"read", "write"}
	}

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(reqScopes, " ")},
		"state":                 {state},
		"code_challenge":        {security.PKCEChallengeS256(verifier)},
		"code_challenge_method": {"S256"},
		"resource":              {meta.Resource},
	}
	sep := "?"
	if strings.Contains(meta.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return meta.AuthorizationEndpoint + sep + q.Encode(), nil
}

// CompleteOAuthCallback exchanges an upstream OAuth 2.1 authorization code for encrypted
// access + refresh tokens and immediately runs catalog discovery.
func (s *Service) CompleteOAuthCallback(ctx context.Context, user *auth.User, state, code string) (*UpstreamServer, error) {
	flow, err := s.store.ConsumeOAuthFlow(ctx, security.HashToken(s.cfg.SessionKey, state))
	if err != nil {
		return nil, errors.New("invalid or expired OAuth connection state")
	}
	if flow.UserID != user.ID {
		return nil, errors.New("OAuth connection state belongs to a different user")
	}

	server, err := s.store.GetServerByID(ctx, flow.ServerID)
	if err != nil {
		return nil, err
	}
	verifierBytes, err := security.DecryptSecret(s.cfg.SessionKey, encPurposeOAuthFlow, flow.CodeVerifierEnc)
	if err != nil {
		return nil, errors.New("failed to decrypt PKCE verifier")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {flow.RedirectURI},
		"client_id":     {flow.ClientID},
		"code_verifier": {string(verifierBytes)},
	}
	if flow.Resource != "" {
		form.Set("resource", flow.Resource)
	}
	var clientSecretPlain string
	if flow.ClientSecretEnc != "" {
		secBytes, err := security.DecryptSecret(s.cfg.SessionKey, encPurposeOAuthFlow, flow.ClientSecretEnc)
		if err == nil {
			clientSecretPlain = string(secBytes)
			form.Set("client_secret", clientSecretPlain)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, flow.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("upstream token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
		return nil, errors.New("upstream token response missing access_token")
	}

	accessEnc, err := security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(tokResp.AccessToken))
	if err != nil {
		return nil, err
	}
	refreshEnc := ""
	if tokResp.RefreshToken != "" {
		refreshEnc, err = security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(tokResp.RefreshToken))
		if err != nil {
			return nil, err
		}
	}
	storedClientSecretEnc := ""
	if clientSecretPlain != "" {
		storedClientSecretEnc, err = security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(clientSecretPlain))
		if err != nil {
			return nil, err
		}
	}

	var exp *time.Time
	if tokResp.ExpiresIn > 0 {
		t := time.Now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
		exp = &t
	}
	var scopes []string
	for _, sc := range strings.Fields(tokResp.Scope) {
		scopes = append(scopes, sc)
	}

	connUserID := user.ID
	if flow.IsShared {
		connUserID = ""
	}
	conn := &UpstreamConnection{
		UserID:                  connUserID,
		ServerID:                server.ID,
		IsShared:                flow.IsShared,
		Status:                  ConnStatusConnected,
		OAuthClientID:           flow.ClientID,
		OAuthClientSecretEnc:    storedClientSecretEnc,
		OAuthTokenEndpoint:      flow.TokenEndpoint,
		OAuthRevocationEndpoint: flow.RevocationEndpoint,
		AccessTokenEnc:          accessEnc,
		RefreshTokenEnc:         refreshEnc,
		TokenExpiresAt:          exp,
		Scopes:                  scopes,
	}
	if _, err := s.store.UpsertConnection(ctx, conn); err != nil {
		return nil, err
	}

	// Best-effort immediate catalog discovery so tools appear right away.
	_, _ = s.SyncServerForUser(ctx, user, server)
	return server, nil
}

func (s *Service) refreshLockFor(connID string) *sync.Mutex {
	v, _ := s.refreshLocks.LoadOrStore(connID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// refreshOAuthConnection serializes rotating refresh-token exchanges per connection so concurrent
// tool calls never trigger refresh-token reuse revocation upstream.
// If failedAccessEnc is non-empty, refresh is only skipped if another goroutine already replaced it.
func (s *Service) refreshOAuthConnection(ctx context.Context, conn *UpstreamConnection, server *UpstreamServer, failedAccessEnc string) (string, error) {
	mu := s.refreshLockFor(conn.ID)
	mu.Lock()
	defer mu.Unlock()

	// Re-read in case another goroutine already refreshed the token.
	latest, err := s.store.GetConnection(ctx, conn.UserID, conn.ServerID, conn.IsShared)
	if err == nil && latest != nil {
		conn = latest
		notRejected := failedAccessEnc == "" || conn.AccessTokenEnc != failedAccessEnc
		if notRejected && conn.AccessTokenEnc != "" && conn.TokenExpiresAt != nil && time.Until(*conn.TokenExpiresAt) > 2*time.Minute {
			if plain, decErr := security.DecryptSecret(s.cfg.SessionKey, encPurposeCreds, conn.AccessTokenEnc); decErr == nil && len(plain) > 0 {
				return string(plain), nil
			}
		}
	}

	if conn.RefreshTokenEnc == "" || conn.OAuthTokenEndpoint == "" {
		conn.Status = ConnStatusNeedsAuth
		conn.LastError = "OAuth token expired; please reconnect"
		_, _ = s.store.UpsertConnection(ctx, conn)
		return "", ErrUpstreamUnauthorized
	}

	refreshPlain, err := security.DecryptSecret(s.cfg.SessionKey, encPurposeCreds, conn.RefreshTokenEnc)
	if err != nil {
		return "", ErrUpstreamUnauthorized
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {string(refreshPlain)},
		"client_id":     {conn.OAuthClientID},
	}
	if server != nil && server.MCPURL != "" {
		form.Set("resource", server.MCPURL)
	}
	if conn.OAuthClientSecretEnc != "" {
		if sec, decErr := security.DecryptSecret(s.cfg.SessionKey, encPurposeCreds, conn.OAuthClientSecretEnc); decErr == nil {
			form.Set("client_secret", string(sec))
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, conn.OAuthTokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Status = ConnStatusNeedsAuth
		conn.LastError = fmt.Sprintf("OAuth refresh rejected (HTTP %d); please reconnect", resp.StatusCode)
		_, _ = s.store.UpsertConnection(ctx, conn)
		return "", ErrUpstreamUnauthorized
	}

	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokResp); err != nil || tokResp.AccessToken == "" {
		return "", ErrUpstreamUnauthorized
	}

	accessEnc, err := security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(tokResp.AccessToken))
	if err != nil {
		return "", err
	}
	conn.AccessTokenEnc = accessEnc
	if tokResp.RefreshToken != "" {
		if rotEnc, err := security.EncryptSecret(s.cfg.SessionKey, encPurposeCreds, []byte(tokResp.RefreshToken)); err == nil {
			conn.RefreshTokenEnc = rotEnc
		}
	}
	if tokResp.ExpiresIn > 0 {
		t := time.Now().UTC().Add(time.Duration(tokResp.ExpiresIn) * time.Second)
		conn.TokenExpiresAt = &t
	}
	conn.Status = ConnStatusConnected
	conn.LastError = ""
	_, _ = s.store.UpsertConnection(ctx, conn)
	return tokResp.AccessToken, nil
}
