package domain

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jaymart1983/modular-web-app-platform/pkg/mcp"
)

const (
	mcpProtocolVersion = "2025-11-25"
	maxRPCResponseSize = 8 << 20 // 8 MiB (supports image / HTML UI resources)
)

// DiscoveryResult contains the discovered capabilities, tools, and resources of an upstream MCP server.
type DiscoveryResult struct {
	ServerInfo CachedServerInfo
	Tools      []CachedTool
	Resources  []CachedResource
}

// UpstreamClient talks Streamable HTTP MCP (JSON + SSE) to downstream MCP servers.
type UpstreamClient struct {
	httpClient *http.Client
	reqSeq     atomic.Int64
}

// NewUpstreamClient creates a Streamable HTTP MCP client.
func NewUpstreamClient(httpClient *http.Client) *UpstreamClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 25 * time.Second}
	}
	return &UpstreamClient{httpClient: httpClient}
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *UpstreamClient) rpcCall(ctx context.Context, mcpURL, bearerToken, sessionID, method string, params any) (json.RawMessage, string, error) {
	id := c.reqSeq.Add(1)
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, sessionID, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, bytes.NewReader(raw))
	if err != nil {
		return nil, sessionID, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, sessionID, err
	}
	defer resp.Body.Close()

	if newSID := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); newSID != "" {
		sessionID = newSID
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, sessionID, ErrUpstreamUnauthorized
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, sessionID, fmt.Errorf("upstream returned 403 forbidden")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, sessionID, fmt.Errorf("upstream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodySnippet)))
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	var env *rpcEnvelope
	if strings.Contains(ct, "text/event-stream") {
		env, err = parseSSERPCResponse(io.LimitReader(resp.Body, maxRPCResponseSize))
	} else {
		var single rpcEnvelope
		err = json.NewDecoder(io.LimitReader(resp.Body, maxRPCResponseSize)).Decode(&single)
		env = &single
	}
	if err != nil {
		return nil, sessionID, fmt.Errorf("decode upstream response: %w", err)
	}
	if env.Error != nil {
		return nil, sessionID, fmt.Errorf("upstream MCP error (%d): %s", env.Error.Code, env.Error.Message)
	}
	return env.Result, sessionID, nil
}

func (c *UpstreamClient) sendNotification(ctx context.Context, mcpURL, bearerToken, sessionID, method string) {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := c.httpClient.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

func parseSSERPCResponse(r io.Reader) (*rpcEnvelope, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), maxRPCResponseSize)
	var dataLines []string
	var lastEnv *rpcEnvelope

	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" || joined == "[DONE]" {
			return
		}
		var env rpcEnvelope
		if err := json.Unmarshal([]byte(joined), &env); err == nil {
			if env.Result != nil || env.Error != nil {
				lastEnv = &env
			}
		}
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if lastEnv == nil {
		return nil, errors.New("no JSON-RPC response found in SSE stream")
	}
	return lastEnv, nil
}

func (c *UpstreamClient) initSession(ctx context.Context, mcpURL, bearerToken string) (CachedServerInfo, bool, string, error) {
	initParams := map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities": map[string]any{
			"extensions": map[string]any{
				"io.modelcontextprotocol/ui": map[string]any{},
			},
		},
		"clientInfo": map[string]any{
			"name":    "mcp-gateway",
			"version": "1.0.0",
		},
	}
	resRaw, sid, err := c.rpcCall(ctx, mcpURL, bearerToken, "", "initialize", initParams)
	if err != nil {
		return CachedServerInfo{}, false, sid, err
	}
	var initResp struct {
		Capabilities struct {
			Resources  any            `json:"resources"`
			Extensions map[string]any `json:"extensions"`
		} `json:"capabilities"`
		ServerInfo   CachedServerInfo `json:"serverInfo"`
		Instructions string           `json:"instructions"`
	}
	_ = json.Unmarshal(resRaw, &initResp)
	info := initResp.ServerInfo
	info.Instructions = strings.TrimSpace(initResp.Instructions)
	if _, ok := initResp.Capabilities.Extensions["io.modelcontextprotocol/ui"]; ok {
		info.HasUIApps = true
	}
	hasResources := initResp.Capabilities.Resources != nil || info.HasUIApps
	c.sendNotification(ctx, mcpURL, bearerToken, sid, "notifications/initialized")
	return info, hasResources, sid, nil
}

// Discover initializes an upstream MCP session and lists all tools and resources (including ui:// MCP Apps).
func (c *UpstreamClient) Discover(ctx context.Context, mcpURL, bearerToken string) (*DiscoveryResult, error) {
	info, hasResources, sid, err := c.initSession(ctx, mcpURL, bearerToken)
	if err != nil {
		return nil, err
	}

	var allTools []CachedTool
	cursor := ""
	for page := 0; page < 20; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		raw, nextSID, err := c.rpcCall(ctx, mcpURL, bearerToken, sid, "tools/list", params)
		if err != nil {
			return nil, err
		}
		sid = nextSID
		var listResp struct {
			Tools      []CachedTool `json:"tools"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &listResp); err != nil {
			return nil, fmt.Errorf("parse tools/list: %w", err)
		}
		allTools = append(allTools, listResp.Tools...)
		if listResp.NextCursor == "" {
			break
		}
		cursor = listResp.NextCursor
	}

	var allResources []CachedResource
	if hasResources {
		cursor = ""
		for page := 0; page < 20; page++ {
			var params any
			if cursor != "" {
				params = map[string]any{"cursor": cursor}
			}
			raw, nextSID, err := c.rpcCall(ctx, mcpURL, bearerToken, sid, "resources/list", params)
			if err != nil {
				// Some servers advertise empty resources or return method not found; tolerate gracefully.
				if errors.Is(err, ErrUpstreamUnauthorized) {
					return nil, err
				}
				break
			}
			sid = nextSID
			var resResp struct {
				Resources  []CachedResource `json:"resources"`
				NextCursor string           `json:"nextCursor"`
			}
			if err := json.Unmarshal(raw, &resResp); err != nil {
				break
			}
			for _, r := range resResp.Resources {
				if strings.HasPrefix(r.URI, "ui://") {
					info.HasUIApps = true
				}
				allResources = append(allResources, r)
			}
			if resResp.NextCursor == "" {
				break
			}
			cursor = resResp.NextCursor
		}
	}

	if allTools == nil {
		allTools = []CachedTool{}
	}
	if allResources == nil {
		allResources = []CachedResource{}
	}
	return &DiscoveryResult{
		ServerInfo: info,
		Tools:      allTools,
		Resources:  allResources,
	}, nil
}

// CallTool invokes a single upstream MCP tool, initializing a session if needed for stateful Streamable HTTP servers.
func (c *UpstreamClient) CallTool(ctx context.Context, mcpURL, bearerToken, toolName string, args json.RawMessage) (*mcp.ToolResult, error) {
	var parsedArgs any = map[string]any{}
	if len(bytes.TrimSpace(args)) > 0 {
		_ = json.Unmarshal(args, &parsedArgs)
	}
	params := map[string]any{
		"name":      toolName,
		"arguments": parsedArgs,
	}

	// Fast path: stateless POST tools/call (works immediately for all mwap Go apps).
	raw, _, err := c.rpcCall(ctx, mcpURL, bearerToken, "", "tools/call", params)
	if err != nil && !errors.Is(err, ErrUpstreamUnauthorized) {
		// Retry once with an initialized MCP session for stateful Streamable HTTP servers (e.g. FastMCP / homes).
		if _, _, sid, initErr := c.initSession(ctx, mcpURL, bearerToken); initErr == nil && sid != "" {
			raw, _, err = c.rpcCall(ctx, mcpURL, bearerToken, sid, "tools/call", params)
		}
	}
	if err != nil {
		return nil, err
	}

	var result mcp.ToolResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("parse tools/call result: %w", err)
	}
	if result.Content == nil {
		result.Content = []mcp.ContentBlock{}
	}
	return &result, nil
}

// ReadResource fetches an upstream MCP resource (including ui:// MCP App HTML documents).
func (c *UpstreamClient) ReadResource(ctx context.Context, mcpURL, bearerToken, uri string) (*mcp.ResourceContent, error) {
	params := map[string]any{"uri": uri}
	raw, _, err := c.rpcCall(ctx, mcpURL, bearerToken, "", "resources/read", params)
	if err != nil && !errors.Is(err, ErrUpstreamUnauthorized) {
		if _, _, sid, initErr := c.initSession(ctx, mcpURL, bearerToken); initErr == nil && sid != "" {
			raw, _, err = c.rpcCall(ctx, mcpURL, bearerToken, sid, "resources/read", params)
		}
	}
	if err != nil {
		return nil, err
	}

	var resp struct {
		Contents []mcp.ResourceContent `json:"contents"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("parse resources/read result: %w", err)
	}
	if len(resp.Contents) == 0 {
		return nil, ErrNotFound
	}
	return &resp.Contents[0], nil
}
