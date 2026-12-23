package domain

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// MemoryStore is a thread-safe in-memory Store for unit tests and ephemeral local dev.
type MemoryStore struct {
	mu          sync.RWMutex
	seq         atomic.Int64
	servers     map[string]*UpstreamServer
	connections map[string]*UpstreamConnection
	flows       map[string]*OAuthPendingFlow
	overrides   map[string]*ToolOverride
	logs        []*ProxyCallLog
}

// NewMemoryStore initializes an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		servers:     make(map[string]*UpstreamServer),
		connections: make(map[string]*UpstreamConnection),
		flows:       make(map[string]*OAuthPendingFlow),
		overrides:   make(map[string]*ToolOverride),
	}
}

func (m *MemoryStore) nextID(prefix string) string {
	n := m.seq.Add(1)
	return fmt.Sprintf("%s-%06d", prefix, n)
}

func connKey(userID, serverID string, isShared bool) string {
	if isShared {
		return "shared:" + serverID
	}
	return "user:" + userID + ":" + serverID
}

func overrideKey(userID, serverID, toolName string) string {
	return userID + ":" + serverID + ":" + toolName
}

func cloneServer(s *UpstreamServer) *UpstreamServer {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func cloneConnection(c *UpstreamConnection) *UpstreamConnection {
	if c == nil {
		return nil
	}
	cp := *c
	if c.Scopes != nil {
		cp.Scopes = append([]string(nil), c.Scopes...)
	}
	if c.CachedTools != nil {
		cp.CachedTools = append([]CachedTool(nil), c.CachedTools...)
	}
	if c.CachedResources != nil {
		cp.CachedResources = append([]CachedResource(nil), c.CachedResources...)
	}
	return &cp
}

func (m *MemoryStore) ListServers(_ context.Context) ([]*UpstreamServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*UpstreamServer, 0, len(m.servers))
	for _, s := range m.servers {
		out = append(out, cloneServer(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

func (m *MemoryStore) GetServerByID(_ context.Context, id string) (*UpstreamServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.servers[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneServer(s), nil
}

func (m *MemoryStore) GetServerBySlug(_ context.Context, slug string) (*UpstreamServer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.servers {
		if s.Slug == slug {
			return cloneServer(s), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) CreateServer(_ context.Context, s *UpstreamServer) (*UpstreamServer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.servers {
		if existing.Slug == s.Slug {
			return nil, ErrAlreadyExists
		}
	}
	now := time.Now().UTC()
	cp := cloneServer(s)
	if cp.ID == "" {
		cp.ID = m.nextID("srv")
	}
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.servers[cp.ID] = cp
	return cloneServer(cp), nil
}

func (m *MemoryStore) UpdateServer(_ context.Context, s *UpstreamServer) (*UpstreamServer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.servers[s.ID]
	if !ok {
		return nil, ErrNotFound
	}
	for id, other := range m.servers {
		if id != s.ID && other.Slug == s.Slug {
			return nil, ErrAlreadyExists
		}
	}
	cp := cloneServer(s)
	cp.CreatedAt = existing.CreatedAt
	cp.CreatedBy = existing.CreatedBy
	cp.UpdatedAt = time.Now().UTC()
	m.servers[cp.ID] = cp
	return cloneServer(cp), nil
}

func (m *MemoryStore) DeleteServer(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[id]; !ok {
		return ErrNotFound
	}
	delete(m.servers, id)
	for k, c := range m.connections {
		if c.ServerID == id {
			delete(m.connections, k)
		}
	}
	for k, o := range m.overrides {
		if o.ServerID == id {
			delete(m.overrides, k)
		}
	}
	return nil
}

func (m *MemoryStore) GetConnection(_ context.Context, userID, serverID string, isShared bool) (*UpstreamConnection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.connections[connKey(userID, serverID, isShared)]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneConnection(c), nil
}

func (m *MemoryStore) ListConnectionsForUser(_ context.Context, userID string) ([]*UpstreamConnection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*UpstreamConnection
	for _, c := range m.connections {
		if c.IsShared || c.UserID == userID {
			out = append(out, cloneConnection(c))
		}
	}
	return out, nil
}

func (m *MemoryStore) ListAllConnections(_ context.Context) ([]*UpstreamConnection, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*UpstreamConnection, 0, len(m.connections))
	for _, c := range m.connections {
		out = append(out, cloneConnection(c))
	}
	return out, nil
}

func (m *MemoryStore) UpsertConnection(_ context.Context, c *UpstreamConnection) (*UpstreamConnection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	key := connKey(c.UserID, c.ServerID, c.IsShared)
	cp := cloneConnection(c)
	if existing, ok := m.connections[key]; ok {
		cp.ID = existing.ID
		cp.CreatedAt = existing.CreatedAt
	} else {
		if cp.ID == "" {
			cp.ID = m.nextID("conn")
		}
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	if cp.CachedTools == nil {
		cp.CachedTools = []CachedTool{}
	}
	if cp.CachedResources == nil {
		cp.CachedResources = []CachedResource{}
	}
	m.connections[key] = cp
	return cloneConnection(cp), nil
}

func (m *MemoryStore) DeleteConnection(_ context.Context, userID, serverID string, isShared bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := connKey(userID, serverID, isShared)
	if _, ok := m.connections[key]; !ok {
		return ErrNotFound
	}
	delete(m.connections, key)
	return nil
}

func (m *MemoryStore) PutOAuthFlow(_ context.Context, f *OAuthPendingFlow) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *f
	m.flows[f.StateHash] = &cp
	return nil
}

func (m *MemoryStore) ConsumeOAuthFlow(_ context.Context, stateHash string) (*OAuthPendingFlow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.flows[stateHash]
	if !ok {
		return nil, ErrNotFound
	}
	delete(m.flows, stateHash)
	if time.Now().UTC().After(f.ExpiresAt) {
		return nil, ErrNotFound
	}
	cp := *f
	return &cp, nil
}

func (m *MemoryStore) ListToolOverrides(_ context.Context, userID string) ([]*ToolOverride, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*ToolOverride
	for _, o := range m.overrides {
		if o.UserID == userID {
			cp := *o
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *MemoryStore) SetToolOverride(_ context.Context, userID, serverID, toolName string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.overrides[overrideKey(userID, serverID, toolName)] = &ToolOverride{
		UserID:    userID,
		ServerID:  serverID,
		ToolName:  toolName,
		Enabled:   enabled,
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *MemoryStore) RecordProxyCall(_ context.Context, entry *ProxyCallLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *entry
	cp.ID = m.seq.Add(1)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.logs = append(m.logs, &cp)
	if len(m.logs) > 500 {
		m.logs = m.logs[len(m.logs)-500:]
	}
	return nil
}

func (m *MemoryStore) ListProxyCalls(_ context.Context, userID string, limit int) ([]*ProxyCallLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []*ProxyCallLog
	for i := len(m.logs) - 1; i >= 0 && len(out) < limit; i-- {
		if userID != "" && m.logs[i].UserID != userID {
			continue
		}
		cp := *m.logs[i]
		out = append(out, &cp)
	}
	return out, nil
}
