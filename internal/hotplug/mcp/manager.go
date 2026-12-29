package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"witchtrial-go/internal/core"
)

var ErrServerNotFound = errors.New("mcp: server not found")

type ClientBackend interface {
	Alive() bool
	ListTools(ctx context.Context) ([]ToolSummary, error)
	CallTool(ctx context.Context, toolName string, arguments json.RawMessage) (json.RawMessage, error)
	Close(grace time.Duration) error
}

type BackendStarter func(ctx context.Context, spec ServerSpec) (ClientBackend, error)

type managedServer struct {
	name       string
	spec       ServerSpec
	state      ServerState
	client     ClientBackend
	lastUsedAt time.Time
	warmDone   chan struct{}
	warmErr    error
}

// Manager implements the mcpd COLD -> WARMING -> ACTIVE -> COOLING -> COLD lifecycle
// with automatic idle TTL reaping and zero startup processes.
type Manager struct {
	reg     Registry
	bus     core.EventBus
	starter BackendStarter
	nowFn   func() time.Time

	mu      sync.Mutex
	servers map[string]*managedServer
}

func NewManager(reg Registry, bus core.EventBus, starter BackendStarter) *Manager {
	reg.ApplyDefaults()
	if starter == nil {
		starter = func(ctx context.Context, spec ServerSpec) (ClientBackend, error) {
			return StartStdioClient(ctx, spec.Command)
		}
	}
	m := &Manager{
		reg:     reg,
		bus:     bus,
		starter: starter,
		nowFn:   func() time.Time { return time.Now().UTC() },
		servers: make(map[string]*managedServer, len(reg.Servers)),
	}
	for name, spec := range reg.Servers {
		m.servers[name] = &managedServer{
			name:  name,
			spec:  spec,
			state: StateCold,
		}
	}
	return m
}

func (m *Manager) List() []ServerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ServerStatus, 0, len(m.servers))
	for _, s := range m.servers {
		if s.state == StateActive && s.client != nil && !s.client.Alive() {
			s.state = StateCold
			s.client = nil
		}
		out = append(out, ServerStatus{
			Name:        s.name,
			State:       s.state,
			Description: s.spec.Description,
			IdleTTLSec:  s.spec.IdleTTLSec,
			LastUsedAt:  s.lastUsedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (m *Manager) ensureActive(ctx context.Context, name string) (ClientBackend, error) {
	for {
		m.mu.Lock()
		s, ok := m.servers[name]
		if !ok {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrServerNotFound, name)
		}
		if s.state == StateActive && s.client != nil && s.client.Alive() {
			s.lastUsedAt = m.nowFn()
			cli := s.client
			m.mu.Unlock()
			return cli, nil
		}
		if s.state == StateWarming && s.warmDone != nil {
			waitCh := s.warmDone
			m.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// Transition COLD -> WARMING
		s.state = StateWarming
		s.client = nil
		warmCh := make(chan struct{})
		s.warmDone = warmCh
		s.warmErr = nil
		spec := s.spec
		m.mu.Unlock()

		m.emitState(ctx, name, StateWarming)
		startCtx, cancel := context.WithTimeout(ctx, m.reg.StartTimeout())
		cli, err := m.starter(startCtx, spec)
		cancel()

		m.mu.Lock()
		if err != nil {
			s.state = StateCold
			s.warmErr = err
			s.warmDone = nil
			close(warmCh)
			m.mu.Unlock()
			m.emitState(ctx, name, StateCold)
			return nil, err
		}
		s.state = StateActive
		s.client = cli
		s.lastUsedAt = m.nowFn()
		s.warmDone = nil
		close(warmCh)
		m.mu.Unlock()

		m.emitState(ctx, name, StateActive)
		return cli, nil
	}
}

func (m *Manager) ListTools(ctx context.Context, name string) ([]ToolSummary, error) {
	cli, err := m.ensureActive(ctx, name)
	if err != nil {
		return nil, err
	}
	tools, err := cli.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	m.touch(name)
	return tools, nil
}

func (m *Manager) CallTool(ctx context.Context, name, toolName string, arguments json.RawMessage) (json.RawMessage, error) {
	cli, err := m.ensureActive(ctx, name)
	if err != nil {
		return nil, err
	}
	res, err := cli.CallTool(ctx, toolName, arguments)
	if err != nil {
		return nil, err
	}
	m.touch(name)
	return res, nil
}

func (m *Manager) StopServer(ctx context.Context, name string) error {
	m.mu.Lock()
	s, ok := m.servers[name]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrServerNotFound, name)
	}
	if s.state == StateCold || s.client == nil {
		s.state = StateCold
		s.client = nil
		m.mu.Unlock()
		return nil
	}
	s.state = StateCooling
	cli := s.client
	s.client = nil
	m.mu.Unlock()

	m.emitState(ctx, name, StateCooling)
	err := cli.Close(m.reg.StopGrace())

	m.mu.Lock()
	s.state = StateCold
	m.mu.Unlock()
	m.emitState(ctx, name, StateCold)
	return err
}

func (m *Manager) StopAll(ctx context.Context) error {
	m.mu.Lock()
	names := make([]string, 0, len(m.servers))
	for name := range m.servers {
		names = append(names, name)
	}
	m.mu.Unlock()
	var errs []error
	for _, name := range names {
		if err := m.StopServer(ctx, name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ReapIdle cools down any ACTIVE server whose idle duration exceeds its idle_ttl_sec.
func (m *Manager) ReapIdle(ctx context.Context) []string {
	now := m.nowFn()
	m.mu.Lock()
	var toCool []string
	for name, s := range m.servers {
		if s.state != StateActive || s.client == nil {
			continue
		}
		ttl := time.Duration(s.spec.IdleTTLSec) * time.Second
		if !s.client.Alive() || now.Sub(s.lastUsedAt) >= ttl {
			toCool = append(toCool, name)
		}
	}
	m.mu.Unlock()

	for _, name := range toCool {
		_ = m.StopServer(ctx, name)
	}
	return toCool
}

// StartReaper runs a periodic idle reaper until ctx is canceled.
func (m *Manager) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.ReapIdle(ctx)
			}
		}
	}()
}

func (m *Manager) touch(name string) {
	m.mu.Lock()
	if s, ok := m.servers[name]; ok {
		s.lastUsedAt = m.nowFn()
	}
	m.mu.Unlock()
}

func (m *Manager) emitState(ctx context.Context, name string, state ServerState) {
	if m.bus == nil {
		return
	}
	m.bus.Publish(ctx, core.Event{
		Type: core.EventMCPStateChanged,
		Payload: map[string]any{
			"server": name,
			"state":  string(state),
		},
	})
}

// HTTPHandler exposes the mcpd control API over Unix domain socket or local TCP.
func (m *Manager) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.List())
	})
	mux.HandleFunc("/tools", func(w http.ResponseWriter, r *http.Request) {
		server := r.URL.Query().Get("server")
		tools, err := m.ListTools(r.Context(), server)
		if err != nil {
			writeJSONError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, tools)
	})
	mux.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Server    string          `json:"server"`
			Tool      string          `json:"tool"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		res, err := m.CallTool(r.Context(), req.Server, req.Tool, req.Arguments)
		if err != nil {
			writeJSONError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res)
	})
	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		server := r.URL.Query().Get("server")
		if server == "" || server == "all" {
			if err := m.StopAll(r.Context()); err != nil {
				writeJSONError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "stopped_all"})
			return
		}
		if err := m.StopServer(r.Context(), server); err != nil {
			writeJSONError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "stopped", "server": server})
	})
	return mux
}

// Listen opens either a Unix socket (default) or TCP listener (if addr starts with "tcp://").
func Listen(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "tcp://") {
		return net.Listen("tcp", strings.TrimPrefix(addr, "tcp://"))
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o755); err != nil {
		return nil, fmt.Errorf("mcp: mkdir socket dir: %w", err)
	}
	_ = os.Remove(addr)
	return net.Listen("unix", addr)
}

// ControlClient is the stateless client used by mcpctl to talk to mcpd.
type ControlClient struct {
	baseURL string
	httpCli *http.Client
}

func NewControlClient(addr string) *ControlClient {
	if strings.HasPrefix(addr, "tcp://") {
		return &ControlClient{
			baseURL: "http://" + strings.TrimPrefix(addr, "tcp://"),
			httpCli: &http.Client{Timeout: 60 * time.Second},
		}
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", addr)
		},
	}
	return &ControlClient{
		baseURL: "http://mcpd",
		httpCli: &http.Client{Transport: tr, Timeout: 60 * time.Second},
	}
}

func (c *ControlClient) List(ctx context.Context) ([]ServerStatus, error) {
	body, err := c.do(ctx, http.MethodGet, "/list", nil)
	if err != nil {
		return nil, err
	}
	var out []ServerStatus
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *ControlClient) Tools(ctx context.Context, server string) ([]ToolSummary, error) {
	body, err := c.do(ctx, http.MethodGet, "/tools?server="+server, nil)
	if err != nil {
		return nil, err
	}
	var out []ToolSummary
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *ControlClient) Call(ctx context.Context, server, tool string, args json.RawMessage) (json.RawMessage, error) {
	reqBody, err := json.Marshal(map[string]any{
		"server":    server,
		"tool":      tool,
		"arguments": args,
	})
	if err != nil {
		return nil, err
	}
	body, err := c.do(ctx, http.MethodPost, "/call", reqBody)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(body), nil
}

func (c *ControlClient) Stop(ctx context.Context, server string) error {
	_, err := c.do(ctx, http.MethodPost, "/stop?server="+server, nil)
	return err
}

func (c *ControlClient) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcpd error (%d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	if errors.Is(err, ErrServerNotFound) {
		code = http.StatusNotFound
	}
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
