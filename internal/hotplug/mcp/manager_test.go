package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"witchtrial-go/internal/core"
)

type fakeBackend struct {
	alive  atomic.Bool
	closed atomic.Bool
}

func newFakeBackend() *fakeBackend {
	f := &fakeBackend{}
	f.alive.Store(true)
	return f
}

func (f *fakeBackend) Alive() bool { return f.alive.Load() }
func (f *fakeBackend) ListTools(_ context.Context) ([]ToolSummary, error) {
	return []ToolSummary{{Name: "disasm", Description: "Disassemble function"}}, nil
}
func (f *fakeBackend) CallTool(_ context.Context, toolName string, arguments json.RawMessage) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"tool": toolName, "args": json.RawMessage(arguments), "ok": true})
}
func (f *fakeBackend) Close(_ time.Duration) error {
	f.alive.Store(false)
	f.closed.Store(true)
	return nil
}

func TestManagerColdWarmActiveCoolAndIdleReap(t *testing.T) {
	bus := core.NewBus()
	var mu sync.Mutex
	var states []string
	bus.Subscribe(core.EventMCPStateChanged, func(_ context.Context, ev core.Event) {
		mu.Lock()
		states = append(states, ev.Payload["state"].(string))
		mu.Unlock()
	})

	reg := Registry{
		SocketPath:             "tcp://127.0.0.1:0",
		DefaultStartTimeoutSec: 5,
		DefaultStopGraceSec:    2,
		Servers: map[string]ServerSpec{
			"gdb-mcp": {Command: []string{"gdb-mcp"}, IdleTTLSec: 120, Description: "GDB"},
		},
	}

	starts := 0
	var fb *fakeBackend
	mgr := NewManager(reg, bus, func(_ context.Context, _ ServerSpec) (ClientBackend, error) {
		starts++
		fb = newFakeBackend()
		return fb, nil
	})

	curTime := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return curTime }

	// Startup invariant: 0 running processes, state is COLD.
	list := mgr.List()
	if len(list) != 1 || list[0].State != StateCold || starts != 0 {
		t.Fatalf("expected COLD with 0 starts, got list=%+v starts=%d", list, starts)
	}

	// First call warms and activates.
	ctx := context.Background()
	tools, err := mgr.ListTools(ctx, "gdb-mcp")
	if err != nil || len(tools) != 1 || starts != 1 {
		t.Fatalf("ListTools failed: tools=%+v starts=%d err=%v", tools, starts, err)
	}
	// Second call reuses warm ACTIVE session without restarting.
	res, err := mgr.CallTool(ctx, "gdb-mcp", "disasm", json.RawMessage(`{"addr":"0x401000"}`))
	if err != nil || !strings.Contains(string(res), "0x401000") || starts != 1 {
		t.Fatalf("CallTool failed: res=%s starts=%d err=%v", string(res), starts, err)
	}

	// Before TTL expires, ReapIdle does nothing.
	curTime = curTime.Add(60 * time.Second)
	if reaped := mgr.ReapIdle(ctx); len(reaped) != 0 {
		t.Fatalf("expected 0 reaped before TTL, got %v", reaped)
	}

	// After TTL expires, ReapIdle transitions ACTIVE -> COOLING -> COLD.
	curTime = curTime.Add(61 * time.Second)
	reaped := mgr.ReapIdle(ctx)
	if len(reaped) != 1 || reaped[0] != "gdb-mcp" || !fb.closed.Load() {
		t.Fatalf("expected gdb-mcp reaped and closed, got %v closed=%v", reaped, fb.closed.Load())
	}

	if got := mgr.List()[0].State; got != StateCold {
		t.Fatalf("expected COLD after reap, got %s", got)
	}

	// Verify HTTP control API round-trip via ControlClient.
	srv := httptest.NewServer(mgr.HTTPHandler())
	defer srv.Close()
	cli := NewControlClient("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	cli.httpCli = srv.Client()

	statuses, err := cli.List(ctx)
	if err != nil || len(statuses) != 1 || statuses[0].State != StateCold {
		t.Fatalf("ControlClient.List: %+v err=%v", statuses, err)
	}
	if _, err := cli.Call(ctx, "gdb-mcp", "disasm", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("ControlClient.Call: %v", err)
	}
	if err := cli.Stop(ctx, "gdb-mcp"); err != nil {
		t.Fatalf("ControlClient.Stop: %v", err)
	}
	if got := mgr.List()[0].State; got != StateCold {
		t.Fatalf("expected COLD after ControlClient.Stop, got %s", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(states) < 4 {
		t.Fatalf("expected state transition events, got %v", states)
	}
	_ = http.StatusOK
}
