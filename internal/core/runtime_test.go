package core

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

type stubPlugin struct {
	name     string
	mountErr error
	logMu    *sync.Mutex
	log      *[]string
	readyCh  chan struct{}
}

func newStubPlugin(name string, logMu *sync.Mutex, log *[]string) *stubPlugin {
	ch := make(chan struct{})
	close(ch)
	return &stubPlugin{name: name, logMu: logMu, log: log, readyCh: ch}
}

func (p *stubPlugin) Name() string           { return p.name }
func (p *stubPlugin) Ready() <-chan struct{} { return p.readyCh }
func (p *stubPlugin) Mount(ctx context.Context, rt *Runtime) error {
	if p.mountErr != nil {
		return p.mountErr
	}
	p.logMu.Lock()
	*p.log = append(*p.log, "mount:"+p.name)
	p.logMu.Unlock()
	return nil
}
func (p *stubPlugin) Unmount(ctx context.Context) error {
	p.logMu.Lock()
	*p.log = append(*p.log, "unmount:"+p.name)
	p.logMu.Unlock()
	return nil
}

func TestRuntimeMountAndReverseUnmount(t *testing.T) {
	rt := NewRuntime(RuntimeOptions{MaxTokenBudget: 1000, MaxSlots: 3})
	var mu sync.Mutex
	var order []string

	for _, name := range []string{"platform", "scheduler", "worker"} {
		if err := rt.Register(newStubPlugin(name, &mu, &order)); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	if err := rt.Start(context.Background()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := rt.Stop(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}

	want := []string{
		"mount:platform", "mount:scheduler", "mount:worker",
		"unmount:worker", "unmount:scheduler", "unmount:platform",
	}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("lifecycle order = %v, want %v", order, want)
	}
}

func TestRuntimeRollbackOnMountFailure(t *testing.T) {
	rt := NewRuntime(RuntimeOptions{})
	var mu sync.Mutex
	var order []string

	p1 := newStubPlugin("p1", &mu, &order)
	p2 := newStubPlugin("p2", &mu, &order)
	p3 := newStubPlugin("p3", &mu, &order)
	p3.mountErr = errors.New("boom")

	for _, p := range []Plugin{p1, p2, p3} {
		if err := rt.Register(p); err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	if err := rt.Start(context.Background()); err == nil {
		t.Fatal("expected start error")
	}
	want := []string{"mount:p1", "mount:p2", "unmount:p2", "unmount:p1"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("rollback order = %v, want %v", order, want)
	}
}

func TestAppendOnlyGuard(t *testing.T) {
	g := NewAppendOnlyGuard(false)
	if err := g.VerifyPrefix([]byte("sys")); !errors.Is(err, ErrPrefixNotFrozen) {
		t.Fatalf("expected ErrPrefixNotFrozen, got %v", err)
	}
	h, err := g.Freeze([]byte("sys+tools"))
	if err != nil || h == "" {
		t.Fatalf("Freeze failed: h=%q err=%v", h, err)
	}
	if err := g.VerifyPrefix([]byte("sys+tools")); err != nil {
		t.Fatalf("VerifyPrefix valid failed: %v", err)
	}
	if err := g.VerifyPrefix([]byte("sys+tools+mutated")); !errors.Is(err, ErrPrefixDrift) {
		t.Fatalf("expected ErrPrefixDrift, got %v", err)
	}

	if err := g.VerifyAppendOnly("c1", [][]byte{[]byte("m0"), []byte("m1")}); err != nil {
		t.Fatalf("first append failed: %v", err)
	}
	if err := g.VerifyAppendOnly("c1", [][]byte{[]byte("m0"), []byte("m1"), []byte("m2")}); err != nil {
		t.Fatalf("second append failed: %v", err)
	}
	if err := g.VerifyAppendOnly("c1", [][]byte{[]byte("m0"), []byte("m1-edited"), []byte("m2")}); !errors.Is(err, ErrHistoryMutated) {
		t.Fatalf("expected ErrHistoryMutated, got %v", err)
	}
	g.ResetEpoch("c1")
	if err := g.VerifyAppendOnly("c1", [][]byte{[]byte("new-bootstrap")}); err != nil {
		t.Fatalf("post-reset append failed: %v", err)
	}
}

func TestRecordTokensAndBudgetWarning(t *testing.T) {
	rt := NewRuntime(RuntimeOptions{
		MaxTokenBudget: 1000,
		Deadline:       time.Minute,
	})
	var warnings int
	rt.Bus().Subscribe(EventBudgetWarning, func(ctx context.Context, ev Event) {
		warnings++
	})

	rt.RecordTokens(context.Background(), 800, 760, 0) // 20% remaining -> crosses 25%
	rt.RecordTokens(context.Background(), 150, 145, 0) // 5% remaining -> crosses 10%
	rt.RecordTokens(context.Background(), 50, 50, 0)   // 0% remaining -> no duplicate warn

	if warnings != 2 {
		t.Fatalf("expected 2 budget warnings, got %d", warnings)
	}
	snap := rt.Snapshot()
	if snap.CacheHitRatio() < 0.95 {
		t.Fatalf("expected cache hit ratio >= 0.95, got %.4f", snap.CacheHitRatio())
	}
}
