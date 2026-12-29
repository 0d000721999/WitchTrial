package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type RuntimeOptions struct {
	RunID          string
	Deadline       time.Duration
	MaxTokenBudget int64
	MaxSlots       int
	StrictGuard    bool
}

// Runtime is the immutable core chassis coordinating plugins, events, state snapshots,
// and prefix-cache immutability.
type Runtime struct {
	bus   *Bus
	guard *AppendOnlyGuard

	stateMu        sync.RWMutex
	state          StateSnapshot
	budgetWarned10 bool
	budgetWarned25 bool

	pluginMu sync.Mutex
	plugins  []Plugin
	mounted  []Plugin
	started  bool
}

func NewRuntime(opts RuntimeOptions) *Runtime {
	now := time.Now().UTC()
	runID := opts.RunID
	if runID == "" {
		runID = fmt.Sprintf("run-%d", now.UnixNano())
	}
	var deadlineAt time.Time
	if opts.Deadline > 0 {
		deadlineAt = now.Add(opts.Deadline)
	}
	maxBudget := opts.MaxTokenBudget
	if maxBudget <= 0 {
		maxBudget = 1_000_000_000
	}
	maxSlots := opts.MaxSlots
	if maxSlots <= 0 {
		maxSlots = 3
	}

	return &Runtime{
		bus:   NewBus(),
		guard: NewAppendOnlyGuard(opts.StrictGuard),
		state: StateSnapshot{
			RunID:           runID,
			StartedAt:       now,
			DeadlineAt:      deadlineAt,
			MaxTokenBudget:  maxBudget,
			BudgetRemaining: 1.0,
			MaxSlots:        maxSlots,
		},
	}
}

func (r *Runtime) Bus() EventBus {
	return r.bus
}

func (r *Runtime) Guard() *AppendOnlyGuard {
	return r.guard
}

func (r *Runtime) Snapshot() StateSnapshot {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	return r.state
}

// RecordTokens updates global token counters and emits EventBudgetWarning when
// crossing 25% or 10% remaining budget thresholds.
func (r *Runtime) RecordTokens(ctx context.Context, inputTokens, cachedInputTokens, outputTokens int64) {
	emitWarn := false
	r.stateMu.Lock()
	r.state.TotalInputTokens += inputTokens
	r.state.CachedInputTokens += cachedInputTokens
	r.state.TotalOutputTokens += outputTokens
	used := r.state.TotalInputTokens + r.state.TotalOutputTokens
	if r.state.MaxTokenBudget > 0 {
		rem := 1.0 - float64(used)/float64(r.state.MaxTokenBudget)
		if rem < 0 {
			rem = 0
		}
		r.state.BudgetRemaining = rem
		if rem <= 0.10 && !r.budgetWarned10 {
			r.budgetWarned10 = true
			emitWarn = true
		} else if rem <= 0.25 && !r.budgetWarned25 {
			r.budgetWarned25 = true
			emitWarn = true
		}
	}
	snap := r.state
	r.stateMu.Unlock()

	if emitWarn {
		r.bus.Publish(ctx, Event{
			Type: EventBudgetWarning,
			Payload: map[string]any{
				"budget_remaining": snap.BudgetRemaining,
				"total_input":      snap.TotalInputTokens,
				"total_output":     snap.TotalOutputTokens,
				"cache_hit_ratio":  snap.CacheHitRatio(),
			},
		})
	}
}

func (r *Runtime) SetActiveSlots(active int) {
	r.stateMu.Lock()
	r.state.ActiveSlots = active
	r.stateMu.Unlock()
}

func (r *Runtime) SetChallengeCounts(solved, total int) {
	r.stateMu.Lock()
	r.state.SolvedCount = solved
	r.state.TotalChallenges = total
	r.stateMu.Unlock()
}

func (r *Runtime) Register(p Plugin) error {
	if p == nil {
		return errors.New("runtime: nil plugin")
	}
	r.pluginMu.Lock()
	defer r.pluginMu.Unlock()
	if r.started {
		return fmt.Errorf("runtime: cannot register plugin %q after start", p.Name())
	}
	for _, existing := range r.plugins {
		if existing.Name() == p.Name() {
			return fmt.Errorf("runtime: duplicate plugin %q", p.Name())
		}
	}
	r.plugins = append(r.plugins, p)
	return nil
}

// Start mounts all registered plugins in registration order and waits for each Ready channel.
// If any plugin fails to mount or readiness times out, already-mounted plugins are unmounted in reverse order.
func (r *Runtime) Start(ctx context.Context) error {
	r.pluginMu.Lock()
	if r.started {
		r.pluginMu.Unlock()
		return errors.New("runtime: already started")
	}
	r.started = true
	plugins := append([]Plugin(nil), r.plugins...)
	r.pluginMu.Unlock()

	for _, p := range plugins {
		if err := p.Mount(ctx, r); err != nil {
			_ = r.unmountAll(context.Background())
			return fmt.Errorf("runtime: mount plugin %q: %w", p.Name(), err)
		}
		r.pluginMu.Lock()
		r.mounted = append(r.mounted, p)
		r.pluginMu.Unlock()

		if ch := p.Ready(); ch != nil {
			select {
			case <-ch:
			case <-ctx.Done():
				_ = r.unmountAll(context.Background())
				return fmt.Errorf("runtime: wait ready for plugin %q: %w", p.Name(), ctx.Err())
			}
		}
	}
	return nil
}

// Stop unmounts all mounted plugins strictly in reverse mount order.
func (r *Runtime) Stop(ctx context.Context) error {
	return r.unmountAll(ctx)
}

func (r *Runtime) unmountAll(ctx context.Context) error {
	r.pluginMu.Lock()
	mounted := append([]Plugin(nil), r.mounted...)
	r.mounted = nil
	r.started = false
	r.pluginMu.Unlock()

	var errs []error
	for i := len(mounted) - 1; i >= 0; i-- {
		p := mounted[i]
		if err := p.Unmount(ctx); err != nil {
			errs = append(errs, fmt.Errorf("unmount plugin %q: %w", p.Name(), err))
		}
	}
	return errors.Join(errs...)
}
