package scheduler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"witchtrial-go/internal/core"
	"witchtrial-go/internal/worker/native"
)

// HelperPolicy defines the 4 hard gates and congestion/budget cutoffs for spawn_helper.
type HelperPolicy struct {
	Enabled                 bool
	MaxSteps                int
	Timeout                 time.Duration
	DisableBelowBudgetRatio float64
	LowDeadlineCutoff       time.Duration // default 20m (stop-loss rule 4)
}

func DefaultHelperPolicy() HelperPolicy {
	return HelperPolicy{
		Enabled:                 true,
		MaxSteps:                12,
		Timeout:                 180 * time.Second,
		DisableBelowBudgetRatio: 0.10,
		LowDeadlineCutoff:       20 * time.Minute,
	}
}

// HelperExecutor executes an approved read-only subagent task and returns a structured card.
type HelperExecutor interface {
	Execute(ctx context.Context, req native.HelperRequest) (native.HelperResult, error)
}

// EvaluateHelperGates checks the 4 hard gates + global congestion/budget cutoffs.
// Returns (allowed, denyReason).
func (s *Scheduler) EvaluateHelperGates(req native.HelperRequest) (bool, string) {
	if !s.cfg.Helper.Enabled {
		return false, "HELPER_DENIED_DISABLED"
	}

	// Gate 1: Concrete deliverable
	goal := strings.TrimSpace(req.Goal)
	if len(goal) < 8 {
		return false, "HELPER_DENIED_GATE1_VAGUE_GOAL: goal must describe a concrete deliverable"
	}

	// Gate 2: Independent read-only evidence_paths
	validPaths := 0
	for _, p := range req.EvidencePaths {
		if strings.TrimSpace(p) != "" {
			validPaths++
		}
	}
	if validPaths == 0 {
		return false, "HELPER_DENIED_GATE2_NO_EVIDENCE_PATHS: must specify read-only evidence_paths"
	}

	// Gate 4: Explicit stop_condition and bounded budget_steps (1..maxSteps, hard cap 12)
	if strings.TrimSpace(req.StopCondition) == "" {
		return false, "HELPER_DENIED_GATE4_NO_STOP_CONDITION: stop_condition is required"
	}
	maxSteps := s.cfg.Helper.MaxSteps
	if maxSteps <= 0 || maxSteps > 12 {
		maxSteps = 12
	}
	if req.BudgetSteps <= 0 || req.BudgetSteps > maxSteps {
		return false, fmt.Sprintf("HELPER_DENIED_GATE4_INVALID_BUDGET: budget_steps must be in [1, %d]", maxSteps)
	}

	// Global budget & deadline stop-loss gate
	if s.rt != nil {
		snap := s.rt.Snapshot()
		cutoff := s.cfg.Helper.DisableBelowBudgetRatio
		if cutoff <= 0 {
			cutoff = 0.10
		}
		if snap.BudgetRemaining < cutoff {
			return false, "HELPER_DENIED_CONGESTION: global token budget below 10%"
		}
		lowDeadline := s.cfg.Helper.LowDeadlineCutoff
		if lowDeadline <= 0 {
			lowDeadline = 20 * time.Minute
		}
		if !snap.DeadlineAt.IsZero() && snap.RemainingDeadline(time.Now().UTC()) < lowDeadline {
			return false, "HELPER_DENIED_CONGESTION: remaining global deadline below 20m"
		}
	}

	// Global congestion gate: deny if unexplored challenges are queued or all slots are saturated with waiting queue.
	s.mu.Lock()
	unexplored := 0
	waiting := 0
	for _, item := range s.items {
		switch item.State {
		case StateQueuedUnexplored:
			unexplored++
			waiting++
		case StateSuspended:
			waiting++
		}
	}
	saturated := s.activeSlots >= s.cfg.MaxSlots && waiting > 0
	s.mu.Unlock()

	if unexplored > 0 || saturated {
		return false, "HELPER_DENIED_CONGESTION: unexplored challenges queued or slots saturated"
	}
	return true, ""
}

// RunHelper implements native.HelperRunner.
// Gate 3 (single merger) is enforced structurally: the helper executor has no access to ChallengeSource
// and returns only a read-only structured conclusion card.
func (s *Scheduler) RunHelper(ctx context.Context, req native.HelperRequest) (native.HelperResult, error) {
	allowed, reason := s.EvaluateHelperGates(req)
	if !allowed {
		return native.HelperResult{
			Allowed:    false,
			DenyReason: reason,
		}, nil
	}
	if s.helperExec == nil {
		return native.HelperResult{
			Allowed:    false,
			DenyReason: "HELPER_DENIED_NO_EXECUTOR",
		}, nil
	}

	timeout := s.cfg.Helper.Timeout
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	hCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if s.rt != nil {
		s.rt.Bus().Publish(ctx, core.Event{
			Type:        core.EventHelperSpawned,
			ChallengeID: req.ChallengeID,
			Payload: map[string]any{
				"goal":         req.Goal,
				"budget_steps": req.BudgetSteps,
			},
		})
	}

	res, err := s.helperExec.Execute(hCtx, req)
	if err != nil {
		return native.HelperResult{}, err
	}
	res.Allowed = true

	if s.rt != nil {
		s.rt.Bus().Publish(ctx, core.Event{
			Type:        core.EventHelperFinished,
			ChallengeID: req.ChallengeID,
			Payload: map[string]any{
				"steps_used": res.StepsUsed,
			},
		})
	}
	return res, nil
}
