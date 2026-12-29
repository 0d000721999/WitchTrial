package scheduler

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
	"witchtrial-go/internal/platform"
	"witchtrial-go/internal/platform/mock"
	"witchtrial-go/internal/worker/native"
)

type funcWorker struct {
	fn func(ctx context.Context, p native.RunParams) (native.RunOutcome, error)
}

func (f funcWorker) Run(ctx context.Context, p native.RunParams) (native.RunOutcome, error) {
	return f.fn(ctx, p)
}

type stubHelperExec struct{}

func (stubHelperExec) Execute(_ context.Context, req native.HelperRequest) (native.HelperResult, error) {
	return native.HelperResult{
		Allowed:       true,
		Conclusion:    "checked " + req.Goal,
		EvidencePaths: req.EvidencePaths,
		StepsUsed:     2,
	}, nil
}

func TestSchedulerMixedDifficultyAndExtendInPlace(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 2})
	ss, err := memory.OpenStateStore(ws, "run-sched")
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}

	specs := []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "easy-1", Title: "Easy 1", Category: "web", FlagCount: 1}, Flags: []string{"f1"}},
		{Challenge: platform.Challenge{UniqueCode: "extend-2", Title: "Extend 2", Category: "pwn", FlagCount: 1}, Flags: []string{"f2"}},
		{Challenge: platform.Challenge{UniqueCode: "hard-3", Title: "Hard 3", Category: "reverse", FlagCount: 1}, Flags: []string{"f3"}},
		{Challenge: platform.Challenge{UniqueCode: "impossible-4", Title: "Impossible", Category: "crypto", FlagCount: 1}, Flags: []string{"f4"}},
	}
	src := mock.New(2, specs, mock.FaultConfig{
		StartFailures: map[string][]error{
			"easy-1": {platform.ErrResourceUnavailable},
		},
	})

	var mu sync.Mutex
	extendCalls := 0
	deepCalls := map[string]int{}

	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		switch p.Challenge.UniqueCode {
		case "easy-1":
			return native.RunOutcome{ChallengeID: "easy-1", Solved: true, CorrectFlags: 1, TotalFlags: 1, StopReason: "solved"}, nil
		case "extend-2":
			mu.Lock()
			extendCalls++
			c := extendCalls
			mu.Unlock()
			if c == 1 {
				// Slice expired with progress -> must extend in place without closing container.
				return native.RunOutcome{ChallengeID: "extend-2", HasProgress: true, StopReason: "slice_expired", EpochsCompleted: 1}, nil
			}
			return native.RunOutcome{ChallengeID: "extend-2", Solved: true, CorrectFlags: 1, TotalFlags: 1, StopReason: "solved"}, nil
		case "hard-3":
			// Stalls in phase 1 -> suspended -> upgraded to deep_tier.
			return native.RunOutcome{ChallengeID: "hard-3", HasProgress: true, StopReason: "stalled", EpochsCompleted: 1}, nil
		default:
			return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, HasProgress: false, StopReason: "stalled", EpochsCompleted: 1}, nil
		}
	}}

	deepW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		mu.Lock()
		deepCalls[p.Challenge.UniqueCode]++
		mu.Unlock()
		if p.Challenge.UniqueCode == "hard-3" {
			return native.RunOutcome{ChallengeID: "hard-3", Solved: true, CorrectFlags: 1, TotalFlags: 1, StopReason: "solved"}, nil
		}
		return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, HasProgress: false, StopReason: "stalled", EpochsCompleted: 1}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 2
	cfg.WorkspaceDir = ws
	cfg.MaxRoundsPerChallenge = 2
	cfg.RetryBackoffBase = 5 * time.Millisecond
	cfg.Phase1Probe = time.Second
	cfg.ExtendSlice = time.Second
	cfg.MaxContinuous = 10 * time.Second
	cfg.Phase2Deep = time.Second

	sched := New(rt, src, ss, fastW, deepW, stubHelperExec{}, cfg)
	if err := sched.Run(context.Background()); err != nil {
		t.Fatalf("Scheduler.Run: %v", err)
	}

	states := sched.States()
	if states["easy-1"] != StateSolved || states["extend-2"] != StateSolved || states["hard-3"] != StateSolved {
		t.Fatalf("expected easy-1, extend-2, hard-3 solved, got %+v", states)
	}
	if states["impossible-4"] != StateAbandoned {
		t.Fatalf("expected impossible-4 abandoned after 2 rounds, got %v", states["impossible-4"])
	}
	if extendCalls != 2 {
		t.Fatalf("expected extend-2 to run twice in place, got %d", extendCalls)
	}
	if deepCalls["hard-3"] != 1 {
		t.Fatalf("expected hard-3 to be solved in deep_tier, deepCalls=%+v", deepCalls)
	}
	if src.ActiveCount() != 0 {
		t.Fatalf("expected all containers closed, active=%d", src.ActiveCount())
	}
}

func TestSchedulerRequeuesWorkerAPIErrorWithoutBurningRounds(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1})
	src := mock.New(1, []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "retry-1", Title: "Retry", Category: "web", FlagCount: 1}, Flags: []string{"f1"}},
	}, mock.FaultConfig{})

	var mu sync.Mutex
	calls := 0
	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		mu.Lock()
		calls++
		c := calls
		mu.Unlock()
		if c == 1 {
			return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, StopReason: "api_error"}, &native.APIError{
				Provider:   "openai",
				StatusCode: 400,
				Body:       `{"error":{"message":"temporary bad request"}}`,
			}
		}
		return native.RunOutcome{
			ChallengeID:  p.Challenge.UniqueCode,
			Solved:       true,
			CorrectFlags: 1,
			TotalFlags:   1,
			StopReason:   "solved",
		}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 1
	cfg.WorkspaceDir = ws
	cfg.MaxRoundsPerChallenge = 1
	cfg.RetryBackoffBase = 2 * time.Millisecond
	cfg.Phase1Probe = time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sched := New(rt, src, nil, fastW, nil, nil, cfg)
	if err := sched.Run(ctx); err != nil {
		t.Fatalf("Scheduler.Run: %v", err)
	}
	if got := sched.States()["retry-1"]; got != StateSolved {
		t.Fatalf("expected retry-1 solved after requeue, got %s", got)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 2 {
		t.Fatalf("expected 2 worker calls, got %d", gotCalls)
	}
	if src.ActiveCount() != 0 {
		t.Fatalf("expected challenge closed, active=%d", src.ActiveCount())
	}
}

func TestSchedulerMultiFlagProbeMultiplier(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 2})
	specs := []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "single", Title: "Single", Category: "web", FlagCount: 1}, Flags: []string{"f1"}},
		{Challenge: platform.Challenge{UniqueCode: "multi", Title: "Multi", Category: "web", FlagCount: 4}, Flags: []string{"f1", "f2", "f3", "f4"}},
	}
	src := mock.New(2, specs, mock.FaultConfig{})

	var mu sync.Mutex
	slices := map[string]time.Duration{}
	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		mu.Lock()
		slices[p.Challenge.UniqueCode] = time.Until(p.SliceDeadline)
		mu.Unlock()
		return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, Solved: true, CorrectFlags: p.Challenge.FlagCount, TotalFlags: p.Challenge.FlagCount, StopReason: "solved"}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 2
	cfg.WorkspaceDir = ws
	cfg.Phase1Probe = 100 * time.Second
	cfg.MultiFlagProbeMultiplier = 2.0
	cfg.MaxRoundsPerChallenge = 1
	sched := New(rt, src, nil, fastW, nil, nil, cfg)
	if err := sched.Run(context.Background()); err != nil {
		t.Fatalf("Scheduler.Run: %v", err)
	}
	mu.Lock()
	single, multi := slices["single"], slices["multi"]
	mu.Unlock()
	if single <= 0 || multi <= 0 {
		t.Fatalf("expected positive slice durations, single=%v multi=%v", single, multi)
	}
	if multi < single*3/2 {
		t.Fatalf("expected multi-flag slice ~2x single, single=%v multi=%v", single, multi)
	}
}

func TestSchedulerPriorityAndPartialMultiFlagPersistence(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 1})
	specs := []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "hard-1", Title: "Hard", Difficulty: "hard", FlagCount: 1}, Flags: []string{"h1"}},
		{Challenge: platform.Challenge{UniqueCode: "easy-1", Title: "Easy", Difficulty: "easy", FlagCount: 1}, Flags: []string{"e1"}},
		{Challenge: platform.Challenge{UniqueCode: "partial-mf", Title: "PartialMF", Difficulty: "medium", FlagCount: 4, CorrectFlagCount: 1}, Flags: []string{"m1", "m2", "m3", "m4"}},
	}
	src := mock.New(1, specs, mock.FaultConfig{})
	// Record 1/4 already-accepted flag in the platform source (as in resuming a partially solved multi-flag target).
	if _, err := src.StartChallenge(context.Background(), "partial-mf"); err != nil {
		t.Fatalf("StartChallenge partial-mf: %v", err)
	}
	if _, err := src.SubmitResult(context.Background(), "partial-mf", "m1"); err != nil {
		t.Fatalf("SubmitResult m1: %v", err)
	}
	if err := src.CloseChallenge(context.Background(), "partial-mf"); err != nil {
		t.Fatalf("CloseChallenge partial-mf: %v", err)
	}

	var mu sync.Mutex
	var startOrder []string
	round2Flags := -1
	onExtendWorked := false

	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		mu.Lock()
		startOrder = append(startOrder, p.Challenge.UniqueCode)
		mu.Unlock()
		if p.Challenge.UniqueCode == "partial-mf" {
			if p.OnExtendSlice != nil {
				if next, ok := p.OnExtendSlice(native.RunOutcome{HasProgress: true, CorrectFlags: 2, TotalFlags: 4}); ok && next.After(time.Now()) {
					onExtendWorked = true
				}
			}
			// Suspend after getting 2/4 flags in round 1.
			return native.RunOutcome{
				ChallengeID:  "partial-mf",
				HasProgress:  true,
				CorrectFlags: 2,
				TotalFlags:   4,
				StopReason:   "handoff",
			}, nil
		}
		return native.RunOutcome{
			ChallengeID:  p.Challenge.UniqueCode,
			Solved:       true,
			HasProgress:  true,
			CorrectFlags: 1,
			TotalFlags:   1,
			StopReason:   "solved",
		}, nil
	}}

	deepW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		mu.Lock()
		if p.Challenge.UniqueCode == "partial-mf" {
			round2Flags = p.Challenge.CorrectFlagCount
		}
		mu.Unlock()
		return native.RunOutcome{
			ChallengeID:  p.Challenge.UniqueCode,
			Solved:       true,
			HasProgress:  true,
			CorrectFlags: 4,
			TotalFlags:   4,
			StopReason:   "solved",
		}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 1
	cfg.WorkspaceDir = ws
	cfg.MaxRoundsPerChallenge = 2
	cfg.Phase1Probe = 10 * time.Second
	cfg.ExtendSlice = 10 * time.Second
	cfg.MaxContinuous = 30 * time.Second
	cfg.Phase2Deep = 10 * time.Second

	sched := New(rt, src, nil, fastW, deepW, nil, cfg)
	if err := sched.Run(context.Background()); err != nil {
		t.Fatalf("Scheduler.Run: %v", err)
	}
	if len(startOrder) != 3 || startOrder[0] != "partial-mf" || startOrder[1] != "easy-1" || startOrder[2] != "hard-1" {
		t.Fatalf("expected priority order [partial-mf easy-1 hard-1], got %v", startOrder)
	}
	if !onExtendWorked {
		t.Fatal("expected OnExtendSlice callback to be wired and succeed")
	}
	if round2Flags != 2 {
		t.Fatalf("expected Round 2 header to see persisted CorrectFlagCount=2, got %d", round2Flags)
	}
}

func TestHelperFourGatesAndCongestionDenial(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1000, MaxSlots: 3})
	cfg := DefaultConfig()
	sched := New(rt, nil, nil, nil, nil, stubHelperExec{}, cfg)

	// Gate 1: vague goal
	ok, reason := sched.EvaluateHelperGates(native.HelperRequest{Goal: "help", EvidencePaths: []string{"a.log"}, StopCondition: "done", BudgetSteps: 4})
	if ok || !strings.Contains(reason, "GATE1") {
		t.Fatalf("expected gate1 denial, got ok=%v reason=%q", ok, reason)
	}

	// Gate 2: missing evidence_paths
	ok, reason = sched.EvaluateHelperGates(native.HelperRequest{Goal: "Inspect check_token in libauth.so", StopCondition: "script ready", BudgetSteps: 4})
	if ok || !strings.Contains(reason, "GATE2") {
		t.Fatalf("expected gate2 denial, got ok=%v reason=%q", ok, reason)
	}

	// Gate 4: budget > 12
	ok, reason = sched.EvaluateHelperGates(native.HelperRequest{Goal: "Inspect check_token in libauth.so", EvidencePaths: []string{"libauth.so"}, StopCondition: "script ready", BudgetSteps: 20})
	if ok || !strings.Contains(reason, "GATE4") {
		t.Fatalf("expected gate4 denial, got ok=%v reason=%q", ok, reason)
	}

	// Valid request with no unexplored queue -> allowed
	validReq := native.HelperRequest{
		ChallengeID:   "c1",
		Goal:          "Analyze check_token in libauth.so and output solver",
		EvidencePaths: []string{"artifacts/cmd_1_1.log"},
		StopCondition: "token algorithm recovered",
		BudgetSteps:   6,
	}
	res, err := sched.RunHelper(context.Background(), validReq)
	if err != nil || !res.Allowed {
		t.Fatalf("expected helper allowed, got res=%+v err=%v", res, err)
	}

	// Congestion gate: unexplored challenge queued -> denied
	sched.mu.Lock()
	sched.items["c2"] = &challengeItem{State: StateQueuedUnexplored}
	sched.mu.Unlock()
	ok, reason = sched.EvaluateHelperGates(validReq)
	if ok || !strings.Contains(reason, "HELPER_DENIED_CONGESTION") {
		t.Fatalf("expected congestion denial, got ok=%v reason=%q", ok, reason)
	}

	// Budget gate (<10% remaining) -> denied even if queue empty
	sched.mu.Lock()
	delete(sched.items, "c2")
	sched.mu.Unlock()
	rt.RecordTokens(context.Background(), 950, 900, 0)
	ok, reason = sched.EvaluateHelperGates(validReq)
	if ok || !strings.Contains(reason, "HELPER_DENIED_CONGESTION") {
		t.Fatalf("expected low-budget denial, got ok=%v reason=%q", ok, reason)
	}
}

type hintMockSource struct {
	*mock.Source
	mu        sync.Mutex
	hints     map[string]string
	hintCalls map[string]int
}

func (h *hintMockSource) GetHint(_ context.Context, code string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hintCalls[code]++
	return h.hints[code], nil
}

func TestSchedulerFetchesHintOnDeepStall(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 1})
	ss, err := memory.OpenStateStore(ws, "run-hint")
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	specs := []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "crypto-1", Title: "Crypto 1", Category: "crypto", FlagCount: 1}, Flags: []string{"f1"}},
	}
	src := &hintMockSource{
		Source:    mock.New(1, specs, mock.FaultConfig{}),
		hints:     map[string]string{"crypto-1": "Try CBC-MAC length extension."},
		hintCalls: map[string]int{},
	}

	var sawHintInDeep bool
	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		if len(p.Challenge.Hints) != 0 {
			t.Errorf("expected no hint in fast round 1, got %v", p.Challenge.Hints)
		}
		return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, HasProgress: false, StopReason: "stalled", EpochsCompleted: 1}, nil
	}}
	deepW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		for _, h := range p.Challenge.Hints {
			if strings.Contains(h, "CBC-MAC") {
				sawHintInDeep = true
			}
		}
		return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, Solved: true, CorrectFlags: 1, TotalFlags: 1, StopReason: "solved"}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 1
	cfg.WorkspaceDir = ws
	cfg.MaxRoundsPerChallenge = 3
	cfg.EnableHints = true
	cfg.RetryBackoffBase = 5 * time.Millisecond
	cfg.Phase1Probe = time.Second
	cfg.Phase2Deep = time.Second

	sched := New(rt, src, ss, fastW, deepW, stubHelperExec{}, cfg)
	if err := sched.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !sawHintInDeep {
		t.Fatal("expected deep worker to receive fetched platform hint")
	}
	if src.hintCalls["crypto-1"] != 1 {
		t.Fatalf("expected exactly 1 GetHint call, got %d", src.hintCalls["crypto-1"])
	}
	ledger, err := memory.OpenLedger(ws, "crypto-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	facts, err := ledger.ActiveFacts(20)
	if err != nil {
		t.Fatalf("ActiveFacts: %v", err)
	}
	foundFact := false
	for _, f := range facts {
		if strings.Contains(f.Content, "PLATFORM HINT: Try CBC-MAC length extension.") {
			foundFact = true
		}
	}
	if !foundFact {
		t.Fatalf("expected PLATFORM HINT persisted in ledger facts, got %+v", facts)
	}
}

func TestSchedulerAdaptiveMaxSlotsOnPlatformLimit(t *testing.T) {
	ws := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 4})
	ss, err := memory.OpenStateStore(ws, "run-adapt")
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	specs := []mock.ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "c1", Title: "C1", Category: "web", FlagCount: 1}, Flags: []string{"f1"}},
		{Challenge: platform.Challenge{UniqueCode: "c2", Title: "C2", Category: "web", FlagCount: 1}, Flags: []string{"f2"}},
		{Challenge: platform.Challenge{UniqueCode: "c3", Title: "C3", Category: "web", FlagCount: 1}, Flags: []string{"f3"}},
		{Challenge: platform.Challenge{UniqueCode: "c4", Title: "C4", Category: "web", FlagCount: 1}, Flags: []string{"f4"}},
	}
	// Platform only allows 2 active containers while scheduler is configured for 4.
	src := mock.New(2, specs, mock.FaultConfig{})

	fastW := funcWorker{fn: func(_ context.Context, p native.RunParams) (native.RunOutcome, error) {
		time.Sleep(40 * time.Millisecond)
		return native.RunOutcome{ChallengeID: p.Challenge.UniqueCode, Solved: true, CorrectFlags: 1, TotalFlags: 1, StopReason: "solved"}, nil
	}}

	cfg := DefaultConfig()
	cfg.MaxSlots = 4
	cfg.WorkspaceDir = ws
	cfg.RetryBackoffBase = 5 * time.Millisecond
	cfg.Phase1Probe = time.Second

	sched := New(rt, src, ss, fastW, fastW, stubHelperExec{}, cfg)
	if err := sched.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := sched.EffectiveMaxSlots(); got > 2 || got < 1 {
		t.Fatalf("expected EffectiveMaxSlots to adapt to <=2, got %d", got)
	}
	for code, st := range sched.States() {
		if st != StateSolved {
			t.Fatalf("expected %s solved, got %s", code, st)
		}
	}
}
