package scheduler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
	"witchtrial-go/internal/platform"
	"witchtrial-go/internal/worker/native"
)

type ChallengeState string

const (
	StateQueuedUnexplored ChallengeState = "QUEUED_UNEXPLORED"
	StatePhase1Probe      ChallengeState = "PHASE1_PROBE"
	StateExtendInPlace    ChallengeState = "EXTEND_IN_PLACE"
	StateSuspended        ChallengeState = "SUSPENDED"
	StatePhase2Deep       ChallengeState = "PHASE2_DEEP"
	StateSolved           ChallengeState = "SOLVED"
	StateAbandoned        ChallengeState = "ABANDONED"
)

type Config struct {
	MaxSlots                 int
	Phase1Probe              time.Duration
	ExtendSlice              time.Duration
	MaxContinuous            time.Duration
	Phase2Deep               time.Duration
	StarvationThreshold      time.Duration
	MaxRoundsPerChallenge    int
	MultiFlagProbeMultiplier float64
	EnableHints              bool
	WorkspaceDir             string
	RetryBackoffBase         time.Duration
	Helper                   HelperPolicy
}

func DefaultConfig() Config {
	return Config{
		MaxSlots:                 3,
		Phase1Probe:              10 * time.Minute,
		ExtendSlice:              10 * time.Minute,
		MaxContinuous:            40 * time.Minute,
		Phase2Deep:               20 * time.Minute,
		StarvationThreshold:      45 * time.Minute,
		MaxRoundsPerChallenge:    4,
		MultiFlagProbeMultiplier: 2.0,
		EnableHints:              true,
		WorkspaceDir:             "./workspace",
		RetryBackoffBase:         2 * time.Second,
		Helper:                   DefaultHelperPolicy(),
	}
}

// WorkerRunner abstracts fast_tier and deep_tier worker execution for testability.
type WorkerRunner interface {
	Run(ctx context.Context, params native.RunParams) (native.RunOutcome, error)
}

type challengeItem struct {
	Challenge       platform.Challenge
	State           ChallengeState
	Rounds          int
	NextEpoch       int
	HasProgress     bool
	ProgressScore   int
	HintFetched     bool
	LastStopReason  string
	SuspendedAt     time.Time
	NextRetryAfter  time.Time
	OrderIndex      int
	LastHandoffPath string
}

type Scheduler struct {
	rt         *core.Runtime
	source     platform.ChallengeSource
	stateStore *memory.StateStore
	fastWorker WorkerRunner
	deepWorker WorkerRunner
	helperExec HelperExecutor
	cfg        Config
	nowFn      func() time.Time

	mu                sync.Mutex
	order             []string
	items             map[string]*challengeItem
	activeSlots       int
	effectiveMaxSlots int
	taskEnded         bool
	apiBackoffUntil   time.Time
	apiErrorStreak    int
	cond              *sync.Cond
}

func New(
	rt *core.Runtime,
	source platform.ChallengeSource,
	stateStore *memory.StateStore,
	fastWorker WorkerRunner,
	deepWorker WorkerRunner,
	helperExec HelperExecutor,
	cfg Config,
) *Scheduler {
	if cfg.MaxSlots <= 0 {
		cfg.MaxSlots = 3
	}
	if cfg.MaxRoundsPerChallenge <= 0 {
		cfg.MaxRoundsPerChallenge = 4
	}
	if cfg.Phase1Probe <= 0 {
		cfg.Phase1Probe = 10 * time.Minute
	}
	if cfg.ExtendSlice <= 0 {
		cfg.ExtendSlice = 10 * time.Minute
	}
	if cfg.MaxContinuous <= 0 {
		cfg.MaxContinuous = 40 * time.Minute
	}
	if cfg.Phase2Deep <= 0 {
		cfg.Phase2Deep = 20 * time.Minute
	}
	if cfg.StarvationThreshold <= 0 {
		cfg.StarvationThreshold = 45 * time.Minute
	}
	if cfg.MultiFlagProbeMultiplier <= 0 {
		cfg.MultiFlagProbeMultiplier = 2.0
	}
	if cfg.RetryBackoffBase <= 0 {
		cfg.RetryBackoffBase = 2 * time.Second
	}
	if deepWorker == nil {
		deepWorker = fastWorker
	}
	s := &Scheduler{
		rt:                rt,
		source:            source,
		stateStore:        stateStore,
		fastWorker:        fastWorker,
		deepWorker:        deepWorker,
		helperExec:        helperExec,
		cfg:               cfg,
		nowFn:             func() time.Time { return time.Now().UTC() },
		items:             make(map[string]*challengeItem),
		effectiveMaxSlots: cfg.MaxSlots,
	}
	s.cond = sync.NewCond(&s.mu)
	return s
}

// Run executes the mixed-difficulty 3-slot scheduling loop until all challenges reach
// SOLVED/ABANDONED, the task ends, API quota is exhausted, or ctx is canceled.
func (s *Scheduler) Run(ctx context.Context) error {
	if s.source == nil {
		return errors.New("scheduler: nil ChallengeSource")
	}
	if s.fastWorker == nil {
		return errors.New("scheduler: nil fast worker")
	}
	challenges, err := s.bootstrap(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil
		}
		return err
	}

	s.loadChallenges(challenges)
	s.updateRuntimeCounts()

	// Wake scheduler condition variable when ctx cancels.
	stopWatch := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stopWatch()

	var wg sync.WaitGroup
	for {
		s.mu.Lock()
		for {
			if ctx.Err() != nil || s.taskEnded {
				break
			}
			if s.allTerminalLocked() {
				break
			}
			if s.activeSlots >= s.effectiveMaxSlots {
				s.cond.Wait()
				continue
			}
			if wait := s.apiBackoffWaitLocked(s.nowFn()); wait > 0 {
				s.mu.Unlock()
				select {
				case <-time.After(wait):
				case <-ctx.Done():
				}
				s.mu.Lock()
				continue
			}
			next := s.pickNextLocked(s.nowFn())
			if next != nil {
				// Claim slot immediately under lock.
				s.activeSlots++
				if s.rt != nil {
					s.rt.SetActiveSlots(s.activeSlots)
				}
				isDeep := next.State == StateSuspended
				if isDeep {
					next.State = StatePhase2Deep
				} else {
					next.State = StatePhase1Probe
				}
				next.Rounds++
				itemCopy := *next
				s.mu.Unlock()

				wg.Add(1)
				go func(it challengeItem, deep bool) {
					defer wg.Done()
					s.runSlot(ctx, it, deep)
				}(itemCopy, isDeep)

				s.mu.Lock()
				continue
			}
			// Some items might be waiting for retry backoff while activeSlots < MaxSlots.
			if waitDur := s.nextRetryWaitLocked(s.nowFn()); waitDur > 0 {
				s.mu.Unlock()
				select {
				case <-time.After(waitDur):
				case <-ctx.Done():
				}
				s.mu.Lock()
				continue
			}
			s.cond.Wait()
		}
		s.mu.Unlock()

		wg.Wait()
		return nil
	}
}

func (s *Scheduler) loadChallenges(challenges []platform.Challenge) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var saved memory.RunState
	if s.stateStore != nil {
		saved = s.stateStore.Snapshot()
	}

	for idx, c := range challenges {
		item := &challengeItem{
			Challenge:  c,
			State:      StateQueuedUnexplored,
			NextEpoch:  1,
			OrderIndex: idx,
		}
		if c.IsCompleted {
			item.State = StateSolved
		} else {
			if c.CorrectFlagCount > 0 {
				item.HasProgress = true
				item.ProgressScore += c.CorrectFlagCount * 5
			}
			if cp, ok := saved.Challenges[c.UniqueCode]; ok {
				item.Rounds = cp.Rounds
				if cp.Epoch > 0 {
					item.NextEpoch = cp.Epoch
				}
				item.LastHandoffPath = cp.LastHandoffPath
				switch cp.Status {
				case "solved":
					item.State = StateSolved
				case "abandoned":
					item.State = StateAbandoned
				case "suspended", "running":
					if cp.Rounds > 0 {
						item.State = StateSuspended
						item.SuspendedAt = cp.UpdatedAt
					}
				}
			}
		}
		s.order = append(s.order, c.UniqueCode)
		s.items[c.UniqueCode] = item
	}
}

// pickNextLocked implements the mixed-difficulty priority policy:
//  1. Starvation rescue: suspended challenge with leads waiting >= StarvationThreshold.
//  2. Unexplored challenge first (highest normal priority) so lightweight items never starve.
//  3. Suspended challenge with highest progress score / longest wait for Phase 2 deep_tier.
func (s *Scheduler) pickNextLocked(now time.Time) *challengeItem {
	// 1. Starvation rescue check
	var starved *challengeItem
	for _, code := range s.order {
		it := s.items[code]
		if it.State != StateSuspended || !it.HasProgress {
			continue
		}
		if !it.NextRetryAfter.IsZero() && now.Before(it.NextRetryAfter) {
			continue
		}
		if !it.SuspendedAt.IsZero() && now.Sub(it.SuspendedAt) >= s.cfg.StarvationThreshold {
			if starved == nil || it.SuspendedAt.Before(starved.SuspendedAt) {
				starved = it
			}
		}
	}
	if starved != nil {
		return starved
	}

	// 2. Unexplored challenges first: finish partially-solved multi-flag items first,
	// then lighter difficulties (easy < medium/unset < hard) so quick items never starve.
	var bestUnexplored *challengeItem
	for _, code := range s.order {
		it := s.items[code]
		if it.State != StateQueuedUnexplored {
			continue
		}
		if !it.NextRetryAfter.IsZero() && now.Before(it.NextRetryAfter) {
			continue
		}
		if bestUnexplored == nil || betterUnexplored(it, bestUnexplored) {
			bestUnexplored = it
		}
	}
	if bestUnexplored != nil {
		return bestUnexplored
	}

	// 3. Suspended challenges (prefer higher progress score, then longest waiting)
	var best *challengeItem
	for _, code := range s.order {
		it := s.items[code]
		if it.State != StateSuspended {
			continue
		}
		if !it.NextRetryAfter.IsZero() && now.Before(it.NextRetryAfter) {
			continue
		}
		if best == nil || it.ProgressScore > best.ProgressScore ||
			(it.ProgressScore == best.ProgressScore && it.SuspendedAt.Before(best.SuspendedAt)) {
			best = it
		}
	}
	return best
}

func (s *Scheduler) nextRetryWaitLocked(now time.Time) time.Duration {
	var minWait time.Duration
	for _, code := range s.order {
		it := s.items[code]
		if it.State != StateQueuedUnexplored && it.State != StateSuspended {
			continue
		}
		if !it.NextRetryAfter.IsZero() && now.Before(it.NextRetryAfter) {
			d := it.NextRetryAfter.Sub(now)
			if minWait == 0 || d < minWait {
				minWait = d
			}
		}
	}
	return minWait
}

func (s *Scheduler) allTerminalLocked() bool {
	for _, it := range s.items {
		if it.State != StateSolved && it.State != StateAbandoned {
			return false
		}
	}
	return true
}

func (s *Scheduler) runSlot(ctx context.Context, item challengeItem, isDeep bool) {
	code := item.Challenge.UniqueCode
	defer func() {
		s.mu.Lock()
		s.activeSlots--
		if s.rt != nil {
			s.rt.SetActiveSlots(s.activeSlots)
		}
		s.cond.Broadcast()
		s.mu.Unlock()
		s.updateRuntimeCounts()
	}()

	// Stop-loss rule 1: start challenge with bounded backoff on transient environment errors.
	inst, startErr := s.startWithBackoff(ctx, code)
	if startErr != nil {
		s.handleStartFailure(code, item.Rounds, startErr)
		return
	}
	defer func() {
		_ = s.source.CloseChallenge(context.Background(), code)
		if s.rt != nil {
			s.rt.Bus().Publish(context.Background(), core.Event{
				Type:        core.EventChallengeClosed,
				ChallengeID: code,
			})
		}
	}()

	if s.rt != nil {
		s.rt.Bus().Publish(ctx, core.Event{
			Type:        core.EventChallengeStarted,
			ChallengeID: code,
			Payload: map[string]any{
				"round": item.Rounds,
				"deep":  isDeep,
			},
		})
	}

	ledger, err := memory.OpenLedger(s.cfg.WorkspaceDir, code)
	if err != nil {
		s.markSuspended(code, item.NextEpoch, native.RunOutcome{}, err)
		return
	}

	s.maybeFetchHint(ctx, code, ledger, &item, isDeep)

	worker := s.fastWorker
	tierName := "fast_tier"
	sliceDur := s.cfg.Phase1Probe
	if isDeep {
		worker = s.deepWorker
		tierName = "deep_tier"
		sliceDur = s.cfg.Phase2Deep
	}
	// Multi-flag challenges need more time per slice to chain stages and harvest
	// every flag; keep the multiplier bounded by config validation.
	maxContinuous := s.cfg.MaxContinuous
	extendDur := s.cfg.ExtendSlice
	if item.Challenge.FlagCount > 1 {
		sliceDur = time.Duration(float64(sliceDur) * s.cfg.MultiFlagProbeMultiplier)
		extendDur = time.Duration(float64(extendDur) * s.cfg.MultiFlagProbeMultiplier)
		maxContinuous = time.Duration(float64(maxContinuous) * s.cfg.MultiFlagProbeMultiplier)
	}

	continuousStart := s.nowFn()
	continuousEnd := continuousStart.Add(maxContinuous)
	curEpoch := item.NextEpoch
	var lastOut native.RunOutcome

	onExtend := func(out native.RunOutcome) (time.Time, bool) {
		now := s.nowFn()
		if !out.HasProgress || !now.Before(continuousEnd) {
			return time.Time{}, false
		}
		next := now.Add(extendDur)
		if next.After(continuousEnd) {
			next = continuousEnd
		}
		s.mu.Lock()
		if it, ok := s.items[code]; ok {
			it.State = StateExtendInPlace
			it.HasProgress = true
			it.ProgressScore++
			if out.CorrectFlags > it.Challenge.CorrectFlagCount {
				it.Challenge.CorrectFlagCount = out.CorrectFlags
			}
			if out.TotalFlags > 0 {
				it.Challenge.FlagCount = out.TotalFlags
			}
		}
		s.mu.Unlock()
		return next, true
	}

	for {
		sliceDeadline := s.nowFn().Add(sliceDur)
		if sliceDeadline.After(continuousEnd) {
			sliceDeadline = continuousEnd
		}
		out, runErr := worker.Run(ctx, native.RunParams{
			Challenge:     item.Challenge,
			Instance:      inst,
			Ledger:        ledger,
			StartEpoch:    curEpoch,
			SliceDeadline: sliceDeadline,
			TierName:      tierName,
			OnExtendSlice: onExtend,
		})
		lastOut = out
		if out.CorrectFlags > item.Challenge.CorrectFlagCount {
			item.Challenge.CorrectFlagCount = out.CorrectFlags
		}
		if out.TotalFlags > 0 {
			item.Challenge.FlagCount = out.TotalFlags
		}
		curEpoch += out.EpochsCompleted
		if out.EpochsCompleted == 0 {
			curEpoch++
		}

		if runErr != nil {
			if out.QuotaExhausted || errors.Is(runErr, native.ErrAPIQuotaExhausted) {
				fmt.Fprintf(os.Stderr, "scheduler: challenge=%s model auth/quota error (will retry until deadline): %v\n", code, runErr)
				s.markWorkerError(code, curEpoch, out, isDeep)
				return
			}
			fmt.Fprintf(os.Stderr, "scheduler: challenge=%s worker error (round %d): %v\n", code, item.Rounds, runErr)
			s.markWorkerError(code, curEpoch, out, isDeep)
			return
		}
		s.resetAPIErrorBackoff()

		if out.Solved {
			s.markSolved(code, curEpoch, out.CorrectFlags, out.TotalFlags, out.LastHandoffPath)
			return
		}

		// Fallback extend-in-place for workers that return slice_expired directly.
		if out.StopReason == "slice_expired" && out.HasProgress && s.nowFn().Sub(continuousStart) < maxContinuous {
			s.mu.Lock()
			if it, ok := s.items[code]; ok {
				it.State = StateExtendInPlace
				it.HasProgress = true
				it.ProgressScore++
			}
			s.mu.Unlock()
			sliceDur = extendDur
			continue
		}

		break
	}

	s.markSuspended(code, curEpoch, lastOut, nil)
}

func (s *Scheduler) bootstrap(ctx context.Context) ([]platform.Challenge, error) {
	attempt := 0
	for {
		var challenges []platform.Challenge
		var err error
		if err = s.source.HealthCheck(ctx); err == nil {
			challenges, err = s.source.ListChallenges(ctx)
			if err == nil && len(challenges) == 0 {
				err = errors.New("challenge list is empty (task may still be initializing)")
			}
			if err == nil {
				fmt.Fprintf(os.Stderr, "scheduler: platform ready (%d challenges)\n", len(challenges))
				return challenges, nil
			}
			if attempt < 3 || attempt%10 == 0 {
				fmt.Fprintf(os.Stderr, "scheduler: list challenges failed (attempt %d): %v\n", attempt+1, err)
			}
		} else if attempt < 3 || attempt%10 == 0 {
			fmt.Fprintf(os.Stderr, "scheduler: platform health check failed (attempt %d): %v\n", attempt+1, err)
		}
		if !s.sleepCtx(ctx, s.retryDelay(attempt)) {
			return nil, ctx.Err()
		}
		attempt++
	}
}

func (s *Scheduler) retryDelay(attempt int) time.Duration {
	base := s.cfg.RetryBackoffBase
	if base <= 0 {
		base = 2 * time.Second
	}
	shift := attempt
	if shift < 0 {
		shift = 0
	}
	if shift > 5 {
		shift = 5
	}
	d := base * time.Duration(1<<shift)
	if d > 60*time.Second {
		d = 60 * time.Second
	}
	return d
}

func (s *Scheduler) sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Scheduler) apiBackoffWaitLocked(now time.Time) time.Duration {
	if s.apiBackoffUntil.IsZero() || !now.Before(s.apiBackoffUntil) {
		return 0
	}
	return s.apiBackoffUntil.Sub(now)
}

func (s *Scheduler) resetAPIErrorBackoff() {
	s.mu.Lock()
	if s.apiErrorStreak != 0 || !s.apiBackoffUntil.IsZero() {
		s.apiErrorStreak = 0
		s.apiBackoffUntil = time.Time{}
	}
	s.mu.Unlock()
}

func (s *Scheduler) markWorkerError(code string, nextEpoch int, out native.RunOutcome, deep bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.apiErrorStreak++
	backoff := s.retryDelay(s.apiErrorStreak - 1)
	now := s.nowFn()
	if until := now.Add(backoff); until.After(s.apiBackoffUntil) {
		s.apiBackoffUntil = until
	}
	it, ok := s.items[code]
	if !ok {
		return
	}
	it.NextEpoch = nextEpoch
	if out.LastHandoffPath != "" {
		it.LastHandoffPath = out.LastHandoffPath
	}
	if out.CorrectFlags > it.Challenge.CorrectFlagCount {
		gained := out.CorrectFlags - it.Challenge.CorrectFlagCount
		it.Challenge.CorrectFlagCount = out.CorrectFlags
		it.HasProgress = true
		it.ProgressScore += gained * 5
	}
	if out.TotalFlags > 0 {
		it.Challenge.FlagCount = out.TotalFlags
	}
	if out.HasProgress {
		it.HasProgress = true
		it.ProgressScore++
	}
	// The failing run consumed a round when it was claimed; refund it so
	// transient model/platform failures never abandon a challenge.
	if it.Rounds > 0 {
		it.Rounds--
	}
	it.NextRetryAfter = now.Add(backoff)
	switch {
	case deep:
		it.State = StateSuspended
		it.SuspendedAt = now
	case it.Rounds == 0:
		it.State = StateQueuedUnexplored
	default:
		it.State = StateSuspended
		it.SuspendedAt = now
	}
	s.persistLocked(it, "suspended")
}

func (s *Scheduler) startWithBackoff(ctx context.Context, code string) (platform.StartedInstance, error) {
	var lastErr error
	for attempt := range 5 {
		inst, err := s.source.StartChallenge(ctx, code)
		if err == nil {
			if len(inst.ContainerAddr) == 0 {
				inst, err = s.waitContainerReady(ctx, code, inst)
			}
			if err == nil {
				return inst, nil
			}
		}
		lastErr = err
		if errors.Is(err, platform.ErrNotFound) {
			return platform.StartedInstance{}, err
		}
		if errors.Is(err, platform.ErrMaxActiveReached) {
			s.mu.Lock()
			otherRunning := s.activeSlots - 1
			if otherRunning >= 1 && otherRunning < s.effectiveMaxSlots {
				s.effectiveMaxSlots = otherRunning
				fmt.Fprintf(os.Stderr, "scheduler: platform max active limit hit; adapting effective_max_slots=%d\n", s.effectiveMaxSlots)
			}
			s.mu.Unlock()
			if otherRunning >= 1 {
				return platform.StartedInstance{}, err
			}
		}
		retryable := errors.Is(err, platform.ErrTaskEnded) ||
			errors.Is(err, platform.ErrTaskNotFound) ||
			errors.Is(err, platform.ErrResourceUnavailable) ||
			errors.Is(err, platform.ErrConnection) ||
			errors.Is(err, platform.ErrMaxActiveReached) ||
			errors.Is(err, platform.ErrPlatformInternal) ||
			errors.Is(err, platform.ErrValidation)
		if !retryable {
			return platform.StartedInstance{}, err
		}
		shift := attempt
		if shift > 5 {
			shift = 5
		}
		backoff := s.cfg.RetryBackoffBase * time.Duration(1<<shift)
		fmt.Fprintf(os.Stderr, "scheduler: start %s failed (attempt %d): %v\n", code, attempt+1, err)
		if !s.sleepCtx(ctx, backoff) {
			return platform.StartedInstance{}, ctx.Err()
		}
	}
	return platform.StartedInstance{}, lastErr
}

func (s *Scheduler) waitContainerReady(ctx context.Context, code string, fallback platform.StartedInstance) (platform.StartedInstance, error) {
	deadline := time.Now().Add(90 * time.Second)
	for {
		if ctx.Err() != nil {
			return platform.StartedInstance{}, ctx.Err()
		}
		list, err := s.source.ListChallenges(ctx)
		if err == nil {
			for _, c := range list {
				if c.UniqueCode != code {
					continue
				}
				status := strings.ToLower(strings.TrimSpace(c.ContainerStatus))
				if len(c.ContainerAddr) > 0 && (status == "" || status == "available") {
					return platform.StartedInstance{UniqueCode: code, ContainerAddr: c.ContainerAddr}, nil
				}
				if status == "" && len(c.ContainerAddr) == 0 {
					// Sources without container metadata (local/mock) return no
					// address and no status; do not block them.
					return fallback, nil
				}
				if status == "stopped" || status == "stop_pending" {
					return platform.StartedInstance{}, fmt.Errorf("%w: container for %s is %s", platform.ErrResourceUnavailable, code, status)
				}
			}
		} else {
			fmt.Fprintf(os.Stderr, "scheduler: waiting for container %s (list error): %v\n", code, err)
		}
		if time.Now().After(deadline) {
			return platform.StartedInstance{}, fmt.Errorf("%w: container for %s not ready", platform.ErrResourceUnavailable, code)
		}
		if !s.sleepCtx(ctx, 2*time.Second) {
			return platform.StartedInstance{}, ctx.Err()
		}
	}
}

func (s *Scheduler) handleStartFailure(code string, round int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if errors.Is(err, platform.ErrTaskEnded) || errors.Is(err, platform.ErrTaskNotFound) {
		fmt.Fprintf(os.Stderr, "scheduler: platform task state error while starting %s (will retry): %v\n", code, err)
	}
	it, ok := s.items[code]
	if !ok {
		return
	}
	if errors.Is(err, platform.ErrNotFound) {
		it.State = StateAbandoned
		s.persistLocked(it, "abandoned")
		return
	}
	// Environment transient error: do not burn a round; requeue with short backoff.
	if it.Rounds > 0 {
		it.Rounds--
	}
	if round <= 1 {
		it.State = StateQueuedUnexplored
	} else {
		it.State = StateSuspended
	}
	it.NextRetryAfter = s.nowFn().Add(s.cfg.RetryBackoffBase * 2)
}

func (s *Scheduler) markSolved(code string, nextEpoch, correct, total int, handoffPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[code]
	if !ok {
		return
	}
	it.State = StateSolved
	it.NextEpoch = nextEpoch
	it.Challenge.CorrectFlagCount = correct
	if total > 0 {
		it.Challenge.FlagCount = total
	}
	it.Challenge.IsCompleted = true
	if handoffPath != "" {
		it.LastHandoffPath = handoffPath
	}
	s.persistLocked(it, "solved")
}

func (s *Scheduler) markSuspended(code string, nextEpoch int, out native.RunOutcome, _ error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[code]
	if !ok {
		return
	}
	it.NextEpoch = nextEpoch
	if out.LastHandoffPath != "" {
		it.LastHandoffPath = out.LastHandoffPath
	}
	if out.CorrectFlags > it.Challenge.CorrectFlagCount {
		gained := out.CorrectFlags - it.Challenge.CorrectFlagCount
		it.Challenge.CorrectFlagCount = out.CorrectFlags
		it.HasProgress = true
		it.ProgressScore += gained * 5
	}
	if out.TotalFlags > 0 {
		it.Challenge.FlagCount = out.TotalFlags
	}
	if out.HasProgress {
		it.HasProgress = true
		it.ProgressScore++
	}
	if out.StopReason != "" {
		it.LastStopReason = out.StopReason
	}
	if it.Rounds >= s.cfg.MaxRoundsPerChallenge {
		it.State = StateAbandoned
		s.persistLocked(it, "abandoned")
		return
	}
	it.State = StateSuspended
	it.SuspendedAt = s.nowFn()
	s.persistLocked(it, "suspended")
}

func betterUnexplored(a, b *challengeItem) bool {
	aPartial := a.Challenge.CorrectFlagCount > 0 && !a.Challenge.IsCompleted
	bPartial := b.Challenge.CorrectFlagCount > 0 && !b.Challenge.IsCompleted
	if aPartial != bPartial {
		return aPartial
	}
	aRank := difficultyRank(a.Challenge.Difficulty)
	bRank := difficultyRank(b.Challenge.Difficulty)
	if aRank != bRank {
		return aRank < bRank
	}
	return a.OrderIndex < b.OrderIndex
}

func difficultyRank(diff string) int {
	switch strings.ToLower(strings.TrimSpace(diff)) {
	case "easy":
		return 0
	case "hard":
		return 2
	default:
		return 1
	}
}

func (s *Scheduler) persistLocked(it *challengeItem, status string) {
	if s.stateStore == nil {
		return
	}
	_ = s.stateStore.UpdateChallenge(memory.ChallengeCheckpoint{
		UniqueCode:       it.Challenge.UniqueCode,
		Status:           status,
		Rounds:           it.Rounds,
		Epoch:            it.NextEpoch,
		CorrectFlagCount: it.Challenge.CorrectFlagCount,
		TotalFlagCount:   it.Challenge.FlagCount,
		LastHandoffPath:  it.LastHandoffPath,
	})
}

func (s *Scheduler) updateRuntimeCounts() {
	if s.rt == nil {
		return
	}
	s.mu.Lock()
	solved := 0
	total := len(s.items)
	for _, it := range s.items {
		if it.State == StateSolved {
			solved++
		}
	}
	s.mu.Unlock()
	s.rt.SetChallengeCounts(solved, total)
}

// maybeFetchHint fetches an optional platform hint on deep rounds when a
// challenge has stalled or made no progress, persisting it to the ledger so
// subsequent epochs preserve it without mutating the L0 system prompt.
func (s *Scheduler) maybeFetchHint(ctx context.Context, code string, ledger *memory.Ledger, item *challengeItem, isDeep bool) {
	if !s.cfg.EnableHints || !isDeep || item == nil || item.HintFetched || item.Challenge.IsCompleted {
		return
	}
	shouldFetch := item.Rounds >= 3 || item.LastStopReason == "stalled" || (item.Rounds >= 2 && !item.HasProgress)
	if !shouldFetch {
		return
	}
	hs, ok := s.source.(platform.HintSource)
	if !ok {
		return
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	hint, err := hs.GetHint(hctx, code)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) || errors.Is(err, platform.ErrTaskEnded) {
			s.mu.Lock()
			if it, exists := s.items[code]; exists {
				it.HintFetched = true
			}
			s.mu.Unlock()
			item.HintFetched = true
		}
		fmt.Fprintf(os.Stderr, "scheduler: challenge=%s hint fetch skipped: %v\n", code, err)
		return
	}
	s.mu.Lock()
	if it, exists := s.items[code]; exists {
		it.HintFetched = true
		if hint != "" && !containsString(it.Challenge.Hints, hint) {
			it.Challenge.Hints = append(it.Challenge.Hints, hint)
		}
	}
	s.mu.Unlock()
	item.HintFetched = true
	if hint == "" {
		return
	}
	if !containsString(item.Challenge.Hints, hint) {
		item.Challenge.Hints = append(item.Challenge.Hints, hint)
	}
	if ledger != nil {
		_, _ = ledger.AppendFact(memory.FactNode{
			Epoch:       item.NextEpoch,
			Step:        0,
			Kind:        memory.NodeFact,
			Content:     "PLATFORM HINT: " + hint,
			EvidenceRef: "platform:hint",
		})
	}
	fmt.Fprintf(os.Stderr, "scheduler: challenge=%s fetched platform hint (%d chars)\n", code, len(hint))
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

// EffectiveMaxSlots returns the current adaptive slot cap (for diagnostics and tests).
func (s *Scheduler) EffectiveMaxSlots() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.effectiveMaxSlots
}

// States returns a snapshot of current challenge states (for diagnostics and tests).
func (s *Scheduler) States() map[string]ChallengeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]ChallengeState, len(s.items))
	for k, v := range s.items {
		out[k] = v.State
	}
	return out
}
