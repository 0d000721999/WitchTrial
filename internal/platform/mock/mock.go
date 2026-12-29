package mock

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"witchtrial-go/internal/platform"
)

type FaultConfig struct {
	VPNCheckFail            bool
	TaskEnded               bool
	StartFailures           map[string][]error // code -> ordered errors to inject on StartChallenge
	SubmitFailures          map[string][]error // code -> ordered errors to inject on SubmitResult
	CloseFailures           map[string][]error // code -> ordered errors to inject on CloseChallenge
	DefaultResourceFailures int                // number of initial StartChallenge calls returning ErrResourceUnavailable
}

type ChallengeSpec struct {
	Challenge     platform.Challenge
	ContainerAddr []string
	Flags         []string
}

type mockState struct {
	spec      ChallengeSpec
	submitted map[string]struct{}
	active    bool
}

// Source is a deterministic in-memory ChallengeSource supporting fault injection.
type Source struct {
	mu         sync.Mutex
	maxActive  int
	order      []string
	items      map[string]*mockState
	faults     FaultConfig
	startCalls int
}

func New(maxActive int, specs []ChallengeSpec, faults FaultConfig) *Source {
	if maxActive <= 0 {
		maxActive = 3
	}
	s := &Source{
		maxActive: maxActive,
		order:     make([]string, 0, len(specs)),
		items:     make(map[string]*mockState, len(specs)),
		faults:    faults,
	}
	for _, sp := range specs {
		code := sp.Challenge.UniqueCode
		if code == "" {
			continue
		}
		if sp.Challenge.FlagCount == 0 {
			sp.Challenge.FlagCount = len(sp.Flags)
		}
		s.order = append(s.order, code)
		s.items[code] = &mockState{
			spec:      sp,
			submitted: make(map[string]struct{}),
		}
	}
	return s
}

func (s *Source) Name() string { return "mock" }

func (s *Source) HealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.faults.VPNCheckFail {
		return fmt.Errorf("%w: detail.reason=network_error", platform.ErrVPNCheckFailed)
	}
	return nil
}

func (s *Source) ListChallenges(ctx context.Context) ([]platform.Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.faults.TaskEnded {
		return nil, platform.ErrTaskEnded
	}
	out := make([]platform.Challenge, 0, len(s.order))
	for _, code := range s.order {
		st := s.items[code]
		c := st.spec.Challenge
		c.CorrectFlagCount = len(st.submitted)
		c.FlagCount = len(st.spec.Flags)
		c.IsCompleted = c.FlagCount > 0 && c.CorrectFlagCount >= c.FlagCount
		out = append(out, c)
	}
	return out, nil
}

func (s *Source) StartChallenge(ctx context.Context, code string) (platform.StartedInstance, error) {
	if err := ctx.Err(); err != nil {
		return platform.StartedInstance{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.faults.TaskEnded {
		return platform.StartedInstance{}, platform.ErrTaskEnded
	}
	if err := popFault(s.faults.StartFailures, code); err != nil {
		return platform.StartedInstance{}, err
	}
	s.startCalls++
	if s.faults.DefaultResourceFailures > 0 && s.startCalls <= s.faults.DefaultResourceFailures {
		return platform.StartedInstance{}, platform.ErrResourceUnavailable
	}

	st, ok := s.items[code]
	if !ok {
		return platform.StartedInstance{}, fmt.Errorf("%w: %s", platform.ErrNotFound, code)
	}
	if !st.active {
		activeCount := 0
		for _, item := range s.items {
			if item.active {
				activeCount++
			}
		}
		if activeCount >= s.maxActive {
			return platform.StartedInstance{}, fmt.Errorf("%w: active=%d max=%d", platform.ErrMaxActiveReached, activeCount, s.maxActive)
		}
		st.active = true
	}
	return platform.StartedInstance{
		UniqueCode:    code,
		ContainerAddr: append([]string(nil), st.spec.ContainerAddr...),
		WorkDir:       st.spec.Challenge.WorkDir,
	}, nil
}

func (s *Source) SubmitResult(ctx context.Context, code string, value string) (platform.SubmitOutcome, error) {
	if err := ctx.Err(); err != nil {
		return platform.SubmitOutcome{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.faults.TaskEnded {
		return platform.SubmitOutcome{}, platform.ErrTaskEnded
	}
	if err := popFault(s.faults.SubmitFailures, code); err != nil {
		return platform.SubmitOutcome{}, err
	}

	st, ok := s.items[code]
	if !ok {
		return platform.SubmitOutcome{}, fmt.Errorf("%w: %s", platform.ErrNotFound, code)
	}
	trimmed := strings.TrimSpace(value)
	matched := false
	for _, f := range st.spec.Flags {
		if strings.TrimSpace(f) == trimmed {
			matched = true
			break
		}
	}
	if !matched {
		return platform.SubmitOutcome{
			Correct:          false,
			Awarded:          false,
			Duplicate:        false,
			CorrectFlagCount: len(st.submitted),
			TotalFlagCount:   len(st.spec.Flags),
		}, nil
	}
	if _, dup := st.submitted[trimmed]; dup {
		return platform.SubmitOutcome{
			Correct:          true,
			Awarded:          false,
			Duplicate:        true,
			CorrectFlagCount: len(st.submitted),
			TotalFlagCount:   len(st.spec.Flags),
		}, nil
	}
	st.submitted[trimmed] = struct{}{}
	return platform.SubmitOutcome{
		Correct:          true,
		Awarded:          true,
		Duplicate:        false,
		CorrectFlagCount: len(st.submitted),
		TotalFlagCount:   len(st.spec.Flags),
	}, nil
}

func (s *Source) CloseChallenge(ctx context.Context, code string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := popFault(s.faults.CloseFailures, code); err != nil {
		return err
	}
	st, ok := s.items[code]
	if !ok {
		return fmt.Errorf("%w: %s", platform.ErrNotFound, code)
	}
	st.active = false
	return nil
}

// ActiveCount returns the number of currently open challenges (for test assertions).
func (s *Source) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, item := range s.items {
		if item.active {
			n++
		}
	}
	return n
}

// SetTaskEnded toggles the simulated task-ended state at runtime.
func (s *Source) SetTaskEnded(ended bool) {
	s.mu.Lock()
	s.faults.TaskEnded = ended
	s.mu.Unlock()
}

func popFault(m map[string][]error, code string) error {
	if m == nil {
		return nil
	}
	q := m[code]
	if len(q) == 0 {
		return nil
	}
	err := q[0]
	m[code] = q[1:]
	return err
}
