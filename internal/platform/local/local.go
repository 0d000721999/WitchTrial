package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
	"witchtrial-go/internal/platform"
)

type Manifest struct {
	MaxActive  int             `yaml:"max_active"`
	Challenges []ManifestEntry `yaml:"challenges"`
}

type ManifestEntry struct {
	UniqueCode    string   `yaml:"unique_code"`
	Title         string   `yaml:"title"`
	Category      string   `yaml:"category"`
	Description   string   `yaml:"description"`
	Hints         []string `yaml:"hints"`
	ContainerAddr []string `yaml:"container_addr"`
	WorkDir       string   `yaml:"work_dir"`
	Flags         []string `yaml:"flags"`
}

type challengeState struct {
	entry     ManifestEntry
	submitted map[string]struct{}
	active    bool
}

// Source is a local YAML-backed ChallengeSource for M1-M4 development and ablation.
type Source struct {
	mu        sync.Mutex
	maxActive int
	order     []string
	items     map[string]*challengeState
	baseDir   string
}

func NewFromFile(manifestPath string) (*Source, error) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read local challenge manifest %q: %w", manifestPath, err)
	}
	var m Manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse local challenge manifest %q: %w", manifestPath, err)
	}
	return New(m, filepath.Dir(manifestPath)), nil
}

func New(m Manifest, baseDir string) *Source {
	maxActive := m.MaxActive
	if maxActive <= 0 {
		maxActive = 3
	}
	s := &Source{
		maxActive: maxActive,
		order:     make([]string, 0, len(m.Challenges)),
		items:     make(map[string]*challengeState, len(m.Challenges)),
		baseDir:   baseDir,
	}
	for _, entry := range m.Challenges {
		if entry.UniqueCode == "" {
			continue
		}
		s.order = append(s.order, entry.UniqueCode)
		s.items[entry.UniqueCode] = &challengeState{
			entry:     entry,
			submitted: make(map[string]struct{}),
		}
	}
	return s
}

func (s *Source) Name() string { return "local" }

func (s *Source) HealthCheck(ctx context.Context) error {
	return ctx.Err()
}

func (s *Source) ListChallenges(ctx context.Context) ([]platform.Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]platform.Challenge, 0, len(s.order))
	for _, code := range s.order {
		st := s.items[code]
		flagCount := len(st.entry.Flags)
		correct := len(st.submitted)
		out = append(out, platform.Challenge{
			UniqueCode:       st.entry.UniqueCode,
			Title:            st.entry.Title,
			Category:         st.entry.Category,
			Description:      st.entry.Description,
			FlagCount:        flagCount,
			CorrectFlagCount: correct,
			IsCompleted:      flagCount > 0 && correct >= flagCount,
			Hints:            append([]string(nil), st.entry.Hints...),
			WorkDir:          s.resolveWorkDir(st.entry.WorkDir),
		})
	}
	return out, nil
}

func (s *Source) StartChallenge(ctx context.Context, code string) (platform.StartedInstance, error) {
	if err := ctx.Err(); err != nil {
		return platform.StartedInstance{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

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
		UniqueCode:    st.entry.UniqueCode,
		ContainerAddr: append([]string(nil), st.entry.ContainerAddr...),
		WorkDir:       s.resolveWorkDir(st.entry.WorkDir),
	}, nil
}

func (s *Source) SubmitResult(ctx context.Context, code string, value string) (platform.SubmitOutcome, error) {
	if err := ctx.Err(); err != nil {
		return platform.SubmitOutcome{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.items[code]
	if !ok {
		return platform.SubmitOutcome{}, fmt.Errorf("%w: %s", platform.ErrNotFound, code)
	}
	trimmed := strings.TrimSpace(value)
	matched := false
	for _, f := range st.entry.Flags {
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
			TotalFlagCount:   len(st.entry.Flags),
		}, nil
	}
	if _, dup := st.submitted[trimmed]; dup {
		return platform.SubmitOutcome{
			Correct:          true,
			Awarded:          false,
			Duplicate:        true,
			CorrectFlagCount: len(st.submitted),
			TotalFlagCount:   len(st.entry.Flags),
		}, nil
	}
	st.submitted[trimmed] = struct{}{}
	return platform.SubmitOutcome{
		Correct:          true,
		Awarded:          true,
		Duplicate:        false,
		CorrectFlagCount: len(st.submitted),
		TotalFlagCount:   len(st.entry.Flags),
	}, nil
}

func (s *Source) CloseChallenge(ctx context.Context, code string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.items[code]
	if !ok {
		return fmt.Errorf("%w: %s", platform.ErrNotFound, code)
	}
	st.active = false
	return nil
}

func (s *Source) resolveWorkDir(wd string) string {
	if wd == "" {
		return ""
	}
	if filepath.IsAbs(wd) || s.baseDir == "" {
		return wd
	}
	return filepath.Join(s.baseDir, wd)
}
