package memory

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type ChallengeCheckpoint struct {
	UniqueCode       string    `json:"unique_code"`
	Status           string    `json:"status"` // queued | running | suspended | solved | abandoned
	Rounds           int       `json:"rounds"`
	Epoch            int       `json:"epoch"`
	CorrectFlagCount int       `json:"correct_flag_count"`
	TotalFlagCount   int       `json:"total_flag_count"`
	LastHandoffPath  string    `json:"last_handoff_path,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type RunState struct {
	RunID             string                         `json:"run_id"`
	StartedAt         time.Time                      `json:"started_at"`
	UpdatedAt         time.Time                      `json:"updated_at"`
	TotalInputTokens  int64                          `json:"total_input_tokens"`
	CachedInputTokens int64                          `json:"cached_input_tokens"`
	TotalOutputTokens int64                          `json:"total_output_tokens"`
	Challenges        map[string]ChallengeCheckpoint `json:"challenges"`
}

// StateStore persists engine progress to <workspace>/state.json atomically for crash-resume.
type StateStore struct {
	mu   sync.Mutex
	path string
	cur  RunState
}

func OpenStateStore(workspaceDir, runID string) (*StateStore, error) {
	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		return nil, fmt.Errorf("memory: create workspace %q: %w", workspaceDir, err)
	}
	path := filepath.Join(workspaceDir, "state.json")
	s := &StateStore{
		path: path,
		cur: RunState{
			RunID:      runID,
			StartedAt:  time.Now().UTC(),
			UpdatedAt:  time.Now().UTC(),
			Challenges: make(map[string]ChallengeCheckpoint),
		},
	}
	b, err := os.ReadFile(path)
	if err == nil && len(b) > 0 {
		var loaded RunState
		if uErr := json.Unmarshal(b, &loaded); uErr != nil {
			return nil, fmt.Errorf("memory: parse %s: %w", path, uErr)
		}
		if loaded.Challenges == nil {
			loaded.Challenges = make(map[string]ChallengeCheckpoint)
		}
		s.cur = loaded
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("memory: read %s: %w", path, err)
	}
	return s, nil
}

func (s *StateStore) Snapshot() RunState {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.cur
	cp.Challenges = make(map[string]ChallengeCheckpoint, len(s.cur.Challenges))
	for k, v := range s.cur.Challenges {
		cp.Challenges[k] = v
	}
	return cp
}

func (s *StateStore) UpdateChallenge(cp ChallengeCheckpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp.UpdatedAt = time.Now().UTC()
	s.cur.Challenges[cp.UniqueCode] = cp
	s.cur.UpdatedAt = cp.UpdatedAt
	return s.flushLocked()
}

func (s *StateStore) UpdateTokens(input, cached, output int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cur.TotalInputTokens = input
	s.cur.CachedInputTokens = cached
	s.cur.TotalOutputTokens = output
	s.cur.UpdatedAt = time.Now().UTC()
	return s.flushLocked()
}

func (s *StateStore) IsSolved(code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp, ok := s.cur.Challenges[code]
	return ok && cp.Status == "solved"
}

func (s *StateStore) flushLocked() error {
	b, err := json.MarshalIndent(s.cur, "", "  ")
	if err != nil {
		return fmt.Errorf("memory: marshal state.json: %w", err)
	}
	return writeFileAtomic(s.path, b)
}
