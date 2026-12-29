package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"witchtrial-go/internal/core"
)

type ChallengeMetrics struct {
	ChallengeID        string `json:"challenge_id"`
	Steps              int    `json:"steps"`
	EpochRotations     int    `json:"epoch_rotations"`
	HelperSpawns       int    `json:"helper_spawns"`
	InputTokens        int64  `json:"input_tokens"`
	CachedInputTokens  int64  `json:"cached_input_tokens"`
	CacheCreationToken int64  `json:"cache_creation_tokens"`
	OutputTokens       int64  `json:"output_tokens"`
	Submissions        int    `json:"submissions"`
	AwardedFlags       int    `json:"awarded_flags"`
	Solved             bool   `json:"solved"`
}

func (m ChallengeMetrics) CacheHitRatio() float64 {
	if m.InputTokens == 0 {
		return 0
	}
	return float64(m.CachedInputTokens) / float64(m.InputTokens)
}

type RunSummary struct {
	RunID             string                      `json:"run_id"`
	ExperimentTag     string                      `json:"experiment_tag,omitempty"`
	StartedAt         time.Time                   `json:"started_at"`
	FinishedAt        time.Time                   `json:"finished_at"`
	TotalSteps        int                         `json:"total_steps"`
	TotalRotations    int                         `json:"total_rotations"`
	TotalHelpers      int                         `json:"total_helpers"`
	TotalInputTokens  int64                       `json:"total_input_tokens"`
	CachedInputTokens int64                       `json:"cached_input_tokens"`
	TotalOutputTokens int64                       `json:"total_output_tokens"`
	CacheHitRatio     float64                     `json:"cache_hit_ratio"`
	SolvedCount       int                         `json:"solved_count"`
	TotalChallenges   int                         `json:"total_challenges"`
	Challenges        map[string]ChallengeMetrics `json:"challenges"`
}

// Plugin subscribes to all EventBus events, writes structured JSONL event logs,
// and emits a final ablation summary JSON on Unmount.
type Plugin struct {
	mu            sync.Mutex
	outputDir     string
	experimentTag string
	rt            *core.Runtime
	eventsFile    *os.File
	unsub         func()
	readyCh       chan struct{}

	startedAt      time.Time
	totalSteps     int
	totalRotations int
	totalHelpers   int
	totalInput     int64
	cachedInput    int64
	totalOutput    int64
	byChallenge    map[string]*ChallengeMetrics
}

func NewPlugin(outputDir, experimentTag string) *Plugin {
	ch := make(chan struct{})
	return &Plugin{
		outputDir:     outputDir,
		experimentTag: experimentTag,
		readyCh:       ch,
		byChallenge:   make(map[string]*ChallengeMetrics),
	}
}

func (p *Plugin) Name() string           { return "telemetry" }
func (p *Plugin) Ready() <-chan struct{} { return p.readyCh }

func (p *Plugin) Mount(_ context.Context, rt *core.Runtime) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := os.MkdirAll(p.outputDir, 0o755); err != nil {
		return fmt.Errorf("telemetry: create output dir %q: %w", p.outputDir, err)
	}
	eventsPath := filepath.Join(p.outputDir, "events.jsonl")
	f, err := os.OpenFile(eventsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("telemetry: open events.jsonl: %w", err)
	}
	p.rt = rt
	p.eventsFile = f
	p.startedAt = time.Now().UTC()
	p.unsub = rt.Bus().Subscribe(core.EventWildcard, p.onEvent)
	select {
	case <-p.readyCh:
	default:
		close(p.readyCh)
	}
	return nil
}

func (p *Plugin) Unmount(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.unsub != nil {
		p.unsub()
		p.unsub = nil
	}
	summary := p.buildSummaryLocked()
	summaryBytes, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("telemetry: marshal summary: %w", err)
	}
	summaryPath := filepath.Join(p.outputDir, "summary.json")
	if wErr := os.WriteFile(summaryPath, summaryBytes, 0o644); wErr != nil {
		return fmt.Errorf("telemetry: write summary.json: %w", wErr)
	}
	if p.eventsFile != nil {
		_ = p.eventsFile.Sync()
		err = p.eventsFile.Close()
		p.eventsFile = nil
		return err
	}
	return nil
}

func (p *Plugin) Summary() RunSummary {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buildSummaryLocked()
}

func (p *Plugin) onEvent(_ context.Context, ev core.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.eventsFile != nil {
		if b, err := json.Marshal(ev); err == nil {
			_, _ = p.eventsFile.Write(append(b, '\n'))
		}
	}

	var cm *ChallengeMetrics
	if ev.ChallengeID != "" {
		cm = p.byChallenge[ev.ChallengeID]
		if cm == nil {
			cm = &ChallengeMetrics{ChallengeID: ev.ChallengeID}
			p.byChallenge[ev.ChallengeID] = cm
		}
	}

	switch ev.Type {
	case core.EventStepCompleted:
		p.totalSteps++
		in := toInt64(ev.Payload["input_tokens"])
		cached := toInt64(ev.Payload["cached_tokens"])
		created := toInt64(ev.Payload["cache_creation_tokens"])
		out := toInt64(ev.Payload["output_tokens"])
		p.totalInput += in
		p.cachedInput += cached
		p.totalOutput += out
		if cm != nil {
			cm.Steps++
			cm.InputTokens += in
			cm.CachedInputTokens += cached
			cm.CacheCreationToken += created
			cm.OutputTokens += out
		}
	case core.EventEpochRotated:
		p.totalRotations++
		in := toInt64(ev.Payload["input_tokens"])
		cached := toInt64(ev.Payload["cached_tokens"])
		created := toInt64(ev.Payload["cache_creation_tokens"])
		out := toInt64(ev.Payload["output_tokens"])
		p.totalInput += in
		p.cachedInput += cached
		p.totalOutput += out
		if cm != nil {
			cm.EpochRotations++
			cm.InputTokens += in
			cm.CachedInputTokens += cached
			cm.CacheCreationToken += created
			cm.OutputTokens += out
		}
	case core.EventHelperSpawned:
		p.totalHelpers++
		if cm != nil {
			cm.HelperSpawns++
		}
	case core.EventResultSubmitted:
		if cm != nil {
			cm.Submissions++
			if awarded, _ := ev.Payload["awarded"].(bool); awarded {
				cm.AwardedFlags++
			}
			correct := toInt64(ev.Payload["correct_flag_count"])
			total := toInt64(ev.Payload["total_flag_count"])
			if total > 0 && correct >= total {
				cm.Solved = true
			}
		}
	}
}

func (p *Plugin) buildSummaryLocked() RunSummary {
	runID := ""
	solvedCount := 0
	totalChallenges := len(p.byChallenge)
	if p.rt != nil {
		snap := p.rt.Snapshot()
		runID = snap.RunID
		if snap.TotalChallenges > 0 {
			totalChallenges = snap.TotalChallenges
		}
		if snap.SolvedCount > 0 {
			solvedCount = snap.SolvedCount
		}
	}
	challengesCopy := make(map[string]ChallengeMetrics, len(p.byChallenge))
	derivedSolved := 0
	for k, v := range p.byChallenge {
		challengesCopy[k] = *v
		if v.Solved {
			derivedSolved++
		}
	}
	if solvedCount == 0 {
		solvedCount = derivedSolved
	}
	ratio := 0.0
	if p.totalInput > 0 {
		ratio = float64(p.cachedInput) / float64(p.totalInput)
	}
	return RunSummary{
		RunID:             runID,
		ExperimentTag:     p.experimentTag,
		StartedAt:         p.startedAt,
		FinishedAt:        time.Now().UTC(),
		TotalSteps:        p.totalSteps,
		TotalRotations:    p.totalRotations,
		TotalHelpers:      p.totalHelpers,
		TotalInputTokens:  p.totalInput,
		CachedInputTokens: p.cachedInput,
		TotalOutputTokens: p.totalOutput,
		CacheHitRatio:     ratio,
		SolvedCount:       solvedCount,
		TotalChallenges:   totalChallenges,
		Challenges:        challengesCopy,
	}
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	default:
		return 0
	}
}
