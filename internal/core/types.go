package core

import (
	"context"
	"time"
)

// Plugin defines the Cordis-style plugin lifecycle contract.
// Plugins are mounted in registration order and unmounted strictly in reverse order.
type Plugin interface {
	Name() string
	Mount(ctx context.Context, rt *Runtime) error
	Ready() <-chan struct{}
	Unmount(ctx context.Context) error
}

// EventType identifies core runtime events for telemetry and auditing.
type EventType string

const (
	EventChallengeStarted EventType = "challenge.started"
	EventChallengeClosed  EventType = "challenge.closed"
	EventStepCompleted    EventType = "worker.step_completed"
	EventEpochRotated     EventType = "context.epoch_rotated"
	EventResultSubmitted  EventType = "platform.result_submitted"
	EventHelperSpawned    EventType = "scheduler.helper_spawned"
	EventHelperFinished   EventType = "scheduler.helper_finished"
	EventMCPStateChanged  EventType = "hotplug.mcp_state_changed"
	EventBudgetWarning    EventType = "core.budget_warning"
	EventWildcard         EventType = "*"
)

type Event struct {
	ID          string         `json:"id"`
	Type        EventType      `json:"type"`
	ChallengeID string         `json:"challenge_id,omitempty"`
	Timestamp   time.Time      `json:"timestamp"`
	Payload     map[string]any `json:"payload,omitempty"`
}

// EventBus provides thread-safe event publish/subscribe.
type EventBus interface {
	Publish(ctx context.Context, ev Event)
	Subscribe(evType EventType, handler func(context.Context, Event)) (unsubscribe func())
}

// StateSnapshot is an immutable value-copy view of global runtime metrics.
type StateSnapshot struct {
	RunID             string
	StartedAt         time.Time
	DeadlineAt        time.Time
	MaxTokenBudget    int64
	TotalInputTokens  int64
	CachedInputTokens int64
	TotalOutputTokens int64
	BudgetRemaining   float64 // 0.0 ~ 1.0
	ActiveSlots       int
	MaxSlots          int
	SolvedCount       int
	TotalChallenges   int
}

func (s StateSnapshot) CacheHitRatio() float64 {
	if s.TotalInputTokens == 0 {
		return 0
	}
	return float64(s.CachedInputTokens) / float64(s.TotalInputTokens)
}

func (s StateSnapshot) RemainingDeadline(now time.Time) time.Duration {
	if s.DeadlineAt.IsZero() {
		return 0
	}
	rem := s.DeadlineAt.Sub(now)
	if rem < 0 {
		return 0
	}
	return rem
}
