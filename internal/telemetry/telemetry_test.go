package telemetry

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"witchtrial-go/internal/core"
)

func TestTelemetryPluginEventsAndSummary(t *testing.T) {
	outDir := t.TempDir()
	rt := core.NewRuntime(core.RuntimeOptions{RunID: "ablation-e0", MaxTokenBudget: 1_000_000, MaxSlots: 3})
	tp := NewPlugin(outDir, "E0")
	if err := rt.Register(tp); err != nil {
		t.Fatalf("Register: %v", err)
	}
	ctx := context.Background()
	if err := rt.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	rt.Bus().Publish(ctx, core.Event{
		Type:        core.EventStepCompleted,
		ChallengeID: "c1",
		Payload: map[string]any{
			"input_tokens":  int64(10000),
			"cached_tokens": int64(9600),
			"output_tokens": int64(100),
		},
	})
	rt.Bus().Publish(ctx, core.Event{
		Type:        core.EventEpochRotated,
		ChallengeID: "c1",
		Payload: map[string]any{
			"input_tokens":  int64(20000),
			"cached_tokens": int64(19500),
			"output_tokens": int64(150),
		},
	})
	rt.Bus().Publish(ctx, core.Event{
		Type:        core.EventResultSubmitted,
		ChallengeID: "c1",
		Payload: map[string]any{
			"awarded":            true,
			"correct_flag_count": 1,
			"total_flag_count":   1,
		},
	})

	if err := rt.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	b, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatalf("read summary.json: %v", err)
	}
	var sum RunSummary
	if err := json.Unmarshal(b, &sum); err != nil {
		t.Fatalf("unmarshal summary: %v", err)
	}
	if sum.ExperimentTag != "E0" || sum.TotalSteps != 1 || sum.TotalRotations != 1 || sum.SolvedCount != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.TotalInputTokens != 30000 || sum.CachedInputTokens != 29100 || sum.TotalOutputTokens != 250 {
		t.Fatalf("expected step+compaction token totals (30000/29100/250), got %+v", sum)
	}
	if sum.CacheHitRatio < 0.96 {
		t.Fatalf("expected cache hit ratio >= 0.96, got %.4f", sum.CacheHitRatio)
	}
	if _, err := os.Stat(filepath.Join(outDir, "events.jsonl")); err != nil {
		t.Fatalf("events.jsonl missing: %v", err)
	}
}
