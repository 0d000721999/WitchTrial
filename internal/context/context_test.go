package context

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
)

func TestFrozenPrefixAndDrift(t *testing.T) {
	g := core.NewAppendOnlyGuard(false)
	p, err := NewFrozenPrefix(g, "", []byte(`[{"name":"exec_shell"}]`))
	if err != nil {
		t.Fatalf("NewFrozenPrefix: %v", err)
	}
	if err := p.Verify(g); err != nil {
		t.Fatalf("Verify valid prefix: %v", err)
	}
	if _, err := NewFrozenPrefix(g, "mutated", []byte(`[{"name":"exec_shell"}]`)); !errors.Is(err, core.ErrPrefixDrift) {
		t.Fatalf("expected ErrPrefixDrift, got %v", err)
	}
}

func TestFormatWriteTimeOutput(t *testing.T) {
	ws := t.TempDir()
	l, err := memory.OpenLedger(ws, "c-budget")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	cfg := DefaultBudgetConfig()

	// Small output passes through untouched
	small, err := FormatWriteTimeOutput(cfg, l, 1, 1, 0, []byte("line1\nline2\n"))
	if err != nil || small.Truncated {
		t.Fatalf("small output unexpected: %+v err=%v", small, err)
	}
	if !strings.Contains(small.Text, "[exit_code=0]") || !strings.Contains(small.Text, "line2") {
		t.Fatalf("small output text: %q", small.Text)
	}

	// Large line-count output gets saved to artifact and head/tail budgeted
	var sb strings.Builder
	for i := 1; i <= 150; i++ {
		fmt.Fprintf(&sb, "row-%03d\n", i)
	}
	big, err := FormatWriteTimeOutput(cfg, l, 1, 2, 0, []byte(sb.String()))
	if err != nil || !big.Truncated || big.ArtifactPath != "artifacts/cmd_1_2.log" {
		t.Fatalf("big output unexpected: %+v err=%v", big, err)
	}
	if !strings.Contains(big.Text, "row-001") || !strings.Contains(big.Text, "row-150") || !strings.Contains(big.Text, "OMITTED 90 LINES") {
		t.Fatalf("unexpected truncated output:\n%s", big.Text)
	}
	rawSaved, err := os.ReadFile(filepath.Join(l.RootDir(), "artifacts", "cmd_1_2.log"))
	if err != nil || len(rawSaved) != sb.Len() {
		t.Fatalf("saved artifact mismatch: len=%d want=%d err=%v", len(rawSaved), sb.Len(), err)
	}
}

func TestSlidingBreakpointTracker(t *testing.T) {
	tr := NewSlidingBreakpointTracker(2, 2048)
	// First turn sets BP#2 immediately
	idx, prev, moved := tr.OnTurn(1, 500)
	if !moved || idx != 1 || prev != -1 {
		t.Fatalf("turn 1: idx=%d prev=%d moved=%v", idx, prev, moved)
	}
	// Turn 2 with <2048 tokens should not move
	idx, prev, moved = tr.OnTurn(3, 500)
	if moved || idx != 1 {
		t.Fatalf("turn 2 should not move: idx=%d prev=%d moved=%v", idx, prev, moved)
	}
	// Turn 3 hits turnInterval=2 -> moves
	idx, prev, moved = tr.OnTurn(5, 500)
	if !moved || idx != 5 || prev != 1 {
		t.Fatalf("turn 3 should move: idx=%d prev=%d moved=%v", idx, prev, moved)
	}
	// Next turn with >=2048 token delta moves immediately
	idx, prev, moved = tr.OnTurn(7, 2500)
	if !moved || idx != 7 || prev != 5 {
		t.Fatalf("token delta should move: idx=%d prev=%d moved=%v", idx, prev, moved)
	}
}

func TestRotationAndBootstrap(t *testing.T) {
	rc := DefaultRotationConfig()
	if rc.TokenThreshold() != 130000 {
		t.Fatalf("expected threshold 130000, got %d", rc.TokenThreshold())
	}
	if rot, reason := rc.ShouldRotate(130000, 10); !rot || reason != "token_threshold" {
		t.Fatalf("expected token_threshold rotation, got %v %q", rot, reason)
	}
	if rot, reason := rc.ShouldRotate(10000, 40); !rot || reason != "step_limit" {
		t.Fatalf("expected step_limit rotation, got %v %q", rot, reason)
	}

	ws := t.TempDir()
	l, err := memory.OpenLedger(ws, "c-rot")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	_, _ = l.SaveArtifact(1, 5, []byte("trace"))
	_, _ = l.AppendFact(memory.FactNode{Epoch: 1, Step: 1, Kind: memory.NodeFact, Content: "offset=0x401234", EvidenceRef: "episodes.log:L1"})
	_, _ = l.SaveHandoff(1, "1. Verified Facts: offset=0x401234")

	msg, err := BuildBootstrapMessage("Challenge: pwn-01", l, 15)
	if err != nil {
		t.Fatalf("BuildBootstrapMessage: %v", err)
	}
	for _, want := range []string{"Challenge: pwn-01", "HANDOFF_latest.md", "offset=0x401234", "artifacts/cmd_1_5.log"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("bootstrap missing %q:\n%s", want, msg)
		}
	}
}
