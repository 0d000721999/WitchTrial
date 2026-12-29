package memory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLedgerThreeLayersAndReopen(t *testing.T) {
	ws := t.TempDir()
	l, err := OpenLedger(ws, "web-01")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	artRel, err := l.SaveArtifact(1, 3, []byte("raw output payload"))
	if err != nil {
		t.Fatalf("SaveArtifact: %v", err)
	}
	if artRel != "artifacts/cmd_1_3.log" {
		t.Fatalf("unexpected artifact rel path %q", artRel)
	}

	ep1, err := l.AppendEpisode(EpisodeEntry{Epoch: 1, Step: 1, Command: "ls", ExitCode: 0, Summary: "ok"})
	if err != nil || ep1.LineNo != 1 {
		t.Fatalf("AppendEpisode 1: %+v err=%v", ep1, err)
	}
	ep2, err := l.AppendEpisode(EpisodeEntry{Epoch: 1, Step: 3, Command: "cat big", ExitCode: 0, ArtifactPath: artRel, Summary: "big"})
	if err != nil || ep2.LineNo != 2 {
		t.Fatalf("AppendEpisode 2: %+v err=%v", ep2, err)
	}

	f1, err := l.AppendFact(FactNode{Epoch: 1, Step: 1, Kind: NodeFact, Content: "port is 8080", EvidenceRef: "episodes.log:L1"})
	if err != nil || f1.ID != "F-0001" {
		t.Fatalf("AppendFact 1: %+v err=%v", f1, err)
	}
	f2, err := l.AppendFact(FactNode{Epoch: 1, Step: 2, Kind: NodeFact, Content: "port is actually 8443", EvidenceRef: "episodes.log:L2", Supersedes: f1.ID})
	if err != nil || f2.ID != "F-0002" {
		t.Fatalf("AppendFact 2: %+v err=%v", f2, err)
	}
	f3, err := l.AppendFact(FactNode{Epoch: 1, Step: 3, Kind: NodeDeadEnd, Content: "sqli on /login failed", EvidenceRef: artRel})
	if err != nil || f3.ID != "F-0003" {
		t.Fatalf("AppendFact 3: %+v err=%v", f3, err)
	}

	active, err := l.ActiveFacts(15)
	if err != nil {
		t.Fatalf("ActiveFacts: %v", err)
	}
	if len(active) != 2 || active[0].ID != "F-0002" || active[1].ID != "F-0003" {
		t.Fatalf("unexpected active facts after supersedes: %+v", active)
	}

	arch1, err := l.SaveHandoff(1, "# Handoff 1")
	if err != nil || arch1 != "handoff/HANDOFF_r1.md" {
		t.Fatalf("SaveHandoff 1: %q err=%v", arch1, err)
	}
	if _, err := l.SaveHandoff(2, "# Handoff 2"); err != nil {
		t.Fatalf("SaveHandoff 2: %v", err)
	}
	latest, err := l.LatestHandoff()
	if err != nil || latest != "# Handoff 2" {
		t.Fatalf("LatestHandoff = %q err=%v", latest, err)
	}
	// Verify archive 1 remained immutable
	b1, err := os.ReadFile(filepath.Join(l.RootDir(), "handoff", "HANDOFF_r1.md"))
	if err != nil || string(b1) != "# Handoff 1" {
		t.Fatalf("archive 1 mutated or missing: %q err=%v", string(b1), err)
	}

	// Reopen simulates crash recovery: counters must continue monotonically
	l2, err := OpenLedger(ws, "web-01")
	if err != nil {
		t.Fatalf("reopen OpenLedger: %v", err)
	}
	ep3, err := l2.AppendEpisode(EpisodeEntry{Epoch: 2, Step: 1, Command: "id", ExitCode: 0, Summary: "uid=0"})
	if err != nil || ep3.LineNo != 3 {
		t.Fatalf("post-reopen episode line = %d err=%v", ep3.LineNo, err)
	}
	f4, err := l2.AppendFact(FactNode{Epoch: 2, Step: 1, Kind: NodeIntent, Content: "check /admin", EvidenceRef: "episodes.log:L3"})
	if err != nil || f4.ID != "F-0004" {
		t.Fatalf("post-reopen fact id = %q err=%v", f4.ID, err)
	}
}

func TestStateStorePersistence(t *testing.T) {
	ws := t.TempDir()
	ss, err := OpenStateStore(ws, "run-1")
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	if err := ss.UpdateChallenge(ChallengeCheckpoint{UniqueCode: "c1", Status: "solved", Rounds: 1, Epoch: 2, CorrectFlagCount: 1, TotalFlagCount: 1}); err != nil {
		t.Fatalf("UpdateChallenge: %v", err)
	}
	if err := ss.UpdateTokens(1000, 960, 120); err != nil {
		t.Fatalf("UpdateTokens: %v", err)
	}

	ss2, err := OpenStateStore(ws, "run-ignored")
	if err != nil {
		t.Fatalf("reopen StateStore: %v", err)
	}
	if !ss2.IsSolved("c1") {
		t.Fatal("expected c1 to remain solved after reload")
	}
	snap := ss2.Snapshot()
	if snap.RunID != "run-1" || snap.TotalInputTokens != 1000 || snap.CachedInputTokens != 960 {
		t.Fatalf("unexpected reloaded snapshot: %+v", snap)
	}
}
