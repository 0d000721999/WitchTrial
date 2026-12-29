package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"witchtrial-go/internal/platform"
)

func TestLocalManifestLifecycle(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "challenges.yaml")
	content := `
max_active: 1
challenges:
  - unique_code: web-01
    title: SQLi Demo
    category: web
    description: Find the flag
    container_addr: ["127.0.0.1:8080"]
    work_dir: "./web01"
    flags: ["flag{alpha}"]
  - unique_code: pwn-01
    title: BoF Demo
    category: pwn
    description: Overflow
    flags: ["flag{beta}"]
`
	if err := os.WriteFile(manifestPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	src, err := NewFromFile(manifestPath)
	if err != nil {
		t.Fatalf("NewFromFile: %v", err)
	}
	ctx := context.Background()
	list, err := src.ListChallenges(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListChallenges: len=%d err=%v", len(list), err)
	}
	inst, err := src.StartChallenge(ctx, "web-01")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	if inst.WorkDir != filepath.Join(dir, "web01") {
		t.Fatalf("unexpected resolved workdir %q", inst.WorkDir)
	}
	if _, err := src.StartChallenge(ctx, "pwn-01"); !errors.Is(err, platform.ErrMaxActiveReached) {
		t.Fatalf("expected ErrMaxActiveReached, got %v", err)
	}
	out, err := src.SubmitResult(ctx, "web-01", "flag{wrong}")
	if err != nil || out.Correct {
		t.Fatalf("expected wrong flag outcome, got %+v err=%v", out, err)
	}
	out, err = src.SubmitResult(ctx, "web-01", "flag{alpha}")
	if err != nil || !out.Correct || !out.Awarded {
		t.Fatalf("expected awarded outcome, got %+v err=%v", out, err)
	}
	if err := src.CloseChallenge(ctx, "web-01"); err != nil {
		t.Fatalf("CloseChallenge: %v", err)
	}
	list, _ = src.ListChallenges(ctx)
	if !list[0].IsCompleted {
		t.Fatal("expected web-01 to be marked completed")
	}
}
