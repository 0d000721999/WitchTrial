//go:build !windows

package native

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalShellExecutorPreservesInjectedPATH(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "witchtrial-path-probe")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho path-probe-ok\n"), 0o755); err != nil {
		t.Fatalf("write probe script: %v", err)
	}
	basePath := os.Getenv("PATH")
	t.Setenv("PATH", "/usr/bin:/bin")
	exec := &LocalShellExecutor{ExtraEnv: []string{"PATH=" + dir + ":" + basePath}}
	res, err := exec.Exec(context.Background(), dir, "witchtrial-path-probe", 5*time.Second)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Output), "path-probe-ok") {
		t.Fatalf("injected PATH was not preserved: exit=%d output=%q", res.ExitCode, res.Output)
	}
}
