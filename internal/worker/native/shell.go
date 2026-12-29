package native

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type ShellResult struct {
	Output     []byte
	ExitCode   int
	DurationMs int64
	TimedOut   bool
}

type ShellExecutor interface {
	Exec(ctx context.Context, workDir string, command string, timeout time.Duration) (ShellResult, error)
}

// LocalShellExecutor executes commands in a controlled working directory with
// process-group timeout termination to prevent orphan child processes.
type LocalShellExecutor struct {
	ExtraEnv  []string
	ShellPath string
}

func (e *LocalShellExecutor) shellCommand(command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		if bashPath := e.windowsBashPath(); bashPath != "" {
			return exec.Command(bashPath, "-c", command)
		}
		return exec.Command("cmd", "/C", command)
	}
	// Use a non-login shell so injected PATH entries (e.g. /opt/venv/bin) are
	// preserved instead of being reset by /etc/profile.
	return exec.Command("bash", "-c", command)
}

func (e *LocalShellExecutor) windowsBashPath() string {
	if e.ShellPath != "" {
		return e.ShellPath
	}
	if p := os.Getenv("WITCHTRIAL_SHELL_BIN"); p != "" {
		return p
	}
	for _, candidate := range []string{
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
		`D:\git\Git\bin\bash.exe`,
		`D:\git\Git\usr\bin\bash.exe`,
	} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func (e *LocalShellExecutor) Exec(ctx context.Context, workDir string, command string, timeout time.Duration) (ShellResult, error) {
	if strings.TrimSpace(command) == "" {
		return ShellResult{ExitCode: 2, Output: []byte("empty command")}, nil
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := e.shellCommand(command)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(e.ExtraEnv) > 0 {
		cmd.Env = append(cmd.Environ(), e.ExtraEnv...)
	}
	configureProcessGroup(cmd)

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return ShellResult{
			Output:     []byte(fmt.Sprintf("failed to start command: %v", err)),
			ExitCode:   127,
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-cmdCtx.Done():
		timedOut = errors.Is(cmdCtx.Err(), context.DeadlineExceeded)
		killProcessGroup(cmd)
		select {
		case waitErr = <-done:
		case <-time.After(2 * time.Second):
			// A detached grandchild may still hold inherited stdio handles; do not
			// let cmd.Wait block the scheduler slot indefinitely.
			waitErr = nil
		}
	}

	durMs := time.Since(start).Milliseconds()
	exitCode := 0
	if timedOut {
		exitCode = 124
		outBuf.WriteString(fmt.Sprintf("\n[command timed out after %s and process group was killed]", timeout))
		outBuf.WriteString("\n[TIMEOUT HINT] For a command that legitimately needs longer (scan, fuzzer, solver, build), retry with timeout_sec up to 300, or launch it in the background: nohup <cmd> > artifacts/<name>.log 2>&1 </dev/null & then poll the log.")
	} else if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
			outBuf.WriteString(fmt.Sprintf("\n[command error: %v]", waitErr))
		}
	}
	if !timedOut {
		outBuf.WriteString(shellFailureHints(exitCode, outBuf.Bytes()))
	}

	return ShellResult{
		Output:     outBuf.Bytes(),
		ExitCode:   exitCode,
		DurationMs: durMs,
		TimedOut:   timedOut,
	}, nil
}

// inferCommandTimeoutSec respects an explicit shell `timeout N` wrapper when the
// model did not set timeout_sec on exec_shell, avoiding premature 60s kills.
func inferCommandTimeoutSec(command string, defaultSec, maxSec int) int {
	if defaultSec <= 0 {
		defaultSec = 60
	}
	if maxSec < defaultSec {
		maxSec = defaultSec
	}
	fields := strings.Fields(command)
	i := 0
	for i < len(fields) && strings.Contains(fields[i], "=") && !strings.HasPrefix(fields[i], "-") {
		i++
	}
	if i >= len(fields) {
		return defaultSec
	}
	if base := strings.ToLower(strings.Trim(fields[i], `"'`)); base != "timeout" && base != "gtimeout" {
		return defaultSec
	}
	i++
	for i < len(fields) && strings.HasPrefix(fields[i], "-") {
		opt := fields[i]
		if opt == "-k" || opt == "-s" || opt == "--kill-after" || opt == "--signal" {
			i += 2
			continue
		}
		i++
	}
	if i >= len(fields) {
		return defaultSec
	}
	secs, ok := parseShellDurationSeconds(fields[i])
	if !ok || secs <= defaultSec {
		return defaultSec
	}
	if secs+5 <= maxSec {
		return secs + 5
	}
	return maxSec
}

func parseShellDurationSeconds(raw string) (int, bool) {
	if raw == "" {
		return 0, false
	}
	unit := 1
	last := raw[len(raw)-1]
	switch last {
	case 's', 'S':
		raw = raw[:len(raw)-1]
	case 'm', 'M':
		unit = 60
		raw = raw[:len(raw)-1]
	case 'h', 'H':
		unit = 3600
		raw = raw[:len(raw)-1]
	case 'd', 'D':
		unit = 86400
		raw = raw[:len(raw)-1]
	}
	if raw == "" {
		return 0, false
	}
	val := 0
	for idx := range len(raw) {
		c := raw[idx]
		if c < '0' || c > '9' {
			return 0, false
		}
		val = val*10 + int(c-'0')
		if val > 1_000_000 {
			return 0, false
		}
	}
	return val * unit, true
}

func shellFailureHints(exitCode int, output []byte) string {
	if exitCode == 0 {
		return ""
	}
	text := string(output)
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "exec format error"):
		return "\n[HINT] Exec format error means binary architecture/OS mismatch. On Windows/MSYS run Linux ELF files via `wsl -e ./binary [args]`; on Linux check `file`/`readelf -h` and use qemu-user (e.g. `qemu-aarch64 -L /usr/aarch64-linux-gnu ./binary`) or gdb-multiarch."
	case exitCode == 127 && strings.Contains(lower, "command not found"):
		if runtime.GOOS == "windows" {
			return "\n[HINT] Command not found on Windows/MSYS. Linux analysis tools may exist in WSL; try `wsl -e <tool> ...` (for example `wsl -e objdump -d ./binary`)."
		}
		return "\n[HINT] Command not found. Check the Runtime Environment note in the bootstrap message; load an appropriate skill with skillctl or use Python tooling (pwntools/capstone/pyelftools/z3/angr) instead of assuming a CLI is installed."
	}
	return ""
}
