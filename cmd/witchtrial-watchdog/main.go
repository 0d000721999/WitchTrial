package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	version          = "witchtrial-watchdog v2.6.0"
	exitCodeQuotaKey = 75
	exitCodeConfig   = 78
)

var restartBackoffs = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
}

type keyEntry struct {
	value        string
	cooldownTill time.Time
}

type keyPool struct {
	envName  string
	cooldown time.Duration
	entries  []keyEntry
	idx      int
}

func newKeyPool(envName string, rawCSV string, cooldown time.Duration) *keyPool {
	if cooldown <= 0 {
		cooldown = 300 * time.Second
	}
	p := &keyPool{envName: envName, cooldown: cooldown}
	for _, part := range strings.Split(rawCSV, ",") {
		k := strings.TrimSpace(part)
		if k != "" {
			p.entries = append(p.entries, keyEntry{value: k})
		}
	}
	return p
}

func (p *keyPool) empty() bool {
	return len(p.entries) == 0
}

// current returns a healthy key if available, or the soonest-to-recover key and wait duration.
func (p *keyPool) current(now time.Time) (string, time.Duration) {
	if len(p.entries) == 0 {
		return "", 0
	}
	for range len(p.entries) {
		e := p.entries[p.idx]
		if e.cooldownTill.IsZero() || !now.Before(e.cooldownTill) {
			return e.value, 0
		}
		p.idx = (p.idx + 1) % len(p.entries)
	}
	// All keys cooling down; pick the one expiring earliest.
	bestIdx := 0
	bestWait := p.entries[0].cooldownTill.Sub(now)
	for i := 1; i < len(p.entries); i++ {
		w := p.entries[i].cooldownTill.Sub(now)
		if w < bestWait {
			bestWait = w
			bestIdx = i
		}
	}
	p.idx = bestIdx
	if bestWait < 0 {
		bestWait = 0
	}
	return p.entries[bestIdx].value, bestWait
}

func (p *keyPool) markExhausted(now time.Time) {
	if len(p.entries) == 0 {
		return
	}
	p.entries[p.idx].cooldownTill = now.Add(p.cooldown)
	p.idx = (p.idx + 1) % len(p.entries)
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	engineBin := flag.String("engine", defaultEngineBin(), "path to witchtrial-engine binary")
	configPath := flag.String("config", defaultConfigPath(), "path to witchtrial.yaml")
	workspaceDir := flag.String("workspace", envOr("WITCHTRIAL_WORKSPACE_DIR", "./workspace"), "workspace dir for --resume-dir")
	deadlineSec := flag.Int("deadline-sec", envIntOr("WITCHTRIAL_DEADLINE_SEC", 28800), "hard deadline in seconds")
	graceBufferSec := flag.Int("grace-buffer-sec", 90, "soft deadline buffer before sending SIGTERM")
	killGraceSec := flag.Int("kill-grace-sec", 60, "seconds after SIGTERM before SIGKILL")
	keyEnv := flag.String("key-env", envOr("WITCHTRIAL_KEY_ENV", "WITCHTRIAL_LLM_API_KEY"), "env var name for rotated API key")
	keyPoolCSV := flag.String("key-pool", os.Getenv("WITCHTRIAL_API_KEY_POOL"), "comma-separated API keys for rotation")
	keyCooldownSec := flag.Int("key-cooldown-sec", 300, "cooldown seconds after exit(75)")
	experimentTag := flag.String("experiment", "", "optional experiment tag forwarded to engine")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	pool := newKeyPool(*keyEnv, *keyPoolCSV, time.Duration(*keyCooldownSec)*time.Second)
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logOut := os.Stdout
	logf := func(format string, args ...any) {
		fmt.Fprintf(logOut, format+"\n", args...)
	}
	hosted := strings.TrimSpace(os.Getenv("BENCHMARK_BASE_URL")) != "" && strings.TrimSpace(os.Getenv("BENCHMARK_TOKEN")) != ""
	logf("witchtrial-watchdog: version=%s hosted=%t deadline_sec=%d config=%s workspace=%s", version, hosted, *deadlineSec, *configPath, *workspaceDir)

	var softDeadline time.Time
	if *deadlineSec > 0 {
		softSec := *deadlineSec - *graceBufferSec
		if softSec < 1 {
			softSec = 1
		}
		softDeadline = time.Now().Add(time.Duration(softSec) * time.Second)
	}

	consecutiveCrashes := 0
	for {
		if rootCtx.Err() != nil {
			return
		}
		if !softDeadline.IsZero() && time.Now().After(softDeadline) {
			fmt.Fprintln(os.Stderr, "witchtrial-watchdog: soft deadline reached, exiting")
			return
		}

		args := []string{
			"--config", *configPath,
			"--resume-dir", *workspaceDir,
		}
		if *experimentTag != "" {
			args = append(args, "--experiment", *experimentTag)
		}

		cmd := exec.Command(*engineBin, args...)
		cmd.Stdout = logOut
		cmd.Stderr = logOut
		cmd.Env = os.Environ()

		if !pool.empty() {
			key, waitDur := pool.current(time.Now())
			if waitDur > 0 {
				fmt.Fprintf(os.Stderr, "witchtrial-watchdog: all keys cooling down; waiting %s\n", waitDur.Round(time.Second))
				if !sleepCtx(rootCtx, waitDur) {
					return
				}
			}
			cmd.Env = setEnv(cmd.Env, pool.envName, key)
		}

		if err := cmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "witchtrial-watchdog: start engine failed: %v\n", err)
			backoff := backoffFor(consecutiveCrashes)
			consecutiveCrashes++
			if !sleepCtx(rootCtx, backoff) {
				return
			}
			continue
		}

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

		var deadlineTimer <-chan time.Time
		if !softDeadline.IsZero() {
			rem := time.Until(softDeadline)
			if rem < 0 {
				rem = 0
			}
			t := time.NewTimer(rem)
			defer t.Stop()
			deadlineTimer = t.C
		}

		select {
		case err := <-waitCh:
			if err == nil {
				logf("witchtrial-watchdog: engine exited cleanly (code 0)")
				return
			}
			code := exitCodeOf(err)
			if code == exitCodeConfig {
				if hosted {
					logf("witchtrial-watchdog: engine reported a configuration error (exit=78); keeping hosted sandbox alive and retrying in 60s")
					if !sleepCtx(rootCtx, hostedRetryWait(softDeadline, 60*time.Second)) {
						return
					}
					continue
				}
				logf("witchtrial-watchdog: engine reported a fatal configuration error (exit=78); not restarting")
				os.Exit(exitCodeConfig)
			}
			if code == exitCodeQuotaKey {
				if pool.empty() {
					if hosted {
						logf("witchtrial-watchdog: engine reported model API quota/auth (exit=75); keeping hosted sandbox alive and retrying in 60s")
						if !sleepCtx(rootCtx, hostedRetryWait(softDeadline, 60*time.Second)) {
							return
						}
						continue
					}
					logf("witchtrial-watchdog: engine exhausted the model API quota/auth (exit=75) and no key pool is configured; exiting")
					os.Exit(exitCodeQuotaKey)
				}
				logf("witchtrial-watchdog: engine exited with 75 (quota/auth); rotating API key")
				pool.markExhausted(time.Now())
				consecutiveCrashes = 0
				continue
			}
			backoff := backoffFor(consecutiveCrashes)
			consecutiveCrashes++
			logf("witchtrial-watchdog: engine crashed (exit=%d); restarting in %s", code, backoff)
			if !sleepCtx(rootCtx, backoff) {
				return
			}
		case <-deadlineTimer:
			fmt.Fprintln(os.Stderr, "witchtrial-watchdog: soft deadline reached; sending SIGTERM to engine")
			terminateChild(cmd, waitCh, time.Duration(*killGraceSec)*time.Second)
			return
		case <-rootCtx.Done():
			fmt.Fprintln(os.Stderr, "witchtrial-watchdog: received shutdown signal; forwarding to engine")
			terminateChild(cmd, waitCh, time.Duration(*killGraceSec)*time.Second)
			return
		}
	}
}

func hostedRetryWait(softDeadline time.Time, retry time.Duration) time.Duration {
	if softDeadline.IsZero() {
		return retry
	}
	rem := time.Until(softDeadline)
	if rem < retry {
		retry = rem
	}
	if retry < 0 {
		return 0
	}
	return retry
}

func terminateChild(cmd *exec.Cmd, waitCh <-chan error, grace time.Duration) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-waitCh:
	case <-time.After(grace):
		fmt.Fprintln(os.Stderr, "witchtrial-watchdog: engine did not exit within grace period; sending SIGKILL")
		_ = cmd.Process.Kill()
		<-waitCh
	}
}

func backoffFor(attempt int) time.Duration {
	if attempt < 0 {
		return restartBackoffs[0]
	}
	if attempt >= len(restartBackoffs) {
		return restartBackoffs[len(restartBackoffs)-1]
	}
	return restartBackoffs[attempt]
}

func exitCodeOf(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func setEnv(env []string, key, val string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + val
			return env
		}
	}
	return append(env, prefix+val)
}

func defaultConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_CONFIG")); v != "" {
		return v
	}
	for _, candidate := range []string{"./configs/witchtrial.yaml", "/etc/witchtrial/witchtrial.yaml"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return "/etc/witchtrial/witchtrial.yaml"
}

func defaultEngineBin() string {
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "witchtrial-engine")
		if st, err := os.Stat(sibling); err == nil && !st.IsDir() {
			return sibling
		}
	}
	if st, err := os.Stat("/usr/local/bin/witchtrial-engine"); err == nil && !st.IsDir() {
		return "/usr/local/bin/witchtrial-engine"
	}
	return "witchtrial-engine"
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func envIntOr(k string, fallback int) int {
	v := os.Getenv(k)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
