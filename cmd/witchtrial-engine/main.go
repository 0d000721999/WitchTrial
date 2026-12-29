package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"witchtrial-go/internal/config"
	actx "witchtrial-go/internal/context"
	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
	"witchtrial-go/internal/platform"
	"witchtrial-go/internal/platform/local"
	"witchtrial-go/internal/platform/mock"
	"witchtrial-go/internal/platform/tsec"
	"witchtrial-go/internal/scheduler"
	"witchtrial-go/internal/telemetry"
	"witchtrial-go/internal/worker/native"
)

const (
	version          = "witchtrial-engine v2.6.0"
	exitCodeQuotaKey = 75
	exitCodeConfig   = 78
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	cfgPath := flag.String("config", defaultEngineConfigPath(), "path to witchtrial.yaml")
	resumeDir := flag.String("resume-dir", "", "override workspace directory for resume")
	experimentTag := flag.String("experiment", "", "optional ablation experiment tag (e.g. E0/E1/E2/E3)")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		exitConfig("load config: %v", err)
	}
	if *resumeDir != "" {
		cfg.Runtime.WorkspaceDir = *resumeDir
	}
	if err := ensureWritableDir(cfg.Runtime.WorkspaceDir); err != nil {
		alt := filepath.Join(os.TempDir(), "witchtrial-workspace")
		if altErr := ensureWritableDir(alt); altErr != nil {
			exitConfig("workspace %q not writable (%v); fallback %q failed (%v)", cfg.Runtime.WorkspaceDir, err, alt, altErr)
		}
		fmt.Fprintf(os.Stderr, "witchtrial-engine: workspace %q not writable (%v); using %q\n", cfg.Runtime.WorkspaceDir, err, alt)
		cfg.Runtime.WorkspaceDir = alt
	}
	for _, note := range cfg.ApplyHostedGatewayRewrite() {
		fmt.Fprintf(os.Stderr, "witchtrial-engine: hosted gateway rewrite: %s\n", note)
	}
	if err := validateHostedRuntime(cfg); err != nil {
		exitConfig("%v", err)
	}
	fmt.Fprintf(os.Stderr, "witchtrial-engine: version=%s platform=%s workspace=%s deadline=%ds budget=%d fast=%s/%s max_tokens=%d base_url=%s deep=%s/%s max_tokens=%d base_url=%s\n",
		version, cfg.Platform.Mode, cfg.Runtime.WorkspaceDir, cfg.Runtime.DeadlineSec, cfg.Runtime.MaxTokenBudget,
		cfg.Models.FastTier.Protocol, cfg.Models.FastTier.Model, cfg.Models.FastTier.MaxTokens, maskEndpointURL(cfg.Models.FastTier.BaseURL),
		cfg.Models.DeepTier.Protocol, cfg.Models.DeepTier.Model, cfg.Models.DeepTier.MaxTokens, maskEndpointURL(cfg.Models.DeepTier.BaseURL))
	fastKey := cfg.Models.FastTier.ResolveAPIKey()
	deepKey := cfg.Models.DeepTier.ResolveAPIKey()
	fmt.Fprintf(os.Stderr, "witchtrial-engine: platform_base=%s token_present=%t fast_key_present=%t fast_key_len=%d fast_key_ascii=%t deep_key_present=%t\n",
		maskEndpointURL(cfg.Platform.BaseURL), strings.TrimSpace(cfg.Platform.Token) != "",
		fastKey != "", len(fastKey), isPrintableASCII(fastKey), deepKey != "")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	softDeadline := time.Duration(cfg.Runtime.DeadlineSec-cfg.Runtime.GracefulShutdownSec) * time.Second
	if softDeadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, softDeadline)
		defer cancel()
	}

	runID := fmt.Sprintf("witchtrial-%d", time.Now().UTC().Unix())
	rt := core.NewRuntime(core.RuntimeOptions{
		RunID:          runID,
		Deadline:       time.Duration(cfg.Runtime.DeadlineSec) * time.Second,
		MaxTokenBudget: cfg.Runtime.MaxTokenBudget,
		MaxSlots:       cfg.Scheduler.MaxSlots,
	})

	telemetryDir := filepath.Join(cfg.Runtime.WorkspaceDir, "telemetry")
	tp := telemetry.NewPlugin(telemetryDir, *experimentTag)
	if err := rt.Register(tp); err != nil {
		exitConfig("register telemetry: %v", err)
	}
	if err := rt.Start(ctx); err != nil {
		exitConfig("start runtime: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := rt.Stop(shutCtx); err != nil {
			fmt.Fprintf(os.Stderr, "witchtrial-engine: stop runtime: %v\n", err)
		}
	}()

	src, err := buildPlatformSource(cfg)
	if err != nil {
		exitConfig("init platform: %v", err)
	}

	stateStore, err := memory.OpenStateStore(cfg.Runtime.WorkspaceDir, runID)
	if err != nil {
		exitConfig("open state store: %v", err)
	}

	fastProv, err := buildProvider(cfg.Models.FastTier, cfg.Models.FallbackModels)
	if err != nil {
		exitConfig("init fast_tier provider: %v", err)
	}
	deepProv, err := buildProvider(cfg.Models.DeepTier, cfg.Models.FallbackModels)
	if err != nil {
		exitConfig("init deep_tier provider: %v", err)
	}
	if p, ok := fastProv.(*native.OpenAIProvider); ok {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		endpoint, model, pfErr := p.Preflight(pctx)
		cancel()
		if pfErr != nil {
			fmt.Fprintf(os.Stderr, "witchtrial-engine: model preflight warning: %v\n", pfErr)
		} else {
			fmt.Fprintf(os.Stderr, "witchtrial-engine: model preflight OK endpoint=%s model=%s\n", maskEndpointURL(endpoint), model)
		}
	}

	skillsDir := cfg.Hotplug.SkillsDir
	if abs, absErr := filepath.Abs(skillsDir); absErr == nil {
		skillsDir = abs
	}
	skillsIndex := cfg.Hotplug.SkillsIndexPath
	if abs, absErr := filepath.Abs(skillsIndex); absErr == nil {
		skillsIndex = abs
	}
	extraEnv := []string{
		"WITCHTRIAL_SKILLS_DIR=" + skillsDir,
		"WITCHTRIAL_SKILLS_INDEX=" + skillsIndex,
		"WITCHTRIAL_MCP_SOCKET=" + cfg.Hotplug.MCPSocketPath,
	}
	if wlDir := resolveWordlistsDir(); wlDir != "" {
		extraEnv = append(extraEnv, "WITCHTRIAL_WORDLISTS_DIR="+wlDir)
	}
	if cveLib := resolveCveLibDir(); cveLib != "" {
		extraEnv = append(extraEnv, "WITCHTRIAL_CVE_LIB="+cveLib)
	}
	if cvePoc := resolveCvePocDir(); cvePoc != "" {
		extraEnv = append(extraEnv, "WITCHTRIAL_CVE_POC="+cvePoc)
	}
	if exePath, exeErr := os.Executable(); exeErr == nil {
		exeDir := filepath.Dir(exePath)
		extraEnv = append(extraEnv, "PATH="+exeDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	shellExec := &native.LocalShellExecutor{ExtraEnv: extraEnv}
	environmentNote := native.DetectEnvironmentNote(ctx, shellExec)

	budgetCfg := actx.BudgetConfig{
		MaxLines:              cfg.Context.WriteTimeMaxLines,
		MaxBytes:              cfg.Context.WriteTimeMaxBytes,
		HeadTailLines:         cfg.Context.HeadTailLines,
		SlidingBPTurnInterval: cfg.Context.SlidingBPTurnInterval,
		SlidingBPTokenDelta:   cfg.Context.SlidingBPTokenDelta,
	}
	loopGuard := native.LoopGuardConfig{
		MaxStepsPerEpoch:      cfg.Context.EpochMaxSteps,
		SoftTokenRatio:        cfg.Context.EpochSoftTokenRatio,
		HardTokenCap:          cfg.Context.EpochHardTokenCap,
		DefaultCmdTimeoutSec:  cfg.LoopGuard.DefaultCmdTimeoutSec,
		MaxCmdTimeoutSec:      cfg.LoopGuard.MaxCmdTimeoutSec,
		RepeatErrorNudgeAt:    cfg.LoopGuard.RepeatErrorNudgeAt,
		RepeatErrorHandoffAt:  cfg.LoopGuard.RepeatErrorHandoffAt,
		MaxConsecutiveAPIErrs: cfg.LoopGuard.MaxConsecutiveAPIErrs,
	}

	var sched *scheduler.Scheduler
	lazyHelper := helperProxy{fn: func(hCtx context.Context, req native.HelperRequest) (native.HelperResult, error) {
		if sched == nil {
			return native.HelperResult{Allowed: false, DenyReason: "HELPER_DENIED_NOT_READY"}, nil
		}
		return sched.RunHelper(hCtx, req)
	}}

	fastWorker, err := native.NewWorker(rt, fastProv, shellExec, src, lazyHelper, native.WorkerConfig{
		Model:       cfg.Models.FastTier.Model,
		MaxTokens:   cfg.Models.FastTier.MaxTokens,
		Temperature: cfg.Models.FastTier.Temperature,
		Budget:      budgetCfg,
		Rotation: actx.RotationConfig{
			ContextWindow:        cfg.Models.FastTier.ContextWindow,
			SoftTokenRatio:       cfg.Context.EpochSoftTokenRatio,
			HardTokenCap:         cfg.Context.EpochHardTokenCap,
			MaxSteps:             cfg.Context.EpochMaxSteps,
			HandoffMaxChars:      cfg.Context.HandoffMaxChars,
			BootstrapRecentFacts: cfg.Context.BootstrapRecentFacts,
		},
		LoopGuard:       loopGuard,
		EnvironmentNote: environmentNote,
	})
	if err != nil {
		exitConfig("init fast worker: %v", err)
	}

	deepWorker, err := native.NewWorker(rt, deepProv, shellExec, src, lazyHelper, native.WorkerConfig{
		Model:       cfg.Models.DeepTier.Model,
		MaxTokens:   cfg.Models.DeepTier.MaxTokens,
		Temperature: cfg.Models.DeepTier.Temperature,
		Budget:      budgetCfg,
		Rotation: actx.RotationConfig{
			ContextWindow:        cfg.Models.DeepTier.ContextWindow,
			SoftTokenRatio:       cfg.Context.EpochSoftTokenRatio,
			HardTokenCap:         cfg.Context.EpochHardTokenCap,
			MaxSteps:             cfg.Context.EpochMaxSteps,
			HandoffMaxChars:      cfg.Context.HandoffMaxChars,
			BootstrapRecentFacts: cfg.Context.BootstrapRecentFacts,
		},
		LoopGuard:       loopGuard,
		EnvironmentNote: environmentNote,
	})
	if err != nil {
		exitConfig("init deep worker: %v", err)
	}

	helperExec := &readonlyHelperExecutor{
		provider: fastProv,
		model:    cfg.Models.FastTier.Model,
		shell:    shellExec,
	}

	schedCfg := scheduler.Config{
		MaxSlots:                 cfg.Scheduler.MaxSlots,
		Phase1Probe:              time.Duration(cfg.Scheduler.Phase1ProbeSec) * time.Second,
		ExtendSlice:              time.Duration(cfg.Scheduler.ExtendSliceSec) * time.Second,
		MaxContinuous:            time.Duration(cfg.Scheduler.MaxContinuousSec) * time.Second,
		Phase2Deep:               time.Duration(cfg.Scheduler.Phase2DeepSec) * time.Second,
		StarvationThreshold:      time.Duration(cfg.Scheduler.StarvationThresholdSec) * time.Second,
		MaxRoundsPerChallenge:    cfg.Scheduler.MaxRoundsPerChallenge,
		MultiFlagProbeMultiplier: cfg.Scheduler.MultiFlagProbeMultiplier,
		EnableHints:              cfg.Scheduler.EnableHints,
		WorkspaceDir:             cfg.Runtime.WorkspaceDir,
		Helper: scheduler.HelperPolicy{
			Enabled:                 cfg.Scheduler.Helper.Enabled,
			MaxSteps:                cfg.Scheduler.Helper.MaxSteps,
			Timeout:                 time.Duration(cfg.Scheduler.Helper.TimeoutSec) * time.Second,
			DisableBelowBudgetRatio: cfg.Scheduler.Helper.DisableBelowBudgetRatio,
			LowDeadlineCutoff:       20 * time.Minute,
		},
	}
	sched = scheduler.New(rt, src, stateStore, fastWorker, deepWorker, helperExec, schedCfg)

	runErr := sched.Run(ctx)
	snap := rt.Snapshot()
	_ = stateStore.UpdateTokens(snap.TotalInputTokens, snap.CachedInputTokens, snap.TotalOutputTokens)

	sum := tp.Summary()
	fmt.Fprintf(os.Stderr, "witchtrial-engine finished: solved=%d/%d steps=%d rotations=%d cache_hit=%.2f%%\n",
		sum.SolvedCount, sum.TotalChallenges, sum.TotalSteps, sum.TotalRotations, sum.CacheHitRatio*100)

	if runErr != nil {
		fmt.Fprintf(os.Stderr, "witchtrial-engine error: %v\n", runErr)
		if errors.Is(runErr, native.ErrAPIQuotaExhausted) {
			os.Exit(exitCodeQuotaKey)
		}
		if errors.Is(runErr, platform.ErrNotFound) || errors.Is(runErr, platform.ErrValidation) {
			os.Exit(exitCodeConfig)
		}
		os.Exit(1)
	}
}

func defaultEngineConfigPath() string {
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

func resolveCveLibDir() string {
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_CVE_LIB")); v != "" {
		if st, err := os.Stat(v); err == nil && st.IsDir() {
			if abs, err := filepath.Abs(v); err == nil {
				return abs
			}
			return v
		}
	}
	for _, cand := range []string{
		"/root/nuclei-templates/http/cves",
		"/opt/nuclei-templates/http/cves",
		"/opt/witchtrial/nuclei-templates/http/cves",
		"./nuclei-templates/http/cves",
	} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			if abs, err := filepath.Abs(cand); err == nil {
				return abs
			}
			return cand
		}
	}
	return ""
}

func resolveCvePocDir() string {
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_CVE_POC")); v != "" {
		if st, err := os.Stat(v); err == nil && st.IsDir() {
			if abs, err := filepath.Abs(v); err == nil {
				return abs
			}
			return v
		}
	}
	for _, cand := range []string{"/opt/witchtrial/cve-poc", "./cve-poc"} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			if abs, err := filepath.Abs(cand); err == nil {
				return abs
			}
			return cand
		}
	}
	return ""
}

func resolveWordlistsDir() string {
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_WORDLISTS_DIR")); v != "" {
		if st, err := os.Stat(v); err == nil && st.IsDir() {
			return v
		}
	}
	for _, cand := range []string{"/opt/witchtrial/wordlists", "./wordlists"} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			if abs, err := filepath.Abs(cand); err == nil {
				return abs
			}
			return cand
		}
	}
	return ""
}

func ensureWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func isPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func maskEndpointURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func exitConfig(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "witchtrial-engine: config error: "+format+"\n", args...)
	os.Exit(exitCodeConfig)
}

// validateHostedRuntime fails fast with actionable messages when required
// gateway/model environment variables are missing in hosted (tsec) mode.
func validateHostedRuntime(cfg config.Config) error {
	if strings.ToLower(strings.TrimSpace(cfg.Platform.Mode)) != "tsec" {
		return nil
	}
	tiers := []struct {
		name string
		tier config.ModelTierConfig
		env  string
	}{
		{"models.fast_tier", cfg.Models.FastTier, "WITCHTRIAL_FAST_"},
		{"models.deep_tier", cfg.Models.DeepTier, "WITCHTRIAL_DEEP_"},
	}
	for _, item := range tiers {
		if strings.EqualFold(strings.TrimSpace(item.tier.Protocol), "mock") {
			continue
		}
		if strings.TrimSpace(item.tier.BaseURL) == "" {
			return fmt.Errorf("%s.base_url is empty: set WITCHTRIAL_LLM_BASE_URL (or %sBASE_URL) to the converted gateway URL", item.name, item.env)
		}
		parsed, parseErr := url.Parse(strings.TrimSpace(item.tier.BaseURL))
		if parseErr != nil || parsed.Scheme == "" || parsed.Host == "" {
			return fmt.Errorf("%s.base_url %q is invalid: set WITCHTRIAL_LLM_BASE_URL (or %sBASE_URL)", item.name, item.tier.BaseURL, item.env)
		}
		if strings.TrimSpace(item.tier.Model) == "" {
			return fmt.Errorf("%s.model is empty: set WITCHTRIAL_LLM_MODEL (or %sMODEL)", item.name, item.env)
		}
		keyEnv := strings.TrimSpace(item.tier.APIKeyEnv)
		if keyEnv == "" {
			keyEnv = "WITCHTRIAL_LLM_API_KEY"
		}
		if strings.TrimSpace(item.tier.ResolveAPIKey()) == "" {
			return fmt.Errorf("%s API key is empty: set %s", item.name, keyEnv)
		}
	}
	return nil
}

func buildPlatformSource(cfg config.Config) (platform.ChallengeSource, error) {
	switch strings.ToLower(cfg.Platform.Mode) {
	case "local":
		return local.NewFromFile(cfg.Platform.LocalManifest)
	case "mock":
		return mock.New(cfg.Scheduler.MaxSlots, []mock.ChallengeSpec{
			{
				Challenge:     platform.Challenge{UniqueCode: "mock-web-01", Title: "Mock Web Smoke", Category: "web", Description: "Inspect mock target and submit flag{mock_smoke_ok}", FlagCount: 1},
				ContainerAddr: []string{"127.0.0.1:18080"},
				Flags:         []string{"flag{mock_smoke_ok}"},
			},
		}, mock.FaultConfig{}), nil
	case "tsec":
		return tsec.New(cfg.Platform.BaseURL, cfg.Platform.Token, nil)
	default:
		return nil, fmt.Errorf("unknown platform mode %q", cfg.Platform.Mode)
	}
}

func buildProvider(tier config.ModelTierConfig, fallbackModels []string) (native.LLMProvider, error) {
	switch strings.ToLower(tier.Protocol) {
	case "anthropic":
		return native.NewAnthropicProvider(tier.BaseURL, tier.ResolveAPIKey(), nil), nil
	case "openai":
		p := native.NewOpenAIProvider(tier.BaseURL, tier.ResolveAPIKey(), nil)
		candidates := make([]string, 0, 1+len(fallbackModels)+5)
		candidates = append(candidates, tier.Model)
		candidates = append(candidates, fallbackModels...)
		candidates = append(candidates, native.DefaultModelCandidates(tier.BaseURL, tier.Model)...)
		p.SetModelCandidates(candidates)
		fmt.Fprintf(os.Stderr, "witchtrial-engine: openai candidates models=%v first_gateway=%s\n",
			candidates, maskEndpointURL(native.OpenAICandidateEndpoints(tier.BaseURL)[0]))
		return p, nil
	case "mock":
		return &mockLLMProvider{}, nil
	default:
		return nil, fmt.Errorf("unsupported model protocol %q", tier.Protocol)
	}
}

type helperProxy struct {
	fn func(context.Context, native.HelperRequest) (native.HelperResult, error)
}

func (h helperProxy) RunHelper(ctx context.Context, req native.HelperRequest) (native.HelperResult, error) {
	return h.fn(ctx, req)
}

type readonlyHelperExecutor struct {
	provider native.LLMProvider
	model    string
	shell    native.ShellExecutor
}

func (e *readonlyHelperExecutor) Execute(ctx context.Context, req native.HelperRequest) (native.HelperResult, error) {
	// Lightweight isolated single-pass read-only helper returning a structured conclusion card.
	var snippets []string
	for _, p := range req.EvidencePaths {
		full := p
		if !filepath.IsAbs(full) && req.WorkDir != "" {
			full = filepath.Join(req.WorkDir, p)
		}
		b, err := os.ReadFile(full)
		if err != nil {
			snippets = append(snippets, fmt.Sprintf("--- %s (unreadable: %v) ---", p, err))
			continue
		}
		if len(b) > 4096 {
			b = b[:4096]
		}
		snippets = append(snippets, fmt.Sprintf("--- %s ---\n%s", p, string(b)))
	}
	prompt := fmt.Sprintf("Goal: %s\nStop Condition: %s\nRead-only Evidence:\n%s\n\nReturn a concise conclusion card with verified findings and unresolved items.",
		req.Goal, req.StopCondition, strings.Join(snippets, "\n"))
	resp, err := e.provider.Complete(ctx, native.CompletionRequest{
		Model:        e.model,
		SystemPrompt: "You are a short-lived read-only analysis helper. Never invent facts; cite only the provided evidence.",
		Messages:     []native.Message{{Role: native.RoleUser, Content: prompt}},
		MaxTokens:    1024,
		Temperature:  0.1,
	})
	if err != nil {
		return native.HelperResult{}, err
	}
	return native.HelperResult{
		Allowed:       true,
		Conclusion:    strings.TrimSpace(resp.Message.Content),
		EvidencePaths: req.EvidencePaths,
		StepsUsed:     1,
	}, nil
}

// mockLLMProvider is a deterministic offline LLM for local smoke testing without API keys.
type mockLLMProvider struct{}

func (m *mockLLMProvider) Name() string     { return "mock" }
func (m *mockLLMProvider) Protocol() string { return "mock" }

func (m *mockLLMProvider) Complete(_ context.Context, req native.CompletionRequest) (native.CompletionResponse, error) {
	turn := len(req.Messages)
	if turn <= 1 {
		args, _ := json.Marshal(native.ExecShellArgs{Cmd: "echo witchtrial_smoke_probe"})
		return native.CompletionResponse{
			Message: native.Message{
				Role: native.RoleAssistant,
				ToolCalls: []native.ToolCall{{
					ID:        "mock_tc_1",
					Name:      "exec_shell",
					Arguments: string(args),
				}},
			},
			Usage: native.TokenUsage{InputTokens: 4000, CacheReadTokens: 3840, OutputTokens: 30},
		}, nil
	}
	// Extract flag{...} from bootstrap challenge description if present, else submit default.
	flagVal := "flag{mock_smoke_ok}"
	if len(req.Messages) > 0 {
		if start := strings.Index(req.Messages[0].Content, "flag{"); start >= 0 {
			if end := strings.Index(req.Messages[0].Content[start:], "}"); end > 0 {
				flagVal = req.Messages[0].Content[start : start+end+1]
			}
		}
	}
	args, _ := json.Marshal(native.SubmitResultArgs{Value: flagVal, Evidence: "episodes.log:L1"})
	return native.CompletionResponse{
		Message: native.Message{
			Role: native.RoleAssistant,
			ToolCalls: []native.ToolCall{{
				ID:        "mock_tc_2",
				Name:      "submit_result",
				Arguments: string(args),
			}},
		},
		Usage: native.TokenUsage{InputTokens: 4200, CacheReadTokens: 4080, OutputTokens: 32},
	}, nil
}
