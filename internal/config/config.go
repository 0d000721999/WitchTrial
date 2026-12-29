package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Runtime   RuntimeConfig   `yaml:"runtime"`
	Platform  PlatformConfig  `yaml:"platform"`
	Models    ModelsConfig    `yaml:"models"`
	Context   ContextConfig   `yaml:"context"`
	Scheduler SchedulerConfig `yaml:"scheduler"`
	LoopGuard LoopGuardConfig `yaml:"loop_guard"`
	Hotplug   HotplugConfig   `yaml:"hotplug"`
}

type RuntimeConfig struct {
	WorkspaceDir        string `yaml:"workspace_dir"`
	DeadlineSec         int    `yaml:"deadline_sec"`
	GracefulShutdownSec int    `yaml:"graceful_shutdown_sec"`
	MaxTokenBudget      int64  `yaml:"max_token_budget"`
}

type PlatformConfig struct {
	Mode          string `yaml:"mode"`
	LocalManifest string `yaml:"local_manifest"`
	BaseURL       string `yaml:"base_url"`
	Token         string `yaml:"token"`
}

type ModelsConfig struct {
	FastTier       ModelTierConfig `yaml:"fast_tier"`
	DeepTier       ModelTierConfig `yaml:"deep_tier"`
	FallbackModels []string        `yaml:"fallback_models,omitempty"`
}

type ModelTierConfig struct {
	Protocol      string  `yaml:"protocol"`
	Model         string  `yaml:"model"`
	BaseURL       string  `yaml:"base_url"`
	APIKey        string  `yaml:"api_key"`
	APIKeyEnv     string  `yaml:"api_key_env"`
	ContextWindow int     `yaml:"context_window"`
	MaxTokens     int     `yaml:"max_tokens"`
	Temperature   float64 `yaml:"temperature"`
}

func (m ModelTierConfig) ResolveAPIKey() string {
	if key := sanitizeAPIKey(m.APIKey); key != "" {
		return key
	}
	if m.APIKeyEnv != "" {
		if v := sanitizeAPIKey(os.Getenv(m.APIKeyEnv)); v != "" {
			return v
		}
	}
	switch strings.ToLower(m.Protocol) {
	case "anthropic":
		return sanitizeAPIKey(os.Getenv("ANTHROPIC_API_KEY"))
	case "openai":
		return sanitizeAPIKey(os.Getenv("OPENAI_API_KEY"))
	default:
		return ""
	}
}

func sanitizeAPIKey(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, "\"'")
	if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return strings.Trim(v, "\"'")
}

func firstEnvValue(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func parseModelList(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		v := strings.TrimSpace(part)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func discoverEnvURL() string {
	var fallback string
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "BENCHMARK_") || strings.Contains(upper, "TSEC") {
			continue
		}
		v := strings.TrimSpace(value)
		if !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			continue
		}
		lower := strings.ToLower(v)
		if strings.Contains(lower, ".tsecbench.gw") {
			return v
		}
		if strings.Contains(upper, "BASE_URL") || strings.Contains(upper, "LLM_URL") ||
			strings.Contains(upper, "API_URL") || strings.Contains(upper, "GATEWAY") {
			fallback = v
		}
	}
	return fallback
}

func discoverEnvModel() string {
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(name)
		if strings.HasSuffix(upper, "_NAME") && !strings.Contains(upper, "MODEL") && !strings.HasPrefix(upper, "LLM") {
			continue
		}
		if !strings.Contains(upper, "MODEL") && upper != "LLM_NAME" {
			continue
		}
		if strings.Contains(upper, "MODELS") ||
			strings.Contains(upper, "MAX_") || strings.Contains(upper, "CONTEXT") ||
			strings.Contains(upper, "MODE") || strings.HasSuffix(upper, "_ENV") {
			continue
		}
		v := strings.TrimSpace(value)
		if v == "" || strings.Contains(v, "://") || strings.ContainsAny(v, `/\`) {
			continue
		}
		return v
	}
	return ""
}

func discoverEnvKey(skip ...string) string {
	skipSet := map[string]struct{}{}
	for _, s := range skip {
		skipSet[strings.ToUpper(s)] = struct{}{}
	}
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "BENCHMARK_") {
			continue
		}
		if strings.Contains(upper, "PLATFORM") || strings.Contains(upper, "WORKSPACE") ||
			strings.Contains(upper, "DEADLINE") || strings.Contains(upper, "SKILLS") ||
			strings.Contains(upper, "MCP_") || strings.Contains(upper, "WATCHDOG") {
			continue
		}
		if _, skip := skipSet[upper]; skip {
			continue
		}
		if !strings.Contains(upper, "KEY") && !strings.Contains(upper, "TOKEN") && !strings.Contains(upper, "SECRET") {
			continue
		}
		if strings.HasSuffix(upper, "_ENV") || strings.HasSuffix(upper, "_NAME") || strings.Contains(upper, "DIR") ||
			strings.Contains(upper, "PATH") || strings.Contains(upper, "MODE") || strings.Contains(upper, "URL") ||
			strings.Contains(upper, "POOL") {
			continue
		}
		v := sanitizeAPIKey(value)
		if len(v) < 12 || strings.Contains(v, "://") || strings.ContainsAny(v, " \t\r\n") {
			continue
		}
		if strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
			continue
		}
		return v
	}
	return ""
}

func normalizeProtocol(raw, model, baseURL string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(strings.ToLower(model), "claude"):
		return "anthropic"
	case strings.Contains(strings.ToLower(baseURL), "/anthropic"), strings.Contains(strings.ToLower(baseURL), "anthropic.com"):
		return "anthropic"
	case strings.Contains(v, "anthropic"), strings.Contains(v, "claude"):
		return "anthropic"
	case strings.Contains(v, "openai"):
		return "openai"
	default:
		return v
	}
}

type ContextConfig struct {
	WriteTimeMaxLines     int     `yaml:"write_time_max_lines"`
	WriteTimeMaxBytes     int     `yaml:"write_time_max_bytes"`
	HeadTailLines         int     `yaml:"head_tail_lines"`
	SlidingBPTurnInterval int     `yaml:"sliding_bp_turn_interval"`
	SlidingBPTokenDelta   int64   `yaml:"sliding_bp_token_delta"`
	EpochSoftTokenRatio   float64 `yaml:"epoch_soft_token_ratio"`
	EpochHardTokenCap     int64   `yaml:"epoch_hard_token_cap"`
	EpochMaxSteps         int     `yaml:"epoch_max_steps"`
	HandoffMaxChars       int     `yaml:"handoff_max_chars"`
	BootstrapRecentFacts  int     `yaml:"bootstrap_recent_facts"`
}

type HelperConfig struct {
	Enabled                 bool    `yaml:"enabled"`
	MaxSteps                int     `yaml:"max_steps"`
	TimeoutSec              int     `yaml:"timeout_sec"`
	DisableBelowBudgetRatio float64 `yaml:"disable_below_budget_ratio"`
}

type SchedulerConfig struct {
	MaxSlots                 int          `yaml:"max_slots"`
	Phase1ProbeSec           int          `yaml:"phase1_probe_sec"`
	ExtendSliceSec           int          `yaml:"extend_slice_sec"`
	MaxContinuousSec         int          `yaml:"max_continuous_sec"`
	Phase2DeepSec            int          `yaml:"phase2_deep_sec"`
	StarvationThresholdSec   int          `yaml:"starvation_threshold_sec"`
	MaxRoundsPerChallenge    int          `yaml:"max_rounds_per_challenge"`
	MultiFlagProbeMultiplier float64      `yaml:"multi_flag_probe_multiplier"`
	EnableHints              bool         `yaml:"enable_hints"`
	Helper                   HelperConfig `yaml:"helper"`
}

type LoopGuardConfig struct {
	DefaultCmdTimeoutSec  int `yaml:"default_cmd_timeout_sec"`
	MaxCmdTimeoutSec      int `yaml:"max_cmd_timeout_sec"`
	RepeatErrorNudgeAt    int `yaml:"repeat_error_nudge_at"`
	RepeatErrorHandoffAt  int `yaml:"repeat_error_handoff_at"`
	MaxConsecutiveAPIErrs int `yaml:"max_consecutive_api_errs"`
}

type HotplugConfig struct {
	EnableSkills    bool   `yaml:"enable_skills"`
	EnableMCP       bool   `yaml:"enable_mcp"`
	SkillsDir       string `yaml:"skills_dir"`
	SkillsIndexPath string `yaml:"skills_index_path"`
	MCPSocketPath   string `yaml:"mcp_socket_path"`
	MCPRegistryPath string `yaml:"mcp_registry_path"`
}

func Default() Config {
	return Config{
		Runtime: RuntimeConfig{
			WorkspaceDir:        "./workspace",
			DeadlineSec:         28800,
			GracefulShutdownSec: 90,
			MaxTokenBudget:      1000000000,
		},
		Platform: PlatformConfig{
			Mode:          "local",
			LocalManifest: "./configs/local-challenges.yaml",
		},
		Models: ModelsConfig{
			FastTier: ModelTierConfig{
				Protocol:      "anthropic",
				Model:         "claude-sonnet-4-6",
				ContextWindow: 200000,
				MaxTokens:     16384,
				Temperature:   0.2,
			},
			DeepTier: ModelTierConfig{
				Protocol:      "anthropic",
				Model:         "claude-opus-4-6",
				ContextWindow: 200000,
				MaxTokens:     16384,
				Temperature:   0.2,
			},
		},
		Context: ContextConfig{
			WriteTimeMaxLines:     80,
			WriteTimeMaxBytes:     4096,
			HeadTailLines:         30,
			SlidingBPTurnInterval: 2,
			SlidingBPTokenDelta:   2048,
			EpochSoftTokenRatio:   0.65,
			EpochHardTokenCap:     160000,
			EpochMaxSteps:         40,
			HandoffMaxChars:       1600,
			BootstrapRecentFacts:  15,
		},
		Scheduler: SchedulerConfig{
			MaxSlots:                 3,
			Phase1ProbeSec:           600,
			ExtendSliceSec:           600,
			MaxContinuousSec:         2400,
			Phase2DeepSec:            1200,
			StarvationThresholdSec:   2700,
			MaxRoundsPerChallenge:    4,
			MultiFlagProbeMultiplier: 2.0,
			EnableHints:              true,
			Helper: HelperConfig{
				Enabled:                 true,
				MaxSteps:                12,
				TimeoutSec:              180,
				DisableBelowBudgetRatio: 0.10,
			},
		},
		LoopGuard: LoopGuardConfig{
			DefaultCmdTimeoutSec:  60,
			MaxCmdTimeoutSec:      300,
			RepeatErrorNudgeAt:    3,
			RepeatErrorHandoffAt:  6,
			MaxConsecutiveAPIErrs: 4,
		},
		Hotplug: HotplugConfig{
			EnableSkills:    true,
			EnableMCP:       true,
			SkillsDir:       "./skills",
			SkillsIndexPath: "./skills/index.json",
			MCPSocketPath:   "/run/witchtrial/mcpd.sock",
			MCPRegistryPath: "./configs/mcp-registry.yaml",
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	if err := applyEnvOverrides(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := os.Getenv("WITCHTRIAL_WORKSPACE_DIR"); v != "" {
		cfg.Runtime.WorkspaceDir = v
	}
	if v := os.Getenv("WITCHTRIAL_DEADLINE_SEC"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid WITCHTRIAL_DEADLINE_SEC %q", v)
		}
		cfg.Runtime.DeadlineSec = n
	}
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_MAX_SLOTS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid WITCHTRIAL_MAX_SLOTS %q", v)
		}
		cfg.Scheduler.MaxSlots = n
	}
	if v := strings.TrimSpace(os.Getenv("WITCHTRIAL_ENABLE_HINTS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("invalid WITCHTRIAL_ENABLE_HINTS %q", v)
		}
		cfg.Scheduler.EnableHints = b
	}
	if v := os.Getenv("WITCHTRIAL_PLATFORM_MODE"); v != "" {
		cfg.Platform.Mode = v
	}
	if v := firstEnvValue("BENCHMARK_BASE_URL", "BENCHMARK_API_BASE_URL", "TSEC_BASE_URL", "TSECBENCH_BASE_URL"); v != "" {
		cfg.Platform.BaseURL = v
	}
	if v := firstEnvValue("BENCHMARK_TOKEN", "BENCHMARK_API_TOKEN", "TSEC_TOKEN", "TSECBENCH_TOKEN"); v != "" {
		cfg.Platform.Token = v
	}
	if v := os.Getenv("WITCHTRIAL_SKILLS_DIR"); v != "" {
		cfg.Hotplug.SkillsDir = v
	}
	if v := os.Getenv("WITCHTRIAL_SKILLS_INDEX"); v != "" {
		cfg.Hotplug.SkillsIndexPath = v
	}
	if v := os.Getenv("WITCHTRIAL_MCP_SOCKET"); v != "" {
		cfg.Hotplug.MCPSocketPath = v
	}
	if v := os.Getenv("WITCHTRIAL_MCP_REGISTRY"); v != "" {
		cfg.Hotplug.MCPRegistryPath = v
	}
	if err := applyModelEnvOverrides(cfg); err != nil {
		return err
	}
	return nil
}

// applyModelEnvOverrides lets hosted deployments keep model endpoints, model
// names, and limits out of the image and inject them as environment variables.
// WITCHTRIAL_LLM_* applies to both tiers; WITCHTRIAL_FAST_* / WITCHTRIAL_DEEP_* override one tier.
func applyModelEnvOverrides(cfg *Config) error {
	if v := firstEnvValue("WITCHTRIAL_LLM_PROTOCOL", "LLM_PROTOCOL", "MODEL_PROTOCOL"); v != "" {
		v = normalizeProtocol(v, "", "")
		cfg.Models.FastTier.Protocol = v
		cfg.Models.DeepTier.Protocol = v
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_BASE_URL", "LLM_BASE_URL", "MODEL_BASE_URL", "API_BASE_URL", "OPENAI_BASE_URL", "DEEPSEEK_BASE_URL", "ANTHROPIC_BASE_URL"); v != "" {
		cfg.Models.FastTier.BaseURL = v
		cfg.Models.DeepTier.BaseURL = v
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_MODEL", "LLM_MODEL", "MODEL_NAME", "OPENAI_MODEL", "DEEPSEEK_MODEL", "ANTHROPIC_MODEL"); v != "" {
		cfg.Models.FastTier.Model = v
		cfg.Models.DeepTier.Model = v
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_API_KEY", "LLM_API_KEY", "MODEL_API_KEY", "API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY"); v != "" {
		v = sanitizeAPIKey(v)
		cfg.Models.FastTier.APIKey = v
		cfg.Models.DeepTier.APIKey = v
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_MAX_TOKENS", "LLM_MAX_TOKENS", "MAX_OUTPUT_TOKENS", "MAX_TOKENS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid WITCHTRIAL_LLM_MAX_TOKENS %q", v)
		}
		cfg.Models.FastTier.MaxTokens = n
		cfg.Models.DeepTier.MaxTokens = n
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_CONTEXT_WINDOW", "LLM_CONTEXT_WINDOW", "CONTEXT_WINDOW"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid WITCHTRIAL_LLM_CONTEXT_WINDOW %q", v)
		}
		cfg.Models.FastTier.ContextWindow = n
		cfg.Models.DeepTier.ContextWindow = n
	}
	if v := firstEnvValue("WITCHTRIAL_LLM_MODELS", "LLM_MODELS", "MODEL_FALLBACKS", "SOLVER_LLM_MODELS"); v != "" {
		cfg.Models.FallbackModels = parseModelList(v)
	}

	tierOverrides := []struct {
		prefix string
		tier   *ModelTierConfig
	}{
		{"WITCHTRIAL_FAST_", &cfg.Models.FastTier},
		{"WITCHTRIAL_DEEP_", &cfg.Models.DeepTier},
	}
	for _, o := range tierOverrides {
		if v := strings.TrimSpace(os.Getenv(o.prefix + "PROTOCOL")); v != "" {
			o.tier.Protocol = v
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "BASE_URL")); v != "" {
			o.tier.BaseURL = v
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "MODEL")); v != "" {
			o.tier.Model = v
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "API_KEY")); v != "" {
			o.tier.APIKey = sanitizeAPIKey(v)
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "API_KEY_ENV")); v != "" {
			o.tier.APIKeyEnv = v
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "MAX_TOKENS")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid %sMAX_TOKENS %q", o.prefix, v)
			}
			o.tier.MaxTokens = n
		}
		if v := strings.TrimSpace(os.Getenv(o.prefix + "CONTEXT_WINDOW")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid %sCONTEXT_WINDOW %q", o.prefix, v)
			}
			o.tier.ContextWindow = n
		}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Platform.Mode), "tsec") {
		applyHostedModelDefaults(cfg)
	}
	return nil
}

func applyHostedModelDefaults(cfg *Config) {
	tiers := []*ModelTierConfig{&cfg.Models.FastTier, &cfg.Models.DeepTier}
	if cfg.Models.FastTier.BaseURL == "" && cfg.Models.DeepTier.BaseURL == "" {
		if v := discoverEnvURL(); v != "" {
			cfg.Models.FastTier.BaseURL = v
			cfg.Models.DeepTier.BaseURL = v
		}
	}
	if cfg.Models.FastTier.Model == "" && cfg.Models.DeepTier.Model == "" {
		if v := discoverEnvModel(); v != "" {
			cfg.Models.FastTier.Model = v
			cfg.Models.DeepTier.Model = v
		}
	}
	if cfg.Models.FastTier.APIKey == "" && cfg.Models.FastTier.APIKeyEnv == "" {
		if v := discoverEnvKey("WITCHTRIAL_LLM_API_KEY"); v != "" {
			cfg.Models.FastTier.APIKey = v
			cfg.Models.DeepTier.APIKey = v
		}
	} else if cfg.Models.FastTier.APIKey == "" && cfg.Models.FastTier.ResolveAPIKey() == "" {
		if v := discoverEnvKey("WITCHTRIAL_LLM_API_KEY"); v != "" {
			cfg.Models.FastTier.APIKey = v
			cfg.Models.DeepTier.APIKey = v
		}
	}
	explicitProtocol := firstEnvValue("WITCHTRIAL_LLM_PROTOCOL", "LLM_PROTOCOL", "MODEL_PROTOCOL") != ""
	for _, tier := range tiers {
		if tier.BaseURL == "" {
			tier.BaseURL = defaultHostedBaseURL(tier.Protocol, tier.Model)
		}
		if tier.Model == "" {
			if strings.EqualFold(tier.Protocol, "anthropic") {
				tier.Model = "claude-sonnet-4-6"
			} else {
				tier.Model = "deepseek-flash"
			}
		}
		if !explicitProtocol {
			tier.Protocol = normalizeProtocol(tier.Protocol, tier.Model, tier.BaseURL)
		} else {
			tier.Protocol = normalizeProtocol(tier.Protocol, "", "")
		}
	}
	if len(cfg.Models.FallbackModels) == 0 {
		cfg.Models.FallbackModels = parseModelList(firstEnvValue("WITCHTRIAL_LLM_MODELS", "LLM_MODELS", "MODEL_FALLBACKS", "SOLVER_LLM_MODELS"))
	}
}

func defaultHostedBaseURL(protocol, model string) string {
	if strings.EqualFold(protocol, "anthropic") {
		return "http://api.anthropic.com.tsecbench.gw"
	}
	lower := strings.ToLower(model)
	switch {
	case strings.Contains(lower, "kimi"), strings.Contains(lower, "moonshot"):
		return "http://api.moonshot.cn.tsecbench.gw/v1"
	case strings.Contains(lower, "qwen"):
		return "http://dashscope.aliyuncs.com.tsecbench.gw/compatible-mode/v1"
	case strings.Contains(lower, "glm"):
		return "http://open.bigmodel.cn.tsecbench.gw/api/paas/v4"
	case strings.Contains(lower, "sensenova"):
		return "http://token.sensenova.cn.tsecbench.gw/v1"
	default:
		return "http://api.deepseek.com.tsecbench.gw/v1"
	}
}

// ApplyHostedGatewayRewrite converts both model-tier base URLs to the
// TSecBench hosted gateway form when running in tsec mode: http scheme and a
// hostname ending in .tsecbench.gw. It returns human-readable change notes.
func (c *Config) ApplyHostedGatewayRewrite() []string {
	if !strings.EqualFold(strings.TrimSpace(c.Platform.Mode), "tsec") {
		return nil
	}
	tiers := []struct {
		name string
		tier *ModelTierConfig
	}{
		{"fast_tier", &c.Models.FastTier},
		{"deep_tier", &c.Models.DeepTier},
	}
	var notes []string
	for _, item := range tiers {
		old := strings.TrimSpace(item.tier.BaseURL)
		if old == "" {
			continue
		}
		rewritten := RewriteHostedGatewayURL(old)
		if rewritten == old {
			continue
		}
		item.tier.BaseURL = rewritten
		notes = append(notes, fmt.Sprintf("%s.base_url -> %s", item.name, rewritten))
	}
	return notes
}

// RewriteHostedGatewayURL applies the TSecBench hosted-gateway address rule
// to a model provider URL. Localhost and IP-literal URLs are left untouched.
func RewriteHostedGatewayURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return raw
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return raw
	}
	hostname := parsed.Hostname()
	if hostname == "" || strings.EqualFold(hostname, "localhost") || strings.EqualFold(hostname, "host.docker.internal") || net.ParseIP(hostname) != nil {
		return raw
	}
	if strings.HasSuffix(strings.ToLower(hostname), ".tsecbench.gw") {
		parsed.Scheme = "http"
		return parsed.String()
	}
	newHost := hostname + ".tsecbench.gw"
	if port := parsed.Port(); port != "" {
		newHost = net.JoinHostPort(newHost, port)
	}
	parsed.Host = newHost
	parsed.Scheme = "http"
	return parsed.String()
}

func (c Config) Validate() error {
	if c.Runtime.WorkspaceDir == "" {
		return errors.New("runtime.workspace_dir must not be empty")
	}
	if c.Runtime.DeadlineSec <= 0 {
		return errors.New("runtime.deadline_sec must be > 0")
	}
	if c.Runtime.GracefulShutdownSec < 0 {
		return errors.New("runtime.graceful_shutdown_sec must be >= 0")
	}
	if c.Runtime.MaxTokenBudget <= 0 {
		return errors.New("runtime.max_token_budget must be > 0")
	}
	switch c.Platform.Mode {
	case "local", "mock":
	case "tsec":
		if strings.TrimSpace(c.Platform.BaseURL) == "" {
			return errors.New("platform.base_url must not be empty for tsec mode (platform injects BENCHMARK_BASE_URL)")
		}
		if strings.TrimSpace(c.Platform.Token) == "" {
			return errors.New("platform.token must not be empty for tsec mode (platform injects BENCHMARK_TOKEN)")
		}
	default:
		return fmt.Errorf("unsupported platform.mode %q", c.Platform.Mode)
	}
	if err := validateModelTier("models.fast_tier", c.Models.FastTier); err != nil {
		return err
	}
	if err := validateModelTier("models.deep_tier", c.Models.DeepTier); err != nil {
		return err
	}
	if c.Context.WriteTimeMaxLines <= 0 || c.Context.WriteTimeMaxBytes <= 0 {
		return errors.New("context write-time limits must be > 0")
	}
	if c.Context.HeadTailLines <= 0 {
		return errors.New("context.head_tail_lines must be > 0")
	}
	if c.Context.EpochSoftTokenRatio <= 0 || c.Context.EpochSoftTokenRatio > 1 {
		return errors.New("context.epoch_soft_token_ratio must be in (0, 1]")
	}
	if c.Context.EpochMaxSteps <= 0 {
		return errors.New("context.epoch_max_steps must be > 0")
	}
	if c.Scheduler.MaxSlots <= 0 {
		return errors.New("scheduler.max_slots must be > 0")
	}
	if c.Scheduler.MaxRoundsPerChallenge <= 0 {
		return errors.New("scheduler.max_rounds_per_challenge must be > 0")
	}
	if c.Scheduler.MultiFlagProbeMultiplier <= 0 || c.Scheduler.MultiFlagProbeMultiplier > 10 {
		return errors.New("scheduler.multi_flag_probe_multiplier must be in (0, 10]")
	}
	if c.Scheduler.Helper.MaxSteps <= 0 || c.Scheduler.Helper.MaxSteps > 12 {
		return errors.New("scheduler.helper.max_steps must be in [1, 12]")
	}
	if c.LoopGuard.DefaultCmdTimeoutSec <= 0 || c.LoopGuard.MaxCmdTimeoutSec < c.LoopGuard.DefaultCmdTimeoutSec {
		return errors.New("loop_guard command timeouts are invalid")
	}
	if c.LoopGuard.RepeatErrorNudgeAt <= 0 || c.LoopGuard.RepeatErrorHandoffAt <= c.LoopGuard.RepeatErrorNudgeAt {
		return errors.New("loop_guard repeat error thresholds are invalid")
	}
	return nil
}

func validateModelTier(name string, m ModelTierConfig) error {
	switch strings.ToLower(m.Protocol) {
	case "anthropic", "openai", "mock":
	default:
		return fmt.Errorf("%s.protocol %q unsupported", name, m.Protocol)
	}
	if m.Model == "" {
		return fmt.Errorf("%s.model must not be empty (set WITCHTRIAL_LLM_MODEL or WITCHTRIAL_FAST_MODEL/WITCHTRIAL_DEEP_MODEL)", name)
	}
	if m.ContextWindow <= 0 {
		return fmt.Errorf("%s.context_window must be > 0", name)
	}
	if m.MaxTokens <= 0 {
		return fmt.Errorf("%s.max_tokens must be > 0", name)
	}
	return nil
}
