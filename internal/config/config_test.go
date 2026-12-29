package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultAndEnvOverride(t *testing.T) {
	t.Setenv("WITCHTRIAL_DEADLINE_SEC", "3600")
	t.Setenv("WITCHTRIAL_PLATFORM_MODE", "mock")
	t.Setenv("WITCHTRIAL_SKILLS_DIR", "/opt/witchtrial/skills")
	t.Setenv("WITCHTRIAL_SKILLS_INDEX", "/opt/witchtrial/skills/index.json")
	t.Setenv("WITCHTRIAL_MCP_SOCKET", "/run/witchtrial/mcpd.sock")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.Runtime.DeadlineSec != 3600 {
		t.Fatalf("expected deadline 3600, got %d", cfg.Runtime.DeadlineSec)
	}
	if cfg.Platform.Mode != "mock" {
		t.Fatalf("expected mode mock, got %q", cfg.Platform.Mode)
	}
	if cfg.Hotplug.SkillsDir != "/opt/witchtrial/skills" || cfg.Hotplug.SkillsIndexPath != "/opt/witchtrial/skills/index.json" {
		t.Fatalf("expected container skill paths, got %+v", cfg.Hotplug)
	}
	if cfg.Hotplug.MCPSocketPath != "/run/witchtrial/mcpd.sock" {
		t.Fatalf("expected mcp socket override, got %q", cfg.Hotplug.MCPSocketPath)
	}
}

func TestTsecModeRequiresCredentials(t *testing.T) {
	cfg := Default()
	cfg.Platform.Mode = "tsec"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error without base_url/token")
	}
	cfg.Platform.BaseURL = "https://tsecbench.zc.tencent.com"
	cfg.Platform.Token = "token"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid tsec config, got %v", err)
	}
}

func TestLoadYAMLFileAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "witchtrial.yaml")
	yamlData := `
runtime:
  workspace_dir: "/tmp/ws"
  deadline_sec: 7200
  max_token_budget: 1000000
platform:
  mode: "local"
scheduler:
  max_slots: 3
  helper:
    max_steps: 12
`
	if err := os.WriteFile(path, []byte(yamlData), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if cfg.Runtime.WorkspaceDir != "/tmp/ws" || cfg.Runtime.DeadlineSec != 7200 {
		t.Fatalf("unexpected runtime config: %+v", cfg.Runtime)
	}

	cfg.Scheduler.Helper.MaxSteps = 13
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error when helper.max_steps > 12")
	}
}

func TestRewriteHostedGatewayURL(t *testing.T) {
	cases := map[string]string{
		"":                            "",
		"https://api.deepseek.com/v1": "http://api.deepseek.com.tsecbench.gw/v1",
		"http://api.deepseek.com/v1":  "http://api.deepseek.com.tsecbench.gw/v1",
		"http://api.deepseek.com.tsecbench.gw/v1":  "http://api.deepseek.com.tsecbench.gw/v1",
		"https://api.deepseek.com.tsecbench.gw/v1": "http://api.deepseek.com.tsecbench.gw/v1",
		"http://127.0.0.1:8080/v1":                 "http://127.0.0.1:8080/v1",
		"http://localhost:8080/v1":                 "http://localhost:8080/v1",
		"http://host.docker.internal:8080/v1":      "http://host.docker.internal:8080/v1",
	}
	for in, want := range cases {
		if got := RewriteHostedGatewayURL(in); got != want {
			t.Errorf("RewriteHostedGatewayURL(%q) = %q, want %q", in, got, want)
		}
	}

	cfg := Default()
	cfg.Platform.Mode = "tsec"
	cfg.Models.FastTier.BaseURL = "https://api.deepseek.com/v1"
	cfg.Models.DeepTier.BaseURL = "http://api.moonshot.cn.tsecbench.gw/v1"
	notes := cfg.ApplyHostedGatewayRewrite()
	if len(notes) != 1 {
		t.Fatalf("expected 1 rewrite note, got %v", notes)
	}
	if cfg.Models.FastTier.BaseURL != "http://api.deepseek.com.tsecbench.gw/v1" {
		t.Fatalf("unexpected fast rewritten URL %q", cfg.Models.FastTier.BaseURL)
	}
	if cfg.Models.DeepTier.BaseURL != "http://api.moonshot.cn.tsecbench.gw/v1" {
		t.Fatalf("unexpected deep URL %q", cfg.Models.DeepTier.BaseURL)
	}

	cfg.Platform.Mode = "mock"
	cfg.Models.FastTier.BaseURL = "https://api.deepseek.com/v1"
	if notes := cfg.ApplyHostedGatewayRewrite(); len(notes) != 0 || cfg.Models.FastTier.BaseURL != "https://api.deepseek.com/v1" {
		t.Fatalf("non-hosted mode must not rewrite URLs: notes=%v url=%q", notes, cfg.Models.FastTier.BaseURL)
	}
}

func TestModelEnvOverrides(t *testing.T) {
	t.Setenv("WITCHTRIAL_LLM_PROTOCOL", "openai")
	t.Setenv("WITCHTRIAL_LLM_BASE_URL", "http://api.deepseek.com.tsecbench.gw/v1")
	t.Setenv("WITCHTRIAL_LLM_MODEL", "deepseek-chat")
	t.Setenv("WITCHTRIAL_LLM_MAX_TOKENS", "16384")
	t.Setenv("WITCHTRIAL_LLM_CONTEXT_WINDOW", "65536")
	t.Setenv("WITCHTRIAL_DEEP_MODEL", "deepseek-reasoner")
	t.Setenv("WITCHTRIAL_FAST_API_KEY", "sk-fast")
	t.Setenv("WITCHTRIAL_DEEP_API_KEY_ENV", "WITCHTRIAL_DEEP_KEY")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, tier := range []ModelTierConfig{cfg.Models.FastTier, cfg.Models.DeepTier} {
		if tier.Protocol != "openai" {
			t.Fatalf("expected protocol openai, got %q", tier.Protocol)
		}
		if tier.BaseURL != "http://api.deepseek.com.tsecbench.gw/v1" {
			t.Fatalf("unexpected base_url %q", tier.BaseURL)
		}
		if tier.MaxTokens != 16384 || tier.ContextWindow != 65536 {
			t.Fatalf("unexpected limits: %+v", tier)
		}
	}
	if cfg.Models.FastTier.Model != "deepseek-chat" {
		t.Fatalf("unexpected fast model %q", cfg.Models.FastTier.Model)
	}
	if cfg.Models.DeepTier.Model != "deepseek-reasoner" {
		t.Fatalf("unexpected deep model %q", cfg.Models.DeepTier.Model)
	}
	if cfg.Models.FastTier.APIKey != "sk-fast" {
		t.Fatalf("unexpected fast api key %q", cfg.Models.FastTier.APIKey)
	}
	if cfg.Models.DeepTier.APIKeyEnv != "WITCHTRIAL_DEEP_KEY" {
		t.Fatalf("unexpected deep api_key_env %q", cfg.Models.DeepTier.APIKeyEnv)
	}
}

func TestHostedModelEnvAliasesAndDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "witchtrial.yaml")
	yamlData := `
platform:
  mode: "tsec"
  base_url: "http://platform.internal"
  token: "task-token"
models:
  fast_tier:
    protocol: "openai"
    model: ""
    base_url: ""
    api_key_env: "WITCHTRIAL_LLM_API_KEY"
  deep_tier:
    protocol: "openai"
    model: ""
    base_url: ""
    api_key_env: "WITCHTRIAL_LLM_API_KEY"
`
	if err := os.WriteFile(path, []byte(yamlData), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	t.Setenv("WITCHTRIAL_LLM_API_KEY", "")
	t.Setenv("WITCHTRIAL_LLM_BASE_URL", "")
	t.Setenv("WITCHTRIAL_LLM_MODEL", "")
	t.Setenv("WITCHTRIAL_LLM_PROTOCOL", "")
	t.Setenv("LLM_BASE_URL", "https://api.deepseek.com/v1")
	t.Setenv("LLM_MODEL", "deepseek-chat")
	t.Setenv("LLM_API_KEY", "Bearer 'sk-alias'")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Models.FastTier.BaseURL != "https://api.deepseek.com/v1" {
		t.Fatalf("unexpected base url %q", cfg.Models.FastTier.BaseURL)
	}
	if cfg.Models.FastTier.Model != "deepseek-chat" {
		t.Fatalf("unexpected model %q", cfg.Models.FastTier.Model)
	}
	if got := cfg.Models.FastTier.ResolveAPIKey(); got != "sk-alias" {
		t.Fatalf("expected sanitized key sk-alias, got %q", got)
	}

	t.Setenv("LLM_BASE_URL", "")
	t.Setenv("LLM_MODEL", "")
	t.Setenv("LLM_API_KEY", "sk-second")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.Models.FastTier.BaseURL != "http://api.deepseek.com.tsecbench.gw/v1" {
		t.Fatalf("expected default hosted base url, got %q", cfg.Models.FastTier.BaseURL)
	}
	if cfg.Models.FastTier.Model != "deepseek-flash" {
		t.Fatalf("expected default hosted model, got %q", cfg.Models.FastTier.Model)
	}
}

func TestModelEnvOverridesRejectInvalidNumber(t *testing.T) {
	t.Setenv("WITCHTRIAL_LLM_MAX_TOKENS", "not-a-number")
	if _, err := Load(""); err == nil {
		t.Fatal("expected validation error for invalid WITCHTRIAL_LLM_MAX_TOKENS")
	}
}

func TestMultiFlagProbeMultiplierValidation(t *testing.T) {
	cfg := Default()
	if cfg.Scheduler.MultiFlagProbeMultiplier != 2.0 {
		t.Fatalf("expected default multiplier 2.0, got %v", cfg.Scheduler.MultiFlagProbeMultiplier)
	}
	cfg.Scheduler.MultiFlagProbeMultiplier = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for zero multiplier")
	}
	cfg.Scheduler.MultiFlagProbeMultiplier = 10.1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for multiplier > 10")
	}
}
