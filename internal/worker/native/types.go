package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

type CacheControl struct {
	Type string `json:"type"` // fixed "ephemeral"
}

type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"` // frozen at startup
}

type ToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // compact raw JSON string
}

type Message struct {
	Role             Role          `json:"role"`
	Content          string        `json:"content,omitempty"`
	ReasoningContent string        `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall    `json:"tool_calls,omitempty"`
	ToolCallID       string        `json:"tool_call_id,omitempty"`
	CacheControl     *CacheControl `json:"cache_control,omitempty"` // serialized for Anthropic only
}

type TokenUsage struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheCreationTokens int64 `json:"cache_creation_tokens"`
	CacheReadTokens     int64 `json:"cache_read_tokens"`
}

type CompletionRequest struct {
	Model          string
	SystemPrompt   string // byte-frozen L0 prefix
	Tools          []ToolDefinition
	Messages       []Message
	MaxTokens      int
	Temperature    float64
	PrefixCacheKey string // optional gateway routing affinity key
}

type CompletionResponse struct {
	Message    Message
	Usage      TokenUsage
	StopReason string
	LatencyMs  int64
}

type LLMProvider interface {
	Name() string
	Protocol() string // "anthropic" | "openai"
	Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
}

// APIError represents an HTTP error from an upstream LLM provider.
type APIError struct {
	Provider   string
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s api error (status %d): %s", e.Provider, e.StatusCode, e.Body)
}

// IsQuotaOrAuth reports whether this error indicates an exhausted/invalid API key
// that should trigger watchdog key rotation (exit code 75).
func (e *APIError) IsQuotaOrAuth() bool {
	if e.StatusCode == 401 || e.StatusCode == 402 || e.StatusCode == 403 {
		return true
	}
	if e.StatusCode == 429 {
		lower := strings.ToLower(e.Body)
		for _, marker := range []string{"quota", "insufficient", "credit", "balance", "exhaust", "billing", "auth"} {
			if strings.Contains(lower, marker) {
				return true
			}
		}
	}
	return false
}

var ErrAPIQuotaExhausted = errors.New("native: api quota or auth exhausted")

func sanitizeAPIKey(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, "\"'")
	if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return strings.Trim(v, "\"'")
}

type LoopGuardConfig struct {
	MaxStepsPerEpoch      int
	SoftTokenRatio        float64
	HardTokenCap          int64
	DefaultCmdTimeoutSec  int
	MaxCmdTimeoutSec      int
	RepeatErrorNudgeAt    int
	RepeatErrorHandoffAt  int
	MaxConsecutiveAPIErrs int
}

func DefaultLoopGuardConfig() LoopGuardConfig {
	return LoopGuardConfig{
		MaxStepsPerEpoch:      40,
		SoftTokenRatio:        0.65,
		HardTokenCap:          160000,
		DefaultCmdTimeoutSec:  60,
		MaxCmdTimeoutSec:      300,
		RepeatErrorNudgeAt:    3,
		RepeatErrorHandoffAt:  6,
		MaxConsecutiveAPIErrs: 4,
	}
}

type HelperRequest struct {
	ChallengeID   string   `json:"challenge_id"`
	Goal          string   `json:"goal"`
	EvidencePaths []string `json:"evidence_paths"`
	StopCondition string   `json:"stop_condition"`
	BudgetSteps   int      `json:"budget_steps"`
	WorkDir       string   `json:"work_dir"`
}

type HelperResult struct {
	Allowed       bool     `json:"allowed"`
	DenyReason    string   `json:"deny_reason,omitempty"`
	Conclusion    string   `json:"conclusion,omitempty"`
	EvidencePaths []string `json:"evidence_paths,omitempty"`
	Unresolved    []string `json:"unresolved,omitempty"`
	StepsUsed     int      `json:"steps_used,omitempty"`
}

type HelperRunner interface {
	RunHelper(ctx context.Context, req HelperRequest) (HelperResult, error)
}

type RunOutcome struct {
	ChallengeID     string
	Solved          bool
	CorrectFlags    int
	TotalFlags      int
	HasProgress     bool
	StepsExecuted   int
	EpochsCompleted int
	LastHandoffPath string
	StopReason      string // solved | handoff | slice_expired | stalled | budget_exhausted | context_canceled | api_error
	QuotaExhausted  bool
	Duration        time.Duration
}
