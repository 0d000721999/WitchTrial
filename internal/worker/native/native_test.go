package native

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	actx "witchtrial-go/internal/context"
	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
	"witchtrial-go/internal/platform"
	"witchtrial-go/internal/platform/mock"
)

func TestAnthropicProviderProtocolAndCacheBreakpoints(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "msg_1",
			"role": "assistant",
			"content": [
				{"type": "text", "text": "checking"},
				{"type": "tool_use", "id": "tu_1", "name": "exec_shell", "input": {"cmd": "echo hi"}}
			],
			"stop_reason": "tool_use",
			"usage": {
				"input_tokens": 100,
				"cache_creation_input_tokens": 0,
				"cache_read_input_tokens": 4900,
				"output_tokens": 50
			}
		}`))
	}))
	defer srv.Close()

	tools, _ := StaticTools()
	p := NewAnthropicProvider(srv.URL, "test-key", srv.Client())
	resp, err := p.Complete(context.Background(), CompletionRequest{
		Model:        "claude-sonnet-4-6",
		SystemPrompt: actx.DefaultSystemPrompt,
		Tools:        tools,
		Messages: []Message{
			{Role: RoleUser, Content: "start", CacheControl: &CacheControl{Type: "ephemeral"}},
		},
		MaxTokens: 1024,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Usage.InputTokens != 5000 || resp.Usage.CacheReadTokens != 4900 {
		t.Fatalf("unexpected usage: %+v", resp.Usage)
	}
	if len(resp.Message.ToolCalls) != 1 || resp.Message.ToolCalls[0].Name != "exec_shell" {
		t.Fatalf("unexpected tool calls: %+v", resp.Message.ToolCalls)
	}

	rawTools, ok := gotBody["tools"].([]any)
	if !ok || len(rawTools) != 4 {
		t.Fatalf("expected 4 tools in payload, got %v", gotBody["tools"])
	}
	lastTool := rawTools[3].(map[string]any)
	if _, hasCC := lastTool["cache_control"]; !hasCC {
		t.Fatalf("expected BP#1 cache_control on last tool: %+v", lastTool)
	}

	pBad := NewAnthropicProvider(srv.URL, "wrong-key", srv.Client())
	_, err = pBad.Complete(context.Background(), CompletionRequest{Model: "claude-sonnet-4-6", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if !errors.Is(err, ErrAPIQuotaExhausted) {
		t.Fatalf("expected ErrAPIQuotaExhausted, got %v", err)
	}
}

func TestOpenAIProviderProtocol(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"quota"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices": [{
				"message": {
					"role": "assistant",
					"content": "",
					"tool_calls": [{
						"id": "call_1",
						"type": "function",
						"function": {"name": "submit_result", "arguments": "{\"value\":\"flag{ok}\",\"evidence\":\"step1\"}"}
					}]
				},
				"finish_reason": "tool_calls"
			}],
			"usage": {
				"prompt_tokens": 10000,
				"completion_tokens": 40,
				"prompt_tokens_details": {"cached_tokens": 9700}
			}
		}`))
	}))
	defer srv.Close()

	tools, _ := StaticTools()
	p := NewOpenAIProvider(srv.URL, "sk-test", srv.Client())
	resp, err := p.Complete(context.Background(), CompletionRequest{
		Model:          "gpt-5",
		SystemPrompt:   actx.DefaultSystemPrompt,
		Tools:          tools,
		Messages:       []Message{{Role: RoleUser, Content: "go"}},
		PrefixCacheKey: "witchtrial-c1",
	})
	if err != nil {
		t.Fatalf("OpenAI Complete: %v", err)
	}
	if resp.Usage.InputTokens != 10000 || resp.Usage.CacheReadTokens != 9700 {
		t.Fatalf("unexpected openai usage: %+v", resp.Usage)
	}
	if len(resp.Message.ToolCalls) != 1 || resp.Message.ToolCalls[0].Name != "submit_result" {
		t.Fatalf("unexpected tool calls: %+v", resp.Message.ToolCalls)
	}
}

func TestProviderEndpointNormalization(t *testing.T) {
	openAICases := map[string]string{
		"": defaultOpenAIBaseURL,
		"http://api.deepseek.com.tsecbench.gw/v1":                  "http://api.deepseek.com.tsecbench.gw/v1/chat/completions",
		"http://api.deepseek.com.tsecbench.gw/v1/":                 "http://api.deepseek.com.tsecbench.gw/v1/chat/completions",
		"http://api.deepseek.com.tsecbench.gw":                     "http://api.deepseek.com.tsecbench.gw/v1/chat/completions",
		"http://api.deepseek.com.tsecbench.gw/v1/chat/completions": "http://api.deepseek.com.tsecbench.gw/v1/chat/completions",
	}
	for in, want := range openAICases {
		if got := NormalizeOpenAIEndpointURL(in); got != want {
			t.Errorf("NormalizeOpenAIEndpointURL(%q) = %q, want %q", in, got, want)
		}
	}
	anthropicCases := map[string]string{
		"":                                      defaultAnthropicBaseURL,
		"http://api.anthropic.com.tsecbench.gw": "http://api.anthropic.com.tsecbench.gw/v1/messages",
		"http://api.anthropic.com.tsecbench.gw/v1":          "http://api.anthropic.com.tsecbench.gw/v1/messages",
		"http://api.anthropic.com.tsecbench.gw/v1/messages": "http://api.anthropic.com.tsecbench.gw/v1/messages",
	}
	for in, want := range anthropicCases {
		if got := NormalizeAnthropicEndpointURL(in); got != want {
			t.Errorf("NormalizeAnthropicEndpointURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenAIProviderNegotiatesTokenLimitsAndDropsPromptCacheKey(t *testing.T) {
	var mu sync.Mutex
	var seen []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		seen = append(seen, body)
		mu.Unlock()
		maxTok := 0
		if v, ok := body["max_tokens"].(float64); ok {
			maxTok = int(v)
		}
		if maxTok > 8192 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid max_tokens value, the valid range of max_tokens is [1, 8192]"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec_shell","arguments":"{\"cmd\":\"id\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	p := NewOpenAIProvider(srv.URL, "sk-test", srv.Client())
	resp, err := p.Complete(context.Background(), CompletionRequest{
		Model:          "deepseek-chat",
		Messages:       []Message{{Role: RoleUser, Content: "go"}},
		MaxTokens:      16384,
		PrefixCacheKey: "witchtrial-c1",
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if len(resp.Message.ToolCalls) != 1 {
		t.Fatalf("unexpected tool calls: %+v", resp.Message.ToolCalls)
	}

	mu.Lock()
	if len(seen) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 attempts (16384 then 8192), got %d", len(seen))
	}
	if _, has := seen[0]["prompt_cache_key"]; has {
		mu.Unlock()
		t.Fatal("non-standard prompt_cache_key must not be sent")
	}
	if got := int(seen[0]["max_tokens"].(float64)); got != 16384 {
		mu.Unlock()
		t.Fatalf("expected first attempt max_tokens=16384, got %d", got)
	}
	if got := int(seen[1]["max_tokens"].(float64)); got != 8192 {
		mu.Unlock()
		t.Fatalf("expected fallback max_tokens=8192, got %d", got)
	}
	seen = nil
	mu.Unlock()

	if _, err := p.Complete(context.Background(), CompletionRequest{
		Model:     "deepseek-chat",
		Messages:  []Message{{Role: RoleUser, Content: "go"}},
		MaxTokens: 16384,
	}); err != nil {
		t.Fatalf("second Complete: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || int(seen[0]["max_tokens"].(float64)) != 8192 {
		t.Fatalf("expected learned 8192 cap on subsequent call, got %+v", seen)
	}
}

func TestOpenAIProviderFallsBackToMaxCompletionTokens(t *testing.T) {
	var mu sync.Mutex
	var seen []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		seen = append(seen, body)
		mu.Unlock()
		if _, has := body["max_tokens"]; has {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	p := NewOpenAIProvider(srv.URL, "sk-test", srv.Client())
	if _, err := p.Complete(context.Background(), CompletionRequest{
		Model:     "gpt-5",
		Messages:  []Message{{Role: RoleUser, Content: "go"}},
		MaxTokens: 16384,
	}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(seen))
	}
	if _, has := seen[1]["max_completion_tokens"]; !has {
		t.Fatalf("expected max_completion_tokens fallback, got %+v", seen[1])
	}
}

func TestOpenAIProviderEndpointCandidates(t *testing.T) {
	cands := OpenAICandidateEndpoints("https://api.deepseek.com/v1")
	if len(cands) < 3 {
		t.Fatalf("expected multiple endpoint candidates, got %v", cands)
	}
	if cands[0] != "http://api.deepseek.com.tsecbench.gw/v1/chat/completions" {
		t.Fatalf("expected documented gateway endpoint first, got %q", cands[0])
	}
	foundRaw := false
	for _, c := range cands {
		if c == "https://api.deepseek.com/v1/chat/completions" {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Fatalf("expected transparent-hijack raw endpoint fallback, got %v", cands)
	}
	local := OpenAICandidateEndpoints("http://127.0.0.1:8080/v1")
	if local[0] != "http://127.0.0.1:8080/v1/chat/completions" {
		t.Fatalf("unexpected local candidates %v", local)
	}
}

func TestOpenAIProviderModelFallbackAndKeySanitize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["model"] == "bad-model" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"model bad-model not found"}}`))
			return
		}
		if body["model"] != "good-model" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"unexpected model"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec_shell","arguments":"{\"cmd\":\"id\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	p := NewOpenAIProvider(srv.URL, "Bearer sk-test", srv.Client())
	p.SetModelCandidates([]string{"bad-model", "good-model"})
	resp, err := p.Complete(context.Background(), CompletionRequest{
		Model:    "bad-model",
		Messages: []Message{{Role: RoleUser, Content: "go"}},
	})
	if err != nil {
		t.Fatalf("Complete with model fallback: %v", err)
	}
	if len(resp.Message.ToolCalls) != 1 || resp.Message.ToolCalls[0].Name != "exec_shell" {
		t.Fatalf("unexpected response: %+v", resp.Message)
	}
}

func TestOpenAIProviderPreservesReasoningContentAcrossToolTurns(t *testing.T) {
	turn := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		turn++
		var body struct {
			Messages []struct {
				Role             string `json:"role"`
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if turn == 2 {
			found := false
			for _, m := range body.Messages {
				if m.Role == "assistant" {
					if m.ReasoningContent != "step 1 chain of thought" {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"error":{"message":"Missing reasoning_content field in the assistant message"}}`))
						return
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("expected assistant message in turn 2")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if turn == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"step 1 chain of thought","tool_calls":[{"id":"c1","type":"function","function":{"name":"exec_shell","arguments":"{\"cmd\":\"id\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"done","reasoning_content":"step 2 chain of thought"},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":4}}`))
	}))
	defer srv.Close()

	p := NewOpenAIProvider(srv.URL, "sk-test", srv.Client())
	resp1, err := p.Complete(context.Background(), CompletionRequest{
		Model:    "deepseek-flash",
		Messages: []Message{{Role: RoleUser, Content: "solve"}},
		Tools:    []ToolDefinition{{Name: "exec_shell", Description: "run", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	if err != nil {
		t.Fatalf("turn 1: %v", err)
	}
	if resp1.Message.ReasoningContent != "step 1 chain of thought" {
		t.Fatalf("expected reasoning_content preserved, got %q", resp1.Message.ReasoningContent)
	}

	resp2, err := p.Complete(context.Background(), CompletionRequest{
		Model: "deepseek-flash",
		Messages: []Message{
			{Role: RoleUser, Content: "solve"},
			resp1.Message,
			{Role: RoleTool, ToolCallID: "c1", Content: "uid=0(root)"},
		},
		Tools: []ToolDefinition{{Name: "exec_shell", Description: "run", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	})
	if err != nil {
		t.Fatalf("turn 2 failed (reasoning_content not sent back?): %v", err)
	}
	if resp2.Message.Content != "done" || resp2.Message.ReasoningContent != "step 2 chain of thought" {
		t.Fatalf("unexpected turn 2 message: %+v", resp2.Message)
	}
}

func TestAPIErrorRateLimitClassification(t *testing.T) {
	if (&APIError{StatusCode: http.StatusTooManyRequests, Body: `{"error":"rate limit exceeded"}`}).IsQuotaOrAuth() {
		t.Fatal("plain 429 rate limit must remain retryable")
	}
	if !(&APIError{StatusCode: http.StatusTooManyRequests, Body: `{"error":"quota exhausted"}`}).IsQuotaOrAuth() {
		t.Fatal("429 quota exhaustion should remain fatal")
	}
	if !(&APIError{StatusCode: http.StatusUnauthorized, Body: `{"error":"bad key"}`}).IsQuotaOrAuth() {
		t.Fatal("401 must be treated as quota/auth")
	}
}

func TestNoToolCallTruncationRecoversWithoutEndingSlice(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1, StrictGuard: true})
	src := mock.New(1, []mock.ChallengeSpec{
		{
			Challenge: platform.Challenge{UniqueCode: "notool-1", Title: "NoTool", Category: "web", FlagCount: 1},
			Flags:     []string{"flag{notool}"},
		},
	}, mock.FaultConfig{})
	inst, err := src.StartChallenge(context.Background(), "notool-1")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	ledger, err := memory.OpenLedger(t.TempDir(), "notool-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	sawTruncationNudge := false
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			last := req.Messages[len(req.Messages)-1]
			if strings.Contains(last.Content, "hit the output limit") {
				sawTruncationNudge = true
			}
			switch call {
			case 1, 2, 3:
				return CompletionResponse{
					Message:    Message{Role: RoleAssistant, Content: "long reasoning was cut off"},
					Usage:      TokenUsage{InputTokens: 1000, OutputTokens: 512},
					StopReason: "length",
				}, nil
			case 4:
				return CompletionResponse{
					Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
						ID: "tc4", Name: "exec_shell", Arguments: `{"cmd":"echo probe"}`,
					}}},
					Usage:      TokenUsage{InputTokens: 1200, OutputTokens: 40},
					StopReason: "tool_calls",
				}, nil
			default:
				return CompletionResponse{
					Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
						ID: "tc5", Name: "submit_result", Arguments: `{"value":"flag{notool}","evidence":"episodes.log:L1"}`,
					}}},
					Usage:      TokenUsage{InputTokens: 1400, OutputTokens: 30},
					StopReason: "tool_calls",
				}, nil
			}
		},
	}
	sh := &fakeShell{fn: func(cmd string) ShellResult {
		return ShellResult{Output: []byte("probe ok\n"), ExitCode: 0, DurationMs: 1}
	}}
	w, err := NewWorker(rt, prov, sh, src, nil, WorkerConfig{
		Model:     "deepseek-v4.1-flash",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "notool-1", Title: "NoTool", Category: "web", FlagCount: 1},
		Instance:  inst,
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if !out.Solved || out.StopReason != "solved" {
		t.Fatalf("expected solved after bounded no-tool recovery, got %+v", out)
	}
	if out.EpochsCompleted != 1 {
		t.Fatalf("expected 1 rotation before recovery, got %d", out.EpochsCompleted)
	}
	if !sawTruncationNudge {
		t.Fatal("expected a truncation-specific corrective nudge")
	}
	if !strings.Contains(out.LastHandoffPath, "HANDOFF_r1.md") {
		t.Fatalf("expected archived fallback handoff, got %q", out.LastHandoffPath)
	}
	handoff, err := ledger.LatestHandoff()
	if err != nil {
		t.Fatalf("LatestHandoff: %v", err)
	}
	if !strings.Contains(handoff, "no_tool_call") {
		t.Fatalf("expected fallback handoff to record no_tool_call, got %q", handoff)
	}
}

type scriptedProvider struct {
	mu       sync.Mutex
	protocol string
	step     int
	fn       func(step int, req CompletionRequest) (CompletionResponse, error)
}

func (s *scriptedProvider) Name() string     { return "scripted" }
func (s *scriptedProvider) Protocol() string { return s.protocol }
func (s *scriptedProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	s.mu.Lock()
	s.step++
	cur := s.step
	s.mu.Unlock()
	return s.fn(cur, req)
}

type fakeShell struct {
	fn func(cmd string) ShellResult
}

func (f *fakeShell) Exec(_ context.Context, _ string, command string, _ time.Duration) (ShellResult, error) {
	return f.fn(command), nil
}

func TestWorkerReActLoopEpochRotationAndCacheRatio(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 10_000_000, MaxSlots: 3, StrictGuard: true})
	src := mock.New(3, []mock.ChallengeSpec{
		{
			Challenge:     platform.Challenge{UniqueCode: "web-rot", Title: "Web Rot", Category: "web"},
			ContainerAddr: []string{"127.0.0.1:9000"},
			Flags:         []string{"flag{rotated_ok}"},
		},
	}, mock.FaultConfig{})

	inst, err := src.StartChallenge(context.Background(), "web-rot")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	ledger, err := memory.OpenLedger(t.TempDir(), "web-rot")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	rotations := 0
	rt.Bus().Subscribe(core.EventEpochRotated, func(_ context.Context, _ core.Event) {
		rotations++
	})

	// 5-step epoch limit forces hot-cache rotation after step 5, then solves on epoch 2.
	prov := &scriptedProvider{
		protocol: "anthropic",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			// Check if this is the hot-cache compaction prompt.
			last := req.Messages[len(req.Messages)-1]
			if strings.Contains(last.Content, "Epoch boundary reached") {
				return CompletionResponse{
					Message: Message{Role: RoleAssistant, Content: "1. Verified Facts: offset=0xdeadbeef (episodes.log:L3)\n5. Next Concrete Action: echo flag"},
					Usage:   TokenUsage{InputTokens: 20000, CacheReadTokens: 19600, OutputTokens: 120},
				}, nil
			}
			if call <= 5 {
				return CompletionResponse{
					Message: Message{
						Role: RoleAssistant,
						ToolCalls: []ToolCall{{
							ID:        fmt.Sprintf("tc_%d", call),
							Name:      "exec_shell",
							Arguments: fmt.Sprintf(`{"cmd":"probe %d"}`, call),
						}},
					},
					Usage: TokenUsage{InputTokens: 10000, CacheReadTokens: 9600, OutputTokens: 80},
				}, nil
			}
			// Epoch 2 must contain HANDOFF_latest.md content in bootstrap message.
			if !strings.Contains(req.Messages[0].Content, "offset=0xdeadbeef") {
				return CompletionResponse{}, fmt.Errorf("epoch 2 bootstrap lost handoff fact: %s", req.Messages[0].Content)
			}
			return CompletionResponse{
				Message: Message{
					Role: RoleAssistant,
					ToolCalls: []ToolCall{{
						ID:        "tc_sub",
						Name:      "submit_result",
						Arguments: `{"value":"flag{rotated_ok}","evidence":"episodes.log:L3"}`,
					}},
				},
				Usage: TokenUsage{InputTokens: 6000, CacheReadTokens: 5800, OutputTokens: 60},
			}, nil
		},
	}

	sh := &fakeShell{fn: func(cmd string) ShellResult {
		return ShellResult{Output: []byte("output for " + cmd), ExitCode: 0, DurationMs: 5}
	}}

	rotCfg := actx.DefaultRotationConfig()
	rotCfg.MaxSteps = 5
	w, err := NewWorker(rt, prov, sh, src, nil, WorkerConfig{
		Model:     "claude-sonnet-4-6",
		MaxTokens: 1024,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  rotCfg,
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "web-rot", Title: "Web Rot", Category: "web", FlagCount: 1},
		Instance:  inst,
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if !out.Solved || out.StopReason != "solved" {
		t.Fatalf("expected solved outcome, got %+v", out)
	}
	if rotations != 1 {
		t.Fatalf("expected 1 epoch rotation, got %d", rotations)
	}
	if ratio := rt.Snapshot().CacheHitRatio(); ratio < 0.95 {
		t.Fatalf("expected cache hit ratio >= 0.95, got %.4f", ratio)
	}
}

func TestWrapUpLeadScalesWithSlice(t *testing.T) {
	cases := []struct {
		slice time.Duration
		want  time.Duration
	}{
		{slice: 10 * time.Second, want: 5 * time.Second},
		{slice: 60 * time.Second, want: 12 * time.Second},
		{slice: 600 * time.Second, want: 45 * time.Second},
	}
	for _, tc := range cases {
		if got := wrapUpLead(tc.slice); got != tc.want {
			t.Fatalf("wrapUpLead(%v)=%v, want %v", tc.slice, got, tc.want)
		}
	}
}

func TestMultiFlagSubmissionKeepsWorkerRunning(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1, StrictGuard: true})
	src := mock.New(1, []mock.ChallengeSpec{
		{
			Challenge: platform.Challenge{UniqueCode: "multi-1", Title: "Multi", Category: "web", FlagCount: 2},
			Flags:     []string{"flag{one}", "flag{two}"},
		},
	}, mock.FaultConfig{})
	inst, err := src.StartChallenge(context.Background(), "multi-1")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	ledger, err := memory.OpenLedger(t.TempDir(), "multi-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	sawMultiFlag := false
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			if call == 2 {
				last := req.Messages[len(req.Messages)-1]
				if !strings.Contains(last.Content, "[MULTI-FLAG]") || !strings.Contains(last.Content, "remaining=1") {
					return CompletionResponse{}, fmt.Errorf("expected multi-flag continuation hint, got %q", last.Content)
				}
				sawMultiFlag = true
			}
			value := "flag{one}"
			if call > 1 {
				value = "flag{two}"
			}
			args, _ := json.Marshal(SubmitResultArgs{Value: value, Evidence: "episodes.log:L1"})
			return CompletionResponse{
				Message: Message{
					Role: RoleAssistant,
					ToolCalls: []ToolCall{{
						ID:        fmt.Sprintf("tc_%d", call),
						Name:      "submit_result",
						Arguments: string(args),
					}},
				},
				Usage: TokenUsage{InputTokens: 1000, CacheReadTokens: 900, OutputTokens: 20},
			}, nil
		},
	}
	w, err := NewWorker(rt, prov, &fakeShell{fn: func(string) ShellResult { return ShellResult{} }}, src, nil, WorkerConfig{
		Model:     "gpt-5",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "multi-1", Title: "Multi", Category: "web", FlagCount: 2},
		Instance:  inst,
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if !out.Solved || out.CorrectFlags != 2 || out.TotalFlags != 2 {
		t.Fatalf("expected solved 2/2, got %+v", out)
	}
	if !sawMultiFlag {
		t.Fatal("expected worker to surface multi-flag continuation hint after first accepted flag")
	}
}

func TestWorkerStallGuardForcesHandoff(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 3})
	ledger, err := memory.OpenLedger(t.TempDir(), "stalled-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	sawNudge := false
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			last := req.Messages[len(req.Messages)-1]
			if strings.Contains(last.Content, "Epoch boundary reached") {
				return CompletionResponse{Message: Message{Role: RoleAssistant, Content: "stalled handoff"}}, nil
			}
			if strings.Contains(last.Content, "[STALL GUARD]") {
				sawNudge = true
			}
			return CompletionResponse{
				Message: Message{
					Role: RoleAssistant,
					ToolCalls: []ToolCall{{
						ID:        fmt.Sprintf("tc_%d", call),
						Name:      "exec_shell",
						Arguments: `{"cmd":"curl http://bad"}`,
					}},
				},
				Usage: TokenUsage{InputTokens: 1000, CacheReadTokens: 960, OutputTokens: 20},
			}, nil
		},
	}

	sh := &fakeShell{fn: func(_ string) ShellResult {
		return ShellResult{Output: []byte("connection refused"), ExitCode: 7}
	}}

	w, err := NewWorker(rt, prov, sh, nil, nil, WorkerConfig{
		Model:     "gpt-5",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "stalled-1", Title: "Stall", Category: "web", FlagCount: 1},
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if out.StopReason != "stalled" {
		t.Fatalf("expected StopReason=stalled, got %+v", out)
	}
	if !sawNudge {
		t.Fatal("expected stall guard nudge at step 3 before handoff at step 6")
	}
}

func TestWorkerHotCacheExtendInPlaceAndNoWrapUpSpiral(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1, StrictGuard: true})
	var rotEvents []core.Event
	rt.Bus().Subscribe(core.EventEpochRotated, func(_ context.Context, ev core.Event) {
		rotEvents = append(rotEvents, ev)
	})
	ledger, err := memory.OpenLedger(t.TempDir(), "hot-ext-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	step := 0
	sawWrapUp := false
	maxMsgsSeen := 0
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			last := req.Messages[len(req.Messages)-1]
			if strings.Contains(last.Content, "Epoch boundary reached") {
				return CompletionResponse{
					Message: Message{Role: RoleAssistant, Content: "# Handoff\ncompact summary"},
					Usage:   TokenUsage{InputTokens: 20000, CacheReadTokens: 19500, OutputTokens: 120},
				}, nil
			}
			if len(req.Messages) > maxMsgsSeen {
				maxMsgsSeen = len(req.Messages)
			}
			if strings.Contains(last.Content, "[WRAP-UP SIGNAL]") {
				sawWrapUp = true
				return CompletionResponse{
					Message: Message{
						Role: RoleAssistant,
						ToolCalls: []ToolCall{{
							ID:        fmt.Sprintf("ho_%d", call),
							Name:      "handoff",
							Arguments: `{"status":"progress","facts":["probed"],"open_intents":["continue"],"next_step":"next"}`,
						}},
					},
					Usage: TokenUsage{InputTokens: 18000, CacheReadTokens: 17500, OutputTokens: 60},
				}, nil
			}
			step++
			return CompletionResponse{
				Message: Message{
					Role: RoleAssistant,
					ToolCalls: []ToolCall{{
						ID:        fmt.Sprintf("sh_%d", call),
						Name:      "exec_shell",
						Arguments: fmt.Sprintf(`{"cmd":"python3 step-%d.py"}`, step),
					}},
				},
				Usage: TokenUsage{InputTokens: int64(2000 * step), CacheReadTokens: int64(1900 * (step - 1)), OutputTokens: 40},
			}, nil
		},
	}

	sh := &fakeShell{fn: func(cmd string) ShellResult {
		time.Sleep(180 * time.Millisecond)
		return ShellResult{Output: []byte(cmd + "\n"), ExitCode: 0}
	}}

	w, err := NewWorker(rt, prov, sh, nil, nil, WorkerConfig{
		Model:     "deepseek-v4.1-flash",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}

	extendCalls := 0
	out, err := w.Run(context.Background(), RunParams{
		Challenge:     platform.Challenge{UniqueCode: "hot-ext-1", Title: "HotExt", Category: "web", FlagCount: 1},
		Ledger:        ledger,
		SliceDeadline: time.Now().Add(300 * time.Millisecond), // step 1 sleeps 180ms -> <=150ms left -> triggers hot extend
		TierName:      "fast_tier",
		OnExtendSlice: func(cur RunOutcome) (time.Time, bool) {
			extendCalls++
			if extendCalls == 1 {
				// Extend by 400ms (>200ms lead): step 1 finishes cleanly with no wrap-up;
				// step 2 sleeps 180ms -> <=200ms left -> calls OnExtendSlice again -> denied -> wrap-up fires cleanly.
				return time.Now().Add(400 * time.Millisecond), true
			}
			return time.Time{}, false
		},
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if extendCalls != 2 {
		t.Fatalf("expected 2 OnExtendSlice calls (1 grant, 1 deny), got %d", extendCalls)
	}
	if !sawWrapUp {
		t.Fatal("expected wrap-up signal only after extension was denied")
	}
	if out.StopReason != "handoff" {
		t.Fatalf("expected clean StopReason=handoff after near-deadline wrap-up, got %+v", out)
	}
	if out.EpochsCompleted != 1 || len(rotEvents) != 1 {
		t.Fatalf("expected exactly 1 rotation (no wrap-up spiral), epochs=%d events=%d", out.EpochsCompleted, len(rotEvents))
	}
	if maxMsgsSeen < 5 {
		t.Fatalf("expected messages to grow continuously across hot extension, maxMsgsSeen=%d", maxMsgsSeen)
	}
	if inTok, _ := rotEvents[0].Payload["input_tokens"].(int64); inTok != 20000 {
		t.Fatalf("expected compaction input_tokens=20000 on EventEpochRotated, got %+v", rotEvents[0].Payload)
	}
}

func TestMultiFlagRejectsPrematureHandoffDone(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1})
	src := mock.New(1, []mock.ChallengeSpec{
		{
			Challenge: platform.Challenge{UniqueCode: "mf-done", Title: "MF", Category: "web", FlagCount: 2},
			Flags:     []string{"flag{1}", "flag{2}"},
		},
	}, mock.FaultConfig{})
	inst, err := src.StartChallenge(context.Background(), "mf-done")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	ledger, err := memory.OpenLedger(t.TempDir(), "mf-done")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	sawRejectedDone := false
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			last := req.Messages[len(req.Messages)-1]
			if strings.Contains(last.Content, "handoff status=done rejected") {
				sawRejectedDone = true
			}
			switch call {
			case 1:
				return CompletionResponse{Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
					ID: "s1", Name: "submit_result", Arguments: `{"value":"flag{1}","evidence":"step 1"}`,
				}}}, Usage: TokenUsage{InputTokens: 1000, CacheReadTokens: 0, OutputTokens: 20}}, nil
			case 2:
				return CompletionResponse{Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
					ID: "h1", Name: "handoff", Arguments: `{"status":"done","facts":["f1"],"open_intents":[],"next_step":"none"}`,
				}}}, Usage: TokenUsage{InputTokens: 1200, CacheReadTokens: 1000, OutputTokens: 20}}, nil
			default:
				return CompletionResponse{Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
					ID: "s2", Name: "submit_result", Arguments: `{"value":"flag{2}","evidence":"step 3"}`,
				}}}, Usage: TokenUsage{InputTokens: 1400, CacheReadTokens: 1200, OutputTokens: 20}}, nil
			}
		},
	}

	w, err := NewWorker(rt, prov, nil, src, nil, WorkerConfig{
		Model:     "deepseek-v4.1-flash",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "mf-done", Title: "MF", Category: "web", FlagCount: 2},
		Instance:  inst,
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if !sawRejectedDone {
		t.Fatal("expected premature handoff status=done to be rejected while flags remain")
	}
	if !out.Solved || out.CorrectFlags != 2 {
		t.Fatalf("expected solved 2/2 after rejection, got %+v", out)
	}
}

func TestInferCommandTimeoutAndSubstantiveProgress(t *testing.T) {
	cases := []struct {
		cmd      string
		expected int
	}{
		{"timeout 280 python3 solve.py", 285},
		{"timeout 5m python3 solve.py", 300},
		{"timeout 20 nc host 80", 60},
		{"FOO=1 timeout -k 5 120 ./exploit", 125},
		{"timeout -s KILL 100 nc host 80", 105},
		{"python3 exploit.py", 60},
		{"gtimeout 90 ./run", 95},
	}
	for _, tc := range cases {
		if got := inferCommandTimeoutSec(tc.cmd, 60, 300); got != tc.expected {
			t.Errorf("inferCommandTimeoutSec(%q) = %d, want %d", tc.cmd, got, tc.expected)
		}
	}

	progressCases := []struct {
		cmd  string
		want bool
	}{
		{"ls -la; cat facts.jsonl; tail -n 50 episodes.log", false},
		{"pwd; which objdump; sleep 10", false},
		{"sleep 30 && which python3", false},
		{"timeout 30 skillctl search http", false},
		{"mcpctl list; mcpctl tools gdb-mcp", false},
		{"cat artifacts/flag.txt", true},
		{"timeout 30 curl -s http://target/", true},
		{"timeout 30 python3 exploit.py", true},
		{"sed -n '1,40p' artifacts/cmd_1_2.log", true},
		{"cd artifacts && ./validator AAAA", true},
	}
	for _, tc := range progressCases {
		if got := isSubstantiveCommand(tc.cmd, []byte("ok\n")); got != tc.want {
			t.Errorf("isSubstantiveCommand(%q) = %v, want %v", tc.cmd, got, tc.want)
		}
	}
	if isSubstantiveCommand("curl http://target/", nil) {
		t.Fatal("empty output must not count as progress")
	}

	if hint := shellFailureHints(126, []byte("cannot execute binary file: Exec format error")); !strings.Contains(hint, "wsl -e") {
		t.Fatalf("expected WSL hint on Exec format error, got %q", hint)
	}
	hint := shellFailureHints(127, []byte("bash: strings: command not found"))
	if !strings.Contains(hint, "HINT") {
		t.Fatalf("expected missing-command hint, got %q", hint)
	}
	if runtime.GOOS == "windows" && !strings.Contains(hint, "wsl -e") {
		t.Fatalf("expected WSL mention on Windows, got %q", hint)
	}
}

func TestEnvironmentProbeNoteFormatting(t *testing.T) {
	set := parseEnvToolSet("objdump\nreadelf\nstrings\nwsl\nPY:pwn capstone elftools\n")
	note := formatEnvironmentNote(set)
	for _, want := range []string{"available=[objdump, readelf, strings]", "python_modules=[pwn, capstone, elftools]", "WSL bridge"} {
		if !strings.Contains(note, want) {
			t.Fatalf("environment note missing %q: %s", want, note)
		}
	}
	if !strings.Contains(note, "missing=[") || !strings.Contains(note, "gdb") {
		t.Fatalf("expected missing tool list to mention gdb, got: %s", note)
	}
}

func TestHandoffPersistsNextStepAndRequiresProgressContent(t *testing.T) {
	rt := core.NewRuntime(core.RuntimeOptions{MaxTokenBudget: 1_000_000, MaxSlots: 1})
	src := mock.New(1, []mock.ChallengeSpec{
		{
			Challenge: platform.Challenge{UniqueCode: "handoff-1", Title: "Handoff", Category: "web", FlagCount: 1},
			Flags:     []string{"flag{handoff}"},
		},
	}, mock.FaultConfig{})
	inst, err := src.StartChallenge(context.Background(), "handoff-1")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	ledger, err := memory.OpenLedger(t.TempDir(), "handoff-1")
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	prov := &scriptedProvider{
		protocol: "openai",
		fn: func(call int, req CompletionRequest) (CompletionResponse, error) {
			switch call {
			case 1:
				return CompletionResponse{Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
					ID: "h1", Name: "handoff", Arguments: `{"status":"blocked","facts":["internal host 172.18.0.2:6379 reachable via RCE"],"open_intents":["reuse redis password against OA"],"next_step":"python3 artifacts/redis_enum.py"}`,
				}}}, Usage: TokenUsage{InputTokens: 1000, CacheReadTokens: 0, OutputTokens: 30}}, nil
			case 2:
				// Compaction call for the hot-cache handoff memo.
				return CompletionResponse{Message: Message{Role: RoleAssistant, Content: "# handoff memo"}, Usage: TokenUsage{InputTokens: 1200, CacheReadTokens: 1000, OutputTokens: 30}}, nil
			default:
				return CompletionResponse{Message: Message{Role: RoleAssistant, ToolCalls: []ToolCall{{
					ID: "s1", Name: "submit_result", Arguments: `{"value":"flag{handoff}","evidence":"step 1"}`,
				}}}, Usage: TokenUsage{InputTokens: 1500, CacheReadTokens: 1200, OutputTokens: 20}}, nil
			}
		},
	}
	w, err := NewWorker(rt, prov, nil, src, nil, WorkerConfig{
		Model:     "deepseek-v4.1-flash",
		MaxTokens: 512,
		Budget:    actx.DefaultBudgetConfig(),
		Rotation:  actx.DefaultRotationConfig(),
		LoopGuard: DefaultLoopGuardConfig(),
	})
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	out, err := w.Run(context.Background(), RunParams{
		Challenge: platform.Challenge{UniqueCode: "handoff-1", Title: "Handoff", Category: "web", FlagCount: 1},
		Instance:  inst,
		Ledger:    ledger,
		TierName:  "fast_tier",
	})
	if err != nil {
		t.Fatalf("Worker.Run: %v", err)
	}
	if out.StopReason != "handoff" {
		t.Fatalf("expected StopReason=handoff after blocked handoff, got %+v", out)
	}
	facts, err := ledger.ActiveFacts(10)
	if err != nil {
		t.Fatalf("ActiveFacts: %v", err)
	}
	var combined strings.Builder
	for _, f := range facts {
		combined.WriteString(f.Content)
		combined.WriteByte('\n')
	}
	for _, want := range []string{"Next step: python3 artifacts/redis_enum.py", "reuse redis password against OA"} {
		if !strings.Contains(combined.String(), want) {
			t.Fatalf("expected facts.jsonl to contain %q, got:\n%s", want, combined.String())
		}
	}
}

func TestStallTrackerOscillationAndLowYield(t *testing.T) {
	var st stallTracker
	// A -> B -> A -> B -> A oscillation within the sliding window of 6.
	if got := st.observe("cmdA", 1, []byte("errA")); got != 1 {
		t.Fatalf("step 1: got %d, want 1", got)
	}
	if got := st.observe("cmdB", 1, []byte("errB")); got != 1 {
		t.Fatalf("step 2: got %d, want 1", got)
	}
	if got := st.observe("cmdA", 1, []byte("errA")); got != 2 {
		t.Fatalf("step 3 (oscillation A): got %d, want 2", got)
	}
	if got := st.observe("cmdB", 1, []byte("errB")); got != 2 {
		t.Fatalf("step 4 (oscillation B): got %d, want 2", got)
	}
	if got := st.observe("cmdA", 1, []byte("errA")); got != 3 {
		t.Fatalf("step 5 (3rd A in window): got %d, want 3", got)
	}

	// Low-yield streak counter resets on substantive progress.
	for i := 1; i <= 8; i++ {
		if got := st.observeYield(false); got != i {
			t.Fatalf("lowYield step %d: got %d", i, got)
		}
	}
	if got := st.observeYield(true); got != 0 {
		t.Fatalf("expected lowYield reset to 0, got %d", got)
	}
	st.reset()
	if got := st.observe("cmdA", 1, []byte("errA")); got != 1 {
		t.Fatalf("after reset: got %d, want 1", got)
	}
}

func TestFormatEnvNoteIncludesWordlistsAndCVELib(t *testing.T) {
	set := parseEnvToolSet("python3\nnuclei\nobjdump\nPY:pwn requests\nWL:/opt/witchtrial/wordlists\nCVE:/root/nuclei-templates/http/cves\n")
	note := formatEnvironmentNote(set)
	if !strings.Contains(note, "wordlists=/opt/witchtrial/wordlists") {
		t.Fatalf("expected wordlists path in env note, got: %s", note)
	}
	if !strings.Contains(note, "cve_lib=/root/nuclei-templates/http/cves") {
		t.Fatalf("expected cve library path in env note, got: %s", note)
	}
	if !strings.Contains(note, "witchtrial-cve") {
		t.Fatalf("expected lookup hint in env note, got: %s", note)
	}
}
