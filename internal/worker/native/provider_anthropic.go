package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com/v1/messages"
	defaultAnthropicVersion = "2023-06-01"
)

type AnthropicProvider struct {
	baseURL string
	apiKey  string
	version string
	client  *http.Client
}

func NewAnthropicProvider(baseURL, apiKey string, client *http.Client) *AnthropicProvider {
	baseURL = NormalizeAnthropicEndpointURL(baseURL)
	if client == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		client = &http.Client{
			Timeout: 180 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				DialContext:         dialer.DialContext,
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	return &AnthropicProvider{
		baseURL: baseURL,
		apiKey:  sanitizeAPIKey(apiKey),
		version: defaultAnthropicVersion,
		client:  client,
	}
}

// NormalizeAnthropicEndpointURL accepts either a full Messages endpoint
// (http://host/v1/messages), a gateway base URL (http://host/v1), or a bare
// gateway host and returns the full Messages endpoint.
func NormalizeAnthropicEndpointURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultAnthropicBaseURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	path := strings.TrimRight(parsed.Path, "/")
	switch {
	case strings.HasSuffix(path, "/messages"):
		parsed.Path = path
	case path == "" || path == "/":
		parsed.Path = "/v1/messages"
	case strings.HasSuffix(path, "/v1"):
		parsed.Path = path + "/messages"
	default:
		parsed.Path = path + "/v1/messages"
	}
	return parsed.String()
}

func (p *AnthropicProvider) Name() string     { return "anthropic" }
func (p *AnthropicProvider) Protocol() string { return "anthropic" }

type anthropicSystemBlock struct {
	Type         string        `json:"type"`
	Text         string        `json:"text"`
	CacheControl *CacheControl `json:"cache_control,omitempty"`
}

type anthropicTool struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"input_schema"`
	CacheControl *CacheControl   `json:"cache_control,omitempty"`
}

type anthropicContentBlock struct {
	Type         string          `json:"type"`
	Text         string          `json:"text,omitempty"`
	ID           string          `json:"id,omitempty"`
	Name         string          `json:"name,omitempty"`
	Input        json.RawMessage `json:"input,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	Content      string          `json:"content,omitempty"`
	CacheControl *CacheControl   `json:"cache_control,omitempty"`
}

type anthropicMessage struct {
	Role    string                  `json:"role"`
	Content []anthropicContentBlock `json:"content"`
}

type anthropicRequest struct {
	Model       string                 `json:"model"`
	MaxTokens   int                    `json:"max_tokens"`
	Temperature float64                `json:"temperature"`
	System      []anthropicSystemBlock `json:"system,omitempty"`
	Tools       []anthropicTool        `json:"tools,omitempty"`
	Messages    []anthropicMessage     `json:"messages"`
}

type anthropicResponse struct {
	ID         string                  `json:"id"`
	Role       string                  `json:"role"`
	Content    []anthropicContentBlock `json:"content"`
	StopReason string                  `json:"stop_reason"`
	Usage      struct {
		InputTokens              int64 `json:"input_tokens"`
		OutputTokens             int64 `json:"output_tokens"`
		CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
		CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
	} `json:"usage"`
}

func (p *AnthropicProvider) BuildRequestPayload(req CompletionRequest) ([]byte, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}

	payload := anthropicRequest{
		Model:       req.Model,
		MaxTokens:   maxTokens,
		Temperature: req.Temperature,
	}

	// BP#1: anchor at the end of the frozen L0 prefix (last tool if tools present, else system block).
	if req.SystemPrompt != "" {
		block := anthropicSystemBlock{
			Type: "text",
			Text: req.SystemPrompt,
		}
		if len(req.Tools) == 0 {
			block.CacheControl = &CacheControl{Type: "ephemeral"}
		}
		payload.System = []anthropicSystemBlock{block}
	}

	if len(req.Tools) > 0 {
		payload.Tools = make([]anthropicTool, len(req.Tools))
		for i, t := range req.Tools {
			at := anthropicTool{
				Name:        t.Name,
				Description: t.Description,
				InputSchema: t.InputSchema,
			}
			if i == len(req.Tools)-1 {
				at.CacheControl = &CacheControl{Type: "ephemeral"}
			}
			payload.Tools[i] = at
		}
	}

	// Convert messages, grouping consecutive tool results into a single user message per Anthropic spec.
	payload.Messages = make([]anthropicMessage, 0, len(req.Messages))
	for _, m := range req.Messages {
		switch m.Role {
		case RoleUser:
			blk := anthropicContentBlock{
				Type:         "text",
				Text:         m.Content,
				CacheControl: m.CacheControl,
			}
			payload.Messages = append(payload.Messages, anthropicMessage{
				Role:    "user",
				Content: []anthropicContentBlock{blk},
			})
		case RoleTool:
			blk := anthropicContentBlock{
				Type:         "tool_result",
				ToolUseID:    m.ToolCallID,
				Content:      m.Content,
				CacheControl: m.CacheControl,
			}
			if n := len(payload.Messages); n > 0 && payload.Messages[n-1].Role == "user" && len(payload.Messages[n-1].Content) > 0 && payload.Messages[n-1].Content[0].Type == "tool_result" {
				payload.Messages[n-1].Content = append(payload.Messages[n-1].Content, blk)
			} else {
				payload.Messages = append(payload.Messages, anthropicMessage{
					Role:    "user",
					Content: []anthropicContentBlock{blk},
				})
			}
		case RoleAssistant:
			blocks := make([]anthropicContentBlock, 0, 1+len(m.ToolCalls))
			if m.Content != "" {
				blocks = append(blocks, anthropicContentBlock{
					Type: "text",
					Text: m.Content,
				})
			}
			for _, tc := range m.ToolCalls {
				rawArgs := json.RawMessage(tc.Arguments)
				if len(bytes.TrimSpace(rawArgs)) == 0 {
					rawArgs = json.RawMessage("{}")
				}
				blocks = append(blocks, anthropicContentBlock{
					Type:  "tool_use",
					ID:    tc.ID,
					Name:  tc.Name,
					Input: rawArgs,
				})
			}
			if len(blocks) > 0 && m.CacheControl != nil {
				blocks[len(blocks)-1].CacheControl = m.CacheControl
			}
			payload.Messages = append(payload.Messages, anthropicMessage{
				Role:    "assistant",
				Content: blocks,
			})
		}
	}

	return json.Marshal(payload)
}

func (p *AnthropicProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	if p.apiKey == "" {
		return CompletionResponse{}, fmt.Errorf("anthropic: missing api key: %w", ErrAPIQuotaExhausted)
	}
	bodyBytes, err := p.BuildRequestPayload(req)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("anthropic: marshal request: %w", err)
	}

	start := time.Now()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("anthropic: build http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("x-api-key", p.apiKey)
	httpReq.Header.Set("anthropic-version", p.version)

	resp, err := p.client.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("anthropic: http do: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return CompletionResponse{}, fmt.Errorf("anthropic: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{Provider: "anthropic", StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(respBytes))}
		if apiErr.IsQuotaOrAuth() {
			return CompletionResponse{}, errors.Join(apiErr, ErrAPIQuotaExhausted)
		}
		return CompletionResponse{}, apiErr
	}

	var parsed anthropicResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("anthropic: decode response: %w", err)
	}

	msg := Message{Role: RoleAssistant}
	var textParts []string
	for _, blk := range parsed.Content {
		switch blk.Type {
		case "text":
			if blk.Text != "" {
				textParts = append(textParts, blk.Text)
			}
		case "tool_use":
			args := strings.TrimSpace(string(blk.Input))
			if args == "" {
				args = "{}"
			}
			msg.ToolCalls = append(msg.ToolCalls, ToolCall{
				ID:        blk.ID,
				Name:      blk.Name,
				Arguments: args,
			})
		}
	}
	msg.Content = strings.Join(textParts, "\n")

	totalInput := parsed.Usage.InputTokens + parsed.Usage.CacheCreationInputTokens + parsed.Usage.CacheReadInputTokens
	return CompletionResponse{
		Message: msg,
		Usage: TokenUsage{
			InputTokens:         totalInput,
			OutputTokens:        parsed.Usage.OutputTokens,
			CacheCreationTokens: parsed.Usage.CacheCreationInputTokens,
			CacheReadTokens:     parsed.Usage.CacheReadInputTokens,
		},
		StopReason: parsed.StopReason,
		LatencyMs:  time.Since(start).Milliseconds(),
	}, nil
}
