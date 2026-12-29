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
	"os"
	"strings"
	"sync"
	"time"
)

const defaultOpenAIBaseURL = "https://api.openai.com/v1/chat/completions"

var errOpenAIModelNotFound = errors.New("openai: model not found")

type OpenAIProvider struct {
	baseURL string
	apiKey  string
	client  *http.Client

	mu                     sync.Mutex
	endpoints              []string
	activeEndpoint         string
	models                 []string
	activeModel            string
	learnedMaxTokens       int
	useMaxCompletionTokens bool
	noTemperature          bool
	discoveryDone          bool
}

func NewOpenAIProvider(baseURL, apiKey string, client *http.Client) *OpenAIProvider {
	baseURL = NormalizeOpenAIEndpointURL(baseURL)
	if client == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		client = &http.Client{
			Timeout: 180 * time.Second,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           dialer.DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 180 * time.Second,
				MaxIdleConns:          16,
				MaxIdleConnsPerHost:   8,
				IdleConnTimeout:       90 * time.Second,
			},
		}
	}
	return &OpenAIProvider{
		baseURL:   baseURL,
		apiKey:    sanitizeAPIKey(apiKey),
		client:    client,
		endpoints: OpenAICandidateEndpoints(baseURL),
		models:    DefaultModelCandidates(baseURL, ""),
	}
}

// NormalizeOpenAIEndpointURL accepts either a full Chat Completions endpoint
// (http://host/v1/chat/completions) or a gateway base URL (http://host/v1) and
// returns the full endpoint. Hosted gateways are documented as base URLs.
func NormalizeOpenAIEndpointURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultOpenAIBaseURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	path := strings.TrimRight(parsed.Path, "/")
	switch {
	case strings.HasSuffix(path, "/chat/completions"):
		parsed.Path = path
	case path == "" || path == "/":
		parsed.Path = "/v1/chat/completions"
	case strings.HasSuffix(path, "/v1"):
		parsed.Path = path + "/chat/completions"
	default:
		parsed.Path = path + "/chat/completions"
	}
	return parsed.String()
}

// OpenAICandidateEndpoints returns plausible endpoint spellings for the hosted
// gateway: the documented .tsecbench.gw HTTP form first, then equivalent forms
// for gateways that transparently intercept the original host.
func OpenAICandidateEndpoints(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = defaultOpenAIBaseURL
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return []string{NormalizeOpenAIEndpointURL(raw)}
	}
	hostname := parsed.Hostname()
	port := parsed.Port()
	host := parsed.Host
	lowerHost := strings.ToLower(hostname)
	const gatewaySuffix = ".tsecbench.gw"

	var out []string
	seen := make(map[string]struct{})
	add := func(scheme, h string) {
		u := *parsed
		u.Scheme = scheme
		u.Host = h
		u.RawQuery = ""
		u.Fragment = ""
		v := NormalizeOpenAIEndpointURL(u.String())
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	switch {
	case lowerHost == "localhost" || lowerHost == "host.docker.internal" || net.ParseIP(hostname) != nil:
		add(parsed.Scheme, host)
	case strings.HasSuffix(lowerHost, gatewaySuffix):
		// Hosted .tsecbench.gw gateways are HTTP-only.
		add("http", host)
		bare := hostname[:len(hostname)-len(gatewaySuffix)]
		bareHost := bare
		if port != "" {
			bareHost = net.JoinHostPort(bare, port)
		}
		add("http", bareHost)
	default:
		gated := hostname + gatewaySuffix
		if port != "" {
			gated = net.JoinHostPort(gated, port)
		}
		add("http", gated)
		add("http", host)
		add("https", host)
	}
	if len(out) == 0 {
		out = append(out, NormalizeOpenAIEndpointURL(raw))
	}
	return out
}

// DefaultModelCandidates returns conservative fallback model ids for the
// upstream provider inferred from baseURL/model.
func DefaultModelCandidates(baseURL, configured string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(configured)
	link := strings.ToLower(baseURL + " " + configured)
	switch {
	case strings.Contains(link, "deepseek"):
		for _, m := range []string{"deepseek-flash", "deepseek-v4-pro", "deepseek-chat", "deepseek-reasoner", "deepseek-v4.1-flash"} {
			add(m)
		}
	case strings.Contains(link, "moonshot"), strings.Contains(link, "kimi"):
		for _, m := range []string{"kimi-k2-0905-preview", "kimi-k2", "kimi-k2-turbo-preview", "moonshot-v1-8k"} {
			add(m)
		}
	case strings.Contains(link, "anthropic"), strings.Contains(link, "claude"):
		for _, m := range []string{"claude-sonnet-4-5", "claude-sonnet-4-20250514", "claude-3-7-sonnet-latest"} {
			add(m)
		}
	}
	return out
}

func (p *OpenAIProvider) SetModelCandidates(models []string) {
	seen := make(map[string]struct{})
	var out []string
	for _, m := range models {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if _, ok := seen[m]; ok {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	p.mu.Lock()
	p.models = out
	p.mu.Unlock()
}

func (p *OpenAIProvider) Name() string     { return "openai" }
func (p *OpenAIProvider) Protocol() string { return "openai" }

type openAIFunctionDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type openAITool struct {
	Type     string            `json:"type"`
	Function openAIFunctionDef `json:"function"`
}

type openAIToolCallFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function openAIToolCallFunc `json:"function"`
}

type openAIMessage struct {
	Role             string           `json:"role"`
	Content          string           `json:"content,omitempty"`
	ReasoningContent string           `json:"reasoning_content,omitempty"`
	ToolCalls        []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string           `json:"tool_call_id,omitempty"`
}

type openAIRequest struct {
	Model               string          `json:"model"`
	Messages            []openAIMessage `json:"messages"`
	Tools               []openAITool    `json:"tools,omitempty"`
	MaxTokens           int             `json:"max_tokens,omitempty"`
	MaxCompletionTokens int             `json:"max_completion_tokens,omitempty"`
	Temperature         *float64        `json:"temperature,omitempty"`
}

type openAIResponse struct {
	Choices []struct {
		Message      openAIMessage `json:"message"`
		FinishReason string        `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int64 `json:"prompt_tokens"`
		CompletionTokens    int64 `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		// DeepSeek-compatible providers report cache hits at the top level.
		PromptCacheHitTokens  int64 `json:"prompt_cache_hit_tokens"`
		PromptCacheMissTokens int64 `json:"prompt_cache_miss_tokens"`
	} `json:"usage"`
}

func (p *OpenAIProvider) BuildRequestPayload(req CompletionRequest) ([]byte, error) {
	p.mu.Lock()
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	if p.learnedMaxTokens > 0 && maxTokens > p.learnedMaxTokens {
		maxTokens = p.learnedMaxTokens
	}
	useMaxCompletion := p.useMaxCompletionTokens
	includeTemperature := !p.noTemperature
	p.mu.Unlock()
	return p.buildRequestPayload(req, maxTokens, useMaxCompletion, includeTemperature, true)
}

func (p *OpenAIProvider) buildRequestPayload(req CompletionRequest, maxTokens int, useMaxCompletion, includeTemperature, includeTools bool) ([]byte, error) {
	msgs := make([]openAIMessage, 0, len(req.Messages)+1)
	if req.SystemPrompt != "" {
		msgs = append(msgs, openAIMessage{
			Role:    "system",
			Content: req.SystemPrompt,
		})
	}
	for _, m := range req.Messages {
		om := openAIMessage{
			Role:             string(m.Role),
			Content:          m.Content,
			ReasoningContent: m.ReasoningContent,
			ToolCallID:       m.ToolCallID,
		}
		if len(m.ToolCalls) > 0 {
			om.ToolCalls = make([]openAIToolCall, len(m.ToolCalls))
			for i, tc := range m.ToolCalls {
				args := tc.Arguments
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				om.ToolCalls[i] = openAIToolCall{
					ID:   tc.ID,
					Type: "function",
					Function: openAIToolCallFunc{
						Name:      tc.Name,
						Arguments: args,
					},
				}
			}
		}
		msgs = append(msgs, om)
	}

	var tools []openAITool
	if includeTools && len(req.Tools) > 0 {
		tools = make([]openAITool, len(req.Tools))
		for i, t := range req.Tools {
			tools[i] = openAITool{
				Type: "function",
				Function: openAIFunctionDef{
					Name:        t.Name,
					Description: t.Description,
					Parameters:  t.InputSchema,
				},
			}
		}
	}

	payload := openAIRequest{
		Model:    req.Model,
		Messages: msgs,
		Tools:    tools,
	}
	if includeTemperature {
		temp := req.Temperature
		payload.Temperature = &temp
	}
	if maxTokens > 0 {
		if useMaxCompletion {
			payload.MaxCompletionTokens = maxTokens
		} else {
			payload.MaxTokens = maxTokens
		}
	}
	return json.Marshal(payload)
}

type requestOutcome int

const (
	outcomeSuccess requestOutcome = iota
	outcomeEndpointBroken
	outcomeModelBroken
	outcomeAuth
	outcomeTransient
	outcomeFatal
)

func (p *OpenAIProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	if p.apiKey == "" {
		return CompletionResponse{}, fmt.Errorf("openai: missing api key: %w", ErrAPIQuotaExhausted)
	}

	endpoints := p.endpointOrder()
	models := p.modelOrder(req.Model)
	var lastErr error
	var workingEndpoint string

	for _, endpoint := range endpoints {
		modelLoopBroken := false
		attemptedModels := make(map[string]struct{})
		for _, model := range models {
			if strings.TrimSpace(model) == "" {
				continue
			}
			attemptedModels[model] = struct{}{}
			resp, outcome, err := p.tryEndpointModel(ctx, req, endpoint, model)
			if outcome == outcomeSuccess {
				p.pin(endpoint, model)
				return resp, nil
			}
			lastErr = err
			switch outcome {
			case outcomeEndpointBroken:
				fmt.Fprintf(os.Stderr, "openai: endpoint unavailable (%s): %v; trying next endpoint\n", endpointHost(endpoint), err)
				modelLoopBroken = true
			case outcomeModelBroken:
				workingEndpoint = endpoint
				fmt.Fprintf(os.Stderr, "openai: model %q rejected by gateway: %v; trying next model candidate\n", model, err)
			case outcomeAuth:
				fmt.Fprintf(os.Stderr, "openai: auth/quota error from %s (model=%s): %v\n", endpointHost(endpoint), model, err)
				return CompletionResponse{}, err
			case outcomeTransient:
				fmt.Fprintf(os.Stderr, "openai: transient error from %s: %v\n", endpointHost(endpoint), err)
				return CompletionResponse{}, err
			case outcomeFatal:
				fmt.Fprintf(os.Stderr, "openai: request error from %s (model=%s): %v\n", endpointHost(endpoint), model, err)
				return CompletionResponse{}, err
			}
			if modelLoopBroken {
				break
			}
		}
		if modelLoopBroken {
			continue
		}

		if workingEndpoint != "" {
			for _, discovered := range p.discoverModelsOnce(ctx, workingEndpoint) {
				if _, ok := attemptedModels[discovered]; ok {
					continue
				}
				attemptedModels[discovered] = struct{}{}
				resp, outcome, err := p.tryEndpointModel(ctx, req, workingEndpoint, discovered)
				if outcome == outcomeSuccess {
					p.pin(workingEndpoint, discovered)
					return resp, nil
				}
				lastErr = err
				if outcome == outcomeEndpointBroken {
					break
				}
			}
			if lastErr != nil {
				return CompletionResponse{}, lastErr
			}
		}
	}

	if lastErr != nil {
		return CompletionResponse{}, lastErr
	}
	return CompletionResponse{}, errors.New("openai: all endpoint and model candidates failed")
}

func (p *OpenAIProvider) tryEndpointModel(ctx context.Context, req CompletionRequest, endpoint, model string) (CompletionResponse, requestOutcome, error) {
	p.mu.Lock()
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	if p.learnedMaxTokens > 0 && maxTokens > p.learnedMaxTokens {
		maxTokens = p.learnedMaxTokens
	}
	useMaxCompletion := p.useMaxCompletionTokens
	includeTemperature := !p.noTemperature
	p.mu.Unlock()

	initialMaxTokens := maxTokens
	for attempt := range 8 {
		payloadReq := req
		payloadReq.Model = model
		bodyBytes, err := p.buildRequestPayload(payloadReq, maxTokens, useMaxCompletion, includeTemperature, true)
		if err != nil {
			return CompletionResponse{}, outcomeFatal, fmt.Errorf("openai: marshal request: %w", err)
		}

		start := time.Now()
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return CompletionResponse{}, outcomeEndpointBroken, fmt.Errorf("openai: build http request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

		resp, err := p.client.Do(httpReq)
		if err != nil {
			return CompletionResponse{}, outcomeEndpointBroken, fmt.Errorf("openai: http do (%s): %w", endpointHost(endpoint), err)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		resp.Body.Close()
		if readErr != nil {
			return CompletionResponse{}, outcomeEndpointBroken, fmt.Errorf("openai: read response: %w", readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			parsed, err := decodeOpenAIResponse(respBytes, start)
			if err != nil {
				return CompletionResponse{}, outcomeFatal, err
			}
			p.mu.Lock()
			if maxTokens < initialMaxTokens && (p.learnedMaxTokens == 0 || maxTokens < p.learnedMaxTokens) {
				p.learnedMaxTokens = maxTokens
			}
			p.useMaxCompletionTokens = useMaxCompletion
			p.noTemperature = !includeTemperature
			p.mu.Unlock()
			return parsed, outcomeSuccess, nil
		}

		apiErr := &APIError{Provider: "openai", StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(respBytes))}
		lower := strings.ToLower(apiErr.Body)

		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusMethodNotAllowed:
			if isModelError(lower) {
				return CompletionResponse{}, outcomeModelBroken, fmt.Errorf("%w: %v", errOpenAIModelNotFound, apiErr)
			}
			return CompletionResponse{}, outcomeEndpointBroken, apiErr
		case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
			return CompletionResponse{}, outcomeAuth, errors.Join(apiErr, ErrAPIQuotaExhausted)
		case http.StatusTooManyRequests:
			if apiErr.IsQuotaOrAuth() {
				return CompletionResponse{}, outcomeAuth, errors.Join(apiErr, ErrAPIQuotaExhausted)
			}
			return CompletionResponse{}, outcomeTransient, apiErr
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			if strings.Contains(lower, "max_completion_tokens") && !useMaxCompletion {
				useMaxCompletion = true
				p.mu.Lock()
				p.useMaxCompletionTokens = true
				p.mu.Unlock()
				fmt.Fprintln(os.Stderr, "openai: gateway requested max_completion_tokens; retrying")
				continue
			}
			if looksLikeMaxTokenError(lower) && maxTokens > 512 {
				next := maxTokens / 2
				if next < 512 {
					next = 512
				}
				fmt.Fprintf(os.Stderr, "openai: gateway rejected max_tokens=%d; retrying with %d\n", maxTokens, next)
				maxTokens = next
				continue
			}
			if strings.Contains(lower, "temperature") && includeTemperature {
				includeTemperature = false
				p.mu.Lock()
				p.noTemperature = true
				p.mu.Unlock()
				fmt.Fprintln(os.Stderr, "openai: gateway rejected temperature; retrying without temperature")
				continue
			}
			if isModelError(lower) {
				return CompletionResponse{}, outcomeModelBroken, fmt.Errorf("%w: %v", errOpenAIModelNotFound, apiErr)
			}
			if attempt == 0 && maxTokens > 8192 {
				next := maxTokens / 2
				fmt.Fprintf(os.Stderr, "openai: gateway returned 400 for max_tokens=%d; retrying with %d\n", maxTokens, next)
				maxTokens = next
				continue
			}
			return CompletionResponse{}, outcomeFatal, apiErr
		default:
			if resp.StatusCode >= 500 {
				return CompletionResponse{}, outcomeTransient, apiErr
			}
			return CompletionResponse{}, outcomeFatal, apiErr
		}
	}
	return CompletionResponse{}, outcomeFatal, &APIError{Provider: "openai", StatusCode: http.StatusBadRequest, Body: "request shape negotiation exhausted"}
}

func looksLikeMaxTokenError(lower string) bool {
	for _, marker := range []string{
		"max_tokens", "max tokens", "max_completion_tokens", "max_completion", "max output",
		"token limit", "output token", "length limit", "maximum length", "too long",
		"max_output", "range of max", "最大", "长度",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isModelError(lower string) bool {
	if strings.Contains(lower, "model_not_found") || strings.Contains(lower, "invalid_model") || strings.Contains(lower, "unknown model") {
		return true
	}
	if !strings.Contains(lower, "model") {
		return false
	}
	for _, marker := range []string{
		"not found", "does not exist", "no such", "not exist", "unsupported", "not supported",
		"invalid", "unknown", "not available", "not allowed", "not permitted", "不存在", "不支持", "无效",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func decodeOpenAIResponse(respBytes []byte, start time.Time) (CompletionResponse, error) {
	var parsed openAIResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("openai: decode response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return CompletionResponse{}, errors.New("openai: empty choices in response")
	}

	choice := parsed.Choices[0]
	msg := Message{
		Role:             RoleAssistant,
		Content:          choice.Message.Content,
		ReasoningContent: choice.Message.ReasoningContent,
	}
	for _, tc := range choice.Message.ToolCalls {
		args := strings.TrimSpace(tc.Function.Arguments)
		if args == "" {
			args = "{}"
		}
		msg.ToolCalls = append(msg.ToolCalls, ToolCall{
			ID:        tc.ID,
			Name:      tc.Function.Name,
			Arguments: args,
		})
	}

	cacheRead := parsed.Usage.PromptTokensDetails.CachedTokens
	if cacheRead == 0 {
		cacheRead = parsed.Usage.PromptCacheHitTokens
	}
	return CompletionResponse{
		Message: msg,
		Usage: TokenUsage{
			InputTokens:     parsed.Usage.PromptTokens,
			OutputTokens:    parsed.Usage.CompletionTokens,
			CacheReadTokens: cacheRead,
		},
		StopReason: choice.FinishReason,
		LatencyMs:  time.Since(start).Milliseconds(),
	}, nil
}

func (p *OpenAIProvider) endpointOrder() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	if p.activeEndpoint != "" {
		out = append(out, p.activeEndpoint)
	}
	for _, ep := range p.endpoints {
		if ep == p.activeEndpoint {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func (p *OpenAIProvider) modelOrder(reqModel string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	seen := make(map[string]struct{})
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(p.activeModel)
	add(reqModel)
	for _, m := range p.models {
		add(m)
	}
	for _, m := range DefaultModelCandidates(p.baseURL, reqModel) {
		add(m)
	}
	return out
}

func (p *OpenAIProvider) pin(endpoint, model string) {
	p.mu.Lock()
	p.activeEndpoint = endpoint
	p.activeModel = model
	p.mu.Unlock()
}

// Preflight performs a one-token request to select a reachable endpoint and
// model before the scheduler starts. Failures are non-fatal at the caller.
func (p *OpenAIProvider) Preflight(ctx context.Context) (endpoint, model string, err error) {
	req := CompletionRequest{
		Messages:    []Message{{Role: RoleUser, Content: "ping"}},
		MaxTokens:   16,
		Temperature: 0,
	}
	_, err = p.Complete(ctx, req)
	p.mu.Lock()
	endpoint = p.activeEndpoint
	model = p.activeModel
	p.mu.Unlock()
	return endpoint, model, err
}

func (p *OpenAIProvider) discoverModelsOnce(ctx context.Context, endpoint string) []string {
	p.mu.Lock()
	if p.discoveryDone {
		p.mu.Unlock()
		return nil
	}
	p.discoveryDone = true
	p.mu.Unlock()

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil
	}
	path := strings.TrimRight(parsed.Path, "/")
	path = strings.TrimSuffix(path, "/chat/completions")
	switch {
	case path == "":
		parsed.Path = "/v1/models"
	case strings.HasSuffix(path, "/v1"):
		parsed.Path = path + "/models"
	default:
		parsed.Path = path + "/models"
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""

	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(dctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || len(out) >= 12 {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, m := range payload.Data {
		add(m.ID)
	}
	for _, m := range payload.Models {
		if m.ID != "" {
			add(m.ID)
		} else {
			add(m.Name)
		}
	}
	if len(out) > 0 {
		fmt.Fprintf(os.Stderr, "openai: gateway model list discovered (%d models) from %s\n", len(out), endpointHost(parsed.String()))
	}
	return out
}

func endpointHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.Path
}
