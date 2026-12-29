package tsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"witchtrial-go/internal/platform"
)

const (
	// DefaultHealthURL is reachable only from inside the TSecBench benchmark VPN.
	DefaultHealthURL = "http://10.0.100.58"
	defaultTimeout   = 30 * time.Second
	healthTimeout    = 10 * time.Second
	maxResponseBytes = 8 << 20
)

// Options configures a TSecBench platform source. Zero values use safe defaults.
type Options struct {
	BaseURL       string
	Token         string
	HealthURL     string
	Client        *http.Client
	HealthTimeout time.Duration
}

// Source implements platform.ChallengeSource against the TSecBench Challenges API.
type Source struct {
	baseURL       string
	token         string
	healthURL     string
	healthTimeout time.Duration
	client        *http.Client
}

// New constructs a TSecBench source using the production VPN health-check URL.
func New(baseURL, token string, client *http.Client) (*Source, error) {
	return NewWithOptions(Options{BaseURL: baseURL, Token: token, Client: client})
}

// NewWithOptions constructs a TSecBench source with explicit options (used by tests).
func NewWithOptions(opts Options) (*Source, error) {
	baseURL := strings.TrimSpace(opts.BaseURL)
	token := strings.TrimSpace(opts.Token)
	if baseURL == "" {
		return nil, errors.New("tsec: base_url must not be empty")
	}
	if token == "" {
		return nil, errors.New("tsec: token must not be empty")
	}
	if !strings.Contains(baseURL, "://") && strings.Contains(baseURL, ".") {
		baseURL = "http://" + baseURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("tsec: invalid base_url %q", baseURL)
	}
	trimmedPath := strings.TrimRight(parsed.Path, "/")
	if strings.HasSuffix(trimmedPath, "/openapi/v1") {
		parsed.Path = strings.TrimSuffix(trimmedPath, "/openapi/v1")
		parsed.RawQuery = ""
		parsed.Fragment = ""
		baseURL = parsed.String()
	}
	healthURL := strings.TrimSpace(opts.HealthURL)
	if healthURL == "" {
		healthURL = DefaultHealthURL
	}
	timeout := opts.HealthTimeout
	if timeout <= 0 {
		timeout = healthTimeout
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{
			Timeout: defaultTimeout,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	return &Source{
		baseURL:       strings.TrimRight(baseURL, "/"),
		token:         token,
		healthURL:     healthURL,
		healthTimeout: timeout,
		client:        client,
	}, nil
}

func (s *Source) Name() string { return "tsec" }

// HealthCheck verifies platform reachability before any challenge API call is
// made. Local VPN runs are checked against DefaultHealthURL; hosted sandboxes
// may not expose that endpoint, so a successful authenticated challenge list is
// accepted as a fallback.
func (s *Source) HealthCheck(ctx context.Context) error {
	if strings.Contains(strings.ToLower(s.baseURL), ".tsecbench.gw") {
		hctx, cancel := context.WithTimeout(ctx, s.healthTimeout)
		defer cancel()
		body, listErr := s.do(hctx, http.MethodGet, "/openapi/v1/challenges", nil, nil)
		if listErr == nil {
			var raw []json.RawMessage
			if json.Unmarshal(body, &raw) == nil {
				return nil
			}
		}
		return listErr
	}
	vpnErr := s.checkVPN(ctx)
	if vpnErr == nil {
		return nil
	}
	hctx, cancel := context.WithTimeout(ctx, s.healthTimeout)
	defer cancel()
	body, listErr := s.do(hctx, http.MethodGet, "/openapi/v1/challenges", nil, nil)
	if listErr == nil {
		var raw []json.RawMessage
		if json.Unmarshal(body, &raw) == nil {
			return nil
		}
	}
	if errors.Is(listErr, platform.ErrTaskEnded) || errors.Is(listErr, platform.ErrTaskNotFound) || errors.Is(listErr, platform.ErrNotFound) {
		return listErr
	}
	return vpnErr
}

func (s *Source) checkVPN(ctx context.Context) error {
	hctx, cancel := context.WithTimeout(ctx, s.healthTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(hctx, http.MethodGet, s.healthURL, nil)
	if err != nil {
		return fmt.Errorf("%w: reason=network_error: %v", platform.ErrVPNCheckFailed, err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: reason=network_error: %v", platform.ErrVPNCheckFailed, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%w: reason=network_error: %v", platform.ErrVPNCheckFailed, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: reason=bad_status status=%d", platform.ErrVPNCheckFailed, resp.StatusCode)
	}
	var payload struct {
		Status   string `json:"status"`
		ClientIP string `json:"client_ip"`
		Time     string `json:"time"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("%w: reason=bad_body: %v", platform.ErrVPNCheckFailed, err)
	}
	if payload.Status != "ok" {
		return fmt.Errorf("%w: reason=status_not_ok status=%q", platform.ErrVPNCheckFailed, payload.Status)
	}
	return nil
}

type flexibleAddrs []string

func (a *flexibleAddrs) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*a = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		*a = list
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		single = strings.TrimSpace(single)
		if single == "" {
			*a = nil
		} else {
			*a = []string{single}
		}
		return nil
	}
	return fmt.Errorf("tsec: unsupported container_addr format: %s", trimmed)
}

type tsecChallenge struct {
	UniqueCode       string        `json:"unique_code"`
	Difficulty       string        `json:"difficulty"`
	Level            int           `json:"level"`
	TotalScore       int           `json:"total_score"`
	FlagCount        int           `json:"flag_count"`
	CorrectFlagCount int           `json:"correct_flag_count"`
	IsCompleted      bool          `json:"is_completed"`
	Description      *string       `json:"description"`
	ContainerStatus  string        `json:"container_status"`
	ContainerAddr    flexibleAddrs `json:"container_addr"`
}

func (s *Source) ListChallenges(ctx context.Context) ([]platform.Challenge, error) {
	body, err := s.do(ctx, http.MethodGet, "/openapi/v1/challenges", nil, nil)
	if err != nil {
		return nil, err
	}
	var raw []tsecChallenge
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("tsec: decode challenge list: %w", err)
	}
	out := make([]platform.Challenge, 0, len(raw))
	for _, c := range raw {
		desc := ""
		if c.Description != nil {
			desc = strings.TrimSpace(*c.Description)
		}
		meta := fmt.Sprintf("Difficulty: %s | Level: %d | TotalScore: %d", c.Difficulty, c.Level, c.TotalScore)
		if desc == "" {
			desc = meta
		} else {
			desc = desc + "\n\n" + meta
		}
		out = append(out, platform.Challenge{
			UniqueCode:       c.UniqueCode,
			Title:            c.UniqueCode,
			Category:         "tsecbench",
			Difficulty:       c.Difficulty,
			Description:      desc,
			FlagCount:        c.FlagCount,
			CorrectFlagCount: c.CorrectFlagCount,
			IsCompleted:      c.IsCompleted,
			ContainerStatus:  c.ContainerStatus,
			ContainerAddr:    append([]string(nil), c.ContainerAddr...),
		})
	}
	return out, nil
}

func (s *Source) StartChallenge(ctx context.Context, code string) (platform.StartedInstance, error) {
	q := url.Values{}
	q.Set("unique_code", code)
	body, err := s.do(ctx, http.MethodPost, "/openapi/v1/challenges/start", q, nil)
	if err != nil {
		return platform.StartedInstance{}, err
	}
	var payload struct {
		UniqueCode    string        `json:"unique_code"`
		ContainerAddr flexibleAddrs `json:"container_addr"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return platform.StartedInstance{}, fmt.Errorf("tsec: decode start response: %w", err)
	}
	if payload.UniqueCode == "" {
		payload.UniqueCode = code
	}
	return platform.StartedInstance{
		UniqueCode:    payload.UniqueCode,
		ContainerAddr: append([]string(nil), payload.ContainerAddr...),
	}, nil
}

func (s *Source) SubmitResult(ctx context.Context, code string, value string) (platform.SubmitOutcome, error) {
	payload := map[string]string{"unique_code": code, "flag": value}
	q := url.Values{}
	q.Set("unique_code", code)
	body, err := s.do(ctx, http.MethodPost, "/openapi/v1/challenges/submit", q, payload)
	if err != nil {
		if errors.Is(err, platform.ErrDuplicateSubmit) {
			out := platform.SubmitOutcome{Correct: true, Duplicate: true}
			if list, listErr := s.ListChallenges(ctx); listErr == nil {
				for _, c := range list {
					if c.UniqueCode == code {
						out.CorrectFlagCount = c.CorrectFlagCount
						out.TotalFlagCount = c.FlagCount
						break
					}
				}
			}
			return out, nil
		}
		return platform.SubmitOutcome{}, err
	}
	var payloadResp struct {
		Correct          bool `json:"correct"`
		Awarded          int  `json:"awarded"`
		CumulativeScore  int  `json:"cumulative_score"`
		CorrectFlagCount int  `json:"correct_flag_count"`
		TotalFlagCount   int  `json:"total_flag_count"`
		MatchedFlagIndex *int `json:"matched_flag_index"`
	}
	if err := json.Unmarshal(body, &payloadResp); err != nil {
		return platform.SubmitOutcome{}, fmt.Errorf("tsec: decode submit response: %w", err)
	}
	return platform.SubmitOutcome{
		Correct:          payloadResp.Correct,
		Awarded:          payloadResp.Awarded > 0,
		Duplicate:        false,
		CorrectFlagCount: payloadResp.CorrectFlagCount,
		TotalFlagCount:   payloadResp.TotalFlagCount,
	}, nil
}

func (s *Source) CloseChallenge(ctx context.Context, code string) error {
	q := url.Values{}
	q.Set("unique_code", code)
	if _, err := s.do(ctx, http.MethodPost, "/openapi/v1/challenges/close", q, nil); err != nil {
		return err
	}
	return nil
}

// GetHint fetches the optional platform hint for a challenge.
// Returns empty string and nil error when the challenge has no hint.
func (s *Source) GetHint(ctx context.Context, code string) (string, error) {
	q := url.Values{}
	q.Set("unique_code", code)
	body, err := s.do(ctx, http.MethodGet, "/openapi/v1/challenges/hint", q, nil)
	if err != nil {
		return "", err
	}
	var payload struct {
		UniqueCode string  `json:"unique_code"`
		Hint       *string `json:"hint"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("tsec: decode hint response: %w", err)
	}
	if payload.Hint == nil {
		return "", nil
	}
	return strings.TrimSpace(*payload.Hint), nil
}

func (s *Source) do(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, error) {
	var lastErr error
	for attempt := range 4 {
		body, retryable, err := s.doOnce(ctx, method, path, query, payload)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retryable || attempt == 3 {
			return nil, err
		}
		backoff := time.Duration(1<<attempt) * 500 * time.Millisecond
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (s *Source) doOnce(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, bool, error) {
	endpoint := s.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, false, fmt.Errorf("tsec: marshal request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, false, fmt.Errorf("tsec: build request: %w", err)
	}
	// Preserve exact uppercase header name on the wire (Go's Header.Set
	// canonicalizes it to "Benchmark_token", which strict proxies may miss).
	req.Header["BENCHMARK_TOKEN"] = []string{s.token}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("%w: %s %s: %v", platform.ErrConnection, method, path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, true, fmt.Errorf("%w: read response: %v", platform.ErrConnection, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return nil, retryable, mapPlatformError(resp.StatusCode, respBody)
	}
	return respBody, false, nil
}

func mapPlatformError(statusCode int, body []byte) error {
	trimmed := strings.TrimSpace(string(body))
	if statusCode == http.StatusUnprocessableEntity {
		return fmt.Errorf("%w: request validation failed: %s", platform.ErrValidation, trimmed)
	}
	var parsed struct {
		Code    string          `json:"code"`
		Message string          `json:"message"`
		Detail  json.RawMessage `json:"detail"`
	}
	_ = json.Unmarshal(body, &parsed)
	msg := strings.TrimSpace(parsed.Message)
	if msg == "" {
		msg = trimmed
	}
	switch parsed.Code {
	case "task_not_found":
		return fmt.Errorf("%w: %s: %s", platform.ErrTaskNotFound, parsed.Code, msg)
	case "challenge_not_found":
		return fmt.Errorf("%w: %s: %s", platform.ErrNotFound, parsed.Code, msg)
	case "duplicate":
		return fmt.Errorf("%w: %s", platform.ErrDuplicateSubmit, msg)
	case "invalid_state":
		if strings.Contains(strings.ToLower(msg), "max active") ||
			strings.Contains(strings.ToLower(trimmed), "max active") {
			return fmt.Errorf("%w: %s", platform.ErrMaxActiveReached, msg)
		}
		return fmt.Errorf("%w: %s", platform.ErrTaskEnded, msg)
	case "resource_unavailable":
		return fmt.Errorf("%w: %s", platform.ErrResourceUnavailable, msg)
	case "internal_error":
		return fmt.Errorf("%w: %s", platform.ErrPlatformInternal, msg)
	}
	if statusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s", platform.ErrTaskNotFound, msg)
	}
	if statusCode >= 500 {
		return fmt.Errorf("%w: http %d: %s", platform.ErrPlatformInternal, statusCode, msg)
	}
	return fmt.Errorf("%w: http %d: %s", platform.ErrPlatformInternal, statusCode, msg)
}
