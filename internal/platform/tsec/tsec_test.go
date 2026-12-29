package tsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"witchtrial-go/internal/platform"
)

func TestHealthCheck(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","client_ip":"10.254.1.44"}`))
		}))
		defer srv.Close()
		src, err := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
		if err != nil {
			t.Fatalf("NewWithOptions: %v", err)
		}
		if err := src.HealthCheck(context.Background()); err != nil {
			t.Fatalf("HealthCheck: %v", err)
		}
	})

	t.Run("bad status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		src, _ := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
		err := src.HealthCheck(context.Background())
		if !errors.Is(err, platform.ErrVPNCheckFailed) || !strings.Contains(err.Error(), "bad_status") {
			t.Fatalf("expected ErrVPNCheckFailed bad_status, got %v", err)
		}
	})

	t.Run("bad body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("not-json"))
		}))
		defer srv.Close()
		src, _ := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
		err := src.HealthCheck(context.Background())
		if !errors.Is(err, platform.ErrVPNCheckFailed) || !strings.Contains(err.Error(), "bad_body") {
			t.Fatalf("expected ErrVPNCheckFailed bad_body, got %v", err)
		}
	})

	t.Run("status not ok", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"degraded"}`))
		}))
		defer srv.Close()
		src, _ := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
		err := src.HealthCheck(context.Background())
		if !errors.Is(err, platform.ErrVPNCheckFailed) || !strings.Contains(err.Error(), "status_not_ok") {
			t.Fatalf("expected ErrVPNCheckFailed status_not_ok, got %v", err)
		}
	})

	t.Run("network error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		healthURL := srv.URL
		srv.Close()
		src, _ := NewWithOptions(Options{BaseURL: healthURL, Token: "tok", HealthURL: healthURL})
		err := src.HealthCheck(context.Background())
		if !errors.Is(err, platform.ErrVPNCheckFailed) || !strings.Contains(err.Error(), "network_error") {
			t.Fatalf("expected ErrVPNCheckFailed network_error, got %v", err)
		}
	})

	t.Run("hosted api fallback", func(t *testing.T) {
		dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		deadURL := dead.URL
		dead.Close()
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/openapi/v1/challenges" || r.Header.Get("BENCHMARK_TOKEN") != "tok" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`[{"unique_code":"c1","flag_count":1,"correct_flag_count":0,"is_completed":false}]`))
		}))
		defer api.Close()
		src, err := NewWithOptions(Options{BaseURL: api.URL, Token: "tok", HealthURL: deadURL})
		if err != nil {
			t.Fatalf("NewWithOptions: %v", err)
		}
		if err := src.HealthCheck(context.Background()); err != nil {
			t.Fatalf("expected hosted API fallback to pass, got %v", err)
		}
	})
}

func TestLifecycleAndParsing(t *testing.T) {
	var sawToken bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("BENCHMARK_TOKEN") == "secret-token" {
			sawToken = true
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/openapi/v1/challenges":
			_, _ = w.Write([]byte(`[{"unique_code":"e1-01","difficulty":"medium","level":1,"total_score":250,"flag_count":1,"correct_flag_count":0,"is_completed":false,"description":"Find the flag","container_status":"stopped","container_addr":[]}]`))
		case "/openapi/v1/challenges/start":
			if r.Method != http.MethodPost || r.URL.Query().Get("unique_code") != "e1-01" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"unique_code":"e1-01","container_addr":["10.0.0.5:8080"]}`))
		case "/openapi/v1/challenges/submit":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode submit body: %v", err)
			}
			if body["unique_code"] != "e1-01" || body["flag"] != "flag{ok}" {
				t.Errorf("unexpected submit body: %#v", body)
			}
			_, _ = w.Write([]byte(`{"correct":true,"awarded":250,"cumulative_score":250,"correct_flag_count":1,"total_flag_count":1,"matched_flag_index":0}`))
		case "/openapi/v1/challenges/close":
			if r.Method != http.MethodPost || r.URL.Query().Get("unique_code") != "e1-01" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"unique_code":"e1-01","closed":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	src, err := NewWithOptions(Options{BaseURL: srv.URL, Token: "secret-token", HealthURL: srv.URL})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	if src.Name() != "tsec" {
		t.Fatalf("unexpected name %q", src.Name())
	}

	list, err := src.ListChallenges(context.Background())
	if err != nil {
		t.Fatalf("ListChallenges: %v", err)
	}
	if len(list) != 1 || list[0].UniqueCode != "e1-01" || list[0].FlagCount != 1 || !strings.Contains(list[0].Description, "Find the flag") {
		t.Fatalf("unexpected challenge list: %+v", list)
	}

	inst, err := src.StartChallenge(context.Background(), "e1-01")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	if len(inst.ContainerAddr) != 1 || inst.ContainerAddr[0] != "10.0.0.5:8080" {
		t.Fatalf("unexpected instance: %+v", inst)
	}

	out, err := src.SubmitResult(context.Background(), "e1-01", "flag{ok}")
	if err != nil {
		t.Fatalf("SubmitResult: %v", err)
	}
	if !out.Correct || !out.Awarded || out.Duplicate || out.CorrectFlagCount != 1 || out.TotalFlagCount != 1 {
		t.Fatalf("unexpected submit outcome: %+v", out)
	}

	if err := src.CloseChallenge(context.Background(), "e1-01"); err != nil {
		t.Fatalf("CloseChallenge: %v", err)
	}
	if !sawToken {
		t.Fatal("BENCHMARK_TOKEN header was not sent")
	}
}

func TestFlexibleContainerAddrAndSubmitQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/openapi/v1/challenges":
			_, _ = w.Write([]byte(`[{"unique_code":"e1-01","flag_count":1,"correct_flag_count":0,"is_completed":false,"container_status":"available","container_addr":"10.0.0.5:8080"}]`))
		case "/openapi/v1/challenges/start":
			_, _ = w.Write([]byte(`{"unique_code":"e1-01","container_addr":"10.0.0.5:8080"}`))
		case "/openapi/v1/challenges/submit":
			if r.URL.Query().Get("unique_code") != "e1-01" {
				t.Errorf("missing unique_code query, got %q", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"correct":true,"awarded":1,"cumulative_score":1,"correct_flag_count":1,"total_flag_count":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	src, _ := NewWithOptions(Options{BaseURL: srv.URL + "/openapi/v1/", Token: "tok", HealthURL: srv.URL})
	list, err := src.ListChallenges(context.Background())
	if err != nil {
		t.Fatalf("ListChallenges: %v", err)
	}
	if len(list) != 1 || len(list[0].ContainerAddr) != 1 || list[0].ContainerAddr[0] != "10.0.0.5:8080" {
		t.Fatalf("unexpected list: %+v", list)
	}
	inst, err := src.StartChallenge(context.Background(), "e1-01")
	if err != nil {
		t.Fatalf("StartChallenge: %v", err)
	}
	if len(inst.ContainerAddr) != 1 || inst.ContainerAddr[0] != "10.0.0.5:8080" {
		t.Fatalf("unexpected instance: %+v", inst)
	}
	if _, err := src.SubmitResult(context.Background(), "e1-01", "flag{ok}"); err != nil {
		t.Fatalf("SubmitResult: %v", err)
	}
}

func TestSubmitDuplicateFetchesProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/openapi/v1/challenges/submit":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"code":"duplicate","message":"already submitted","detail":{}}`))
		case "/openapi/v1/challenges":
			_, _ = w.Write([]byte(`[{"unique_code":"e1-01","difficulty":"medium","level":1,"total_score":250,"flag_count":2,"correct_flag_count":1,"is_completed":false}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	src, _ := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
	out, err := src.SubmitResult(context.Background(), "e1-01", "flag{dup}")
	if err != nil {
		t.Fatalf("SubmitResult duplicate: %v", err)
	}
	if !out.Duplicate || !out.Correct || out.CorrectFlagCount != 1 || out.TotalFlagCount != 2 {
		t.Fatalf("unexpected duplicate outcome: %+v", out)
	}
}

func TestMapPlatformError(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
		want error
	}{
		{"max active", 409, `{"code":"invalid_state","message":"max active containers reached"}`, platform.ErrMaxActiveReached},
		{"task ended", 409, `{"code":"invalid_state","message":"task ended"}`, platform.ErrTaskEnded},
		{"duplicate", 409, `{"code":"duplicate","message":"already submitted"}`, platform.ErrDuplicateSubmit},
		{"resource unavailable", 503, `{"code":"resource_unavailable","message":"busy"}`, platform.ErrResourceUnavailable},
		{"internal", 500, `{"code":"internal_error","message":"boom"}`, platform.ErrPlatformInternal},
		{"task not found", 404, `{"code":"task_not_found","message":"bad token"}`, platform.ErrTaskNotFound},
		{"challenge not found", 404, `{"code":"challenge_not_found","message":"unknown"}`, platform.ErrNotFound},
		{"validation", 422, `{"detail":[{"loc":["body"],"msg":"invalid"}]}`, platform.ErrValidation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mapPlatformError(tc.code, []byte(tc.body))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New("", "tok", nil); err == nil {
		t.Fatal("expected error for empty base URL")
	}
	if _, err := New("https://example.com", "", nil); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := New("not-a-url", "tok", nil); err == nil {
		t.Fatal("expected error for invalid base URL")
	}
}

func TestGetHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/openapi/v1/challenges/hint" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("unique_code") {
		case "c-with-hint":
			_, _ = w.Write([]byte(`{"unique_code":"c-with-hint","hint":"Check the CBC-MAC length block."}`))
		case "c-null-hint":
			_, _ = w.Write([]byte(`{"unique_code":"c-null-hint","hint":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"challenge_not_found","message":"missing"}`))
		}
	}))
	defer srv.Close()
	src, err := NewWithOptions(Options{BaseURL: srv.URL, Token: "tok", HealthURL: srv.URL})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	hint, err := src.GetHint(context.Background(), "c-with-hint")
	if err != nil || hint != "Check the CBC-MAC length block." {
		t.Fatalf("unexpected hint=%q err=%v", hint, err)
	}
	hint, err = src.GetHint(context.Background(), "c-null-hint")
	if err != nil || hint != "" {
		t.Fatalf("expected empty hint for null, got %q err=%v", hint, err)
	}
	if _, err := src.GetHint(context.Background(), "c-missing"); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
