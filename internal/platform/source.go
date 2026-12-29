package platform

import (
	"context"
	"errors"
)

var (
	ErrVPNCheckFailed      = errors.New("platform: vpn connectivity check failed")
	ErrDuplicateSubmit     = errors.New("platform: duplicate flag submission")
	ErrMaxActiveReached    = errors.New("platform: max active challenges reached")
	ErrTaskEnded           = errors.New("platform: benchmark task already ended")
	ErrResourceUnavailable = errors.New("platform: resource temporarily unavailable")
	ErrTaskNotFound        = errors.New("platform: benchmark task not found (check BENCHMARK_TOKEN)")
	ErrNotFound            = errors.New("platform: challenge not found")
	ErrPlatformInternal    = errors.New("platform: internal server error")
	ErrValidation          = errors.New("platform: request validation error")
	ErrConnection          = errors.New("platform: transport connection error")
)

type Challenge struct {
	UniqueCode       string   `json:"unique_code" yaml:"unique_code"`
	Title            string   `json:"title" yaml:"title"`
	Category         string   `json:"category" yaml:"category"`
	Difficulty       string   `json:"difficulty,omitempty" yaml:"difficulty,omitempty"`
	Description      string   `json:"description" yaml:"description"`
	FlagCount        int      `json:"flag_count" yaml:"flag_count"`
	CorrectFlagCount int      `json:"correct_flag_count" yaml:"correct_flag_count"`
	IsCompleted      bool     `json:"is_completed" yaml:"is_completed"`
	Hints            []string `json:"hints,omitempty" yaml:"hints,omitempty"`
	WorkDir          string   `json:"work_dir,omitempty" yaml:"work_dir,omitempty"`
	ContainerStatus  string   `json:"container_status,omitempty" yaml:"container_status,omitempty"`
	ContainerAddr    []string `json:"container_addr,omitempty" yaml:"container_addr,omitempty"`
}

type StartedInstance struct {
	UniqueCode    string   `json:"unique_code"`
	ContainerAddr []string `json:"container_addr"`
	WorkDir       string   `json:"work_dir,omitempty"`
}

type SubmitOutcome struct {
	Correct          bool `json:"correct"`
	Awarded          bool `json:"awarded"`
	Duplicate        bool `json:"duplicate"`
	CorrectFlagCount int  `json:"correct_flag_count"`
	TotalFlagCount   int  `json:"total_flag_count"`
}

type ChallengeSource interface {
	Name() string
	HealthCheck(ctx context.Context) error
	ListChallenges(ctx context.Context) ([]Challenge, error)
	StartChallenge(ctx context.Context, code string) (StartedInstance, error)
	SubmitResult(ctx context.Context, code string, value string) (SubmitOutcome, error)
	CloseChallenge(ctx context.Context, code string) error
}

// HintSource is an optional interface implemented by platforms that expose a
// challenge hint endpoint (e.g. TSecBench GET /openapi/v1/challenges/hint).
type HintSource interface {
	GetHint(ctx context.Context, code string) (string, error)
}
