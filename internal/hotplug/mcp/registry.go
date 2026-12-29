package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type ServerState string

const (
	StateCold    ServerState = "COLD"
	StateWarming ServerState = "WARMING"
	StateActive  ServerState = "ACTIVE"
	StateCooling ServerState = "COOLING"
)

type ServerSpec struct {
	Command       []string `yaml:"command" json:"command"`
	IdleTTLSec    int      `yaml:"idle_ttl_sec" json:"idle_ttl_sec"`
	MaxConcurrent int      `yaml:"max_concurrent" json:"max_concurrent"`
	Description   string   `yaml:"description" json:"description"`
}

type Registry struct {
	SocketPath             string                `yaml:"socket_path"`
	DefaultStartTimeoutSec int                   `yaml:"default_start_timeout_sec"`
	DefaultStopGraceSec    int                   `yaml:"default_stop_grace_sec"`
	Servers                map[string]ServerSpec `yaml:"servers"`
}

func LoadRegistry(path string) (Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Registry{}, fmt.Errorf("mcp: read registry %q: %w", path, err)
	}
	var reg Registry
	if err := yaml.Unmarshal(b, &reg); err != nil {
		return Registry{}, fmt.Errorf("mcp: parse registry %q: %w", path, err)
	}
	reg.ApplyDefaults()
	if err := reg.Validate(); err != nil {
		return Registry{}, err
	}
	return reg, nil
}

func (r *Registry) ApplyDefaults() {
	if strings.TrimSpace(r.SocketPath) == "" {
		r.SocketPath = "/run/witchtrial/mcpd.sock"
	}
	if r.DefaultStartTimeoutSec <= 0 {
		r.DefaultStartTimeoutSec = 15
	}
	if r.DefaultStopGraceSec <= 0 {
		r.DefaultStopGraceSec = 5
	}
	for name, spec := range r.Servers {
		if spec.IdleTTLSec <= 0 {
			spec.IdleTTLSec = 180
		}
		if spec.MaxConcurrent <= 0 {
			spec.MaxConcurrent = 1
		}
		r.Servers[name] = spec
	}
}

func (r Registry) Validate() error {
	if strings.TrimSpace(r.SocketPath) == "" {
		return errors.New("mcp: socket_path must not be empty")
	}
	if r.DefaultStartTimeoutSec <= 0 {
		return errors.New("mcp: default_start_timeout_sec must be > 0")
	}
	if r.DefaultStopGraceSec <= 0 {
		return errors.New("mcp: default_stop_grace_sec must be > 0")
	}
	for name, spec := range r.Servers {
		if strings.TrimSpace(name) == "" {
			return errors.New("mcp: empty server name")
		}
		if len(spec.Command) == 0 || strings.TrimSpace(spec.Command[0]) == "" {
			return fmt.Errorf("mcp: server %q has empty command", name)
		}
		if spec.IdleTTLSec <= 0 {
			return fmt.Errorf("mcp: server %q idle_ttl_sec must be > 0", name)
		}
	}
	return nil
}

func (r Registry) StartTimeout() time.Duration {
	return time.Duration(r.DefaultStartTimeoutSec) * time.Second
}

func (r Registry) StopGrace() time.Duration {
	return time.Duration(r.DefaultStopGraceSec) * time.Second
}

type ServerStatus struct {
	Name        string      `json:"name"`
	State       ServerState `json:"state"`
	Description string      `json:"description"`
	IdleTTLSec  int         `json:"idle_ttl_sec"`
	LastUsedAt  time.Time   `json:"last_used_at,omitempty"`
}

type ToolSummary struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}
