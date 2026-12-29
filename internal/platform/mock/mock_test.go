package mock

import (
	"context"
	"errors"
	"testing"

	"witchtrial-go/internal/platform"
)

func TestMockFaultInjectionAndSlots(t *testing.T) {
	ctx := context.Background()
	specs := []ChallengeSpec{
		{Challenge: platform.Challenge{UniqueCode: "c1", Title: "C1", Category: "web"}, ContainerAddr: []string{"127.0.0.1:8001"}, Flags: []string{"flag{1}"}},
		{Challenge: platform.Challenge{UniqueCode: "c2", Title: "C2", Category: "pwn"}, ContainerAddr: []string{"127.0.0.1:8002"}, Flags: []string{"flag{2}"}},
	}

	// 1. VPN check failure
	sVPN := New(1, specs, FaultConfig{VPNCheckFail: true})
	if err := sVPN.HealthCheck(ctx); !errors.Is(err, platform.ErrVPNCheckFailed) {
		t.Fatalf("expected ErrVPNCheckFailed, got %v", err)
	}

	// 2. ResourceUnavailable then MaxActiveReached then Duplicate submit
	s := New(1, specs, FaultConfig{
		StartFailures: map[string][]error{
			"c1": {platform.ErrResourceUnavailable},
		},
	})
	if _, err := s.StartChallenge(ctx, "c1"); !errors.Is(err, platform.ErrResourceUnavailable) {
		t.Fatalf("expected ErrResourceUnavailable, got %v", err)
	}
	if _, err := s.StartChallenge(ctx, "c1"); err != nil {
		t.Fatalf("second StartChallenge c1 failed: %v", err)
	}
	if _, err := s.StartChallenge(ctx, "c2"); !errors.Is(err, platform.ErrMaxActiveReached) {
		t.Fatalf("expected ErrMaxActiveReached, got %v", err)
	}

	out1, err := s.SubmitResult(ctx, "c1", "flag{1}")
	if err != nil || !out1.Correct || !out1.Awarded || out1.Duplicate {
		t.Fatalf("unexpected first submit: %+v err=%v", out1, err)
	}
	out2, err := s.SubmitResult(ctx, "c1", "flag{1}")
	if err != nil || !out2.Correct || out2.Awarded || !out2.Duplicate {
		t.Fatalf("unexpected duplicate submit: %+v err=%v", out2, err)
	}

	if err := s.CloseChallenge(ctx, "c1"); err != nil {
		t.Fatalf("CloseChallenge c1: %v", err)
	}
	if _, err := s.StartChallenge(ctx, "c2"); err != nil {
		t.Fatalf("StartChallenge c2 after close: %v", err)
	}

	s.SetTaskEnded(true)
	if _, err := s.ListChallenges(ctx); !errors.Is(err, platform.ErrTaskEnded) {
		t.Fatalf("expected ErrTaskEnded, got %v", err)
	}
}
