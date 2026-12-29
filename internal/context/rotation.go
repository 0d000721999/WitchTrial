package context

import (
	"fmt"
	"strings"

	"witchtrial-go/internal/memory"
)

type RotationConfig struct {
	ContextWindow        int
	SoftTokenRatio       float64
	HardTokenCap         int64
	MaxSteps             int
	HandoffMaxChars      int
	BootstrapRecentFacts int
}

func DefaultRotationConfig() RotationConfig {
	return RotationConfig{
		ContextWindow:        200000,
		SoftTokenRatio:       0.65,
		HardTokenCap:         160000,
		MaxSteps:             40,
		HandoffMaxChars:      1600,
		BootstrapRecentFacts: 15,
	}
}

// TokenThreshold returns min(int64(contextWindow * softTokenRatio), hardTokenCap).
func (c RotationConfig) TokenThreshold() int64 {
	w := c.ContextWindow
	if w <= 0 {
		w = 200000
	}
	ratio := c.SoftTokenRatio
	if ratio <= 0 || ratio > 1 {
		ratio = 0.65
	}
	capVal := c.HardTokenCap
	if capVal <= 0 {
		capVal = 160000
	}
	soft := int64(float64(w) * ratio)
	if soft < capVal {
		return soft
	}
	return capVal
}

// ShouldRotate reports whether the current epoch must rotate via Layer 2 hot-cache compaction.
func (c RotationConfig) ShouldRotate(currentInputTokens int64, stepsInEpoch int) (bool, string) {
	maxSteps := c.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 40
	}
	if currentInputTokens >= c.TokenThreshold() {
		return true, "token_threshold"
	}
	if stepsInEpoch >= maxSteps {
		return true, "step_limit"
	}
	return false, ""
}

// CompactionPrompt returns the fixed prompt appended to the hot-cached epoch
// right before rotation so the full KV cache is reused for summarization.
func CompactionPrompt(maxChars int) string {
	if maxChars <= 0 {
		maxChars = 1600
	}
	return fmt.Sprintf(`Epoch boundary reached. Produce a concise structured handoff memo in at most %d characters using ONLY these five sections:
1. Verified Facts (cite fact IDs and episodes.log line numbers; never invent offsets/ports/parameters)
2. Active Analysis Path
3. Dead Ends (disproven paths and why)
4. Key Artifacts (file paths)
5. Next Concrete Action (single exact command for step 1 of next epoch)

Do not call any tools; output only the handoff markdown.`, maxChars)
}

// ClampHandoff trims handoff text to at most maxChars Unicode runes.
func ClampHandoff(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if maxChars <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars])
}

// BuildBootstrapMessage constructs the Epoch N+1 initial user message from:
// challenge header + HANDOFF_latest.md + most recent active non-superseded facts + artifact index.
func BuildBootstrapMessage(challengeHeader string, ledger *memory.Ledger, recentFactsLimit int) (string, error) {
	if recentFactsLimit <= 0 {
		recentFactsLimit = 15
	}
	var b strings.Builder
	if strings.TrimSpace(challengeHeader) != "" {
		b.WriteString(strings.TrimSpace(challengeHeader))
		b.WriteString("\n\n")
	}
	if ledger == nil {
		return strings.TrimSpace(b.String()), nil
	}

	handoff, err := ledger.LatestHandoff()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(handoff) != "" {
		b.WriteString("## Latest Handoff Memo (HANDOFF_latest.md — degraded memo; verify uncertain details in episodes.log/artifacts/)\n")
		b.WriteString(strings.TrimSpace(handoff))
		b.WriteString("\n\n")
	}

	facts, err := ledger.ActiveFacts(recentFactsLimit)
	if err != nil {
		return "", err
	}
	if len(facts) > 0 {
		b.WriteString("## Active Verified Facts / Intents / Dead Ends (facts.jsonl)\n")
		for _, f := range facts {
			fmt.Fprintf(&b, "- [%s|%s] %s (ref: %s)\n", f.ID, f.Kind, f.Content, f.EvidenceRef)
		}
		b.WriteString("\n")
	}

	artifacts, err := ledger.ListArtifacts()
	if err != nil {
		return "", err
	}
	if len(artifacts) > 0 {
		b.WriteString("## Saved Artifacts (inspect via rg/sed)\n")
		for _, a := range artifacts {
			fmt.Fprintf(&b, "- %s\n", a)
		}
	}

	return strings.TrimSpace(b.String()), nil
}
