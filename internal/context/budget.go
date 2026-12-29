package context

import (
	"fmt"
	"strings"

	"witchtrial-go/internal/memory"
)

type BudgetConfig struct {
	MaxLines              int
	MaxBytes              int
	HeadTailLines         int
	SlidingBPTurnInterval int
	SlidingBPTokenDelta   int64
}

func DefaultBudgetConfig() BudgetConfig {
	return BudgetConfig{
		MaxLines:              80,
		MaxBytes:              4096,
		HeadTailLines:         30,
		SlidingBPTurnInterval: 2,
		SlidingBPTokenDelta:   2048,
	}
}

type BudgetedOutput struct {
	Text         string
	Truncated    bool
	ArtifactPath string
	TotalLines   int
	TotalBytes   int
}

// FormatWriteTimeOutput applies Layer 1 write-time budgeting before a shell output enters messages[].
// Once formatted, the message is immutable for the lifetime of the epoch.
func FormatWriteTimeOutput(cfg BudgetConfig, ledger *memory.Ledger, epoch, step, exitCode int, raw []byte) (BudgetedOutput, error) {
	if cfg.MaxLines <= 0 {
		cfg.MaxLines = 80
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 4096
	}
	if cfg.HeadTailLines <= 0 {
		cfg.HeadTailLines = 30
	}

	rawStr := string(raw)
	lines := splitLines(rawStr)
	totalLines := len(lines)
	totalBytes := len(raw)

	if totalLines <= cfg.MaxLines && totalBytes <= cfg.MaxBytes {
		return BudgetedOutput{
			Text:       fmt.Sprintf("[exit_code=%d]\n%s", exitCode, rawStr),
			Truncated:  false,
			TotalLines: totalLines,
			TotalBytes: totalBytes,
		}, nil
	}

	artifactPath := fmt.Sprintf("artifacts/cmd_%d_%d.log", epoch, step)
	if ledger != nil {
		var err error
		artifactPath, err = ledger.SaveArtifact(epoch, step, raw)
		if err != nil {
			return BudgetedOutput{}, err
		}
	}

	headN := cfg.HeadTailLines
	tailN := cfg.HeadTailLines
	var b strings.Builder
	fmt.Fprintf(&b, "[exit_code=%d | truncated: total %d lines (%.1f KB) -> saved to %s]\n",
		exitCode, totalLines, float64(totalBytes)/1024.0, artifactPath)

	if totalLines <= headN+tailN {
		// Byte limit exceeded on long single/few lines: keep head and tail byte slices.
		half := cfg.MaxBytes / 2
		if half < 256 {
			half = 256
		}
		headBytes := rawStr
		tailBytes := ""
		if len(rawStr) > half*2 {
			headBytes = rawStr[:half]
			tailBytes = rawStr[len(rawStr)-half:]
		}
		b.WriteString("--- HEAD ---\n")
		b.WriteString(headBytes)
		fmt.Fprintf(&b, "\n--- OMITTED %d BYTES (use `rg` or `sed -n 'a,bp' %s` to inspect) ---\n", totalBytes-len(headBytes)-len(tailBytes), artifactPath)
		b.WriteString("--- TAIL ---\n")
		b.WriteString(tailBytes)
	} else {
		omitted := totalLines - headN - tailN
		fmt.Fprintf(&b, "--- HEAD (%d lines) ---\n", headN)
		b.WriteString(strings.Join(lines[:headN], "\n"))
		fmt.Fprintf(&b, "\n--- OMITTED %d LINES (use `rg` or `sed -n 'a,bp' %s` to inspect) ---\n", omitted, artifactPath)
		fmt.Fprintf(&b, "--- TAIL (%d lines) ---\n", tailN)
		b.WriteString(strings.Join(lines[totalLines-tailN:], "\n"))
	}

	return BudgetedOutput{
		Text:         b.String(),
		Truncated:    true,
		ArtifactPath: artifactPath,
		TotalLines:   totalLines,
		TotalBytes:   totalBytes,
	}, nil
}

// SlidingBreakpointTracker decides when to advance Anthropic cache_control BP#2.
// Moving BP#2 every N turns or +2048 uncached tokens keeps cache write overhead low
// while keeping prior history warm.
type SlidingBreakpointTracker struct {
	turnInterval       int
	tokenDelta         int64
	currentIdx         int
	turnsSinceMove     int
	uncachedTokenDelta int64
}

func NewSlidingBreakpointTracker(turnInterval int, tokenDelta int64) *SlidingBreakpointTracker {
	if turnInterval <= 0 {
		turnInterval = 2
	}
	if tokenDelta <= 0 {
		tokenDelta = 2048
	}
	return &SlidingBreakpointTracker{
		turnInterval: turnInterval,
		tokenDelta:   tokenDelta,
		currentIdx:   -1,
	}
}

// CurrentIndex returns the message index currently holding BP#2, or -1 if unset.
func (t *SlidingBreakpointTracker) CurrentIndex() int {
	return t.currentIdx
}

// OnTurn evaluates whether BP#2 should move to latestAnchorIdx.
// Returns (newIndex, prevIndex, moved).
func (t *SlidingBreakpointTracker) OnTurn(latestAnchorIdx int, addedTokens int64) (int, int, bool) {
	if latestAnchorIdx < 0 {
		return t.currentIdx, -1, false
	}
	t.turnsSinceMove++
	if addedTokens > 0 {
		t.uncachedTokenDelta += addedTokens
	}
	if t.currentIdx == -1 || t.turnsSinceMove >= t.turnInterval || t.uncachedTokenDelta >= t.tokenDelta {
		prev := t.currentIdx
		t.currentIdx = latestAnchorIdx
		t.turnsSinceMove = 0
		t.uncachedTokenDelta = 0
		return latestAnchorIdx, prev, true
	}
	return t.currentIdx, -1, false
}

func (t *SlidingBreakpointTracker) Reset() {
	t.currentIdx = -1
	t.turnsSinceMove = 0
	t.uncachedTokenDelta = 0
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
