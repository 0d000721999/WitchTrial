package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	actx "witchtrial-go/internal/context"
	"witchtrial-go/internal/core"
	"witchtrial-go/internal/memory"
	"witchtrial-go/internal/platform"
)

type WorkerConfig struct {
	Model           string
	MaxTokens       int
	Temperature     float64
	SystemPrompt    string
	Budget          actx.BudgetConfig
	Rotation        actx.RotationConfig
	LoopGuard       LoopGuardConfig
	MaxEpochs       int // 0 means unlimited within slice
	PrefixCacheKey  string
	EnvironmentNote string
}

type Worker struct {
	rt       *core.Runtime
	provider LLMProvider
	shell    ShellExecutor
	source   platform.ChallengeSource
	helper   HelperRunner
	cfg      WorkerConfig
	prefix   *actx.FrozenPrefix
	tools    []ToolDefinition
}

func NewWorker(
	rt *core.Runtime,
	provider LLMProvider,
	shell ShellExecutor,
	source platform.ChallengeSource,
	helper HelperRunner,
	cfg WorkerConfig,
) (*Worker, error) {
	if provider == nil {
		return nil, errors.New("native: nil LLMProvider")
	}
	if shell == nil {
		shell = &LocalShellExecutor{}
	}
	tools, toolsJSON := StaticTools()
	var guard *core.AppendOnlyGuard
	if rt != nil {
		guard = rt.Guard()
	}
	prefix, err := actx.NewFrozenPrefix(guard, cfg.SystemPrompt, toolsJSON)
	if err != nil {
		return nil, err
	}
	if cfg.LoopGuard.DefaultCmdTimeoutSec <= 0 {
		cfg.LoopGuard = DefaultLoopGuardConfig()
	}
	return &Worker{
		rt:       rt,
		provider: provider,
		shell:    shell,
		source:   source,
		helper:   helper,
		cfg:      cfg,
		prefix:   prefix,
		tools:    tools,
	}, nil
}

func (w *Worker) PrefixHash() string {
	return w.prefix.SHA256
}

type RunParams struct {
	Challenge     platform.Challenge
	Instance      platform.StartedInstance
	Ledger        *memory.Ledger
	StartEpoch    int
	SliceDeadline time.Time
	TierName      string
	// OnExtendSlice optionally extends SliceDeadline in-place without rotating
	// the epoch or discarding the hot KV cache when progress is observed.
	OnExtendSlice func(outcome RunOutcome) (newDeadline time.Time, ok bool)
}

func (w *Worker) Run(ctx context.Context, p RunParams) (RunOutcome, error) {
	started := time.Now()
	sliceDuration := time.Duration(0)
	if !p.SliceDeadline.IsZero() {
		sliceDuration = p.SliceDeadline.Sub(started)
	}
	epoch := p.StartEpoch
	if epoch <= 0 {
		epoch = 1
	}

	outcome := RunOutcome{
		ChallengeID:  p.Challenge.UniqueCode,
		CorrectFlags: p.Challenge.CorrectFlagCount,
		TotalFlags:   p.Challenge.FlagCount,
	}

	workDir := p.Instance.WorkDir
	if workDir == "" && p.Ledger != nil {
		workDir = p.Ledger.RootDir()
	}

	header := formatChallengeHeader(p.Challenge, p.Instance, p.Ledger, w.cfg.EnvironmentNote)
	bootstrapText, err := actx.BuildBootstrapMessage(header, p.Ledger, w.cfg.Rotation.BootstrapRecentFacts)
	if err != nil {
		return outcome, fmt.Errorf("native: build bootstrap message: %w", err)
	}

	sessionKey := p.Challenge.UniqueCode
	messages := []Message{{Role: RoleUser, Content: bootstrapText}}
	bpTracker := actx.NewSlidingBreakpointTracker(w.cfg.Budget.SlidingBPTurnInterval, w.cfg.Budget.SlidingBPTokenDelta)
	w.advanceSlidingBP(messages, 0, bpTracker, 0)

	if w.rt != nil {
		w.rt.Guard().ResetEpoch(sessionKey)
	}

	stepsInEpoch := 0
	lastInputTokens := int64(0)
	prevInputTokens := int64(0)
	consecutiveAPIErrs := 0
	emptyToolNudges := 0
	noToolRecoveries := 0
	stall := &stallTracker{}
	extendDenied := false

	tryExtendSlice := func() bool {
		if extendDenied || p.OnExtendSlice == nil || p.SliceDeadline.IsZero() {
			return false
		}
		if !outcome.HasProgress || stall.count >= w.cfg.LoopGuard.RepeatErrorNudgeAt {
			return false
		}
		nextDeadline, ok := p.OnExtendSlice(outcome)
		minGain := 15 * time.Second
		if sliceDuration > 0 && sliceDuration/4 < minGain {
			minGain = sliceDuration / 4
		}
		if minGain < 50*time.Millisecond {
			minGain = 50 * time.Millisecond
		}
		if !ok || nextDeadline.Sub(p.SliceDeadline) < minGain {
			extendDenied = true
			return false
		}
		p.SliceDeadline = nextDeadline
		if rem := time.Until(nextDeadline); rem > sliceDuration {
			sliceDuration = rem
		}
		return true
	}

	for {
		if err := ctx.Err(); err != nil {
			outcome.StopReason = "context_canceled"
			outcome.Duration = time.Since(started)
			return outcome, nil
		}

		if !p.SliceDeadline.IsZero() && time.Now().After(p.SliceDeadline) {
			if !tryExtendSlice() {
				archPath, _ := w.rotateEpoch(ctx, p, epoch, messages, "slice_expired", false)
				if archPath != "" {
					outcome.LastHandoffPath = archPath
				}
				outcome.StopReason = "slice_expired"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
		}

		if w.rt != nil && w.rt.Snapshot().BudgetRemaining <= 0 {
			outcome.StopReason = "budget_exhausted"
			outcome.Duration = time.Since(started)
			return outcome, nil
		}

		// Verify L0 frozen prefix & L1 append-only invariant before every request.
		if err := w.verifyInvariants(sessionKey, messages); err != nil {
			return outcome, err
		}

		req := CompletionRequest{
			Model:          w.cfg.Model,
			SystemPrompt:   w.prefix.SystemPrompt,
			Tools:          w.tools,
			Messages:       messages,
			MaxTokens:      w.cfg.MaxTokens,
			Temperature:    w.cfg.Temperature,
			PrefixCacheKey: w.prefixCacheKey(p.Challenge.UniqueCode),
		}

		resp, err := w.provider.Complete(ctx, req)
		if err != nil {
			if errors.Is(err, ErrAPIQuotaExhausted) {
				outcome.QuotaExhausted = true
				outcome.StopReason = "api_error"
				outcome.Duration = time.Since(started)
				return outcome, err
			}
			consecutiveAPIErrs++
			if consecutiveAPIErrs >= w.cfg.LoopGuard.MaxConsecutiveAPIErrs {
				outcome.StopReason = "api_error"
				outcome.Duration = time.Since(started)
				return outcome, fmt.Errorf("native: max consecutive api errors (%d): %w", consecutiveAPIErrs, err)
			}
			backoff := time.Duration(1<<(consecutiveAPIErrs-1)) * 500 * time.Millisecond
			select {
			case <-time.After(backoff):
				continue
			case <-ctx.Done():
				outcome.StopReason = "context_canceled"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
		}
		consecutiveAPIErrs = 0
		stepsInEpoch++
		outcome.StepsExecuted++

		prevInputTokens = lastInputTokens
		lastInputTokens = resp.Usage.InputTokens
		deltaTokens := lastInputTokens - prevInputTokens
		if deltaTokens < 0 {
			deltaTokens = 0
		}

		if w.rt != nil {
			w.rt.RecordTokens(ctx, resp.Usage.InputTokens, resp.Usage.CacheReadTokens, resp.Usage.OutputTokens)
			w.rt.Bus().Publish(ctx, core.Event{
				Type:        core.EventStepCompleted,
				ChallengeID: p.Challenge.UniqueCode,
				Payload: map[string]any{
					"epoch":                 epoch,
					"step":                  stepsInEpoch,
					"tier":                  p.TierName,
					"input_tokens":          resp.Usage.InputTokens,
					"cached_tokens":         resp.Usage.CacheReadTokens,
					"cache_creation_tokens": resp.Usage.CacheCreationTokens,
					"output_tokens":         resp.Usage.OutputTokens,
					"latency_ms":            resp.LatencyMs,
					"tool_calls":            len(resp.Message.ToolCalls),
				},
			})
		}

		if len(resp.Message.ToolCalls) == 0 && strings.TrimSpace(resp.Message.Content) == "" {
			// Keep every provider turn valid: some gateways reject an assistant
			// message that has neither content nor tool_calls.
			resp.Message.Content = "[assistant produced no content or tool call]"
		}
		// Append assistant message (100% append-only for the rest of this epoch).
		messages = append(messages, resp.Message)

		if len(resp.Message.ToolCalls) == 0 {
			truncated := strings.EqualFold(resp.StopReason, "length") ||
				strings.EqualFold(resp.StopReason, "max_tokens") ||
				(w.cfg.MaxTokens > 0 && resp.Usage.OutputTokens >= int64(w.cfg.MaxTokens))
			const maxNoToolNudges = 2
			if emptyToolNudges < maxNoToolNudges {
				emptyToolNudges++
				nudge := "No tool call was issued. Call exec_shell to continue, submit_result if you have a verified answer, or handoff to wrap up."
				if truncated {
					nudge = fmt.Sprintf("Your previous response hit the output limit (%d tokens) before issuing any tool call. Do not write a long analysis or restate the plan. Reply with at most 80 words and immediately call exactly one tool: exec_shell, submit_result, or handoff.", resp.Usage.OutputTokens)
				}
				messages = append(messages, Message{
					Role:    RoleUser,
					Content: nudge,
				})
				w.advanceSlidingBP(messages, len(messages)-1, bpTracker, deltaTokens)
				continue
			}
			// A truncated or no-tool turn must not consume an entire scheduler
			// round. Rotate into a fresh epoch with the deterministic fallback
			// memo and keep the current time slice alive; give up only after
			// repeated failed recoveries within this slice.
			archPath, _ := w.rotateEpoch(ctx, p, epoch, messages, "no_tool_call", false)
			if archPath != "" {
				outcome.LastHandoffPath = archPath
			}
			outcome.EpochsCompleted++
			noToolRecoveries++
			if noToolRecoveries > 2 {
				outcome.StopReason = "handoff"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
			epoch++
			messages, stepsInEpoch, lastInputTokens, err = w.startNewEpoch(sessionKey, header, p.Ledger, bpTracker)
			if err != nil {
				return outcome, err
			}
			emptyToolNudges = 0
			stall.reset()
			continue
		}
		emptyToolNudges = 0

		// Execute all tool calls in this turn.
		wantsHandoff := false
		handoffStatus := ""
		solvedNow := false
		forcedStallHandoff := false

		for _, tc := range resp.Message.ToolCalls {
			resultText, ctrl := w.executeTool(ctx, p, workDir, epoch, stepsInEpoch, tc, stall, &outcome)

			// Extend in-place with hot KV cache before emitting a slice-expiry wrap-up notice.
			if !p.SliceDeadline.IsZero() && time.Until(p.SliceDeadline) <= wrapUpLead(sliceDuration) {
				tryExtendSlice()
			}

			// Append wrap-up signal when close to step limit or slice deadline.
			if notice := w.wrapUpNotice(stepsInEpoch, p.SliceDeadline, sliceDuration); notice != "" {
				resultText += "\n" + notice
			}

			messages = append(messages, Message{
				Role:       RoleTool,
				ToolCallID: tc.ID,
				Content:    resultText,
			})

			if ctrl.solved {
				solvedNow = true
			}
			if ctrl.handoff {
				wantsHandoff = true
				handoffStatus = ctrl.handoffStatus
			}
			if ctrl.stalled {
				forcedStallHandoff = true
			}
		}

		// Update sliding BP#2 on the latest tool result message.
		w.advanceSlidingBP(messages, len(messages)-1, bpTracker, deltaTokens)

		if solvedNow {
			outcome.Solved = true
			outcome.HasProgress = true
			outcome.StopReason = "solved"
			outcome.Duration = time.Since(started)
			return outcome, nil
		}

		if forcedStallHandoff {
			archPath, _ := w.rotateEpoch(ctx, p, epoch, messages, "stalled", true)
			if archPath != "" {
				outcome.LastHandoffPath = archPath
			}
			outcome.EpochsCompleted++
			outcome.StopReason = "stalled"
			outcome.Duration = time.Since(started)
			return outcome, nil
		}

		if wantsHandoff {
			archPath, _ := w.rotateEpoch(ctx, p, epoch, messages, "explicit_handoff:"+handoffStatus, true)
			if archPath != "" {
				outcome.LastHandoffPath = archPath
			}
			outcome.EpochsCompleted++
			if handoffStatus == "blocked" || handoffStatus == "done" {
				outcome.StopReason = "handoff"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
			// Avoid wrap-up handoff thrashing spiral when the time slice is already ending.
			if !p.SliceDeadline.IsZero() && time.Until(p.SliceDeadline) <= wrapUpLead(sliceDuration) {
				if extendDenied {
					outcome.StopReason = "handoff"
				} else {
					outcome.StopReason = "slice_expired"
				}
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
			// Explicit progress handoff rotates into a fresh epoch unless MaxEpochs reached.
			if w.cfg.MaxEpochs > 0 && outcome.EpochsCompleted >= w.cfg.MaxEpochs {
				outcome.StopReason = "handoff"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
			epoch++
			messages, stepsInEpoch, lastInputTokens, err = w.startNewEpoch(sessionKey, header, p.Ledger, bpTracker)
			if err != nil {
				return outcome, err
			}
			stall.reset()
			continue
		}

		// Check Layer 2 automatic epoch rotation thresholds.
		if shouldRot, reason := w.cfg.Rotation.ShouldRotate(lastInputTokens, stepsInEpoch); shouldRot {
			archPath, rotErr := w.rotateEpoch(ctx, p, epoch, messages, reason, true)
			if rotErr != nil {
				return outcome, rotErr
			}
			if archPath != "" {
				outcome.LastHandoffPath = archPath
			}
			outcome.EpochsCompleted++
			if w.cfg.MaxEpochs > 0 && outcome.EpochsCompleted >= w.cfg.MaxEpochs {
				outcome.StopReason = "handoff"
				outcome.Duration = time.Since(started)
				return outcome, nil
			}
			epoch++
			messages, stepsInEpoch, lastInputTokens, err = w.startNewEpoch(sessionKey, header, p.Ledger, bpTracker)
			if err != nil {
				return outcome, err
			}
			stall.reset()
		}
	}
}

type toolControl struct {
	solved        bool
	handoff       bool
	handoffStatus string
	stalled       bool
}

func (w *Worker) executeTool(
	ctx context.Context,
	p RunParams,
	workDir string,
	epoch int,
	step int,
	tc ToolCall,
	stall *stallTracker,
	outcome *RunOutcome,
) (string, toolControl) {
	switch tc.Name {
	case "exec_shell":
		var args ExecShellArgs
		if err := json.Unmarshal([]byte(tc.Arguments), &args); err != nil {
			return fmt.Sprintf("invalid JSON arguments for exec_shell: %v. Fix the JSON syntax and retry.", err), toolControl{}
		}
		timeoutSec := args.TimeoutSec
		if timeoutSec <= 0 {
			timeoutSec = inferCommandTimeoutSec(args.Cmd, w.cfg.LoopGuard.DefaultCmdTimeoutSec, w.cfg.LoopGuard.MaxCmdTimeoutSec)
		}
		if timeoutSec > w.cfg.LoopGuard.MaxCmdTimeoutSec {
			timeoutSec = w.cfg.LoopGuard.MaxCmdTimeoutSec
		}
		sr, err := w.shell.Exec(ctx, workDir, args.Cmd, time.Duration(timeoutSec)*time.Second)
		if err != nil {
			return fmt.Sprintf("exec_shell internal error: %v", err), toolControl{}
		}
		budgeted, err := actx.FormatWriteTimeOutput(w.cfg.Budget, p.Ledger, epoch, step, sr.ExitCode, sr.Output)
		if err != nil {
			return fmt.Sprintf("exec_shell ledger error: %v", err), toolControl{}
		}
		text := budgeted.Text
		if p.Ledger != nil {
			if _, ledgerErr := p.Ledger.AppendEpisode(memory.EpisodeEntry{
				Epoch:        epoch,
				Step:         step,
				Command:      args.Cmd,
				ExitCode:     sr.ExitCode,
				DurationMs:   sr.DurationMs,
				ArtifactPath: budgeted.ArtifactPath,
				Summary:      compactSummary(sr.Output),
			}); ledgerErr != nil {
				text += "\n[LEDGER WARNING] Failed to append episodes.log: " + ledgerErr.Error()
			}
		}
		repeats := stall.observe(args.Cmd, sr.ExitCode, sr.Output)
		substantive := repeats == 1 && sr.ExitCode == 0 && isSubstantiveCommand(args.Cmd, sr.Output)
		if substantive {
			outcome.HasProgress = true
		}
		lowYield := stall.observeYield(substantive)
		if repeats >= w.cfg.LoopGuard.RepeatErrorHandoffAt {
			text += "\n[STALL GUARD] Repeated identical or oscillating failure/no-progress threshold reached; forcing epoch handoff."
			return text, toolControl{stalled: true}
		}
		if repeats >= w.cfg.LoopGuard.RepeatErrorNudgeAt {
			text += "\n[STALL GUARD] Same error/output repeated or oscillating; change strategy, inspect episodes.log/artifacts, or call handoff."
		} else if lowYield >= 8 && (lowYield-8)%4 == 0 {
			text += fmt.Sprintf("\n[BUDGET CHECKPOINT] %d consecutive low-yield/failing steps. Stop minor parameter tweaks: summarize dead ends, consult skillctl for an alternative attack vector, or pivot strategy.", lowYield)
		}
		return text, toolControl{}

	case "submit_result":
		var args SubmitResultArgs
		if err := json.Unmarshal([]byte(tc.Arguments), &args); err != nil {
			return fmt.Sprintf("invalid JSON arguments for submit_result: %v", err), toolControl{}
		}
		if strings.TrimSpace(args.Value) == "" || strings.TrimSpace(args.Evidence) == "" {
			return "submit_result requires non-empty value and evidence citing step or artifact path.", toolControl{}
		}
		if w.source == nil {
			return "submit_result unavailable: no platform source configured", toolControl{}
		}
		sub, err := w.source.SubmitResult(ctx, p.Challenge.UniqueCode, args.Value)
		if err != nil {
			return fmt.Sprintf("submit_result error: %v", err), toolControl{}
		}
		if w.rt != nil {
			w.rt.Bus().Publish(ctx, core.Event{
				Type:        core.EventResultSubmitted,
				ChallengeID: p.Challenge.UniqueCode,
				Payload: map[string]any{
					"correct":            sub.Correct,
					"awarded":            sub.Awarded,
					"duplicate":          sub.Duplicate,
					"correct_flag_count": sub.CorrectFlagCount,
					"total_flag_count":   sub.TotalFlagCount,
					"evidence":           args.Evidence,
				},
			})
		}
		outcome.CorrectFlags = sub.CorrectFlagCount
		if sub.TotalFlagCount > 0 {
			outcome.TotalFlags = sub.TotalFlagCount
		}
		var factWarning string
		if sub.Awarded {
			outcome.HasProgress = true
			stall.reset()
			if p.Ledger != nil {
				if _, appendErr := p.Ledger.AppendFact(memory.FactNode{
					Epoch:       epoch,
					Step:        step,
					Kind:        memory.NodeFact,
					Content:     fmt.Sprintf("Verified submission accepted (%d/%d)", sub.CorrectFlagCount, sub.TotalFlagCount),
					EvidenceRef: args.Evidence,
				}); appendErr != nil {
					factWarning = "\n[LEDGER WARNING] Failed to append accepted fact: " + appendErr.Error()
				}
			}
		}
		remaining := sub.TotalFlagCount - sub.CorrectFlagCount
		if remaining < 0 {
			remaining = 0
		}
		msg := fmt.Sprintf("submit_result: correct=%v awarded=%v duplicate=%v progress=%d/%d remaining=%d",
			sub.Correct, sub.Awarded, sub.Duplicate, sub.CorrectFlagCount, sub.TotalFlagCount, remaining) + factWarning
		if remaining > 0 {
			switch {
			case sub.Duplicate:
				msg += fmt.Sprintf("\n[DUPLICATE] This flag was already accepted; %d flag(s) still remain. Do not resubmit it; continue with a different flag or target.", remaining)
			case sub.Correct:
				msg += fmt.Sprintf("\n[MULTI-FLAG] Flag accepted; %d flag(s) still remain. Continue hunting immediately; do not stop or handoff until remaining=0. Enumerate other targets, accounts, files, database rows, secrets, and services.", remaining)
			default:
				msg += fmt.Sprintf("\n[REJECTED] This candidate was not accepted; %d flag(s) remain. Re-verify the value against raw evidence, then continue with a different vector or target.", remaining)
			}
		}
		solved := sub.TotalFlagCount > 0 && sub.CorrectFlagCount >= sub.TotalFlagCount
		return msg, toolControl{solved: solved}

	case "spawn_helper":
		var args SpawnHelperArgs
		if err := json.Unmarshal([]byte(tc.Arguments), &args); err != nil {
			return fmt.Sprintf("invalid JSON arguments for spawn_helper: %v", err), toolControl{}
		}
		if w.helper == nil {
			return "HELPER_DENIED_DISABLED: helper runner is not enabled; proceed sequentially.", toolControl{}
		}
		res, err := w.helper.RunHelper(ctx, HelperRequest{
			ChallengeID:   p.Challenge.UniqueCode,
			Goal:          args.Goal,
			EvidencePaths: args.EvidencePaths,
			StopCondition: args.StopCondition,
			BudgetSteps:   args.BudgetSteps,
			WorkDir:       workDir,
		})
		if err != nil {
			return fmt.Sprintf("spawn_helper failed: %v", err), toolControl{}
		}
		if !res.Allowed {
			return fmt.Sprintf("HELPER_DENIED: %s. Proceed sequentially.", res.DenyReason), toolControl{}
		}
		outcome.HasProgress = true
		b, _ := json.Marshal(res)
		return string(b), toolControl{}

	case "handoff":
		var args HandoffArgs
		if err := json.Unmarshal([]byte(tc.Arguments), &args); err != nil {
			return fmt.Sprintf("invalid JSON arguments for handoff: %v", err), toolControl{}
		}
		if args.Status != "progress" && args.Status != "blocked" && args.Status != "done" {
			return `handoff status must be "progress", "blocked", or "done"`, toolControl{}
		}
		nextStep := strings.TrimSpace(args.NextStep)
		hasContent := nextStep != ""
		for _, f := range args.Facts {
			if strings.TrimSpace(f) != "" {
				hasContent = true
				break
			}
		}
		if !hasContent {
			for _, intent := range args.OpenIntents {
				if strings.TrimSpace(intent) != "" {
					hasContent = true
					break
				}
			}
		}
		if args.Status == "progress" && !hasContent {
			return "handoff status=progress requires at least one concrete fact, open_intent, or next_step; record the verified progress and next command before rotating.", toolControl{}
		}
		if args.Status == "done" && outcome.TotalFlags > 1 && outcome.CorrectFlags < outcome.TotalFlags {
			remaining := outcome.TotalFlags - outcome.CorrectFlags
			return fmt.Sprintf("handoff status=done rejected: only %d/%d flags accepted (%d remaining). Continue enumerating remaining flags, or use status=progress when switching strategy.", outcome.CorrectFlags, outcome.TotalFlags, remaining), toolControl{}
		}
		var ledgerWarnings []string
		if p.Ledger != nil {
			appendFact := func(node memory.FactNode) {
				if _, appendErr := p.Ledger.AppendFact(node); appendErr != nil {
					ledgerWarnings = append(ledgerWarnings, appendErr.Error())
				}
			}
			for _, f := range args.Facts {
				f = strings.TrimSpace(f)
				if f == "" {
					continue
				}
				appendFact(memory.FactNode{
					Epoch:       epoch,
					Step:        step,
					Kind:        memory.NodeFact,
					Content:     f,
					EvidenceRef: fmt.Sprintf("handoff:epoch_%d_step_%d", epoch, step),
				})
			}
			for _, intent := range args.OpenIntents {
				intent = strings.TrimSpace(intent)
				if intent == "" {
					continue
				}
				appendFact(memory.FactNode{
					Epoch:       epoch,
					Step:        step,
					Kind:        memory.NodeIntent,
					Content:     intent,
					EvidenceRef: fmt.Sprintf("handoff:epoch_%d_step_%d", epoch, step),
				})
			}
			if nextStep != "" {
				appendFact(memory.FactNode{
					Epoch:       epoch,
					Step:        step,
					Kind:        memory.NodeIntent,
					Content:     "Next step: " + nextStep,
					EvidenceRef: fmt.Sprintf("handoff:epoch_%d_step_%d", epoch, step),
				})
			}
		}
		if args.Status == "progress" {
			outcome.HasProgress = true
		}
		msg := fmt.Sprintf("handoff accepted (status=%s, facts=%d, open_intents=%d, next_step=%t); initiating hot-cache compaction.", args.Status, len(args.Facts), len(args.OpenIntents), nextStep != "")
		if len(ledgerWarnings) > 0 {
			msg += "\n[LEDGER WARNING] " + strings.Join(ledgerWarnings, "; ")
		}
		return msg, toolControl{
			handoff:       true,
			handoffStatus: args.Status,
		}

	default:
		return fmt.Sprintf("unknown tool %q; only exec_shell, submit_result, spawn_helper, handoff exist", tc.Name), toolControl{}
	}
}

// rotateEpoch performs Layer 2 hot-cache compaction by appending CompactionPrompt
// directly onto the warm message prefix, archiving HANDOFF_r<epoch>.md, and updating HANDOFF_latest.md.
func (w *Worker) rotateEpoch(
	ctx context.Context,
	p RunParams,
	epoch int,
	messages []Message,
	reason string,
	useLLM bool,
) (string, error) {
	var memo string
	var compactUsage TokenUsage
	if useLLM && ctx.Err() == nil {
		compactMsgs := append(append([]Message(nil), messages...), Message{
			Role:    RoleUser,
			Content: actx.CompactionPrompt(w.cfg.Rotation.HandoffMaxChars),
		})
		resp, err := w.provider.Complete(ctx, CompletionRequest{
			Model:          w.cfg.Model,
			SystemPrompt:   w.prefix.SystemPrompt,
			Tools:          w.tools,
			Messages:       compactMsgs,
			MaxTokens:      1536,
			Temperature:    0.1,
			PrefixCacheKey: w.prefixCacheKey(p.Challenge.UniqueCode),
		})
		if err == nil {
			compactUsage = resp.Usage
			if w.rt != nil {
				w.rt.RecordTokens(ctx, resp.Usage.InputTokens, resp.Usage.CacheReadTokens, resp.Usage.OutputTokens)
			}
			memo = actx.ClampHandoff(resp.Message.Content, w.cfg.Rotation.HandoffMaxChars)
		}
	}
	if memo == "" {
		memo = buildFallbackHandoff(p.Ledger, epoch, reason, w.cfg.Rotation.HandoffMaxChars)
	}

	var archivePath string
	if p.Ledger != nil {
		var err error
		archivePath, err = p.Ledger.SaveHandoff(epoch, memo)
		if err != nil {
			return "", err
		}
	}
	if w.rt != nil {
		payload := map[string]any{
			"epoch":        epoch,
			"reason":       reason,
			"handoff_path": archivePath,
		}
		if compactUsage.InputTokens > 0 || compactUsage.OutputTokens > 0 {
			payload["input_tokens"] = compactUsage.InputTokens
			payload["cached_tokens"] = compactUsage.CacheReadTokens
			payload["cache_creation_tokens"] = compactUsage.CacheCreationTokens
			payload["output_tokens"] = compactUsage.OutputTokens
		}
		w.rt.Bus().Publish(ctx, core.Event{
			Type:        core.EventEpochRotated,
			ChallengeID: p.Challenge.UniqueCode,
			Payload:     payload,
		})
	}
	return archivePath, nil
}

func (w *Worker) startNewEpoch(
	sessionKey string,
	header string,
	ledger *memory.Ledger,
	bpTracker *actx.SlidingBreakpointTracker,
) ([]Message, int, int64, error) {
	if w.rt != nil {
		w.rt.Guard().ResetEpoch(sessionKey)
	}
	bpTracker.Reset()
	bootstrapText, err := actx.BuildBootstrapMessage(header, ledger, w.cfg.Rotation.BootstrapRecentFacts)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("native: rebuild bootstrap: %w", err)
	}
	msgs := []Message{{Role: RoleUser, Content: bootstrapText}}
	w.advanceSlidingBP(msgs, 0, bpTracker, 0)
	return msgs, 0, 0, nil
}

func (w *Worker) advanceSlidingBP(messages []Message, latestIdx int, tracker *actx.SlidingBreakpointTracker, addedTokens int64) {
	if w.provider.Protocol() != "anthropic" || latestIdx < 0 || latestIdx >= len(messages) {
		return
	}
	newIdx, prevIdx, moved := tracker.OnTurn(latestIdx, addedTokens)
	if !moved {
		return
	}
	if prevIdx >= 0 && prevIdx < len(messages) {
		messages[prevIdx].CacheControl = nil
	}
	messages[newIdx].CacheControl = &CacheControl{Type: "ephemeral"}
}

// verifyInvariants checks L0 prefix SHA-256 immutability and L1 append-only message content.
// Note: CacheControl is a transport-only sliding breakpoint marker and is excluded from content hashing.
func (w *Worker) verifyInvariants(sessionKey string, messages []Message) error {
	if w.rt == nil {
		return nil
	}
	if err := w.prefix.Verify(w.rt.Guard()); err != nil {
		return err
	}
	payloads := make([][]byte, len(messages))
	for i, m := range messages {
		mCopy := m
		mCopy.CacheControl = nil
		b, err := json.Marshal(mCopy)
		if err != nil {
			return fmt.Errorf("native: marshal message %d for guard: %w", i, err)
		}
		payloads[i] = b
	}
	return w.rt.Guard().VerifyAppendOnly(sessionKey, payloads)
}

func (w *Worker) wrapUpNotice(stepsInEpoch int, sliceDeadline time.Time, sliceDuration time.Duration) string {
	maxSteps := w.cfg.Rotation.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 40
	}
	if maxSteps-stepsInEpoch <= 2 {
		return "[WRAP-UP SIGNAL] Epoch step limit nearly reached (<=2 steps left). Call handoff now to preserve findings."
	}
	if !sliceDeadline.IsZero() {
		lead := wrapUpLead(sliceDuration)
		if time.Until(sliceDeadline) <= lead {
			return fmt.Sprintf("[WRAP-UP SIGNAL] Time slice nearly expired (<=%ds left). Call handoff now to archive progress.", int(lead.Seconds()))
		}
	}
	return ""
}

// wrapUpLead scales the wrap-up warning to the slice length so a short local
// probe does not immediately tell the model to hand off on its first step.
func wrapUpLead(sliceDuration time.Duration) time.Duration {
	lead := 45 * time.Second
	if sliceDuration > 0 && sliceDuration/5 < lead {
		lead = sliceDuration / 5
	}
	if lead < 5*time.Second {
		lead = 5 * time.Second
	}
	if sliceDuration > 0 && lead > sliceDuration/2 {
		lead = sliceDuration / 2
	}
	return lead
}

func (w *Worker) prefixCacheKey(challengeID string) string {
	if w.cfg.PrefixCacheKey != "" {
		return w.cfg.PrefixCacheKey
	}
	return "witchtrial-" + challengeID
}

func formatChallengeHeader(c platform.Challenge, inst platform.StartedInstance, ledger *memory.Ledger, environmentNote string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Challenge: %s (%s)\n", c.Title, c.UniqueCode)
	fmt.Fprintf(&b, "Category: %s | Flags: %d/%d\n", c.Category, c.CorrectFlagCount, c.FlagCount)
	if c.FlagCount > 1 {
		fmt.Fprintf(&b, "Multi-Flag Challenge: collect ALL %d flags (%d already accepted). After each accepted flag, continue immediately; do not stop or call handoff while flags remain. Load skill misc/flag-harvesting and, for multi-host targets, intranet/multi-stage-playbook.\n", c.FlagCount, c.CorrectFlagCount)
	}
	if len(inst.ContainerAddr) > 0 {
		fmt.Fprintf(&b, "Target Endpoints: %s\n", strings.Join(inst.ContainerAddr, ", "))
	}
	if ledger != nil {
		fmt.Fprintf(&b, "Ledger Root: %s\n", ledger.RootDir())
	}
	if strings.TrimSpace(environmentNote) != "" {
		fmt.Fprintf(&b, "%s\n", strings.TrimSpace(environmentNote))
	}
	if c.Description != "" {
		fmt.Fprintf(&b, "\nDescription:\n%s\n", c.Description)
	}
	if len(c.Hints) > 0 {
		b.WriteString("\nHints:\n")
		for _, h := range c.Hints {
			fmt.Fprintf(&b, "- %s\n", h)
		}
	}
	return strings.TrimSpace(b.String())
}

func buildFallbackHandoff(ledger *memory.Ledger, epoch int, reason string, maxChars int) string {
	if maxChars <= 0 {
		maxChars = 1600
	}
	if ledger == nil {
		return actx.ClampHandoff(fmt.Sprintf("# Handoff Epoch %d (%s)\nRefer to episodes.log, facts.jsonl, and artifacts/ for verified evidence.", epoch, reason), maxChars)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Handoff Epoch %d (%s)\n", epoch, reason)
	facts, err := ledger.ActiveFacts(5)
	if err != nil {
		fmt.Fprintf(&b, "## Ledger Warning\n- failed to read facts.jsonl: %v\n", err)
	} else if len(facts) > 0 {
		b.WriteString("## Verified Facts\n")
		for _, f := range facts {
			fmt.Fprintf(&b, "- [%s|%s] %s (ref: %s)\n", f.ID, f.Kind, f.Content, f.EvidenceRef)
		}
	}
	episodes, err := ledger.ReadEpisodes()
	if err != nil {
		fmt.Fprintf(&b, "## Ledger Warning\n- failed to read episodes.log: %v\n", err)
	} else if len(episodes) > 0 {
		b.WriteString("## Recent Actions\n")
		start := len(episodes) - 5
		if start < 0 {
			start = 0
		}
		for _, ep := range episodes[start:] {
			cmd := strings.Join(strings.Fields(ep.Command), " ")
			if len(cmd) > 100 {
				cmd = cmd[:100] + "..."
			}
			fmt.Fprintf(&b, "- L%d step=%d rc=%d cmd=%s\n", ep.LineNo, ep.Step, ep.ExitCode, cmd)
		}
	}
	b.WriteString("## Next Concrete Action\n- Inspect episodes.log/artifacts for exact parameters, then continue the active analysis path; verify uncertain values instead of guessing.")
	return actx.ClampHandoff(b.String(), maxChars)
}

func compactSummary(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 220 {
		return s[:220] + "..."
	}
	return s
}

// isSubstantiveCommand reports whether a successful command produced new work
// rather than only re-reading the agent's own state or probing tool locations.
func isSubstantiveCommand(command string, output []byte) bool {
	if strings.TrimSpace(string(output)) == "" {
		return false
	}
	normalized := strings.NewReplacer("\r\n", "\n", "&&", ";", "||", ";").Replace(command)
	for _, segment := range strings.Split(normalized, ";") {
		for _, line := range strings.Split(segment, "\n") {
			if isSubstantiveSegment(line) {
				return true
			}
		}
	}
	return false
}

func isSubstantiveSegment(segment string) bool {
	fields := strings.Fields(strings.TrimSpace(segment))
	if len(fields) == 0 {
		return false
	}
	// Strip env assignments and common wrappers.
	for len(fields) > 0 && strings.Contains(fields[0], "=") && !strings.HasPrefix(fields[0], "-") {
		fields = fields[1:]
	}
	for len(fields) > 0 {
		base := commandBasename(fields[0])
		switch base {
		case "sudo", "nohup", "env", "nice", "time", "stdbuf":
			fields = fields[1:]
			continue
		case "timeout", "gtimeout":
			if len(fields) < 2 {
				return false
			}
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "-") {
				if fields[0] == "-k" || fields[0] == "-s" {
					if len(fields) > 2 {
						fields = fields[2:]
					} else {
						return false
					}
				} else {
					fields = fields[1:]
				}
			}
			if len(fields) > 1 {
				fields = fields[1:] // duration argument
			}
			continue
		}
		break
	}
	if len(fields) == 0 {
		return false
	}
	base := commandBasename(fields[0])
	switch base {
	case "ls", "pwd", "cd", "echo", "printf", "which", "whereis", "type", "sleep", "true", "false", "set", "export", "source", ".":
		return false
	case "command":
		if len(fields) >= 2 && (fields[1] == "-v" || fields[1] == "-V") {
			return false
		}
	case "cat", "head", "tail", "sed", "grep", "rg", "wc", "stat":
		joined := strings.Join(fields, " ")
		stateFiles := []string{"facts.jsonl", "episodes.log", "HANDOFF_latest.md", "HANDOFF_r"}
		hasState := false
		for _, sf := range stateFiles {
			if strings.Contains(joined, sf) {
				hasState = true
				break
			}
		}
		if hasState {
			// Targeted inspection of state is still allowed after handoff/resume,
			// but it is not progress for slice-extension purposes.
			return false
		}
	case "skillctl":
		if len(fields) >= 2 {
			switch fields[1] {
			case "search", "load", "list", "reindex":
				return false
			}
		}
	case "mcpctl":
		if len(fields) >= 2 && (fields[1] == "list" || fields[1] == "tools") {
			return false
		}
	}
	return true
}

func commandBasename(token string) string {
	token = strings.Trim(token, `"'`)
	if idx := strings.LastIndexAny(token, `/\`); idx >= 0 && idx+1 < len(token) {
		token = token[idx+1:]
	}
	return strings.ToLower(token)
}

const stallWindowSize = 6

type stallTracker struct {
	lastFP        string
	count         int
	recentFPs     []string
	lowYieldSteps int
}

func (s *stallTracker) observe(cmd string, exitCode int, output []byte) int {
	normCmd := strings.Join(strings.Fields(strings.TrimSpace(cmd)), " ")
	snippet := string(output)
	if len(snippet) > 512 {
		snippet = snippet[:512]
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", normCmd, exitCode, strings.TrimSpace(snippet))))
	fp := hex.EncodeToString(sum[:8])
	if fp == s.lastFP {
		s.count++
	} else {
		s.lastFP = fp
		s.count = 1
	}
	s.recentFPs = append(s.recentFPs, fp)
	if len(s.recentFPs) > stallWindowSize {
		s.recentFPs = s.recentFPs[len(s.recentFPs)-stallWindowSize:]
	}
	windowHits := 0
	for _, prev := range s.recentFPs {
		if prev == fp {
			windowHits++
		}
	}
	if windowHits > s.count {
		return windowHits
	}
	return s.count
}

func (s *stallTracker) observeYield(substantive bool) int {
	if substantive {
		s.lowYieldSteps = 0
		return 0
	}
	s.lowYieldSteps++
	return s.lowYieldSteps
}

func (s *stallTracker) reset() {
	s.lastFP = ""
	s.count = 0
	s.recentFPs = nil
	s.lowYieldSteps = 0
}
