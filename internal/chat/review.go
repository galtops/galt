package chat

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
)

func (s *Session) describeReviewMode() string {
	if s.reviewMode == "" || s.reviewMode == router.ReviewModeOff {
		return "off (on-demand via /review; /review auto to enable post-turn review)"
	}
	target := s.reviewMode
	if s.reviewModelOverride != "" {
		target = target + ":" + s.reviewModelOverride
	}
	return fmt.Sprintf("auto (%s -> PASS | 1-round local REVISE | stronger-tier ESCALATE)", target)
}

func (s *Session) cmdReview(ctx context.Context, rest string) error {
	trimmed := strings.TrimSpace(rest)
	fields := strings.Fields(trimmed)

	if len(fields) == 1 && strings.EqualFold(fields[0], "status") {
		fmt.Fprintf(s.stdout, "Review mode: %s\n", s.describeReviewMode())
		if s.lastReviewBriefPath != "" {
			fmt.Fprintf(s.stdout, "Last saved review brief: %s\n", s.lastReviewBriefPath)
		}
		return nil
	}

	if len(fields) == 1 && (strings.EqualFold(fields[0], "off") || strings.EqualFold(fields[0], "disable") || strings.EqualFold(fields[0], "false")) {
		s.reviewMode = router.ReviewModeOff
		s.reviewModelOverride = ""
		fmt.Fprintf(s.stdout, "Review mode: %s\n", s.describeReviewMode())
		return nil
	}

	// `/review auto [target]` enables automatic post-turn peer review for the session.
	if len(fields) >= 1 && (strings.EqualFold(fields[0], "auto") || strings.EqualFold(fields[0], "on")) {
		targetSpec := router.ReviewModeTierUp
		if len(fields) >= 2 {
			targetSpec = fields[1]
		}
		mode, modelOv, err := s.resolveInteractiveReviewSpec(targetSpec)
		if err != nil {
			return err
		}
		if mode == router.ReviewModeOff {
			mode = router.ReviewModeTierUp
		}
		s.reviewMode = mode
		s.reviewModelOverride = modelOv
		fmt.Fprintf(s.stdout, "Review mode: %s\n", s.describeReviewMode())
		return nil
	}

	// Resolve optional target argument (`tier-up`, `local`, `local:gemma4:26b`, `metered`, `architect`, or bare local model tag).
	runMode := s.reviewMode
	runModel := s.reviewModelOverride
	if runMode == "" || runMode == router.ReviewModeOff {
		runMode = router.ReviewModeTierUp
		runModel = ""
	}
	if trimmed != "" {
		parsedMode, parsedModel, err := s.resolveInteractiveReviewSpec(trimmed)
		if err != nil {
			return err
		}
		runMode = parsedMode
		runModel = parsedModel
	}

	// If no turn has run yet and the user passed an explicit mode like `/review local`,
	// configure session auto-review rather than failing unnecessarily.
	if !s.lastTurn.valid {
		if trimmed != "" && runMode != router.ReviewModeOff {
			s.reviewMode = runMode
			s.reviewModelOverride = runModel
			fmt.Fprintf(s.stdout, "Review mode enabled for upcoming turns: %s\n", s.describeReviewMode())
			return nil
		}
		return errors.New("review refused: no completed turn available to review (run a task first, or use `/review auto [tier-up|local]` to enable automatic post-turn review)")
	}

	return s.runReviewAndRefine(ctx, runMode, runModel, true)
}

func (s *Session) resolveInteractiveReviewSpec(spec string) (string, string, error) {
	mode, modelOv, err := router.ParseReviewTarget(spec)
	if err == nil {
		return mode, modelOv, nil
	}
	// Convenience: allow `/review gemma4:26b` or `/review qwen3.6:35b` directly as `local:<model>`.
	trimmed := strings.TrimSpace(spec)
	if trimmed != "" && !strings.ContainsAny(trimmed, " \t") {
		if strings.Contains(trimmed, "/") {
			return router.ReviewModeMetered, trimmed, nil
		}
		if strings.Contains(trimmed, ":") {
			return router.ReviewModeLocal, trimmed, nil
		}
	}
	return "", "", fmt.Errorf("invalid /review argument %q (expected tier-up, local[:model], metered[:model], architect, auto [target], off, or status)", spec)
}

func (s *Session) runReviewAndRefine(ctx context.Context, mode string, modelOverride string, explicitCmd bool) error {
	if !s.lastTurn.valid {
		return nil
	}

	origTask := s.lastTurn.prompt
	lastAttempt := s.lastTurn.attempt
	vStatus := lastAttempt.Execution.VerifyStatus
	if vStatus == "" {
		vStatus = lastAttempt.Verification.Status
	}

	targetDesc := mode
	if modelOverride != "" {
		targetDesc = mode + ":" + modelOverride
	}
	fmt.Fprintf(
		s.stderr,
		"[review] auditing workspace via %s reviewer (worker=%s/%s) ...\n",
		targetDesc, lastAttempt.ProviderID, lastAttempt.Model,
	)

	revRes, err := s.rt.ReviewWorkspace(ctx, router.ReviewRequest{
		CapabilityTag:       s.tag,
		TaskPrompt:          origTask,
		WorkDir:             s.workDir,
		ModifiedFiles:       lastAttempt.ModifiedFiles,
		WorkerProviderID:    lastAttempt.ProviderID,
		WorkerModel:         lastAttempt.Model,
		WorkerOutput:        lastAttempt.OutputText,
		VerifyStatus:        vStatus,
		VerifyExcerpt:       lastAttempt.Verification.FailureExcerpt,
		ParentExecutionID:   strings.TrimSpace(lastAttempt.Execution.ID),
		ReviewMode:          mode,
		ReviewerModel:       modelOverride,
		ShellMode:           s.shellMode,
		BypassMeteredShield: s.bypassMeteredShield,
		ForceProprietary:    s.sessionTainted || s.taintedExecutionID != "",
		AllowHumanVerdict:   func() bool { m, _, _, _ := s.effectiveHumanSettings(); return m != policy.HumanModeOff }(),
	})
	if revRes.BriefPath != "" {
		s.lastReviewBriefPath = revRes.BriefPath
	}
	for _, note := range revRes.FallbackNotes {
		fmt.Fprintf(s.stderr, "[review fallback] %s\n", note)
	}
	if err != nil {
		if !explicitCmd {
			fmt.Fprintf(s.stderr, "[review warning] skipped post-turn review: %v\n", err)
			return nil
		}
		return err
	}

	s.stats.ReviewsRun++
	s.addUsage(revRes.Attempt.Usage)
	reviewerNotJudgeEligible := !revRes.Attempt.Execution.TrainingJudgeEligible ||
		revRes.Attempt.Execution.ProprietaryLineage ||
		revRes.Attempt.Execution.TOSClass == provenance.TOSProprietary
	taintCausalSteering := func() {
		s.recordHistoryLineage(revRes.Attempt.Execution)
		if reviewerNotJudgeEligible {
			s.sessionTainted = true
			if id := strings.TrimSpace(revRes.Attempt.Execution.ID); id != "" {
				s.taintedExecutionID = id
			}
		}
	}
	if revRes.Verdict != router.ReviewVerdictPass {
		taintCausalSteering()
	} else if s.rt.Policy() != nil && s.rt.Policy().Provenance.StrictJudgeIsolation && reviewerNotJudgeEligible {
		if lastID := strings.TrimSpace(s.lastTurn.attempt.Execution.ID); lastID != "" {
			if mErr := s.rt.Store().MarkExecutionJudgeTainted(ctx, lastID); mErr == nil {
				s.lastTurn.attempt.Execution.JudgeTainted = true
				s.lastTurn.attempt.Execution.Trainable = false
				s.lastTurn.attempt.Execution.TrainingEligible = false
				s.lastTurn.attempt.Execution.TrainingJudgeEligible = false
			}
		}
	}

	fmt.Fprintf(
		s.stderr,
		"[review] VERDICT: %s (via %s/%s | %d in / %d out | $%.4f | brief=%s)\n",
		revRes.Verdict,
		revRes.ReviewerProvider,
		revRes.ReviewerModel,
		revRes.Attempt.Usage.PromptTokens,
		revRes.Attempt.Usage.OutputTokens,
		revRes.Attempt.Usage.EstCostUSD,
		revRes.BriefPath,
	)

	switch revRes.Verdict {
	case router.ReviewVerdictPass:
		if explicitCmd && strings.TrimSpace(revRes.Feedback) != "" {
			fmt.Fprintf(s.stdout, "Peer Review (%s/%s): PASS\n%s\n", revRes.ReviewerProvider, revRes.ReviewerModel, revRes.Feedback)
		}
		if revRes.SwappedLocalVRAM && s.warmupOnStart {
			_ = s.warmupActiveLocalModel(ctx)
		}
		return nil

	case router.ReviewVerdictRevise:
		fmt.Fprintf(s.stderr, "[review feedback]\n%s\n", truncateUTF8(strings.TrimSpace(revRes.Feedback), 1600))
		fmt.Fprintf(s.stderr, "[review] feeding punch-list back to worker (%s) for 1 verified revision pass ...\n", s.tag)

		revPrompt := router.FormatWorkerRevisionPrompt(origTask, revRes)
		revErr := s.executeTurnWithRecipeQuery(ctx, revPrompt, origTask, true, true)
		if revErr == nil {
			// If verification ran and passed (or did not fail), the local worker successfully fixed it!
			newStatus := s.lastTurn.attempt.Execution.VerifyStatus
			if newStatus == "" {
				newStatus = s.lastTurn.attempt.Verification.Status
			}
			if newStatus != provenance.VerifyFailed {
				return nil
			}
		}

		// Local worker's 1 revision pass failed verification or errored — auto-escalate if possible!
		if !s.routesToSubscriptionCLI(ctx) && (s.canEscalateToStrongerTier(ctx)) {
			fmt.Fprintln(s.stderr, "[review] worker revision did not converge; escalating to stronger tier ...")
			return s.executeReviewEscalationTakeover(ctx, origTask, revRes)
		}
		return revErr

	case router.ReviewVerdictEscalate:
		fmt.Fprintf(s.stderr, "[review diagnosis]\n%s\n", truncateUTF8(strings.TrimSpace(revRes.Feedback), 1600))
		if !s.canEscalateToStrongerTier(ctx) {
			fmt.Fprintln(s.stderr, "[review] stronger tier unavailable; running 1 local worker revision pass with reviewer diagnosis ...")
			return s.executeTurnWithRecipeQuery(ctx, router.FormatWorkerRevisionPrompt(origTask, revRes), origTask, true, true)
		}
		fmt.Fprintln(s.stderr, "[review] reviewer flagged architectural gap (ESCALATE); handing off to stronger tier ...")
		return s.executeReviewEscalationTakeover(ctx, origTask, revRes)

	case router.ReviewVerdictHuman:
		fmt.Fprintf(s.stderr, "[review human escalation]\n%s\n", truncateUTF8(strings.TrimSpace(revRes.Feedback), 1600))
		hq := agent.HumanQuestion{
			Reason:         router.HumanTriggerReviewHuman,
			Question:       "Peer reviewer flagged an architectural/policy decision requiring operator sign-off.",
			ContextSummary: strings.TrimSpace(revRes.Feedback),
		}
		hResp, hErr := s.promptHumanEscalation(ctx, hq)
		if hErr != nil {
			return hErr
		}
		switch hResp.Action {
		case agent.HumanActionEscalate:
			return s.executeReviewEscalationTakeover(ctx, origTask, revRes)
		case agent.HumanActionCheckpoint:
			cpParentID := lastAttempt.Execution.ID
			if reviewerNotJudgeEligible && strings.TrimSpace(revRes.Attempt.Execution.ID) != "" {
				cpParentID = revRes.Attempt.Execution.ID
			}
			saved, path, sErr := router.SaveHumanCheckpoint(s.escalationsDir, router.HumanEscalationCheckpoint{
				Trigger:             router.HumanTriggerReviewHuman,
				CapabilityTag:       s.tag,
				WorkDir:             s.workDir,
				OriginalPrompt:      origTask,
				RecipeQuery:         origTask,
				ProviderID:          lastAttempt.ProviderID,
				Model:               lastAttempt.Model,
				Tier:                lastAttempt.Tier,
				ExecutionMode:       s.executionMode,
				ShellMode:           s.shellMode,
				ReviewMode:          mode,
				RunVerification:     s.runVerification,
				BypassMeteredShield: s.bypassMeteredShield,
				ParentExecutionID:   cpParentID,
				Question:            hq,
				WorkerOutput:        lastAttempt.OutputText,
				ModifiedFiles:       lastAttempt.ModifiedFiles,
			}, s.rt.Now())
			if sErr != nil {
				return sErr
			}
			s.printPausedCheckpointNotice(&router.HumanEscalationPausedError{Checkpoint: saved, FilePath: path})
			return nil
		case agent.HumanActionAbort:
			return nil
		default:
			if strings.TrimSpace(hResp.Reply) != "" {
				guidedPrompt := router.FormatResumedPrompt(router.HumanEscalationCheckpoint{
					Trigger:        router.HumanTriggerReviewHuman,
					OriginalPrompt: origTask,
					Question:       hq,
				}, hResp.Reply)
				return s.executeTurnWithRecipeQuery(ctx, guidedPrompt, origTask, true, true)
			}
			return nil
		}

	default:
		return nil
	}
}

func (s *Session) canEscalateToStrongerTier(ctx context.Context) bool {
	if s.activeCart != nil && !s.activeCart.EscalationAllowed() {
		return false
	}
	eligible, err := s.rt.EligibleProviders(ctx)
	if err != nil {
		return false
	}
	for _, p := range eligible {
		if (!s.bypassMeteredShield && p.Kind == provenance.KindMeteredAPI) || provenance.IsCLIDelegateKind(p.Kind) {
			return true
		}
	}
	return false
}

func (s *Session) executeReviewEscalationTakeover(ctx context.Context, origTask string, revRes router.ReviewResult) error {
	// Never escalate downward below the Reviewer's own tier (e.g. when OpenRouter
	// 401'd during review and fell back to a Frontier Subscription CLI, takeover
	// must go straight to TierArchitect rather than re-hitting broken OpenRouter).
	// When OpenRouter succeeded as Reviewer and returned ESCALATE, TierMetered runs
	// first and Router.RouteAndRun automatically cascades to TierArchitect on error.
	takeoverTier := router.TierArchitect
	if !s.bypassMeteredShield && revRes.ReviewerKind == provenance.KindMeteredAPI {
		takeoverTier = router.TierMetered
	}

	priorBeforeLast := s.History()
	replaceTail := false
	if s.lastTurn.inHistory && len(priorBeforeLast) >= 2 {
		priorBeforeLast = priorBeforeLast[:len(priorBeforeLast)-2]
		replaceTail = true
	}

	takeoverPrompt := router.FormatEscalatedTakeoverPrompt(origTask, revRes)
	if takeoverTier == router.TierArchitect && len(priorBeforeLast) > 0 {
		takeoverPrompt = formatDelegatorPromptWithHistory(takeoverPrompt, priorBeforeLast)
	}

	takeoverReq := router.RunRequest{
		CapabilityTag:          s.tag,
		Prompt:                 takeoverPrompt,
		RecipeQuery:            origTask,
		ProviderID:             router.ProviderAuto,
		Tier:                   takeoverTier,
		BypassMeteredShield:    s.bypassMeteredShield || takeoverTier == router.TierArchitect,
		ParentExecutionID:      s.parentExecutionIDForNextTurn(),
		ForceProprietaryTaint:  true,
		WorkDir:                s.workDir,
		PruneBudgetTokens:      s.pruneBudgetTokens,
		UseAgentLoop:           true,
		MaxAgentTurns:          s.maxAgentTurns,
		CompactionBudgetTokens: s.pinnedCompactionBudget(),
		PriorHistory:           priorBeforeLast,
		RunVerification:        true,
		SandboxOverride:        s.sandboxOverride,
		ShellMode:              s.shellMode,
		ShellApprover:          s.promptShellApproval,
		ShellAllowStore:        s.shellAllowStore,
		SkipQueryEmbedding:     s.skipEmbedding,
		OnToolCall: func(turn int, toolName string, targetPath string) {
			s.touchActivity()
			if strings.TrimSpace(targetPath) != "" {
				fmt.Fprintf(s.stderr, "[turn %d] %s: %s\n", turn, toolName, targetPath)
			} else {
				fmt.Fprintf(s.stderr, "[turn %d] %s\n", turn, toolName)
			}
		},
	}

	stopHB := s.startTurnHeartbeat(ctx)
	res, err := s.rt.RouteAndRun(ctx, takeoverReq)
	if err != nil && takeoverTier == router.TierMetered && !errors.Is(err, context.Canceled) && s.canEscalateToFrontier(ctx) {
		fmt.Fprintf(s.stderr, "[review fallback] metered takeover unavailable (%v); falling back to frontier architect ...\n", err)
		s.accumulateAttemptsUsage(res.Attempts)
		for _, a := range res.Attempts {
			s.recordHistoryLineage(a.Execution)
		}
		archPrompt := router.FormatEscalatedTakeoverPrompt(origTask, revRes)
		if len(priorBeforeLast) > 0 {
			archPrompt = formatDelegatorPromptWithHistory(archPrompt, priorBeforeLast)
		}
		takeoverReq.Tier = router.TierArchitect
		takeoverReq.Prompt = archPrompt
		takeoverReq.BypassMeteredShield = true
		takeoverReq.ParentExecutionID = s.parentExecutionIDForNextTurn()
		res, err = s.rt.RouteAndRun(ctx, takeoverReq)
	}
	stopHB()
	s.stats.AutoEscalations++
	if err != nil {
		s.accumulateAttemptsUsage(res.Attempts)
		for _, a := range res.Attempts {
			s.recordHistoryLineage(a.Execution)
		}
		s.sessionTainted = true
		return err
	}

	s.stats.TurnsCompleted++
	if len(res.Attempts) > 0 {
		s.accumulateAttemptsUsage(res.Attempts)
	} else {
		s.addUsage(res.Final.Usage)
	}

	verifyStatus := res.Final.Execution.VerifyStatus
	if verifyStatus == "" {
		verifyStatus = res.Final.Verification.Status
	}
	if verifyStatus == "" {
		verifyStatus = provenance.VerifyNotRun
	}
	switch verifyStatus {
	case provenance.VerifyPassed:
		s.stats.VerificationsPassed++
	case provenance.VerifyFailed:
		s.stats.VerificationsFailed++
	}

	cleanOut := strings.TrimSpace(res.Final.OutputText)
	historyAssistantText := stripThinkTags(cleanOut)
	if historyAssistantText == "" {
		if len(res.Final.ModifiedFiles) > 0 {
			historyAssistantText = "(completed escalated edits: " + strings.Join(res.Final.ModifiedFiles, ", ") + ")"
		} else {
			historyAssistantText = "(completed escalated takeover)"
		}
	}

	if replaceTail && len(s.history) >= 2 {
		s.history = s.history[:len(s.history)-2]
	}
	s.history = append(
		s.history,
		providers.Message{Role: "user", Content: origTask},
		providers.Message{Role: "assistant", Content: historyAssistantText},
	)
	s.recordHistoryLineage(res.Final.Execution)
	s.sessionTainted = true
	s.resetEscalationStreak()

	cart := res.Plan.Cartridge
	if cart == nil {
		cart = s.activeCart
	}
	s.lastTurn = lastTurnRecord{
		valid:     true,
		inHistory: true,
		cartridge: cart,
		prompt:    origTask,
		attempt:   res.Final,
	}

	if cleanOut != "" {
		fmt.Fprintln(s.stdout, cleanOut)
	}
	fmt.Fprintf(
		s.stderr,
		"[via %s/%s (review-escalated) | %d in (%d cached) / %d out | verify=%s | trainable=%t | session=$%.4f]\n",
		res.Final.ProviderID,
		res.Final.Model,
		res.Final.Usage.PromptTokens,
		res.Final.Usage.CachedTokens,
		res.Final.Usage.OutputTokens,
		verifyStatus,
		res.Final.Execution.Trainable,
		s.stats.TotalCostUSD,
	)
	return nil
}
