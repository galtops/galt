package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

const (
	ExecutionModeAuto   = "auto"
	ExecutionModeShadow = "shadow"
	ExecutionModeApply  = "apply"

	ShadowDecisionApprove  = "APPROVE"
	ShadowDecisionReject   = "REJECT"
	ShadowDecisionEscalate = "ESCALATE"

	// DefaultAutoApproveMinRRF requires strong hybrid FTS5 + vector rank agreement
	// (single-modality RRF ceiling at k=60 is 1/61 = 0.01639; top-4 FTS + top-4 Vec >= 0.03125).
	DefaultAutoApproveMinRRF        = 0.030
	DefaultAutoApproveMaxCosineDist = 0.35
)

// EvaluateEarnedAutoApproval enforces the strict Earned Autonomy floor before
// auto-approving staged ShadowOverlay edits without interactive human sign-off:
//  1. Exact Cartridge capability_tag match (`h.Recipe.CapabilityTag == activeTag`)
//  2. Verified active recipe status (`verify_status == passed`, `status == active`)
//  3. Explicit minimum retrieval confidence (`RRFScore >= minRRF`, lexical `FTSRank > 0`,
//     and semantic `CosineDistance <= 0.35` whenever vector search participated).
func EvaluateEarnedAutoApproval(activeTag string, hits []store.ScoredRecipe, minRRF float64) (bool, store.ScoredRecipe, string) {
	if minRRF <= 0 {
		minRRF = DefaultAutoApproveMinRRF
	}
	wantTag := strings.TrimSpace(activeTag)
	if wantTag == "" {
		return false, store.ScoredRecipe{}, "missing active capability_tag"
	}
	if len(hits) == 0 {
		return false, store.ScoredRecipe{}, "no cached recipe hits for prompt"
	}
	bestReason := "no matching verified recipe met confidence floor"
	bestPriority := 0
	setReason := func(prio int, msg string) {
		if prio > bestPriority {
			bestPriority = prio
			bestReason = msg
		}
	}
	for _, h := range hits {
		if !strings.EqualFold(strings.TrimSpace(h.Recipe.CapabilityTag), wantTag) {
			setReason(1, fmt.Sprintf("recipe %q tag %s != %s", h.Recipe.Title, h.Recipe.CapabilityTag, wantTag))
			continue
		}
		if h.Recipe.Status != "" && h.Recipe.Status != store.RecipeStatusActive {
			setReason(2, fmt.Sprintf("recipe %q status is %s", h.Recipe.Title, h.Recipe.Status))
			continue
		}
		if h.Recipe.VerifyStatus != provenance.VerifyPassed {
			setReason(3, fmt.Sprintf("recipe %q has verify_status=%s (requires verified pass)", h.Recipe.Title, h.Recipe.VerifyStatus))
			continue
		}
		if h.FTSRank <= 0 {
			setReason(4, fmt.Sprintf("recipe %q lacked lexical FTS5 match", h.Recipe.Title))
			continue
		}
		if h.VecRank > 0 && h.CosineDistance > DefaultAutoApproveMaxCosineDist {
			setReason(5, fmt.Sprintf("recipe %q cosine distance %.4f > %.2f ceiling", h.Recipe.Title, h.CosineDistance, DefaultAutoApproveMaxCosineDist))
			continue
		}
		if h.RRFScore < minRRF {
			setReason(6, fmt.Sprintf("recipe %q RRF confidence %.5f < %.5f threshold", h.Recipe.Title, h.RRFScore, minRRF))
			continue
		}
		return true, h, ""
	}
	return false, store.ScoredRecipe{}, bestReason
}

func resolveExecutionMode(
	rawFlag string,
	explicitFlag bool,
	pol *policy.FileConfig,
	useAgent bool,
	hasWorkDir bool,
	isTTY bool,
) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(rawFlag))
	if mode == "" {
		mode = ExecutionModeAuto
	}
	switch mode {
	case ExecutionModeShadow, "read-only", "readonly":
		if !hasWorkDir {
			return "", errors.New("usage: --mode shadow requires explicit --work-dir <dir>")
		}
		return ExecutionModeShadow, nil
	case ExecutionModeApply, "write", "live":
		return ExecutionModeApply, nil
	case ExecutionModeAuto:
		if !hasWorkDir {
			return ExecutionModeApply, nil
		}
		polMode := ExecutionModeAuto
		if pol != nil && strings.TrimSpace(pol.DefaultExecutionMode) != "" {
			polMode = strings.ToLower(strings.TrimSpace(pol.DefaultExecutionMode))
		}
		if polMode == ExecutionModeShadow && !explicitFlag {
			return ExecutionModeShadow, nil
		}
		if polMode == ExecutionModeApply {
			return ExecutionModeApply, nil
		}
		// Default operator posture: interactive terminal agent runs start in
		// read-only Shadow Mode (--mode shadow) behind [APPROVE / REJECT / ESCALATE],
		// while headless pipes/CI jobs run cleanly unless --mode shadow is passed.
		if useAgent && isTTY {
			return ExecutionModeShadow, nil
		}
		return ExecutionModeApply, nil
	default:
		return "", fmt.Errorf("unsupported --mode %q (expected shadow, apply, or auto)", rawFlag)
	}
}

// ParseShadowDecision normalizes an operator response at `Decision [APPROVE / REJECT / ESCALATE]: `
// into (decision, optionalEscalationFeedback). Empty input or EOF fails closed to REJECT.
func ParseShadowDecision(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ShadowDecisionReject, ""
	}
	firstTok := trimmed
	rest := ""
	if idx := strings.IndexAny(trimmed, " \t"); idx >= 0 {
		firstTok = trimmed[:idx]
		rest = strings.TrimSpace(trimmed[idx+1:])
	}
	switch strings.ToLower(firstTok) {
	case "approve", "a", "yes", "y", "apply":
		return ShadowDecisionApprove, ""
	case "escalate", "e", "frontier":
		return ShadowDecisionEscalate, rest
	default:
		return ShadowDecisionReject, rest
	}
}

type shadowGateParams struct {
	rt                     *router.Router
	baseReq                router.RunRequest
	initialRes             router.RunResult
	overlay                *agent.ShadowOverlay
	stdinReader            *bufio.Reader
	checkpointDir          string
	escalationsDir         string
	checkpointTTLSeconds   int
	saveHeadlessCheckpoint bool
	workDir                string
	runVerify              bool
	sandboxMode            string
	captureRecipe          bool
	noEmbed                bool
	noShield               bool
	presetDec              string
	autoApproveVerified    bool
	autoApproveMinRRF      float64
	nonInteractive         bool
	structuredOutput       bool
}

func (a *App) handleShadowModeGate(ctx context.Context, p shadowGateParams) (router.RunResult, bool, int, int, error) {
	res := p.initialRes
	overlay := p.overlay
	extraLocal := 0
	extraFrontier := 0

	bannerOut := a.Stdout
	if p.structuredOutput {
		bannerOut = a.Stderr
	}
	if bannerOut == nil {
		bannerOut = io.Discard
	}

	reader := p.stdinReader
	if !p.nonInteractive && reader == nil && a.Stdin != nil {
		reader = bufio.NewReader(a.Stdin)
	}

	readDecision := func(promptLabel string, preset string) (string, string) {
		if strings.TrimSpace(preset) != "" {
			fmt.Fprint(bannerOut, promptLabel)
			fmt.Fprintln(bannerOut, strings.ToUpper(strings.TrimSpace(preset)))
			return ParseShadowDecision(preset)
		}
		if p.nonInteractive {
			fmt.Fprintf(bannerOut, "%sREJECT (--ci non-interactive lock)\n", promptLabel)
			return ShadowDecisionReject, ""
		}
		fmt.Fprint(bannerOut, promptLabel)
		if reader == nil {
			fmt.Fprintln(bannerOut, "REJECT (no stdin)")
			return ShadowDecisionReject, ""
		}
		line, rErr := reader.ReadString('\n')
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return ShadowDecisionReject, ""
		}
		if errors.Is(rErr, io.EOF) && strings.TrimSpace(line) == "" {
			fmt.Fprintln(bannerOut, "REJECT (EOF)")
			return ShadowDecisionReject, ""
		}
		return ParseShadowDecision(line)
	}

	cleanDiag, _ := pruner.SanitizeContextText(strings.TrimSpace(res.Final.OutputText))
	fmt.Fprintf(
		bannerOut,
		"\n=== Shadow Mode Diagnosis (via %s/%s — 0 files modified on disk) ===\n",
		res.Final.ProviderID, res.Final.Model,
	)
	if cleanDiag != "" {
		fmt.Fprintln(bannerOut, cleanDiag)
	} else {
		fmt.Fprintln(bannerOut, "(local diagnosis completed; see proposed diff below)")
	}

	stagedCount := len(overlay.Changes())
	cleanDiff, _ := pruner.SanitizeContextText(overlay.RenderDiffPreview(80))
	fmt.Fprintf(bannerOut, "\n=== Proposed Fix (%d file(s) staged in shadow memory) ===\n%s\n\n", stagedCount, cleanDiff)

	autoApproved := false
	var matchedHit store.ScoredRecipe
	var dec, feedback string
	if p.autoApproveVerified && strings.TrimSpace(p.presetDec) == "" {
		ok, hit, why := EvaluateEarnedAutoApproval(p.baseReq.CapabilityTag, res.Plan.CacheHits, p.autoApproveMinRRF)
		if ok {
			autoApproved = true
			matchedHit = hit
			dec = ShadowDecisionApprove
		} else {
			fmt.Fprintf(bannerOut, "[earned-autonomy] Falling back to human approval gate (%s).\n", why)
			if p.saveHeadlessCheckpoint && stagedCount > 0 && (!a.isInteractiveSeat() || p.nonInteractive) {
				return a.saveShadowApprovalCheckpoint(p, res, overlay, cleanDiag)
			}
			dec, feedback = readDecision("Decision [APPROVE / REJECT / ESCALATE]: ", "")
		}
	} else {
		if p.saveHeadlessCheckpoint && stagedCount > 0 && strings.TrimSpace(p.presetDec) == "" && (!a.isInteractiveSeat() || p.nonInteractive) {
			return a.saveShadowApprovalCheckpoint(p, res, overlay, cleanDiag)
		}
		if p.nonInteractive && stagedCount == 0 && strings.TrimSpace(p.presetDec) == "" {
			dec = ShadowDecisionApprove
		} else {
			dec, feedback = readDecision("Decision [APPROVE / REJECT / ESCALATE]: ", p.presetDec)
		}
	}

	switch dec {
	case ShadowDecisionApprove:
		var appliedCheckpointID string
		if overlay.HasChanges() {
			applied, cp, appErr := overlay.ApplyWithCheckpoint(
				p.checkpointDir, p.workDir, p.baseReq.CapabilityTag, p.baseReq.Prompt, a.now(),
			)
			if appErr != nil {
				return res, false, extraLocal, extraFrontier, fmt.Errorf("apply shadow changes: %w", appErr)
			}
			appliedCheckpointID = cp.ID
			res.Final.ModifiedFiles = applied
			if autoApproved {
				fmt.Fprintf(
					bannerOut,
					"[earned-autonomy] Auto-approved via verified recipe %q (tag=%s rrf=%.5f) — applied %d file(s): %s (filesystem-only rollback: %s undo --id %s)\n",
					matchedHit.Recipe.Title, matchedHit.Recipe.CapabilityTag, matchedHit.RRFScore,
					len(applied), strings.Join(applied, ", "), brand.AppName, cp.ID,
				)
			} else if cp.ID != "" {
				fmt.Fprintf(bannerOut, "[shadow] Approved — applied %d file(s): %s (filesystem-only rollback: %s undo --id %s)\n",
					len(applied), strings.Join(applied, ", "), brand.AppName, cp.ID)
			} else {
				fmt.Fprintf(bannerOut, "[shadow] Approved — applied %d file(s): %s\n", len(applied), strings.Join(applied, ", "))
			}
		} else {
			fmt.Fprintln(bannerOut, "[shadow] Approved (0 file edits staged).")
		}
		// Shadow Mode (--verify) and Earned Autonomy (--auto-approve-verified) both enforce
		// deterministic local Cartridge verification immediately upon flushing files—auto-reverting
		// the filesystem checkpoint if any static/compiler/test gate fails before live convergence!
		mustVerify := p.runVerify || autoApproved
		finalized, fErr := p.rt.FinalizeDeferredAttempt(
			ctx, res.Plan.Cartridge, res.Final, p.workDir, mustVerify, p.sandboxMode,
			0, p.captureRecipe, "", p.baseReq.Prompt, p.noEmbed,
		)
		if mustVerify && appliedCheckpointID != "" && (fErr != nil || finalized.Verification.Status == provenance.VerifyFailed) {
			prefix := "[shadow]"
			if autoApproved {
				prefix = "[earned-autonomy]"
			}
			if _, restored, uErr := agent.UndoCheckpoint(p.checkpointDir, p.workDir, appliedCheckpointID, true, a.now()); uErr == nil {
				fmt.Fprintf(
					bannerOut,
					"%s Local verification failed — automatically reverted filesystem checkpoint %s (%d file(s) restored).\n",
					prefix, appliedCheckpointID, len(restored),
				)
			}
			if fErr != nil {
				return res, false, extraLocal, extraFrontier, fErr
			}
			res.Final = finalized
			if len(res.Attempts) > 0 {
				res.Attempts[len(res.Attempts)-1] = finalized
			}
			if autoApproved {
				return res, false, extraLocal, extraFrontier, fmt.Errorf("earned-autonomy verification failed (filesystem changes auto-reverted): %s", finalized.Verification.FailureExcerpt)
			}
			return res, true, extraLocal, extraFrontier, nil
		}
		if fErr != nil {
			return res, true, extraLocal, extraFrontier, fErr
		}
		res.Final = finalized
		if len(res.Attempts) > 0 {
			res.Attempts[len(res.Attempts)-1] = finalized
		}
		return res, true, extraLocal, extraFrontier, nil

	case ShadowDecisionReject:
		res.Final.ModifiedFiles = nil
		fmt.Fprintln(bannerOut, "[shadow] Rejected — discarded staged proposal (0 workspace files modified).")
		return res, false, extraLocal, extraFrontier, nil

	case ShadowDecisionEscalate:
		fmt.Fprintln(bannerOut, "[shadow] Escalating task to Frontier tier (local workspace still untouched) ...")
		escOverlay := agent.NewShadowOverlay()
		escPrompt := p.baseReq.Prompt
		if stagedCount > 0 || cleanDiag != "" {
			escPrompt = fmt.Sprintf(
				"%s\n\n### Prior Local Shadow Proposal (Operator Requested Escalation)\n%s",
				p.baseReq.Prompt, trimForEscalation(cleanDiag, 1200),
			)
		}
		if feedback != "" {
			escPrompt += "\n\n### Operator Feedback\n" + feedback
		}

		isCI, _ := providers.DetectCIEnvironment()
		escCtx := providers.WithSeatContext(ctx, providers.SeatContext{
			InteractiveTTY:           a.isInteractiveSeat(),
			CIEnvironment:            isCI,
			ExplicitOperatorEscalate: true,
			TriggerSource:            "shadow_escalate",
		})

		escTier := router.TierArchitect
		hasArch := p.rt.HasEligibleArchitectFrontier(escCtx)
		bypassShield := p.noShield || hasArch
		if !hasArch && p.rt.HasEligibleMeteredShield(escCtx) {
			escTier = router.TierMetered
			bypassShield = false
		}

		escReq := p.baseReq
		escReq.Prompt = escPrompt
		escReq.RecipeQuery = p.baseReq.Prompt
		escReq.ProviderID = router.ProviderAuto
		escReq.Model = ""
		escReq.Tier = escTier
		escReq.BypassMeteredShield = bypassShield
		escReq.ParentExecutionID = res.Final.Execution.ID
		escReq.ForceProprietaryTaint = true
		escReq.ShadowOverlay = escOverlay
		escReq.RunVerification = p.runVerify
		escReq.CaptureRecipe = false
		escReq.OnPrune = nil

		escRes, escErr := p.rt.RouteAndRun(escCtx, escReq)
		if escErr != nil {
			return res, false, extraLocal, extraFrontier + 1, escErr
		}
		escRes.Escalated = true
		combinedAttempts := append([]router.AttemptSummary(nil), res.Attempts...)
		combinedAttempts = append(combinedAttempts, escRes.Attempts...)
		escRes.Attempts = combinedAttempts

		escDiag, _ := pruner.SanitizeContextText(strings.TrimSpace(escRes.Final.OutputText))
		escDiff, _ := pruner.SanitizeContextText(escOverlay.RenderDiffPreview(80))
		fmt.Fprintf(
			bannerOut,
			"\n=== Escalated Frontier Proposal (via %s/%s — 0 files modified on disk) ===\n%s\n\n=== Proposed Frontier Diff (%d file(s) staged) ===\n%s\n\n",
			escRes.Final.ProviderID, escRes.Final.Model, firstText(escDiag, "(frontier proposal ready)"),
			len(escOverlay.Changes()), escDiff,
		)

		secondPreset := ""
		if strings.EqualFold(strings.TrimSpace(p.presetDec), "escalate-approve") {
			secondPreset = ShadowDecisionApprove
		}
		dec2, _ := readDecision("Decision [APPROVE / REJECT]: ", secondPreset)
		if dec2 == ShadowDecisionApprove {
			var escCheckpointID string
			if escOverlay.HasChanges() {
				applied, cp, appErr := escOverlay.ApplyWithCheckpoint(
					p.checkpointDir, p.workDir, p.baseReq.CapabilityTag, p.baseReq.Prompt, a.now(),
				)
				if appErr != nil {
					return escRes, false, extraLocal, extraFrontier, fmt.Errorf("apply escalated shadow changes: %w", appErr)
				}
				escCheckpointID = cp.ID
				escRes.Final.ModifiedFiles = applied
				if cp.ID != "" {
					fmt.Fprintf(bannerOut, "[shadow] Approved escalated fix — applied %d file(s): %s (filesystem-only rollback: %s undo --id %s)\n",
						len(applied), strings.Join(applied, ", "), brand.AppName, cp.ID)
				} else {
					fmt.Fprintf(bannerOut, "[shadow] Approved escalated fix — applied %d file(s): %s\n", len(applied), strings.Join(applied, ", "))
				}
			}
			finalized, fErr := p.rt.FinalizeDeferredAttempt(
				ctx, escRes.Plan.Cartridge, escRes.Final, p.workDir, p.runVerify, p.sandboxMode,
				0, p.captureRecipe, "", p.baseReq.Prompt, p.noEmbed,
			)
			if p.runVerify && escCheckpointID != "" && (fErr != nil || finalized.Verification.Status == provenance.VerifyFailed) {
				if _, restored, uErr := agent.UndoCheckpoint(p.checkpointDir, p.workDir, escCheckpointID, true, a.now()); uErr == nil {
					fmt.Fprintf(bannerOut, "[shadow] Local verification failed — automatically reverted filesystem checkpoint %s (%d file(s) restored).\n", escCheckpointID, len(restored))
				}
			}
			if fErr != nil {
				return escRes, true, extraLocal, extraFrontier, fErr
			}
			escRes.Final = finalized
			if len(escRes.Attempts) > 0 {
				escRes.Attempts[len(escRes.Attempts)-1] = finalized
			}
			return escRes, true, extraLocal, extraFrontier, nil
		}
		escRes.Final.ModifiedFiles = nil
		fmt.Fprintln(bannerOut, "[shadow] Rejected escalated proposal — 0 workspace files modified.")
		return escRes, false, extraLocal, extraFrontier, nil
	}

	return res, false, extraLocal, extraFrontier, nil
}

func formatPruneBannerLine(res pruner.Result) string {
	return fmt.Sprintf(
		"[prune] packed %d/%d tokens across %d slice(s) (%d files scanned, %d pattern(s) scrubbed)\n",
		res.UsedTokens, res.BudgetTokens, len(res.Slices), res.FilesScanned, res.PatternsScrubbed,
	)
}

func formatRunOneLineSummary(res router.RunResult, extraLocal int, extraFrontier int) string {
	localCalls := res.LocalCallCount() + extraLocal
	frontierEsc := res.FrontierEscalationCount() + extraFrontier
	scrubbed := res.TotalPatternsScrubbed()
	blocked := res.TotalSensitiveReadsBlocked()
	return fmt.Sprintf(
		"Local calls: %d | Frontier escalations: %d | Patterns scrubbed: %d | Sensitive reads blocked: %d",
		localCalls, frontierEsc, scrubbed, blocked,
	)
}

func (a *App) runUndo(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" undo", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var workDir, targetID string
	var listOnly, force bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&workDir, "work-dir", "", "Optional workspace directory filter (defaults to latest checkpoint when omitted)")
	fs.StringVar(&targetID, "id", "", "Optional explicit checkpoint ID (or suffix) to revert")
	fs.BoolVar(&listOnly, "list", false, "List saved post-APPROVE filesystem rollback checkpoints (workspace files only)")
	fs.BoolVar(&force, "force", false, "Revert workspace files even if modified after approval")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(targetID) == "" && len(posArgs) > 0 {
		targetID = strings.TrimSpace(posArgs[0])
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	cpDir := filepath.Join(cfgDir, brand.DefaultCheckpointsSubdir)

	if listOnly {
		cps, lErr := agent.ListCheckpoints(cpDir)
		if lErr != nil {
			return lErr
		}
		if len(cps) == 0 {
			fmt.Fprintln(a.Stdout, "No saved rollback checkpoints.")
			return nil
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCREATED_UTC\tTAG\tSTATUS\tFILES\tWORK_DIR")
		for _, cp := range cps {
			status := "ACTIVE"
			if cp.RevertedAt != nil {
				status = "REVERTED"
			}
			var rels []string
			for _, f := range cp.Files {
				rels = append(rels, f.RelPath)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				cp.ID, cp.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
				firstText(cp.CapabilityTag, "-"), status, strings.Join(rels, ","), cp.WorkDir,
			)
		}
		return tw.Flush()
	}

	cp, restored, err := agent.UndoCheckpoint(cpDir, workDir, targetID, force, a.now())
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Reverted filesystem checkpoint %s in %s (%d workspace file(s) restored; external cluster/DB state is not rolled back): %s\n",
		cp.ID, cp.WorkDir, len(restored), strings.Join(restored, ", "),
	)
	return nil
}

func (a *App) saveShadowApprovalCheckpoint(
	p shadowGateParams,
	res router.RunResult,
	overlay *agent.ShadowOverlay,
	cleanDiag string,
) (router.RunResult, bool, int, int, error) {
	q := agent.HumanQuestion{
		Reason:         router.HumanTriggerTriageShadow,
		Question:       fmt.Sprintf("Approve or reject %d staged Shadow Mode file change(s) for %s?", len(overlay.Changes()), p.baseReq.CapabilityTag),
		Options:        []string{"APPROVE", "REJECT"},
		Recommended:    "APPROVE",
		ContextSummary: trimForEscalation(cleanDiag, 450),
	}
	saved, path, err := router.SaveHumanCheckpoint(p.escalationsDir, router.HumanEscalationCheckpoint{
		Trigger:               router.HumanTriggerTriageShadow,
		CheckpointTTLSeconds:  p.checkpointTTLSeconds,
		CapabilityTag:         p.baseReq.CapabilityTag,
		WorkDir:               p.workDir,
		OriginalPrompt:        firstText(p.baseReq.RecipeQuery, p.baseReq.Prompt),
		RecipeQuery:           firstText(p.baseReq.RecipeQuery, p.baseReq.Prompt),
		ProviderID:            res.Final.ProviderID,
		Model:                 res.Final.Model,
		Tier:                  res.Final.Tier,
		ExecutionMode:         ExecutionModeShadow,
		ShellMode:             p.baseReq.ShellMode,
		ReviewMode:            p.baseReq.ReviewModeLabel,
		RunVerification:       p.runVerify,
		CaptureRecipe:         p.captureRecipe,
		BypassMeteredShield:   p.noShield,
		ForceProprietaryTaint: res.Final.Execution.ProprietaryLineage || res.Final.Execution.TOSClass == provenance.TOSProprietary,
		ParentExecutionID:     res.Final.Execution.ID,
		Question:              q,
		WorkerOutput:          res.Final.OutputText,
		StagedOverlay:         router.SnapshotShadowOverlay(overlay),
	}, a.now())
	if err != nil {
		return res, false, 0, 0, err
	}
	return res, false, 0, 0, &router.HumanEscalationPausedError{
		Checkpoint: saved,
		FilePath:   path,
	}
}

func trimForEscalation(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "..."
}

func firstText(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
