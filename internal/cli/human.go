package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

func buildCLIHumanEscalator(
	effMode string,
	pol policy.HumanEscalationConfig,
	interactive bool,
	stdinReader *bufio.Reader,
	stderr io.Writer,
	allowFrontierEscalate bool,
) agent.HumanEscalatorFunc {
	headlessBehavior := pol.EffectiveHeadlessBehavior()
	return func(ctx context.Context, q agent.HumanQuestion) (agent.HumanResponse, error) {
		if err := ctx.Err(); err != nil {
			return agent.HumanResponse{}, err
		}
		if effMode == policy.HumanModeCheckpoint {
			return agent.HumanResponse{Action: agent.HumanActionCheckpoint}, nil
		}

		canPrompt := stdinReader != nil && (interactive || effMode == policy.HumanModeInteractive)
		if !canPrompt {
			return resolveHeadlessHumanDecision(headlessBehavior, q), nil
		}

		writeHumanEscalationPrompt(stderr, q, allowFrontierEscalate)
		line, rErr := stdinReader.ReadString('\n')
		if errors.Is(rErr, io.EOF) && strings.TrimSpace(line) == "" {
			return resolveHeadlessHumanDecision(headlessBehavior, q), nil
		}
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return agent.HumanResponse{}, rErr
		}
		return agent.ParseHumanDecisionInput(line, q, allowFrontierEscalate), nil
	}
}

func resolveHeadlessHumanDecision(headlessBehavior string, q agent.HumanQuestion) agent.HumanResponse {
	switch headlessBehavior {
	case policy.HumanHeadlessUseRecommended:
		if rec := strings.TrimSpace(q.Recommended); rec != "" {
			return agent.HumanResponse{Action: agent.HumanActionReply, Reply: rec}
		}
		if len(q.Options) > 0 && strings.TrimSpace(q.Options[0]) != "" {
			return agent.HumanResponse{Action: agent.HumanActionReply, Reply: strings.TrimSpace(q.Options[0])}
		}
		return agent.HumanResponse{Action: agent.HumanActionCheckpoint}
	case policy.HumanHeadlessFailClosed:
		return agent.HumanResponse{Action: agent.HumanActionAbort}
	default:
		return agent.HumanResponse{Action: agent.HumanActionCheckpoint}
	}
}

func writeHumanEscalationPrompt(w io.Writer, q agent.HumanQuestion, allowFrontierEscalate bool) {
	if w == nil {
		return
	}
	reason := strings.TrimSpace(q.Reason)
	if reason == "" {
		reason = "decision"
	}
	fmt.Fprintf(w, "\n[human escalation] operator decision requested (%s):\n", reason)
	if strings.TrimSpace(q.ContextSummary) != "" {
		fmt.Fprintf(w, "  context:  %s\n", strings.TrimSpace(q.ContextSummary))
	}
	fmt.Fprintf(w, "  question: %s\n", strings.TrimSpace(q.Question))
	for i, opt := range q.Options {
		fmt.Fprintf(w, "    [%d] %s\n", i+1, strings.TrimSpace(opt))
	}
	if strings.TrimSpace(q.Recommended) != "" {
		fmt.Fprintf(w, "  recommended: %s\n", strings.TrimSpace(q.Recommended))
	}
	escHint := ""
	if allowFrontierEscalate {
		escHint = " / [e]scalate to frontier"
	}
	if len(q.Options) > 0 || strings.TrimSpace(q.Recommended) != "" {
		fmt.Fprintf(w, "  Reply with option #, free-text guidance, Enter for recommended%s / [c]heckpoint / [a]bort: ", escHint)
	} else {
		fmt.Fprintf(w, "  Reply with guidance%s / [c]heckpoint (Enter) / [a]bort: ", escHint)
	}
}

func printHumanCheckpointBanner(w io.Writer, paused *router.HumanEscalationPausedError) {
	if w == nil || paused == nil {
		return
	}
	cp := paused.Checkpoint
	fmt.Fprintln(w, "=== Human Escalation Checkpoint Saved ===")
	fmt.Fprintf(w, "  Checkpoint ID: %s\n", cp.ID)
	fmt.Fprintf(w, "  Trigger:       %s (%s)\n", cp.Trigger, cp.CapabilityTag)
	if strings.TrimSpace(cp.WorkDir) != "" {
		fmt.Fprintf(w, "  WorkDir:       %s\n", cp.WorkDir)
	}
	fmt.Fprintf(w, "  Question:      %s\n", cp.Question.Question)
	for i, opt := range cp.Question.Options {
		fmt.Fprintf(w, "    [%d] %s\n", i+1, opt)
	}
	if strings.TrimSpace(cp.Question.Recommended) != "" {
		fmt.Fprintf(w, "  Recommended:   %s\n", cp.Question.Recommended)
	}
	fmt.Fprintf(w, "  File:          %s\n", paused.FilePath)
	fmt.Fprintf(w, "  Resume Cmd:    %s resume %s --reply \"<your decision or guidance>\"\n", brand.AppName, cp.ID)
}

func (a *App) runEscalations(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	fs := flag.NewFlagSet(brand.AppName+" escalations", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var showAll, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&showAll, "all", false, "Include resumed and dismissed escalation checkpoints")
	fs.BoolVar(&asJSON, "json", false, "Output structured JSON")

	posArgs, err := parseInterspersedFlags(fs, rest)
	if err != nil {
		return err
	}
	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	escDir := filepath.Join(cfgDir, brand.DefaultEscalationsSubdir)

	switch sub {
	case "list", "ls":
		if err := rejectUnexpectedPositionalArgs("escalations list", posArgs); err != nil {
			return err
		}
		items, lErr := router.ListHumanCheckpoints(escDir, showAll)
		if lErr != nil {
			return lErr
		}
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(items)
		}
		if len(items) == 0 {
			fmt.Fprintln(a.Stdout, "No pending human escalation checkpoints.")
			return nil
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATUS\tTAG\tTRIGGER\tCREATED\tQUESTION")
		for _, cp := range items {
			q := cp.Question.Question
			if len(q) > 68 {
				q = q[:65] + "..."
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				cp.ID, cp.Status, cp.CapabilityTag, cp.Trigger,
				cp.CreatedAt.UTC().Format(time.RFC3339), q,
			)
		}
		return tw.Flush()

	case "show", "get", "inspect":
		if len(posArgs) != 1 {
			return fmt.Errorf("usage: %s escalations show <checkpoint_id> [--json]", brand.AppName)
		}
		cp, path, lErr := router.LoadHumanCheckpoint(escDir, posArgs[0])
		if lErr != nil {
			return lErr
		}
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(cp)
		}
		fmt.Fprintf(a.Stdout, "Checkpoint:  %s (%s)\n", cp.ID, cp.Status)
		fmt.Fprintf(a.Stdout, "Created:     %s\n", cp.CreatedAt.UTC().Format(time.RFC3339))
		fmt.Fprintf(a.Stdout, "Tag / Tier:  %s (provider=%s model=%s tier=%s mode=%s)\n",
			cp.CapabilityTag, cp.ProviderID, cp.Model, cp.Tier, cp.ExecutionMode)
		if cp.WorkDir != "" {
			fmt.Fprintf(a.Stdout, "WorkDir:     %s\n", cp.WorkDir)
		}
		fmt.Fprintf(a.Stdout, "Trigger:     %s\n", cp.Trigger)
		fmt.Fprintf(a.Stdout, "Question:    %s\n", cp.Question.Question)
		for i, opt := range cp.Question.Options {
			fmt.Fprintf(a.Stdout, "  [%d] %s\n", i+1, opt)
		}
		if cp.Question.Recommended != "" {
			fmt.Fprintf(a.Stdout, "Recommended: %s\n", cp.Question.Recommended)
		}
		if cp.FailureExcerpt != "" {
			fmt.Fprintf(a.Stdout, "Diagnostics: %s\n", cp.FailureExcerpt)
		}
		if len(cp.StagedOverlay) > 0 {
			fmt.Fprintf(a.Stdout, "Staged Diff: %d uncommitted shadow file(s)\n", len(cp.StagedOverlay))
		}
		fmt.Fprintf(a.Stdout, "File:        %s\n", path)
		return nil

	case "dismiss", "close":
		if len(posArgs) != 1 {
			return fmt.Errorf("usage: %s escalations dismiss <checkpoint_id>", brand.AppName)
		}
		cp, uErr := router.UpdateHumanCheckpointStatus(escDir, posArgs[0], router.CheckpointStatusDismissed, "", a.now())
		if uErr != nil {
			return uErr
		}
		fmt.Fprintf(a.Stdout, "Dismissed human escalation checkpoint %s.\n", cp.ID)
		return nil

	default:
		return fmt.Errorf("usage: %s escalations <list|show <id>|dismiss <id>> [--all] [--json]", brand.AppName)
	}
}

func (a *App) runResume(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" resume", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var reply, cartridgeDir, modeFlag, decisionFlag, humanFlag string
	var optionIdx, maxTurns int
	var useRecommended, escalateFrontier, noEmbed bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&reply, "reply", "", "Operator decision or guidance to feed back into the resumed run (User-Authored; preserves ADR-001 clean-room lineage)")
	fs.IntVar(&optionIdx, "option", 0, "1-based option index from the checkpoint's options list")
	fs.BoolVar(&useRecommended, "use-recommended", false, "Resume using the checkpoint's recommended option")
	fs.BoolVar(&escalateFrontier, "escalate", false, "Hand off the resumed run directly to the frontier/architect tier")
	fs.StringVar(&modeFlag, "mode", "", "Optional execution mode override (apply or shadow; defaults to checkpoint mode)")
	fs.StringVar(&decisionFlag, "decision", "", "Optional pre-selected shadow gate decision (approve, reject, escalate)")
	fs.StringVar(&humanFlag, "human", "", "Optional human escalation mode override during resume (off, auto, interactive, checkpoint)")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests")
	fs.IntVar(&maxTurns, "max-turns", 72, "Maximum agent tool-loop turns")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip query vector embedding during cache lookup")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s resume <checkpoint_id> [--reply \"<decision>\" | --option <n> | --use-recommended | --escalate]", brand.AppName)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	escDir := filepath.Join(rtEnv.configDir, brand.DefaultEscalationsSubdir)
	cp, _, err := router.LoadHumanCheckpoint(escDir, posArgs[0])
	if err != nil {
		return err
	}
	if cp.Status == router.CheckpointStatusApplied || cp.Status == router.CheckpointStatusResumed {
		return fmt.Errorf("checkpoint %s: %w", cp.ID, router.ErrCheckpointAlreadyApplied)
	}
	if cp.Status == router.CheckpointStatusDismissed {
		return fmt.Errorf("checkpoint %s: %w", cp.ID, router.ErrCheckpointDismissed)
	}

	rt, err := a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), cp.WorkDir, false, cartridge.CommercialModeRun)
	if err != nil {
		return err
	}

	var stdinReader *bufio.Reader
	if a.Stdin != nil {
		stdinReader = bufio.NewReader(a.Stdin)
	}

	directTriageDecision := cp.Trigger == router.HumanTriggerTriageShadow &&
		flagWasPassed(fs, "decision") &&
		!flagWasPassed(fs, "reply") &&
		!escalateFrontier &&
		optionIdx == 0 &&
		!useRecommended

	resolvedReply := strings.TrimSpace(reply)
	switch {
	case directTriageDecision:
		resolvedReply = "Decision: " + strings.ToUpper(strings.TrimSpace(decisionFlag))
	case escalateFrontier:
		resolvedReply = "[escalate_frontier]"
	case optionIdx > 0:
		if optionIdx > len(cp.Question.Options) {
			return fmt.Errorf("--option %d out of range (checkpoint has %d option(s))", optionIdx, len(cp.Question.Options))
		}
		resolvedReply = strings.TrimSpace(cp.Question.Options[optionIdx-1])
	case useRecommended:
		if strings.TrimSpace(cp.Question.Recommended) != "" {
			resolvedReply = strings.TrimSpace(cp.Question.Recommended)
		} else if len(cp.Question.Options) > 0 {
			resolvedReply = strings.TrimSpace(cp.Question.Options[0])
		} else {
			return errors.New("checkpoint has no recommended option; pass --reply \"...\"")
		}
	case resolvedReply == "":
		if stdinReader != nil && (a.isInteractiveSeat() || isInteractiveTerminal(a.Stdin)) {
			writeHumanEscalationPrompt(a.Stderr, cp.Question, true)
			line, rErr := stdinReader.ReadString('\n')
			if rErr != nil && !errors.Is(rErr, io.EOF) {
				return rErr
			}
			dec := agent.ParseHumanDecisionInput(line, cp.Question, true)
			switch dec.Action {
			case agent.HumanActionEscalate:
				escalateFrontier = true
				resolvedReply = "[escalate_frontier]"
			case agent.HumanActionAbort, agent.HumanActionCheckpoint:
				return agent.ErrHumanAborted
			default:
				resolvedReply = strings.TrimSpace(dec.Reply)
			}
		}
		if resolvedReply == "" {
			return fmt.Errorf("resume requires --reply \"<decision>\", --option <n>, --use-recommended, or --escalate")
		}
	}

	// Guardrail #4 & Fix #5.4: Atomically claim the checkpoint as single-use (`status="applied"`)
	// under exclusive `.resume.lock` AFTER verifying TTL, git HEAD, and target file SHA-256 parity!
	cp, err = router.ClaimHumanCheckpointForResume(escDir, cp.ID, resolvedReply, a.now())
	if err != nil {
		return err
	}

	execMode := strings.TrimSpace(cp.ExecutionMode)
	if flagWasPassed(fs, "mode") {
		execMode = strings.ToLower(strings.TrimSpace(modeFlag))
	}
	if execMode == "" {
		execMode = ExecutionModeApply
	}
	var shadowOverlay *agent.ShadowOverlay
	if execMode == ExecutionModeShadow {
		shadowOverlay = router.RehydrateShadowOverlay(cp.StagedOverlay)
	}

	normShell, err := agent.NormalizeShellMode(cp.ShellMode)
	if err != nil {
		normShell = agent.ShellModeOff
	}
	var cliApprover agent.ShellApprover
	allowStore := agent.NewShellAllowStore()
	if normShell == agent.ShellModePrompt && (a.isInteractiveSeat() || isInteractiveTerminal(a.Stdin)) && stdinReader != nil {
		cliApprover = a.makeCLIShellApprover(stdinReader)
	}

	effHumanMode, err := rtEnv.policy.HumanEscalation.EffectiveModeForTag(cp.CapabilityTag, humanFlag, flagWasPassed(fs, "human"))
	if err != nil {
		return err
	}
	var humanEsc agent.HumanEscalatorFunc
	if effHumanMode != policy.HumanModeOff {
		humanEsc = buildCLIHumanEscalator(effHumanMode, rtEnv.policy.HumanEscalation, a.isInteractiveSeat() || isInteractiveTerminal(a.Stdin), stdinReader, a.Stderr, true)
	}

	isCI, _ := providers.DetectCIEnvironment()
	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		InteractiveTTY:           a.isInteractiveSeat(),
		CIEnvironment:            isCI,
		ExplicitOperatorEscalate: escalateFrontier,
		TriggerSource:            "cli_resume",
	})

	targetProv := cp.ProviderID
	targetModel := cp.Model
	targetTier := cp.Tier
	if targetTier == "" {
		targetTier = router.TierLocal
	}
	forceTaint := cp.ForceProprietaryTaint
	resumedPrompt := router.FormatResumedPrompt(cp, resolvedReply)
	if escalateFrontier {
		targetProv = router.ProviderAuto
		targetModel = ""
		targetTier = router.TierArchitect
		forceTaint = true
		resumedPrompt = router.FormatResumedPrompt(cp, "Proceed with best architectural judgment on the frontier tier.")
	}

	runReq := router.RunRequest{
		CapabilityTag:         cp.CapabilityTag,
		Prompt:                resumedPrompt,
		RecipeQuery:           firstNonEmptyString(cp.RecipeQuery, cp.OriginalPrompt),
		ProviderID:            firstNonEmptyString(targetProv, router.ProviderAuto),
		Model:                 targetModel,
		Tier:                  targetTier,
		WorkDir:               cp.WorkDir,
		ShadowOverlay:         shadowOverlay,
		UseAgentLoop:          true,
		MaxAgentTurns:         maxTurns,
		PriorHistory:          cp.PriorHistory,
		BypassMeteredShield:   cp.BypassMeteredShield || escalateFrontier,
		DisableAutoEscalation: shadowOverlay != nil,
		ParentExecutionID:     cp.ParentExecutionID,
		ForceProprietaryTaint: forceTaint,
		CaptureRecipe:         cp.CaptureRecipe,
		RunVerification:       cp.RunVerification,
		ShellMode:             normShell,
		ShellApprover:         cliApprover,
		ShellAllowStore:       allowStore,
		HumanEscalator:        humanEsc,
		ExposeAskHumanTool:    effHumanMode != policy.HumanModeOff,
		MaxHumanPrompts:       rtEnv.policy.HumanEscalation.EffectiveMaxPrompts(),
		EscalationsDir:        escDir,
		ExecutionModeLabel:    execMode,
		ReviewModeLabel:       cp.ReviewMode,
		SkipQueryEmbedding:    noEmbed,
		OnToolCall: func(turn int, toolName string, detail string) {
			if a.Stderr != nil {
				if strings.TrimSpace(detail) != "" {
					fmt.Fprintf(a.Stderr, "[turn %d] %s: %s\n", turn, toolName, detail)
				} else {
					fmt.Fprintf(a.Stderr, "[turn %d] %s\n", turn, toolName)
				}
			}
		},
		OnPrune: func(pRes pruner.Result) {
			if a.Stdout != nil {
				_, _ = io.WriteString(a.Stdout, formatPruneBannerLine(pRes))
			}
		},
	}

	if directTriageDecision && shadowOverlay != nil {
		cart, cErr := rt.DiscoverCartridgeByTag(cp.CapabilityTag)
		if cErr != nil {
			return cErr
		}
		synthRes := router.RunResult{
			Plan: router.RoutePlan{
				Cartridge: cart,
			},
			Final: router.AttemptSummary{
				ProviderID: cp.ProviderID,
				Model:      cp.Model,
				Tier:       targetTier,
				OutputText: cp.WorkerOutput,
				Execution: store.ExecutionRecord{
					ID:            cp.ParentExecutionID,
					ProviderID:    cp.ProviderID,
					ModelName:     cp.Model,
					CapabilityTag: cp.CapabilityTag,
				},
			},
		}
		res, _, extraLocal, extraFrontier, gErr := a.handleShadowModeGate(ctx, shadowGateParams{
			rt:            rt,
			baseReq:       runReq,
			initialRes:    synthRes,
			overlay:       shadowOverlay,
			stdinReader:   stdinReader,
			checkpointDir: filepath.Join(rtEnv.configDir, brand.DefaultCheckpointsSubdir),
			workDir:       cp.WorkDir,
			runVerify:     cp.RunVerification,
			captureRecipe: cp.CaptureRecipe,
			noEmbed:       noEmbed,
			noShield:      cp.BypassMeteredShield,
			presetDec:     decisionFlag,
		})
		if gErr != nil {
			return gErr
		}
		a.printRunReportWithCounts(res, extraLocal, extraFrontier)
		if cp.RunVerification && res.Final.Verification.Status == provenance.VerifyFailed {
			return fmt.Errorf("verification failed: %s", res.Final.Verification.FailureExcerpt)
		}
		return nil
	}

	res, err := rt.RouteAndRun(ctx, runReq)
	if err != nil {
		var paused *router.HumanEscalationPausedError
		if errors.As(err, &paused) {
			printHumanCheckpointBanner(a.Stdout, paused)
		}
		return err
	}

	extraLocal := 0
	extraFrontier := 0
	if shadowOverlay != nil {
		var approved bool
		res, approved, extraLocal, extraFrontier, err = a.handleShadowModeGate(ctx, shadowGateParams{
			rt:            rt,
			baseReq:       runReq,
			initialRes:    res,
			overlay:       shadowOverlay,
			stdinReader:   stdinReader,
			checkpointDir: filepath.Join(rtEnv.configDir, brand.DefaultCheckpointsSubdir),
			workDir:       cp.WorkDir,
			runVerify:     cp.RunVerification,
			captureRecipe: cp.CaptureRecipe,
			noEmbed:       noEmbed,
			noShield:      cp.BypassMeteredShield,
			presetDec:     decisionFlag,
		})
		if err != nil {
			return err
		}
		_ = approved
	}

	a.printRunReportWithCounts(res, extraLocal, extraFrontier)
	if cp.RunVerification && res.Final.Verification.Status == provenance.VerifyFailed {
		return fmt.Errorf("verification failed: %s", res.Final.Verification.FailureExcerpt)
	}
	return nil
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func (a *App) makeCLIShellApprover(stdinReader *bufio.Reader) agent.ShellApprover {
	return func(c context.Context, req agent.ShellApprovalRequest) (agent.ShellApprovalDecision, error) {
		if err := c.Err(); err != nil {
			return agent.ShellDeny, err
		}
		promptLine := "  Allow? [y]es / [n]o (default) — or type feedback to deny & steer: "
		if req.Prefix != "" {
			promptLine = fmt.Sprintf("  Allow? [y]es / [n]o (default) / [p]refix allow %q / [b]lock %q — or type feedback to steer: ", req.Prefix, req.Prefix)
		}
		fmt.Fprintf(
			a.Stderr,
			"\n[shell approval] model requests host command in %s:\n  cmd:    %s\n  reason: %s\n%s",
			req.WorkDir, strings.Join(req.Argv, " "), req.Reason, promptLine,
		)
		line, rErr := stdinReader.ReadString('\n')
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return agent.ShellDeny, rErr
		}
		cmdSummary := strings.Join(req.Argv, " ")
		dec, feedback := agent.ParseShellApprovalInput(line, req.Prefix)
		if dec == agent.ShellDeny || dec == agent.ShellBlockPrefix {
			return dec, agent.FormatShellDeniedError(cmdSummary, feedback)
		}
		return dec, nil
	}
}
