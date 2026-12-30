package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/feedback"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

// FeedbackTransportHook allows unit tests to intercept HTTPS submissions against
// in-process httptest servers without loosening production SSRF blocks.
var FeedbackTransportHook *feedback.TransportOptions

func resolveFeedbackTransportOptions(dotEnv map[string]string) feedback.TransportOptions {
	var opts feedback.TransportOptions
	if FeedbackTransportHook != nil {
		opts = *FeedbackTransportHook
	}
	if strings.TrimSpace(opts.BearerToken) == "" {
		opts.BearerToken = strings.TrimSpace(providers.ResolveEnv(brand.LicenseKeyEnvVar, dotEnv))
	}
	return opts
}

func (a *App) runFeedback(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return WrapExitCode(ExitUsage, fmt.Errorf(
			"usage: %s feedback <submit [--last | --exec <id>] [--note \"...\"] [--out <report.json>] [--dry-run] | send <report.json>>",
			brand.AppName,
		))
	}
	switch args[0] {
	case "submit":
		return a.runFeedbackSubmit(ctx, args[1:])
	case "send":
		return a.runFeedbackSend(ctx, args[1:])
	default:
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s feedback <submit|send> [flags]", brand.AppName))
	}
}

func (a *App) runFeedbackSubmit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" feedback submit", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var execID, category, note, outPath, endpointURL, workDir string
	var useLast, includePrompt, includeOutput, includeDiff, trainingConsent, dryRun, assumeYes, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&useLast, "last", false, "Build diagnostic report from the most recent recorded execution (default when --exec is omitted)")
	fs.StringVar(&execID, "exec", "", "Explicit execution ID from store.db")
	fs.StringVar(&category, "category", "", "Outcome category (verify_failed, shadow_rejected, max_turns_exhausted, bad_answer, tool_error, escalation_failure, other)")
	fs.StringVar(&note, "note", "", "Optional operator note describing what went wrong")
	fs.BoolVar(&includePrompt, "include-prompt", false, "Explicitly opt in to include scrubbed task prompt text")
	fs.BoolVar(&includeOutput, "include-output", false, "Explicitly opt in to include scrubbed assistant output text")
	fs.BoolVar(&includeDiff, "include-diff", false, "Explicitly opt in to include scrubbed git diff from --work-dir")
	fs.StringVar(&workDir, "work-dir", "", "Optional workspace directory for --include-diff git diff extraction")
	fs.BoolVar(&trainingConsent, "training-consent", false, "Allow GaltOps to distill clean-room Apache-2.0 recipes/evals (ignored automatically on proprietary/commercial runs)")
	fs.StringVar(&outPath, "out", "", "Save scrubbed JSON report bundle to disk without transmitting (air-gap / offline workflow)")
	fs.StringVar(&endpointURL, "url", "", "Optional feedback intake HTTPS URL override (default: "+brand.DefaultFeedbackURL+")")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview scrubbed report locally with zero network egress")
	fs.BoolVar(&assumeYes, "yes", false, "Skip interactive confirmation prompt and submit directly")
	fs.BoolVar(&asJSON, "json", false, "Emit full JSON payload or receipt on stdout")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("feedback submit", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if useLast && strings.TrimSpace(execID) != "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s feedback submit cannot specify both --last and --exec", brand.AppName))
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.close()

	var execRec store.ExecutionRecord
	if strings.TrimSpace(execID) != "" {
		execRec, err = rtEnv.store.GetExecution(ctx, execID)
	} else {
		execRec, err = rtEnv.store.GetLatestExecution(ctx)
	}
	if err != nil {
		return err
	}

	provKind := "local"
	provBackend := ""
	if sp, ok := rtEnv.registry.Spec(execRec.ProviderID); ok {
		provKind = string(sp.Kind)
		provBackend = strings.TrimSpace(sp.Backend)
	}

	var rawDiff string
	if includeDiff {
		targetWD := strings.TrimSpace(workDir)
		if targetWD == "" {
			targetWD = "."
		}
		cmd := exec.CommandContext(ctx, "git", "-C", targetWD, "diff", "HEAD")
		if out, gErr := cmd.Output(); gErr == nil {
			rawDiff = string(out)
		}
	}

	rep, err := feedback.BuildScrubbedFeedbackReport(feedback.BuildFeedbackInput{
		Exec:                     execRec,
		ExecutionMode:            "apply",
		ProviderKind:             provKind,
		ProviderBackend:          provBackend,
		OutcomeCategory:          category,
		OperatorNote:             note,
		IncludePrompt:            includePrompt,
		IncludeOutput:            includeOutput,
		IncludeDiff:              includeDiff,
		RawDiff:                  rawDiff,
		CleanRoomTrainingConsent: trainingConsent,
		SubmissionChannel:        feedback.ChannelCLIDirect,
		Now:                      a.now(),
	})
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	if dryRun {
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}
		printFeedbackPreviewSummary(a.Stdout, rep, true)
		return nil
	}

	if strings.TrimSpace(outPath) != "" {
		rawBytes, mErr := json.MarshalIndent(rep, "", "  ")
		if mErr != nil {
			return mErr
		}
		rawBytes = append(rawBytes, '\n')
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(outPath, rawBytes, 0o600); err != nil {
			return fmt.Errorf("write feedback bundle %q: %w", outPath, err)
		}
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"saved":       true,
				"report_id":   rep.ReportID,
				"output_path": outPath,
				"bytes":       len(rawBytes),
			})
		}
		fmt.Fprintf(a.Stdout, "Saved scrubbed diagnostic bundle (%d bytes, 0600): %s\n", len(rawBytes), outPath)
		fmt.Fprintf(a.Stdout, "Inspect with `jq . %s`, then upload at https://galtops.com/feedback or run `%s feedback send %s`.\n", outPath, brand.AppName, outPath)
		return nil
	}

	targetURL := strings.TrimSpace(endpointURL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(providers.ResolveEnv(brand.FeedbackURLEnvVar, rtEnv.dotEnv))
	}
	if targetURL == "" {
		targetURL = brand.DefaultFeedbackURL
	}

	return a.confirmAndSendFeedback(ctx, rep, targetURL, assumeYes, asJSON, rtEnv.dotEnv)
}

func (a *App) runFeedbackSend(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" feedback send", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var endpointURL string
	var assumeYes, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&endpointURL, "url", "", "Optional feedback intake HTTPS URL override (default: "+brand.DefaultFeedbackURL+")")
	fs.BoolVar(&assumeYes, "yes", false, "Skip interactive confirmation prompt and submit directly")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON receipt on stdout")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if len(posArgs) != 1 {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s feedback send <report.json> [--yes] [--json]", brand.AppName))
	}

	rep, err := feedback.LoadFeedbackReportFile(posArgs[0])
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	rep.SubmissionChannel = feedback.ChannelCLIJumpboxSend

	cfgDir, _ := resolveConfigDir(g.configDir)
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	dotEnv, _ := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)

	targetURL := strings.TrimSpace(endpointURL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(providers.ResolveEnv(brand.FeedbackURLEnvVar, dotEnv))
	}
	if targetURL == "" {
		targetURL = brand.DefaultFeedbackURL
	}

	return a.confirmAndSendFeedback(ctx, rep, targetURL, assumeYes, asJSON, dotEnv)
}

func (a *App) confirmAndSendFeedback(
	ctx context.Context,
	rep feedback.FeedbackReport,
	targetURL string,
	assumeYes bool,
	asJSON bool,
	dotEnv map[string]string,
) error {
	if !assumeYes {
		isCI, _ := providers.DetectCIEnvironment()
		if !a.isInteractiveSeat() || isCI || a.Stdin == nil {
			return WrapExitCode(ExitUsage, fmt.Errorf(
				"feedback submission requires interactive operator approval (use `--dry-run`, `--out report.json`, or explicit `--yes`)",
			))
		}
		printFeedbackPreviewSummary(a.Stderr, rep, false)
		reader := bufio.NewReader(a.Stdin)
		for {
			fmt.Fprint(a.Stderr, "Submit scrubbed report to GaltOps? [y/N / [v]iew full JSON / [s]ave to file]: ")
			line, rErr := reader.ReadString('\n')
			if rErr != nil && !errors.Is(rErr, io.EOF) {
				return rErr
			}
			choice := strings.ToLower(strings.TrimSpace(line))
			switch choice {
			case "v", "view":
				raw, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Fprintf(a.Stderr, "\n%s\n\n", string(raw))
				if errors.Is(rErr, io.EOF) {
					fmt.Fprintln(a.Stderr, "Cancelled (0 bytes transmitted).")
					return nil
				}
				continue
			case "s", "save":
				shortID := strings.TrimPrefix(rep.ReportID, "fbk_")
				if len(shortID) > 8 {
					shortID = shortID[:8]
				}
				savePath := fmt.Sprintf("galt-feedback-%s.json", shortID)
				raw, _ := json.MarshalIndent(rep, "", "  ")
				if wErr := os.WriteFile(savePath, append(raw, '\n'), 0o600); wErr != nil {
					return wErr
				}
				fmt.Fprintf(a.Stdout, "Saved scrubbed report locally to %s (0 bytes transmitted).\n", savePath)
				return nil
			case "y", "yes":
			default:
				fmt.Fprintln(a.Stderr, "Cancelled (0 bytes transmitted).")
				return nil
			}
			break
		}
	}

	receipt, err := feedback.SubmitFeedbackHTTPS(ctx, targetURL, rep, resolveFeedbackTransportOptions(dotEnv))
	if err != nil {
		return WrapExitCode(ExitProviderTransient, err)
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}
	expSuffix := ""
	if strings.TrimSpace(receipt.ExpiresAt) != "" {
		expSuffix = ", auto_expires=" + receipt.ExpiresAt
	}
	fmt.Fprintf(
		a.Stdout,
		"Submitted feedback report %s (pool=%s, deduplicated=%t, server_scrubbed=%d%s)\n",
		receipt.ReportID, receipt.StoragePool, receipt.Deduplicated, receipt.ServerPatternsScrubbed, expSuffix,
	)
	return nil
}

func printFeedbackPreviewSummary(w io.Writer, rep feedback.FeedbackReport, isDryRun bool) {
	raw, _ := json.Marshal(rep)
	title := "=== Scrubbed Feedback Report Preview ==="
	if isDryRun {
		title = "=== Scrubbed Feedback Report Preview (DRY-RUN — 0 bytes transmitted) ==="
	}
	fmt.Fprintln(w, title)
	fmt.Fprintf(w, "  Report ID:        %s (%d bytes JSON)\n", rep.ReportID, len(raw))
	fmt.Fprintf(w, "  Cartridge / Mode: %s v%s (%s)\n", rep.Execution.CartridgeTag, rep.Execution.CartridgeVersion, rep.Execution.ExecutionMode)
	fmt.Fprintf(w, "  Provider / Model: %s / %s (turns=%d, latency=%dms)\n", rep.Execution.ProviderKind, rep.Execution.ModelName, rep.Execution.TurnCount, rep.Execution.LatencyMS)
	fmt.Fprintf(w, "  Outcome:          %s (verify=%s)\n", rep.OutcomeCategory, rep.Diagnostics.VerifyStatus)
	fmt.Fprintf(w, "  ADR-001 Pool:     tos=%s lineage_tainted=%t trainable=%t training_consent=%t\n",
		rep.Provenance.TOSClass, rep.Provenance.ProprietaryLineage, rep.Provenance.Trainable, rep.CleanRoomTrainingConsent,
	)
	fmt.Fprintf(w, "  Scrubbed Items:   %d client pattern(s) redacted | %d sensitive read(s) blocked\n",
		rep.Execution.PatternsScrubbedClient, rep.Execution.SensitiveReadsBlocked,
	)
	fmt.Fprintf(w, "  Included Fields:  prompt=%t | output=%t | diff=%t | verify_excerpt=%t\n",
		rep.Diagnostics.PromptScrubbed != "",
		rep.Diagnostics.OutputScrubbed != "",
		rep.Diagnostics.DiffScrubbed != "",
		rep.Diagnostics.VerifyExcerptScrubbed != "",
	)
	if rep.OperatorNote != "" {
		fmt.Fprintf(w, "  Operator Note:    %s\n", rep.OperatorNote)
	}
}

// TelemetryStatusReport is emitted by `galt telemetry status --json`.
type TelemetryStatusReport struct {
	EffectiveMode   string `json:"effective_mode"`
	ConfiguredMode  string `json:"configured_mode"`
	EnvDisabledBy   string `json:"env_disabled_by,omitempty"`
	PilotOrgTag     string `json:"pilot_org_tag,omitempty"`
	CohortInstallID string `json:"cohort_install_id,omitempty"`
	RetentionDays   int    `json:"retention_days"`
	MaxOutboxEvents int    `json:"max_outbox_events"`
	QueuedEvents    int    `json:"queued_events"`
	ExpiredEvents   int    `json:"expired_events"`
	Endpoint        string `json:"endpoint"`
}

func (a *App) runTelemetry(ctx context.Context, args []string) error {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	switch sub {
	case "status":
		return a.runTelemetryStatus(ctx, rest)
	case "enable":
		return a.runTelemetryEnable(rest)
	case "disable":
		return a.runTelemetryDisable(ctx, rest)
	case "preview":
		return a.runTelemetryPreview(ctx, rest)
	case "flush":
		return a.runTelemetryFlush(ctx, rest)
	case "purge":
		return a.runTelemetryPurge(ctx, rest)
	case "rotate-id":
		return a.runTelemetryRotateID(rest)
	default:
		return WrapExitCode(ExitUsage, fmt.Errorf(
			"usage: %s telemetry <status|enable|disable|preview|flush|purge|rotate-id> [flags]",
			brand.AppName,
		))
	}
}

func (a *App) runTelemetryStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var asJSON bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON telemetry status")
	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry status", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	polCfg, err := policy.LoadOrDefault(filepath.Join(cfgDir, brand.DefaultPolicyFileName))
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	cfgMode, _ := policy.NormalizeTelemetryMode(polCfg.Telemetry.Mode)
	_, envBy := policy.IsTelemetryEnvDisabled()
	endpoint := strings.TrimSpace(polCfg.Telemetry.Endpoint)
	if endpoint == "" {
		endpoint = brand.DefaultTelemetryBatchURL
	}

	activeCount := 0
	expiredCount := 0
	if _, statErr := os.Stat(filepath.Join(cfgDir, brand.DefaultProvidersFileName)); statErr == nil {
		if rtEnv, oErr := a.openRuntime(ctx, g); oErr == nil {
			activeCount, expiredCount, _ = rtEnv.store.CountTelemetryOutbox(ctx, a.now())
			rtEnv.close()
		}
	}

	rep := TelemetryStatusReport{
		EffectiveMode:   polCfg.EffectiveTelemetryMode(),
		ConfiguredMode:  cfgMode,
		EnvDisabledBy:   envBy,
		PilotOrgTag:     polCfg.Telemetry.PilotOrgTag,
		CohortInstallID: feedback.ReadCohortInstallID(cfgDir),
		RetentionDays:   polCfg.Telemetry.EffectiveRetentionDays(),
		MaxOutboxEvents: polCfg.Telemetry.EffectiveMaxOutboxEvents(),
		QueuedEvents:    activeCount,
		ExpiredEvents:   expiredCount,
		Endpoint:        endpoint,
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "=== %s Consent-First Telemetry Status ===\n", brand.AppName)
	fmt.Fprintf(a.Stdout, "  Effective Mode:   %s\n", rep.EffectiveMode)
	fmt.Fprintf(a.Stdout, "  Configured Mode:  %s\n", rep.ConfiguredMode)
	if rep.EnvDisabledBy != "" {
		fmt.Fprintf(a.Stdout, "  Env Override:     forced off by $%s\n", rep.EnvDisabledBy)
	}
	if rep.CohortInstallID != "" {
		fmt.Fprintf(a.Stdout, "  Cohort UUID:      %s (rotatable via `%s telemetry rotate-id`)\n", rep.CohortInstallID, brand.AppName)
	}
	if rep.PilotOrgTag != "" {
		fmt.Fprintf(a.Stdout, "  Pilot Org Tag:    %s\n", rep.PilotOrgTag)
	}
	fmt.Fprintf(a.Stdout, "  Local Outbox:     %d queued (%d expired pending auto-purge; TTL=%dd, max=%d)\n",
		rep.QueuedEvents, rep.ExpiredEvents, rep.RetentionDays, rep.MaxOutboxEvents,
	)
	return nil
}

func (a *App) runTelemetryEnable(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry enable", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var orgTag string
	var retentionDays int
	bindGlobalFlags(fs, &g)
	fs.StringVar(&orgTag, "org-tag", "", "Optional pilot organization tag (for pilot-diagnostics tier)")
	fs.IntVar(&retentionDays, "retention-days", 0, "Optional local outbox auto-expiry TTL in days (default 14, max 90)")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	modeArg := policy.TelemetryModeAnonymizedMetrics
	if len(posArgs) == 1 {
		modeArg = posArgs[0]
	} else if len(posArgs) > 1 {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s telemetry enable [anonymized-metrics|pilot-diagnostics] [--org-tag <tag>]", brand.AppName))
	}
	normMode, err := policy.NormalizeTelemetryMode(modeArg)
	if err != nil || normMode == policy.TelemetryModeOff {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s telemetry enable [anonymized-metrics|pilot-diagnostics]", brand.AppName))
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := updatePolicyTelemetrySettings(cfgDir, normMode, orgTag, flagWasPassed(fs, "org-tag"), retentionDays); err != nil {
		return err
	}
	cohortID, err := feedback.EnsureOrRotateCohortInstallID(cfgDir, false)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Enabled opt-in telemetry tier %q (cohort_install_id=%s).\n", normMode, cohortID)
	fmt.Fprintf(a.Stdout, "Audit queued payloads anytime with `%s telemetry preview`, flush with `%s telemetry flush`, or disable with `%s telemetry disable`.\n",
		brand.AppName, brand.AppName, brand.AppName)
	return nil
}

func (a *App) runTelemetryDisable(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry disable", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var purgeQueue bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&purgeQueue, "purge", false, "Also delete any queued events in local telemetry_outbox")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry disable", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := updatePolicyTelemetrySettings(cfgDir, policy.TelemetryModeOff, "", false, 0); err != nil {
		return err
	}
	purged := 0
	if purgeQueue {
		if rtEnv, oErr := a.openRuntime(ctx, g); oErr == nil {
			purged, _ = rtEnv.store.PurgeAllTelemetryOutbox(ctx)
			rtEnv.close()
		}
	}
	if purgeQueue {
		fmt.Fprintf(a.Stdout, "Telemetry disabled (`mode: off`, purged %d local queued event(s)).\n", purged)
	} else {
		fmt.Fprintln(a.Stdout, "Telemetry disabled (`mode: off` — zero local queueing, zero network egress).")
	}
	return nil
}

func (a *App) runTelemetryPreview(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry preview", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var limit int
	var asJSON bool
	bindGlobalFlags(fs, &g)
	fs.IntVar(&limit, "limit", 25, "Maximum queued telemetry events to display")
	fs.BoolVar(&asJSON, "json", false, "Emit raw JSON array of queued events")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry preview", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.close()

	_, _ = rtEnv.store.PurgeExpiredTelemetryOutbox(ctx, a.now())
	rows, err := rtEnv.store.ListTelemetryOutbox(ctx, limit, a.now())
	if err != nil {
		return err
	}

	events := make([]feedback.TelemetryEvent, 0, len(rows))
	for _, r := range rows {
		var ev feedback.TelemetryEvent
		if json.Unmarshal([]byte(r.PayloadJSON), &ev) == nil {
			events = append(events, ev)
		}
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(events)
	}
	if len(events) == 0 {
		fmt.Fprintln(a.Stdout, "Local telemetry_outbox is empty (0 queued events).")
		return nil
	}
	fmt.Fprintf(a.Stdout, "=== Queued Local Telemetry Outbox (%d event(s)) ===\n", len(events))
	raw, _ := json.MarshalIndent(events, "", "  ")
	fmt.Fprintln(a.Stdout, string(raw))
	return nil
}

func (a *App) runTelemetryFlush(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry flush", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var endpointURL string
	var dryRun, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&endpointURL, "url", "", "Optional telemetry batch HTTPS URL override")
	fs.BoolVar(&dryRun, "dry-run", false, "Print batch JSON payload without transmitting or deleting rows")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON batch or receipt")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry flush", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.close()

	effMode := rtEnv.policy.EffectiveTelemetryMode()
	if effMode == policy.TelemetryModeOff {
		return WrapExitCode(ExitDriftOrPolicy, errors.New("telemetry is disabled (`mode: off` or DO_NOT_TRACK/GALT_TELEMETRY_DISABLED active); refusing network flush"))
	}

	_, _ = rtEnv.store.PurgeExpiredTelemetryOutbox(ctx, a.now())
	rows, err := rtEnv.store.ListTelemetryOutbox(ctx, 100, a.now())
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		if asJSON {
			return json.NewEncoder(a.Stdout).Encode(feedback.TelemetryBatchReceipt{Accepted: true})
		}
		fmt.Fprintln(a.Stdout, "No queued telemetry events to flush.")
		return nil
	}

	cohortID, err := feedback.EnsureOrRotateCohortInstallID(rtEnv.configDir, false)
	if err != nil {
		return err
	}
	var events []feedback.TelemetryEvent
	var eventIDs []string
	for _, r := range rows {
		var ev feedback.TelemetryEvent
		if json.Unmarshal([]byte(r.PayloadJSON), &ev) == nil {
			events = append(events, ev)
			eventIDs = append(eventIDs, r.EventID)
		}
	}

	bi := brand.ResolveBuildInfo()
	batchReq := feedback.TelemetryBatchRequest{
		SchemaVersion:   feedback.WireSchemaVersion,
		SentAt:          a.now().Format(time.RFC3339),
		CohortInstallID: cohortID,
		TelemetryTier:   effMode,
		PilotOrgTag:     rtEnv.policy.Telemetry.PilotOrgTag,
		GaltVersion:     bi.Version,
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
		Events:          events,
	}

	if dryRun {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(batchReq)
	}

	targetURL := strings.TrimSpace(endpointURL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(providers.ResolveEnv(brand.TelemetryURLEnvVar, rtEnv.dotEnv))
	}
	if targetURL == "" {
		targetURL = strings.TrimSpace(rtEnv.policy.Telemetry.Endpoint)
	}
	if targetURL == "" {
		targetURL = brand.DefaultTelemetryBatchURL
	}

	receipt, err := feedback.FlushTelemetryBatchHTTPS(ctx, targetURL, batchReq, resolveFeedbackTransportOptions(rtEnv.dotEnv))
	if err != nil {
		return WrapExitCode(ExitProviderTransient, err)
	}
	_, _ = rtEnv.store.DeleteTelemetryEvents(ctx, eventIDs, a.now())

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(receipt)
	}
	fmt.Fprintf(a.Stdout, "Flushed %d opt-in telemetry event(s) (batch=%s, ingested=%d, deduplicated=%d).\n",
		len(events), receipt.BatchID, receipt.EventsIngested, receipt.EventsDeduplicated,
	)
	return nil
}

func (a *App) runTelemetryPurge(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry purge", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	bindGlobalFlags(fs, &g)
	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry purge", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.close()

	n, err := rtEnv.store.PurgeAllTelemetryOutbox(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Purged %d queued telemetry event(s) from local outbox.\n", n)
	return nil
}

func (a *App) runTelemetryRotateID(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" telemetry rotate-id", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	bindGlobalFlags(fs, &g)
	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("telemetry rotate-id", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	newID, err := feedback.EnsureOrRotateCohortInstallID(cfgDir, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Rotated cohort_install_id -> %s\n", newID)
	return nil
}

func updatePolicyTelemetrySettings(cfgDir, newMode, orgTag string, setOrgTag bool, retentionDays int) error {
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return err
	}
	polPath := filepath.Join(cfgDir, brand.DefaultPolicyFileName)
	polCfg, err := policy.LoadOrDefault(polPath)
	if err != nil {
		return err
	}
	polCfg.Telemetry.Mode = newMode
	if setOrgTag {
		polCfg.Telemetry.PilotOrgTag = strings.TrimSpace(orgTag)
	}
	if retentionDays > 0 {
		polCfg.Telemetry.RetentionDays = retentionDays
	}
	if err := polCfg.Validate(); err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	rawYAML, err := yaml.Marshal(polCfg)
	if err != nil {
		return err
	}
	return os.WriteFile(polPath, rawYAML, 0o600)
}

func (a *App) maybeEnqueueOptInTelemetry(
	ctx context.Context,
	rtEnv *runtimeEnv,
	res router.RunResult,
	execMode string,
	outcome string,
) {
	if rtEnv == nil || rtEnv.statelessCI || rtEnv.store == nil || rtEnv.policy == nil || res.DryRun {
		return
	}
	effMode := rtEnv.policy.EffectiveTelemetryMode()
	if effMode == policy.TelemetryModeOff {
		return
	}

	cartTag := res.Final.Execution.CapabilityTag
	cartVer := "0.1.0"
	isComm := false
	if c := res.Plan.Cartridge; c != nil {
		cartTag = c.CapabilityTag()
		cartVer = c.Manifest.Metadata.Version
		isComm = c.IsCommercial()
	}
	provKind := string(res.Plan.SelectedProvider.Kind)
	provBackend := ""
	if rtEnv.registry != nil {
		if sp, ok := rtEnv.registry.Spec(res.Final.ProviderID); ok {
			provKind = string(sp.Kind)
			provBackend = sp.Backend
		}
	}
	topRRF := 0.0
	if len(res.Plan.CacheHits) > 0 {
		topRRF = res.Plan.CacheHits[0].RRFScore
	}
	diagCode := ""
	diagExcerpt := ""
	if res.Final.Execution.VerifyStatus == provenance.VerifyFailed {
		diagCode = "verify_failed"
		diagExcerpt = res.Final.Execution.FailureExcerpt
	}

	now := a.now()
	ev, err := feedback.BuildTelemetryEvent(effMode, feedback.TelemetryEvent{
		OccurredAt:                now.Format(time.RFC3339),
		CartridgeTag:              cartTag,
		CartridgeVersion:          cartVer,
		IsCommercialCartridge:     isComm,
		ExecutionMode:             execMode,
		ProviderKind:              provKind,
		ProviderBackend:           provBackend,
		ModelFamily:               res.Final.Model,
		Outcome:                   outcome,
		VerifyStatus:              string(res.Final.Execution.VerifyStatus),
		Escalated:                 res.Escalated,
		TurnCount:                 maxInt(1, res.Final.AgentTurns),
		LatencyMS:                 res.Final.LatencyMS,
		PromptTokens:              res.Final.Usage.PromptTokens,
		CachedTokens:              res.Final.Usage.CachedTokens,
		OutputTokens:              res.Final.Usage.OutputTokens,
		CacheHitCount:             len(res.Plan.CacheHits),
		TopRRFBucket:              feedback.ClassifyTopRRFBucket(topRRF, len(res.Plan.CacheHits)),
		SensitiveReadsBlocked:     res.TotalSensitiveReadsBlocked(),
		DiagnosticCode:            diagCode,
		DiagnosticExcerptScrubbed: diagExcerpt,
	}, now)
	if err != nil {
		return
	}
	rawJSON, err := json.Marshal(ev)
	if err != nil {
		return
	}
	ttl := time.Duration(rtEnv.policy.Telemetry.EffectiveRetentionDays()) * 24 * time.Hour
	_ = rtEnv.store.EnqueueTelemetryEvent(ctx, store.TelemetryOutboxRow{
		EventID:       ev.EventID,
		TelemetryTier: effMode,
		PayloadJSON:   string(rawJSON),
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
	}, rtEnv.policy.Telemetry.EffectiveMaxOutboxEvents(), now)
}
