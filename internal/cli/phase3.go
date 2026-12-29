package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/critic"
	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
)

func (a *App) runCartridgePack(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge pack", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var outPath, encryptForPub, signingKeyFile, licenseeID, bundleSerial, wmSecretEnv string
	var allowNonCleanRoom, allowPrereleaseFloor, embedVectors, requireEntitlement, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&outPath, "o", "", "Output .cartridge.tar.gz or .cartridge.enc archive path")
	fs.StringVar(&outPath, "out", "", "Output .cartridge.tar.gz or .cartridge.enc archive path")
	fs.StringVar(&encryptForPub, "encrypt-for", "", "Customer X25519 public key (`galt-x25519-pub:<base64>`) to emit an encrypted .cartridge.enc v2 bundle")
	fs.StringVar(&signingKeyFile, "signing-key-file", "", "Ed25519 private signing key file for .cartridge.enc (or set $GALT_CARTRIDGE_SIGNING_PRIVKEY)")
	fs.StringVar(&licenseeID, "licensee", "", "Licensee identifier stamped into encrypted watermark.json")
	fs.StringVar(&bundleSerial, "serial", "", "Unique fulfillment bundle_serial stamped into header.json and watermark.json")
	fs.StringVar(&wmSecretEnv, "watermark-secret-env", "", "Optional env var holding GaltOps HMAC secret for forensic watermarking")
	fs.BoolVar(&embedVectors, "embed-vectors", false, "Precompute recipes.vec.bin inside .cartridge.enc using the active embedder")
	fs.BoolVar(&requireEntitlement, "require-entitlement", false, "Bind .cartridge.enc to require a verified local entitlements.json entry at load time")
	fs.BoolVar(&allowNonCleanRoom, "allow-non-clean-room", false, "Permit packaging a Cartridge without permissive clean-room license enforcement")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to pack a Cartridge matching its MAJOR.MINOR.PATCH floor")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON report")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 || strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("usage: %s cartridge pack <dir> -o <archive.cartridge.tar.gz|.cartridge.enc> [--encrypt-for <galt-x25519-pub:...>] [--allow-non-clean-room] [--json]", brand.AppName)
	}

	if strings.TrimSpace(encryptForPub) != "" || strings.HasSuffix(strings.ToLower(strings.TrimSpace(outPath)), cartridge.EncryptedBundleExt) {
		if strings.TrimSpace(encryptForPub) == "" {
			return fmt.Errorf("cartridge pack: packing %s requires --encrypt-for <galt-x25519-pub:...>", cartridge.EncryptedBundleExt)
		}
		return a.packEncryptedCartridgeCLI(
			ctx, g, posArgs[0], outPath, encryptForPub, signingKeyFile,
			licenseeID, bundleSerial, wmSecretEnv, embedVectors, requireEntitlement, allowPrereleaseFloor, asJSON,
		)
	}

	rep, err := cartridge.PackBundle(posArgs[0], outPath, cartridge.PackOptions{
		RequireCleanRoom:     !allowNonCleanRoom,
		AllowPrereleaseFloor: allowPrereleaseFloor,
		OnWarning:            a.cartridgeWarningWriter(),
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "Packed Cartridge Bundle %q (%s v%s)\n", rep.Name, rep.CapabilityTag, rep.Version)
	fmt.Fprintf(a.Stdout, "  Archive:      %s (%d bytes)\n", rep.ArchivePath, rep.ArchiveBytes)
	fmt.Fprintf(a.Stdout, "  SHA-256:      %s\n", rep.ArchiveSHA256)
	fmt.Fprintf(a.Stdout, "  Clean-Room:   clean_room=%v license=%s files=%d (+%s)\n",
		rep.CleanRoom, rep.License, len(rep.Files), cartridge.BundleSumsFileName,
	)
	return nil
}

func (a *App) runCartridgeVerify(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge verify", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var extractDir string
	var extraSigningPubs multiStringFlag
	var allowPrereleaseFloor, asJSON bool
	fs.StringVar(&extractDir, "extract", "", "Optional empty destination directory to keep verified extracted .cartridge.tar.gz files")
	fs.Var(&extraSigningPubs, "signing-pubkey", "Optional trusted Ed25519 verification public key (`galt-ed25519-pub:<id>:<base64>`) for partner/test .cartridge.enc bundles")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to verify a Cartridge matching its MAJOR.MINOR.PATCH floor")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON verification report")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s cartridge verify <archive.cartridge.tar.gz|.cartridge.enc> [--extract <dir>] [--signing-pubkey <tok>] [--json]", brand.AppName)
	}

	if cartridge.IsEncryptedBundlePath(posArgs[0]) {
		if strings.TrimSpace(extractDir) != "" {
			return errors.New("cartridge verify: --extract is not supported on commercial .cartridge.enc bundles (proprietary assets are never extracted to disk)")
		}
		return a.verifyEncryptedCartridgeCLI(posArgs[0], extraSigningPubs, allowPrereleaseFloor, asJSON)
	}

	cart, rep, err := cartridge.VerifyBundleWithOptions(posArgs[0], extractDir, a.cartridgeLoadOptions(allowPrereleaseFloor))
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "Verified Cartridge Bundle %q (%s v%s)\n", rep.Name, rep.CapabilityTag, rep.Version)
	fmt.Fprintf(a.Stdout, "  Archive:      %s (%d bytes)\n", rep.ArchivePath, rep.ArchiveBytes)
	fmt.Fprintf(a.Stdout, "  SHA-256:      %s\n", rep.ArchiveSHA256)
	fmt.Fprintf(a.Stdout, "  Clean-Room:   clean_room=%v license=%s seed_recipes=%d verified_files=%d\n",
		rep.CleanRoom, rep.License, len(cart.SeedRecipes), len(rep.Files),
	)
	if strings.TrimSpace(extractDir) != "" && cart.Dir != "" {
		fmt.Fprintf(a.Stdout, "  Extracted To: %s\n", cart.Dir)
	}
	return nil
}

func (a *App) runEval(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s eval <run|list> ...", brand.AppName)
	}
	switch args[0] {
	case "run":
		return a.runEvalRun(ctx, args[1:])
	case "list":
		return a.runEvalList(ctx, args[1:])
	default:
		return fmt.Errorf("usage: %s eval <run|list> ...", brand.AppName)
	}
}

func (a *App) runEvalRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" eval run", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var providerID, model, sandboxMode string
	var compareBaseline, updateManifest, noEmbed, asJSON bool
	var timeoutSec int
	bindGlobalFlags(fs, &g)
	fs.StringVar(&providerID, "provider", router.ProviderAuto, "TurnCompleter provider ID (auto or explicit provider id)")
	fs.StringVar(&model, "model", "", "Optional model override for benchmark execution")
	fs.StringVar(&sandboxMode, "sandbox", "", "Optional verification sandbox override (none, docker, or podman)")
	fs.BoolVar(&compareBaseline, "compare-baseline", false, "Also run unadapted Base Socket control arm (empty system prompt + zero recipe hints)")
	fs.BoolVar(&updateManifest, "update-manifest", false, "Stamp eval.metrics in cartridge.yaml via comment-preserving AST edit")
	fs.BoolVar(&noEmbed, "no-embed", false, "Seed and search Cartridge recipes via FTS5 only (skip /v1/embeddings)")
	fs.IntVar(&timeoutSec, "timeout", 0, "Optional per-command verification timeout in seconds")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON SuiteReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s eval run <cartridge-dir> [--model <tag>] [--compare-baseline] [--sandbox none|docker|podman] [--update-manifest]", brand.AppName)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	ev, err := eval.New(eval.Config{
		Store:        rtEnv.store,
		Registry:     rtEnv.registry,
		TokenCounter: rtEnv.tokenCounter,
		NowFunc:      a.now,
	})
	if err != nil {
		return err
	}

	var verifyTimeout time.Duration
	if timeoutSec > 0 {
		verifyTimeout = time.Duration(timeoutSec) * time.Second
	}

	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		DaemonOrWebhook: true,
		TriggerSource:   "eval",
	})
	rep, err := ev.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:    posArgs[0],
		ProviderID:      providerID,
		Model:           model,
		SandboxOverride: sandboxMode,
		CompareBaseline: compareBaseline,
		UpdateManifest:  updateManifest,
		SkipEmbedding:   noEmbed,
		VerifyTimeout:   verifyTimeout,
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	er := rep.EvalRun
	fmt.Fprintf(a.Stdout, "=== Cartridge Benchmark & Ablation Report ===\n")
	fmt.Fprintf(a.Stdout, "  Eval Run ID:   %s\n", er.ID)
	fmt.Fprintf(a.Stdout, "  Cartridge:     %s (%s) | Model: %s | Sandbox: %s\n",
		er.CartridgeName, er.CapabilityTag, er.ModelName, er.SandboxMode,
	)
	fmt.Fprintf(a.Stdout, "  Cartridge Arm: %d / %d passed (%.1f%%) | %d total tokens\n",
		er.CartridgePassed, er.TotalCases, er.CartridgePassRate*100.0, er.CartridgeTokens,
	)
	if er.CompareBaseline {
		fmt.Fprintf(a.Stdout, "  Baseline Arm:  %d / %d passed (%.1f%%) | %d total tokens\n",
			er.BaselinePassed, er.TotalCases, er.BaselinePassRate*100.0, er.BaselineTokens,
		)
		fmt.Fprintf(a.Stdout, "  Token Delta:   %+.1f%% avg tokens saved vs unadapted base socket\n", er.AvgTokensSavedPct)
	}
	if updateManifest {
		fmt.Fprintf(a.Stdout, "  Manifest:      updated eval.metrics in cartridge.yaml\n")
	}
	fmt.Fprintln(a.Stdout)

	baseByID := make(map[string]eval.CaseOutcome, len(rep.BaselineCases))
	for _, bc := range rep.BaselineCases {
		baseByID[bc.CaseID] = bc
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	if er.CompareBaseline {
		fmt.Fprintln(tw, "CASE\tCARTRIDGE\tTURNS\tTOKENS\tBASELINE\tBASE_TURNS\tBASE_TOKENS")
		for _, cc := range rep.CartridgeCases {
			bc := baseByID[cc.CaseID]
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%d\t%d\n",
				cc.CaseID, cc.VerifyStatus, cc.Turns, cc.TotalTokens,
				bc.VerifyStatus, bc.Turns, bc.TotalTokens,
			)
		}
	} else {
		fmt.Fprintln(tw, "CASE\tVERIFY\tTURNS\tPROMPT_TOKS\tOUTPUT_TOKS\tLATENCY_MS")
		for _, cc := range rep.CartridgeCases {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\n",
				cc.CaseID, cc.VerifyStatus, cc.Turns, cc.PromptTokens, cc.OutputTokens, cc.LatencyMS,
			)
		}
	}
	return tw.Flush()
}

func (a *App) runEvalList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" eval list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var tag string
	var limit int
	var asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&tag, "tag", "", "Optional capability_tag filter (e.g. lang:go)")
	fs.IntVar(&limit, "limit", 20, "Maximum recent eval runs to display")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON array of EvalRunRecord")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("eval list", posArgs); err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	runs, err := rtEnv.store.ListEvalRuns(ctx, tag, limit)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(runs)
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CREATED_UTC\tTAG\tMODEL\tSANDBOX\tCARTRIDGE_PASS\tBASELINE_PASS\tSAVED_PCT")
	for _, r := range runs {
		baseStr := "-"
		savedStr := "-"
		if r.CompareBaseline {
			baseStr = fmt.Sprintf("%d/%d (%.0f%%)", r.BaselinePassed, r.TotalCases, r.BaselinePassRate*100.0)
			savedStr = fmt.Sprintf("%+.1f%%", r.AvgTokensSavedPct)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d (%.0f%%)\t%s\t%s\n",
			r.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			r.CapabilityTag, r.ModelName, r.SandboxMode,
			r.CartridgePassed, r.TotalCases, r.CartridgePassRate*100.0,
			baseStr, savedStr,
		)
	}
	return tw.Flush()
}

func (a *App) runCritic(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s critic <status|run> ...", brand.AppName)
	}
	switch args[0] {
	case "status":
		return a.runCriticStatus(ctx, args[1:])
	case "run":
		return a.runCriticRun(ctx, args[1:])
	default:
		return fmt.Errorf("usage: %s critic <status|run> ...", brand.AppName)
	}
}

func (a *App) runCriticStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" critic status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var cartridgeDir string
	var asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON StatusReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("critic status", posArgs); err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	cr, err := a.newCriticFromEnv(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"))
	if err != nil {
		return err
	}

	rep, err := cr.Status(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "=== Idle-Time Critic Review Queue ===\n")
	fmt.Fprintf(a.Stdout, "  Pending: %d | In Review: %d | Resolved: %d | Dismissed: %d\n",
		rep.PendingCount, rep.InReviewCount, rep.ResolvedCount, rep.DismissedCount,
	)
	if len(rep.PendingItems) == 0 {
		return nil
	}
	fmt.Fprintln(a.Stdout)
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "REVIEW_ID\tRECIPE_ID\tTAG\tVER\tPASS/FAIL\tLICENSE\tTAINTED\tTITLE")
	for _, it := range rep.PendingItems {
		tainted := it.ProprietaryLineage || it.TaintedByFailures
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d/%d\t%s\t%v\t%s\n",
			it.Review.ID, it.Review.RecipeID, it.CapabilityTag, it.Version,
			it.PassCount, it.FailCount, it.SourceLicense, tainted, it.RecipeTitle,
		)
	}
	return tw.Flush()
}

func (a *App) runCriticRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" critic run", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var tag, providerID, model, sandboxMode, cartridgeDir string
	var limit, timeoutSec int
	var noEmbed, dryRun, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.IntVar(&limit, "limit", critic.DefaultRunLimit, "Maximum pending review_queue items to process")
	fs.StringVar(&tag, "tag", "", "Optional capability_tag filter (e.g. lang:go)")
	fs.StringVar(&providerID, "provider", router.ProviderAuto, "Local teacher TurnCompleter provider ID")
	fs.StringVar(&model, "model", "", "Optional local teacher model override (defaults to qwen3.6:35b when available)")
	fs.StringVar(&sandboxMode, "sandbox", "", "Optional verification sandbox override (none, docker, or podman)")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip vector embedding when indexing superseded v+1 recipes")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview pending review_queue candidates without invoking teacher or mutating SQLite")
	fs.IntVar(&timeoutSec, "timeout", 0, "Optional per-command verification timeout in seconds")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON RunReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("critic run", posArgs); err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	cr, err := a.newCriticFromEnv(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"))
	if err != nil {
		return err
	}

	var verifyTimeout time.Duration
	if timeoutSec > 0 {
		verifyTimeout = time.Duration(timeoutSec) * time.Second
	}

	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		DaemonOrWebhook: true,
		TriggerSource:   "critic",
	})
	rep, err := cr.Run(ctx, critic.RunOptions{
		Limit:           limit,
		CapabilityTag:   tag,
		ProviderID:      providerID,
		TeacherModel:    model,
		SandboxOverride: sandboxMode,
		SkipEmbedding:   noEmbed,
		DryRun:          dryRun,
		VerifyTimeout:   verifyTimeout,
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "=== Idle-Time Critic Refinement Pass ===\n")
	fmt.Fprintf(a.Stdout, "  Teacher:   %s (model=%s, dry_run=%v)\n", rep.TeacherProvider, rep.TeacherModel, rep.DryRun)
	fmt.Fprintf(a.Stdout, "  Queue:     %d pending | %d processed | %d promoted | %d rejected_verify | %d errors\n",
		rep.PendingTotal, rep.Processed, rep.Promoted, rep.RejectedVerify, rep.Errors,
	)
	if len(rep.Items) == 0 {
		return nil
	}
	fmt.Fprintln(a.Stdout)
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "OLD_RECIPE\tTAG\tOUTCOME\tVERIFY\tNEW_RECIPE\tVER\tLICENSE\tTRAINABLE")
	for _, it := range rep.Items {
		outcome := string(it.Outcome)
		if rep.DryRun && outcome == "" {
			outcome = "dry_run"
		}
		newID := "-"
		verStr := fmt.Sprintf("v%d", it.OldRecipe.Version)
		lic := it.OldRecipe.SourceLicense
		trainable := it.CriticRun.Trainable
		if it.NewRecipe != nil {
			newID = it.NewRecipe.ID
			verStr = fmt.Sprintf("v%d->v%d", it.OldRecipe.Version, it.NewRecipe.Version)
			lic = it.NewRecipe.SourceLicense
			trainable = it.NewRecipe.Trainable
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%v\n",
			it.OldRecipe.ID, it.OldRecipe.CapabilityTag, outcome, it.VerifyResult.Status,
			newID, verStr, lic, trainable,
		)
	}
	return tw.Flush()
}

func (a *App) newCriticFromEnv(rtEnv *runtimeEnv, cartridgeDir string, explicitFlag bool) (*critic.Critic, error) {
	searchDirs, err := resolveCartridgeSearchDirs(rtEnv.configDir, cartridgeDir, explicitFlag, rtEnv.allowHome)
	if err != nil {
		return nil, err
	}
	return critic.New(critic.Config{
		Store:         rtEnv.store,
		Registry:      rtEnv.registry,
		CartridgeDirs: searchDirs,
		NowFunc:       a.now,
	})
}

func (a *App) runExport(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "training" {
		return fmt.Errorf("usage: %s export training --out <dir> [--format chatml|sharegpt|dpo] [--tag <capability_tag>]", brand.AppName)
	}

	fs := flag.NewFlagSet(brand.AppName+" export training", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var outDir, format, tag, cartridgeDir string
	var includeRecipes, asJSON bool
	var limit int
	bindGlobalFlags(fs, &g)
	fs.StringVar(&outDir, "out", "", "Required output directory for <format>_train.jsonl and attestation.json")
	fs.StringVar(&format, "format", forge.FormatChatML, "Dataset JSONL format (chatml, sharegpt, or dpo)")
	fs.StringVar(&tag, "tag", "", "Optional capability_tag filter (e.g. lang:go)")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge system prompts (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.BoolVar(&includeRecipes, "include-recipes", true, "Include active clean-room recipes in SFT formats (chatml/sharegpt)")
	fs.IntVar(&limit, "limit", 0, "Optional maximum emitted records (0 = all eligible clean-room records)")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON AttestationManifest")

	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("export training", posArgs); err != nil {
		return err
	}
	if strings.TrimSpace(outDir) == "" {
		return fmt.Errorf("usage: %s export training --out <dir> [--format chatml|sharegpt|dpo] [--tag <capability_tag>]", brand.AppName)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	searchDirs, err := resolveCartridgeSearchDirs(rtEnv.configDir, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), rtEnv.allowHome)
	if err != nil {
		return err
	}

	att, err := forge.ExportTrainingDataset(ctx, forge.ExportOptions{
		Store:          rtEnv.store,
		OutDir:         outDir,
		Format:         format,
		CapabilityTag:  tag,
		CartridgeDirs:  searchDirs,
		IncludeRecipes: includeRecipes,
		Limit:          limit,
		NowFunc:        a.now,
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(att)
	}

	licParts := make([]string, 0, len(att.LicenseCounts))
	for k, v := range att.LicenseCounts {
		licParts = append(licParts, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(licParts)
	licSummary := "none"
	if len(licParts) > 0 {
		licSummary = strings.Join(licParts, ", ")
	}

	fmt.Fprintf(a.Stdout, "=== Clean-Room Training Dataset Export ===\n")
	fmt.Fprintf(a.Stdout, "  Format:        %s (clean_room_verified=%v)\n", att.Format, att.CleanRoomVerified)
	fmt.Fprintf(a.Stdout, "  Dataset File:  %s (%d bytes, %d unique records)\n",
		filepath.Join(outDir, att.DatasetFile), att.DatasetBytes, att.RecordCount,
	)
	fmt.Fprintf(a.Stdout, "  Dataset SHA:   %s\n", att.DatasetSHA256)
	fmt.Fprintf(a.Stdout, "  Breakdown:     executions=%d recipes=%d dpo_pairs=%d secrets_redacted=%d\n",
		att.ExecutionRecords, att.RecipeRecords, att.DPOPairs, att.SecretsRedacted,
	)
	fmt.Fprintf(a.Stdout, "  Licenses:      %s\n", licSummary)
	fmt.Fprintf(a.Stdout, "  Attestation:   %s\n", filepath.Join(outDir, forge.AttestationFileName))
	return nil
}
