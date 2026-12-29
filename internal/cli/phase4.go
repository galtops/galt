package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/chat"
	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
)

func (a *App) runChat(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" chat", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var workDir, tag, providerID, tier, model, cartridgeDir, sandboxMode, shellMode, reviewMode, humanMode, execMode string
	var runVerify, noEmbed, noShield, forceWarmup, noWarmup, allowPrereleaseFloor bool
	var pruneBudget, maxTurns, compactionBudget, autoEscalateStreak int
	bindGlobalFlags(fs, &g)
	fs.StringVar(&workDir, "work-dir", ".", "Target workspace directory for file/MCP tools and verification")
	fs.StringVar(&tag, "tag", "", "Optional initial Cartridge capability_tag (auto-detected from work-dir when omitted)")
	fs.StringVar(&execMode, "mode", "apply", "Execution mode inside chat (apply or shadow)")
	fs.StringVar(&providerID, "provider", router.ProviderAuto, "Initial provider or tier alias (auto, auto_no_shield, local, metered, architect, or provider ID)")
	fs.StringVar(&tier, "tier", "", "Optional explicit initial routing tier (local, metered, or architect)")
	fs.StringVar(&model, "model", "", "Optional model override for TurnCompleter backends")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.BoolVar(&noShield, "no-shield", false, "Bypass metered OpenRouter quota-shield for this session (Local $0 -> Frontier CLI)")
	fs.IntVar(&autoEscalateStreak, "auto-escalate-streak", chat.DefaultAutoEscalateStreak, "Consecutive unsatisfactory non-frontier turns before auto-escalating to Frontier CLI (0 = off)")
	fs.BoolVar(&forceWarmup, "warmup", false, "Pre-load local model into VRAM & warm KV-cache prefix before showing prompt (auto-enabled on TTY)")
	fs.BoolVar(&noWarmup, "no-warmup", false, "Skip pre-loading local model into VRAM before showing the interactive prompt")
	fs.BoolVar(&runVerify, "verify", false, "Run deterministic Cartridge verification gates after each turn")
	fs.StringVar(&sandboxMode, "sandbox", "", "Optional verification sandbox override (none, docker, or podman)")
	fs.StringVar(&shellMode, "shell", agent.ShellModeOff, "Two-Tier command mode (off = Cartridge run_verification only, sandbox = air-gapped container, prompt = interactive guardrailed host, auto = autonomous guardrailed host)")
	fs.StringVar(&reviewMode, "review", router.ReviewModeOff, "Optional automatic post-turn peer review mode (off, tier-up, local[:model], metered, or architect)")
	fs.StringVar(&humanMode, "human", "", "Optional Human-in-the-Loop escalation mode (off, auto, interactive, or checkpoint; defaults to policy.yaml)")
	fs.IntVar(&pruneBudget, "prune-budget", 0, "Optional per-turn AST/diff context pruning budget in tokens (0 = off)")
	fs.IntVar(&maxTurns, "max-turns", chat.DefaultMaxAgentTurns, "Maximum tool-loop turns per user message")
	fs.IntVar(&compactionBudget, "compaction-budget", 0, "Token ceiling before automatic chat history compaction (0 = auto-detect ideal ceiling from model context window)")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip query/recipe vector embeddings and use FTS5 lexical search only")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to load Cartridges matching its MAJOR.MINOR.PATCH floor")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("chat", posArgs); err != nil {
		return err
	}
	if autoEscalateStreak < 0 {
		return fmt.Errorf("chat: --auto-escalate-streak (%d) must be >= 0", autoEscalateStreak)
	}
	if compactionBudget < 0 {
		return fmt.Errorf("chat: --compaction-budget (%d) must be >= 0", compactionBudget)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	if !flagWasPassed(fs, "shell") && rtEnv.policy != nil && strings.TrimSpace(rtEnv.policy.Shell.DefaultMode) != "" {
		shellMode = rtEnv.policy.Shell.DefaultMode
	}

	rt, err := a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), workDir, allowPrereleaseFloor, cartridge.CommercialModeChat)
	if err != nil {
		return err
	}

	sess, err := chat.New(chat.Config{
		Router:                 rt,
		Stdin:                  a.Stdin,
		Stdout:                 a.Stdout,
		Stderr:                 a.Stderr,
		ForceInteractiveTTY:    a.isInteractiveSeat(),
		WorkDir:                workDir,
		InitialTag:             tag,
		ProviderID:             providerID,
		Tier:                   tier,
		Model:                  model,
		BypassMeteredShield:    noShield,
		AutoEscalateStreak:     autoEscalateStreak,
		DisableAutoEscalate:    autoEscalateStreak == 0,
		WarmupOnStart:          !noWarmup && (forceWarmup || a.isInteractiveSeat()),
		RunVerification:        runVerify,
		SandboxOverride:        sandboxMode,
		ShellMode:              shellMode,
		ReviewMode:             reviewMode,
		HumanMode:              humanMode,
		HumanModeExplicit:      flagWasPassed(fs, "human"),
		ExecutionMode:          execMode,
		CheckpointDir:          filepath.Join(rtEnv.configDir, brand.DefaultCheckpointsSubdir),
		EscalationsDir:         filepath.Join(rtEnv.configDir, brand.DefaultEscalationsSubdir),
		PruneBudgetTokens:      pruneBudget,
		MaxAgentTurns:          maxTurns,
		CompactionBudgetTokens: compactionBudget,
		SkipEmbedding:          noEmbed,
	})
	if err != nil {
		return err
	}

	_, err = sess.Run(ctx)
	return err
}

func isInteractiveTerminal(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (a *App) runCartridgeInstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge install", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var destDir, keyFile string
	var extraSigningPubs multiStringFlag
	var force, allowNonCleanRoom, noEmbed, allowPrereleaseFloor, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&destDir, "dest", "", "Destination parent directory where Cartridge will be installed (default: ~/.config/"+brand.AppName+"/cartridges)")
	fs.StringVar(&keyFile, "key-file", "", "Optional customer X25519 private key file override for .cartridge.enc verification")
	fs.Var(&extraSigningPubs, "signing-pubkey", "Optional trusted Ed25519 verification public key (`galt-ed25519-pub:<id>:<base64>`) for partner/test .cartridge.enc bundles")
	fs.BoolVar(&force, "force", false, "Atomically replace an existing Cartridge at destination")
	fs.BoolVar(&allowNonCleanRoom, "allow-non-clean-room", false, "Permit installing a .cartridge.tar.gz bundle without permissive clean-room license enforcement")
	fs.BoolVar(&noEmbed, "no-embed", false, "Seed FTS5 lexical index only without calling /v1/embeddings")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to install a Cartridge matching its MAJOR.MINOR.PATCH floor")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON InstallReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s cartridge install <archive.cartridge.tar.gz> [--dest ~/.config/%s/cartridges] [--force] [--no-embed] [--json]", brand.AppName, brand.AppName)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	if strings.TrimSpace(destDir) == "" {
		destDir = filepath.Join(rtEnv.configDir, brand.DefaultCartridgesSubdir)
	}

	var emb providers.Embedder
	if !noEmbed {
		if candidate, ok := rtEnv.registry.DefaultEmbedder(); ok {
			emb = candidate
		}
	}

	extraPubs, err := parseExtraSigningPubKeyTokens(extraSigningPubs)
	if err != nil {
		return err
	}

	installedCart, rep, err := cartridge.InstallBundle(ctx, posArgs[0], destDir, cartridge.InstallOptions{
		Force:                  force,
		RequireCleanRoom:       !allowNonCleanRoom,
		Store:                  rtEnv.store,
		Embedder:               emb,
		SkipEmbedding:          noEmbed,
		AllowPrereleaseFloor:   allowPrereleaseFloor,
		ConfigDir:              rtEnv.configDir,
		CustomerKeyFile:        keyFile,
		ExtraSigningPublicKeys: extraPubs,
		OnWarning:              a.cartridgeWarningWriter(),
	})
	if err != nil {
		return err
	}

	regTarget := installedCart.Dir
	if installedCart.IsEncrypted() {
		regTarget = installedCart.EncryptedBundlePath
	}
	if err := registerCartridgeDir(rtEnv.configDir, regTarget); err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	action := "Installed"
	if rep.ReplacedExisting {
		action = "Upgraded"
	}
	fmt.Fprintf(a.Stdout, "%s Cartridge Bundle %q (%s v%s)\n",
		action, rep.Bundle.Name, rep.Bundle.CapabilityTag, rep.Bundle.Version,
	)
	fmt.Fprintf(a.Stdout, "  Installed To: %s\n", rep.InstalledDir)
	fmt.Fprintf(a.Stdout, "  Archive SHA:  %s (%d bytes)\n", rep.Bundle.ArchiveSHA256, rep.Bundle.ArchiveBytes)
	fmt.Fprintf(a.Stdout, "  Clean-Room:   clean_room=%v license=%s files=%d\n",
		rep.Bundle.CleanRoom, rep.Bundle.License, len(rep.Bundle.Files),
	)
	if installedCart.IsCommercial() {
		fmt.Fprintf(a.Stdout, "  In-RAM Seeds: %d decrypted in memory (0 written to store.db)\n", len(installedCart.SeedRecipes))
	} else {
		fmt.Fprintf(a.Stdout, "  Seed Recipes: %d upserted (%d vector-embedded) into hybrid cache\n",
			rep.SeededRecipes, rep.EmbeddedRecipes,
		)
	}
	return nil
}

func (a *App) runCartridgeSockets(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge sockets", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var socketsFile string
	var asJSON bool
	fs.StringVar(&socketsFile, "sockets-file", "", "Optional path to sockets.yaml (defaults to configs/sockets.yaml or built-in Apache-2.0 registry)")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON SocketsConfig")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("cartridge sockets", posArgs); err != nil {
		return err
	}

	sc, err := loadSocketsRegistry(socketsFile)
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(sc)
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SOCKET_ID\tHF_REPO\tLOCAL_TAG\tLICENSE\tLORA(r/alpha)\tMAX_SEQ")
	for _, s := range sc.Sockets {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\t%d\n",
			s.ID, s.HFRepo, s.LocalModelTag, s.License,
			s.DefaultLoRARank, s.DefaultLoRAAlpha, s.DefaultMaxSeqLen,
		)
	}
	return tw.Flush()
}

func (a *App) runCartridgeTrain(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge train", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var socketsFile, adapterName, runtimeName, forgeImage, offlineWeights string
	var evalProv, evalModel, evalSandbox string
	var minRecords, epochs, loraRank, loraAlpha, maxSeqLen int
	var promote, dryRun, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&socketsFile, "sockets-file", "", "Optional path to sockets.yaml (defaults to configs/sockets.yaml or built-in Apache-2.0 registry)")
	fs.StringVar(&adapterName, "adapter-name", "", "Optional output GGUF adapter filename (defaults to <cartridge-name>-lora.gguf)")
	fs.StringVar(&runtimeName, "runtime", forge.DefaultForgeRuntime, "OCI GPU container runtime (docker or podman)")
	fs.StringVar(&forgeImage, "image", forge.DefaultForgeImage, "Allowlisted QLoRA trainer container image")
	fs.StringVar(&offlineWeights, "offline-weights", "", "Optional local HuggingFace base model directory (enables --network=none air-gapped training)")
	fs.IntVar(&minRecords, "min-records", forge.DefaultMinTrainingRecords, "Minimum clean-room training records required to start training")
	fs.IntVar(&epochs, "epochs", forge.DefaultForgeEpochs, "Number of QLoRA training epochs")
	fs.IntVar(&loraRank, "rank", 0, "Optional LoRA rank r override (0 = base socket default)")
	fs.IntVar(&loraAlpha, "alpha", 0, "Optional LoRA alpha override (0 = base socket default)")
	fs.IntVar(&maxSeqLen, "max-seq-len", 0, "Optional maximum sequence length override (0 = base socket default)")
	fs.BoolVar(&promote, "promote", false, "Run A/B/C benchmark promotion gate and atomically promote cartridge.yaml on zero-regression pass")
	fs.StringVar(&evalProv, "eval-provider", router.ProviderAuto, "TurnCompleter provider ID for --promote benchmark evaluation")
	fs.StringVar(&evalModel, "eval-model", "", "Optional model override for --promote benchmark evaluation")
	fs.StringVar(&evalSandbox, "eval-sandbox", "", "Optional verification sandbox override (none, docker, or podman) for --promote")
	fs.BoolVar(&dryRun, "dry-run", false, "Validate clean-room eligibility, export attested dataset, and preview OCI GPU container command without training")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON TrainReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s cartridge train <cartridge-dir> [--promote] [--dry-run] [--offline-weights <dir>] [--json]", brand.AppName)
	}

	sc, err := loadSocketsRegistry(socketsFile)
	if err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	var ev *eval.Evaluator
	if promote && !dryRun {
		ev, err = eval.New(eval.Config{
			Store:        rtEnv.store,
			Registry:     rtEnv.registry,
			TokenCounter: rtEnv.tokenCounter,
			NowFunc:      a.now,
		})
		if err != nil {
			return err
		}
	}

	rep, trainErr := forge.TrainCartridgeAdapter(ctx, forge.TrainOptions{
		Store:               rtEnv.store,
		Evaluator:           ev,
		Sockets:             sc,
		CartridgeDir:        posArgs[0],
		AdapterName:         adapterName,
		Runtime:             runtimeName,
		ForgeImage:          forgeImage,
		OfflineBaseModelDir: offlineWeights,
		MinRecords:          minRecords,
		Epochs:              epochs,
		LoRARank:            loraRank,
		LoRAAlpha:           loraAlpha,
		MaxSeqLen:           maxSeqLen,
		Promote:             promote,
		EvalProviderID:      evalProv,
		EvalModel:           evalModel,
		EvalSandbox:         evalSandbox,
		DryRun:              dryRun,
		NowFunc:             a.now,
	})
	if trainErr != nil {
		if errors.Is(trainErr, forge.ErrPromotionRejected) {
			if asJSON {
				enc := json.NewEncoder(a.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(rep)
			} else {
				a.printForgeTrainReport(rep)
			}
		}
		return trainErr
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	a.printForgeTrainReport(rep)
	return nil
}

func (a *App) printForgeTrainReport(rep forge.TrainReport) {
	fmt.Fprintf(a.Stdout, "=== Clean-Room QLoRA Training Report ===\n")
	fmt.Fprintf(a.Stdout, "  Cartridge:     %s (%s)\n", rep.CartridgeName, rep.CapabilityTag)
	fmt.Fprintf(a.Stdout, "  Base Socket:   %s (%s)\n", rep.BaseSocket, rep.HFRepo)
	fmt.Fprintf(a.Stdout, "  Dataset:       %d clean-room record(s) (sha256=%s)\n",
		rep.Attestation.RecordCount, rep.Attestation.DatasetSHA256,
	)
	fmt.Fprintf(a.Stdout, "  OCI Runtime:   %s (%s, dry_run=%v)\n",
		rep.ContainerRuntime, rep.ForgeImage, rep.DryRun,
	)
	fmt.Fprintf(a.Stdout, "  Adapter Path:  %s\n", rep.AdapterAbsPath)
	if rep.AdapterSHA256 != "" {
		fmt.Fprintf(a.Stdout, "  Adapter GGUF:  v%d (%d tensors, %d kv, %d bytes, sha256=%s)\n",
			rep.AdapterGGUFHeader.Version,
			rep.AdapterGGUFHeader.TensorCount,
			rep.AdapterGGUFHeader.MetadataKVCount,
			rep.AdapterGGUFHeader.FileSizeBytes,
			rep.AdapterSHA256,
		)
	}
	if rep.DryRun && len(rep.ContainerArgs) > 0 {
		fmt.Fprintf(a.Stdout, "  Container Cmd: %s %s\n", rep.ContainerRuntime, strings.Join(rep.ContainerArgs, " "))
	}
	fmt.Fprintf(a.Stdout, "  Promoted:      %v", rep.Promoted)
	if rep.PromotionNotes != "" {
		fmt.Fprintf(a.Stdout, " (%s)", rep.PromotionNotes)
	}
	fmt.Fprintln(a.Stdout)
}

func loadSocketsRegistry(explicitPath string) (*forge.SocketsConfig, error) {
	if trimmed := strings.TrimSpace(explicitPath); trimmed != "" {
		return forge.LoadSocketsFile(trimmed)
	}
	if _, err := os.Stat("configs/sockets.yaml"); err == nil {
		return forge.LoadSocketsFile("configs/sockets.yaml")
	}
	return forge.DefaultSocketsConfig(), nil
}
