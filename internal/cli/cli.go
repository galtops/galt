// Package cli implements Galt's command-line interface using only the Go
// standard library (flag + text/tabwriter + net/http) alongside Galt's
// zero-CGO internal packages so the binary remains compact, fast to compile
// with CGO_ENABLED=0, and directly testable in-process.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/batcher"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/facts"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/tokenizer"
)

const (
	registeredCartridgesFile = "cartridges.list"
	vocabCacheSubdir         = "vocab-cache"
)

// App encapsulates CLI I/O streams and injectable clock for deterministic testing.
type App struct {
	Stdin               io.Reader
	Stdout              io.Writer
	Stderr              io.Writer
	NowFunc             func() time.Time
	ForceInteractiveTTY bool // Test-only hook simulating an interactive char-device TTY seat
}

func (a *App) isInteractiveSeat() bool {
	if a == nil {
		return false
	}
	if a.ForceInteractiveTTY {
		return true
	}
	return isInteractiveTerminal(a.Stdin) && (isInteractiveTerminal(a.Stdout) || isInteractiveTerminal(a.Stderr))
}

// NewApp returns an App wired to standard OS streams and UTC wall clock.
func NewApp() *App {
	return &App{
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
		NowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// Run dispatches top-level subcommands.
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		a.printRootUsage()
		return errors.New("subcommand required")
	}

	var err error
	switch args[0] {
	case "-h", "--help", "help":
		a.printRootUsage()
		return nil
	case "--version", "-V", "-version":
		// 100% filesystem-free (zero config/DB access); -v is intentionally reserved for verbose logging.
		fmt.Fprintln(a.Stdout, brand.ResolveBuildInfo().OneLine())
		return nil
	case "version":
		err = a.runVersion(ctx, args[1:])
	case "doctor":
		err = a.runDoctor(ctx, args[1:])
	case "feedback":
		err = a.runFeedback(ctx, args[1:])
	case "telemetry":
		err = a.runTelemetry(ctx, args[1:])
	case "init":
		err = a.runInit(ctx, args[1:])
	case "auth":
		err = a.runAuth(args[1:])
	case "providers":
		err = a.runProviders(ctx, args[1:])
	case "cartridge":
		err = a.runCartridge(ctx, args[1:])
	case "cache":
		err = a.runCache(ctx, args[1:])
	case "db":
		err = a.runDB(ctx, args[1:])
	case "run":
		err = a.runTask(ctx, args[1:])
	case "escalations", "escalation":
		err = a.runEscalations(args[1:])
	case "resume":
		err = a.runResume(ctx, args[1:])
	case "undo", "rollback":
		err = a.runUndo(args[1:])
	case "tokenize":
		err = a.runTokenize(ctx, args[1:])
	case "prune":
		err = a.runPrune(ctx, args[1:])
	case "batch":
		err = a.runBatch(ctx, args[1:])
	case "mcp":
		err = a.runMCP(ctx, args[1:])
	case "eval":
		err = a.runEval(ctx, args[1:])
	case "critic":
		err = a.runCritic(ctx, args[1:])
	case "export":
		err = a.runExport(ctx, args[1:])
	case "chat":
		err = a.runChat(ctx, args[1:])
	case "diagram", "diagrams":
		err = a.runDiagram(ctx, args[1:])
	case "image", "images":
		err = a.runImage(ctx, args[1:])
	default:
		a.printRootUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func (a *App) printRootUsage() {
	fmt.Fprintf(a.Stderr, `%s — local-first ops operator harness & clean-room recipe cache

Usage:
  %s [--version | -V]
  %s version [--short | --json] [--config-dir <dir>]
  %s doctor [--json] [--offline] [--config-dir <dir>]
  %s init [--config-dir <dir>] [--providers <file>] [--commercial] [--cartridges-dir <dir>] [--no-seed]
  %s auth <status | set <provider|ENV_VAR> (<key>|--stdin) | unset <provider|ENV_VAR>>
  %s providers <list|capabilities [--json]|detect-context> [--config-dir <dir>] [--env-file <file>]
  %s cartridge init <dir> --tag <domain:name> [--name <name>] [--with-mcp] [--force]
  %s cartridge keygen [-o ~/.config/%s/cartridge.key] [--signing --key-id <id> -o <priv.key>] [--json]
  %s cartridge sync [--from-file <bundle.galt-sync.tar.gz>] [--registry-url <url>] [--allow-downgrade] [--no-prune] [--json]
  %s cartridge load <path|bundle.cartridge.enc> [--config-dir <dir>] [--env-file <file>] [--no-embed]
  %s cartridge list [--cartridges-dir <dir>] [--config-dir <dir>]
  %s cartridge pack <dir> -o <out.cartridge.tar.gz|.cartridge.enc> [--encrypt-for <galt-x25519-pub:...>] [--allow-non-clean-room]
  %s cartridge verify <archive.cartridge.tar.gz|.cartridge.enc> [--extract <dir>] [--signing-pubkey <tok>] [--json]
  %s cartridge install <archive.cartridge.tar.gz|.cartridge.enc> [--dest ~/.config/%s/cartridges] [--force] [--no-embed]
  %s cartridge <sockets|train> ... [--promote] [--dry-run]
  %s cache search "<query>" [--tag <capability_tag>] [--limit <n>] [--include-flagged] [--no-embed]
  %s db <stats|executions|recipes|show|query|exec|backup|clone|use|current|list|restore> [--db <file>] [--config-dir <dir>] [--json]
  %s tokenize --model <tag> [--file <path> | "<text>"] [--verify-oracle] [--config-dir <dir>]
  %s prune --work-dir <dir> [--prompt "<task>"] [--budget 8192] [--json] [--config-dir <dir>]
  %s run --tag <capability_tag> (--prompt "<task>" | --prompt-file <file> | --event-file <alert.json>) [--ci] [--output text|json|sarif|junit] [--report-out <file>] [--diff-out <file.patch>] [--facts <infra.json>] [--emit-facts <infra.json>] [--constraints <budget.yaml>] [--shell off|readonly|sandbox|prompt|auto] [--mode shadow|apply] [--auto-approve-verified] [--verify --work-dir <dir>]
  %s escalations [list|show <id>|dismiss <id>] [--all] [--json]
  %s resume <checkpoint_id> [--reply "<decision>" | --option <n> | --use-recommended | --escalate]
  %s undo [--work-dir <dir>] [--id <checkpoint_id>] [--list] [--force]   # filesystem-only checkpoint rollback
  %s batch --goal "<task>" --work-dir <dir> [--ci] [--output text|json|sarif|junit] [--report-out <file>] [--facts <infra.json>] [--constraints <budget.yaml>] [--concurrency <n>] [--verify] [--dry-run]
  %s chat [--work-dir <dir>] [--tag <domain:name>] [--mode apply|shadow] [--provider auto|auto_no_shield|local|metered|architect|<id>] [--no-shield] [--shell off|readonly|sandbox|prompt|auto] [--review off|tier-up|local|metered] [--human off|auto|interactive|checkpoint] [--no-warmup] [--verify]
  %s feedback <submit [--last | --exec <id>] [--note "..."] [--out <report.json>] [--dry-run] | send <report.json>>
  %s telemetry <status|enable|disable|preview|flush|purge|rotate-id> [--json]
  %s diagram render (--file <in> | --source "<dsl>") -o <out.svg|.png> [--engine auto|mermaid|d2|graphviz|svg] [--format svg|png|both] [--theme light|dark|neutral]
  %s image generate --prompt "<text>" -o <out.png> [--provider <id>] [--model <tag>] [--size 1024x1024]
  %s mcp serve [--transport stdio|http] [--listen 127.0.0.1:9091] [--config-dir <dir>]
  %s eval <run|list> ... [--compare-baseline] [--sandbox none|docker|podman] [--update-manifest]
  %s critic <status|run> [--limit 5] [--model <tag>] [--sandbox none|docker|podman]
  %s export training --out <dir> [--format chatml|sharegpt|dpo] [--tag <capability_tag>]

Base Cartridges (24 Apache-2.0):
  Discovery & FinOps: discover:infra, discover:network, finops:budget
  Multi-Cloud & IaC:  iac:opentofu, cloud:aws, cloud:gcp, cloud:azure, cloud:cloudflare, cloud:digitalocean
  Ops, K8s & Sec:     ops:containers, ops:linux, config:ansible, k8s:tanka, k8s:helm-kustomize, sec:vault, ops:mise
  Obs, Triage, DB/CI: obs:stack, triage:alerts, db:postgres, cicd:pipelines, arch:diagrams (+ lang:go, lang:python, lang:rust)
`,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName,
	)
}

type globalOpts struct {
	configDir string
	envFile   string
	dbPath    string
}

func bindGlobalFlags(fs *flag.FlagSet, g *globalOpts) {
	fs.StringVar(&g.configDir, "config-dir", "", "Override config directory (default: $"+brand.HomeEnvVar+" or ~/.config/"+brand.AppName+")")
	fs.StringVar(&g.envFile, "env-file", "", "Optional .env override for API keys (default: ~/.config/"+brand.AppName+"/.env, plus optional ./.env)")
	fs.StringVar(&g.dbPath, "db-path", "", "Override SQLite store.db path for local experiments (or set $"+brand.DBPathEnvVar+" / `"+brand.AppName+" db use`)")
}

func loadRuntimeDotEnv(cfgDir string, explicitEnvFile string, allowHomeKeyFiles bool) (map[string]string, error) {
	merged := make(map[string]string)
	if allowHomeKeyFiles {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			keyFile := filepath.Join(home, ".openRouterApi")
			if orEnv, err := providers.LoadDotEnv(keyFile); err == nil {
				if len(orEnv) > 0 {
					for k, v := range orEnv {
						merged[k] = v
					}
				} else if rawBytes, rErr := os.ReadFile(keyFile); rErr == nil {
					if bare := strings.TrimSpace(string(rawBytes)); bare != "" && !strings.HasPrefix(bare, "#") && !strings.ContainsAny(bare, " \t\r\n=") {
						merged["OPENROUTER_API_KEY"] = bare
					}
				}
			}
		}

		// Lowest-precedence install-root fallback when ~/.local/bin/galt is
		// symlinked to <repo>/bin/galt before `galt init` populates ~/.config/galt/.env.
		for _, candidate := range executableDotEnvCandidates() {
			if exeEnv, err := providers.LoadDotEnv(candidate); err == nil {
				for k, v := range exeEnv {
					merged[k] = v
				}
			}
		}
	}

	// Canonical default user secrets location: ~/.config/galt/.env (0600).
	if trimmedCfg := strings.TrimSpace(cfgDir); trimmedCfg != "" {
		cfgEnvPath := filepath.Join(trimmedCfg, brand.DefaultEnvFileName)
		cfgEnv, err := providers.LoadDotEnv(cfgEnvPath)
		if err != nil {
			return nil, err
		}
		for k, v := range cfgEnv {
			merged[k] = v
		}
	}

	// Optional project-local ./.env (when --env-file is omitted) or explicit --env-file override.
	localOrExplicit := strings.TrimSpace(explicitEnvFile)
	if localOrExplicit == "" {
		localOrExplicit = ".env"
	}
	dotEnv, err := providers.LoadDotEnv(localOrExplicit)
	if err != nil {
		return nil, err
	}
	for k, v := range dotEnv {
		merged[k] = v
	}
	return merged, nil
}

func executableDotEnvCandidates() []string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return nil
	}
	realExe := exe
	if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && strings.TrimSpace(resolved) != "" {
		realExe = resolved
	}
	exeDir := filepath.Dir(realExe)
	parentDir := filepath.Dir(exeDir)
	if parentDir == exeDir {
		return []string{filepath.Join(exeDir, ".env")}
	}
	// Load parent (<repo>/.env) before bin (<repo>/bin/.env) if both exist.
	return []string{
		filepath.Join(parentDir, ".env"),
		filepath.Join(exeDir, ".env"),
	}
}

func executableCartridgesFallbackDir() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	realExe := exe
	if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil && strings.TrimSpace(resolved) != "" {
		realExe = resolved
	}
	candidate := filepath.Join(filepath.Dir(filepath.Dir(realExe)), "cartridges")
	if fi, err := os.Stat(candidate); err == nil && fi.IsDir() {
		return candidate
	}
	return ""
}

func isRecognizedGaltEnvKey(rawKey string) bool {
	k := strings.ToUpper(strings.TrimSpace(rawKey))
	if k == "" {
		return false
	}
	if k == "GOOGLE_API_KEY" || k == "OPEN_ROUTER_API_KEY" {
		return true
	}
	for _, prefix := range []string{
		"GALTFORGE_",
		"INSIGHTFORGE_",
		"OPENROUTER_",
		"OPENAI_",
		"CHATGPT_",
		"ANTHROPIC_",
		"CLAUDE_",
		"GEMINI_",
		"CURSOR_",
		"XAI_",
		"GROK_",
		"DEEPSEEK_",
		"VLLM_",
		strings.ToUpper(brand.AppName) + "_",
	} {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func persistConfigDotEnv(cfgDir string, dotEnv map[string]string, force bool) error {
	if strings.TrimSpace(cfgDir) == "" {
		return nil
	}
	destEnv := filepath.Join(cfgDir, brand.DefaultEnvFileName)
	if !force {
		if _, err := os.Stat(destEnv); err == nil {
			return nil
		}
	}
	keys := make([]string, 0, len(dotEnv))
	for k, v := range dotEnv {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" && isRecognizedGaltEnvKey(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var buf strings.Builder
	buf.WriteString("# Default Galt provider API keys (permissions: 0600)\n")
	buf.WriteString("# Loaded automatically from ~/.config/" + brand.AppName + "/.env across all working directories.\n")
	if len(keys) == 0 {
		buf.WriteString("#\n# GALTFORGE_BASE_URL=\"\"\n# GALTFORGE_API_KEY=\"\"\n# OPENROUTER_API_KEY=\"\"\n")
	} else {
		for _, k := range keys {
			fmt.Fprintf(&buf, "%s=%q\n", k, dotEnv[k])
		}
	}
	return os.WriteFile(destEnv, []byte(buf.String()), 0o600)
}

func resolveCartridgeSearchDirs(cfgDir string, cartridgeDirFlag string, explicitFlag bool, allowHome bool) ([]string, error) {
	var searchDirs []string
	trimmedFlag := strings.TrimSpace(cartridgeDirFlag)

	if explicitFlag {
		if trimmedFlag != "" {
			searchDirs = append(searchDirs, trimmedFlag)
		}
	} else {
		// Default discovery order when --cartridges-dir is omitted:
		//   1. Project-local ./cartridges (if present in cwd)
		//   2. Default user directory ~/.config/galt/cartridges
		//   3. Paths registered via `galt cartridge load` (~/.config/galt/cartridges.list)
		//   4. Install-root <repo>/cartridges fallback (when not using an isolated --config-dir)
		searchDirs = append(searchDirs, "./cartridges")
	}

	if strings.TrimSpace(cfgDir) != "" {
		searchDirs = append(searchDirs, filepath.Join(cfgDir, brand.DefaultCartridgesSubdir))
		regDirs, err := loadRegisteredCartridgeDirs(cfgDir)
		if err != nil {
			return nil, err
		}
		searchDirs = append(searchDirs, regDirs...)
	}

	if allowHome && !explicitFlag {
		if fallbackCarts := executableCartridgesFallbackDir(); fallbackCarts != "" {
			searchDirs = append(searchDirs, fallbackCarts)
		}
	}
	return searchDirs, nil
}

func flagWasPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func resolveConfigDir(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return filepath.Abs(trimmed)
	}
	return brand.DefaultConfigDir()
}

// runInit creates the config directory, generates or copies providers.yaml,
// initializes the zero-CGO SQLite hybrid store, and syncs provider rows.
func (a *App) runInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" init", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var providersSrc, cartridgeDir string
	var forceOverwrite, commercialInit, noSeed bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&providersSrc, "providers", "", "Optional source providers.yaml to copy into config-dir")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Optional Cartridge directory to auto-seed starter recipes from on init")
	fs.BoolVar(&forceOverwrite, "force-providers", false, "Overwrite existing providers.yaml in config-dir")
	fs.BoolVar(&commercialInit, "commercial", false, "Initialize policy.yaml with commercial_mode: true (3-tier policy: Tier-1 Local/OSS, opt-in Tier-2 1-seat CLI [ESCALATE], Tier-3 BYOK APIs)")
	fs.BoolVar(&noSeed, "no-seed", false, "Skip auto-seeding clean-room starter recipes from discovered Cartridges")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("init", posArgs); err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return fmt.Errorf("create config dir %q: %w", cfgDir, err)
	}
	userCartsDir := filepath.Join(cfgDir, brand.DefaultCartridgesSubdir)
	if err := os.MkdirAll(userCartsDir, 0o755); err != nil {
		return fmt.Errorf("create cartridges dir %q: %w", userCartsDir, err)
	}

	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	dotEnv, err := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if err != nil {
		return err
	}
	if err := persistConfigDotEnv(cfgDir, dotEnv, forceOverwrite); err != nil {
		return fmt.Errorf("write %q: %w", filepath.Join(cfgDir, ".env"), err)
	}

	destProviders := filepath.Join(cfgDir, brand.DefaultProvidersFileName)
	if _, statErr := os.Stat(destProviders); errors.Is(statErr, os.ErrNotExist) || forceOverwrite || (commercialInit && strings.TrimSpace(providersSrc) == "") {
		rawYAML, err := buildInitialProvidersYAML(providersSrc, dotEnv, commercialInit)
		if err != nil {
			return err
		}
		if err := os.WriteFile(destProviders, rawYAML, 0o600); err != nil {
			return fmt.Errorf("write %q: %w", destProviders, err)
		}
	}

	destPolicy := filepath.Join(cfgDir, brand.DefaultPolicyFileName)
	if _, statErr := os.Stat(destPolicy); errors.Is(statErr, os.ErrNotExist) || commercialInit {
		polText := policy.DefaultTemplateYAML()
		if commercialInit {
			polText = strings.Replace(polText, "commercial_mode: false", "commercial_mode: true", 1)
		}
		if err := os.WriteFile(destPolicy, []byte(polText), 0o600); err != nil {
			return fmt.Errorf("write %q: %w", destPolicy, err)
		}
	}
	polCfg, err := policy.LoadOrDefault(destPolicy)
	if err != nil {
		return err
	}

	fileCfg, err := providers.LoadConfigFile(destProviders)
	if err != nil {
		return err
	}

	dbPath := filepath.Join(cfgDir, brand.DefaultDBFileName)
	st, err := store.Open(ctx, store.Config{
		Path:          dbPath,
		EmbedModel:    fileCfg.Defaults.EmbedModel,
		EmbedDim:      fileCfg.Defaults.EmbedDim,
		LicensePolicy: polCfg.Provenance,
	})
	if err != nil {
		return fmt.Errorf("initialize sqlite store: %w", err)
	}
	defer st.Close()

	if err := syncProvidersToStore(ctx, st, fileCfg); err != nil {
		return err
	}

	seededCarts := 0
	seededRecipes := 0
	if !noSeed {
		explicitCartDir := flagWasPassed(fs, "cartridges-dir")
		searchDirs, sErr := resolveCartridgeSearchDirs(cfgDir, cartridgeDir, explicitCartDir, allowHome)
		if sErr == nil {
			if carts, dErr := cartridge.DiscoverAll(searchDirs); dErr == nil && len(carts) > 0 {
				for _, c := range carts {
					if rep, cErr := cartridge.Seed(ctx, c, st, nil); cErr == nil {
						seededCarts++
						seededRecipes += rep.Upserted
						_ = registerCartridgeDir(cfgDir, c.Dir)
					}
				}
			}
		}
	}

	mode, err := st.JournalMode(ctx)
	if err != nil {
		return err
	}
	vecVer, err := st.VecVersion(ctx)
	if err != nil {
		return err
	}
	meta, err := st.Meta(ctx)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Initialized %s workspace:\n", brand.AppName)
	fmt.Fprintf(a.Stdout, "  Config dir:   %s\n", cfgDir)
	fmt.Fprintf(a.Stdout, "  Providers:    %s (%d configured, primary_local=%s)\n", destProviders, len(fileCfg.Providers), fileCfg.Defaults.PrimaryLocal)
	fmt.Fprintf(a.Stdout, "  Policy:       %s (guardrails, auto-compaction & trainable models)\n", destPolicy)
	fmt.Fprintf(a.Stdout, "  Secrets env:  %s (0600)\n", filepath.Join(cfgDir, brand.DefaultEnvFileName))
	fmt.Fprintf(a.Stdout, "  Cartridges:   %s\n", userCartsDir)
	fmt.Fprintf(a.Stdout, "  SQLite store: %s (schema=v%d, journal_mode=%s, sqlite-vec=%s)\n", dbPath, meta.SchemaVersion, mode, vecVer)
	fmt.Fprintf(a.Stdout, "  Embedding:    %s (%d dims)\n", meta.EmbedModel, meta.EmbedDim)
	if seededCarts > 0 {
		fmt.Fprintf(a.Stdout, "  Starter Cache: %d Cartridge(s) pre-seeded (%d clean-room recipes ready)\n", seededCarts, seededRecipes)
	}
	return nil
}

func (a *App) runProviders(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s providers <list|capabilities|detect-context|tune-compaction> [flags]", brand.AppName)
	}
	switch args[0] {
	case "list":
	case "capabilities", "caps":
		return a.runProvidersCapabilities(ctx, args[1:])
	case "detect-context", "tune-compaction", "tune":
		return a.runProvidersDetectContext(ctx, args[1:])
	default:
		return fmt.Errorf("usage: %s providers <list|capabilities|detect-context|tune-compaction> [flags]", brand.AppName)
	}
	fs := flag.NewFlagSet(brand.AppName+" providers list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	bindGlobalFlags(fs, &g)
	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("providers list", posArgs); err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	table, err := formatProvidersTable(ctx, rtEnv, a.now())
	if err != nil {
		return err
	}
	_, err = io.WriteString(a.Stdout, table)
	return err
}

type providerCapabilityAuditEntry struct {
	ID           string                         `json:"id"`
	Kind         provenance.ProviderKind        `json:"kind"`
	TOSClass     provenance.TOSClass            `json:"tos_class"`
	Enabled      bool                           `json:"enabled"`
	Capabilities providers.ResolvedCapabilities `json:"capabilities"`
}

type providerCapabilityAuditReport struct {
	CommercialMode       bool                           `json:"commercial_mode"`
	AllowUserCLIDelegate bool                           `json:"allow_user_cli_delegate"`
	AllowedCLIDelegates  []string                       `json:"allowed_cli_delegates,omitempty"`
	CIDetected           bool                           `json:"ci_detected"`
	CIVariable           string                         `json:"ci_variable,omitempty"`
	Providers            []providerCapabilityAuditEntry `json:"providers"`
}

func (a *App) runProvidersCapabilities(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" providers capabilities", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var asJSON bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON capability, tier, concurrency & compliance audit report")
	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("providers capabilities", posArgs); err != nil {
		return err
	}
	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	commercial := rtEnv.policy != nil && rtEnv.policy.CommercialModeEnabled()
	allowCLI := rtEnv.policy != nil && rtEnv.policy.UserCLIDelegateEnabled()
	var allowList []string
	var concCfg policy.ConcurrencyConfig
	if rtEnv.policy != nil {
		allowList = append([]string(nil), rtEnv.policy.AllowedCLIDelegates...)
		concCfg = rtEnv.policy.Concurrency
	}
	ciDetected, ciVar := providers.DetectCIEnvironment()

	specs := rtEnv.registry.Specs()
	entries := make([]providerCapabilityAuditEntry, 0, len(specs))
	for _, spec := range specs {
		var maxConc int
		switch {
		case spec.Kind == provenance.KindLocal:
			maxConc = concCfg.EffectiveLocalSingleGPU()
		case provenance.IsCLIDelegateKind(spec.Kind):
			maxConc = concCfg.EffectiveCLIConcurrency(commercial)
		default:
			maxConc = concCfg.EffectiveCloudAPI()
		}
		cliAllowed := rtEnv.registry.IsCLIDelegateAllowedByPolicy(spec.ID)
		caps := spec.ResolvedCapabilitiesWithPolicy(commercial, cliAllowed, maxConc)
		effEnabled := spec.Enabled
		if commercial && provenance.IsCLIDelegateKind(spec.Kind) && (!cliAllowed || ciDetected) {
			effEnabled = false
		}
		entries = append(entries, providerCapabilityAuditEntry{
			ID:           spec.ID,
			Kind:         spec.Kind,
			TOSClass:     spec.TOSClass,
			Enabled:      effEnabled,
			Capabilities: caps,
		})
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(providerCapabilityAuditReport{
			CommercialMode:       commercial,
			AllowUserCLIDelegate: allowCLI,
			AllowedCLIDelegates:  allowList,
			CIDetected:           ciDetected,
			CIVariable:           ciVar,
			Providers:            entries,
		})
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIER\tBACKEND\tENABLED\tMAX_CONC\tSTANDARD_&_EXTENDED_CAPABILITIES")
	var complianceNotes []string
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%t\t%d\t%s\n",
			e.ID, e.Capabilities.CommercialTier, e.Capabilities.Backend,
			e.Enabled, e.Capabilities.MaxConcurrency, e.Capabilities.SummaryTags(),
		)
		if commercial && allowCLI && e.Capabilities.Compliance != nil && rtEnv.registry.IsCLIDelegateAllowedByPolicy(e.ID) && specEnabledByID(specs, e.ID) {
			c := e.Capabilities.Compliance
			complianceNotes = append(complianceNotes, fmt.Sprintf(
				"  - %s (%s / %s): %s | %s",
				e.ID, c.Vendor, c.Binary, c.SeatRequirement, c.BillingCaveat,
			))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(complianceNotes) > 0 {
		fmt.Fprintln(a.Stdout, "\nTier-2 CLI Delegate Compliance Audit:")
		for _, line := range complianceNotes {
			fmt.Fprintln(a.Stdout, line)
		}
	}
	return nil
}

func specEnabledByID(specs []providers.ProviderSpec, id string) bool {
	for _, s := range specs {
		if s.ID == id {
			return s.Enabled
		}
	}
	return false
}

func formatProvidersTable(ctx context.Context, rtEnv *runtimeEnv, now time.Time) (string, error) {
	allRecs, err := rtEnv.store.ListProviders(ctx)
	if err != nil {
		return "", err
	}
	eligRecs, err := rtEnv.store.EligibleProviders(ctx, now)
	if err != nil {
		return "", err
	}
	eligSet := make(map[string]struct{}, len(eligRecs))
	for _, e := range eligRecs {
		eligSet[e.ID] = struct{}{}
	}

	commercial := rtEnv.policy != nil && rtEnv.policy.CommercialModeEnabled()
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tTOS_CLASS\tSTATUS\tTARGET\tCOLD_START")
	for _, rec := range allRecs {
		spec, inConfig := rtEnv.registry.Spec(rec.ID)
		if !inConfig {
			continue
		}
		hasKey := rtEnv.registry.HasCredential(ctx, rec.ID)
		cliAllowed := rtEnv.registry.IsCLIDelegateAllowedByPolicy(rec.ID)
		status := describeProviderStatus(rec, spec, hasKey, eligSet, now, commercial, cliAllowed)
		target := spec.DefaultModel
		if provenance.IsCLIDelegateKind(rec.Kind) && len(spec.Command) > 0 {
			target = strings.Join(spec.Command, " ")
		} else if target == "" {
			target = spec.BaseURL
		}
		kindLabel := string(rec.Kind)
		if provenance.IsCLIDelegateKind(spec.Kind) && (commercial && cliAllowed || spec.Kind == provenance.KindUserCLIDelegate) {
			kindLabel = string(provenance.KindUserCLIDelegate)
		} else if rec.Kind == provenance.KindMeteredAPI {
			if spec.BYOK {
				kindLabel = fmt.Sprintf("%s(byok/%s/%s)", rec.Kind, spec.EffectiveAPIFormat(), spec.EffectiveRole())
			} else {
				kindLabel = fmt.Sprintf("%s(%s/%s)", rec.Kind, spec.EffectiveAPIFormat(), spec.EffectiveRole())
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n",
			rec.ID, kindLabel, rec.TOSClass, status, target, rec.ColdStartToks,
		)
	}
	if err := tw.Flush(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func describeProviderStatus(rec store.ProviderRecord, spec providers.ProviderSpec, hasKey bool, eligSet map[string]struct{}, now time.Time, commercialMode bool, cliAllowedByPolicy bool) string {
	if commercialMode && provenance.IsCLIDelegateKind(rec.Kind) {
		if !cliAllowedByPolicy {
			return "BLOCKED (commercial_mode)"
		}
		if !rec.Enabled {
			return "DISABLED"
		}
		if rec.ExpiresAt != nil && !rec.ExpiresAt.After(now) {
			return fmt.Sprintf("EXPIRED (%s)", rec.ExpiresAt.UTC().Format("2006-01-02"))
		}
		if isCI, ciVar := providers.DetectCIEnvironment(); isCI {
			return fmt.Sprintf("BLOCKED (seat-lock: %s)", ciVar)
		}
		return "TIER-2 OPT-IN ([ESCALATE] TTY, cap=1)"
	}
	if !rec.Enabled {
		return "DISABLED"
	}
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(now) {
		return fmt.Sprintf("EXPIRED (%s)", rec.ExpiresAt.UTC().Format("2006-01-02"))
	}
	if rec.Kind == provenance.KindMeteredAPI && spec.BYOK {
		if !hasKey {
			envHint := strings.TrimSpace(spec.APIKeyEnv)
			if envHint == "" {
				if envs := providers.CanonicalVendorEnvVars(spec); len(envs) > 0 {
					envHint = envs[0]
				} else {
					envHint = "API_KEY"
				}
			}
			return fmt.Sprintf("BYOK (awaiting %s)", envHint)
		}
		spent := rec.EffectiveSpendUSD(now)
		if rec.MonthlyCapUSD > 0 {
			if spent >= rec.MonthlyCapUSD {
				return fmt.Sprintf("BYOK CAPPED ($%.2f/$%.2f)", spent, rec.MonthlyCapUSD)
			}
			return fmt.Sprintf("BYOK ACTIVE ($%.2f/$%.2f)", spent, rec.MonthlyCapUSD)
		}
		return fmt.Sprintf("BYOK ACTIVE (est=$%.4f)", spent)
	}
	if rec.Kind == provenance.KindMeteredAPI {
		spent := rec.EffectiveSpendUSD(now)
		if rec.MonthlyCapUSD <= 0 || spent >= rec.MonthlyCapUSD {
			return fmt.Sprintf("CAPPED ($%.2f/$%.2f)", spent, rec.MonthlyCapUSD)
		}
	}
	if _, ok := eligSet[rec.ID]; ok {
		if rec.ExpiresAt != nil {
			return fmt.Sprintf("ACTIVE (until %s)", rec.ExpiresAt.UTC().Format("2006-01-02"))
		}
		return "ACTIVE"
	}
	return "INELIGIBLE"
}

func (a *App) runCartridge(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: %s cartridge <init|keygen|sync|load|list|pack|verify|install|sockets|train> ...", brand.AppName)
	}
	switch args[0] {
	case "init":
		return a.runCartridgeInit(args[1:])
	case "keygen":
		return a.runCartridgeKeygen(args[1:])
	case "sync":
		return a.runCartridgeSync(ctx, args[1:])
	case "load":
		return a.runCartridgeLoad(ctx, args[1:])
	case "list":
		return a.runCartridgeList(args[1:])
	case "pack":
		return a.runCartridgePack(ctx, args[1:])
	case "verify":
		return a.runCartridgeVerify(args[1:])
	case "install":
		return a.runCartridgeInstall(ctx, args[1:])
	case "sockets":
		return a.runCartridgeSockets(args[1:])
	case "train":
		return a.runCartridgeTrain(ctx, args[1:])
	default:
		return fmt.Errorf("usage: %s cartridge <init|keygen|sync|load|list|pack|verify|install|sockets|train> ...", brand.AppName)
	}
}

func (a *App) runCartridgeInit(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge init", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var opts cartridge.InitOptions
	fs.StringVar(&opts.CapabilityTag, "tag", "", "Required capability_tag in '<domain>:<name>' format (e.g. ops:mise, lang:rust)")
	fs.StringVar(&opts.Name, "name", "", "Optional Cartridge package name (defaults to <domain>-<name>)")
	fs.StringVar(&opts.Description, "description", "", "Optional Cartridge description")
	fs.StringVar(&opts.License, "license", provenance.LicenseApache2, "SPDX permissive open license (Apache-2.0, MIT, CC0-1.0)")
	fs.StringVar(&opts.BaseSocket, "socket", "qwen3.5-9b-apache2", "Base open-weight model socket")
	fs.BoolVar(&opts.WithMCP, "with-mcp", false, "Scaffold an allowlisted tools.mcp.json template")
	fs.BoolVar(&opts.Force, "force", false, "Overwrite existing Cartridge files in target directory")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 || strings.TrimSpace(opts.CapabilityTag) == "" {
		return fmt.Errorf("usage: %s cartridge init <dir> --tag <domain:name> [--name <name>] [--with-mcp] [--force]", brand.AppName)
	}

	cart, err := cartridge.Init(posArgs[0], opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Scaffolded Cartridge %q (%s v%s) in %s\n",
		cart.Name(), cart.CapabilityTag(), cart.Manifest.Metadata.Version, cart.Dir,
	)
	fmt.Fprintf(a.Stdout, "  Clean-Room:   clean_room=%v license=%s trainable=%v\n",
		cart.Manifest.Provenance.CleanRoom, cart.Manifest.Provenance.SourceLicense, cart.Manifest.Provenance.Trainable,
	)
	fmt.Fprintf(a.Stdout, "  Seed Recipes: %d starter recipe(s) in %s\n", len(cart.SeedRecipes), cart.Manifest.Recipes.SeedFile)
	if cart.Manifest.Tools.MCPConfig != "" {
		fmt.Fprintf(a.Stdout, "  MCP Config:   %s\n", cart.Manifest.Tools.MCPConfig)
	}
	return nil
}

func (a *App) runCartridgeLoad(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge load", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var noEmbed, allowPrereleaseFloor bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&noEmbed, "no-embed", false, "Seed FTS5 lexical index only without calling /v1/embeddings")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to load a Cartridge matching its MAJOR.MINOR.PATCH floor")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s cartridge load <path>", brand.AppName)
	}

	cfgDirForLoad, _ := resolveConfigDir(g.configDir)
	loadOpts := a.cartridgeLoadOptions(allowPrereleaseFloor)
	loadOpts.ConfigDir = cfgDirForLoad
	cart, err := cartridge.LoadWithOptions(posArgs[0], loadOpts)
	if err != nil {
		return fmt.Errorf("load cartridge %q: %w", posArgs[0], err)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	var emb providers.Embedder
	if !noEmbed && !cart.IsCommercial() {
		if candidate, ok := rtEnv.registry.DefaultEmbedder(); ok {
			emb = candidate
		}
	}

	rep, err := cartridge.Seed(ctx, cart, rtEnv.store, emb)
	if err != nil && emb != nil {
		return fmt.Errorf("seed cartridge %q (pass --no-embed for offline lexical-only seeding): %w", cart.Name(), err)
	} else if err != nil {
		return err
	}

	regTarget := cart.Dir
	if cart.IsEncrypted() {
		regTarget = cart.EncryptedBundlePath
	}
	if err := registerCartridgeDir(rtEnv.configDir, regTarget); err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Loaded Cartridge %q (%s v%s)\n",
		cart.Name(), cart.CapabilityTag(), cart.Manifest.Metadata.Version,
	)
	fmt.Fprintf(a.Stdout, "  Mode / Socket: %s / %s\n", cart.Manifest.Runtime.Mode, cart.Manifest.Runtime.BaseSocket)
	fmt.Fprintf(a.Stdout, "  Clean-Room:    clean_room=%v license=%s trainable=%v\n",
		cart.Manifest.Provenance.CleanRoom, cart.Manifest.Provenance.SourceLicense, cart.Manifest.Provenance.Trainable,
	)
	if cart.IsCommercial() {
		fmt.Fprintf(a.Stdout, "  In-RAM Seeds:  %d decrypted in memory (0 written to store.db)\n", len(cart.SeedRecipes))
	} else {
		fmt.Fprintf(a.Stdout, "  Seed Recipes:  %d upserted (%d vector-embedded) into hybrid cache\n",
			rep.Upserted, rep.Embedded,
		)
	}
	return nil
}

func (a *App) runCartridgeList(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var cartridgeDir string
	var allowPrereleaseFloor bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Include Cartridges matching this prerelease binary's MAJOR.MINOR.PATCH floor")
	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("cartridge list", posArgs); err != nil {
		return err
	}

	cfgDir, _ := resolveConfigDir(g.configDir)
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	searchDirs, err := resolveCartridgeSearchDirs(cfgDir, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), allowHome)
	if err != nil {
		return err
	}

	loadOpts := a.cartridgeLoadOptions(allowPrereleaseFloor)
	loadOpts.ConfigDir = cfgDir
	carts, err := cartridge.DiscoverAllWithOptions(searchDirs, loadOpts)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TAG\tNAME\tVERSION\tSOCKET\tLICENSE\tVERIFY_CMDS\tMCP")
	for _, c := range carts {
		_, hasMCP, _ := c.MCPConfigPath()
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%v\n",
			c.CapabilityTag(), c.Name(), c.Manifest.Metadata.Version,
			c.Manifest.Runtime.BaseSocket, c.Manifest.Provenance.SourceLicense,
			len(c.Manifest.Verification.Commands), hasMCP,
		)
	}
	return tw.Flush()
}

func (a *App) runCache(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "search" {
		return fmt.Errorf("usage: %s cache search \"<query>\" [--tag <capability_tag>] [--limit <n>]", brand.AppName)
	}
	fs := flag.NewFlagSet(brand.AppName+" cache search", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var tag string
	var limit int
	var includeFlagged bool
	var noEmbed bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&tag, "tag", "", "Optional capability_tag filter (e.g. lang:go)")
	fs.IntVar(&limit, "limit", 5, "Maximum ranked recipes to return")
	fs.BoolVar(&includeFlagged, "include-flagged", false, "Include brittle recipes flagged for review")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip query vector embedding and search FTS5 only")

	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if len(posArgs) == 0 || strings.TrimSpace(strings.Join(posArgs, " ")) == "" {
		return fmt.Errorf("usage: %s cache search \"<query>\"", brand.AppName)
	}
	queryText := strings.TrimSpace(strings.Join(posArgs, " "))

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	out, err := executeFormattedCacheSearch(ctx, rtEnv, queryText, tag, limit, includeFlagged, noEmbed, a.Stderr)
	if err != nil {
		return err
	}
	_, err = io.WriteString(a.Stdout, out)
	return err
}

func executeFormattedCacheSearch(
	ctx context.Context,
	rtEnv *runtimeEnv,
	queryText, tag string,
	limit int,
	includeFlagged, noEmbed bool,
	noteWriter io.Writer,
) (string, error) {
	if limit <= 0 {
		limit = 5
	}
	var queryVec []float32
	embedUsed := false
	if !noEmbed {
		if emb, ok := rtEnv.registry.DefaultEmbedder(); ok && emb != nil {
			vecs, embErr := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{queryText},
				Purpose: providers.EmbedPurposeQuery,
			})
			if embErr == nil && len(vecs) == 1 && len(vecs[0]) == rtEnv.store.EmbedDim() {
				queryVec = vecs[0]
				embedUsed = true
			} else if noteWriter != nil && embErr != nil {
				fmt.Fprintf(noteWriter, "note: embedding backend unavailable (%v); falling back to FTS5 lexical search\n", embErr)
			} else if noteWriter != nil && len(vecs) == 1 {
				fmt.Fprintf(noteWriter, "note: embedding dimension mismatch (got %d, store expects %d); falling back to FTS5 lexical search\n", len(vecs[0]), rtEnv.store.EmbedDim())
			}
		}
	}

	hits, err := rtEnv.store.SearchRecipes(ctx, store.SearchQuery{
		Text:           queryText,
		Embedding:      queryVec,
		CapabilityTag:  tag,
		IncludeFlagged: includeFlagged,
		Limit:          limit,
	})
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	modeLabel := "FTS5-only"
	if embedUsed {
		modeLabel = fmt.Sprintf("Hybrid FTS5 + sqlite-vec (%s)", rtEnv.store.EmbedModel())
	}
	fmt.Fprintf(&buf, "Search mode: %s | Matches: %d\n", modeLabel, len(hits))
	if len(hits) == 0 {
		return buf.String(), nil
	}

	tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RANK\tRRF_SCORE\tFTS\tVEC (COS_DIST)\tTAG\tLICENSE\tTRAINABLE\tTITLE")
	for i, h := range hits {
		ftsStr := "-"
		if h.FTSRank > 0 {
			ftsStr = fmt.Sprintf("#%d", h.FTSRank)
		}
		vecStr := "-"
		if h.VecRank > 0 {
			vecStr = fmt.Sprintf("#%d (%.4f)", h.VecRank, h.CosineDistance)
		}
		fmt.Fprintf(tw, "%d\t%.6f\t%s\t%s\t%s\t%s\t%v\t%s\n",
			i+1, h.RRFScore, ftsStr, vecStr,
			h.Recipe.CapabilityTag, h.Recipe.SourceLicense, h.Recipe.Trainable, h.Recipe.Title,
		)
	}
	if err := tw.Flush(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func (a *App) runTokenize(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" tokenize", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var model, providerID, filePath string
	var verifyOracle, noFetch bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&model, "model", "", "Model tag to tokenize against (e.g. qwen3.5:9b, qwen3.8:27b)")
	fs.StringVar(&providerID, "provider", "", "Optional provider ID for closed-loop EWMA calibration lookup")
	fs.StringVar(&filePath, "file", "", "Optional file path whose contents should be tokenized")
	fs.BoolVar(&verifyOracle, "verify-oracle", false, "Cross-verify exact token count against configured POST /v1/tokenize oracle endpoint")
	fs.BoolVar(&noFetch, "no-fetch", false, "Disable HTTP GGUF vocabulary auto-hydration (use disk cache/calibration/heuristic only)")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(model) == "" {
		return fmt.Errorf("usage: %s tokenize --model <tag> [--file <path> | \"<text>\"] [--verify-oracle]", brand.AppName)
	}

	var text string
	switch {
	case strings.TrimSpace(filePath) != "":
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return fmt.Errorf("read --file %q: %w", filePath, err)
		}
		text = string(raw)
	case len(posArgs) > 0:
		text = strings.Join(posArgs, " ")
	default:
		if a.Stdin == nil {
			return errors.New("tokenize: provide --file <path>, positional text, or stdin")
		}
		raw, err := io.ReadAll(io.LimitReader(a.Stdin, 16<<20))
		if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
		text = string(raw)
	}

	counter, oracle, resolvedProvID, closeFn, err := a.openTokenizerSupport(ctx, g, providerID, !noFetch)
	if err != nil {
		return err
	}
	defer closeFn()

	est, err := counter.CountText(ctx, resolvedProvID, model, text)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "=== Tokenization Estimate ===\n")
	fmt.Fprintf(a.Stdout, "  Model:          %s", strings.TrimSpace(model))
	if est.ResolvedModel != "" && est.ResolvedModel != strings.TrimSpace(model) {
		fmt.Fprintf(a.Stdout, " (resolved: %s)", est.ResolvedModel)
	}
	fmt.Fprintln(a.Stdout)
	fmt.Fprintf(a.Stdout, "  Tier Source:    %s\n", est.Source)
	fmt.Fprintf(a.Stdout, "  UTF-8 Bytes:    %d\n", est.Bytes)
	fmt.Fprintf(a.Stdout, "  Tokens:         %d\n", est.Tokens)
	fmt.Fprintf(a.Stdout, "  Bytes / Token:  %.3f\n", est.BytesPerToken)

	if verifyOracle {
		if oracle == nil || strings.TrimSpace(oracle.BaseURL) == "" {
			return errors.New("tokenize --verify-oracle: no /v1/tokenize oracle base URL configured (configure primary_local in providers.yaml or set GALTFORGE_BASE_URL)")
		}
		oResp, err := oracle.Tokenize(ctx, tokenizer.OracleTokenizeRequest{
			Model:        model,
			Text:         text,
			AllowSpecial: tokenizer.BoolPtr(true),
		})
		if err != nil {
			return fmt.Errorf("oracle /tokenize verification failed: %w", err)
		}
		delta := est.Tokens - oResp.Count
		fmt.Fprintf(a.Stdout, "\n=== Ground-Truth Oracle Verification (/v1/tokenize) ===\n")
		fmt.Fprintf(a.Stdout, "  Oracle Model:   %s (type=%s, pre=%s, num_ctx=%d)\n",
			oResp.Model, oResp.TokenizerType, oResp.TokenizerPre, oResp.NumCtx,
		)
		fmt.Fprintf(a.Stdout, "  Oracle Tokens:  %d (delta=%+d)\n", oResp.Count, delta)
		if est.Source == tokenizer.SourceBPE && delta != 0 {
			return fmt.Errorf("BPE vs Oracle parity mismatch: local BPE=%d, oracle=%d (delta=%+d)", est.Tokens, oResp.Count, delta)
		}
	}
	return nil
}

func (a *App) runPrune(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" prune", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var workDir, prompt, targetsCSV, model string
	var budget int
	var noGitDiff, pureGoSearch, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&workDir, "work-dir", ".", "Workspace directory to skeletonize and slice")
	fs.StringVar(&prompt, "prompt", "", "Task prompt guiding symbol relevance and slice ranking")
	fs.StringVar(&targetsCSV, "target", "", "Optional comma-separated relative target files to prioritize")
	fs.StringVar(&model, "model", "", "Optional model tag for exact BPE/calibrated token budgeting")
	fs.IntVar(&budget, "budget", pruner.DefaultBudgetTokens, "Hard token budget ceiling")
	fs.BoolVar(&noGitDiff, "no-git-diff", false, "Skip git diff HEAD extraction")
	fs.BoolVar(&pureGoSearch, "pure-go-search", false, "Force pure-Go search scanner instead of ripgrep")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON Result instead of Markdown report")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(prompt) == "" && len(posArgs) > 0 {
		prompt = strings.TrimSpace(strings.Join(posArgs, " "))
	}

	var targetFiles []string
	for _, part := range strings.Split(targetsCSV, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			targetFiles = append(targetFiles, trimmed)
		}
	}

	counter, _, resolvedProvID, closeFn, err := a.openTokenizerSupport(ctx, g, "", true)
	if err != nil {
		return err
	}
	defer closeFn()

	var est pruner.TokenEstimator
	if counter != nil && strings.TrimSpace(model) != "" {
		est = pruner.EstimatorFunc(func(c context.Context, txt string) int {
			ce, cErr := counter.CountText(c, resolvedProvID, model, txt)
			if cErr != nil || ce.Tokens <= 0 {
				return pruner.DefaultEstimateTokens(txt)
			}
			return ce.Tokens
		})
	}

	res, err := pruner.Prune(ctx, pruner.Request{
		WorkDir:           workDir,
		Query:             prompt,
		TargetFiles:       targetFiles,
		BudgetTokens:      budget,
		DisableGitDiff:    noGitDiff,
		ForcePureGoSearch: pureGoSearch,
		Estimator:         est,
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	fmt.Fprintf(a.Stdout, "=== Deterministic Context Pruner ===\n")
	fmt.Fprintf(a.Stdout, "  Search Backend: %s | Files Scanned: %d | Raw Bytes Read: %d\n",
		res.SearchBackend, res.FilesScanned, res.RawBytesRead,
	)
	fmt.Fprintf(a.Stdout, "  Token Budget:   %d / %d used (%d packed slices, %d dropped)\n\n",
		res.UsedTokens, res.BudgetTokens, len(res.Slices), res.DroppedSlices,
	)
	if res.Rendered != "" {
		fmt.Fprintln(a.Stdout, res.Rendered)
	}
	return nil
}

func (a *App) runTask(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" run", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var tag, prompt, promptFile, eventFile, triggerName, providerID, tier, model, workDir, cartridgeDir, sandboxMode, shellMode, reviewMode, humanMode, modeFlag, decisionFlag string
	var outputFlag, reportOutPath, diffOutPath, factsPath, emitFactsPath, constraintsPath string
	var dryRun, runVerify, noEmbed, useAgent, captureRecipe, requireMCP, noMCP, noShield, autoApproveVerified, allowPrereleaseFloor bool
	var ciFlag, nonInteractiveFlag, showOutboundBrief bool
	var maxTurns, pruneBudget, compactionBudget int
	var autoApproveMinRRF float64
	var delegationTimeout, runTimeout time.Duration
	bindGlobalFlags(fs, &g)
	fs.StringVar(&tag, "tag", "", "Required Cartridge capability_tag (e.g. lang:go)")
	fs.StringVar(&prompt, "prompt", "", "Task prompt (or pass --prompt-file / --event-file)")
	fs.StringVar(&promptFile, "prompt-file", "", "Optional path to UTF-8 file containing the multi-line task prompt")
	fs.StringVar(&eventFile, "event-file", "", "Optional path to <=64KiB JSON alert/webhook triage payload (fenced & scrubbed)")
	fs.StringVar(&triggerName, "trigger", "", "Optional Cartridge trigger name to match when --event-file is supplied")
	fs.BoolVar(&ciFlag, "ci", false, "Enforce headless CI lock (zero stdin reads, stateless zero-init fallback, periodic stderr heartbeats)")
	fs.BoolVar(&nonInteractiveFlag, "non-interactive", false, "Alias for --ci (guarantees zero stdin reads)")
	fs.DurationVar(&runTimeout, "timeout", 0, "Optional hard wall-clock timeout for the entire run (e.g. 5m, 15m)")
	fs.StringVar(&outputFlag, "output", OutputFormatText, "Stdout output format: text (default), json, sarif, or junit")
	fs.StringVar(&reportOutPath, "report-out", "", "Optional file path to write machine-readable report (JSON by default, or matching --output)")
	fs.StringVar(&diffOutPath, "diff-out", "", "Optional file path to write unified git-apply patch of staged Shadow Mode changes")
	fs.StringVar(&factsPath, "facts", "", "Optional upstream InfraFacts JSON/YAML file (`galtops.com/v1alpha1`)")
	fs.StringVar(&emitFactsPath, "emit-facts", "", "Optional output path to validate and write discovered InfraFacts JSON (`galtops.com/v1alpha1`)")
	fs.StringVar(&constraintsPath, "constraints", "", "Optional FinOps BudgetConstraints YAML/JSON file (`galtops.com/v1alpha1`)")
	fs.BoolVar(&showOutboundBrief, "show-outbound-brief", false, "Print full pre-scrubbed outbound task brief on stderr before any external cloud/CLI call")
	fs.StringVar(&modeFlag, "mode", ExecutionModeAuto, "Operator execution mode: shadow (read-only diagnosis + [APPROVE / REJECT / ESCALATE] gate; default on interactive TTY) or apply")
	fs.StringVar(&decisionFlag, "decision", "", "Optional pre-selected shadow gate decision for scripted runs (approve, reject, escalate, or escalate-approve)")
	fs.BoolVar(&autoApproveVerified, "auto-approve-verified", false, "Earned Autonomy: stage in ShadowOverlay, auto-approve with filesystem rollback checkpoint ONLY on high-confidence verified recipe match (otherwise prompt human)")
	fs.Float64Var(&autoApproveMinRRF, "auto-approve-min-rrf", DefaultAutoApproveMinRRF, "Minimum hybrid RRF retrieval confidence required for --auto-approve-verified")
	fs.StringVar(&providerID, "provider", router.ProviderAuto, "Provider selection (auto, auto_no_shield, or explicit provider id)")
	fs.StringVar(&tier, "tier", router.TierLocal, "Routing tier (local, metered, or architect)")
	fs.StringVar(&model, "model", "", "Optional model override for TurnCompleter backends")
	fs.StringVar(&workDir, "work-dir", "", "Target working directory for local agent tools, CLI delegation, and verification")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.StringVar(&sandboxMode, "sandbox", "", "Optional verification sandbox override (none, docker, or podman)")
	fs.StringVar(&shellMode, "shell", agent.ShellModeOff, "Two-Tier command mode during --agent runs (off, readonly, sandbox, prompt, or auto)")
	fs.StringVar(&reviewMode, "review", router.ReviewModeOff, "Optional 3-verdict post-run peer review mode (off, tier-up, local[:model], metered, or architect)")
	fs.StringVar(&humanMode, "human", "", "Optional Human-in-the-Loop escalation mode (off, auto, interactive, or checkpoint; defaults to policy.yaml)")
	fs.BoolVar(&noShield, "no-shield", false, "Bypass metered OpenRouter quota-shield for this run (Local $0 -> Frontier CLI)")
	fs.BoolVar(&useAgent, "agent", false, "Enable multi-turn white-box file & MCP tool loop on local/HTTP TurnCompleter backends")
	fs.IntVar(&maxTurns, "max-turns", 72, "Maximum tool-loop turns when --agent is enabled")
	fs.DurationVar(&delegationTimeout, "delegation-timeout", 0, "Optional per-attempt timeout override for CLI delegation runs (e.g. 20m)")
	fs.IntVar(&compactionBudget, "compaction-budget", 0, "Multi-turn context compaction ceiling in tokens (0 = auto-detect from model context window)")
	fs.IntVar(&pruneBudget, "prune-budget", 0, "Optional pre-flight workspace context pruning budget in tokens (requires --work-dir)")
	fs.BoolVar(&captureRecipe, "capture-recipe", false, "Promote verified clean-room execution output into hybrid recipe cache")
	fs.BoolVar(&requireMCP, "require-mcp", false, "Fail closed if Cartridge tools.mcp_config cannot connect")
	fs.BoolVar(&noMCP, "no-mcp", false, "Disable Cartridge MCP server tools during --agent runs")
	fs.BoolVar(&runVerify, "verify", false, "Run Cartridge deterministic verification commands inside --work-dir")
	fs.BoolVar(&dryRun, "dry-run", false, "Print routing plan, cache hits, and provenance projection without executing")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip query vector embedding during cache lookup")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to run Cartridges matching its MAJOR.MINOR.PATCH floor")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("run", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	outputFmt, err := NormalizeOutputFormat(outputFlag)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	structuredOut := outputFmt != OutputFormatText
	nonInteractive := ciFlag || nonInteractiveFlag

	if runTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, runTimeout)
		defer cancel()
	}

	if strings.TrimSpace(promptFile) != "" {
		if strings.TrimSpace(prompt) != "" {
			return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run cannot specify both --prompt and --prompt-file", brand.AppName))
		}
		rawPrompt, rErr := os.ReadFile(strings.TrimSpace(promptFile))
		if rErr != nil {
			return WrapExitCode(ExitUsage, fmt.Errorf("read --prompt-file %q: %w", promptFile, rErr))
		}
		prompt = string(rawPrompt)
	}
	if strings.TrimSpace(eventFile) != "" && strings.TrimSpace(prompt) == "" {
		prompt = "Analyze the inbound triage event, diagnose root cause in the workspace, and stage a safe verified remediation."
	}
	if strings.TrimSpace(triggerName) != "" && strings.TrimSpace(eventFile) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --trigger requires --event-file <alert.json>", brand.AppName))
	}
	if strings.TrimSpace(tag) == "" || strings.TrimSpace(prompt) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --tag <capability_tag> (--prompt \"<task>\" | --prompt-file <path> | --event-file <alert.json>) [--agent] [--verify --work-dir <dir>] [--dry-run]", brand.AppName))
	}
	if runVerify && strings.TrimSpace(workDir) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --verify requires explicit --work-dir <dir>", brand.AppName))
	}
	if autoApproveVerified && strings.TrimSpace(workDir) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --auto-approve-verified requires explicit --work-dir <dir>", brand.AppName))
	}
	if autoApproveVerified && !flagWasPassed(fs, "mode") {
		modeFlag = ExecutionModeShadow
	}

	var loadedFacts *facts.InfraFacts
	if strings.TrimSpace(factsPath) != "" {
		f, fErr := facts.LoadInfraFacts(factsPath)
		if fErr != nil {
			return WrapExitCode(ExitUsage, fErr)
		}
		loadedFacts = &f
	}
	var loadedConstraints *facts.BudgetConstraints
	if strings.TrimSpace(constraintsPath) != "" {
		bc, cErr := facts.LoadBudgetConstraints(constraintsPath)
		if cErr != nil {
			return WrapExitCode(ExitUsage, cErr)
		}
		loadedConstraints = &bc
	}

	normShell, err := agent.NormalizeShellMode(shellMode)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if nonInteractive && normShell == agent.ShellModePrompt {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --ci/--non-interactive cannot combine with interactive `--shell prompt` (use `--shell readonly`, `--shell sandbox`, or `--shell auto`)", brand.AppName))
	}
	if normShell != agent.ShellModeOff && strings.TrimSpace(workDir) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --shell %s requires explicit --work-dir <dir>", brand.AppName, normShell))
	}
	if normShell == agent.ShellModeReadOnly && !dryRun {
		useAgent = true
	}
	normRevMode, normRevModel, err := router.ParseReviewTarget(reviewMode)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if normRevMode != router.ReviewModeOff && strings.TrimSpace(workDir) == "" {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s run --review %s requires explicit --work-dir <dir>", brand.AppName, reviewMode))
	}

	rtEnv, err := a.openRuntimeWithCI(ctx, g, nonInteractive)
	if err != nil {
		return err
	}
	defer rtEnv.close()
	if rtEnv.statelessCI && !flagWasPassed(fs, "no-embed") {
		noEmbed = true
	}

	if !flagWasPassed(fs, "shell") && rtEnv.policy != nil && strings.TrimSpace(rtEnv.policy.Shell.DefaultMode) != "" {
		normDefault, dErr := agent.NormalizeShellMode(rtEnv.policy.Shell.DefaultMode)
		if dErr != nil {
			return dErr
		}
		if normDefault != agent.ShellModeOff && strings.TrimSpace(workDir) != "" {
			normShell = normDefault
		}
	}

	rt, err := a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), workDir, allowPrereleaseFloor, cartridge.CommercialModeRun)
	if err != nil {
		return err
	}

	canonicalRecipeQuery := prompt
	triageRedactedCount := 0
	checkpointTTLSeconds := 0
	triageEventActive := strings.TrimSpace(eventFile) != ""
	if triageEventActive {
		targetCart, cErr := rt.DiscoverCartridgeByTag(tag)
		if cErr != nil {
			return cErr
		}
		prep, tErr := cartridge.PrepareTriageEventFile(eventFile, targetCart, triggerName, rtEnv.policy, rtEnv.configDir, a.now())
		if tErr != nil {
			return tErr
		}
		triageRedactedCount = prep.SecretsRedacted
		checkpointTTLSeconds = prep.CheckpointTTLSeconds
		if prep.ClampedToShadowReason != "" && a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "[triage] %s\n", prep.ClampedToShadowReason)
		}
		prompt = strings.TrimSpace(prompt) + "\n\n" + prep.FencedBlock
		if strings.TrimSpace(workDir) != "" {
			// Guardrail #3: Local policy.yaml is sole authority on trigger execution mode.
			if prep.EffectiveMode == cartridge.TriggerModeAutoVerified {
				if !flagWasPassed(fs, "mode") {
					modeFlag = ExecutionModeShadow
				}
				autoApproveVerified = true
			} else {
				modeFlag = ExecutionModeShadow
				autoApproveVerified = false
			}
		}
	}

	if loadedFacts != nil || loadedConstraints != nil {
		ctxBlock := facts.FormatPromptContextBlock(loadedFacts, loadedConstraints)
		if ctxBlock != "" {
			prompt = ctxBlock + "\n\n### Task\n" + strings.TrimSpace(prompt)
		}
	}
	if strings.TrimSpace(emitFactsPath) != "" {
		prompt = strings.TrimSpace(prompt) + "\n\n" + facts.EmitFactsPromptInstruction()
	}

	effectiveTTY := a.isInteractiveSeat() && !nonInteractive
	execMode, err := resolveExecutionMode(
		modeFlag,
		flagWasPassed(fs, "mode") || triageEventActive,
		rtEnv.policy,
		useAgent,
		strings.TrimSpace(workDir) != "",
		effectiveTTY,
	)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	isCI, _ := providers.DetectCIEnvironment()
	if nonInteractive {
		isCI = true
	}
	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		InteractiveTTY:           effectiveTTY,
		CIEnvironment:            isCI,
		ExplicitOperatorEscalate: false,
		TriggerSource:            "cli_run",
	})
	var shadowOverlay *agent.ShadowOverlay
	if execMode == ExecutionModeShadow && !dryRun {
		useAgent = true
		shadowOverlay = agent.NewShadowOverlay()
		if !flagWasPassed(fs, "prune-budget") && pruneBudget == 0 && strings.TrimSpace(workDir) != "" {
			pruneBudget = 4096
		}
	}

	var stdinReader *bufio.Reader
	if !nonInteractive && a.Stdin != nil {
		stdinReader = bufio.NewReader(a.Stdin)
	}

	var cliApprover agent.ShellApprover
	allowStore := agent.NewShellAllowStore()
	if normShell == agent.ShellModePrompt && effectiveTTY && stdinReader != nil {
		cliApprover = a.makeCLIShellApprover(stdinReader)
	}

	humanSet := flagWasPassed(fs, "human")
	var humanPol policy.HumanEscalationConfig
	if rtEnv.policy != nil {
		humanPol = rtEnv.policy.HumanEscalation
	}
	effHumanMode, err := humanPol.EffectiveModeForTag(tag, humanMode, humanSet)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if nonInteractive && effHumanMode == policy.HumanModeInteractive {
		effHumanMode = policy.HumanModeCheckpoint
	}
	gateBeforeFrontier := humanPol.ShouldGateBeforeFrontier(tag, humanMode, humanSet)
	escOnExhaustion := humanPol.ShouldEscalateOnTierExhaustion(tag, humanMode, humanSet)
	var humanEsc agent.HumanEscalatorFunc
	if effHumanMode != policy.HumanModeOff || gateBeforeFrontier || escOnExhaustion {
		escModeForHandler := effHumanMode
		if escModeForHandler == policy.HumanModeOff {
			escModeForHandler = policy.HumanModeAuto
		}
		humanEsc = buildCLIHumanEscalator(
			escModeForHandler,
			humanPol,
			effectiveTTY,
			stdinReader,
			a.Stderr,
			shadowOverlay == nil,
		)
	}
	escDir := filepath.Join(rtEnv.configDir, brand.DefaultEscalationsSubdir)

	var lastBeatNano atomic.Int64
	touchBeat := func() {
		lastBeatNano.Store(time.Now().UnixNano())
	}
	touchBeat()
	if !dryRun && a.Stderr != nil {
		stopBeat := startCLIHeartbeat(ctx, a.Stderr, &lastBeatNano)
		defer stopBeat()
	}

	logToolCall := func(turn int, toolName string, detail string) {
		touchBeat()
		if a.Stderr == nil {
			return
		}
		if strings.TrimSpace(detail) != "" {
			fmt.Fprintf(a.Stderr, "[turn %d] %s: %s\n", turn, toolName, detail)
		} else {
			fmt.Fprintf(a.Stderr, "[turn %d] %s\n", turn, toolName)
		}
	}

	logPrune := func(pRes pruner.Result) {
		touchBeat()
		bannerDest := a.Stdout
		if structuredOut {
			bannerDest = a.Stderr
		}
		if bannerDest != nil {
			_, _ = io.WriteString(bannerDest, formatPruneBannerLine(pRes))
		}
	}

	logEscalation := func(fromProvider string, toProvider string, escTier string, reason string) {
		touchBeat()
		if a.Stderr == nil {
			return
		}
		fmt.Fprintf(a.Stderr, "[escalating] %s -> %s (tier=%s | %s)\n", fromProvider, toProvider, escTier, reason)
	}

	logOutbound := func(info router.OutboundBriefInfo) {
		touchBeat()
		if a.Stderr == nil {
			return
		}
		fmt.Fprintf(
			a.Stderr,
			"[outbound] sending %d pre-scrubbed bytes (%d pruned slices, %d pattern(s) scrubbed) to external provider %s (%s)\n",
			info.PayloadBytes, info.PrunedSlices, info.PatternsScrubbed, info.ProviderID, info.ProviderKind,
		)
		if showOutboundBrief {
			fmt.Fprintf(a.Stderr, "=== Outbound Brief Preview (%s) ===\n%s\n=== End Outbound Brief ===\n", info.ProviderID, info.PreviewText)
		}
	}

	baseRunReq := router.RunRequest{
		CapabilityTag:               tag,
		Prompt:                      prompt,
		RecipeQuery:                 canonicalRecipeQuery,
		ProviderID:                  providerID,
		Model:                       model,
		Tier:                        tier,
		WorkDir:                     workDir,
		ShadowOverlay:               shadowOverlay,
		PruneBudgetTokens:           pruneBudget,
		UseAgentLoop:                useAgent,
		MaxAgentTurns:               maxTurns,
		CompactionBudgetTokens:      compactionBudget,
		RequireMCP:                  requireMCP,
		DisableMCP:                  noMCP,
		BypassMeteredShield:         noShield,
		DisableAutoEscalation:       shadowOverlay != nil,
		CaptureRecipe:               captureRecipe,
		RunVerification:             runVerify,
		SandboxOverride:             sandboxMode,
		ShellMode:                   normShell,
		ShellApprover:               cliApprover,
		ShellAllowStore:             allowStore,
		HumanEscalator:              humanEsc,
		ExposeAskHumanTool:          effHumanMode != policy.HumanModeOff,
		MaxHumanPrompts:             humanPol.EffectiveMaxPrompts(),
		GateBeforeFrontier:          gateBeforeFrontier,
		EscalateToHumanOnExhaustion: escOnExhaustion,
		EscalationsDir:              escDir,
		CheckpointTTLSeconds:        checkpointTTLSeconds,
		ExecutionModeLabel:          execMode,
		ReviewModeLabel:             reviewMode,
		SkipQueryEmbedding:          noEmbed,
		DryRun:                      dryRun,
		DelegationTimeout:           delegationTimeout,
		OnToolCall:                  logToolCall,
		OnEscalation:                logEscalation,
		OnPrune:                     logPrune,
		OnOutboundBrief:             logOutbound,
	}

	emitStructuredAndReportOut := func(resVal router.RunResult, staged []string, chkID string, extraL, extraF int, code int, rErr error) error {
		ciRep := buildCIRunReport(resVal, execMode, staged, chkID, diffOutPath, emitFactsPath, extraL, extraF, code, rErr)
		if strings.TrimSpace(reportOutPath) != "" {
			fileFmt := outputFmt
			if fileFmt == OutputFormatText {
				fileFmt = OutputFormatJSON
			}
			if rawRep, fErr := RenderCIRunFormatted(fileFmt, ciRep); fErr == nil {
				_ = WriteAtomicReportFile(reportOutPath, rawRep)
			}
		}
		if structuredOut {
			rawStdout, fErr := RenderCIRunFormatted(outputFmt, ciRep)
			if fErr != nil {
				return fErr
			}
			_, _ = a.Stdout.Write(rawStdout)
			if rErr != nil {
				return WrapSilentExitCode(code, rErr)
			}
		}
		return rErr
	}

	res, err := rt.RouteAndRun(ctx, baseRunReq)
	if err != nil {
		var paused *router.HumanEscalationPausedError
		if errors.As(err, &paused) {
			bannerDest := a.Stdout
			if structuredOut {
				bannerDest = a.Stderr
			}
			printHumanCheckpointBanner(bannerDest, paused)
			return emitStructuredAndReportOut(res, nil, paused.Checkpoint.ID, 0, 0, ExitHumanCheckpoint, err)
		}
		return emitStructuredAndReportOut(res, nil, "", 0, 0, ResolveExitCode(err), err)
	}
	res.Final.PatternsScrubbed += triageRedactedCount
	if len(res.Attempts) > 0 {
		res.Attempts[0].PatternsScrubbed += triageRedactedCount
	}

	if shadowOverlay != nil && strings.TrimSpace(diffOutPath) != "" {
		_ = WriteAtomicReportFile(diffOutPath, []byte(shadowOverlay.RenderUnifiedPatch()))
	}

	extraLocal := 0
	extraFrontier := 0
	shadowApproved := false
	var stagedPaths []string
	if shadowOverlay != nil {
		stagedPaths = shadowOverlay.ModifiedPaths()
	}
	if shadowOverlay != nil && !res.DryRun {
		res, shadowApproved, extraLocal, extraFrontier, err = a.handleShadowModeGate(ctx, shadowGateParams{
			rt:                     rt,
			baseReq:                baseRunReq,
			initialRes:             res,
			overlay:                shadowOverlay,
			stdinReader:            stdinReader,
			checkpointDir:          filepath.Join(rtEnv.configDir, brand.DefaultCheckpointsSubdir),
			escalationsDir:         escDir,
			checkpointTTLSeconds:   checkpointTTLSeconds,
			saveHeadlessCheckpoint: triageEventActive || effHumanMode == policy.HumanModeCheckpoint,
			workDir:                workDir,
			runVerify:              runVerify,
			sandboxMode:            sandboxMode,
			captureRecipe:          captureRecipe,
			noEmbed:                noEmbed,
			noShield:               noShield,
			presetDec:              decisionFlag,
			autoApproveVerified:    autoApproveVerified,
			autoApproveMinRRF:      autoApproveMinRRF,
			nonInteractive:         nonInteractive,
			structuredOutput:       structuredOut,
		})
		if err != nil {
			var paused *router.HumanEscalationPausedError
			if errors.As(err, &paused) {
				bannerDest := a.Stdout
				if structuredOut {
					bannerDest = a.Stderr
				}
				printHumanCheckpointBanner(bannerDest, paused)
				return emitStructuredAndReportOut(res, stagedPaths, paused.Checkpoint.ID, extraLocal, extraFrontier, ExitHumanCheckpoint, err)
			}
			code := ResolveExitCode(err)
			a.maybeEnqueueOptInTelemetry(ctx, rtEnv, res, execMode, "verify_failed")
			return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, code, err)
		}
	}

	if !structuredOut {
		a.printRunReportWithCounts(res, extraLocal, extraFrontier)
	}
	if !res.DryRun && (shadowOverlay == nil || shadowApproved) && normRevMode != router.ReviewModeOff && !resultUsedFrontierArchitect(rt, res) && len(res.Final.ModifiedFiles) > 0 {
		if a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "[review] auditing workspace via %s reviewer (worker=%s/%s) ...\n", normRevMode, res.Final.ProviderID, res.Final.Model)
		}
		revRes, revErr := rt.ReviewWorkspace(ctx, router.ReviewRequest{
			CapabilityTag:       tag,
			TaskPrompt:          prompt,
			WorkDir:             workDir,
			ModifiedFiles:       res.Final.ModifiedFiles,
			WorkerProviderID:    res.Final.ProviderID,
			WorkerModel:         res.Final.Model,
			WorkerOutput:        res.Final.OutputText,
			VerifyStatus:        res.Final.Execution.VerifyStatus,
			VerifyExcerpt:       res.Final.Verification.FailureExcerpt,
			ParentExecutionID:   res.Final.Execution.ID,
			ReviewMode:          normRevMode,
			ReviewerModel:       normRevModel,
			ShellMode:           normShell,
			BypassMeteredShield: noShield,
			AllowHumanVerdict:   effHumanMode != policy.HumanModeOff,
		})
		if revErr != nil {
			return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(revErr), revErr)
		}
		revDest := a.Stdout
		if structuredOut {
			revDest = a.Stderr
		}
		fmt.Fprintf(
			revDest,
			"\n=== Peer Review Verdict: %s (via %s/%s | brief=%s) ===\n%s\n",
			revRes.Verdict, revRes.ReviewerProvider, revRes.ReviewerModel, revRes.BriefPath, revRes.Feedback,
		)
		switch revRes.Verdict {
		case router.ReviewVerdictPass:
			if rtEnv.policy != nil && rtEnv.policy.Provenance.StrictJudgeIsolation &&
				(!revRes.Attempt.Execution.TrainingJudgeEligible || revRes.Attempt.Execution.ProprietaryLineage || revRes.Attempt.Execution.TOSClass == provenance.TOSProprietary) &&
				res.Final.Execution.ID != "" {
				if mErr := rtEnv.store.MarkExecutionJudgeTainted(ctx, res.Final.Execution.ID); mErr == nil {
					res.Final.Execution.JudgeTainted = true
					res.Final.Execution.Trainable = false
					res.Final.Execution.TrainingEligible = false
					res.Final.Execution.TrainingJudgeEligible = false
				}
			}
		case router.ReviewVerdictRevise:
			if a.Stderr != nil {
				fmt.Fprintf(a.Stderr, "[review] feeding punch-list back to worker (%s) for 1 verified revision pass ...\n", tag)
			}
			reviseTier := tier
			if res.Final.Tier == router.TierMetered && strings.EqualFold(strings.TrimSpace(reviseTier), router.TierLocal) {
				reviseTier = router.TierMetered
			}
			res, err = rt.RouteAndRun(ctx, router.RunRequest{
				CapabilityTag:          tag,
				Prompt:                 router.FormatWorkerRevisionPrompt(prompt, revRes),
				RecipeQuery:            prompt,
				ProviderID:             providerID,
				Model:                  model,
				Tier:                   reviseTier,
				WorkDir:                workDir,
				PruneBudgetTokens:      pruneBudget,
				UseAgentLoop:           true,
				MaxAgentTurns:          maxTurns,
				CompactionBudgetTokens: compactionBudget,
				RequireMCP:             requireMCP,
				DisableMCP:             noMCP,
				BypassMeteredShield:    noShield,
				ParentExecutionID:      revRes.Attempt.Execution.ID,
				ForceProprietaryTaint:  !revRes.Attempt.Execution.TrainingJudgeEligible || revRes.Attempt.Execution.ProprietaryLineage || revRes.Attempt.Execution.TOSClass == provenance.TOSProprietary,
				CaptureRecipe:          captureRecipe,
				RunVerification:        true,
				SandboxOverride:        sandboxMode,
				ShellMode:              normShell,
				ShellApprover:          cliApprover,
				ShellAllowStore:        allowStore,
				SkipQueryEmbedding:     noEmbed,
				DelegationTimeout:      delegationTimeout,
				OnToolCall:             logToolCall,
				OnEscalation:           logEscalation,
				OnOutboundBrief:        logOutbound,
			})
			if err != nil {
				return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(err), err)
			}
			if !structuredOut {
				a.printRunReport(res)
			}
		case router.ReviewVerdictEscalate:
			escTier := router.TierArchitect
			if !noShield && revRes.ReviewerKind == provenance.KindMeteredAPI {
				escTier = router.TierMetered
			}
			escReq := router.RunRequest{
				CapabilityTag:          tag,
				Prompt:                 router.FormatEscalatedTakeoverPrompt(prompt, revRes),
				RecipeQuery:            prompt,
				ProviderID:             router.ProviderAuto,
				Tier:                   escTier,
				WorkDir:                workDir,
				PruneBudgetTokens:      pruneBudget,
				UseAgentLoop:           true,
				MaxAgentTurns:          maxTurns,
				CompactionBudgetTokens: compactionBudget,
				RequireMCP:             requireMCP,
				DisableMCP:             noMCP,
				BypassMeteredShield:    noShield || escTier == router.TierArchitect,
				ParentExecutionID:      revRes.Attempt.Execution.ID,
				ForceProprietaryTaint:  true,
				CaptureRecipe:          captureRecipe,
				RunVerification:        true,
				SandboxOverride:        sandboxMode,
				ShellMode:              normShell,
				ShellApprover:          cliApprover,
				ShellAllowStore:        allowStore,
				SkipQueryEmbedding:     noEmbed,
				DelegationTimeout:      delegationTimeout,
				OnToolCall:             logToolCall,
				OnEscalation:           logEscalation,
				OnOutboundBrief:        logOutbound,
			}
			res, err = rt.RouteAndRun(ctx, escReq)
			if err != nil && escTier == router.TierMetered && !errors.Is(err, context.Canceled) {
				escReq.Tier = router.TierArchitect
				escReq.BypassMeteredShield = true
				res, err = rt.RouteAndRun(ctx, escReq)
			}
			if err != nil {
				return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(err), err)
			}
			if !structuredOut {
				a.printRunReport(res)
			}
		case router.ReviewVerdictHuman:
			if humanEsc != nil {
				reviewerTaintsSteering := !revRes.Attempt.Execution.TrainingJudgeEligible ||
					revRes.Attempt.Execution.ProprietaryLineage ||
					revRes.Attempt.Execution.TOSClass == provenance.TOSProprietary
				humanParentID := res.Final.Execution.ID
				humanForceTaint := res.Final.Execution.ProprietaryLineage || reviewerTaintsSteering
				if reviewerTaintsSteering && strings.TrimSpace(revRes.Attempt.Execution.ID) != "" {
					humanParentID = revRes.Attempt.Execution.ID
				}
				hq := agent.HumanQuestion{
					Reason:         router.HumanTriggerReviewHuman,
					Question:       "Peer reviewer flagged an architectural/policy decision requiring operator sign-off.",
					ContextSummary: strings.TrimSpace(revRes.Feedback),
				}
				hResp, hErr := humanEsc(ctx, hq)
				if hErr != nil {
					return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(hErr), hErr)
				}
				switch hResp.Action {
				case agent.HumanActionAbort:
					return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ExitDriftOrPolicy, agent.ErrHumanAborted)
				case agent.HumanActionCheckpoint:
					saved, path, sErr := router.SaveHumanCheckpoint(escDir, router.HumanEscalationCheckpoint{
						Trigger:             router.HumanTriggerReviewHuman,
						CapabilityTag:       tag,
						WorkDir:             workDir,
						OriginalPrompt:      prompt,
						RecipeQuery:         prompt,
						ProviderID:          res.Final.ProviderID,
						Model:               res.Final.Model,
						Tier:                res.Final.Tier,
						ExecutionMode:       execMode,
						ShellMode:           normShell,
						ReviewMode:          reviewMode,
						RunVerification:     runVerify,
						CaptureRecipe:       captureRecipe,
						BypassMeteredShield: noShield,
						ParentExecutionID:   humanParentID,
						Question:            hq,
						WorkerOutput:        res.Final.OutputText,
						ModifiedFiles:       res.Final.ModifiedFiles,
					}, a.now())
					if sErr != nil {
						return sErr
					}
					paused := &router.HumanEscalationPausedError{Checkpoint: saved, FilePath: path}
					printHumanCheckpointBanner(revDest, paused)
					return emitStructuredAndReportOut(res, stagedPaths, saved.ID, extraLocal, extraFrontier, ExitHumanCheckpoint, paused)
				case agent.HumanActionEscalate:
					res, err = rt.RouteAndRun(ctx, router.RunRequest{
						CapabilityTag:         tag,
						Prompt:                router.FormatEscalatedTakeoverPrompt(prompt, revRes),
						RecipeQuery:           prompt,
						ProviderID:            router.ProviderAuto,
						Tier:                  router.TierArchitect,
						WorkDir:               workDir,
						PruneBudgetTokens:     pruneBudget,
						UseAgentLoop:          true,
						MaxAgentTurns:         maxTurns,
						BypassMeteredShield:   true,
						ParentExecutionID:     revRes.Attempt.Execution.ID,
						ForceProprietaryTaint: true,
						CaptureRecipe:         captureRecipe,
						RunVerification:       true,
						SandboxOverride:       sandboxMode,
						ShellMode:             normShell,
						ShellApprover:         cliApprover,
						ShellAllowStore:       allowStore,
						SkipQueryEmbedding:    noEmbed,
						DelegationTimeout:     delegationTimeout,
						OnToolCall:            logToolCall,
						OnEscalation:          logEscalation,
						OnOutboundBrief:       logOutbound,
					})
					if err != nil {
						return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(err), err)
					}
					if !structuredOut {
						a.printRunReport(res)
					}
				default:
					if strings.TrimSpace(hResp.Reply) != "" {
						guidedPrompt := router.FormatResumedPrompt(router.HumanEscalationCheckpoint{
							Trigger:        router.HumanTriggerReviewHuman,
							OriginalPrompt: prompt,
							Question:       hq,
						}, hResp.Reply)
						res, err = rt.RouteAndRun(ctx, router.RunRequest{
							CapabilityTag:          tag,
							Prompt:                 guidedPrompt,
							RecipeQuery:            prompt,
							ProviderID:             providerID,
							Model:                  model,
							Tier:                   tier,
							WorkDir:                workDir,
							PruneBudgetTokens:      pruneBudget,
							UseAgentLoop:           true,
							MaxAgentTurns:          maxTurns,
							CompactionBudgetTokens: compactionBudget,
							BypassMeteredShield:    noShield,
							ParentExecutionID:      humanParentID,
							ForceProprietaryTaint:  humanForceTaint,
							CaptureRecipe:          captureRecipe,
							RunVerification:        true,
							SandboxOverride:        sandboxMode,
							ShellMode:              normShell,
							ShellApprover:          cliApprover,
							ShellAllowStore:        allowStore,
							SkipQueryEmbedding:     noEmbed,
							DelegationTimeout:      delegationTimeout,
							OnToolCall:             logToolCall,
							OnEscalation:           logEscalation,
							OnOutboundBrief:        logOutbound,
						})
						if err != nil {
							return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ResolveExitCode(err), err)
						}
						if !structuredOut {
							a.printRunReport(res)
						}
					}
				}
			}
		}
	}

	if !res.DryRun && strings.TrimSpace(emitFactsPath) != "" {
		if _, fErr := facts.ExtractAndWriteEmittedFacts(emitFactsPath, workDir, res.Final.OutputText, tag, a.now()); fErr != nil {
			return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ExitUsage, fErr)
		}
	}

	if !res.DryRun && runVerify && res.Final.Verification.Status == provenance.VerifyFailed {
		vErr := fmt.Errorf("verification failed: %s", res.Final.Verification.FailureExcerpt)
		a.maybeEnqueueOptInTelemetry(ctx, rtEnv, res, execMode, "verify_failed")
		if !nonInteractive && !structuredOut && a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "[tip] Bad outcome? Preview a scrubbed diagnostic report (zero auto-upload): %s feedback submit --last --dry-run\n", brand.AppName)
		}
		return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ExitVerifyFailed, vErr)
	}

	if !res.DryRun && shadowOverlay != nil && !shadowApproved {
		a.maybeEnqueueOptInTelemetry(ctx, rtEnv, res, execMode, "shadow_rejected")
		if nonInteractive && len(stagedPaths) > 0 {
			dErr := fmt.Errorf("drift detected: %d file modification(s) staged in shadow mode (%s)", len(stagedPaths), strings.Join(stagedPaths, ", "))
			return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ExitDriftOrPolicy, dErr)
		}
		if !nonInteractive && !structuredOut && len(stagedPaths) > 0 && a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "[tip] Bad proposal? Preview a scrubbed diagnostic report (zero auto-upload): %s feedback submit --last --category shadow_rejected --dry-run\n", brand.AppName)
		}
	} else if !res.DryRun {
		outcome := "completed"
		if shadowOverlay != nil && shadowApproved {
			outcome = "shadow_approved"
		} else if res.Final.Execution.VerifyStatus == provenance.VerifyPassed {
			outcome = "verify_passed"
		}
		a.maybeEnqueueOptInTelemetry(ctx, rtEnv, res, execMode, outcome)
	}

	return emitStructuredAndReportOut(res, stagedPaths, "", extraLocal, extraFrontier, ExitOK, nil)
}

func resultUsedFrontierArchitect(rt *router.Router, res router.RunResult) bool {
	if rt == nil || rt.Registry() == nil {
		return provenance.IsCLIDelegateKind(res.Plan.SelectedProvider.Kind)
	}
	checkID := func(id string) bool {
		if strings.TrimSpace(id) == "" {
			return false
		}
		spec, ok := rt.Registry().Spec(id)
		if !ok {
			return false
		}
		if provenance.IsCLIDelegateKind(spec.Kind) {
			return true
		}
		return spec.Kind == provenance.KindMeteredAPI && spec.EffectiveRole() == providers.RoleArchitect
	}
	for _, a := range res.Attempts {
		if checkID(a.ProviderID) {
			return true
		}
	}
	return checkID(res.Final.ProviderID) || rt.IsArchitectFrontierProvider(res.Plan.SelectedProvider)
}

func (a *App) runBatch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" batch", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var goal, workDir, architectProv, architectModel, planFile, cartridgeDir string
	var outputFlag, reportOutPath, factsPath, constraintsPath string
	var runVerify, captureRecipe, noEmbed, dryRun, noEscalate, noShield, allowPrereleaseFloor bool
	var ciFlag, nonInteractiveFlag bool
	var pruneBudget, maxBatchUnits, maxConcurrency, maxTurns int
	var batchTimeout time.Duration
	bindGlobalFlags(fs, &g)
	fs.StringVar(&goal, "goal", "", "Multi-file engineering goal to decompose and execute")
	fs.StringVar(&workDir, "work-dir", "", "Required target workspace directory")
	fs.BoolVar(&ciFlag, "ci", false, "Enforce headless CI lock (zero stdin reads, stateless zero-init fallback)")
	fs.BoolVar(&nonInteractiveFlag, "non-interactive", false, "Alias for --ci")
	fs.DurationVar(&batchTimeout, "timeout", 0, "Optional hard wall-clock timeout for the batch run (e.g. 15m)")
	fs.StringVar(&outputFlag, "output", OutputFormatText, "Stdout output format: text (default), json, sarif, or junit")
	fs.StringVar(&reportOutPath, "report-out", "", "Optional file path to write machine-readable batch report")
	fs.StringVar(&factsPath, "facts", "", "Optional upstream InfraFacts JSON/YAML file (`galtops.com/v1alpha1`)")
	fs.StringVar(&constraintsPath, "constraints", "", "Optional FinOps BudgetConstraints YAML/JSON file (`galtops.com/v1alpha1`)")
	fs.StringVar(&architectProv, "architect", router.ProviderAuto, "Architect backend (auto, frontier, or explicit provider ID)")
	fs.StringVar(&architectModel, "architect-model", "", "Optional model override for TurnCompleter Architect")
	fs.StringVar(&planFile, "plan-file", "", "Optional explicit BatchPlan JSON file (skips Stage 1 Architect call)")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.IntVar(&pruneBudget, "prune-budget", batcher.DefaultWorkerPruneBudget, "Token budget for deterministic workspace context pruning")
	fs.IntVar(&maxBatchUnits, "max-batch-units", batcher.DefaultMaxUnitsPerBatch, "Maximum file-disjoint frontier units coalesced per CLI call")
	fs.IntVar(&maxConcurrency, "concurrency", 0, "Parallel worker concurrency per DAG level (0 = auto provider/GPU-aware, 1 = sequential)")
	fs.IntVar(&maxTurns, "max-turns", 36, "Maximum multi-turn local agent iterations per work unit")
	fs.BoolVar(&runVerify, "verify", false, "Run Cartridge deterministic verification gates after unit/batch execution")
	fs.BoolVar(&captureRecipe, "capture-recipe", false, "Promote verified clean-room unit solutions into hybrid recipe cache")
	fs.BoolVar(&noEmbed, "no-embed", false, "Skip query/recipe vector embeddings")
	fs.BoolVar(&noShield, "no-shield", false, "Bypass metered OpenRouter quota-shield for this batch run")
	fs.BoolVar(&noEscalate, "no-escalate", false, "Disable escalating failed local units into frontier batches")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview DAG levels and file-disjoint frontier batches with zero LLM/DB side effects")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to run Cartridges matching its MAJOR.MINOR.PATCH floor")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("batch", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	outputFmt, err := NormalizeOutputFormat(outputFlag)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	structuredOut := outputFmt != OutputFormatText
	nonInteractive := ciFlag || nonInteractiveFlag

	if batchTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, batchTimeout)
		defer cancel()
	}

	if strings.TrimSpace(workDir) == "" || (strings.TrimSpace(goal) == "" && strings.TrimSpace(planFile) == "") {
		return WrapExitCode(ExitUsage, fmt.Errorf("usage: %s batch --goal \"<task>\" --work-dir <dir> [--architect auto|frontier|<id>] [--verify] [--dry-run]", brand.AppName))
	}

	var loadedFacts *facts.InfraFacts
	if strings.TrimSpace(factsPath) != "" {
		f, fErr := facts.LoadInfraFacts(factsPath)
		if fErr != nil {
			return WrapExitCode(ExitUsage, fErr)
		}
		loadedFacts = &f
	}
	var loadedConstraints *facts.BudgetConstraints
	if strings.TrimSpace(constraintsPath) != "" {
		bc, cErr := facts.LoadBudgetConstraints(constraintsPath)
		if cErr != nil {
			return WrapExitCode(ExitUsage, cErr)
		}
		loadedConstraints = &bc
	}
	if (loadedFacts != nil || loadedConstraints != nil) && strings.TrimSpace(goal) != "" {
		if ctxBlock := facts.FormatPromptContextBlock(loadedFacts, loadedConstraints); ctxBlock != "" {
			goal = ctxBlock + "\n\n### Batch Engineering Goal\n" + strings.TrimSpace(goal)
		}
	}

	var explicitPlan *batcher.BatchPlan
	if strings.TrimSpace(planFile) != "" {
		raw, err := os.ReadFile(planFile)
		if err != nil {
			return WrapExitCode(ExitUsage, fmt.Errorf("read --plan-file %q: %w", planFile, err))
		}
		parsed, err := batcher.ParseBatchPlanJSON(string(raw))
		if err != nil {
			return WrapExitCode(ExitUsage, fmt.Errorf("parse --plan-file %q: %w", planFile, err))
		}
		explicitPlan = &parsed
	}

	rtEnv, err := a.openRuntimeWithCI(ctx, g, nonInteractive)
	if err != nil {
		return err
	}
	defer rtEnv.close()
	if rtEnv.statelessCI && !flagWasPassed(fs, "no-embed") {
		noEmbed = true
	}

	rt, err := a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), workDir, allowPrereleaseFloor, cartridge.CommercialModeBatch)
	if err != nil {
		return err
	}
	b, err := batcher.New(rt)
	if err != nil {
		return err
	}

	var lastBeatNano atomic.Int64
	lastBeatNano.Store(time.Now().UnixNano())
	if !dryRun && a.Stderr != nil {
		stopBeat := startCLIHeartbeat(ctx, a.Stderr, &lastBeatNano)
		defer stopBeat()
	}

	res, err := b.Run(ctx, batcher.Request{
		Goal:                 goal,
		WorkDir:              workDir,
		Plan:                 explicitPlan,
		ArchitectProvider:    architectProv,
		ArchitectModel:       architectModel,
		ArchitectPruneBudget: pruneBudget,
		WorkerPruneBudget:    pruneBudget,
		MaxUnitsPerBatch:     maxBatchUnits,
		MaxConcurrency:       maxConcurrency,
		MaxAgentTurns:        maxTurns,
		RunVerification:      runVerify,
		CaptureRecipe:        captureRecipe,
		SkipQueryEmbedding:   noEmbed,
		BypassMeteredShield:  noShield,
		DisableEscalation:    noEscalate,
		DryRun:               dryRun,
	})

	exitCode := ExitOK
	if err != nil {
		exitCode = ResolveExitCode(err)
	} else if !res.DryRun && runVerify {
		for _, ur := range res.UnitResults {
			if ur.Execution.VerifyStatus == provenance.VerifyFailed {
				exitCode = ExitVerifyFailed
				err = fmt.Errorf("verification failed on batch unit %s (%s): %s", ur.Unit.ID, ur.Unit.CapabilityTag, ur.Execution.FailureExcerpt)
				break
			}
		}
	}

	ciBatchRep := buildCIBatchReport(res, exitCode, err)
	if strings.TrimSpace(reportOutPath) != "" {
		fileFmt := outputFmt
		if fileFmt == OutputFormatText {
			fileFmt = OutputFormatJSON
		}
		if rawRep, fErr := RenderCIBatchFormatted(fileFmt, ciBatchRep); fErr == nil {
			_ = WriteAtomicReportFile(reportOutPath, rawRep)
		}
	}
	if structuredOut {
		rawStdout, fErr := RenderCIBatchFormatted(outputFmt, ciBatchRep)
		if fErr != nil {
			return fErr
		}
		_, _ = a.Stdout.Write(rawStdout)
		if err != nil {
			return WrapSilentExitCode(exitCode, err)
		}
		return nil
	}
	if err != nil && len(res.UnitResults) == 0 {
		return WrapExitCode(exitCode, err)
	}
	a.printBatchReport(res)
	if err != nil {
		return WrapExitCode(exitCode, err)
	}
	return nil
}

func (a *App) runMCP(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return fmt.Errorf("usage: %s mcp serve [--transport stdio|http] [--listen 127.0.0.1:9091]", brand.AppName)
	}
	fs := flag.NewFlagSet(brand.AppName+" mcp serve", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var transport, listenAddr, cartridgeDir, authTokenEnv string
	var allowNonLoopback, allowPrereleaseFloor bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&transport, "transport", "stdio", "MCP server transport (stdio or http)")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:9091", "Listen address when --transport=http (loopback required by default)")
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Directory searched for Cartridge manifests (default: ~/.config/"+brand.AppName+"/cartridges + ./cartridges)")
	fs.StringVar(&authTokenEnv, "auth-token-env", "", "Optional environment/.env variable name requiring Authorization: Bearer <token> on HTTP MCP")
	fs.BoolVar(&allowNonLoopback, "allow-non-loopback", false, "Explicitly permit non-loopback HTTP bind addresses")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to load Cartridges matching its MAJOR.MINOR.PATCH floor")

	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("mcp serve", posArgs); err != nil {
		return err
	}
	if allowNonLoopback && strings.TrimSpace(authTokenEnv) == "" {
		return errors.New("mcp serve: --allow-non-loopback requires non-empty --auth-token-env <ENV_VAR>")
	}
	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		DaemonOrWebhook: true,
		TriggerSource:   "mcp_serve",
	})

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	srv := a.newMCPServer(rtEnv, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), allowPrereleaseFloor)

	switch strings.ToLower(strings.TrimSpace(transport)) {
	case "stdio":
		return srv.ServeStdio(ctx)

	case "http", "streamable_http":
		if !allowNonLoopback {
			if err := ensureLoopbackListenAddr(listenAddr); err != nil {
				return err
			}
		}
		handler := srv.HTTPHandler()
		if envKey := strings.TrimSpace(authTokenEnv); envKey != "" {
			secret := providers.ResolveEnv(envKey, rtEnv.dotEnv)
			if secret == "" {
				return fmt.Errorf("mcp serve: --auth-token-env %q resolved empty", envKey)
			}
			handler = requireBearerAuthMiddleware(handler, secret)
		}

		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			return fmt.Errorf("listen %q: %w", listenAddr, err)
		}
		defer ln.Close()

		httpSrv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		fmt.Fprintf(a.Stderr, "%s MCP Streamable HTTP server listening on http://%s/mcp\n", brand.AppName, ln.Addr().String())

		errCh := make(chan error, 1)
		go func() {
			errCh <- httpSrv.Serve(ln)
		}()

		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
			return nil
		case srvErr := <-errCh:
			if errors.Is(srvErr, http.ErrServerClosed) {
				return nil
			}
			return srvErr
		}

	default:
		return fmt.Errorf("unsupported --transport %q (expected stdio or http)", transport)
	}
}

func (a *App) newMCPServer(rtEnv *runtimeEnv, cartridgeDir string, explicitCartridgeFlag bool, allowPrereleaseFloor bool) *mcp.Server {
	return mcp.NewServer(mcp.ServerHandlers{
		CacheSearch: func(ctx context.Context, query string, capabilityTag string, limit int) (string, error) {
			return executeFormattedCacheSearch(ctx, rtEnv, query, capabilityTag, limit, false, false, nil)
		},
		PruneContext: func(ctx context.Context, workDir string, prompt string, budgetTokens int) (string, error) {
			if budgetTokens <= 0 {
				budgetTokens = pruner.DefaultBudgetTokens
			}
			var est pruner.TokenEstimator
			if rtEnv.tokenCounter != nil {
				primaryID := rtEnv.registry.Defaults().PrimaryLocal
				spec, _ := rtEnv.registry.Spec(primaryID)
				est = pruner.EstimatorFunc(func(c context.Context, txt string) int {
					ce, err := rtEnv.tokenCounter.CountText(c, primaryID, spec.DefaultModel, txt)
					if err != nil || ce.Tokens <= 0 {
						return pruner.DefaultEstimateTokens(txt)
					}
					return ce.Tokens
				})
			}
			res, err := pruner.Prune(ctx, pruner.Request{
				WorkDir:      workDir,
				Query:        prompt,
				BudgetTokens: budgetTokens,
				Estimator:    est,
			})
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("Token Budget: %d / %d (%d slices, backend=%s)\n\n%s",
				res.UsedTokens, res.BudgetTokens, len(res.Slices), res.SearchBackend, res.Rendered), nil
		},
		RunSpecialist: func(ctx context.Context, capabilityTag string, prompt string, workDir string, verifyRun bool, tier string) (string, error) {
			if verifyRun && strings.TrimSpace(workDir) == "" {
				return "", fmt.Errorf("%s_run_specialist: verify=true requires a non-empty work_dir", brand.AppName)
			}
			ctx = providers.WithSeatContext(ctx, providers.SeatContext{
				DaemonOrWebhook: true,
				TriggerSource:   "mcp_run_specialist",
			})
			rt, err := a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, explicitCartridgeFlag, workDir, allowPrereleaseFloor, cartridge.CommercialModeMCP)
			if err != nil {
				return "", err
			}
			useLoop := strings.TrimSpace(workDir) != ""
			res, err := rt.RouteAndRun(ctx, router.RunRequest{
				CapabilityTag:              capabilityTag,
				Prompt:                     prompt,
				Tier:                       tier,
				WorkDir:                    workDir,
				UseAgentLoop:               useLoop,
				AllowLazyCommercialReembed: true,
				RunVerification:            verifyRun && useLoop,
			})
			if err != nil {
				return "", err
			}
			var buf bytes.Buffer
			writeRunReport(&buf, res)
			return buf.String(), nil
		},
		ProvidersStatus: func(ctx context.Context) (string, error) {
			return formatProvidersTable(ctx, rtEnv, a.now())
		},
	})
}

func ensureLoopbackListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return fmt.Errorf("mcp serve: refusing non-loopback HTTP bind %q (use 127.0.0.1:<port> or pass --allow-non-loopback)", addr)
		}
		return nil
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("mcp serve: refusing wildcard HTTP bind %q (use 127.0.0.1:<port> or pass --allow-non-loopback)", addr)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("mcp serve: unable to verify loopback hostname %q (use 127.0.0.1:<port>)", host)
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return fmt.Errorf("mcp serve: hostname %q resolves to non-loopback IP %s (use 127.0.0.1:<port> or pass --allow-non-loopback)", host, ip)
		}
	}
	return nil
}

func requireBearerAuthMiddleware(next http.Handler, expectedToken string) http.Handler {
	want := []byte("Bearer " + expectedToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) printRunReport(res router.RunResult) {
	writeRunReportWithCounts(a.Stdout, res, 0, 0)
}

func (a *App) printRunReportWithCounts(res router.RunResult, extraLocal int, extraFrontier int) {
	writeRunReportWithCounts(a.Stdout, res, extraLocal, extraFrontier)
}

func writeRunReport(w io.Writer, res router.RunResult) {
	writeRunReportWithCounts(w, res, 0, 0)
}

func writeRunReportWithCounts(w io.Writer, res router.RunResult, extraLocal int, extraFrontier int) {
	p := res.Plan
	fmt.Fprintf(w, "=== Routing Decision ===\n")
	fmt.Fprintf(w, "  Cartridge:   %s (%s v%s, mode=%s, socket=%s)\n",
		p.Cartridge.Name(), p.Cartridge.CapabilityTag(), p.Cartridge.Manifest.Metadata.Version,
		p.Cartridge.Manifest.Runtime.Mode, p.Cartridge.Manifest.Runtime.BaseSocket,
	)
	fmt.Fprintf(w, "  Provider:    %s (kind=%s, tos_class=%s)\n",
		p.SelectedProvider.ID, p.SelectedProvider.Kind, p.SelectedProvider.TOSClass,
	)
	fmt.Fprintf(w, "  Model:       %s\n", p.SelectedModel)
	fmt.Fprintf(w, "  Reason:      %s\n", p.RoutingReason)
	if p.MeteredShieldProvider != nil {
		fmt.Fprintf(w, "  QuotaShield: %s (metered cloud burst before subscription CLI)\n", p.MeteredShieldProvider.ID)
	}
	if p.EscalationProvider != nil {
		fmt.Fprintf(w, "  Escalation:  %s (fallback ready)\n", p.EscalationProvider.ID)
	}

	fmt.Fprintf(w, "\n=== Hybrid Cache Hits (%d) ===\n", len(p.CacheHits))
	for i, h := range p.CacheHits {
		fmt.Fprintf(w, "  %d. %s [rrf=%.5f fts=#%d vec=#%d license=%s lineage_tainted=%v]\n",
			i+1, h.Recipe.Title, h.RRFScore, h.FTSRank, h.VecRank, h.Recipe.SourceLicense, h.Recipe.ProprietaryLineage,
		)
	}

	if res.DryRun {
		d := p.PreviewProvenance
		fmt.Fprintf(w, "\n=== Projected Clean-Room Provenance (DRY-RUN) ===\n")
		fmt.Fprintf(w, "  TOS Class:    %s (proprietary_lineage=%v)\n", d.TOSClass, d.ProprietaryLineage)
		fmt.Fprintf(w, "  License:      %s\n", d.SourceLicense)
		fmt.Fprintf(w, "  Verify:       %s (trainable=%v)\n", d.VerifyStatus, d.Trainable)
		fmt.Fprintf(w, "  Token Usage:  0 prompt / 0 output / 0 cached (dry-run; no model invoked)\n")
		return
	}

	f := res.Final
	e := f.Execution
	fmt.Fprintf(w, "\n=== Execution & Clean-Room Provenance ===\n")
	fmt.Fprintf(w, "  Executed Via: %s (model=%s, tier=%s, escalated=%v, attempts=%d, turns=%d, latency=%dms)\n",
		f.ProviderID, f.Model, f.Tier, res.Escalated, len(res.Attempts), maxInt(1, f.AgentTurns), f.LatencyMS,
	)
	if f.Usage.EstCostUSD > 0 {
		fmt.Fprintf(w, "  Token Usage:  %d prompt (%d cached) / %d output (estimated=%v, cost=$%.6f)\n",
			f.Usage.PromptTokens, f.Usage.CachedTokens, f.Usage.OutputTokens, f.Usage.Estimated, f.Usage.EstCostUSD,
		)
	} else {
		fmt.Fprintf(w, "  Token Usage:  %d prompt (%d cached) / %d output (estimated=%v)\n",
			f.Usage.PromptTokens, f.Usage.CachedTokens, f.Usage.OutputTokens, f.Usage.Estimated,
		)
	}
	if len(f.ModifiedFiles) > 0 {
		fmt.Fprintf(w, "  Edited Files: %s\n", strings.Join(f.ModifiedFiles, ", "))
	}
	fmt.Fprintf(w, "  Verification: %s (verified_pass=%v)\n", e.VerifyStatus, e.VerifiedPass)
	if e.FailureExcerpt != "" {
		fmt.Fprintf(w, "  Failure Note: %s\n", e.FailureExcerpt)
	}
	fmt.Fprintf(w, "  Provenance:   tos_class=%s proprietary_lineage=%v license=%s trainable=%v\n",
		e.TOSClass, e.ProprietaryLineage, e.SourceLicense, e.Trainable,
	)
	if e.CommercialCartridgeRef != "" {
		if e.CommercialBundleSerial != "" {
			fmt.Fprintf(w, "  Commercial:   %s (serial=%s)\n", e.CommercialCartridgeRef, e.CommercialBundleSerial)
		} else {
			fmt.Fprintf(w, "  Commercial:   %s\n", e.CommercialCartridgeRef)
		}
	}
	if f.CapturedRecipeID != "" {
		fmt.Fprintf(w, "  Captured ID:  %s (promoted to hybrid recipe cache)\n", f.CapturedRecipeID)
		slug := strings.TrimSpace(f.CapturedRecipeSlug)
		if slug == "" && p.Cartridge != nil {
			slug = router.FormatRecipeSlug(p.Cartridge.Name(), "", e.PromptText, f.CapturedRecipeID)
		}
		if slug != "" {
			fmt.Fprintf(w, "Cached recipe -> %s\n", slug)
		}
	}
	cleanOut, _ := pruner.SanitizeContextText(f.OutputText)
	fmt.Fprintf(w, "\n=== Response ===\n%s\n", cleanOut)
	fmt.Fprintln(w, formatRunOneLineSummary(res, extraLocal, extraFrontier))
}

func (a *App) printBatchReport(res batcher.Result) {
	fmt.Fprintf(a.Stdout, "=== Hierarchical Batch Plan (%d units across %d DAG level(s)) ===\n",
		len(res.Plan.Units), len(res.Levels),
	)
	fmt.Fprintf(a.Stdout, "  Goal: %s\n", res.Plan.Goal)
	if res.ArchitectProviderID != "" {
		fmt.Fprintf(a.Stdout, "  Architect: %s (model=%s, exec=%s)\n",
			res.ArchitectProviderID, res.ArchitectModel, res.ArchitectExecutionID,
		)
	}
	for lvlIdx, units := range res.Levels {
		ids := make([]string, len(units))
		for i, u := range units {
			ids[i] = fmt.Sprintf("%s(%s/%s)", u.ID, u.CapabilityTag, u.TierHint)
		}
		fmt.Fprintf(a.Stdout, "  Level %d: %s\n", lvlIdx, strings.Join(ids, ", "))
	}
	if len(res.PlannedFrontierBatches) > 0 {
		fmt.Fprintf(a.Stdout, "\n=== Planned Disjoint Frontier Batches (%d) ===\n", len(res.PlannedFrontierBatches))
		for _, pb := range res.PlannedFrontierBatches {
			fmt.Fprintf(a.Stdout, "  Level %d: units=[%s] files=[%s]\n",
				pb.Level, strings.Join(pb.UnitIDs, ", "), strings.Join(pb.TargetFiles, ", "),
			)
		}
	}

	if res.DryRun {
		fmt.Fprintf(a.Stdout, "\n=== Dry-Run Summary ===\n")
		fmt.Fprintf(a.Stdout, "  Projected Cold-Start Tokens Saved: %d (no model or SQLite writes executed)\n", res.ColdStartTokensSaved)
		return
	}

	fmt.Fprintf(a.Stdout, "\n=== Execution & Amortization Summary ===\n")
	fmt.Fprintf(a.Stdout, "  Parallel Waves:     %d (peak concurrent workers: %d)\n",
		res.ParallelWaves, maxInt(1, res.MaxObservedConcurrency),
	)
	fmt.Fprintf(a.Stdout, "  Frontier CLI Calls: %d subprocess(es) for %d unit(s) (cold-start saved: %d tokens)\n",
		res.FrontierSubprocessInvocations, res.CoalescedFrontierUnits, res.ColdStartTokensSaved,
	)
	fmt.Fprintf(a.Stdout, "  Total Token Usage:  %d prompt (%d cached) / %d output\n\n",
		res.TotalUsage.PromptTokens, res.TotalUsage.CachedTokens, res.TotalUsage.OutputTokens,
	)

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "LEVEL\tUNIT\tTAG\tTIER\tPROVIDER\tVERIFY\tLICENSE\tTRAINABLE\tRECIPE")
	for _, ur := range res.UnitResults {
		recID := "-"
		if ur.CapturedRecipeID != "" {
			recID = ur.CapturedRecipeID
		}
		tierLabel := ur.ExecutedTier
		if ur.BatchID != "" {
			tierLabel = fmt.Sprintf("%s[%s]", ur.ExecutedTier, ur.BatchID)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%v\t%s\n",
			ur.Level, ur.Unit.ID, ur.Unit.CapabilityTag, tierLabel,
			ur.ProviderID, ur.Execution.VerifyStatus,
			ur.Execution.SourceLicense, ur.Execution.Trainable, recID,
		)
	}
	_ = tw.Flush()
}

type runtimeEnv struct {
	configDir    string
	allowHome    bool
	statelessCI  bool
	ephemeralDir string
	dotEnv       map[string]string
	fileCfg      *providers.FileConfig
	policy       *policy.FileConfig
	store        *store.SQLite
	registry     *providers.Registry
	oracle       *tokenizer.OracleClient
	tokenCounter *tokenizer.ThreeTierCounter
}

func (r *runtimeEnv) close() {
	if r == nil {
		return
	}
	if r.store != nil {
		_ = r.store.Close()
	}
	if r.ephemeralDir != "" {
		_ = os.RemoveAll(r.ephemeralDir)
	}
}

func startCLIHeartbeat(ctx context.Context, errOut io.Writer, lastActivityNano *atomic.Int64) func() {
	started := time.Now()
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				last := time.Unix(0, lastActivityNano.Load())
				if now.Sub(last) >= 14*time.Second {
					elapsed := int(now.Sub(started).Round(time.Second).Seconds())
					fmt.Fprintf(errOut, "[heartbeat] %s turn in progress (%ds elapsed) ...\n", brand.AppName, elapsed)
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
}

func (a *App) openRuntimeWithCI(ctx context.Context, g globalOpts, ciFlag bool) (*runtimeEnv, error) {
	cfgDir, err := resolveConfigDir(g.configDir)
	if err == nil {
		provPath := filepath.Join(cfgDir, brand.DefaultProvidersFileName)
		if _, statErr := os.Stat(provPath); errors.Is(statErr, os.ErrNotExist) {
			isCI, _ := providers.DetectCIEnvironment()
			if ciFlag || isCI {
				return a.openStatelessCIRuntime(ctx, g)
			}
		}
	}
	return a.openRuntime(ctx, g)
}

func (a *App) openRuntime(ctx context.Context, g globalOpts) (*runtimeEnv, error) {
	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return nil, err
	}
	provPath := filepath.Join(cfgDir, brand.DefaultProvidersFileName)
	polPath := filepath.Join(cfgDir, brand.DefaultPolicyFileName)
	dbTarget, err := resolveRuntimeDBPath(cfgDir, g.dbPath)
	if err != nil {
		return nil, err
	}
	dbPath := dbTarget.Path

	if _, err := os.Stat(provPath); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("workspace not initialized (%s missing); run `%s init` first", provPath, brand.AppName)
	}

	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	dotEnv, err := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if err != nil {
		return nil, err
	}
	fileCfg, err := providers.LoadConfigFile(provPath)
	if err != nil {
		return nil, err
	}
	polCfg, err := policy.LoadOrDefault(polPath)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(ctx, store.Config{
		Path:          dbPath,
		EmbedModel:    fileCfg.Defaults.EmbedModel,
		EmbedDim:      fileCfg.Defaults.EmbedDim,
		LicensePolicy: polCfg.Provenance,
	})
	if err != nil {
		return nil, fmt.Errorf("open sqlite store %q: %w", dbPath, err)
	}

	if err := syncProvidersToStore(ctx, st, fileCfg); err != nil {
		_ = st.Close()
		return nil, err
	}

	recs, err := st.ListProviders(ctx)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	recMap := make(map[string]store.ProviderRecord, len(recs))
	for _, r := range recs {
		recMap[r.ID] = r
	}

	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		DotEnv:                dotEnv,
		CommercialMode:        polCfg.CommercialModeEnabled(),
		AllowUserCLIDelegate:  polCfg.UserCLIDelegateEnabled(),
		AllowedCLIDelegates:   polCfg.AllowedCLIDelegates,
		RequirePaidAPIBilling: polCfg.RequirePaidAPIBilling,
		RequireZDR:            polCfg.RequireZDR,
		ProvenancePolicy:      polCfg.Provenance,
		StoreRecords:          recMap,
		Now:                  a.now(),
		NowFunc:              a.now,
		SpendState: func(c context.Context, provID string) (providers.MeteredSpendState, error) {
			p, pErr := st.GetProvider(c, provID)
			if pErr != nil {
				return providers.MeteredSpendState{}, pErr
			}
			return providers.MeteredSpendState{
				Enabled:           p.Enabled,
				MonthlyCapUSD:     p.MonthlyCapUSD,
				EffectiveSpentUSD: p.EffectiveSpendUSD(a.now()),
				SpendMonth:        p.SpendMonth,
			}, nil
		},
		ReserveSpend: func(c context.Context, provID string, ts time.Time, reserveUSD float64) (providers.MeteredSpendState, error) {
			p, rErr := st.ReserveProviderSpend(c, provID, ts, reserveUSD)
			if rErr != nil {
				return providers.MeteredSpendState{}, rErr
			}
			return providers.MeteredSpendState{
				Enabled:           p.Enabled,
				MonthlyCapUSD:     p.MonthlyCapUSD,
				EffectiveSpentUSD: p.EffectiveSpendUSD(ts),
				SpendMonth:        p.SpendMonth,
			}, nil
		},
		ReconcileSpend: func(c context.Context, provID string, reservedMonth string, ts time.Time, reservedUSD float64, actualUSD float64) error {
			return st.ReconcileProviderSpend(c, provID, reservedMonth, ts, reservedUSD, actualUSD)
		},
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}

	oracle, err := buildOracleClient(cfgDir, fileCfg, dotEnv)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	counter := tokenizer.NewThreeTierCounter(tokenizer.ThreeTierConfig{
		Oracle:              oracle,
		Calibration:         st,
		AllowAutoFetchVocab: oracle != nil && oracle.BaseURL != "",
	})

	rtOut := &runtimeEnv{
		configDir:    cfgDir,
		allowHome:    allowHome,
		dotEnv:       dotEnv,
		fileCfg:      fileCfg,
		policy:       polCfg,
		store:        st,
		registry:     reg,
		oracle:       oracle,
		tokenCounter: counter,
	}
	a.maybeEmitCLIDelegateComplianceNotice(rtOut)
	return rtOut, nil
}

func (a *App) maybeEmitCLIDelegateComplianceNotice(rtEnv *runtimeEnv) {
	if a == nil || rtEnv == nil || rtEnv.policy == nil || rtEnv.registry == nil {
		return
	}
	if !rtEnv.policy.CommercialModeEnabled() || !rtEnv.policy.UserCLIDelegateEnabled() {
		return
	}
	ids := rtEnv.registry.EnabledCLIDelegateIDs()
	if len(ids) == 0 {
		return
	}
	ackPath := filepath.Join(rtEnv.configDir, brand.CLIDelegateNoticeAckFileName)
	if _, err := os.Stat(ackPath); err == nil {
		return
	}
	if a.Stderr != nil {
		fmt.Fprintln(a.Stderr, providers.OneLineComplianceNotice(ids))
	}
	_ = os.WriteFile(ackPath, []byte(a.now().Format(time.RFC3339)+"\n"), 0o600)
}

func (a *App) openTokenizerSupport(
	ctx context.Context,
	g globalOpts,
	requestedProvID string,
	allowFetch bool,
) (*tokenizer.ThreeTierCounter, *tokenizer.OracleClient, string, func(), error) {
	rtEnv, err := a.openRuntime(ctx, g)
	if err == nil {
		provID := strings.TrimSpace(requestedProvID)
		if provID == "" {
			provID = rtEnv.registry.Defaults().PrimaryLocal
		}
		counter := tokenizer.NewThreeTierCounter(tokenizer.ThreeTierConfig{
			Oracle:              rtEnv.oracle,
			Calibration:         rtEnv.store,
			AllowAutoFetchVocab: allowFetch && rtEnv.oracle != nil && rtEnv.oracle.BaseURL != "",
		})
		return counter, rtEnv.oracle, provID, func() { _ = rtEnv.store.Close() }, nil
	}

	cfgDir, dirErr := resolveConfigDir(g.configDir)
	if dirErr != nil {
		cfgDir = os.TempDir()
	}
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	dotEnv, envErr := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if envErr != nil {
		return nil, nil, "", func() {}, envErr
	}
	oracle, err := buildOracleClient(cfgDir, nil, dotEnv)
	if err != nil {
		return nil, nil, "", func() {}, err
	}
	counter := tokenizer.NewThreeTierCounter(tokenizer.ThreeTierConfig{
		Oracle:              oracle,
		AllowAutoFetchVocab: allowFetch && oracle != nil && oracle.BaseURL != "",
	})
	return counter, oracle, strings.TrimSpace(requestedProvID), func() {}, nil
}

func buildOracleClient(cfgDir string, fileCfg *providers.FileConfig, dotEnv map[string]string) (*tokenizer.OracleClient, error) {
	baseURL := ""
	apiKey := ""
	var caOpts providers.CustomCAOptions
	matchedPrimarySpec := false
	if fileCfg != nil {
		primary := strings.TrimSpace(fileCfg.Defaults.PrimaryLocal)
		for _, p := range fileCfg.Providers {
			if p.ID == primary && p.Kind == provenance.KindLocal {
				baseURL = strings.TrimSpace(p.BaseURL)
				apiKey = providers.ResolveEnv(p.APIKeyEnv, dotEnv)
				caOpts = providers.ResolveProviderCAOptions(p, dotEnv)
				matchedPrimarySpec = true
				break
			}
		}
	}
	if baseURL == "" {
		baseURL = providers.ResolveEnv("GALTFORGE_BASE_URL", dotEnv)
	}
	if baseURL == "" {
		if root := providers.ResolveEnv("GALTFORGE_URL", dotEnv); root != "" {
			baseURL = strings.TrimRight(root, "/") + "/v1"
		}
	}
	if baseURL == "" {
		baseURL = providers.ResolveEnv("INSIGHTFORGE_BASE_URL", dotEnv)
	}
	if baseURL == "" {
		if root := providers.ResolveEnv("INSIGHTFORGE_URL", dotEnv); root != "" {
			baseURL = strings.TrimRight(root, "/") + "/v1"
		}
	}
	if apiKey == "" {
		apiKey = providers.ResolveEnv("GALTFORGE_API_KEY", dotEnv)
	}
	if apiKey == "" {
		apiKey = providers.ResolveEnv("INSIGHTFORGE_API_KEY", dotEnv)
	}
	if !matchedPrimarySpec {
		caOpts = providers.ResolveCompanionCAOptions("", true, dotEnv)
	}
	hc, err := providers.WrapHTTPClientWithCA(nil, 45*time.Second, caOpts)
	if err != nil {
		return nil, err
	}
	return tokenizer.NewOracleClient(tokenizer.OracleConfig{
		BaseURL:    baseURL,
		APIKey:     apiKey,
		CacheDir:   filepath.Join(cfgDir, vocabCacheSubdir),
		HTTPClient: hc,
	}), nil
}

func (a *App) cartridgeWarningWriter() func(string) {
	return func(msg string) {
		if a != nil && a.Stderr != nil && strings.TrimSpace(msg) != "" {
			fmt.Fprintln(a.Stderr, msg)
		}
	}
}

func (a *App) cartridgeLoadOptions(allowPrereleaseFloor bool) cartridge.LoadOptions {
	return cartridge.LoadOptions{
		AllowPrereleaseFloor: allowPrereleaseFloor,
		Now:                  a.now(),
		OnWarning:            a.cartridgeWarningWriter(),
	}
}

func (a *App) newRouterFromEnv(rtEnv *runtimeEnv, cartridgeDir, workDir string) (*router.Router, error) {
	return a.newRouterFromEnvWithFlags(rtEnv, cartridgeDir, strings.TrimSpace(cartridgeDir) != "", workDir)
}

func (a *App) newRouterFromEnvWithFlags(rtEnv *runtimeEnv, cartridgeDir string, explicitCartridgeFlag bool, workDir string) (*router.Router, error) {
	return a.newRouterFromEnvWithFloor(rtEnv, cartridgeDir, explicitCartridgeFlag, workDir, false)
}

func (a *App) newRouterFromEnvWithFloor(rtEnv *runtimeEnv, cartridgeDir string, explicitCartridgeFlag bool, workDir string, allowPrereleaseFloor bool) (*router.Router, error) {
	return a.newRouterFromEnvWithMode(rtEnv, cartridgeDir, explicitCartridgeFlag, workDir, allowPrereleaseFloor, "")
}

func (a *App) newRouterFromEnvWithMode(rtEnv *runtimeEnv, cartridgeDir string, explicitCartridgeFlag bool, workDir string, allowPrereleaseFloor bool, commercialMode string) (*router.Router, error) {
	searchDirs, err := resolveCartridgeSearchDirs(rtEnv.configDir, cartridgeDir, explicitCartridgeFlag, rtEnv.allowHome)
	if err != nil {
		return nil, err
	}

	projName := "default"
	if wd := strings.TrimSpace(workDir); wd != "" {
		if abs, err := filepath.Abs(wd); err == nil {
			projName = filepath.Base(abs)
		}
	} else if cwd, err := os.Getwd(); err == nil {
		projName = filepath.Base(cwd)
	}

	return router.New(router.Config{
		Store:                 rtEnv.store,
		Registry:              rtEnv.registry,
		TokenCounter:          rtEnv.tokenCounter,
		Policy:                rtEnv.policy,
		DotEnv:                rtEnv.dotEnv,
		CartridgeDirs:         searchDirs,
		ConfigDir:             rtEnv.configDir,
		CommercialRuntimeMode: commercialMode,
		AllowPrereleaseFloor:  allowPrereleaseFloor,
		OnCartridgeWarning:    a.cartridgeWarningWriter(),
		ProjectName:           projName,
		NowFunc:               a.now,
	})
}

func (a *App) now() time.Time {
	if a.NowFunc != nil {
		return a.NowFunc().UTC()
	}
	return time.Now().UTC()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func syncProvidersToStore(ctx context.Context, st *store.SQLite, cfg *providers.FileConfig) error {
	configured := make(map[string]struct{}, len(cfg.Providers))
	for _, spec := range cfg.Providers {
		configured[spec.ID] = struct{}{}
		rec, err := spec.ToStoreRecord()
		if err != nil {
			return fmt.Errorf("convert provider %q: %w", spec.ID, err)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			return fmt.Errorf("sync provider %q: %w", spec.ID, err)
		}
	}
	// Disable any historical provider rows removed from providers.yaml (without
	// deleting them, preserving foreign-key integrity on historical executions).
	existing, err := st.ListProviders(ctx)
	if err != nil {
		return fmt.Errorf("list existing providers: %w", err)
	}
	for _, rec := range existing {
		if _, ok := configured[rec.ID]; !ok && rec.Enabled {
			rec.Enabled = false
			if err := st.UpsertProvider(ctx, rec); err != nil {
				return fmt.Errorf("retire removed provider %q: %w", rec.ID, err)
			}
		}
	}
	return nil
}

const disabledBYOKProvidersYAMLBlock = `
  - id: chatgpt_api
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: architect
    tos_class: proprietary
    enabled: false
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
    default_model: gpt-5
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: anthropic_api
    kind: metered_api
    byok: true
    api_format: anthropic_messages
    role: architect
    tos_class: proprietary
    enabled: false
    base_url: https://api.anthropic.com/v1
    api_key_env: ANTHROPIC_API_KEY
    default_model: claude-sonnet-4-20250514
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: google_gemini_api
    kind: metered_api
    byok: true
    api_format: google_gemini
    role: architect
    tos_class: proprietary
    enabled: false
    base_url: https://generativelanguage.googleapis.com/v1beta
    api_key_env: GEMINI_API_KEY
    default_model: gemini-2.5-pro
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: xai_grok_api
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: architect
    tos_class: proprietary
    enabled: false
    base_url: https://api.x.ai/v1
    api_key_env: XAI_API_KEY
    default_model: grok-4
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: cursor_cloud_api
    kind: metered_api
    byok: true
    api_format: cursor_cloud_agents
    role: architect
    tos_class: proprietary
    enabled: false
    base_url: https://api.cursor.com
    api_key_env: CURSOR_API_KEY
    default_model: default
    monthly_cap_usd: 0.0
    cold_start_toks: 0
`

const commercialTier2AndTier3YAMLBlock = `
  # Tier-2 Opt-In 1-Human-1-Seat CLI Delegates (disabled by default in commercial_mode)
  - id: google_agy
    kind: user_cli_delegate
    tos_class: proprietary
    enabled: false
    cold_start_toks: 1200
    command: ["agy", "--mode", "accept-edits", "--output-format", "json", "-p"]
    stdin_prompt: false
    output_format: agy_json

  - id: cursor_agent
    kind: user_cli_delegate
    tos_class: proprietary
    enabled: false
    cold_start_toks: 1500
    command: ["agent", "-p", "--allow", "Read", "--allow", "Edit", "--allow", "Write", "--allow", "Glob", "--allow", "Grep", "--output-format", "json"]
    stdin_prompt: true
    output_format: cursor_json

  - id: claude_cli
    kind: user_cli_delegate
    tos_class: proprietary
    enabled: false
    # expires_at: "2027-01-02T23:59:59Z"
    cold_start_toks: 1800
    command: ["claude", "-p", "--permission-mode", "acceptEdits", "--output-format", "json"]
    stdin_prompt: true
    output_format: claude_json

  - id: chatgpt_cli
    kind: user_cli_delegate
    tos_class: proprietary
    enabled: false
    cold_start_toks: 1400
    command: ["codex", "exec", "--full-auto", "--ephemeral", "--json"]
    stdin_prompt: false
    output_format: codex_jsonl

  # Tier-3 Commercial BYOK APIs (activate dynamically when user supplies their own API key)
  - id: openrouter
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: shield
    tos_class: proprietary
    enabled: true
    base_url: https://openrouter.ai/api/v1
    api_key_env: OPENROUTER_API_KEY
    default_model: deepseek/deepseek-chat
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: chatgpt_api
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
    default_model: gpt-5
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: anthropic_api
    kind: metered_api
    byok: true
    api_format: anthropic_messages
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: https://api.anthropic.com/v1
    api_key_env: ANTHROPIC_API_KEY
    default_model: claude-sonnet-4-20250514
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: google_gemini_api
    kind: metered_api
    byok: true
    api_format: google_gemini
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: https://generativelanguage.googleapis.com/v1beta
    api_key_env: GEMINI_API_KEY
    default_model: gemini-2.5-pro
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: xai_grok_api
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: https://api.x.ai/v1
    api_key_env: XAI_API_KEY
    default_model: grok-4
    monthly_cap_usd: 0.0
    cold_start_toks: 0

  - id: cursor_cloud_api
    kind: metered_api
    byok: true
    api_format: cursor_cloud_agents
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: https://api.cursor.com
    api_key_env: CURSOR_API_KEY
    default_model: default
    monthly_cap_usd: 0.0
    cold_start_toks: 0
`

type companionInitProfile struct {
	configured      bool
	providerID      string
	backend         string
	baseURL         string
	apiKeyEnv       string
	rawPrefixHeader string
	defaultModel    string
	embedModel      string
	embedDim        int
}

func resolveCompanionInitProfile(dotEnv map[string]string) companionInitProfile {
	resolveURL := func(baseKey, rootKey string) string {
		if u := strings.TrimSpace(providers.ResolveEnv(baseKey, dotEnv)); u != "" {
			return u
		}
		if r := strings.TrimSpace(providers.ResolveEnv(rootKey, dotEnv)); r != "" {
			return strings.TrimRight(r, "/") + "/v1"
		}
		return ""
	}
	resolveDim := func(dimKey string) int {
		if raw := strings.TrimSpace(providers.ResolveEnv(dimKey, dotEnv)); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= 8192 {
				return parsed
			}
		}
		return 1024
	}
	firstOrDefault := func(val, fallback string) string {
		if strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
		return fallback
	}

	// 1. GaltForge companion config (strictly from user-configured env/.env — zero hardcoded hostnames!).
	if gfURL := resolveURL("GALTFORGE_BASE_URL", "GALTFORGE_URL"); gfURL != "" && providers.ResolveEnv("GALTFORGE_API_KEY", dotEnv) != "" {
		gfDefaultModel := firstOrDefault(
			providers.ResolveEnv("GALTFORGE_DEFAULT_MODEL", dotEnv),
			firstOrDefault(
				providers.ResolveEnv("GALTFORGE_MODEL_CODER", dotEnv),
				firstOrDefault(providers.ResolveEnv("GALTFORGE_MODEL_DAILY", dotEnv), "qwen3.8:27b"),
			),
		)
		return companionInitProfile{
			configured:      true,
			providerID:      "galtforge_local",
			backend:         "galtforge",
			baseURL:         gfURL,
			apiKeyEnv:       "GALTFORGE_API_KEY",
			rawPrefixHeader: "X-GaltForge-Raw",
			defaultModel:    gfDefaultModel,
			embedModel:      firstOrDefault(providers.ResolveEnv("GALTFORGE_EMBED_MODEL", dotEnv), "qwen3-embedding:0.6b"),
			embedDim:        resolveDim("GALTFORGE_EMBED_DIM"),
		}
	}

	// 2. Backward-compatible InsightForge companion config when BOTH URL and key are configured in env/.env.
	if ifURL := resolveURL("INSIGHTFORGE_BASE_URL", "INSIGHTFORGE_URL"); ifURL != "" && providers.ResolveEnv("INSIGHTFORGE_API_KEY", dotEnv) != "" {
		return companionInitProfile{
			configured:      true,
			providerID:      "insightforge_local",
			backend:         "insightforge",
			baseURL:         ifURL,
			apiKeyEnv:       "INSIGHTFORGE_API_KEY",
			rawPrefixHeader: "X-InsightForge-Raw",
			defaultModel:    firstOrDefault(providers.ResolveEnv("INSIGHTFORGE_DEFAULT_MODEL", dotEnv), "qwen3.8:27b"),
			embedModel:      firstOrDefault(providers.ResolveEnv("INSIGHTFORGE_EMBED_MODEL", dotEnv), "qwen3-embedding:0.6b"),
			embedDim:        resolveDim("INSIGHTFORGE_EMBED_DIM"),
		}
	}

	return companionInitProfile{}
}

func buildInitialProvidersYAML(srcPath string, dotEnv map[string]string, commercialInit bool) ([]byte, error) {
	if trimmed := strings.TrimSpace(srcPath); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read --providers %q: %w", trimmed, err)
		}
		if _, err := providers.ParseConfig(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}

	comp := resolveCompanionInitProfile(dotEnv)

	if commercialInit {
		var tier1Header string
		if comp.configured {
			tier1Header = fmt.Sprintf(`version: 1

defaults:
  primary_local: %s
  embed_provider: %s
  embed_model: %q
  embed_dim: %d

providers:
  - id: %s
    kind: local
    backend: %s
    tos_class: open_permissive
    enabled: true
    base_url: %q
    api_key_env: %s
    default_model: %q
    dual_gpu_models:
      - qwen3.6:35b
      - qwen3.8:27b-q5
      - gemma4:26b
    embed_model: %q
    cold_start_toks: 0
    raw_prefix_header: %q

  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: false
    base_url: http://localhost:11434/v1
    default_model: qwen3.5:9b
    embed_model: nomic-embed-text
    cold_start_toks: 0
`, comp.providerID, comp.providerID, comp.embedModel, comp.embedDim,
				comp.providerID, comp.backend, comp.baseURL, comp.apiKeyEnv, comp.defaultModel, comp.embedModel, comp.rawPrefixHeader)
		} else {
			tier1Header = `version: 1

defaults:
  primary_local: ollama_local
  embed_provider: ollama_local
  embed_model: nomic-embed-text
  embed_dim: 768

providers:
  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: http://localhost:11434/v1
    default_model: qwen3.5:9b
    embed_model: nomic-embed-text
    cold_start_toks: 0
`
		}
		raw := []byte(tier1Header + commercialTier2AndTier3YAMLBlock)
		if _, err := providers.ParseConfig(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}

	// Auto-configure GaltForge (or legacy InsightForge) as primary_local ONLY when
	// both its base URL and API key are explicitly configured in env/.env.
	// Otherwise default cleanly to standard open-source Ollama (http://localhost:11434/v1).
	if comp.configured {
		yamlText := fmt.Sprintf(`version: 1

defaults:
  primary_local: %s
  embed_provider: %s
  embed_model: %q
  embed_dim: %d

providers:
  - id: %s
    kind: local
    backend: %s
    tos_class: open_permissive
    enabled: true
    base_url: %q
    api_key_env: %s
    default_model: %q
    dual_gpu_models:
      - qwen3.6:35b
      - qwen3.8:27b-q5
      - gemma4:26b
    embed_model: %q
    cold_start_toks: 0
    raw_prefix_header: %q

  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: false
    base_url: http://localhost:11434/v1
    default_model: qwen3.5:9b
    embed_model: nomic-embed-text
    cold_start_toks: 0

  - id: google_agy
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1200
    command: ["agy", "--mode", "accept-edits", "--output-format", "json", "-p"]
    stdin_prompt: false
    output_format: agy_json

  - id: cursor_agent
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1500
    command: ["agent", "-p", "--allow", "Read", "--allow", "Edit", "--allow", "Write", "--allow", "Glob", "--allow", "Grep", "--output-format", "json"]
    stdin_prompt: true
    output_format: cursor_json

  - id: claude_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    # expires_at: "2027-01-02T23:59:59Z"
    cold_start_toks: 1800
    command: ["claude", "-p", "--permission-mode", "acceptEdits", "--output-format", "json"]
    stdin_prompt: true
    output_format: claude_json

  - id: chatgpt_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: %t
    cold_start_toks: 1400
    command: ["codex", "exec", "--full-auto", "--ephemeral", "--json"]
    stdin_prompt: false
    output_format: codex_jsonl

  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: false
    base_url: https://openrouter.ai/api/v1
    api_key_env: OPENROUTER_API_KEY
    default_model: deepseek/deepseek-chat
    monthly_cap_usd: 0.0
    cold_start_toks: 0
`, comp.providerID, comp.providerID, comp.embedModel, comp.embedDim,
			comp.providerID, comp.backend, comp.baseURL, comp.apiKeyEnv, comp.defaultModel, comp.embedModel, comp.rawPrefixHeader, hasBinaryOnPath("codex")) + disabledBYOKProvidersYAMLBlock
		raw := []byte(yamlText)
		if _, err := providers.ParseConfig(raw); err != nil {
			return nil, err
		}
		return raw, nil
	}

	raw := []byte(defaultStandaloneProvidersYAML + disabledBYOKProvidersYAMLBlock)
	if _, err := providers.ParseConfig(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

const defaultStandaloneProvidersYAML = `version: 1

defaults:
  primary_local: ollama_local
  embed_provider: ollama_local
  embed_model: nomic-embed-text
  embed_dim: 768

providers:
  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: http://localhost:11434/v1
    default_model: qwen3.5:9b
    embed_model: nomic-embed-text
    cold_start_toks: 0

  - id: google_agy
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1200
    command: ["agy", "--mode", "accept-edits", "--output-format", "json", "-p"]
    stdin_prompt: false
    output_format: agy_json

  - id: cursor_agent
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1500
    command: ["agent", "-p", "--allow", "Read", "--allow", "Edit", "--allow", "Write", "--allow", "Glob", "--allow", "Grep", "--output-format", "json"]
    stdin_prompt: true
    output_format: cursor_json

  - id: claude_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    # expires_at: "2027-01-02T23:59:59Z"
    cold_start_toks: 1800
    command: ["claude", "-p", "--permission-mode", "acceptEdits", "--output-format", "json"]
    stdin_prompt: true
    output_format: claude_json

  - id: chatgpt_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: false
    cold_start_toks: 1400
    command: ["codex", "exec", "--full-auto", "--ephemeral", "--json"]
    stdin_prompt: false
    output_format: codex_jsonl

  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: false
    base_url: https://openrouter.ai/api/v1
    api_key_env: OPENROUTER_API_KEY
    default_model: deepseek/deepseek-chat
    monthly_cap_usd: 0.0
    cold_start_toks: 0
`

func hasBinaryOnPath(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func registerCartridgeDir(configDir, cartDir string) error {
	listPath := filepath.Join(configDir, registeredCartridgesFile)
	existing, err := loadRegisteredCartridgeDirs(configDir)
	if err != nil {
		return err
	}
	for _, d := range existing {
		if d == cartDir {
			return nil
		}
	}
	existing = append(existing, cartDir)
	if err := os.WriteFile(listPath, []byte(strings.Join(existing, "\n")+"\n"), 0o600); err != nil {
		return fmt.Errorf("write registered cartridges %q: %w", listPath, err)
	}
	return nil
}

func unregisterCartridgeDir(configDir, cartDir string) error {
	listPath := filepath.Join(configDir, registeredCartridgesFile)
	existing, err := loadRegisteredCartridgeDirs(configDir)
	if err != nil || len(existing) == 0 {
		return err
	}
	kept := make([]string, 0, len(existing))
	for _, d := range existing {
		if d != cartDir {
			kept = append(kept, d)
		}
	}
	if len(kept) == len(existing) {
		return nil
	}
	body := ""
	if len(kept) > 0 {
		body = strings.Join(kept, "\n") + "\n"
	}
	return os.WriteFile(listPath, []byte(body), 0o600)
}

func loadRegisteredCartridgeDirs(configDir string) ([]string, error) {
	listPath := filepath.Join(configDir, registeredCartridgesFile)
	f, err := os.Open(listPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open registered cartridges %q: %w", listPath, err)
	}
	defer f.Close()
	var dirs []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			dirs = append(dirs, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read registered cartridges %q: %w", listPath, err)
	}
	return dirs, nil
}

func rejectUnexpectedPositionalArgs(cmdName string, posArgs []string) error {
	if len(posArgs) > 0 {
		return fmt.Errorf("%s: unexpected positional argument(s): %s", cmdName, strings.Join(posArgs, " "))
	}
	return nil
}

func isNegativeNumberLiteral(s string) bool {
	if len(s) < 2 || s[0] != '-' {
		return false
	}
	second := s[1]
	if !((second >= '0' && second <= '9') || (second == '.' && len(s) >= 3 && s[2] >= '0' && s[2] <= '9')) {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

// parseInterspersedFlags allows users to pass flags either before or after
// positional arguments (e.g. `galt cartridge load ./cartridges/lang-go --no-embed`)
// while using only Go's standard library flag.FlagSet and its native IsBoolFlag() check.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	type boolVal interface {
		IsBoolFlag() bool
	}

	var flagArgs []string
	var posArgs []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posArgs = append(posArgs, arg)
			continue
		}

		// Strip at most two leading '-' ("--foo" -> "foo", "-f" -> "f", "---" -> "-").
		trimmed := strings.TrimPrefix(arg, "-")
		if strings.HasPrefix(arg, "--") {
			trimmed = strings.TrimPrefix(arg, "--")
		}
		flagName := trimmed
		hasEq := false
		if eqIdx := strings.IndexByte(trimmed, '='); eqIdx >= 0 {
			flagName = trimmed[:eqIdx]
			hasEq = true
		}

		if (strings.HasPrefix(arg, "---") || isNegativeNumberLiteral(arg)) && fs.Lookup(flagName) == nil {
			posArgs = append(posArgs, arg)
			continue
		}

		flagArgs = append(flagArgs, arg)
		if hasEq || flagName == "h" || flagName == "help" {
			continue
		}
		f := fs.Lookup(flagName)
		if f == nil {
			continue
		}
		if bv, ok := f.Value.(boolVal); ok && bv.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) && args[i+1] != "--" {
			flagArgs = append(flagArgs, args[i+1])
			i++
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, nil
}
