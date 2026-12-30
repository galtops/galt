// Package chat implements Galt's zero-CGO interactive CLI / REPL (`galt chat`)
// using only the Go standard library (`bufio`, `io`, `context`, `strings`,
// `text/tabwriter`, `time`) layered over `internal/router`, `internal/agent`,
// `internal/pruner`, and `internal/batcher`.
//
// Architectural & Mentorship Notes:
//   - Dependency-Injected Streams (`Stdin` / `Stdout` / `Stderr`): Rather than
//     binding directly to `/dev/tty` or pulling in CGO `readline`/`ncurses`
//     libraries (which would break `CGO_ENABLED=0` static compilation), `Session`
//     reads from an `io.Reader` and writes assistant/command output to `Stdout`
//     while keeping REPL chrome (prompts, live `[turn N] tool:` trace lines, and
//     1-line token/cost footers) on `Stderr`. This lets unit tests drive full
//     multi-turn conversations deterministically with `strings.NewReader` and
//     `bytes.Buffer`, and lets Unix pipes (`echo "prompt" | galt chat`) capture
//     clean Markdown on `Stdout`.
//   - `bufio.Reader` vs `bufio.Scanner` for Multi-Line Input: `bufio.Scanner`
//     enforces a default 64 KiB `MaxScanTokenSize` ceiling that chokes whenever an
//     engineer pastes a large stack trace or diff. `Session` uses `bufio.Reader`
//     with explicit multi-line state tracking for fenced code blocks (` ``` ... ``` `)
//     and trailing `\` line continuations, plus clean `io.EOF` (`Ctrl-D`) exit.
//   - KV-Cache-Friendly Multi-Turn State & Compaction: Across turns on stateless
//     `TurnCompleter` backends (`KindLocal` and `KindMeteredAPI`), `Session`
//     maintains alternating `[user, assistant, ...]` pairs in `PriorHistory` while
//     `Router` keeps `messages[0]` (`Cartridge.SystemPrompt`) and sorted tool
//     schemas byte-identical so bytes `0..N` stay warm in the GPU KV cache. When
//     accumulated history exceeds `CompactionBudgetTokens` (or on `/compact`),
//     older exchanges fold into a deterministic `[user, assistant]` summary pair
//     so strict ChatML role alternation is preserved without overflowing context.
//     When switched to a `KindSubscriptionCLI` (`TaskDelegator`), prior history
//     is folded into the bounded `TaskBrief` so headless CLIs retain context
//     without double tool-looping.
package chat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/batcher"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/feedback"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

// Default session limits and budgets.
const (
	DefaultMaxAgentTurns          = 96
	DefaultCompactionBudgetTokens = 16384
	DefaultSearchLimit            = 5
	DefaultAutoEscalateStreak     = 2

	maxInteractiveInputBytes = 4 << 20 // 4 MiB per interactive prompt safety cap
	maxSummaryBullets        = 8
	maxSummaryBulletBytes    = 140
)

// Config wires the Router, I/O streams, workspace defaults, and token budgets
// for an interactive `galt chat` Session.
type Config struct {
	Router                 *router.Router
	Stdin                  io.Reader
	Stdout                 io.Writer
	Stderr                 io.Writer
	ForceInteractiveTTY    bool
	WorkDir                string
	InitialTag             string
	ProviderID             string
	Tier                   string
	Model                  string
	BypassMeteredShield    bool
	AutoEscalateStreak     int
	DisableAutoEscalate    bool
	WarmupOnStart          bool
	WarmupTimeout          time.Duration
	EnableAsyncQueueOnPipe bool // Enables mid-turn epoll input queuing/interrupt on non-TTY *os.File pipes (used in tests)
	RunVerification        bool
	SandboxOverride        string
	ShellMode              string // Two-Tier command mode: "off" (default), "sandbox", or "prompt"
	ReviewMode             string // Optional post-turn review mode: "off" (default), "tier-up"/"auto", "local[:model]", "metered", or "architect"
	HumanMode              string // Optional Human-in-the-Loop mode override: "off", "auto", "interactive", or "checkpoint"
	HumanModeExplicit      bool
	ExecutionMode          string // "apply" (default in REPL) or "shadow" (read-only staged overlay + [APPROVE / REJECT / ESCALATE])
	CheckpointDir          string // Optional rollback snapshot directory for post-APPROVE `/undo`
	EscalationsDir         string // Optional saved human escalation checkpoints directory
	PruneBudgetTokens      int
	MaxAgentTurns          int
	CompactionBudgetTokens int
	SkipEmbedding          bool
}

// SessionStats tracks cumulative execution, token, cost, verification, recipe
// promotion, escalation, and context-compaction telemetry across an interactive session.
type SessionStats struct {
	TurnsCompleted      int
	PromptTokens        int
	OutputTokens        int
	CachedTokens        int
	TotalCostUSD        float64
	VerificationsPassed int
	VerificationsFailed int
	RecipesCaptured     int
	Compactions         int
	ReviewsRun          int
	AutoEscalations     int
	ManualEscalations   int
}

type lastTurnRecord struct {
	valid      bool
	inHistory  bool
	cartridge  *cartridge.Cartridge
	prompt     string
	attempt    router.AttemptSummary
	capturedID string
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

// Session manages multi-turn conversational state, slash commands, context
// compaction, live follow-up queuing, and agent-loop routing for `galt chat`.
type Session struct {
	rt                     *router.Router
	reader                 *bufio.Reader
	stdinFile              *os.File
	tty                    *ttyEditor
	forceInteractiveTTY    bool
	asyncInputEnabled      bool
	asyncPending           []byte
	stdout                 io.Writer
	stderr                 io.Writer
	workDir                string
	tag                    string
	autoDetectTag          bool
	activeCart             *cartridge.Cartridge
	providerID             string
	tier                   string
	model                  string
	bypassMeteredShield    bool
	autoEscalateStreak     int
	disableAutoEscalate    bool
	warmupOnStart          bool
	warmupTimeout          time.Duration
	runVerification        bool
	sandboxOverride        string
	shellMode              string
	shellAllowStore        *agent.ShellAllowStore
	reviewMode             string
	reviewModelOverride    string
	humanMode              string
	humanModeExplicit      bool
	executionMode          string
	checkpointDir          string
	escalationsDir         string
	lastReviewBriefPath    string
	pruneBudgetTokens      int
	maxAgentTurns          int
	compactionBudgetTokens int
	compactionPinned       bool
	lastContextInfo        providers.ModelContextInfo
	skipEmbedding          bool
	sessionBYOK            map[string]string

	modelsMu       sync.Mutex
	cachedModels   []discoveredModelEntry
	modelsCached   bool
	modelsCachedAt time.Time

	queueMu          sync.Mutex
	pendingQueue     []string
	activeTurnCancel context.CancelFunc
	interruptedByCmd bool
	approvalReplyCh  chan string
	lastActivityNano atomic.Int64
	waitingApproval  atomic.Bool

	history                  []providers.Message
	lastExecutionID          string
	taintedExecutionID       string
	sessionTainted           bool   // Third-party proprietary taint (Proprietary-NoTrain)
	sessionCommercialTainted bool   // Sticky GaltOps-Commercial taint across /tag switches until /clear
	commercialCartridgeRef   string // Sticky commercial Cartridge `name@version`
	commercialBundleSerial   string // Sticky `.cartridge.enc` `bundle_serial`
	lastTurn                 lastTurnRecord
	unsatisfactoryStreak     int
	lastTurnNonFrontier      bool
	lastTurnFailed           bool
	stats                    SessionStats
	sawEOF                   bool
}

// New validates cfg, resolves WorkDir and InitialTag against installed
// Cartridges, and returns a ready-to-run interactive Session.
func New(cfg Config) (*Session, error) {
	if cfg.Router == nil {
		return nil, errors.New("chat: Router is required")
	}

	stdin := cfg.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := cfg.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	rawWorkDir := strings.TrimSpace(cfg.WorkDir)
	if rawWorkDir == "" {
		rawWorkDir = "."
	}
	if strings.ContainsRune(rawWorkDir, '\x00') {
		return nil, errors.New("chat: work_dir contains invalid NUL byte")
	}
	realWorkDir, err := pruner.CanonicalizeWorkDir(rawWorkDir)
	if err != nil {
		return nil, fmt.Errorf("chat: resolve work_dir %q: %w", rawWorkDir, err)
	}

	sb, err := normalizeSandboxOverride(cfg.SandboxOverride)
	if err != nil {
		return nil, err
	}
	shellMode, err := agent.NormalizeShellMode(cfg.ShellMode)
	if err != nil {
		return nil, err
	}
	revMode, revModel, err := router.ParseReviewTarget(cfg.ReviewMode)
	if err != nil {
		return nil, err
	}
	execMode, err := normalizeChatExecutionMode(cfg.ExecutionMode)
	if err != nil {
		return nil, err
	}
	var normHumanMode string
	if cfg.HumanModeExplicit || strings.TrimSpace(cfg.HumanMode) != "" {
		normHumanMode, err = policy.NormalizeHumanMode(cfg.HumanMode)
		if err != nil {
			return nil, err
		}
	}
	escDir := strings.TrimSpace(cfg.EscalationsDir)
	if escDir == "" {
		escDir = router.DefaultEscalationsDir("")
	}
	cpDir := strings.TrimSpace(cfg.CheckpointDir)
	if cpDir == "" {
		if defCfgDir, dErr := brand.DefaultConfigDir(); dErr == nil && defCfgDir != "" {
			cand := filepath.Join(defCfgDir, brand.DefaultCheckpointsSubdir)
			if os.MkdirAll(cand, 0o700) == nil {
				cpDir = cand
			}
		}
		if cpDir == "" {
			cpDir = filepath.Join(realWorkDir, "."+brand.AppName, brand.DefaultCheckpointsSubdir)
		}
	}
	if cfg.PruneBudgetTokens < 0 {
		return nil, fmt.Errorf("chat: prune_budget_tokens (%d) must be >= 0", cfg.PruneBudgetTokens)
	}

	tag := strings.TrimSpace(cfg.InitialTag)
	autoDetectTag := false
	if tag == "" {
		autoDetectTag = detectRawWorkspaceTag(realWorkDir) == ""
		tag = DetectWorkspaceTag(realWorkDir, cfg.Router.CartridgeDirs())
	}
	cart, err := cfg.Router.DiscoverCartridgeByTag(tag)
	if err != nil {
		return nil, fmt.Errorf("chat: load initial cartridge for tag %q: %w", tag, err)
	}

	provID, tier, impliedNoShield, err := resolveInitialProviderAndTier(cfg.Router, cfg.ProviderID, cfg.Tier)
	if err != nil {
		return nil, err
	}

	autoEscStreak := cfg.AutoEscalateStreak
	disableAutoEsc := cfg.DisableAutoEscalate
	if autoEscStreak < 0 {
		return nil, fmt.Errorf("chat: auto_escalate_streak (%d) must be >= 0", autoEscStreak)
	}
	if disableAutoEsc {
		autoEscStreak = 0
	} else if autoEscStreak == 0 {
		autoEscStreak = DefaultAutoEscalateStreak
	}

	maxTurns := cfg.MaxAgentTurns
	if maxTurns <= 0 {
		maxTurns = DefaultMaxAgentTurns
	}
	compactPinned := cfg.CompactionBudgetTokens > 0
	compactBudget := cfg.CompactionBudgetTokens
	if compactBudget <= 0 {
		compactBudget = DefaultCompactionBudgetTokens
	}
	warmupTimeout := cfg.WarmupTimeout
	if warmupTimeout <= 0 {
		warmupTimeout = 120 * time.Second
	}

	safeStdout := &lockedWriter{w: stdout}
	safeStderr := &lockedWriter{w: stderr}
	tty := newTTYEditor(stdin, stderr)
	var stdinFile *os.File
	if f, ok := stdin.(*os.File); ok {
		stdinFile = f
	}
	asyncInput := tty != nil || (cfg.EnableAsyncQueueOnPipe && stdinFile != nil)
	var bufReader *bufio.Reader
	if !asyncInput {
		bufReader = bufio.NewReader(stdin)
	}

	return &Session{
		rt:                     cfg.Router,
		reader:                 bufReader,
		stdinFile:              stdinFile,
		tty:                    tty,
		forceInteractiveTTY:    cfg.ForceInteractiveTTY,
		asyncInputEnabled:      asyncInput,
		stdout:                 safeStdout,
		stderr:                 safeStderr,
		workDir:                realWorkDir,
		tag:                    cart.CapabilityTag(),
		autoDetectTag:          autoDetectTag,
		activeCart:             cart,
		providerID:             provID,
		tier:                   tier,
		model:                  strings.TrimSpace(cfg.Model),
		bypassMeteredShield:    cfg.BypassMeteredShield || impliedNoShield,
		autoEscalateStreak:     autoEscStreak,
		disableAutoEscalate:    disableAutoEsc,
		warmupOnStart:          cfg.WarmupOnStart,
		warmupTimeout:          warmupTimeout,
		runVerification:        cfg.RunVerification,
		sandboxOverride:        sb,
		shellMode:              shellMode,
		shellAllowStore:        agent.NewShellAllowStore(),
		reviewMode:             revMode,
		reviewModelOverride:    revModel,
		humanMode:              normHumanMode,
		humanModeExplicit:      cfg.HumanModeExplicit || strings.TrimSpace(cfg.HumanMode) != "",
		executionMode:          execMode,
		checkpointDir:          cpDir,
		escalationsDir:         escDir,
		pruneBudgetTokens:      cfg.PruneBudgetTokens,
		maxAgentTurns:          maxTurns,
		compactionBudgetTokens: compactBudget,
		compactionPinned:       compactPinned,
		skipEmbedding:          cfg.SkipEmbedding,
	}, nil
}

// DetectWorkspaceTag inspects top-level project marker files inside workDir and
// selects the best matching Cartridge capability_tag installed in cartridgeDirs:
//   - go.mod -> "lang:go"
//   - pyproject.toml / requirements.txt / *.py -> "lang:python"
//   - Cargo.toml -> "lang:rust"
//   - jsonnetfile.json -> "k8s:tanka"
//   - *.tf -> "iac:opentofu"
//   - mise.toml / .mise.toml -> "ops:mise"
//
// Falls back to "lang:go" (when installed) or the first discovered Cartridge in
// cartridgeDirs so sessions always boot cleanly even in empty scratch directories.
func DetectWorkspaceTag(workDir string, cartridgeDirs []string) string {
	candidate := detectRawWorkspaceTag(workDir)

	carts, err := cartridge.DiscoverAll(cartridgeDirs)
	if err != nil || len(carts) == 0 {
		if candidate != "" {
			return candidate
		}
		return "lang:go"
	}

	installed := make(map[string]bool, len(carts))
	for _, c := range carts {
		installed[c.CapabilityTag()] = true
	}
	if candidate != "" && installed[candidate] {
		return candidate
	}
	if installed["lang:go"] {
		return "lang:go"
	}
	return carts[0].CapabilityTag()
}

func detectRawWorkspaceTag(workDir string) string {
	if strings.TrimSpace(workDir) == "" {
		return ""
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return ""
	}

	names := make(map[string]bool, len(entries))
	dirs := make(map[string]bool, len(entries))
	hasPy := false
	hasTF := false
	hasJsonnet := false
	hasContainer := false
	hasLinux := false
	hasDiagram := false
	hasHelmKustomize := false
	hasVault := false
	hasCloudflare := false
	hasPostgres := false
	hasObs := false
	hasCICD := false
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			dirs[name] = true
			continue
		}
		names[name] = true
		lower := strings.ToLower(name)
		if lower == "wrangler.toml" || lower == "wrangler.json" || lower == "wrangler.jsonc" {
			hasCloudflare = true
		}
		if lower == "postgresql.conf" || lower == "pg_hba.conf" || lower == "pgbouncer.ini" || strings.HasSuffix(lower, ".sql") {
			hasPostgres = true
		}
		if lower == "prometheus.yml" || lower == "prometheus.yaml" || lower == "alertmanager.yml" || lower == "alertmanager.yaml" ||
			strings.HasPrefix(lower, "otel-collector") || lower == "otelcol.yaml" {
			hasObs = true
		}
		if name == "Jenkinsfile" || lower == ".gitlab-ci.yml" || lower == ".gitlab-ci.yaml" {
			hasCICD = true
		}
		if name == "Chart.yaml" || lower == "kustomization.yaml" || lower == "kustomization.yml" ||
			name == "Kustomization" || lower == "helmfile.yaml" || lower == "helmfile.yml" {
			hasHelmKustomize = true
		}
		if lower == "vault.hcl" || lower == "openbao.hcl" || lower == "bao.hcl" {
			hasVault = true
		}
		if strings.HasSuffix(lower, ".py") {
			hasPy = true
		}
		if strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".tfvars") || (strings.HasSuffix(lower, ".hcl") && !hasVault) {
			hasTF = true
		}
		if strings.HasSuffix(lower, ".jsonnet") || strings.HasSuffix(lower, ".libsonnet") {
			hasJsonnet = true
		}
		if name == "Dockerfile" || strings.HasPrefix(name, "Dockerfile.") ||
			name == "Containerfile" || strings.HasPrefix(name, "Containerfile.") ||
			((strings.HasPrefix(lower, "compose") || strings.HasPrefix(lower, "docker-compose")) &&
				(strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml"))) {
			hasContainer = true
		}
		if strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".service") || strings.HasSuffix(lower, ".timer") {
			hasLinux = true
		}
		if strings.HasSuffix(lower, ".mmd") || strings.HasSuffix(lower, ".mermaid") || strings.HasSuffix(lower, ".d2") || strings.HasSuffix(lower, ".dot") || strings.HasSuffix(lower, ".gv") {
			hasDiagram = true
		}
	}

	switch {
	case names["go.mod"]:
		return "lang:go"
	case names["ansible.cfg"] || names["site.yml"] || names["site.yaml"] ||
		names["playbook.yml"] || names["playbook.yaml"] || names["deploy-k8s.yml"] ||
		names["inventory.ini"] || names["inventory.yml"] || names["inventory.yaml"] ||
		names["hosts.ini"] || names["hosts.yml"] || names["hosts.yaml"] ||
		dirs["playbooks"] ||
		(dirs["roles"] && (names["Vagrantfile"] || dirs["inventories"] || dirs["inventory"] || dirs["group_vars"])):
		return "config:ansible"
	case names["pyproject.toml"] || names["requirements.txt"] || hasPy:
		return "lang:python"
	case names["Cargo.toml"]:
		return "lang:rust"
	case hasHelmKustomize || dirs["overlays"] || (dirs["charts"] && names["values.yaml"]):
		return "k8s:helm-kustomize"
	case names["jsonnetfile.json"] || dirs["environments"] || hasJsonnet:
		return "k8s:tanka"
	case hasVault:
		return "sec:vault"
	case hasCloudflare:
		return "cloud:cloudflare"
	case hasObs:
		return "obs:stack"
	case hasPostgres && !names["go.mod"] && !hasPy:
		return "db:postgres"
	case hasCICD:
		return "cicd:pipelines"
	case names["terragrunt.hcl"] || hasTF:
		return "iac:opentofu"
	case hasContainer:
		return "ops:containers"
	case hasLinux:
		return "ops:linux"
	case names["mise.toml"] || names[".mise.toml"]:
		return "ops:mise"
	case hasDiagram:
		return "arch:diagrams"
	default:
		return ""
	}
}

// Stats returns a snapshot of cumulative session telemetry.
func (s *Session) Stats() SessionStats {
	return s.stats
}

// ActiveTag returns the currently selected Cartridge capability_tag.
func (s *Session) ActiveTag() string {
	return s.tag
}

// WorkDir returns the canonicalized active workspace directory.
func (s *Session) WorkDir() string {
	return s.workDir
}

// RouteState returns the current (providerID, tier, modelOverride) routing tuple.
func (s *Session) RouteState() (providerID, tier, model string) {
	return s.providerID, s.tier, s.model
}

// BypassMeteredShield reports whether the metered OpenRouter quota-shield is
// currently bypassed for this interactive session.
func (s *Session) BypassMeteredShield() bool {
	return s.bypassMeteredShield
}

// ShellMode returns the active Two-Tier command execution mode ("off", "sandbox", or "prompt").
func (s *Session) ShellMode() string {
	return s.shellMode
}

// ReviewMode returns the active automatic peer-review mode ("off", "tier-up", "local", "metered", or "architect").
func (s *Session) ReviewMode() string {
	return s.reviewMode
}

// Enqueue appends a follow-up prompt or slash command to execute automatically
// in FIFO order once the active turn finishes, returning its 1-based queue position.
func (s *Session) Enqueue(input string) int {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return 0
	}
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	s.pendingQueue = append(s.pendingQueue, trimmed)
	return len(s.pendingQueue)
}

// PendingQueue returns a defensive copy of all queued follow-up prompts/commands.
func (s *Session) PendingQueue() []string {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(s.pendingQueue) == 0 {
		return nil
	}
	out := make([]string, len(s.pendingQueue))
	copy(out, s.pendingQueue)
	return out
}

// PendingQueueLen reports the current number of queued follow-up prompts/commands.
func (s *Session) PendingQueueLen() int {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	return len(s.pendingQueue)
}

// InterruptActiveTurn cancels an in-flight turn immediately (when running) and
// optionally places replacement at the front of the follow-up queue so it runs next.
func (s *Session) InterruptActiveTurn(replacement string) bool {
	trimmed := strings.TrimSpace(replacement)
	s.queueMu.Lock()
	cancelFn := s.activeTurnCancel
	if trimmed != "" {
		s.pendingQueue = append([]string{trimmed}, s.pendingQueue...)
	}
	if cancelFn != nil {
		s.interruptedByCmd = true
	}
	s.queueMu.Unlock()

	if cancelFn != nil {
		cancelFn()
		return true
	}
	return false
}

func (s *Session) dequeueNextInput() (string, bool) {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(s.pendingQueue) == 0 {
		return "", false
	}
	next := s.pendingQueue[0]
	s.pendingQueue = s.pendingQueue[1:]
	return next, true
}

// History returns a defensive copy of the current multi-turn conversation messages.
func (s *Session) History() []providers.Message {
	if len(s.history) == 0 {
		return nil
	}
	out := make([]providers.Message, len(s.history))
	copy(out, s.history)
	return out
}

// Run executes the interactive REPL loop until `/exit`, `/quit`, bare `exit` /
// `quit` / `:q`, `io.EOF` (`Ctrl-D`), or `ctx` cancellation.
func (s *Session) Run(ctx context.Context) (SessionStats, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	s.syncAutoCompactionBudget(ctx)

	fmt.Fprintf(
		s.stderr,
		"Galt interactive chat (tag=%s provider=%s tier=%s verify=%s work_dir=%s) — type /help for commands, exit or Ctrl-D to quit\n",
		s.tag, s.providerID, s.tier, onOffLabel(s.runVerification), s.workDir,
	)

	if s.warmupOnStart {
		if err := s.warmupActiveLocalModel(ctx); err != nil {
			return s.stats, err
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return s.stats, err
		}

		var input string
		if queued, ok := s.dequeueNextInput(); ok {
			input = queued
			fmt.Fprintf(s.stderr, "%s [%s] (queued)> %s\n", brand.AppName, s.tag, queued)
		} else {
			var eof bool
			var err error
			input, eof, err = s.readLogicalInput(ctx)
			if err != nil {
				if errors.Is(err, errInteractiveInterrupt) {
					continue
				}
				return s.stats, err
			}
			if eof {
				s.printSessionSummary(s.stderr)
				return s.stats, nil
			}
		}

		trimmed := strings.TrimSpace(input)
		if trimmed == "" {
			continue
		}
		if s.tty != nil && !isSensitiveKeyCommand(trimmed) {
			s.tty.AddHistory(trimmed)
		}

		if isBareExitCommand(trimmed) {
			s.printSessionSummary(s.stdout)
			return s.stats, nil
		}
		if trimmed == "/" {
			s.printHelp()
			continue
		}

		if isSlashCommand(trimmed) {
			var done bool
			cmdErr, wasInterrupted := s.runWithBackgroundInputQueue(ctx, func(turnCtx context.Context) error {
				var err error
				done, err = s.handleSlashCommand(turnCtx, trimmed)
				return err
			})
			if cmdErr != nil {
				if ctx.Err() != nil {
					return s.stats, ctx.Err()
				}
				if errors.Is(cmdErr, context.Canceled) {
					if !wasInterrupted {
						fmt.Fprintln(s.stderr, "\n[interrupted — command cancelled; type exit or press Ctrl-D to quit]")
					}
					continue
				}
				if errors.Is(cmdErr, context.DeadlineExceeded) {
					return s.stats, cmdErr
				}
				fmt.Fprintf(s.stderr, "error: %v\n", cmdErr)
			}
			if done {
				return s.stats, nil
			}
			continue
		}

		turnErr, wasInterrupted := s.runWithBackgroundInputQueue(ctx, func(turnCtx context.Context) error {
			return s.executeTurn(turnCtx, input, false)
		})
		if turnErr != nil {
			if ctx.Err() != nil {
				return s.stats, ctx.Err()
			}
			if errors.Is(turnErr, context.Canceled) {
				if !wasInterrupted {
					fmt.Fprintln(s.stderr, "\n[interrupted — turn cancelled; type exit or press Ctrl-D to quit]")
				}
				continue
			}
			if errors.Is(turnErr, context.DeadlineExceeded) {
				return s.stats, turnErr
			}
			fmt.Fprintf(s.stderr, "error: %v\n", turnErr)
		}
	}
}

func isSensitiveKeyCommand(trimmed string) bool {
	lower := strings.ToLower(strings.TrimSpace(trimmed))
	return strings.HasPrefix(lower, "/key set ") || strings.HasPrefix(lower, "/key\tset")
}

func (s *Session) withBYOK(ctx context.Context) context.Context {
	if len(s.sessionBYOK) == 0 {
		return ctx
	}
	return providers.WithBYOKKeys(ctx, s.sessionBYOK)
}

func (s *Session) resolveVendorProviderAlias(ctx context.Context, alias string) (string, provenance.ProviderKind, bool) {
	var candidates []string
	switch strings.ToLower(strings.TrimSpace(alias)) {
	case "local_only", "primary_local":
		if primary := strings.TrimSpace(s.rt.Registry().Defaults().PrimaryLocal); primary != "" {
			candidates = append(candidates, primary)
		}
		for _, sp := range s.rt.Registry().Specs() {
			if sp.Kind == provenance.KindLocal && sp.ID != s.rt.Registry().Defaults().PrimaryLocal {
				candidates = append(candidates, sp.ID)
			}
		}
	case "ollama":
		candidates = []string{"ollama_local"}
	case "vllm":
		candidates = []string{"vllm_local"}
	case "galtforge":
		candidates = []string{"galtforge_local", "insightforge_local"}
	case "insightforge":
		candidates = []string{"insightforge_local", "galtforge_local"}
	case "chatgpt", "openai":
		candidates = []string{"chatgpt_api", "openai_api", "chatgpt_cli"}
	case "codex":
		candidates = []string{"chatgpt_cli", "chatgpt_api", "openai_api"}
	case "claude", "anthropic":
		candidates = []string{"anthropic_api", "claude_cli"}
	case "gemini", "google":
		candidates = []string{"google_gemini_api", "google_agy"}
	case "cursor":
		candidates = []string{"cursor_cloud_api", "cursor_agent"}
	case "grok", "xai":
		candidates = []string{"xai_grok_api"}
	default:
		return "", "", false
	}
	// Prefer an eligible candidate first (e.g. BYOK API when commercial_mode=true, or active CLI when commercial_mode=false).
	if elig, err := s.rt.EligibleProviders(ctx); err == nil {
		eligMap := make(map[string]store.ProviderRecord, len(elig))
		for _, e := range elig {
			eligMap[e.ID] = e
		}
		for _, cid := range candidates {
			if rec, ok := eligMap[cid]; ok {
				return rec.ID, rec.Kind, true
			}
		}
	}
	for _, cid := range candidates {
		if spec, ok := s.rt.Registry().Spec(cid); ok {
			if s.rt.CommercialMode() && provenance.IsCLIDelegateKind(spec.Kind) && !s.rt.Registry().IsCLIDelegateAllowedByPolicy(spec.ID) {
				continue
			}
			return spec.ID, spec.Kind, true
		}
	}
	return "", "", false
}

func (s *Session) cmdKey(ctx context.Context, rest string) error {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || strings.EqualFold(trimmed, "status") || strings.EqualFold(trimmed, "list") {
		fmt.Fprintln(s.stdout, "=== Session BYOK & Provider Credential Status ===")
		for _, spec := range s.rt.Registry().Specs() {
			if provenance.IsCLIDelegateKind(spec.Kind) {
				continue
			}
			envs := providers.CanonicalVendorEnvVars(spec)
			if len(envs) == 0 {
				continue
			}
			effKey := s.rt.Registry().EffectiveAPIKey(ctx, spec.ID)
			src := "env/.env"
			if effKey == "" {
				src = "-"
			} else if s.hasSessionBYOKForSpec(spec) {
				src = "session (in-memory)"
			}
			mode := string(spec.Kind)
			if spec.BYOK {
				mode = "byok"
			}
			fmt.Fprintf(s.stdout, "  %-20s [%-7s | %-18s] %s (%s)\n",
				spec.ID, mode, envs[0], providers.MaskSecretKey(effKey), src,
			)
		}
		return nil
	}

	sub, tail, err := splitFirstArg(trimmed)
	if err != nil {
		return err
	}
	switch strings.ToLower(sub) {
	case "set":
		target, secret, sErr := splitFirstArg(tail)
		if sErr != nil {
			return sErr
		}
		secret = strings.TrimSpace(secret)
		if target == "" || secret == "" {
			return errors.New("usage: /key set <provider|chatgpt|anthropic|gemini|cursor|grok|openrouter|ENV_VAR> <api_key>")
		}
		normTarget := normalizeChatBYOKTarget(target)
		if s.sessionBYOK == nil {
			s.sessionBYOK = make(map[string]string)
		}
		s.sessionBYOK[normTarget] = secret
		s.rt.InvalidateContextCache()
		prevBudget := s.compactionBudgetTokens
		s.syncAutoCompactionBudget(s.withBYOK(ctx))
		fmt.Fprintf(
			s.stdout,
			"Set in-memory session BYOK key for %s (%s) — zero disk persistence.\n",
			normTarget, providers.MaskSecretKey(secret),
		)
		if !s.compactionPinned && s.compactionBudgetTokens != prevBudget {
			fmt.Fprintf(s.stdout, "Auto-adjusted compaction ceiling: %s\n", s.describeCompactionBudget())
		}
		return nil

	case "clear", "unset", "remove":
		target := strings.TrimSpace(tail)
		if target == "" || strings.EqualFold(target, "all") {
			n := len(s.sessionBYOK)
			s.sessionBYOK = nil
			s.rt.InvalidateContextCache()
			fmt.Fprintf(s.stdout, "Cleared %d in-memory session BYOK key(s).\n", n)
			return nil
		}
		normTarget := normalizeChatBYOKTarget(target)
		delete(s.sessionBYOK, normTarget)
		delete(s.sessionBYOK, strings.ToLower(strings.TrimSpace(target)))
		s.rt.InvalidateContextCache()
		fmt.Fprintf(s.stdout, "Cleared in-memory session BYOK key for %s.\n", normTarget)
		return nil

	default:
		return errors.New("usage: /key [status | set <provider|vendor> <api_key> | clear [provider|all]]")
	}
}

func (s *Session) hasSessionBYOKForSpec(spec providers.ProviderSpec) bool {
	if len(s.sessionBYOK) == 0 {
		return false
	}
	if s.sessionBYOK[strings.ToLower(spec.ID)] != "" {
		return true
	}
	for _, e := range providers.CanonicalVendorEnvVars(spec) {
		if s.sessionBYOK[strings.ToLower(e)] != "" {
			return true
		}
	}
	return false
}

func normalizeChatBYOKTarget(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "galtforge", "galtforge_local":
		return "galtforge_api_key"
	case "insightforge", "insightforge_local":
		return "insightforge_api_key"
	case "chatgpt", "openai":
		return "openai_api_key"
	case "claude", "anthropic":
		return "anthropic_api_key"
	case "gemini", "google":
		return "gemini_api_key"
	case "cursor", "cursor_cloud":
		return "cursor_api_key"
	case "grok", "xai":
		return "xai_api_key"
	case "deepseek":
		return "deepseek_api_key"
	case "openrouter":
		return "openrouter_api_key"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isBareExitCommand(trimmed string) bool {
	switch strings.ToLower(strings.TrimSpace(trimmed)) {
	case "exit", "exit()", "quit", "quit()", ":q", ":q!", ":qa", ":qa!", ":wq":
		return true
	default:
		return false
	}
}

// runWithBackgroundInputQueue executes fn(turnCtx) while (when backed by an
// interactive TTY or async test pipe) concurrently watching stdin via epoll so
// the user can queue follow-up prompts (`[queued #1] ...`) or cancel/redirect
// mid-turn via `/stop`, `/interrupt <new prompt>`, or Ctrl-C.
func (s *Session) runWithBackgroundInputQueue(ctx context.Context, fn func(context.Context) error) (err error, interruptedByCmd bool) {
	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt)
	defer stopSig()

	turnCtx, cancelTurn := context.WithCancel(sigCtx)
	defer cancelTurn()

	s.queueMu.Lock()
	s.activeTurnCancel = cancelTurn
	s.interruptedByCmd = false
	s.queueMu.Unlock()

	defer func() {
		s.queueMu.Lock()
		interruptedByCmd = s.interruptedByCmd
		s.activeTurnCancel = nil
		s.interruptedByCmd = false
		s.queueMu.Unlock()
	}()

	if !s.asyncInputEnabled || s.stdinFile == nil || s.sawEOF {
		return fn(turnCtx), false
	}

	// Sync any leftover pasted bytes between tty.pending and s.asyncPending while idle.
	if s.tty != nil && len(s.tty.pending) > 0 {
		s.asyncPending = append(s.asyncPending, s.tty.pending...)
		s.tty.pending = nil
	}

	poller, pErr := newFDPoller(s.stdinFile)
	if pErr != nil {
		return fn(turnCtx), false
	}
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		s.backgroundInputLoop(poller)
	}()

	runErr := fn(turnCtx)

	poller.Wake()
	<-watcherDone
	poller.Close()

	if s.tty != nil && len(s.asyncPending) > 0 {
		s.tty.pending = append(s.tty.pending, s.asyncPending...)
		s.asyncPending = nil
	}

	s.queueMu.Lock()
	byCmd := s.interruptedByCmd
	s.queueMu.Unlock()
	return runErr, byCmd
}

func (s *Session) backgroundInputLoop(poller *fdPoller) {
	defer func() {
		s.queueMu.Lock()
		ch := s.approvalReplyCh
		s.approvalReplyCh = nil
		s.queueMu.Unlock()
		if ch != nil {
			close(ch)
		}
	}()
	for {
		// First check if s.asyncPending already has a complete newline-delimited line.
		if nl := bytes.IndexByte(s.asyncPending, '\n'); nl >= 0 {
			rawLine := string(s.asyncPending[:nl])
			s.asyncPending = s.asyncPending[nl+1:]
			s.handleBackgroundTypedLine(rawLine)
			continue
		}

		ready, err := poller.WaitReadable()
		if err != nil || !ready {
			return
		}

		var chunk [1024]byte
		n, rErr := s.stdinFile.Read(chunk[:])
		if n > 0 {
			if len(s.asyncPending)+n > maxInteractiveInputBytes {
				s.asyncPending = nil
				fmt.Fprintf(s.stderr, "\n[queue warning] dropped oversized background input (> %d bytes)\n", maxInteractiveInputBytes)
				continue
			}
			s.asyncPending = append(s.asyncPending, chunk[:n]...)
			for {
				nl := bytes.IndexByte(s.asyncPending, '\n')
				if nl < 0 {
					break
				}
				rawLine := string(s.asyncPending[:nl])
				s.asyncPending = s.asyncPending[nl+1:]
				s.handleBackgroundTypedLine(rawLine)
			}
		}
		if errors.Is(rErr, io.EOF) {
			if len(s.asyncPending) > 0 {
				rawLine := string(s.asyncPending)
				s.asyncPending = nil
				s.handleBackgroundTypedLine(rawLine)
			}
			s.sawEOF = true
			return
		}
		if rErr != nil {
			return
		}
	}
}

func (s *Session) handleBackgroundTypedLine(rawLine string) {
	trimmed := strings.TrimSpace(strings.TrimRight(rawLine, "\r\n"))
	cmdTok, rest := splitCommandName(trimmed)
	switch strings.ToLower(cmdTok) {
	case "/stop":
		if s.InterruptActiveTurn("") {
			fmt.Fprintln(s.stderr, "\n[interrupt] cancelling active turn ...")
		}
		return
	case "/interrupt":
		if s.InterruptActiveTurn(rest) {
			if strings.TrimSpace(rest) != "" {
				fmt.Fprintf(s.stderr, "\n[interrupt] cancelling active turn and pivoting to: %s\n", truncateUTF8(rest, 120))
			} else {
				fmt.Fprintln(s.stderr, "\n[interrupt] cancelling active turn ...")
			}
		}
		return
	}

	// If an interactive `/shell prompt` confirmation is awaiting an answer,
	// route this line (including bare Enter for default "no") directly to the
	// approval gate instead of enqueuing it as a follow-up prompt.
	s.queueMu.Lock()
	replyCh := s.approvalReplyCh
	if replyCh != nil {
		s.approvalReplyCh = nil
	}
	s.queueMu.Unlock()
	if replyCh != nil {
		select {
		case replyCh <- trimmed:
		default:
		}
		return
	}

	if trimmed == "" {
		return
	}

	pos := s.Enqueue(trimmed)
	if pos > 0 {
		fmt.Fprintf(
			s.stderr,
			"[queued #%d] %s (runs next; /queue to view, /drop to clear, /stop to abort current turn)\n",
			pos, truncateUTF8(trimmed, 100),
		)
	}
}

// readLogicalInput reads one complete logical prompt or slash command from
// the interactive TTY line editor (or buffered stream fallback), supporting
// multi-line Markdown fenced code blocks (``` ... ```) and trailing '\' continuations.
func (s *Session) readLogicalInput(ctx context.Context) (text string, eof bool, err error) {
	if s.sawEOF {
		return "", true, nil
	}

	var lines []string
	totalBytes := 0
	inFence := false

	for {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}

		isFirstLine := len(lines) == 0 && !inFence
		promptLabel := "... "
		if isFirstLine {
			promptLabel = fmt.Sprintf("%s [%s]> ", brand.AppName, s.tag)
		}

		remaining := maxInteractiveInputBytes - totalBytes
		if remaining <= 0 {
			return "", false, fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
		}

		var line string
		if s.tty != nil {
			var lineEOF bool
			var readErr error
			line, lineEOF, readErr = s.tty.ReadLine(ctx, promptLabel, isFirstLine, s.CompleteInput)
			if readErr != nil {
				return "", false, readErr
			}
			if lineEOF {
				s.sawEOF = true
				if len(lines) == 0 {
					return "", true, nil
				}
				return strings.Join(lines, "\n"), false, nil
			}
		} else if s.asyncInputEnabled && s.stdinFile != nil {
			fmt.Fprint(s.stderr, promptLabel)
			rawLine, readErr := s.readAsyncFDLine(remaining)
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return "", false, readErr
			}
			if errors.Is(readErr, io.EOF) {
				s.sawEOF = true
				if rawLine == "" {
					if len(lines) == 0 {
						return "", true, nil
					}
					return strings.Join(lines, "\n"), false, nil
				}
			}
			line = strings.TrimRight(rawLine, "\r\n")
		} else {
			fmt.Fprint(s.stderr, promptLabel)
			rawLine, readErr := readBoundedLine(s.reader, remaining)
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return "", false, readErr
			}
			if errors.Is(readErr, io.EOF) {
				s.sawEOF = true
				if rawLine == "" {
					if len(lines) == 0 {
						return "", true, nil
					}
					return strings.Join(lines, "\n"), false, nil
				}
			}
			line = strings.TrimRight(rawLine, "\r\n")
		}

		if len(lines) == 0 && !inFence && strings.TrimSpace(line) == "" {
			if s.sawEOF {
				return "", true, nil
			}
			continue
		}

		totalBytes += len(line) + 1
		if totalBytes > maxInteractiveInputBytes {
			return "", false, fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
		}

		if !inFence {
			if opensCodeFence(line) {
				inFence = true
				lines = append(lines, line)
				if s.sawEOF {
					return strings.Join(lines, "\n"), false, nil
				}
				continue
			}
		} else {
			lines = append(lines, line)
			if closesCodeFence(line) {
				inFence = false
				if stripped, cont := stripLineContinuation(line); cont {
					lines[len(lines)-1] = stripped
					if s.sawEOF {
						return strings.Join(lines, "\n"), false, nil
					}
					continue
				}
				return strings.Join(lines, "\n"), false, nil
			}
			if s.sawEOF {
				return strings.Join(lines, "\n"), false, nil
			}
			continue
		}

		if stripped, cont := stripLineContinuation(line); cont {
			lines = append(lines, stripped)
			if s.sawEOF {
				return strings.Join(lines, "\n"), false, nil
			}
			continue
		}

		lines = append(lines, line)
		return strings.Join(lines, "\n"), false, nil
	}
}

func (s *Session) readAsyncFDLine(maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
	}
	for {
		if nl := bytes.IndexByte(s.asyncPending, '\n'); nl >= 0 {
			if nl+1 > maxBytes {
				return "", fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
			}
			out := string(s.asyncPending[:nl+1])
			s.asyncPending = s.asyncPending[nl+1:]
			return out, nil
		}
		if len(s.asyncPending) > maxBytes {
			return "", fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
		}
		var chunk [1024]byte
		n, err := s.stdinFile.Read(chunk[:])
		if n > 0 {
			s.asyncPending = append(s.asyncPending, chunk[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				out := string(s.asyncPending)
				s.asyncPending = nil
				return out, io.EOF
			}
			return "", fmt.Errorf("read chat input: %w", err)
		}
	}
}

func opensCodeFence(line string) bool {
	return strings.Count(line, "```")%2 == 1
}

func closesCodeFence(line string) bool {
	check := line
	if stripped, cont := stripLineContinuation(line); cont {
		check = stripped
	}
	trimmed := strings.TrimSpace(check)
	return strings.HasPrefix(trimmed, "```") || strings.HasSuffix(trimmed, "```") || strings.Count(check, "```")%2 == 1
}

func stripLineContinuation(line string) (string, bool) {
	backslashes := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 == 1 {
		return line[:len(line)-1], true
	}
	return line, false
}

// isSlashCommand distinguishes `/status`, `/provider ...`, etc. from prompts
// that happen to begin with a Unix filesystem path like `/etc/fstab needs...`.
func isSlashCommand(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "/") {
		return false
	}
	firstTok := trimmed
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		firstTok = trimmed[:idx]
	}
	if len(firstTok) <= 1 {
		return false
	}
	return !strings.Contains(firstTok[1:], "/")
}

func (s *Session) isInteractiveSeat() bool {
	return s != nil && (s.forceInteractiveTTY || s.tty != nil)
}

func (s *Session) executeTurn(ctx context.Context, rawPrompt string, forceVerify bool) error {
	return s.executeTurnWithRecipeQuery(ctx, rawPrompt, "", forceVerify, false)
}

func (s *Session) executeTurnInternal(ctx context.Context, rawPrompt string, forceVerify bool, skipAutoReview bool) error {
	return s.executeTurnWithRecipeQuery(ctx, rawPrompt, "", forceVerify, skipAutoReview)
}

func (s *Session) executeTurnWithRecipeQuery(ctx context.Context, rawPrompt string, canonicalPrompt string, forceVerify bool, skipAutoReview bool) error {
	ctx = s.withBYOK(ctx)
	isCI, _ := providers.DetectCIEnvironment()
	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		InteractiveTTY:           s.isInteractiveSeat(),
		CIEnvironment:            isCI,
		ExplicitOperatorEscalate: false,
		TriggerSource:            "chat_turn",
	})
	prompt := strings.TrimSpace(rawPrompt)
	if prompt == "" {
		return nil
	}

	// When started in an empty/unclassified directory without an explicit --tag,
	// inspect the Turn-1 prompt so greenfield requests (e.g. "Build me an Ansible
	// playbook...") automatically activate the matching domain Cartridge instead of
	// falling back to lang:go.
	if s.autoDetectTag {
		s.autoDetectTag = false
		if inferred := InferTagFromPrompt(prompt, s.rt.CartridgeDirs()); inferred != "" && inferred != s.tag {
			if cart, cErr := s.rt.DiscoverCartridgeByTag(inferred); cErr == nil {
				prevTag := s.tag
				s.tag = cart.CapabilityTag()
				s.activeCart = cart
				fmt.Fprintf(
					s.stderr,
					"[auto-tag] detected %s domain from prompt in empty workspace (switched %s -> %s)\n",
					s.tag, prevTag, s.tag,
				)
			}
		}
	}

	// Pre-flight history compaction: if prior conversational history exceeds
	// CompactionBudgetTokens, fold older exchanges into a concise deterministic
	// [user, assistant] summary pair before sending the next turn.
	s.syncAutoCompactionBudget(ctx)
	if s.compactionBudgetTokens > 0 && len(s.history) > 0 {
		if est := s.estimateHistoryTokens(ctx, s.history); est > s.compactionBudgetTokens {
			if didCompact, beforeToks, afterToks := s.compactHistoryToBudget(ctx, s.compactionBudgetTokens); didCompact {
				s.stats.Compactions++
				fmt.Fprintf(
					s.stderr,
					"[auto-compact] condensed chat history (%d -> %d est. tokens, budget=%d)\n",
					beforeToks, afterToks, s.compactionBudgetTokens,
				)
			}
		}
	}

	priorSnapshot := s.History()
	turnProviderID := s.providerID
	turnTier := s.tier
	turnModel := s.model
	turnBypassShield := s.bypassMeteredShield
	autoEscalated := false

	// Semantic dissatisfaction & spin detector:
	// Even when deterministic unit tests pass (verify=passed), a local or metered
	// OpenRouter model can produce semantically wrong or undesirable code. When
	// the user pushes back on a prior non-frontier turn, count that prior turn as
	// unsatisfactory; when consecutive unsatisfactory non-frontier turns reach
	// s.autoEscalateStreak, escalate this turn directly to Frontier Architect.
	isDissatisfaction := isUserDissatisfactionPrompt(prompt)
	if !s.routesToSubscriptionCLI(ctx) {
		if s.lastTurnNonFrontier {
			if isDissatisfaction {
				if !s.lastTurnFailed {
					s.unsatisfactoryStreak++
				}
			} else if !s.lastTurnFailed {
				// User moved on to a normal follow-up task after a passing turn.
				s.unsatisfactoryStreak = 0
			}
		}
		if !s.disableAutoEscalate && s.autoEscalateStreak > 0 &&
			s.unsatisfactoryStreak >= s.autoEscalateStreak && s.canEscalateToFrontier(ctx) {
			autoEscalated = true
			turnProviderID = router.ProviderAuto
			turnTier = router.TierArchitect
			turnModel = ""
			turnBypassShield = true
			fmt.Fprintf(
				s.stderr,
				"[auto-escalate] %d consecutive unsatisfactory non-frontier turns detected; escalating this turn to frontier architect\n",
				s.unsatisfactoryStreak,
			)
		}
	}

	effectivePrompt := prompt
	if autoEscalated {
		var histForBrief []providers.Message
		if s.frontierUsesTaskDelegator(ctx) {
			histForBrief = priorSnapshot
		}
		effectivePrompt = formatAutoEscalatedDelegatorPrompt(prompt, s.lastTurn, histForBrief)
	} else if len(priorSnapshot) > 0 && s.routesToSubscriptionCLI(ctx) {
		effectivePrompt = formatDelegatorPromptWithHistory(prompt, priorSnapshot)
	}

	runVerify := s.runVerification || forceVerify
	parentExecID := s.parentExecutionIDForNextTurn()
	var shadowOverlay *agent.ShadowOverlay
	if s.executionMode == ModeShadow {
		shadowOverlay = agent.NewShadowOverlay()
	}

	fmt.Fprintf(
		s.stderr,
		"[thinking] routing %s turn (provider=%s tier=%s) ...\n",
		s.tag, turnProviderID, turnTier,
	)

	canonicalTask := strings.TrimSpace(canonicalPrompt)
	if canonicalTask == "" {
		canonicalTask = prompt
	}

	effHumanMode, gateFrontier, escExhaustion, maxHumanP := s.effectiveHumanSettings()
	var chatHumanEsc agent.HumanEscalatorFunc
	if effHumanMode != policy.HumanModeOff || gateFrontier || escExhaustion {
		chatHumanEsc = s.promptHumanEscalation
	}

	stopHB := s.startTurnHeartbeat(ctx)
	res, err := s.rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:               s.tag,
		Prompt:                      effectivePrompt,
		RecipeQuery:                 canonicalTask,
		ProviderID:                  turnProviderID,
		Model:                       turnModel,
		Tier:                        turnTier,
		BypassMeteredShield:         turnBypassShield,
		ParentExecutionID:           parentExecID,
		ForceProprietaryTaint:       s.sessionTainted || s.taintedExecutionID != "" || autoEscalated,
		ForceCommercialTaint:        s.sessionCommercialTainted,
		CommercialCartridgeRef:      s.commercialCartridgeRef,
		CommercialBundleSerial:      s.commercialBundleSerial,
		AllowLazyCommercialReembed:  true,
		WorkDir:                     s.workDir,
		ShadowOverlay:               shadowOverlay,
		PruneBudgetTokens:           s.pruneBudgetTokens,
		UseAgentLoop:                true,
		MaxAgentTurns:               s.maxAgentTurns,
		CompactionBudgetTokens:      s.pinnedCompactionBudget(),
		PriorHistory:                priorSnapshot,
		RunVerification:             runVerify,
		SandboxOverride:             s.sandboxOverride,
		ShellMode:                   s.shellMode,
		ShellApprover:               s.promptShellApproval,
		ShellAllowStore:             s.shellAllowStore,
		HumanEscalator:              chatHumanEsc,
		ExposeAskHumanTool:          effHumanMode != policy.HumanModeOff,
		MaxHumanPrompts:             maxHumanP,
		GateBeforeFrontier:          gateFrontier,
		EscalateToHumanOnExhaustion: escExhaustion,
		EscalationsDir:              s.escalationsDir,
		ExecutionModeLabel:          s.executionMode,
		ReviewModeLabel:             s.reviewMode,
		SkipQueryEmbedding:          s.skipEmbedding,
		OnToolCall: func(turn int, toolName string, targetPath string) {
			s.touchActivity()
			if strings.TrimSpace(targetPath) != "" {
				fmt.Fprintf(s.stderr, "[turn %d] %s: %s\n", turn, toolName, targetPath)
			} else {
				fmt.Fprintf(s.stderr, "[turn %d] %s\n", turn, toolName)
			}
		},
		OnEscalation: func(fromProvider, toProvider, tier, reason string) {
			s.touchActivity()
			fmt.Fprintf(s.stderr, "[escalating] %s -> %s (tier=%s | %s)\n", fromProvider, toProvider, tier, reason)
		},
	})
	stopHB()
	if autoEscalated {
		s.stats.AutoEscalations++
	}
	if err != nil {
		var paused *router.HumanEscalationPausedError
		if errors.As(err, &paused) {
			s.accumulateAttemptsUsage(res.Attempts)
			s.printPausedCheckpointNotice(paused)
			return nil
		}
		// Accumulate any metered tokens/spend AND propagate ADR-001 lineage taint
		// from partial/escalated proprietary attempts (which may have edited workDir).
		s.accumulateAttemptsUsage(res.Attempts)
		for _, a := range res.Attempts {
			s.recordHistoryLineage(a.Execution)
		}
		if autoEscalated || res.Plan.SelectedProvider.TOSClass == provenance.TOSProprietary || s.routesToProprietary(ctx) {
			s.sessionTainted = true
		}
		if autoEscalated || s.resultUsedFrontierArchitect(res) {
			s.resetEscalationStreak()
		} else {
			s.lastTurnNonFrontier = true
			s.lastTurnFailed = true
			s.unsatisfactoryStreak++
		}
		return err
	}

	// Update cumulative session telemetry across all attempts (including any
	// auto-escalation attempts when local failed and metered/CLI succeeded).
	s.stats.TurnsCompleted++
	if len(res.Attempts) > 0 {
		s.accumulateAttemptsUsage(res.Attempts)
	} else {
		s.addUsage(res.Final.Usage)
	}

	cleanOut := strings.TrimSpace(res.Final.OutputText)
	if cleanOut != "" {
		fmt.Fprintln(s.stdout, cleanOut)
	} else if len(res.Final.ModifiedFiles) > 0 && shadowOverlay == nil {
		fmt.Fprintf(s.stdout, "Modified files: %s\n", strings.Join(res.Final.ModifiedFiles, ", "))
	}

	shadowRejected := false
	escalatedFromShadow := false
	var shadowEscalationFeedback string
	if shadowOverlay != nil {
		if shadowOverlay.HasChanges() {
			dec, fb, sErr := s.promptShadowApproval(ctx, shadowOverlay)
			if sErr != nil {
				return sErr
			}
			switch dec {
			case "APPROVE":
				applied, cp, aErr := shadowOverlay.ApplyWithCheckpoint(s.checkpointDir, s.workDir, s.tag, prompt, time.Now().UTC())
				if aErr != nil {
					return fmt.Errorf("apply shadow changes: %w", aErr)
				}
				res.Final.ModifiedFiles = applied
				if cp.ID != "" {
					fmt.Fprintf(s.stdout, "[shadow] Approved — applied %d file(s): %s (filesystem-only rollback: /undo %s)\n", len(applied), strings.Join(applied, ", "), cp.ID)
				} else {
					fmt.Fprintf(s.stdout, "[shadow] Approved — applied %d file(s): %s\n", len(applied), strings.Join(applied, ", "))
				}
				if runVerify {
					finalized, fErr := s.rt.FinalizeDeferredAttempt(
						ctx, res.Plan.Cartridge, res.Final, s.workDir, true, s.sandboxOverride, 0, false, "", prompt, s.skipEmbedding,
					)
					if cp.ID != "" && (fErr != nil || finalized.Verification.Status == provenance.VerifyFailed) {
						if _, restored, uErr := agent.UndoCheckpoint(s.checkpointDir, s.workDir, cp.ID, true, time.Now().UTC()); uErr == nil {
							fmt.Fprintf(s.stdout, "[shadow] Local verification failed — automatically reverted filesystem checkpoint %s (%d file(s) restored).\n", cp.ID, len(restored))
						}
					}
					if fErr != nil {
						return fErr
					}
					res.Final = finalized
				}
			case "ESCALATE":
				res.Final.ModifiedFiles = nil
				escalatedFromShadow = true
				shadowEscalationFeedback = fb
				fmt.Fprintln(s.stdout, "[shadow] Discarded local edits (0 files modified); escalating to Frontier tier ...")
			default:
				res.Final.ModifiedFiles = nil
				shadowRejected = true
				fmt.Fprintln(s.stdout, "[shadow] Rejected — 0 workspace files modified.")
			}
		} else if runVerify {
			finalized, fErr := s.rt.FinalizeDeferredAttempt(
				ctx, res.Plan.Cartridge, res.Final, s.workDir, true, s.sandboxOverride, 0, false, "", prompt, s.skipEmbedding,
			)
			if fErr != nil {
				return fErr
			}
			res.Final = finalized
		}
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

	if autoEscalated || s.resultUsedFrontierArchitect(res) {
		s.resetEscalationStreak()
	} else {
		s.lastTurnNonFrontier = true
		if verifyStatus == provenance.VerifyFailed {
			s.lastTurnFailed = true
			s.unsatisfactoryStreak++
		} else {
			s.lastTurnFailed = false
		}
	}

	s.recordHistoryLineage(res.Final.Execution)

	cart := res.Plan.Cartridge
	if cart == nil {
		cart = s.activeCart
	}
	if escalatedFromShadow {
		s.lastTurn = lastTurnRecord{
			valid:     true,
			inHistory: false,
			cartridge: cart,
			prompt:    canonicalTask,
			attempt:   res.Final,
		}
	} else {
		historyAssistantText := stripThinkTags(cleanOut)
		if shadowRejected {
			if historyAssistantText != "" {
				historyAssistantText += "\n[Operator rejected staged shadow proposal; 0 workspace files modified]"
			} else {
				historyAssistantText = "[Operator rejected staged shadow proposal; 0 workspace files modified]"
			}
		} else if historyAssistantText == "" {
			if len(res.Final.ModifiedFiles) > 0 {
				historyAssistantText = "(completed workspace edits: " + strings.Join(res.Final.ModifiedFiles, ", ") + ")"
			} else {
				historyAssistantText = "(completed turn with no text output)"
			}
		}
		s.history = append(
			s.history,
			providers.Message{Role: "user", Content: canonicalTask},
			providers.Message{Role: "assistant", Content: historyAssistantText},
		)
		s.lastTurn = lastTurnRecord{
			valid:     true,
			inHistory: true,
			cartridge: cart,
			prompt:    canonicalTask,
			attempt:   res.Final,
		}
	}

	if verifyStatus == provenance.VerifyFailed && strings.TrimSpace(res.Final.Verification.FailureExcerpt) != "" {
		fmt.Fprintf(s.stderr, "[verify failed] %s\n", strings.TrimSpace(res.Final.Verification.FailureExcerpt))
	}

	fmt.Fprintf(
		s.stderr,
		"[via %s/%s | %d in (%d cached) / %d out | verify=%s | trainable=%t | session=$%.4f]\n",
		res.Final.ProviderID,
		res.Final.Model,
		res.Final.Usage.PromptTokens,
		res.Final.Usage.CachedTokens,
		res.Final.Usage.OutputTokens,
		verifyStatus,
		res.Final.Execution.Trainable,
		s.stats.TotalCostUSD,
	)

	if escalatedFromShadow {
		return s.cmdEscalate(ctx, shadowEscalationFeedback)
	}

	// Optional bounded post-turn peer review (`/review auto` or `--review`):
	// triggers only on primary non-frontier turns that modified workspace files
	// so trivial Q&A turns incur zero extra latency or spend.
	if !skipAutoReview && s.reviewMode != "" && s.reviewMode != router.ReviewModeOff &&
		!autoEscalated && !s.resultUsedFrontierArchitect(res) && len(res.Final.ModifiedFiles) > 0 {
		return s.runReviewAndRefine(ctx, s.reviewMode, s.reviewModelOverride, false)
	}
	return nil
}

func (s *Session) accumulateAttemptsUsage(attempts []router.AttemptSummary) {
	for _, a := range attempts {
		s.addUsage(a.Usage)
	}
}

func (s *Session) addUsage(u providers.TokenUsage) {
	s.stats.PromptTokens += u.PromptTokens
	s.stats.OutputTokens += u.OutputTokens
	s.stats.CachedTokens += u.CachedTokens
	s.stats.TotalCostUSD += u.EstCostUSD
}

func (s *Session) handleSlashCommand(ctx context.Context, raw string) (exit bool, err error) {
	ctx = s.withBYOK(ctx)
	cmdTok, rest := splitCommandName(raw)
	switch strings.ToLower(cmdTok) {
	case "/help", "/?":
		s.printHelp()
		return false, nil
	case "/status":
		s.printStatus(ctx)
		return false, nil
	case "/version":
		s.printVersion(ctx)
		return false, nil
	case "/key":
		return false, s.cmdKey(ctx, rest)
	case "/tag":
		return false, s.cmdTag(rest)
	case "/provider":
		return false, s.cmdProvider(ctx, rest)
	case "/shield":
		return false, s.cmdShield(rest)
	case "/escalate":
		return false, s.cmdEscalate(ctx, rest)
	case "/model":
		return false, s.cmdModel(ctx, rest)
	case "/verify":
		return false, s.cmdVerify(rest)
	case "/shell":
		return false, s.cmdShell(ctx, rest)
	case "/review":
		return false, s.cmdReview(ctx, rest)
	case "/human":
		return false, s.cmdHuman(rest)
	case "/mode":
		return false, s.cmdMode(rest)
	case "/undo":
		return false, s.cmdUndo(rest)
	case "/diagram":
		return false, s.cmdDiagram(ctx, rest)
	case "/image":
		return false, s.cmdImage(ctx, rest)
	case "/prune":
		return false, s.cmdPrune(ctx, rest)
	case "/search":
		return false, s.cmdSearch(ctx, rest)
	case "/new":
		return false, s.cmdNew(ctx, rest)
	case "/batch":
		return false, s.cmdBatch(ctx, rest)
	case "/capture":
		return false, s.cmdCapture(ctx, rest)
	case "/feedback":
		return false, s.cmdFeedback(rest)
	case "/compact":
		return false, s.cmdCompact(ctx, rest)
	case "/queue":
		s.cmdQueue()
		return false, nil
	case "/drop":
		return false, s.cmdDrop(rest)
	case "/interrupt":
		if strings.TrimSpace(rest) != "" {
			return false, s.executeTurn(ctx, rest, false)
		}
		fmt.Fprintln(s.stdout, "No active turn is currently running.")
		return false, nil
	case "/stop":
		fmt.Fprintln(s.stdout, "No active turn is currently running.")
		return false, nil
	case "/clear":
		s.clearHistoryAndLineage()
		fmt.Fprintln(s.stdout, "Cleared conversation history.")
		return false, nil
	case "/exit", "/quit", "/q":
		s.printSessionSummary(s.stdout)
		return true, nil
	default:
		return false, fmt.Errorf("unknown command %q (type /help for available commands)", cmdTok)
	}
}

func (s *Session) printHelp() {
	fmt.Fprint(s.stdout, `=== Galt Interactive Chat Commands ===
  /help                                                Show this command reference
  /version                                             Show Galt build version, Cartridge API, MCP protocol, and SQLite schema
  /status                                              Show active Cartridge, routing, shield, history, and session $USD
  /tag <capability_tag> [--clear]                      Switch domain Cartridge (preserves history by default)
  /provider <auto|auto_no_shield|local|metered|openrouter|architect|<id>>
                                                       Switch routing tier or explicit provider ID
  /key [status|set <provider> <key>|clear [provider]]  Manage in-memory session BYOK API keys (zero disk persistence)
  /shield [on|off|status]                              Toggle per-session OpenRouter quota-shield (off = Local -> Frontier CLI)
  /escalate [feedback | --streak <n|off>]              Re-run last undesirable turn on Frontier Architect (even if tests passed)
  /model <tag|default>                                 Set or clear explicit model override
  /verify [on|off|none|docker|podman]                  Toggle post-turn verification & optional sandbox mode
  /shell [off|readonly|sandbox|prompt|auto|reset|status]
                                                       Set Two-Tier command mode (off = verify-only, readonly = non-mutating live inspection, sandbox = container, prompt/auto = guardrailed host)
  /mode [shadow|apply|status]                          Toggle read-only Shadow Mode ([APPROVE / REJECT / ESCALATE] gate) vs direct apply
  /undo [--list|<checkpoint_id>]                       Revert the most recent approved Shadow Mode checkpoint in this workspace
  /review [tier-up|local[:model]|auto|off|status]      Peer-review last turn (PASS | 1-round local REVISE | stronger-tier ESCALATE)
  /diagram <out.svg|.png> <DSL or @file>               Render engineering diagram (Mermaid/D2/Graphviz/SVG) via zero-CGO engine (or optional /v1/diagrams/render)
  /image <out.png> <visual prompt>                     Generate raster illustration via /v1/images/generations (local ComfyUI / GaltForge / OpenAI BYOK)
  /prune [off|<budget_tokens>|<query>]                 Run AST/diff workspace pruner or set per-turn token budget
  /search <query>                                      Search hybrid FTS5 + sqlite-vec recipe cache
  /new <dir> <tag> <prompt>                            Create directory, switch workspace+tag, and run verified build
  /batch <goal>                                        Decompose & run multi-file DAG via 3-tier Batcher
  /capture [optional title]                            Promote last verified turn into hybrid recipe cache
  /feedback [note | --out <report.json>]               Preview or save a scrubbed diagnostic bundle for the last turn (zero auto-upload)
  /queue                                               List queued follow-up prompts waiting to run next
  /drop [all|<index>]                                  Clear queued follow-up prompts
  /interrupt [new prompt]                              Cancel running turn immediately (and optionally start new prompt)
  /stop                                                Cancel the currently running turn immediately
  /compact [status|detect|budget <tokens|auto>]        Condense older history, inspect live context window, or tune budget
  /clear                                               Clear multi-turn conversation history
  /exit (or exit, quit, :q, Ctrl-D)                    Print session summary and exit

Interactive terminal tips:
  * Type '/' to open the live slash-command menu (narrows as you type; ↑/↓ + Tab/Enter to select).
  * Type '/model ', '/provider ', '/tag ', '/verify ', or '/shield ' + Space to browse live choices.
  * While a turn is running, type follow-up prompts + Enter to queue them, or '/stop' / '/interrupt ...' / Ctrl-C.
  * Multi-line input: wrap code in triple-backtick fences (`+"``` ... ```"+`) or end lines with '\'.
`)
}

func (s *Session) printVersion(ctx context.Context) {
	bi := brand.ResolveBuildInfo()
	fmt.Fprintln(s.stdout, bi.OneLine())
	schemaLabel := fmt.Sprintf("v%d", store.CurrentSchemaVersion)
	if s.rt != nil && s.rt.Store() != nil {
		if m, err := s.rt.Store().Meta(ctx); err == nil {
			schemaLabel = fmt.Sprintf("v%d (embed=%s/%dd)", m.SchemaVersion, m.EmbedModel, m.EmbedDim)
		}
	}
	fmt.Fprintf(
		s.stdout,
		"  Cartridge API: %s | MCP: %s | SQLite: %s + %s (schema %s)\n",
		brand.CartridgeAPIVersion,
		mcp.ProtocolVersion(),
		store.SQLiteEngineVersion,
		store.SQLiteVecVersion,
		schemaLabel,
	)
}

func (s *Session) printStatus(ctx context.Context) {
	modelDisplay := s.model
	if modelDisplay == "" {
		modelDisplay = "(default)"
	}
	sandboxDisplay := s.sandboxOverride
	if sandboxDisplay == "" {
		if s.activeCart != nil && strings.TrimSpace(s.activeCart.Manifest.Verification.Sandbox) != "" {
			sandboxDisplay = "cartridge:" + s.activeCart.Manifest.Verification.Sandbox
		} else {
			sandboxDisplay = "none"
		}
	}
	pruneDisplay := "off"
	if s.pruneBudgetTokens > 0 {
		pruneDisplay = fmt.Sprintf("%d tokens", s.pruneBudgetTokens)
	}
	shieldDisplay := "on (Local $0 -> OpenRouter -> Frontier CLI)"
	if s.bypassMeteredShield {
		shieldDisplay = "bypassed (Local $0 -> Frontier CLI, skipping OpenRouter)"
	}
	autoEscDisplay := "off"
	if !s.disableAutoEscalate && s.autoEscalateStreak > 0 {
		autoEscDisplay = fmt.Sprintf("after %d unsatisfactory turns (current streak=%d)", s.autoEscalateStreak, s.unsatisfactoryStreak)
	}
	s.syncAutoCompactionBudget(ctx)
	histTokens := s.estimateHistoryTokens(ctx, s.history)
	cartName := ""
	if s.activeCart != nil {
		cartName = s.activeCart.Name()
	}

	fmt.Fprintf(s.stdout, "=== Session Status ===\n")
	fmt.Fprintf(s.stdout, "  Tag / Cartridge: %s (%s)\n", s.tag, cartName)
	fmt.Fprintf(s.stdout, "  Provider / Tier: %s / %s\n", s.providerID, s.tier)
	fmt.Fprintf(s.stdout, "  Quota-Shield:    %s\n", shieldDisplay)
	fmt.Fprintf(s.stdout, "  Auto-Escalate:   %s\n", autoEscDisplay)
	fmt.Fprintf(s.stdout, "  Model Override:  %s\n", modelDisplay)
	fmt.Fprintf(s.stdout, "  Work Directory:  %s\n", s.workDir)
	fmt.Fprintf(s.stdout, "  Verification:    %s (sandbox=%s)\n", onOffLabel(s.runVerification), sandboxDisplay)
	fmt.Fprintf(s.stdout, "  Execution Mode:  %s\n", s.executionMode)
	fmt.Fprintf(s.stdout, "  Shell Mode:      %s\n", s.describeShellMode())
	fmt.Fprintf(s.stdout, "  Peer Review:     %s\n", s.describeReviewMode())
	fmt.Fprintf(s.stdout, "  Prune Budget:    %s\n", pruneDisplay)
	fmt.Fprintf(s.stdout, "  Compaction:      %s\n", s.describeCompactionBudget())
	fmt.Fprintf(s.stdout, "  History:         %d exchanges (%d msgs, ~%d / %d tokens, %d compactions)\n",
		len(s.history)/2, len(s.history), histTokens, s.compactionBudgetTokens, s.stats.Compactions,
	)
	if qLen := s.PendingQueueLen(); qLen > 0 {
		fmt.Fprintf(s.stdout, "  Follow-Up Queue: %d queued item(s)\n", qLen)
	}
	fmt.Fprintf(s.stdout, "  Cumulative:      %d turns | %d in (%d cached) / %d out | verify=%d pass / %d fail | escalations=%d auto / %d manual | recipes=%d | cost=$%.4f\n",
		s.stats.TurnsCompleted,
		s.stats.PromptTokens,
		s.stats.CachedTokens,
		s.stats.OutputTokens,
		s.stats.VerificationsPassed,
		s.stats.VerificationsFailed,
		s.stats.AutoEscalations,
		s.stats.ManualEscalations,
		s.stats.RecipesCaptured,
		s.stats.TotalCostUSD,
	)
}

func (s *Session) cmdTag(rest string) error {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		carts, _ := s.rt.DiscoverAllCartridges()
		var available []string
		for _, c := range carts {
			available = append(available, c.CapabilityTag())
		}
		fmt.Fprintf(s.stdout, "Active tag: %s (available: %s)\n", s.tag, strings.Join(available, ", "))
		return nil
	}

	clearHistory := false
	var targetTag string
	for _, f := range fields {
		if f == "--clear" {
			clearHistory = true
			continue
		}
		if targetTag == "" {
			targetTag = f
		}
	}
	if targetTag == "" {
		return errors.New("usage: /tag <capability_tag> [--clear]")
	}

	cart, err := s.rt.DiscoverCartridgeByTag(targetTag)
	if err != nil {
		return fmt.Errorf("switch tag %q: %w", targetTag, err)
	}

	s.tag = cart.CapabilityTag()
	s.activeCart = cart
	s.autoDetectTag = false
	if clearHistory {
		s.clearHistoryAndLineage()
		fmt.Fprintf(s.stdout, "Switched tag to %s (cartridge=%s, system prompt updated, history cleared).\n", s.tag, cart.Name())
		return nil
	}
	fmt.Fprintf(
		s.stdout,
		"Switched tag to %s (cartridge=%s, new system prompt active, preserved %d history messages).\n",
		s.tag, cart.Name(), len(s.history),
	)
	return nil
}

func (s *Session) cmdProvider(ctx context.Context, rest string) error {
	arg := strings.TrimSpace(rest)
	if arg == "" {
		eligible, _ := s.rt.Store().EligibleProviders(ctx, s.rt.Now())
		var ids []string
		for _, p := range eligible {
			ids = append(ids, fmt.Sprintf("%s(%s)", p.ID, p.Kind))
		}
		fmt.Fprintf(
			s.stdout,
			"Active route: provider=%s tier=%s quota_shield=%s (eligible: %s)\n",
			s.providerID, s.tier, onOffLabel(!s.bypassMeteredShield), strings.Join(ids, ", "),
		)
		return nil
	}

	prevProv := s.providerID
	prevTier := s.tier
	lower := strings.ToLower(arg)
	switch {
	case lower == "auto" || lower == "local":
		s.providerID = router.ProviderAuto
		s.tier = router.TierLocal
		s.bypassMeteredShield = false
	case router.IsAutoNoShieldAlias(lower):
		s.providerID = router.ProviderAuto
		s.tier = router.TierLocal
		s.bypassMeteredShield = true
	case lower == "metered" || lower == "shield":
		s.providerID = router.ProviderAuto
		s.tier = router.TierMetered
		s.bypassMeteredShield = false
	case lower == "architect" || lower == "frontier":
		s.providerID = router.ProviderAuto
		s.tier = router.TierArchitect
	default:
		if spec, ok := s.rt.Registry().Spec(arg); ok {
			s.providerID = spec.ID
			s.tier = tierForProviderKind(spec.Kind)
			if spec.Kind == provenance.KindMeteredAPI {
				s.bypassMeteredShield = false
			}
		} else if strings.EqualFold(arg, "openrouter") {
			s.providerID = router.ProviderAuto
			s.tier = router.TierMetered
			s.bypassMeteredShield = false
		} else if resolvedID, rKind, ok := s.resolveVendorProviderAlias(ctx, arg); ok {
			s.providerID = resolvedID
			s.tier = tierForProviderKind(rKind)
			if rKind == provenance.KindMeteredAPI {
				if sp, hasSp := s.rt.Registry().Spec(resolvedID); hasSp && sp.EffectiveRole() == providers.RoleArchitect {
					s.tier = router.TierArchitect
				} else {
					s.bypassMeteredShield = false
				}
			}
		} else {
			return fmt.Errorf("unknown provider %q (expected auto, auto_no_shield, local, metered, openrouter, architect, chatgpt, anthropic, gemini, cursor, or configured provider ID)", arg)
		}
	}

	clearedModel := ""
	if s.model != "" && (prevTier != s.tier || (prevProv != s.providerID && s.providerID != router.ProviderAuto && prevProv != router.ProviderAuto)) {
		clearedModel = s.model
		s.model = ""
	}

	s.resetEscalationStreak()
	prevBudget := s.compactionBudgetTokens
	s.syncAutoCompactionBudget(ctx)
	if s.bypassMeteredShield {
		fmt.Fprintf(s.stdout, "Switched route: provider=%s tier=%s (quota-shield=bypassed)\n", s.providerID, s.tier)
	} else {
		fmt.Fprintf(s.stdout, "Switched route: provider=%s tier=%s\n", s.providerID, s.tier)
	}
	if clearedModel != "" {
		fmt.Fprintf(s.stdout, "Cleared previous model override %q for new route (using provider default).\n", clearedModel)
	}
	if !s.compactionPinned && s.compactionBudgetTokens != prevBudget {
		fmt.Fprintf(s.stdout, "Auto-adjusted compaction ceiling: %s\n", s.describeCompactionBudget())
	}
	return nil
}

func (s *Session) cmdShield(rest string) error {
	arg := strings.ToLower(strings.TrimSpace(rest))
	switch arg {
	case "", "status":
		if s.bypassMeteredShield {
			fmt.Fprintln(s.stdout, "OpenRouter Quota-Shield: bypassed (Local $0 -> Frontier CLI, skipping OpenRouter)")
		} else {
			fmt.Fprintln(s.stdout, "OpenRouter Quota-Shield: on (Local $0 -> OpenRouter -> Frontier CLI)")
		}
		return nil
	case "off", "false", "bypass", "disable":
		s.bypassMeteredShield = true
		if s.providerID == router.ProviderAuto && s.tier == router.TierMetered {
			s.tier = router.TierLocal
		}
		fmt.Fprintln(s.stdout, "OpenRouter Quota-Shield: bypassed for this session (Local $0 -> Frontier CLI)")
		return nil
	case "on", "true", "enable":
		s.bypassMeteredShield = false
		fmt.Fprintln(s.stdout, "OpenRouter Quota-Shield: on for this session (Local $0 -> OpenRouter -> Frontier CLI)")
		return nil
	default:
		return fmt.Errorf("invalid /shield argument %q (expected on, off, or status)", rest)
	}
}

func (s *Session) cmdEscalate(ctx context.Context, rest string) error {
	trimmed := strings.TrimSpace(rest)
	if strings.HasPrefix(trimmed, "--streak") {
		tail := strings.TrimSpace(strings.TrimPrefix(trimmed, "--streak"))
		if tail == "" || strings.EqualFold(tail, "status") {
			if s.disableAutoEscalate || s.autoEscalateStreak <= 0 {
				fmt.Fprintln(s.stdout, "Auto-escalate streak: off")
			} else {
				fmt.Fprintf(s.stdout, "Auto-escalate streak: %d consecutive unsatisfactory non-frontier turns (current=%d)\n", s.autoEscalateStreak, s.unsatisfactoryStreak)
			}
			return nil
		}
		if strings.EqualFold(tail, "off") || tail == "0" {
			s.disableAutoEscalate = true
			s.autoEscalateStreak = 0
			s.resetEscalationStreak()
			fmt.Fprintln(s.stdout, "Auto-escalate streak: disabled for this session.")
			return nil
		}
		n, err := strconv.Atoi(tail)
		if err != nil || n < 1 {
			return errors.New("usage: /escalate --streak <n|off> (n must be >= 1)")
		}
		s.disableAutoEscalate = false
		s.autoEscalateStreak = n
		fmt.Fprintf(s.stdout, "Auto-escalate streak set to %d consecutive unsatisfactory non-frontier turns.\n", n)
		return nil
	}

	if !s.lastTurn.valid {
		return errors.New("escalate refused: no completed turn available to escalate")
	}
	if s.activeCart != nil && !s.activeCart.EscalationAllowed() {
		return fmt.Errorf("escalate refused: cartridge %q forbids frontier escalation", s.activeCart.Name())
	}
	isCI, _ := providers.DetectCIEnvironment()
	ctx = providers.WithSeatContext(ctx, providers.SeatContext{
		InteractiveTTY:           s.isInteractiveSeat(),
		CIEnvironment:            isCI,
		ExplicitOperatorEscalate: true,
		TriggerSource:            "chat_escalate",
	})
	if !s.canEscalateToFrontier(ctx) {
		if bErr := s.rt.DiagnoseBlockedCLIDelegates(ctx); bErr != nil {
			return fmt.Errorf("escalate refused: %w", bErr)
		}
		return errors.New("escalate refused: no eligible frontier architect provider configured (enable a role=architect commercial API or subscription_cli)")
	}

	// Build prior history excluding the rejected last turn so the rescued turn
	// cleanly replaces the unsatisfactory assistant reply rather than duplicating it.
	priorBeforeLast := s.History()
	replaceTail := false
	if s.lastTurn.inHistory && len(priorBeforeLast) >= 2 {
		priorBeforeLast = priorBeforeLast[:len(priorBeforeLast)-2]
		replaceTail = true
	}

	var histForBrief []providers.Message
	if s.frontierUsesTaskDelegator(ctx) {
		histForBrief = priorBeforeLast
	}
	rescuePrompt := formatManualEscalationPrompt(s.lastTurn, trimmed, histForBrief)
	parentExecID := strings.TrimSpace(s.lastTurn.attempt.Execution.ID)
	if s.taintedExecutionID != "" {
		parentExecID = s.taintedExecutionID
	} else if parentExecID == "" {
		parentExecID = s.parentExecutionIDForNextTurn()
	}

	var escOverlay *agent.ShadowOverlay
	if s.executionMode == ModeShadow {
		escOverlay = agent.NewShadowOverlay()
	}

	fmt.Fprintf(
		s.stderr,
		"[escalate] re-executing rejected %s/%s turn on frontier architect...\n",
		s.lastTurn.attempt.ProviderID, s.lastTurn.attempt.Model,
	)

	stopHB := s.startTurnHeartbeat(ctx)
	res, err := s.rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:              s.tag,
		Prompt:                     rescuePrompt,
		RecipeQuery:                s.lastTurn.prompt,
		ProviderID:                 router.ProviderAuto,
		Tier:                       router.TierArchitect,
		BypassMeteredShield:        true,
		ParentExecutionID:          parentExecID,
		ForceProprietaryTaint:      true,
		ForceCommercialTaint:       s.sessionCommercialTainted,
		CommercialCartridgeRef:     s.commercialCartridgeRef,
		CommercialBundleSerial:     s.commercialBundleSerial,
		AllowLazyCommercialReembed: true,
		WorkDir:                    s.workDir,
		ShadowOverlay:              escOverlay,
		PruneBudgetTokens:          s.pruneBudgetTokens,
		UseAgentLoop:               true,
		MaxAgentTurns:              s.maxAgentTurns,
		CompactionBudgetTokens:     s.pinnedCompactionBudget(),
		PriorHistory:               priorBeforeLast,
		RunVerification:            s.runVerification,
		SandboxOverride:            s.sandboxOverride,
		ShellMode:                  s.shellMode,
		ShellApprover:              s.promptShellApproval,
		ShellAllowStore:            s.shellAllowStore,
		SkipQueryEmbedding:         s.skipEmbedding,
		OnToolCall: func(turn int, toolName string, targetPath string) {
			s.touchActivity()
			if strings.TrimSpace(targetPath) != "" {
				fmt.Fprintf(s.stderr, "[turn %d] %s: %s\n", turn, toolName, targetPath)
			} else {
				fmt.Fprintf(s.stderr, "[turn %d] %s\n", turn, toolName)
			}
		},
	})
	stopHB()
	s.stats.ManualEscalations++
	if err != nil {
		s.accumulateAttemptsUsage(res.Attempts)
		for _, a := range res.Attempts {
			s.recordHistoryLineage(a.Execution)
		}
		s.sessionTainted = true
		s.resetEscalationStreak()
		return err
	}

	s.stats.TurnsCompleted++
	if len(res.Attempts) > 0 {
		s.accumulateAttemptsUsage(res.Attempts)
	} else {
		s.addUsage(res.Final.Usage)
	}

	userHistPrompt := s.lastTurn.prompt
	if trimmed != "" {
		userHistPrompt = s.lastTurn.prompt + "\n\n[Escalation feedback: " + trimmed + "]"
	}

	cleanOut := strings.TrimSpace(res.Final.OutputText)
	if cleanOut != "" {
		fmt.Fprintln(s.stdout, cleanOut)
	} else if len(res.Final.ModifiedFiles) > 0 && escOverlay == nil {
		fmt.Fprintf(s.stdout, "Modified files: %s\n", strings.Join(res.Final.ModifiedFiles, ", "))
	}

	escShadowRejected := false
	if escOverlay != nil {
		if escOverlay.HasChanges() {
			dec, _, sErr := s.promptShadowApproval(ctx, escOverlay)
			if sErr != nil {
				return sErr
			}
			if dec == "APPROVE" {
				applied, cp, aErr := escOverlay.ApplyWithCheckpoint(s.checkpointDir, s.workDir, s.tag, userHistPrompt, time.Now().UTC())
				if aErr != nil {
					return fmt.Errorf("apply escalated shadow changes: %w", aErr)
				}
				res.Final.ModifiedFiles = applied
				if cp.ID != "" {
					fmt.Fprintf(s.stdout, "[shadow] Approved escalated fix — applied %d file(s): %s (filesystem-only rollback: /undo %s)\n", len(applied), strings.Join(applied, ", "), cp.ID)
				} else {
					fmt.Fprintf(s.stdout, "[shadow] Approved escalated fix — applied %d file(s): %s\n", len(applied), strings.Join(applied, ", "))
				}
				if s.runVerification {
					finalized, fErr := s.rt.FinalizeDeferredAttempt(
						ctx, res.Plan.Cartridge, res.Final, s.workDir, true, s.sandboxOverride, 0, false, "", userHistPrompt, s.skipEmbedding,
					)
					if cp.ID != "" && (fErr != nil || finalized.Verification.Status == provenance.VerifyFailed) {
						if _, restored, uErr := agent.UndoCheckpoint(s.checkpointDir, s.workDir, cp.ID, true, time.Now().UTC()); uErr == nil {
							fmt.Fprintf(s.stdout, "[shadow] Local verification failed — automatically reverted filesystem checkpoint %s (%d file(s) restored).\n", cp.ID, len(restored))
						}
					}
					if fErr != nil {
						return fErr
					}
					res.Final = finalized
				}
			} else {
				res.Final.ModifiedFiles = nil
				escShadowRejected = true
				fmt.Fprintln(s.stdout, "[shadow] Rejected escalated proposal — 0 workspace files modified.")
			}
		} else if s.runVerification {
			finalized, fErr := s.rt.FinalizeDeferredAttempt(
				ctx, res.Plan.Cartridge, res.Final, s.workDir, true, s.sandboxOverride, 0, false, "", userHistPrompt, s.skipEmbedding,
			)
			if fErr != nil {
				return fErr
			}
			res.Final = finalized
		}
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

	historyAssistantText := stripThinkTags(cleanOut)
	if escShadowRejected {
		if historyAssistantText != "" {
			historyAssistantText += "\n[Operator rejected staged shadow proposal; 0 workspace files modified]"
		} else {
			historyAssistantText = "[Operator rejected staged shadow proposal; 0 workspace files modified]"
		}
	} else if historyAssistantText == "" {
		if len(res.Final.ModifiedFiles) > 0 {
			historyAssistantText = "(completed workspace edits: " + strings.Join(res.Final.ModifiedFiles, ", ") + ")"
		} else {
			historyAssistantText = "(completed turn with no text output)"
		}
	}

	if replaceTail && len(s.history) >= 2 {
		s.history = s.history[:len(s.history)-2]
	}
	s.history = append(
		s.history,
		providers.Message{Role: "user", Content: userHistPrompt},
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
		prompt:    userHistPrompt,
		attempt:   res.Final,
	}

	if verifyStatus == provenance.VerifyFailed && strings.TrimSpace(res.Final.Verification.FailureExcerpt) != "" {
		fmt.Fprintf(s.stderr, "[verify failed] %s\n", strings.TrimSpace(res.Final.Verification.FailureExcerpt))
	}
	fmt.Fprintf(
		s.stderr,
		"[via %s/%s (escalated) | %d in (%d cached) / %d out | verify=%s | trainable=%t | session=$%.4f]\n",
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

func (s *Session) cmdModel(ctx context.Context, rest string) error {
	arg := strings.TrimSpace(rest)
	if arg == "" {
		if s.model == "" {
			fmt.Fprintln(s.stdout, "Active model override: (default)")
		} else {
			fmt.Fprintf(s.stdout, "Active model override: %s\n", s.model)
		}
		return nil
	}
	switch strings.ToLower(arg) {
	case "default", "auto", "none", "clear":
		s.model = ""
		fmt.Fprintln(s.stdout, "Cleared model override (using Cartridge / provider default).")
	default:
		s.model = arg
		fmt.Fprintf(s.stdout, "Model override set to %s\n", s.model)
	}
	prevBudget := s.compactionBudgetTokens
	s.syncAutoCompactionBudget(ctx)
	if !s.compactionPinned && s.compactionBudgetTokens != prevBudget {
		fmt.Fprintf(s.stdout, "Auto-adjusted compaction ceiling: %s\n", s.describeCompactionBudget())
	}
	if s.warmupOnStart {
		return s.warmupActiveLocalModel(ctx)
	}
	return nil
}

// warmupActiveLocalModel blocks before rendering the interactive prompt until
// the active local GPU model is loaded into VRAM and the Cartridge system+tools
// KV-cache prefix is pre-warmed. Pressing Ctrl-C skips warmup without exiting.
func (s *Session) warmupActiveLocalModel(ctx context.Context) error {
	provID, modelName, isLocal, err := s.rt.PreviewLocalTarget(
		ctx, s.tag, s.providerID, s.tier, s.model, s.bypassMeteredShield,
	)
	if err != nil || !isLocal {
		return nil
	}

	fmt.Fprintf(
		s.stderr,
		"Loading local model %s/%s into VRAM & pre-warming KV cache (Ctrl-C to skip) ... ",
		provID, modelName,
	)

	tCtx, cancelTimeout := context.WithTimeout(ctx, s.warmupTimeout)
	defer cancelTimeout()
	sigCtx, stopSig := signal.NotifyContext(tCtx, os.Interrupt)
	defer stopSig()

	wRes, wErr := s.rt.WarmupLocal(sigCtx, router.WarmupRequest{
		CapabilityTag:       s.tag,
		ProviderID:          s.providerID,
		Tier:                s.tier,
		Model:               s.model,
		WorkDir:             s.workDir,
		ShellMode:           s.shellMode,
		BypassMeteredShield: s.bypassMeteredShield,
	})
	if wErr != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(s.stderr, "aborted")
			return ctx.Err()
		}
		if errors.Is(wErr, context.Canceled) {
			fmt.Fprintln(s.stderr, "skipped")
			return nil
		}
		fmt.Fprintf(s.stderr, "warning (%v)\n", wErr)
		return nil
	}
	if !wRes.WarmupRun {
		fmt.Fprintln(s.stderr, "skipped")
		return nil
	}
	if wRes.PromptTokens > 0 {
		fmt.Fprintf(s.stderr, "ready (%dms, %d prefix tokens warm)\n", wRes.LatencyMS, wRes.PromptTokens)
	} else {
		fmt.Fprintf(s.stderr, "ready (%dms)\n", wRes.LatencyMS)
	}
	return nil
}

func (s *Session) cmdVerify(rest string) error {
	fields := strings.Fields(strings.ToLower(rest))
	if len(fields) == 0 {
		s.runVerification = !s.runVerification
	} else {
		for _, tok := range fields {
			switch tok {
			case "on", "true":
				s.runVerification = true
			case "off", "false":
				s.runVerification = false
			case "default":
				s.sandboxOverride = ""
			case verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
				s.runVerification = true
				s.sandboxOverride = tok
			default:
				return fmt.Errorf("invalid /verify argument %q (expected on, off, none, docker, or podman)", tok)
			}
		}
	}

	sbLabel := s.sandboxOverride
	if sbLabel == "" {
		sbLabel = "cartridge-default"
	}
	fmt.Fprintf(s.stdout, "Verification: %s (sandbox=%s)\n", onOffLabel(s.runVerification), sbLabel)
	return nil
}

func (s *Session) describeShellMode() string {
	switch s.shellMode {
	case agent.ShellModeSandbox:
		return "sandbox (run_verification + air-gapped --network=none container run_command)"
	case agent.ShellModePrompt:
		return "prompt (run_verification + guardrailed host run_command with [y/n/p/b] confirmation)"
	case agent.ShellModeAuto:
		return "auto (run_verification + autonomous guardrailed host run_command)"
	case agent.ShellModeReadOnly:
		return "readonly (run_verification + non-mutating live discovery/audit commands; mutations & secret dumps blocked)"
	default:
		return "off (default: Cartridge run_verification only, no arbitrary shell)"
	}
}

func (s *Session) cmdShell(ctx context.Context, rest string) error {
	arg := strings.ToLower(strings.TrimSpace(rest))
	switch arg {
	case "", "status":
		fmt.Fprintf(s.stdout, "Shell mode: %s\n", s.describeShellMode())
		return nil
	case "reset", "clear":
		if s.shellAllowStore != nil {
			s.shellAllowStore.Reset()
		}
		fmt.Fprintln(s.stdout, "Cleared session-approved /shell prompt command prefixes.")
		return nil
	}

	mode, err := agent.NormalizeShellMode(arg)
	if err != nil {
		return fmt.Errorf("invalid /shell argument %q (expected off, readonly, sandbox, prompt, auto, reset, or status)", rest)
	}
	prev := s.shellMode
	s.shellMode = mode
	if mode == agent.ShellModeOff && s.shellAllowStore != nil {
		s.shellAllowStore.Reset()
	}
	fmt.Fprintf(s.stdout, "Shell mode: %s\n", s.describeShellMode())
	if s.warmupOnStart && prev != mode {
		return s.warmupActiveLocalModel(ctx)
	}
	return nil
}

func (s *Session) touchActivity() {
	s.lastActivityNano.Store(time.Now().UnixNano())
}

func (s *Session) startTurnHeartbeat(ctx context.Context) func() {
	started := time.Now()
	s.touchActivity()
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if s.waitingApproval.Load() {
					continue
				}
				last := time.Unix(0, s.lastActivityNano.Load())
				if now.Sub(last) >= 19*time.Second {
					elapsed := int(now.Sub(started).Round(time.Second).Seconds())
					fmt.Fprintf(s.stderr, "[working] turn still running (%ds elapsed; /stop or Ctrl-C to cancel) ...\n", elapsed)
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

func (s *Session) promptShellApproval(ctx context.Context, req agent.ShellApprovalRequest) (agent.ShellApprovalDecision, error) {
	s.waitingApproval.Store(true)
	defer func() {
		s.waitingApproval.Store(false)
		s.touchActivity()
	}()
	cmdPreview := strings.Join(req.Argv, " ")
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "(none provided)"
	}
	promptLine := "  Allow? [y]es / [n]o (default) — or type feedback to deny & steer: "
	if req.Prefix != "" {
		promptLine = fmt.Sprintf(
			"  Allow? [y]es / [n]o (default) / [p]refix allow %q / [b]lock %q — or type feedback to steer: ",
			req.Prefix, req.Prefix,
		)
	}

	var ans string
	if s.asyncInputEnabled && s.stdinFile != nil && !s.sawEOF {
		ch := make(chan string, 1)
		s.queueMu.Lock()
		s.approvalReplyCh = ch
		s.queueMu.Unlock()
		defer func() {
			s.queueMu.Lock()
			if s.approvalReplyCh == ch {
				s.approvalReplyCh = nil
			}
			s.queueMu.Unlock()
		}()

		fmt.Fprintf(
			s.stderr,
			"\n[shell approval] model requests host command in %s:\n  cmd:    %s\n  reason: %s\n%s",
			req.WorkDir, cmdPreview, reason, promptLine,
		)

		select {
		case <-ctx.Done():
			return agent.ShellDeny, ctx.Err()
		case reply, ok := <-ch:
			if !ok {
				fmt.Fprintln(s.stderr, "\n[shell approval] denied (EOF)")
				return agent.ShellDeny, nil
			}
			ans = reply
		}
	} else {
		fmt.Fprintf(
			s.stderr,
			"\n[shell approval] model requests host command in %s:\n  cmd:    %s\n  reason: %s\n%s",
			req.WorkDir, cmdPreview, reason, promptLine,
		)
		if s.reader == nil || s.sawEOF {
			fmt.Fprintln(s.stderr, "[shell approval] denied (non-interactive stdin)")
			return agent.ShellDeny, nil
		}
		rawAns, rErr := readBoundedLine(s.reader, 4096)
		if errors.Is(rErr, io.EOF) && strings.TrimSpace(rawAns) == "" {
			s.sawEOF = true
			fmt.Fprintln(s.stderr, "[shell approval] denied (EOF)")
			return agent.ShellDeny, nil
		}
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return agent.ShellDeny, rErr
		}
		if errors.Is(rErr, io.EOF) {
			s.sawEOF = true
		}
		ans = rawAns
	}

	dec, feedback := agent.ParseShellApprovalInput(ans, req.Prefix)
	switch dec {
	case agent.ShellAllowOnce:
		fmt.Fprintln(s.stderr, "[shell approval] approved (once)")
		return agent.ShellAllowOnce, nil
	case agent.ShellAllowPrefix:
		fmt.Fprintf(s.stderr, "[shell approval] approved prefix %q in %s for this session\n", req.Prefix, req.WorkDir)
		return agent.ShellAllowPrefix, nil
	case agent.ShellBlockPrefix:
		if feedback != "" {
			fmt.Fprintf(s.stderr, "[shell approval] blocked prefix %q for this session with feedback -> steering model\n", req.Prefix)
		} else {
			fmt.Fprintf(s.stderr, "[shell approval] blocked prefix %q for this session\n", req.Prefix)
		}
		return agent.ShellBlockPrefix, agent.FormatShellDeniedError(cmdPreview, feedback)
	default:
		if feedback != "" {
			fmt.Fprintln(s.stderr, "[shell approval] denied with feedback -> steering model")
			return agent.ShellDeny, agent.FormatShellDeniedError(cmdPreview, feedback)
		}
		fmt.Fprintln(s.stderr, "[shell approval] denied")
		return agent.ShellDeny, nil
	}
}

func (s *Session) cmdPrune(ctx context.Context, rest string) error {
	arg := strings.TrimSpace(rest)
	if strings.EqualFold(arg, "off") {
		s.pruneBudgetTokens = 0
		fmt.Fprintln(s.stdout, "Per-turn workspace pruning disabled (0 tokens).")
		return nil
	}
	if arg != "" {
		if n, err := strconv.Atoi(arg); err == nil {
			if n < 0 {
				return errors.New("/prune budget must be >= 0 (or 'off')")
			}
			s.pruneBudgetTokens = n
			if n == 0 {
				fmt.Fprintln(s.stdout, "Per-turn workspace pruning disabled (0 tokens).")
			} else {
				fmt.Fprintf(s.stdout, "Per-turn workspace pruning budget set to %d tokens.\n", n)
			}
			return nil
		}
	}

	budget := s.pruneBudgetTokens
	if budget <= 0 {
		budget = pruner.DefaultBudgetTokens
	}
	provID, model := s.resolveEstimatorTarget(ctx)
	res, err := pruner.Prune(ctx, pruner.Request{
		WorkDir:      s.workDir,
		Query:        arg,
		BudgetTokens: budget,
		Estimator:    s.rt.EstimatorFor(provID, model),
	})
	if err != nil {
		return fmt.Errorf("prune workspace: %w", err)
	}

	fmt.Fprintf(
		s.stdout,
		"=== Workspace Context Pruner (%s | %d files scanned | %d / %d tokens | %d slices, %d dropped) ===\n",
		res.SearchBackend, res.FilesScanned, res.UsedTokens, res.BudgetTokens, len(res.Slices), res.DroppedSlices,
	)
	if strings.TrimSpace(res.Rendered) != "" {
		fmt.Fprintln(s.stdout, strings.TrimSpace(res.Rendered))
	}
	return nil
}

func (s *Session) cmdSearch(ctx context.Context, rest string) error {
	queryText := strings.TrimSpace(rest)
	if queryText == "" {
		return errors.New("usage: /search <query>")
	}

	var filterTag string
	if strings.HasPrefix(queryText, "--tag ") || strings.HasPrefix(queryText, "--tag\t") {
		_, afterFlag := splitCommandName(queryText)
		tagTok, rem, tErr := splitFirstArg(afterFlag)
		if tErr != nil || tagTok == "" || strings.TrimSpace(rem) == "" {
			return errors.New("usage: /search [--tag <capability_tag>] <query>")
		}
		filterTag = tagTok
		queryText = strings.TrimSpace(rem)
	}

	var queryVec []float32
	embedUsed := false
	if !s.skipEmbedding {
		if emb, ok := s.rt.Registry().DefaultEmbedder(); ok && emb != nil {
			vecs, embErr := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{queryText},
				Purpose: providers.EmbedPurposeQuery,
			})
			if embErr == nil && len(vecs) == 1 && len(vecs[0]) == s.rt.Store().EmbedDim() {
				queryVec = vecs[0]
				embedUsed = true
			}
		}
	}

	hits, err := s.rt.Store().SearchRecipes(ctx, store.SearchQuery{
		Text:          queryText,
		Embedding:     queryVec,
		CapabilityTag: filterTag,
		Limit:         DefaultSearchLimit,
	})
	if err != nil {
		return fmt.Errorf("search recipe cache: %w", err)
	}

	mode := "FTS5-only"
	if embedUsed {
		mode = fmt.Sprintf("Hybrid FTS5 + sqlite-vec (%s)", s.rt.Store().EmbedModel())
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Recipe cache search (%s) — %d match(es):\n", mode, len(hits))
	if len(hits) > 0 {
		tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RANK\tRRF_SCORE\tFTS\tVEC\tTAG\tLICENSE\tTRAINABLE\tTITLE")
		for i, h := range hits {
			ftsStr := "-"
			if h.FTSRank > 0 {
				ftsStr = fmt.Sprintf("#%d", h.FTSRank)
			}
			vecStr := "-"
			if h.VecRank > 0 {
				vecStr = fmt.Sprintf("#%d (%.4f)", h.VecRank, h.CosineDistance)
			}
			fmt.Fprintf(
				tw, "%d\t%.6f\t%s\t%s\t%s\t%s\t%t\t%s\n",
				i+1, h.RRFScore, ftsStr, vecStr,
				h.Recipe.CapabilityTag, h.Recipe.SourceLicense, h.Recipe.Trainable, h.Recipe.Title,
			)
		}
		_ = tw.Flush()
	}
	_, _ = io.WriteString(s.stdout, buf.String())
	return nil
}

func (s *Session) cmdNew(ctx context.Context, rest string) error {
	dirRaw, afterDir, err := splitFirstArg(rest)
	if err != nil || dirRaw == "" {
		return errors.New("usage: /new <dir> <tag> <prompt>")
	}
	tagRaw, promptRaw, err := splitFirstArg(afterDir)
	if err != nil || tagRaw == "" || strings.TrimSpace(promptRaw) == "" {
		return errors.New("usage: /new <dir> <tag> <prompt>")
	}

	if strings.ContainsRune(dirRaw, '\x00') {
		return errors.New("/new: target directory contains invalid NUL byte")
	}

	// Validate Cartridge tag before creating any directory on disk.
	cart, err := s.rt.DiscoverCartridgeByTag(tagRaw)
	if err != nil {
		return fmt.Errorf("/new cartridge %q: %w", tagRaw, err)
	}

	targetDir := dirRaw
	if !filepath.IsAbs(targetDir) {
		targetDir = filepath.Join(s.workDir, targetDir)
	}
	targetDir, err = filepath.Abs(targetDir)
	if err != nil {
		return fmt.Errorf("/new resolve directory %q: %w", dirRaw, err)
	}

	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("/new create directory %q: %w", targetDir, err)
	}
	realDir, err := pruner.CanonicalizeWorkDir(targetDir)
	if err != nil {
		return fmt.Errorf("/new canonicalize directory %q: %w", targetDir, err)
	}

	s.workDir = realDir
	s.tag = cart.CapabilityTag()
	s.activeCart = cart
	s.autoDetectTag = false
	s.resetEscalationStreak()
	fmt.Fprintf(s.stderr, "[new] workspace=%s tag=%s (verification enabled for bootstrap turn)\n", s.workDir, s.tag)

	return s.executeTurn(ctx, promptRaw, true)
}

func (s *Session) cmdBatch(ctx context.Context, rest string) error {
	goal := strings.TrimSpace(rest)
	if goal == "" {
		return errors.New("usage: /batch <goal>")
	}

	b, err := batcher.New(s.rt)
	if err != nil {
		return err
	}

	archProv := router.ProviderAuto
	if s.providerID != "" && s.providerID != router.ProviderAuto {
		archProv = s.providerID
	} else if s.tier == router.TierArchitect || s.tier == router.TierMetered {
		archProv = batcher.TierHintFrontier
	}

	res, err := b.Run(ctx, batcher.Request{
		Goal:                  goal,
		WorkDir:               s.workDir,
		ArchitectProvider:     archProv,
		ArchitectModel:        s.model,
		MaxAgentTurns:         s.maxAgentTurns,
		RunVerification:       s.runVerification,
		SandboxOverride:       s.sandboxOverride,
		ParentExecutionID:     s.parentExecutionIDForNextTurn(),
		ForceProprietaryTaint: s.sessionTainted || s.taintedExecutionID != "",
		BypassMeteredShield:   s.bypassMeteredShield,
		SkipQueryEmbedding:    s.skipEmbedding,
	})
	s.recordBatchLineage(ctx, res, archProv)
	if err != nil {
		s.addUsage(res.TotalUsage)
		return fmt.Errorf("batch execution failed: %w", err)
	}

	s.stats.TurnsCompleted++
	s.addUsage(res.TotalUsage)
	var unitLines []string
	for _, ur := range res.UnitResults {
		switch ur.Verification.Status {
		case provenance.VerifyPassed:
			s.stats.VerificationsPassed++
		case provenance.VerifyFailed:
			s.stats.VerificationsFailed++
		}
		unitLines = append(
			unitLines,
			fmt.Sprintf("- [%s] %s (%s via %s/%s, verify=%s)", ur.Unit.ID, ur.Unit.Title, ur.Unit.CapabilityTag, ur.ProviderID, ur.Model, ur.Verification.Status),
		)
	}

	summaryText := fmt.Sprintf(
		"Completed /batch (%d units across %d DAG level(s)):\n%s",
		len(res.UnitResults), len(res.Levels), strings.Join(unitLines, "\n"),
	)
	s.history = append(
		s.history,
		providers.Message{Role: "user", Content: "/batch " + goal},
		providers.Message{Role: "assistant", Content: summaryText},
	)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "=== Batch Execution Summary ===\n")
	fmt.Fprintf(&buf, "  Goal:           %s\n", res.Plan.Goal)
	fmt.Fprintf(&buf, "  Architect:      %s / %s\n", res.ArchitectProviderID, res.ArchitectModel)
	fmt.Fprintf(&buf, "  DAG Topology:   %d unit(s) across %d level(s)\n", len(res.UnitResults), len(res.Levels))
	if res.FrontierSubprocessInvocations > 0 || res.ColdStartTokensSaved > 0 {
		fmt.Fprintf(&buf, "  Frontier Batch: %d coalesced unit(s) in %d CLI call(s) (~%d cold-start tokens saved)\n",
			res.CoalescedFrontierUnits, res.FrontierSubprocessInvocations, res.ColdStartTokensSaved,
		)
	}
	fmt.Fprintf(&buf, "  Batch Usage:    %d in (%d cached) / %d out | cost=$%.4f\n",
		res.TotalUsage.PromptTokens, res.TotalUsage.CachedTokens, res.TotalUsage.OutputTokens, res.TotalUsage.EstCostUSD,
	)
	for _, line := range unitLines {
		fmt.Fprintln(&buf, " ", line)
	}
	_, _ = io.WriteString(s.stdout, buf.String())
	return nil
}

func (s *Session) cmdCapture(ctx context.Context, rest string) error {
	if !s.lastTurn.valid {
		return errors.New("capture refused: no completed turn available to capture")
	}
	vStatus := s.lastTurn.attempt.Execution.VerifyStatus
	if vStatus != provenance.VerifyPassed {
		return fmt.Errorf(
			"capture refused: last turn verification status is %q (ADR-001 requires verify=%q; run with /verify on or /new)",
			vStatus, provenance.VerifyPassed,
		)
	}

	titleOverride := strings.TrimSpace(rest)
	recipeID, err := s.rt.CaptureVerifiedRecipe(
		ctx,
		s.lastTurn.cartridge,
		s.lastTurn.attempt.Execution,
		titleOverride,
		s.lastTurn.prompt,
		s.lastTurn.attempt.OutputText,
		s.lastTurn.attempt.ModifiedFiles,
		s.skipEmbedding,
	)
	if err != nil {
		return fmt.Errorf("capture verified recipe: %w", err)
	}
	if strings.TrimSpace(recipeID) == "" {
		return errors.New("capture refused: last turn produced no capturable solution text or modified files")
	}

	s.lastTurn.capturedID = recipeID
	s.stats.RecipesCaptured++
	cartName := s.tag
	if s.lastTurn.cartridge != nil {
		cartName = s.lastTurn.cartridge.Name()
	}
	fmt.Fprintf(
		s.stdout,
		"Captured verified recipe %s (tag=%s, license=%s, trainable=%t)\n%s\n",
		recipeID,
		s.lastTurn.attempt.Execution.CapabilityTag,
		s.lastTurn.attempt.Execution.SourceLicense,
		s.lastTurn.attempt.Execution.Trainable,
		formatCachedRecipeLine(cartName, titleOverride, s.lastTurn.prompt, recipeID),
	)
	return nil
}

func (s *Session) cmdFeedback(rest string) error {
	if !s.lastTurn.valid {
		return errors.New("feedback refused: no completed turn available in this chat session yet")
	}
	outPath := ""
	note := strings.TrimSpace(rest)
	if strings.HasPrefix(note, "--out ") {
		tail := strings.TrimSpace(strings.TrimPrefix(note, "--out "))
		if sp := strings.IndexAny(tail, " \t"); sp > 0 {
			outPath = strings.TrimSpace(tail[:sp])
			note = strings.TrimSpace(tail[sp+1:])
		} else {
			outPath = tail
			note = ""
		}
	}

	cartName := ""
	cartVer := "0.1.0"
	if s.lastTurn.cartridge != nil {
		cartName = s.lastTurn.cartridge.Name()
		cartVer = s.lastTurn.cartridge.Manifest.Metadata.Version
	}
	provKind := "local"
	provBackend := ""
	if s.rt != nil && s.rt.Registry() != nil {
		if sp, ok := s.rt.Registry().Spec(s.lastTurn.attempt.ProviderID); ok {
			provKind = string(sp.Kind)
			provBackend = sp.Backend
		}
	}

	rep, err := feedback.BuildScrubbedFeedbackReport(feedback.BuildFeedbackInput{
		Exec:                  s.lastTurn.attempt.Execution,
		CartridgeName:         cartName,
		CartridgeVersion:      cartVer,
		ExecutionMode:         s.executionMode,
		ProviderKind:          provKind,
		ProviderBackend:       provBackend,
		TurnCount:             s.lastTurn.attempt.AgentTurns,
		SensitiveReadsBlocked: s.lastTurn.attempt.SensitiveReadsBlocked,
		OperatorNote:          note,
		SubmissionChannel:     feedback.ChannelCLIDirect,
		Now:                   time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	rawJSON, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(outPath, append(rawJSON, '\n'), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(s.stdout, "Saved scrubbed diagnostic bundle (%d bytes, 0600): %s (0 bytes transmitted)\n", len(rawJSON)+1, outPath)
		return nil
	}
	fmt.Fprintf(s.stdout, "=== Scrubbed Feedback Report Preview (0 bytes transmitted) ===\n%s\n", string(rawJSON))
	fmt.Fprintf(s.stdout, "To save or submit: `/feedback --out report.json <note>` or `%s feedback submit --exec %s`\n", brand.AppName, s.lastTurn.attempt.Execution.ID)
	return nil
}

func (s *Session) cmdQueue() {
	queued := s.PendingQueue()
	if len(queued) == 0 {
		fmt.Fprintln(s.stdout, "Follow-up queue is empty.")
		return
	}
	fmt.Fprintf(s.stdout, "Queued follow-up items (%d):\n", len(queued))
	for i, item := range queued {
		fmt.Fprintf(s.stdout, "  %d. %s\n", i+1, truncateUTF8(item, 140))
	}
}

func (s *Session) cmdDrop(rest string) error {
	arg := strings.ToLower(strings.TrimSpace(rest))
	s.queueMu.Lock()
	defer s.queueMu.Unlock()

	if len(s.pendingQueue) == 0 {
		fmt.Fprintln(s.stdout, "Follow-up queue is already empty.")
		return nil
	}
	if arg == "" || arg == "all" || arg == "*" {
		n := len(s.pendingQueue)
		s.pendingQueue = nil
		fmt.Fprintf(s.stdout, "Cleared %d queued follow-up item(s).\n", n)
		return nil
	}
	idx, err := strconv.Atoi(arg)
	if err != nil || idx < 1 || idx > len(s.pendingQueue) {
		return fmt.Errorf("usage: /drop [all|1..%d]", len(s.pendingQueue))
	}
	removed := s.pendingQueue[idx-1]
	s.pendingQueue = append(s.pendingQueue[:idx-1], s.pendingQueue[idx:]...)
	fmt.Fprintf(s.stdout, "Dropped queued item #%d: %s\n", idx, truncateUTF8(removed, 100))
	return nil
}

func (s *Session) pinnedCompactionBudget() int {
	if s.compactionPinned {
		return s.compactionBudgetTokens
	}
	return 0
}

func (s *Session) syncAutoCompactionBudget(ctx context.Context) {
	if s.compactionPinned || s.rt == nil {
		return
	}
	plan, err := s.rt.Plan(ctx, router.RunRequest{
		CapabilityTag:       s.tag,
		Prompt:              "probe",
		ProviderID:          s.providerID,
		Tier:                s.tier,
		Model:               s.model,
		BypassMeteredShield: s.bypassMeteredShield,
		SkipQueryEmbedding:  true,
		DryRun:              true,
	})
	if err != nil {
		return
	}
	if provenance.IsCLIDelegateKind(plan.SelectedProvider.Kind) {
		return
	}
	budget, info := s.rt.ResolveCompactionBudget(ctx, plan.SelectedProvider.ID, plan.SelectedModel, plan.Cartridge, 0)
	if budget > 0 {
		s.compactionBudgetTokens = budget
	}
	s.lastContextInfo = info
}

func (s *Session) describeCompactionBudget() string {
	if s.compactionPinned {
		return fmt.Sprintf("%d tokens (pinned via --compaction-budget or /compact budget)", s.compactionBudgetTokens)
	}
	if s.lastContextInfo.EffectiveContextTokens > 0 {
		dualNote := ""
		if s.lastContextInfo.DualGPUActive {
			dualNote = ", dual-GPU"
		}
		return fmt.Sprintf(
			"%d tokens (auto from %d ctx%s via %s)",
			s.compactionBudgetTokens,
			s.lastContextInfo.EffectiveContextTokens,
			dualNote,
			s.lastContextInfo.Source,
		)
	}
	if s.lastContextInfo.Source != "" && s.lastContextInfo.Source != "fallback" {
		return fmt.Sprintf("%d tokens (%s)", s.compactionBudgetTokens, s.lastContextInfo.Source)
	}
	return fmt.Sprintf("%d tokens (auto fallback)", s.compactionBudgetTokens)
}

func (s *Session) cmdCompact(ctx context.Context, rest string) error {
	trimmed := strings.TrimSpace(rest)
	fields := strings.Fields(trimmed)

	if len(fields) >= 1 {
		sub := strings.ToLower(fields[0])
		switch sub {
		case "status", "detect", "info":
			if sub == "detect" {
				s.rt.InvalidateContextCache()
			}
			s.syncAutoCompactionBudget(ctx)
			plan, err := s.rt.Plan(ctx, router.RunRequest{
				CapabilityTag:       s.tag,
				Prompt:              "probe",
				ProviderID:          s.providerID,
				Tier:                s.tier,
				Model:               s.model,
				BypassMeteredShield: s.bypassMeteredShield,
				SkipQueryEmbedding:  true,
				DryRun:              true,
			})
			fmt.Fprintf(s.stdout, "=== Context & Compaction Status ===\n")
			if err == nil {
				fmt.Fprintf(s.stdout, "  Active Target:     %s / %s (%s)\n", plan.SelectedProvider.ID, plan.SelectedModel, plan.SelectedProvider.Kind)
				if !provenance.IsCLIDelegateKind(plan.SelectedProvider.Kind) {
					recBudget, info := s.rt.ResolveCompactionBudget(ctx, plan.SelectedProvider.ID, plan.SelectedModel, plan.Cartridge, 0)
					if info.EffectiveContextTokens > 0 {
						fmt.Fprintf(s.stdout, "  Detected Context:  %d tokens (source=%s)\n", info.EffectiveContextTokens, info.Source)
						if info.NativeContextTokens > 0 {
							fmt.Fprintf(s.stdout, "  Native Max Ctx:    %d tokens\n", info.NativeContextTokens)
						}
						if info.DualGPUContextTokens > 0 {
							fmt.Fprintf(s.stdout, "  Dual-GPU NumCtx:   %d tokens (dual_gpu_active=%t)\n", info.DualGPUContextTokens, info.DualGPUActive)
						}
					} else {
						fmt.Fprintf(s.stdout, "  Detected Context:  (not reported by backend; source=%s)\n", info.Source)
					}
					fmt.Fprintf(s.stdout, "  Recommended Auto:  %d tokens\n", recBudget)
				}
			}
			fmt.Fprintf(s.stdout, "  Active Ceiling:    %s\n", s.describeCompactionBudget())
			return nil

		case "auto":
			s.compactionPinned = false
			s.syncAutoCompactionBudget(ctx)
			fmt.Fprintf(s.stdout, "Compaction ceiling set to automatic detection: %s\n", s.describeCompactionBudget())
			return nil

		case "budget":
			if len(fields) != 2 {
				return errors.New("usage: /compact budget <tokens|auto>")
			}
			if strings.EqualFold(fields[1], "auto") || strings.EqualFold(fields[1], "default") {
				s.compactionPinned = false
				s.syncAutoCompactionBudget(ctx)
				fmt.Fprintf(s.stdout, "Compaction ceiling set to automatic detection: %s\n", s.describeCompactionBudget())
				return nil
			}
			n, pErr := strconv.Atoi(fields[1])
			if pErr != nil || n < 512 {
				return fmt.Errorf("invalid compaction budget %q (expected integer >= 512 or 'auto')", fields[1])
			}
			s.compactionBudgetTokens = n
			s.compactionPinned = true
			fmt.Fprintf(s.stdout, "Pinned session compaction ceiling to %d tokens.\n", s.compactionBudgetTokens)
			return nil

		default:
			if len(fields) == 1 {
				if n, pErr := strconv.Atoi(sub); pErr == nil && n >= 512 {
					s.compactionBudgetTokens = n
					s.compactionPinned = true
					fmt.Fprintf(s.stdout, "Pinned session compaction ceiling to %d tokens.\n", s.compactionBudgetTokens)
					return nil
				}
			}
			return fmt.Errorf("usage: /compact [status | detect | budget <tokens|auto>]")
		}
	}

	if len(s.history) == 0 {
		fmt.Fprintln(s.stdout, "History is empty (0 messages).")
		return nil
	}
	if len(s.history) <= 2 {
		toks := s.estimateHistoryTokens(ctx, s.history)
		fmt.Fprintf(s.stdout, "History has 1 exchange (%d messages, ~%d tokens); nothing older to compact.\n", len(s.history), toks)
		return nil
	}

	beforeMsgs := len(s.history)
	beforeToks := s.estimateHistoryTokens(ctx, s.history)

	older := s.history[:len(s.history)-2]
	recent := s.history[len(s.history)-2:]
	sumUser, sumAssistant := summarizeExchanges(older, maxSummaryBulletBytes)
	s.history = []providers.Message{sumUser, sumAssistant, recent[0], recent[1]}
	s.stats.Compactions++

	afterToks := s.estimateHistoryTokens(ctx, s.history)
	fmt.Fprintf(
		s.stdout,
		"Compacted history: %d -> %d messages (~%d -> ~%d tokens).\n",
		beforeMsgs, len(s.history), beforeToks, afterToks,
	)
	return nil
}

func (s *Session) compactHistoryToBudget(ctx context.Context, budget int) (compacted bool, beforeToks int, afterToks int) {
	beforeToks = s.estimateHistoryTokens(ctx, s.history)
	if beforeToks <= budget || len(s.history) == 0 {
		return false, beforeToks, beforeToks
	}

	// Pass 1: Keep the most recent exchange intact and fold all older exchanges
	// into a deterministic [user, assistant] summary pair.
	if len(s.history) >= 4 {
		older := s.history[:len(s.history)-2]
		recent := s.history[len(s.history)-2:]
		sumUser, sumAssistant := summarizeExchanges(older, maxSummaryBulletBytes)
		candidate := []providers.Message{sumUser, sumAssistant, recent[0], recent[1]}
		toks := s.estimateHistoryTokens(ctx, candidate)
		if toks <= budget {
			s.history = candidate
			return true, beforeToks, toks
		}

		// Pass 2: Tighten summary bullets further and, if the most recent exchange
		// itself exceeds budget, bound its stored content cleanly on UTF-8 boundaries.
		tightUser, tightAssistant := summarizeExchanges(older, 64)
		candidate = []providers.Message{tightUser, tightAssistant, recent[0], recent[1]}
		toks = s.estimateHistoryTokens(ctx, candidate)
		if toks <= budget {
			s.history = candidate
			return true, beforeToks, toks
		}

		s.history = shrinkMessagesToBudget(ctx, s, candidate, budget)
		return true, beforeToks, s.estimateHistoryTokens(ctx, s.history)
	}

	// Single oversized exchange (`len(s.history) == 2`): condense directly into a
	// bounded [user, assistant] summary pair so Turn 2 never overflows context.
	sumUser, sumAssistant := summarizeExchanges(s.history, maxSummaryBulletBytes)
	candidate := []providers.Message{sumUser, sumAssistant}
	s.history = shrinkMessagesToBudget(ctx, s, candidate, budget)
	return true, beforeToks, s.estimateHistoryTokens(ctx, s.history)
}

func shrinkMessagesToBudget(ctx context.Context, s *Session, msgs []providers.Message, budget int) []providers.Message {
	cur := make([]providers.Message, len(msgs))
	copy(cur, msgs)
	if s.estimateHistoryTokens(ctx, cur) <= budget {
		return cur
	}
	for _, capBytes := range []int{512, 256, 128, 64} {
		for i := range cur {
			cur[i].Content = truncateUTF8(cur[i].Content, capBytes)
		}
		if s.estimateHistoryTokens(ctx, cur) <= budget {
			return cur
		}
	}
	return cur
}

func summarizeExchanges(msgs []providers.Message, perBulletBytes int) (providers.Message, providers.Message) {
	if perBulletBytes <= 0 {
		perBulletBytes = maxSummaryBulletBytes
	}

	const userHeader = "[Earlier session context summary]"
	const assistantHeader = "[Earlier assistant responses summary]"

	var userBullets []string
	var assistantBullets []string

	for _, m := range msgs {
		text := strings.TrimSpace(m.Content)
		if text == "" {
			continue
		}
		switch m.Role {
		case "user":
			if strings.HasPrefix(text, userHeader) {
				for _, line := range strings.Split(strings.TrimPrefix(text, userHeader), "\n") {
					line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
					if line != "" {
						userBullets = append(userBullets, truncateUTF8(line, perBulletBytes))
					}
				}
			} else {
				collapsed := strings.Join(strings.Fields(text), " ")
				userBullets = append(userBullets, truncateUTF8(collapsed, perBulletBytes))
			}
		case "assistant":
			if strings.HasPrefix(text, assistantHeader) {
				for _, line := range strings.Split(strings.TrimPrefix(text, assistantHeader), "\n") {
					line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
					if line != "" {
						assistantBullets = append(assistantBullets, truncateUTF8(line, perBulletBytes))
					}
				}
			} else {
				collapsed := strings.Join(strings.Fields(text), " ")
				assistantBullets = append(assistantBullets, truncateUTF8(collapsed, perBulletBytes))
			}
		}
	}

	if len(userBullets) > maxSummaryBullets {
		userBullets = userBullets[len(userBullets)-maxSummaryBullets:]
	}
	if len(assistantBullets) > maxSummaryBullets {
		assistantBullets = assistantBullets[len(assistantBullets)-maxSummaryBullets:]
	}
	if len(userBullets) == 0 {
		userBullets = []string{"(prior prompt)"}
	}
	if len(assistantBullets) == 0 {
		assistantBullets = []string{"(prior response)"}
	}

	var uBuf, aBuf strings.Builder
	uBuf.WriteString(userHeader)
	for _, b := range userBullets {
		uBuf.WriteString("\n- ")
		uBuf.WriteString(b)
	}
	aBuf.WriteString(assistantHeader)
	for _, b := range assistantBullets {
		aBuf.WriteString("\n- ")
		aBuf.WriteString(b)
	}

	return providers.Message{Role: "user", Content: uBuf.String()},
		providers.Message{Role: "assistant", Content: aBuf.String()}
}

func (s *Session) estimateHistoryTokens(ctx context.Context, msgs []providers.Message) int {
	if len(msgs) == 0 {
		return 0
	}
	if tc := s.rt.TokenCounter(); tc != nil {
		provID, model := s.resolveEstimatorTarget(ctx)
		if est, err := tc.CountMessages(ctx, provID, model, msgs, nil); err == nil && est.Tokens > 0 {
			return est.Tokens
		}
	}
	return agent.DefaultEstimateMessagesTokens(msgs, nil)
}

func (s *Session) resolveEstimatorTarget(ctx context.Context) (providerID, model string) {
	provID := s.providerID
	if provID == "" || provID == router.ProviderAuto {
		provID = strings.TrimSpace(s.rt.Registry().Defaults().PrimaryLocal)
		if eligible, err := s.rt.Store().EligibleProviders(ctx, s.rt.Now()); err == nil {
			for _, p := range eligible {
				if (s.tier == router.TierLocal && p.Kind == provenance.KindLocal) ||
					(s.tier == router.TierMetered && p.Kind == provenance.KindMeteredAPI) ||
					(s.tier == router.TierArchitect && provenance.IsCLIDelegateKind(p.Kind)) {
					provID = p.ID
					return provID, s.rt.ResolveModel(s.activeCart, p, s.model)
				}
			}
		}
	}
	if spec, ok := s.rt.Registry().Spec(provID); ok {
		rec, err := spec.ToStoreRecord()
		if err == nil {
			return provID, s.rt.ResolveModel(s.activeCart, rec, s.model)
		}
	}
	if s.model != "" {
		return provID, s.model
	}
	return provID, provID
}

func (s *Session) routesToSubscriptionCLI(ctx context.Context) bool {
	if s.providerID != "" && s.providerID != router.ProviderAuto {
		_, hasDel := s.rt.Registry().Delegator(s.providerID)
		return hasDel
	}
	if s.tier != router.TierArchitect {
		return false
	}
	return s.frontierUsesTaskDelegator(ctx)
}

func (s *Session) frontierUsesTaskDelegator(ctx context.Context) bool {
	eligible, err := s.rt.EligibleProviders(ctx)
	if err != nil {
		return false
	}
	for _, p := range eligible {
		if s.rt.IsArchitectFrontierProvider(p) {
			_, hasDel := s.rt.Registry().Delegator(p.ID)
			return hasDel
		}
	}
	return false
}

func formatDelegatorPromptWithHistory(prompt string, history []providers.Message) string {
	var buf strings.Builder
	buf.WriteString(prompt)
	buf.WriteString("\n\n### Prior Session Context\n")
	start := 0
	if len(history) > 8 {
		start = len(history) - 8
	}
	for _, m := range history[start:] {
		roleLabel := "User"
		if m.Role == "assistant" {
			roleLabel = "Assistant"
		}
		fmt.Fprintf(&buf, "%s: %s\n", roleLabel, truncateUTF8(strings.TrimSpace(m.Content), 600))
	}
	return buf.String()
}

func (s *Session) printSessionSummary(w io.Writer) {
	fmt.Fprintf(
		w,
		"Session summary: %d turn(s) | %d in (%d cached) / %d out | verify=%d pass / %d fail | recipes=%d | compactions=%d | total=$%.4f\n",
		s.stats.TurnsCompleted,
		s.stats.PromptTokens,
		s.stats.CachedTokens,
		s.stats.OutputTokens,
		s.stats.VerificationsPassed,
		s.stats.VerificationsFailed,
		s.stats.RecipesCaptured,
		s.stats.Compactions,
		s.stats.TotalCostUSD,
	)
}

func resolveInitialProviderAndTier(rt *router.Router, rawProv, rawTier string) (string, string, bool, error) {
	prov := strings.TrimSpace(rawProv)
	impliedNoShield := router.IsAutoNoShieldAlias(prov) || router.IsAutoNoShieldAlias(rawTier)
	tier := normalizeChatTier(rawTier)

	lowerProv := strings.ToLower(prov)
	switch {
	case lowerProv == "" || lowerProv == router.ProviderAuto || router.IsAutoNoShieldAlias(lowerProv):
		return router.ProviderAuto, tier, impliedNoShield, nil
	case lowerProv == router.TierLocal:
		if strings.TrimSpace(rawTier) == "" {
			tier = router.TierLocal
		}
		return router.ProviderAuto, tier, impliedNoShield, nil
	case lowerProv == "local_only" || lowerProv == "primary_local":
		if primary := strings.TrimSpace(rt.Registry().Defaults().PrimaryLocal); primary != "" {
			if spec, ok := rt.Registry().Spec(primary); ok && spec.Kind == provenance.KindLocal {
				return spec.ID, router.TierLocal, impliedNoShield, nil
			}
		}
		for _, sp := range rt.Registry().Specs() {
			if sp.Kind == provenance.KindLocal {
				return sp.ID, router.TierLocal, impliedNoShield, nil
			}
		}
		return "", "", false, fmt.Errorf("chat: no local provider configured for %q", prov)
	case lowerProv == router.TierMetered || lowerProv == "shield" || lowerProv == "openrouter":
		if strings.TrimSpace(rawTier) == "" {
			tier = router.TierMetered
		}
		return router.ProviderAuto, tier, false, nil
	case lowerProv == router.TierArchitect || lowerProv == "frontier":
		if strings.TrimSpace(rawTier) == "" {
			tier = router.TierArchitect
		}
		return router.ProviderAuto, tier, impliedNoShield, nil
	}

	spec, ok := rt.Registry().Spec(prov)
	if !ok {
		return "", "", false, fmt.Errorf("chat: unknown provider %q", prov)
	}
	if strings.TrimSpace(rawTier) == "" {
		tier = tierForProviderKind(spec.Kind)
	}
	return spec.ID, tier, impliedNoShield, nil
}

func normalizeChatTier(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case router.TierMetered, "shield", "openrouter":
		return router.TierMetered
	case router.TierArchitect, "frontier":
		return router.TierArchitect
	default:
		return router.TierLocal
	}
}

func tierForProviderKind(k provenance.ProviderKind) string {
	switch k {
	case provenance.KindMeteredAPI:
		return router.TierMetered
	case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
		return router.TierArchitect
	default:
		return router.TierLocal
	}
}

func normalizeSandboxOverride(raw string) (string, error) {
	sb := strings.ToLower(strings.TrimSpace(raw))
	switch sb {
	case "", verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
		return sb, nil
	default:
		return "", fmt.Errorf("%w: %q (expected none, docker, or podman)", verify.ErrSandboxUnsupported, raw)
	}
}

func splitCommandName(raw string) (cmd string, rest string) {
	trimmed := strings.TrimSpace(raw)
	idx := strings.IndexAny(trimmed, " \t\r\n")
	if idx < 0 {
		return trimmed, ""
	}
	return trimmed[:idx], strings.TrimSpace(trimmed[idx+1:])
}

// splitFirstArg extracts one leading argument token (supporting single- or
// double-quoted paths with spaces) while preserving multi-line whitespace in
// the remaining tail string (essential for `/new <dir> <tag> <multiline prompt>`).
func splitFirstArg(s string) (arg string, rest string, err error) {
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed == "" {
		return "", "", nil
	}

	quote := trimmed[0]
	if quote == '"' || quote == '\'' {
		var buf strings.Builder
		escaped := false
		for i := 1; i < len(trimmed); i++ {
			ch := trimmed[i]
			if escaped {
				buf.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' && quote == '"' {
				escaped = true
				continue
			}
			if ch == quote {
				return buf.String(), strings.TrimLeft(trimmed[i+1:], " \t"), nil
			}
			buf.WriteByte(ch)
		}
		return "", "", errors.New("unterminated quoted argument")
	}

	idx := strings.IndexAny(trimmed, " \t\r\n")
	if idx < 0 {
		return trimmed, "", nil
	}
	return trimmed[:idx], strings.TrimLeft(trimmed[idx:], " \t"), nil
}

func stripThinkTags(s string) string {
	cur := s
	for {
		start := strings.Index(cur, "<think>")
		if start < 0 {
			return strings.TrimSpace(cur)
		}
		end := strings.Index(cur[start:], "</think>")
		if end < 0 {
			return strings.TrimSpace(cur[:start])
		}
		cur = cur[:start] + cur[start+end+len("</think>"):]
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func onOffLabel(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func (s *Session) clearHistoryAndLineage() {
	s.history = nil
	s.lastExecutionID = ""
	s.taintedExecutionID = ""
	s.sessionTainted = false
	s.sessionCommercialTainted = false
	s.commercialCartridgeRef = ""
	s.commercialBundleSerial = ""
	s.lastTurn = lastTurnRecord{}
	if s.shellAllowStore != nil {
		s.shellAllowStore.Reset()
	}
	s.resetEscalationStreak()
}

func (s *Session) resetEscalationStreak() {
	s.unsatisfactoryStreak = 0
	s.lastTurnNonFrontier = false
	s.lastTurnFailed = false
}

func (s *Session) canEscalateToFrontier(ctx context.Context) bool {
	if s.activeCart != nil && !s.activeCart.EscalationAllowed() {
		return false
	}
	return s.rt.HasEligibleArchitectFrontier(ctx)
}

func (s *Session) resultUsedFrontierArchitect(res router.RunResult) bool {
	checkID := func(id string) bool {
		if strings.TrimSpace(id) == "" {
			return false
		}
		spec, ok := s.rt.Registry().Spec(id)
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
	return checkID(res.Final.ProviderID) || s.rt.IsArchitectFrontierProvider(res.Plan.SelectedProvider)
}

var userDissatisfactionSignals = []string{
	"didn't work",
	"did not work",
	"doesn't work",
	"does not work",
	"not working",
	"isn't working",
	"is not working",
	"won't work",
	"will not work",
	"not as expected",
	"still broken",
	"still wrong",
	"still failing",
	"still fails",
	"still buggy",
	"still doesn't",
	"still does not",
	"still isn't",
	"still not",
	"keeps failing",
	"keeps returning",
	"keep returning",
	"that's wrong",
	"thats wrong",
	"that is wrong",
	"this is wrong",
	"completely wrong",
	"wrong output",
	"wrong result",
	"wrong behavior",
	"wrong behaviour",
	"bad result",
	"bad output",
	"undesirable",
	"unacceptable",
	"hallucinat",
	"not what i asked",
	"not what i wanted",
	"not what i meant",
	"ignored my",
	"you missed",
	"you broke",
	"passes tests but",
	"passes the test but",
	"passed tests but",
	"passed the test but",
	"test passes but",
	"tests pass but",
	"try again",
	"redo this",
	"fix your",
}

func isUserDissatisfactionPrompt(prompt string) bool {
	norm := strings.ToLower(strings.TrimSpace(prompt))
	if norm == "" {
		return false
	}
	norm = strings.ReplaceAll(norm, "’", "'")
	norm = strings.Join(strings.Fields(norm), " ")
	for _, sig := range userDissatisfactionSignals {
		if strings.Contains(norm, sig) {
			return true
		}
	}
	return false
}

func formatManualEscalationPrompt(last lastTurnRecord, feedback string, priorHistory []providers.Message) string {
	var buf strings.Builder
	buf.WriteString("The user escalated the previous non-frontier specialist attempt because its result was unsatisfactory (even if tests passed).\n\n")
	buf.WriteString("### Original Task\n")
	buf.WriteString(strings.TrimSpace(last.prompt))
	buf.WriteString("\n")
	if strings.TrimSpace(feedback) != "" {
		buf.WriteString("\n### Why Previous Output Was Rejected / User Feedback\n")
		buf.WriteString(strings.TrimSpace(feedback))
		buf.WriteString("\n")
	}
	appendRejectedAttemptSection(&buf, last)
	if len(priorHistory) > 0 {
		return formatDelegatorPromptWithHistory(buf.String(), priorHistory)
	}
	return buf.String()
}

func formatAutoEscalatedDelegatorPrompt(currentPrompt string, last lastTurnRecord, priorHistory []providers.Message) string {
	var buf strings.Builder
	buf.WriteString(strings.TrimSpace(currentPrompt))
	buf.WriteString("\n\n[Escalation Context: Consecutive non-frontier turns failed to satisfy the user's requirements. Inspect the workspace carefully and deliver a complete, accurate fix.]\n")
	if last.valid {
		appendRejectedAttemptSection(&buf, last)
	}
	if len(priorHistory) > 0 {
		return formatDelegatorPromptWithHistory(buf.String(), priorHistory)
	}
	return buf.String()
}

func appendRejectedAttemptSection(buf *strings.Builder, last lastTurnRecord) {
	vStatus := last.attempt.Execution.VerifyStatus
	if vStatus == "" {
		vStatus = last.attempt.Verification.Status
	}
	fmt.Fprintf(
		buf,
		"\n### Previous Rejected Non-Frontier Attempt (%s / %s, verify=%s)\n",
		last.attempt.ProviderID, last.attempt.Model, vStatus,
	)
	if len(last.attempt.ModifiedFiles) > 0 {
		fmt.Fprintf(buf, "Modified files: %s\n", strings.Join(last.attempt.ModifiedFiles, ", "))
	}
	if out := strings.TrimSpace(stripThinkTags(last.attempt.OutputText)); out != "" {
		fmt.Fprintf(buf, "Attempt output excerpt:\n%s\n", truncateUTF8(out, 800))
	}
}

func (s *Session) recordHistoryLineage(exec store.ExecutionRecord) {
	isProprietary := exec.ProprietaryLineage || exec.TOSClass == provenance.TOSProprietary ||
		strings.TrimSpace(exec.SourceLicense) == provenance.LicenseProprietaryNoTrain
	if isProprietary {
		s.sessionTainted = true
	}
	isCommercial := strings.TrimSpace(exec.SourceLicense) == provenance.LicenseGaltOpsCommercial ||
		strings.TrimSpace(exec.CommercialCartridgeRef) != "" ||
		(s.activeCart != nil && s.activeCart.IsCommercial())
	if isCommercial {
		s.sessionCommercialTainted = true
		if strings.TrimSpace(exec.CommercialCartridgeRef) != "" {
			s.commercialCartridgeRef = strings.TrimSpace(exec.CommercialCartridgeRef)
		} else if s.commercialCartridgeRef == "" && s.activeCart != nil {
			s.commercialCartridgeRef, _ = s.activeCart.CommercialProvenanceRefs()
		}
		if strings.TrimSpace(exec.CommercialBundleSerial) != "" {
			s.commercialBundleSerial = strings.TrimSpace(exec.CommercialBundleSerial)
		} else if s.commercialBundleSerial == "" && s.activeCart != nil {
			_, s.commercialBundleSerial = s.activeCart.CommercialProvenanceRefs()
		}
	}
	id := strings.TrimSpace(exec.ID)
	if id == "" {
		return
	}
	s.lastExecutionID = id
	if isProprietary {
		s.taintedExecutionID = id
	}
}

func (s *Session) recordBatchLineage(ctx context.Context, res batcher.Result, archProv string) {
	if strings.TrimSpace(res.ArchitectExecutionID) != "" {
		if archExec, aErr := s.rt.Store().GetExecution(ctx, res.ArchitectExecutionID); aErr == nil {
			s.recordHistoryLineage(archExec)
		}
	}
	if strings.TrimSpace(res.ArchitectProviderID) != "" {
		if spec, ok := s.rt.Registry().Spec(res.ArchitectProviderID); ok && spec.TOSClass == provenance.TOSProprietary {
			s.sessionTainted = true
		}
	}
	if archProv == batcher.TierHintFrontier || s.routesToProprietary(ctx) {
		s.sessionTainted = true
	}
	for _, ur := range res.UnitResults {
		s.recordHistoryLineage(ur.Execution)
	}
}

func (s *Session) routesToProprietary(ctx context.Context) bool {
	if s.providerID != "" && s.providerID != router.ProviderAuto {
		if spec, ok := s.rt.Registry().Spec(s.providerID); ok {
			return spec.TOSClass == provenance.TOSProprietary
		}
	}
	if s.tier == router.TierMetered || s.tier == router.TierArchitect {
		return true
	}
	return s.routesToSubscriptionCLI(ctx)
}

// parentExecutionIDForNextTurn links subsequent chat turns to the active
// conversational execution chain so ADR-001 proprietary_lineage taint propagates
// automatically whenever prior proprietary assistant text or workspace edits
// occurred in the session (including across failed proprietary turns, /provider
// local switches, and /compact summaries).
func (s *Session) parentExecutionIDForNextTurn() string {
	if s.taintedExecutionID != "" {
		return s.taintedExecutionID
	}
	if len(s.history) == 0 {
		return ""
	}
	return s.lastExecutionID
}

// readBoundedLine reads up to one logical line ending in '\n' (or io.EOF) while
// enforcing maxBytes incrementally so a single newline-free multi-gigabyte paste
// cannot allocate unbounded memory before hitting the 4 MiB turn limit.
func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		return "", fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
	}
	var buf strings.Builder
	for {
		frag, err := r.ReadSlice('\n')
		if buf.Len()+len(frag) > maxBytes {
			return "", fmt.Errorf("chat input exceeds %d-byte turn safety limit", maxInteractiveInputBytes)
		}
		buf.Write(frag)
		if err == nil {
			return buf.String(), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return buf.String(), io.EOF
		}
		return "", fmt.Errorf("read chat input: %w", err)
	}
}
