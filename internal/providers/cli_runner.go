package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

const (
	defaultCLITimeout           = 1200 * time.Second // 20m default for complex multi-file / VM-provisioning frontier delegations
	maxCLIOutputBytes           = 4 << 20            // 4 MiB stdout/stderr cap per subprocess
	defaultAgyMinCallInterval   = 3 * time.Second    // Anti-burst spacing between agy subprocess calls
	defaultCLIRateLimitCooldown = 5 * time.Minute    // Backoff window after 429 / RESOURCE_EXHAUSTED
)

// CLIRunnerConfig configures a headless CLI worker (agy, agent, claude, codex).
type CLIRunnerConfig struct {
	ID                    string
	Kind                  provenance.ProviderKind
	Enabled               bool
	CommercialMode        bool
	AllowUserCLIDelegate  bool
	DisallowedByAllowlist bool
	StrictSubagentOnly    bool // Enforces single-user workspace-subagent rules (no bare empty-WorkDir / review / daemon calls)
	ExpiresAt             *time.Time
	ColdStartToks         int
	Command               []string
	StdinPrompt           bool
	OutputFormat          string // cursor_json | claude_json | agy_json | codex_jsonl | text
	DefaultTimeout        time.Duration
	MinCallInterval       *time.Duration
	RateLimitCooldown     time.Duration
	NowFunc               func() time.Time
	SleepFunc             func(context.Context, time.Duration) error
}

// CLIRunner executes bounded subagent tasks via os/exec with context timeouts,
// per-workdir serialization, hard 1-seat concurrency clamping, anti-ban rate
// spacing & 403 fail-stop circuit breaking, bounded output buffers, and
// structured token-usage parsing.
type CLIRunner struct {
	cfg               CLIRunnerConfig
	isAgy             bool
	isRealAgyBinary   bool
	minCallInterval   time.Duration
	rateLimitCooldown time.Duration
	seatSem           chan struct{}
	compliance        CLIComplianceDescriptor

	circuitMu        sync.Mutex
	lastCompletedAt  time.Time
	trippedPermanent bool
	trippedUntil     time.Time
	trippedReason    string
}

type workDirLockEntry struct {
	ch   chan struct{}
	refs int
}

var (
	workDirMu    sync.Mutex
	workDirLocks = make(map[string]*workDirLockEntry)
)

// ErrCLIOutputOverflow is returned when a CLI subprocess exceeds maxCLIOutputBytes
// on stdout so truncated JSON envelopes never masquerade as complete plain-text answers.
var ErrCLIOutputOverflow = errors.New("cli_runner: subprocess stdout exceeded 4 MiB safety limit")

// ErrCLIEnvelopeError is returned when a headless CLI exits 0 on the OS level
// while marking its JSON result envelope as failed ("is_error": true or
// "subtype": "error"), such as blocked tool permissions or cancelled turns.
var ErrCLIEnvelopeError = errors.New("cli_runner: cli reported is_error=true in JSON result")

// ErrCLITOSOrAuthForbidden is tripped permanently for the process lifetime when
// a CLI subagent returns HTTP/gRPC 403, PERMISSION_DENIED, or a Terms-of-Service
// suspension signal so automated retries/waves never hammer a flagged account.
var ErrCLITOSOrAuthForbidden = errors.New("cli_runner: fail-stop 403/PERMISSION_DENIED/ToS block from CLI upstream (circuit tripped; automatic retries disabled)")

// ErrCLIRateLimited is returned when a CLI subagent reports 429 / RESOURCE_EXHAUSTED
// or is inside its post-429 backoff cooldown window.
var ErrCLIRateLimited = errors.New("cli_runner: CLI rate-limit / quota cooldown active (429 RESOURCE_EXHAUSTED)")

// ErrCLIBareCompletionForbidden is returned when `agy` is invoked without a task
// workspace directory or inside a headless daemon / bare classifier wrapper.
var ErrCLIBareCompletionForbidden = errors.New("cli_runner: agy must run strictly as a single-user workspace subagent (bare text/classifier or daemon wrapper calls forbidden)")

func acquireWorkDirLock(ctx context.Context, dir string) (func(), error) {
	key := "."
	if trimmed := strings.TrimSpace(dir); trimmed != "" {
		if abs, err := filepath.Abs(trimmed); err == nil {
			key = abs
		} else {
			key = filepath.Clean(trimmed)
		}
	}

	workDirMu.Lock()
	entry, ok := workDirLocks[key]
	if !ok {
		entry = &workDirLockEntry{ch: make(chan struct{}, 1)}
		entry.ch <- struct{}{}
		workDirLocks[key] = entry
	}
	entry.refs++
	workDirMu.Unlock()

	releaseRef := func(locked bool) {
		workDirMu.Lock()
		if locked {
			entry.ch <- struct{}{}
		}
		entry.refs--
		if entry.refs == 0 {
			delete(workDirLocks, key)
		}
		workDirMu.Unlock()
	}

	select {
	case <-ctx.Done():
		releaseRef(false)
		return nil, ctx.Err()
	case <-entry.ch:
		if err := ctx.Err(); err != nil {
			releaseRef(true)
			return nil, err
		}
		return func() { releaseRef(true) }, nil
	}
}

// NewCLIRunner validates and constructs a headless CLI TaskDelegator / UserCLIDelegate.
func NewCLIRunner(cfg CLIRunnerConfig) (*CLIRunner, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		return nil, errors.New("cli_runner: provider id is required")
	}
	if len(cfg.Command) == 0 || strings.TrimSpace(cfg.Command[0]) == "" {
		return nil, fmt.Errorf("cli_runner (%s): non-empty command is required", cfg.ID)
	}
	if err := ValidateOfficialCLIBinary(cfg.Command); err != nil {
		return nil, fmt.Errorf("cli_runner (%s): %w", cfg.ID, err)
	}
	if cfg.Kind == "" {
		cfg.Kind = provenance.KindSubscriptionCLI
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = defaultCLITimeout
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	if cfg.SleepFunc == nil {
		cfg.SleepFunc = func(ctx context.Context, d time.Duration) error {
			if d <= 0 {
				return nil
			}
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	binLower := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(cfg.Command[0])), ".exe"))
	isRealAgy := binLower == "agy"
	isAgy := isRealAgy ||
		strings.EqualFold(strings.TrimSpace(cfg.OutputFormat), "agy_json") ||
		strings.Contains(strings.ToLower(strings.TrimSpace(cfg.ID)), "agy")
	minInterval := time.Duration(0)
	if cfg.MinCallInterval != nil {
		if *cfg.MinCallInterval > 0 {
			minInterval = *cfg.MinCallInterval
		}
	} else if isRealAgy {
		minInterval = defaultAgyMinCallInterval
	}
	cooldown := cfg.RateLimitCooldown
	if cooldown <= 0 {
		cooldown = defaultCLIRateLimitCooldown
	}
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return &CLIRunner{
		cfg:               cfg,
		isAgy:             isAgy,
		isRealAgyBinary:   isRealAgy,
		minCallInterval:   minInterval,
		rateLimitCooldown: cooldown,
		seatSem:           sem,
		compliance:        DescribeCLICompliance(cfg.ID, cfg.Command),
	}, nil
}

func (r *CLIRunner) ID() string                          { return r.cfg.ID }
func (r *CLIRunner) Kind() provenance.ProviderKind       { return provenance.KindSubscriptionCLI }
func (r *CLIRunner) TOSClass() provenance.TOSClass       { return provenance.TOSProprietary }
func (r *CLIRunner) DefaultModel() string                { return r.cfg.ID }
func (r *CLIRunner) CommercialTier() string              { return CommercialTier2UserCLIDelegate }
func (r *CLIRunner) MaxSeatConcurrency() int             { return 1 }
func (r *CLIRunner) Compliance() CLIComplianceDescriptor { return r.compliance }
func (r *CLIRunner) IsAgy() bool                         { return r.isAgy }
func (r *CLIRunner) OriginClass() provenance.OriginClass {
	if r.isAgy {
		return provenance.OriginAgySubagent
	}
	return provenance.OriginCLISubagent
}

// ValidateCommercialCall enforces all Tier-2 licensing & ToS technical guardrails
// fail-closed whenever commercial_mode is active.
func (r *CLIRunner) ValidateCommercialCall(ctx context.Context) error {
	if !r.cfg.CommercialMode {
		return nil
	}
	if !r.cfg.AllowUserCLIDelegate || r.cfg.DisallowedByAllowlist {
		return fmt.Errorf("%w: %w (%s)", ErrCommercialModeBlocksCLI, ErrCLIDelegateOptInRequired, r.cfg.ID)
	}
	if err := ValidateOfficialCLIBinary(r.cfg.Command); err != nil {
		return fmt.Errorf("%w (%s)", err, r.cfg.ID)
	}
	if isCI, ciVar := DetectCIEnvironment(); isCI {
		return fmt.Errorf("%w (%s: CI environment %s detected)", ErrCLIDelegateSeatLock, r.cfg.ID, ciVar)
	}
	seat, hasSeat := SeatContextFrom(ctx)
	if !hasSeat {
		return fmt.Errorf("%w (%s: missing interactive workstation seat context)", ErrCLIDelegateSeatLock, r.cfg.ID)
	}
	if seat.CIEnvironment {
		return fmt.Errorf("%w (%s: CI/CD execution forbidden)", ErrCLIDelegateSeatLock, r.cfg.ID)
	}
	if seat.DaemonOrWebhook {
		return fmt.Errorf("%w (%s: headless daemon/MCP/webhook context %q forbidden)", ErrCLIDelegateSeatLock, r.cfg.ID, seat.TriggerSource)
	}
	if seat.ParallelFanOut {
		return fmt.Errorf("%w (%s: batch/subagent fan-out %q forbidden on per-user seat)", ErrCLIDelegateSeatLock, r.cfg.ID, seat.TriggerSource)
	}
	if !seat.InteractiveTTY {
		return fmt.Errorf("%w (%s: non-TTY stdin/stdout; interactive operator terminal required)", ErrCLIDelegateSeatLock, r.cfg.ID)
	}
	if !seat.ExplicitOperatorEscalate {
		return fmt.Errorf("%w (%s: trigger=%q; must be an explicit operator [ESCALATE] or /escalate handoff)", ErrCLIDelegateRequiresEscalate, r.cfg.ID, seat.TriggerSource)
	}
	return nil
}

// DelegateTask invokes the configured CLI binary non-interactively with strict
// timeout enforcement and parses JSON or fallback token usage.
func (r *CLIRunner) DelegateTask(ctx context.Context, brief TaskBrief) (DelegationResult, error) {
	if err := r.ValidateCommercialCall(ctx); err != nil {
		return DelegationResult{}, err
	}
	if !r.cfg.Enabled {
		return DelegationResult{}, fmt.Errorf("%w: %s", ErrProviderDisabled, r.cfg.ID)
	}
	now := r.cfg.NowFunc().UTC()
	if r.cfg.ExpiresAt != nil && !r.cfg.ExpiresAt.UTC().After(now) {
		return DelegationResult{}, fmt.Errorf("%w: %s expired at %s", ErrProviderExpired, r.cfg.ID, r.cfg.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if strings.TrimSpace(brief.TaskPrompt) == "" {
		return DelegationResult{}, fmt.Errorf("cli_runner (%s): task prompt is required", r.cfg.ID)
	}

	// Strict `agy` subagent boundary (enforced in BOTH commercial_mode=false and true):
	// never expose `agy` to headless daemons (`mcp serve`), never wrap `agy` as a bare
	// `VERDICT:` classifier inside ReviewWorkspace, and require a real workspace directory
	// on `agy` binary invocations so `agy -p` is never treated as a bare text-completion proxy.
	if r.isAgy {
		if seat, hasSeat := SeatContextFrom(ctx); hasSeat {
			if seat.DaemonOrWebhook {
				return DelegationResult{}, fmt.Errorf("%w (%s: headless daemon/MCP trigger %q forbidden)", ErrCLIBareCompletionForbidden, r.cfg.ID, seat.TriggerSource)
			}
			if seat.TriggerSource == "workspace_review" {
				return DelegationResult{}, fmt.Errorf("%w (%s: wrapping agy as a bare review classifier is forbidden)", ErrCLIBareCompletionForbidden, r.cfg.ID)
			}
		}
		if (r.isRealAgyBinary || r.cfg.StrictSubagentOnly) && strings.TrimSpace(brief.WorkDir) == "" {
			return DelegationResult{}, fmt.Errorf("%w (%s: non-empty work_dir required for task-executing subagent)", ErrCLIBareCompletionForbidden, r.cfg.ID)
		}
	}

	if err := r.checkCircuitBreaker(now); err != nil {
		return DelegationResult{}, err
	}

	timeout := brief.Timeout
	if timeout <= 0 {
		timeout = r.cfg.DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Enforce hard concurrency=1 per CLI seat across BOTH personal and commercial modes
	// so parallel goroutines or distinct workDirs can never burst concurrent user-seat sessions.
	select {
	case <-runCtx.Done():
		return DelegationResult{}, fmt.Errorf("cli_runner (%s) acquire seat lock: %w", r.cfg.ID, runCtx.Err())
	case <-r.seatSem:
		defer func() { r.seatSem <- struct{}{} }()
	}

	if err := r.checkCircuitBreaker(r.cfg.NowFunc().UTC()); err != nil {
		return DelegationResult{}, err
	}
	if err := r.waitMinCallSpacing(runCtx); err != nil {
		return DelegationResult{}, fmt.Errorf("cli_runner (%s) rate-limit spacing: %w", r.cfg.ID, err)
	}

	release, err := acquireWorkDirLock(runCtx, brief.WorkDir)
	if err != nil {
		return DelegationResult{}, fmt.Errorf("cli_runner (%s) acquire workdir lock: %w", r.cfg.ID, err)
	}
	defer release()

	renderedPrompt := RenderTaskBrief(brief)
	args := append([]string(nil), r.cfg.Command[1:]...)
	binBase := filepath.Base(r.cfg.Command[0])
	if trimmedWD := strings.TrimSpace(brief.WorkDir); trimmedWD != "" && binBase == "agy" {
		hasAddDir := false
		for _, a := range args {
			if a == "--add-dir" || strings.HasPrefix(a, "--add-dir=") {
				hasAddDir = true
				break
			}
		}
		if !hasAddDir {
			absWD := trimmedWD
			if resolved, absErr := filepath.Abs(trimmedWD); absErr == nil {
				absWD = resolved
			}
			args = append([]string{"--add-dir", absWD}, args...)
		}
	}
	if brief.AllowShell && binBase == "claude" {
		hasAllowed := false
		for _, a := range args {
			if a == "--allowedTools" || a == "--allowed-tools" || strings.HasPrefix(a, "--allowedTools=") || strings.HasPrefix(a, "--allowed-tools=") {
				hasAllowed = true
				break
			}
		}
		if !hasAllowed {
			args = append([]string{
				"--allowedTools", "Read,Edit,Write,Glob,Grep,Bash",
				"--disallowedTools", "Bash(sudo:*),Bash(su:*),Bash(pkexec:*),Bash(doas:*),Bash(docker system prune:*),Bash(virsh destroy:*),Bash(virsh undefine:*)",
			}, args...)
		}
	}
	if !r.cfg.StdinPrompt {
		args = append(args, renderedPrompt)
	}

	cmd := exec.CommandContext(runCtx, r.cfg.Command[0], args...)
	cmd.Env = SanitizeSubprocessEnv(os.Environ())
	if strings.TrimSpace(brief.WorkDir) != "" {
		cmd.Dir = brief.WorkDir
	}
	if r.cfg.StdinPrompt {
		cmd.Stdin = strings.NewReader(renderedPrompt)
	}
	// Isolate CLI subprocess in its own process group (plus Linux Pdeathsig=SIGKILL
	// pinned to a locked OS thread per golang/go#27505) so neither timeouts nor an
	// external `kill -9 galt` can ever leave an orphaned background agent editing
	// files on the host.
	cmd.SysProcAttr = newSubprocessSysProcAttr()
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return cmd.Process.Kill()
		}
		return nil
	}
	// WaitDelay ensures child background processes inheriting stdout/stderr fds
	// cannot hang cmd.Run indefinitely after context cancellation kills the leader.
	cmd.WaitDelay = 3 * time.Second

	var stdout, stderr limitedBuffer
	stdout.max = maxCLIOutputBytes
	stderr.max = maxCLIOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runtime.LockOSThread()
	start := time.Now()
	runErr := cmd.Run()
	latencyMS := time.Since(start).Milliseconds()
	runtime.UnlockOSThread()
	r.recordCallCompleted()

	originClass := r.OriginClass()
	privacyTier := provenance.PrivacyUnpaidConsumer

	exitCode := 0
	if runErr != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return DelegationResult{}, fmt.Errorf("cli_runner (%s) canceled: %w", r.cfg.ID, ctx.Err())
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return DelegationResult{}, fmt.Errorf("cli_runner (%s) timed out after %s: %w", r.cfg.ID, timeout, runCtx.Err())
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return DelegationResult{}, fmt.Errorf("cli_runner (%s) exec %q: %w", r.cfg.ID, r.cfg.Command[0], runErr)
		}
		combinedDiag := firstNonEmptyStr(stderr.String(), stdout.String())
		if cbErr := r.inspectAndTripCircuit(combinedDiag); cbErr != nil {
			return DelegationResult{
				OriginClass:        originClass,
				BillingPrivacyTier: privacyTier,
				ExitCode:           exitCode,
				LatencyMS:          latencyMS,
			}, cbErr
		}
		return DelegationResult{
				OriginClass:        originClass,
				BillingPrivacyTier: privacyTier,
				ExitCode:           exitCode,
				LatencyMS:          latencyMS,
			}, fmt.Errorf(
				"cli_runner (%s) exited %d: %s",
				r.cfg.ID, exitCode, trimExcerpt(combinedDiag, 400),
			)
	}

	if stdout.truncated || stderr.truncated {
		return DelegationResult{
			OriginClass:        originClass,
			BillingPrivacyTier: privacyTier,
			ExitCode:           exitCode,
			LatencyMS:          latencyMS,
		}, fmt.Errorf("%w (%s)", ErrCLIOutputOverflow, r.cfg.ID)
	}
	rawOut := stdout.String()
	text, model, downstreamModel, usage, isErr := parseCLIOutputDetailed(r.cfg.OutputFormat, rawOut, renderedPrompt, r.cfg.ColdStartToks, r.cfg.ID)
	res := DelegationResult{
		Text:               text,
		Model:              model,
		DownstreamModel:    downstreamModel,
		OriginClass:        originClass,
		BillingPrivacyTier: privacyTier,
		ExitCode:           exitCode,
		Usage:              usage,
		LatencyMS:          latencyMS,
	}
	if isErr {
		detail := trimExcerpt(firstNonEmptyStr(stderr.String(), text, rawOut), 400)
		if cbErr := r.inspectAndTripCircuit(stderr.String() + "\n" + text + "\n" + rawOut); cbErr != nil {
			return res, cbErr
		}
		return res, fmt.Errorf("%w (%s): %s", ErrCLIEnvelopeError, r.cfg.ID, detail)
	}
	return res, nil
}

func (r *CLIRunner) checkCircuitBreaker(now time.Time) error {
	r.circuitMu.Lock()
	defer r.circuitMu.Unlock()
	if r.trippedPermanent {
		return fmt.Errorf("%w (%s: %s)", ErrCLITOSOrAuthForbidden, r.cfg.ID, r.trippedReason)
	}
	if !r.trippedUntil.IsZero() && now.Before(r.trippedUntil) {
		rem := r.trippedUntil.Sub(now).Round(time.Second)
		return fmt.Errorf("%w (%s: cooldown %s remaining; %s)", ErrCLIRateLimited, r.cfg.ID, rem, r.trippedReason)
	}
	return nil
}

func (r *CLIRunner) waitMinCallSpacing(ctx context.Context) error {
	if r.minCallInterval <= 0 {
		return nil
	}
	r.circuitMu.Lock()
	last := r.lastCompletedAt
	r.circuitMu.Unlock()
	if last.IsZero() {
		return nil
	}
	now := r.cfg.NowFunc().UTC()
	elapsed := now.Sub(last)
	if elapsed >= r.minCallInterval {
		return nil
	}
	return r.cfg.SleepFunc(ctx, r.minCallInterval-elapsed)
}

func (r *CLIRunner) recordCallCompleted() {
	r.circuitMu.Lock()
	r.lastCompletedAt = r.cfg.NowFunc().UTC()
	r.circuitMu.Unlock()
}

func (r *CLIRunner) inspectAndTripCircuit(diag string) error {
	low := strings.ToLower(diag)
	if low == "" {
		return nil
	}
	is403OrTOS := strings.Contains(low, "status 403") ||
		strings.Contains(low, "http 403") ||
		strings.Contains(low, "\"code\":403") ||
		strings.Contains(low, "\"code\": 403") ||
		strings.Contains(low, "403 forbidden") ||
		strings.Contains(low, "permission_denied") ||
		strings.Contains(low, "terms of service") ||
		strings.Contains(low, "tos violation") ||
		strings.Contains(low, "account suspended") ||
		strings.Contains(low, "access blocked")
	if is403OrTOS {
		excerpt := trimExcerpt(diag, 240)
		r.circuitMu.Lock()
		r.trippedPermanent = true
		r.trippedReason = excerpt
		r.circuitMu.Unlock()
		return fmt.Errorf("%w (%s): %s", ErrCLITOSOrAuthForbidden, r.cfg.ID, excerpt)
	}

	is429OrQuota := strings.Contains(low, "status 429") ||
		strings.Contains(low, "http 429") ||
		strings.Contains(low, "\"code\":429") ||
		strings.Contains(low, "\"code\": 429") ||
		strings.Contains(low, "429 too many requests") ||
		strings.Contains(low, "resource_exhausted") ||
		strings.Contains(low, "rate limit exceeded") ||
		strings.Contains(low, "quota exceeded")
	if is429OrQuota {
		excerpt := trimExcerpt(diag, 240)
		now := r.cfg.NowFunc().UTC()
		r.circuitMu.Lock()
		r.trippedUntil = now.Add(r.rateLimitCooldown)
		r.trippedReason = excerpt
		r.circuitMu.Unlock()
		return fmt.Errorf("%w (%s): %s", ErrCLIRateLimited, r.cfg.ID, excerpt)
	}
	return nil
}

// RenderTaskBrief composes a clean markdown task specification for headless CLIs
// without injecting stateless tool-call schemas.
func RenderTaskBrief(brief TaskBrief) string {
	var b strings.Builder
	if sys := strings.TrimSpace(brief.SystemGuidance); sys != "" {
		b.WriteString("## Specialist Guidelines\n")
		b.WriteString(sys)
		b.WriteString("\n\n")
	}
	if len(brief.RecipeHints) > 0 {
		b.WriteString("## Cached Local Recipe Hints\n")
		for i, h := range brief.RecipeHints {
			fmt.Fprintf(&b, "%d. **%s** (%s)\n   Pattern: `%s`\n", i+1, h.Title, h.Intent, h.SolutionPattern)
		}
		b.WriteString("\n")
	}
	b.WriteString("## Task\n")
	b.WriteString(strings.TrimSpace(brief.TaskPrompt))
	b.WriteString("\n")
	return b.String()
}

type cliJSONEnvelope struct {
	Text       string          `json:"text"`
	Result     string          `json:"result"`
	Response   string          `json:"response"`
	Output     string          `json:"output"`
	Content    string          `json:"content"`
	Answer     string          `json:"answer"`
	Message    json.RawMessage `json:"message"`
	Model      string          `json:"model"`
	ModelID    string          `json:"model_id"`
	AgentModel string          `json:"agent_model"`
	Metadata   struct {
		Model   string `json:"model"`
		ModelID string `json:"model_id"`
	} `json:"metadata"`
	IsError    bool   `json:"is_error"`
	Subtype    string `json:"subtype"`
	StopReason string `json:"stopReason"`
	Usage      struct {
		InputTokens              int `json:"input_tokens"`
		OutputTokens             int `json:"output_tokens"`
		CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		ReasoningTokens          int `json:"reasoning_tokens"`
		TotalTokens              int `json:"total_tokens"`
		PromptTokens             int `json:"prompt_tokens"`
		CompletionTokens         int `json:"completion_tokens"`
		InputTokensCamel         int `json:"inputTokens"`
		OutputTokensCamel        int `json:"outputTokens"`
		CacheReadTokensCamel     int `json:"cacheReadTokens"`
		CacheWriteTokensCamel    int `json:"cacheWriteTokens"`
		ReasoningTokensCamel     int `json:"reasoningTokens"`
	} `json:"usage"`
	ModelUsage map[string]struct {
		InputTokens              int `json:"inputTokens"`
		OutputTokens             int `json:"outputTokens"`
		CacheReadInputTokens     int `json:"cacheReadInputTokens"`
		CacheCreationInputTokens int `json:"cacheCreationInputTokens"`
	} `json:"modelUsage"`
}

// ParseCLIOutput extracts assistant response text, underlying model identifier,
// and normalized TokenUsage from Cursor agent JSON, Claude CLI JSON, agy JSON,
// or plain-text output (falling back to byte-ratio + cold-start estimation).
func ParseCLIOutput(format, rawOut, promptSent string, coldStartToks int, defaultModel string) (text string, model string, usage TokenUsage) {
	text, model, usage, _ = parseCLIOutputWithStatus(format, rawOut, promptSent, coldStartToks, defaultModel)
	return text, model, usage
}

func parseCLIOutputWithStatus(format, rawOut, promptSent string, coldStartToks int, defaultModel string) (text string, model string, usage TokenUsage, isErr bool) {
	text, model, _, usage, isErr = parseCLIOutputDetailed(format, rawOut, promptSent, coldStartToks, defaultModel)
	return text, model, usage, isErr
}

func parseCLIOutputDetailed(format, rawOut, promptSent string, coldStartToks int, defaultModel string) (text string, model string, downstreamModel string, usage TokenUsage, isErr bool) {
	trimmed := strings.TrimSpace(rawOut)
	model = defaultModel
	normFmt := strings.ToLower(strings.TrimSpace(format))

	if normFmt == "codex_jsonl" || normFmt == "codex_json" || looksLikeCodexJSONL(trimmed) {
		if cText, cModel, cUsage, cIsErr, ok := parseCodexJSONLStream(trimmed, promptSent, coldStartToks, defaultModel); ok {
			ds := ""
			if cModel != "" && cModel != defaultModel {
				ds = cModel
			}
			return cText, cModel, ds, cUsage, cIsErr
		}
	}

	if normFmt != "text" || strings.HasPrefix(trimmed, "{") {
		if jsonPayload := extractTrailingJSONObject(trimmed); jsonPayload != "" {
			var env cliJSONEnvelope
			if err := json.Unmarshal([]byte(jsonPayload), &env); err == nil {
				isErr = env.IsError || strings.EqualFold(strings.TrimSpace(env.Subtype), "error") || strings.EqualFold(strings.TrimSpace(env.StopReason), "cancelled")
				text = strings.TrimSpace(firstNonEmptyStr(env.Result, env.Text, env.Response, env.Output, env.Content, env.Answer, extractRawMessageString(env.Message)))
				observed := strings.TrimSpace(firstNonEmptyStr(env.Model, env.ModelID, env.AgentModel, env.Metadata.Model, env.Metadata.ModelID))
				if observed != "" {
					model = observed
					downstreamModel = observed
				} else if len(env.ModelUsage) > 0 {
					keys := make([]string, 0, len(env.ModelUsage))
					for k := range env.ModelUsage {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					model = keys[0]
					downstreamModel = keys[0]
				}

				inUncached := firstPositive(env.Usage.InputTokens, env.Usage.InputTokensCamel)
				cacheRead := firstPositive(env.Usage.CacheReadInputTokens, env.Usage.CacheReadTokensCamel)
				cacheWrite := firstPositive(env.Usage.CacheCreationInputTokens, env.Usage.CacheWriteTokensCamel)
				outToks := firstPositive(env.Usage.OutputTokens, env.Usage.OutputTokensCamel, env.Usage.CompletionTokens)
				reasonToks := firstPositive(env.Usage.ReasoningTokens, env.Usage.ReasoningTokensCamel)

				promptToks := env.Usage.PromptTokens
				if promptToks == 0 {
					promptToks = inUncached + cacheRead + cacheWrite
				}

				if promptToks > 0 || outToks > 0 {
					return text, model, downstreamModel, TokenUsage{
						PromptTokens:    promptToks,
						OutputTokens:    outToks,
						CachedTokens:    cacheRead,
						ReasoningTokens: reasonToks,
						Estimated:       false,
					}, isErr
				}
				if text != "" || isErr {
					est := estimateTokens(promptSent, text, coldStartToks)
					return text, model, downstreamModel, est, isErr
				}
			}
		}
	}

	return trimmed, model, "", estimateTokens(promptSent, trimmed, coldStartToks), false
}

func estimateTokens(promptSent, outputText string, coldStartToks int) TokenUsage {
	if coldStartToks < 0 {
		coldStartToks = 0
	}
	promptEst := ((len(promptSent) + 3) / 4) + coldStartToks
	outEst := (len(outputText) + 3) / 4
	return TokenUsage{
		PromptTokens: promptEst,
		OutputTokens: outEst,
		CachedTokens: 0,
		Estimated:    true,
	}
}

func extractTrailingJSONObject(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && !strings.Contains(s, "\n{") {
		return s
	}
	// Some CLIs print warning lines or JSONL events before the final JSON line.
	if idx := strings.LastIndex(s, "\n{"); idx >= 0 {
		cand := strings.TrimSpace(s[idx+1:])
		if strings.HasSuffix(cand, "}") {
			return cand
		}
	}
	return ""
}

func looksLikeCodexJSONL(s string) bool {
	return strings.Contains(s, `"turn.completed"`) ||
		strings.Contains(s, `"turn.failed"`) ||
		(strings.Contains(s, `"item.completed"`) && strings.Contains(s, `"agent_message"`))
}

type codexJSONLEvent struct {
	Type    string `json:"type"`
	Model   string `json:"model"`
	Message string `json:"message"`
	Error   *struct {
		Message string `json:"message"`
	} `json:"error"`
	Item *struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"item"`
	Usage *struct {
		InputTokens           int `json:"input_tokens"`
		CachedInputTokens     int `json:"cached_input_tokens"`
		OutputTokens          int `json:"output_tokens"`
		ReasoningOutputTokens int `json:"reasoning_output_tokens"`
	} `json:"usage"`
}

// parseCodexJSONLStream parses OpenAI `codex exec --json` JSONL event streams
// (authenticated via a personal ChatGPT Plus/Pro/Team subscription login).
func parseCodexJSONLStream(trimmed, promptSent string, coldStartToks int, defaultModel string) (text string, model string, usage TokenUsage, isErr bool, matched bool) {
	if trimmed == "" {
		return "", defaultModel, TokenUsage{}, false, false
	}
	model = defaultModel
	var agentMsgs []string
	var errMsgs []string
	var inToks, cachedToks, outToks, reasonToks int
	hasUsage := false

	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var ev codexJSONLEvent
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Type == "" {
			continue
		}
		switch ev.Type {
		case "thread.started", "turn.started", "item.started", "item.updated":
			matched = true
			if strings.TrimSpace(ev.Model) != "" {
				model = strings.TrimSpace(ev.Model)
			}
		case "item.completed":
			matched = true
			if strings.TrimSpace(ev.Model) != "" {
				model = strings.TrimSpace(ev.Model)
			}
			if ev.Item != nil && (ev.Item.Type == "agent_message" || ev.Item.Type == "message") && strings.TrimSpace(ev.Item.Text) != "" {
				agentMsgs = append(agentMsgs, strings.TrimSpace(ev.Item.Text))
			}
		case "turn.completed":
			matched = true
			if strings.TrimSpace(ev.Model) != "" {
				model = strings.TrimSpace(ev.Model)
			}
			if ev.Usage != nil {
				inToks += ev.Usage.InputTokens
				cachedToks += ev.Usage.CachedInputTokens
				outToks += ev.Usage.OutputTokens
				reasonToks += ev.Usage.ReasoningOutputTokens
				hasUsage = true
			}
		case "turn.failed", "error":
			matched = true
			isErr = true
			if ev.Error != nil && strings.TrimSpace(ev.Error.Message) != "" {
				errMsgs = append(errMsgs, strings.TrimSpace(ev.Error.Message))
			} else if strings.TrimSpace(ev.Message) != "" {
				errMsgs = append(errMsgs, strings.TrimSpace(ev.Message))
			}
		}
	}

	if !matched {
		return "", defaultModel, TokenUsage{}, false, false
	}

	text = strings.TrimSpace(strings.Join(agentMsgs, "\n\n"))
	if text == "" && len(errMsgs) > 0 {
		text = strings.Join(errMsgs, "; ")
	}
	if hasUsage && (inToks > 0 || outToks > 0) {
		return text, model, TokenUsage{
			PromptTokens:    inToks,
			OutputTokens:    outToks,
			CachedTokens:    cachedToks,
			ReasoningTokens: reasonToks,
			Estimated:       false,
		}, isErr, true
	}
	return text, model, estimateTokens(promptSent, text, coldStartToks), isErr, true
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
			l.truncated = true
		}
		_, _ = l.buf.Write(p)
	} else if origLen > 0 {
		l.truncated = true
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func extractRawMessageString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var direct string
	if err := json.Unmarshal(raw, &direct); err == nil {
		return strings.TrimSpace(direct)
	}
	var obj struct {
		Content string `json:"content"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return strings.TrimSpace(firstNonEmptyStr(obj.Content, obj.Text))
	}
	return ""
}

func firstPositive(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
