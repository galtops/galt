package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
)

// Shell execution modes for the Two-Tier Hybrid command architecture.
const (
	// ShellModeOff (default) exposes ONLY Cartridge-declared deterministic
	// `run_verification` checks and forbids arbitrary command execution.
	ShellModeOff = "off"

	// ShellModeReadOnly executes strictly non-mutating live infrastructure/network
	// inspection commands (`kubectl get/describe/diff/logs`, `aws describe-*/list-*`,
	// `tofu plan/validate`, `docker ps/inspect`, `ss`, `ip addr/route`, `df`, `free`)
	// while hard-blocking mutating verbs, redirections, and raw secret-value dumps.
	ShellModeReadOnly = "readonly"

	// ShellModeSandbox executes `run_command` strictly inside an ephemeral
	// air-gapped `--network=none --cap-drop=ALL` Docker/Podman container with
	// only WorkDir bind-mounted (host VMs, Docker socket, and ~/.ssh invisible).
	ShellModeSandbox = "sandbox"

	// ShellModePrompt executes `run_command` inside WorkDir on the host ONLY
	// after passing non-overridable Go workstation safety guardrails AND explicit
	// interactive human confirmation (`[y]es / [n]o / [p]refix`).
	ShellModePrompt = "prompt"

	// ShellModeAuto executes `run_command` inside WorkDir on the host ONLY after
	// passing 100% of non-overridable Go workstation safety guardrails
	// (`EvaluateShellGuardrails`), without blocking on interactive stdin prompts.
	ShellModeAuto = "auto"

	defaultShellTimeout = 300 * time.Second
	maxShellTimeout     = 1800 * time.Second

	shellOutputHeadBytes = 4096
	shellOutputTailBytes = 8192
)

var (
	// ErrShellModeUnsupported is returned when an unknown shell mode is configured.
	ErrShellModeUnsupported = errors.New("agent: unsupported shell mode (expected off, readonly, sandbox, prompt, or auto)")

	// ErrShellBlockedByGuardrail is returned when a command violates non-overridable
	// workstation safety rules (e.g. docker system prune, protected_vm_patterns, prod k8s, disk tools).
	ErrShellBlockedByGuardrail = errors.New("shell guardrail: command blocked by workstation safety policy")

	// ErrShellApprovalDenied is returned when interactive approval is denied or unavailable.
	ErrShellApprovalDenied = errors.New("shell approval: command execution denied")
)

// NormalizeShellMode validates and canonicalizes raw into "off", "readonly", "sandbox", "prompt", or "auto".
func NormalizeShellMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ShellModeOff, "false", "none", "disabled":
		return ShellModeOff, nil
	case ShellModeReadOnly, "read-only", "inspect", "ro":
		return ShellModeReadOnly, nil
	case ShellModeSandbox, "container", "docker", "podman":
		return ShellModeSandbox, nil
	case ShellModePrompt, "ask", "confirm", "interactive":
		return ShellModePrompt, nil
	case ShellModeAuto, "guardrailed", "autonomous", "yes":
		return ShellModeAuto, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrShellModeUnsupported, raw)
	}
}

// VerificationToolFunc runs the active Cartridge's fixed verification commands
// inside WorkDir when the model invokes `run_verification` mid-loop.
type VerificationToolFunc func(ctx context.Context) (passed bool, summary string, err error)

// ShellApprovalDecision represents the user's choice at an interactive `/shell prompt` gate.
type ShellApprovalDecision int

const (
	ShellDeny ShellApprovalDecision = iota
	ShellAllowOnce
	ShellAllowPrefix // Approves this binary (+ safe subcommand prefix) inside WorkDir for the current session
	ShellBlockPrefix // Blocks this binary (+ subcommand prefix) inside WorkDir for the rest of the session
)

// FormatShellDeniedError builds an ErrShellApprovalDenied error carrying optional
// operator steering feedback so the agent immediately pivots instead of retrying.
func FormatShellDeniedError(cmdSummary string, feedback string) error {
	fb := strings.TrimSpace(feedback)
	if fb == "" {
		if strings.TrimSpace(cmdSummary) == "" {
			return ErrShellApprovalDenied
		}
		return fmt.Errorf("%w by operator for %q (do not retry the same rejected command)", ErrShellApprovalDenied, cmdSummary)
	}
	return fmt.Errorf(
		"%w for %q — OPERATOR FEEDBACK (do NOT retry this host command; follow this instruction instead): %s",
		ErrShellApprovalDenied, cmdSummary, fb,
	)
}

// ParseShellApprovalInput parses an operator's interactive response at the
// `[shell approval]` prompt, supporting `y` (once), `p` (allow prefix),
// `b [feedback]` (block prefix for session), `n [feedback]`, or direct free-text
// steering feedback (which automatically denies the command and guides the model).
func ParseShellApprovalInput(raw string, prefix string) (decision ShellApprovalDecision, feedback string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ShellDeny, ""
	}
	lower := strings.ToLower(trimmed)

	switch lower {
	case "y", "yes":
		return ShellAllowOnce, ""
	case "p", "prefix", "a", "always":
		if strings.TrimSpace(prefix) != "" {
			return ShellAllowPrefix, ""
		}
		return ShellAllowOnce, ""
	case "n", "no":
		return ShellDeny, ""
	case "b", "block":
		if strings.TrimSpace(prefix) != "" {
			return ShellBlockPrefix, ""
		}
		return ShellDeny, ""
	}

	// Check for `b <feedback>` / `block <feedback>` / `block: <feedback>`.
	for _, bp := range []string{"block:", "block ", "b:", "b "} {
		if strings.HasPrefix(lower, bp) {
			fb := strings.TrimSpace(trimmed[len(bp):])
			if strings.TrimSpace(prefix) != "" {
				return ShellBlockPrefix, fb
			}
			return ShellDeny, fb
		}
	}

	// Check for `n <feedback>` / `no <feedback>` / `no: <feedback>` / `deny: <feedback>`.
	for _, np := range []string{"deny:", "deny ", "no:", "no ", "n:", "n "} {
		if strings.HasPrefix(lower, np) {
			return ShellDeny, strings.TrimSpace(trimmed[len(np):])
		}
	}

	// Any other free-text sentence typed at the prompt denies execution and
	// forwards the operator's exact message to steer the model's next turn.
	return ShellDeny, trimmed
}

// ShellApprovalRequest describes a pending host command awaiting user confirmation.
type ShellApprovalRequest struct {
	WorkDir string
	Argv    []string
	Prefix  string
	Reason  string
}

// ShellApprover prompts the human operator before running a host command in ShellModePrompt.
type ShellApprover func(ctx context.Context, req ShellApprovalRequest) (ShellApprovalDecision, error)

// ShellAllowStore persists session-scoped prefix approvals across multiple turns
// in an interactive `galt chat` session while still running hard Go guardrails first.
type ShellAllowStore struct {
	mu      sync.Mutex
	allowed map[string]bool
	blocked map[string]string
}

// NewShellAllowStore constructs an empty session prefix approval/block set.
func NewShellAllowStore() *ShellAllowStore {
	return &ShellAllowStore{
		allowed: make(map[string]bool),
		blocked: make(map[string]string),
	}
}

func (s *ShellAllowStore) IsAllowed(workDir, prefix string) bool {
	if s == nil || prefix == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := workDir + "\x00" + prefix
	if _, isBlocked := s.blocked[key]; isBlocked {
		return false
	}
	return s.allowed[key]
}

func (s *ShellAllowStore) Allow(workDir, prefix string) {
	if s == nil || prefix == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := workDir + "\x00" + prefix
	delete(s.blocked, key)
	s.allowed[key] = true
}

func (s *ShellAllowStore) Block(workDir, prefix, feedback string) {
	if s == nil || prefix == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := workDir + "\x00" + prefix
	delete(s.allowed, key)
	s.blocked[key] = strings.TrimSpace(feedback)
}

func (s *ShellAllowStore) BlockedFeedback(workDir, prefix string) (bool, string) {
	if s == nil || prefix == "" {
		return false, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fb, ok := s.blocked[workDir+"\x00"+prefix]
	return ok, fb
}

func (s *ShellAllowStore) Reset() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowed = make(map[string]bool)
	s.blocked = make(map[string]string)
}

// ShellConfig wires optional Two-Tier Hybrid command execution for RunLoop.
type ShellConfig struct {
	Mode           string // "off" (default), "sandbox", "prompt", or "auto"
	WorkDir        string
	SandboxRuntime string // Optional "docker" or "podman" preference for ShellModeSandbox
	SandboxImage   string // Optional container image for ShellModeSandbox (default "alpine:3.20")
	Approver       ShellApprover
	AllowStore     *ShellAllowStore
	Policy         *policy.ShellConfig // Optional operator workstation policy loaded from ~/.config/galt/policy.yaml
}

type shellExecutor struct {
	mode           string
	realWorkDir    string
	sandboxRuntime string
	sandboxImage   string
	approver       ShellApprover
	allowStore     *ShellAllowStore
	shellPolicy    policy.ShellConfig
	hostRuns       int
}

func newShellExecutor(cfg ShellConfig) (*shellExecutor, error) {
	mode, err := NormalizeShellMode(cfg.Mode)
	if err != nil {
		return nil, err
	}
	if mode == ShellModeOff {
		return nil, nil
	}
	trimmedWD := strings.TrimSpace(cfg.WorkDir)
	if trimmedWD == "" {
		return nil, errors.New("agent: work_dir is required when shell mode is enabled")
	}
	absWD, err := filepath.Abs(trimmedWD)
	if err != nil {
		return nil, fmt.Errorf("resolve shell work_dir %q: %w", trimmedWD, err)
	}
	realWD, err := filepath.EvalSymlinks(absWD)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for shell work_dir %q: %w", trimmedWD, err)
	}
	store := cfg.AllowStore
	if store == nil {
		store = NewShellAllowStore()
	}
	img := strings.TrimSpace(cfg.SandboxImage)
	if img == "" {
		img = "alpine:3.20"
	}
	basePolicy := policy.Default().Shell
	if cfg.Policy != nil {
		basePolicy = policy.CloneShellConfig(*cfg.Policy)
	}
	mergedPolicy := policy.MergeWorkspaceShellRestrictions(basePolicy, realWD)
	return &shellExecutor{
		mode:           mode,
		realWorkDir:    realWD,
		sandboxRuntime: strings.ToLower(strings.TrimSpace(cfg.SandboxRuntime)),
		sandboxImage:   img,
		approver:       cfg.Approver,
		allowStore:     store,
		shellPolicy:    mergedPolicy,
	}, nil
}

func runVerificationToolDef() providers.ToolDef {
	return providers.ToolDef{
		Type: "function",
		Function: providers.ToolFunctionDef{
			Name:        "run_verification",
			Description: "Run the active Cartridge's deterministic verification checks (syntax, compiler, linter, or unit tests) inside work_dir to validate your edits and fix any errors before finishing.",
			Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{},"type":"object"}`),
		},
	}
}

func runCommandToolDef(mode string) providers.ToolDef {
	desc := "Execute a workspace command inside work_dir on the operator's local developer workstation (control host), gated by workstation safety guardrails and user approval. IMPORTANT: localhost is the control workstation, NOT a target server or cluster node — NEVER query or modify host OS packages (dnf/apt/pacman), systemctl, or kubeadm on localhost; run target-node commands inside project Vagrant VMs (e.g. [\"vagrant\",\"up\",\"--provider=libvirt\"], [\"vagrant\",\"ssh\",\"<vm>\",\"-c\",\"...\"]) or via ansible-playbook. Prefer direct argv arrays without sh -c."
	switch mode {
	case ShellModeSandbox:
		desc = "Execute a command inside an air-gapped (--network=none --cap-drop=ALL) container with work_dir mounted at /workspace. Prefer direct argv arrays."
	case ShellModeReadOnly:
		desc = "Execute a strictly read-only live discovery/audit command (e.g. kubectl get/describe/diff/logs, helm list/status, tk diff/eval, tofu plan/validate, aws describe-*/list-*, gcloud/az/doctl list/describe, docker ps/inspect, git status/diff, ss, ip addr/route, dig, df, free). Mutating verbs, file redirections, and raw secret dumps are blocked. Prefer direct argv arrays without sh -c."
	}
	return providers.ToolDef{
		Type: "function",
		Function: providers.ToolFunctionDef{
			Name:        "run_command",
			Description: desc,
			Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"argv":{"description":"Command and arguments as an explicit array, e.g. [\"ansible-playbook\",\"--syntax-check\",\"deploy-k8s.yml\"]","items":{"type":"string"},"type":"array"},"reason":{"description":"One-line explanation of why this command is needed","type":"string"},"timeout_sec":{"description":"Optional timeout in seconds (1-1800, default 300)","type":"integer"}},"required":["argv","reason"],"type":"object"}`),
		},
	}
}

func (se *shellExecutor) Execute(ctx context.Context, rawArgs string) (output string, cmdSummary string, err error) {
	var args struct {
		Argv       []string `json:"argv"`
		Reason     string   `json:"reason"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", "", fmt.Errorf("decode run_command args: %w", err)
	}
	if len(args.Argv) == 0 || strings.TrimSpace(args.Argv[0]) == "" {
		return "", "", errors.New("run_command requires a non-empty argv array")
	}

	cleaned := make([]string, len(args.Argv))
	for i, tok := range args.Argv {
		if strings.ContainsRune(tok, '\x00') {
			return "", "", errors.New("run_command argv contains invalid NUL byte")
		}
		cleaned[i] = tok
	}
	cleaned[0] = strings.TrimSpace(cleaned[0])
	summary := formatCommandPreview(cleaned, 100)

	// Layer 1: Hard non-overridable Go workstation safety policy + operator policy.yaml ALWAYS runs first.
	if gErr := EvaluateShellGuardrailsWithPolicy(se.realWorkDir, cleaned, se.shellPolicy); gErr != nil {
		return "", summary, gErr
	}

	timeout := defaultShellTimeout
	if args.TimeoutSec > 0 {
		timeout = time.Duration(args.TimeoutSec) * time.Second
		if timeout > maxShellTimeout {
			timeout = maxShellTimeout
		}
	}

	switch se.mode {
	case ShellModeReadOnly:
		if roErr := EvaluateReadOnlyShellPolicy(cleaned); roErr != nil {
			return "", summary, roErr
		}
		out, execErr := se.execOnHost(ctx, cleaned, timeout)
		return out, summary, execErr

	case ShellModeSandbox:
		out, execErr := se.execInSandboxContainer(ctx, cleaned, timeout)
		return out, summary, execErr

	case ShellModePrompt:
		prefix := ApprovalPrefix(cleaned)
		if prefix != "" {
			if isBlocked, blockedFB := se.allowStore.BlockedFeedback(se.realWorkDir, prefix); isBlocked {
				return "", summary, FormatShellDeniedError(summary, blockedFB)
			}
		}
		if prefix == "" || !se.allowStore.IsAllowed(se.realWorkDir, prefix) {
			if se.approver == nil {
				return "", summary, fmt.Errorf("%w: no interactive terminal approver configured", ErrShellApprovalDenied)
			}
			dec, aErr := se.approver(ctx, ShellApprovalRequest{
				WorkDir: se.realWorkDir,
				Argv:    append([]string(nil), cleaned...),
				Prefix:  prefix,
				Reason:  strings.TrimSpace(args.Reason),
			})
			if dec == ShellBlockPrefix && prefix != "" {
				fb := ""
				if aErr != nil {
					fb = extractOperatorFeedbackFromErr(aErr)
				}
				se.allowStore.Block(se.realWorkDir, prefix, fb)
			}
			if aErr != nil {
				return "", summary, aErr
			}
			switch dec {
			case ShellAllowOnce:
			case ShellAllowPrefix:
				if prefix != "" {
					se.allowStore.Allow(se.realWorkDir, prefix)
				}
			default:
				return "", summary, FormatShellDeniedError(summary, "")
			}
		}
		se.hostRuns++
		out, execErr := se.execOnHost(ctx, cleaned, timeout)
		return out, summary, execErr

	case ShellModeAuto:
		se.hostRuns++
		out, execErr := se.execOnHost(ctx, cleaned, timeout)
		return out, summary, execErr

	default:
		return "", summary, errors.New("shell execution is disabled")
	}
}

func (se *shellExecutor) execOnHost(parentCtx context.Context, argv []string, timeout time.Duration) (string, error) {
	stepCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	exePath, shimEnv := resolveWorkspaceBinary(argv[0], se.realWorkDir)
	cmd := exec.CommandContext(stepCtx, exePath, argv[1:]...)
	cmd.Dir = se.realWorkDir
	if len(shimEnv) > 0 {
		cmd.Env = shimEnv
	}
	configureProcessGroupKill(cmd)

	buf := newHeadTailBuffer(shellOutputHeadBytes, shellOutputTailBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	runtime.LockOSThread()
	start := time.Now()
	runErr := cmd.Run()
	elapsedMS := time.Since(start).Milliseconds()
	runtime.UnlockOSThread()

	rendered, _ := pruner.RedactSecrets(buf.Render())
	if runErr != nil && errors.Is(runErr, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0 {
		runErr = nil
	}
	if runErr != nil {
		if errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
			return fmt.Sprintf("EXIT: timeout after %s (%dms)\n%s", timeout, elapsedMS, rendered), nil
		}
		if parentCtx.Err() != nil {
			return "", parentCtx.Err()
		}
		exitCode := -1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else if errors.Is(runErr, exec.ErrWaitDelay) && cmd.ProcessState != nil {
			exitCode = cmd.ProcessState.ExitCode()
		} else {
			return "", fmt.Errorf("execute %q: %w", argv[0], runErr)
		}
		return fmt.Sprintf("EXIT: %d (%dms)\n%s", exitCode, elapsedMS, rendered), nil
	}
	return fmt.Sprintf("EXIT: 0 (%dms)\n%s", elapsedMS, rendered), nil
}

func (se *shellExecutor) execInSandboxContainer(parentCtx context.Context, argv []string, timeout time.Duration) (string, error) {
	runtimeBin, err := resolveContainerRuntime(se.sandboxRuntime)
	if err != nil {
		return "", err
	}

	stepCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cArgs := []string{
		"run",
		"--rm",
		"--network=none",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=256",
		"--memory=2g",
	}
	if filepath.Base(runtimeBin) == "podman" {
		cArgs = append(cArgs, "--userns=keep-id")
	} else {
		cArgs = append(cArgs, fmt.Sprintf("--user=%d:%d", os.Getuid(), os.Getgid()))
	}
	cArgs = append(cArgs,
		"--entrypoint", "",
		"-v", se.realWorkDir+":/workspace:rw",
		"-w", "/workspace",
		se.sandboxImage,
	)
	cArgs = append(cArgs, argv...)

	cmd := exec.CommandContext(stepCtx, runtimeBin, cArgs...)
	cmd.Dir = se.realWorkDir
	configureProcessGroupKill(cmd)

	buf := newHeadTailBuffer(shellOutputHeadBytes, shellOutputTailBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	runtime.LockOSThread()
	start := time.Now()
	runErr := cmd.Run()
	elapsedMS := time.Since(start).Milliseconds()
	runtime.UnlockOSThread()
	rendered, _ := pruner.RedactSecrets(buf.Render())
	if runErr != nil && errors.Is(runErr, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0 {
		runErr = nil
	}

	if runErr != nil {
		if errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
			return fmt.Sprintf("EXIT (sandbox): timeout after %s (%dms)\n%s", timeout, elapsedMS, rendered), nil
		}
		if parentCtx.Err() != nil {
			return "", parentCtx.Err()
		}
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			return fmt.Sprintf("EXIT (sandbox): %d (%dms)\n%s", ee.ExitCode(), elapsedMS, rendered), nil
		}
		if errors.Is(runErr, exec.ErrWaitDelay) && cmd.ProcessState != nil {
			return fmt.Sprintf("EXIT (sandbox): %d (%dms)\n%s", cmd.ProcessState.ExitCode(), elapsedMS, rendered), nil
		}
		return "", fmt.Errorf("sandbox container %q failed: %w", runtimeBin, runErr)
	}
	return fmt.Sprintf("EXIT (sandbox): 0 (%dms)\n%s", elapsedMS, rendered), nil
}

func configureProcessGroupKill(cmd *exec.Cmd) {
	cmd.SysProcAttr = newSubprocessSysProcAttr()
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
}

func resolveContainerRuntime(preferred string) (string, error) {
	if preferred == "docker" || preferred == "podman" {
		p, err := exec.LookPath(preferred)
		if err != nil {
			return "", fmt.Errorf("sandbox container runtime %q not found on PATH: %w", preferred, err)
		}
		return p, nil
	}
	for _, candidate := range []string{"docker", "podman"} {
		if p, err := exec.LookPath(candidate); err == nil {
			return p, nil
		}
	}
	return "", errors.New("shell sandbox requires docker or podman on PATH")
}

func resolveWorkspaceBinary(binName string, workDir string) (string, []string) {
	var shimDirs []string
	seenDirs := make(map[string]bool)
	addDir := func(dir string) {
		if dir == "" || seenDirs[dir] {
			return
		}
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			seenDirs[dir] = true
			shimDirs = append(shimDirs, dir)
		}
	}

	// 1. Project-local .venv/bin takes highest priority per the Clean Host Rule.
	if workDir != "" {
		addDir(filepath.Join(workDir, ".venv", "bin"))
	}

	miseDataDir := strings.TrimSpace(os.Getenv("MISE_DATA_DIR"))
	if miseDataDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			miseDataDir = filepath.Join(home, ".local", "share", "mise")
		}
	}

	// 2. Pinned `[tools]` versions from workDir/mise.toml (or .mise.toml).
	if workDir != "" && miseDataDir != "" {
		for _, pinnedBin := range parseMisePinnedInstallBins(workDir, miseDataDir) {
			addDir(pinnedBin)
		}
	}

	// 3. Installed mise tool bin directories (<miseDataDir>/installs/*/latest/bin or highest <tool>/*/bin)
	// so `tk apply` -> `kubectl` and `bash -c "kubectl ..."` work seamlessly on Clean Host workstations.
	if miseDataDir != "" {
		for _, instBin := range scanMiseInstalledBins(miseDataDir) {
			addDir(instBin)
		}
	}

	// 4. Custom shim dir and <miseDataDir>/shims.
	if customShim := strings.TrimSpace(os.Getenv(brand.MiseShimsEnvVar)); customShim != "" {
		addDir(customShim)
	}
	if miseDataDir != "" {
		addDir(filepath.Join(miseDataDir, "shims"))
	}
	if len(shimDirs) == 0 {
		return binName, nil
	}

	resolvedBin := binName
	if !strings.ContainsRune(binName, filepath.Separator) && !strings.Contains(binName, "/") {
		for _, dir := range shimDirs {
			cand := filepath.Join(dir, binName)
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				resolvedBin = cand
				break
			}
		}
	}

	baseEnv := os.Environ()
	out := make([]string, 0, len(baseEnv)+2)
	prefix := strings.Join(shimDirs, string(os.PathListSeparator))
	pathUpdated := false
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "PATH=") {
			cur := strings.TrimPrefix(kv, "PATH=")
			if cur != "" {
				out = append(out, "PATH="+prefix+string(os.PathListSeparator)+cur)
			} else {
				out = append(out, "PATH="+prefix)
			}
			pathUpdated = true
			continue
		}
		out = append(out, kv)
	}
	if !pathUpdated {
		out = append(out, "PATH="+prefix)
	}
	return resolvedBin, out
}

func parseMisePinnedInstallBins(workDir, miseDataDir string) []string {
	var raw []byte
	for _, name := range []string{"mise.toml", ".mise.toml"} {
		data, err := os.ReadFile(filepath.Join(workDir, name))
		if err == nil {
			raw = data
			break
		}
	}
	if len(raw) == 0 {
		return nil
	}

	inTools := false
	var dirs []string
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inTools = strings.TrimSpace(line[1:len(line)-1]) == "tools"
			continue
		}
		if !inTools {
			continue
		}
		tool, ver, ok := parseMiseToolPinLine(line)
		if !ok {
			continue
		}
		if binDir := resolveMiseToolBinDir(filepath.Join(miseDataDir, "installs", tool), ver); binDir != "" {
			dirs = append(dirs, binDir)
		}
	}
	return dirs
}

func parseMiseToolPinLine(line string) (tool string, ver string, ok bool) {
	rawTool, rawVal, found := strings.Cut(line, "=")
	if !found {
		return "", "", false
	}
	tool = strings.Trim(strings.TrimSpace(rawTool), `"'`)
	val := strings.TrimSpace(rawVal)
	if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
		inner := strings.TrimSpace(val[1 : len(val)-1])
		first, _, _ := strings.Cut(inner, ",")
		val = strings.TrimSpace(first)
	} else if strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}") {
		for _, part := range strings.Split(val[1:len(val)-1], ",") {
			k, v, hasEq := strings.Cut(part, "=")
			if hasEq && strings.TrimSpace(k) == "version" {
				val = strings.TrimSpace(v)
				break
			}
		}
	}
	ver = strings.Trim(val, `"'`)
	if tool == "" || ver == "" || strings.Contains(tool, "/") || strings.Contains(ver, "/") || strings.Contains(tool, "..") || strings.Contains(ver, "..") {
		return "", "", false
	}
	return tool, ver, true
}

func pickMiseVersionBinDir(toolInstallDir, verName string) string {
	verDir := filepath.Join(toolInstallDir, verName)
	candBin := filepath.Join(verDir, "bin")
	if fi, err := os.Stat(candBin); err == nil && fi.IsDir() {
		return candBin
	}
	toolName := filepath.Base(toolInstallDir)
	directExe := filepath.Join(verDir, toolName)
	if fi, err := os.Stat(directExe); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return verDir
	}
	return ""
}

func resolveMiseToolBinDir(toolInstallDir, ver string) string {
	if ver != "" {
		if exact := pickMiseVersionBinDir(toolInstallDir, ver); exact != "" {
			return exact
		}
	}
	entries, err := os.ReadDir(toolInstallDir)
	if err != nil {
		return ""
	}
	var prefixMatches []string
	var allInstalled []string
	for _, de := range entries {
		name := de.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if pickMiseVersionBinDir(toolInstallDir, name) == "" {
			continue
		}
		if name != "latest" {
			allInstalled = append(allInstalled, name)
		}
		if ver != "" && ver != "latest" && hasMiseVersionPrefix(name, ver) {
			prefixMatches = append(prefixMatches, name)
		}
	}
	if len(prefixMatches) > 0 {
		sort.Slice(prefixMatches, func(i, j int) bool {
			return compareMiseVersions(prefixMatches[i], prefixMatches[j]) > 0
		})
		return pickMiseVersionBinDir(toolInstallDir, prefixMatches[0])
	}
	if latestDir := pickMiseVersionBinDir(toolInstallDir, "latest"); latestDir != "" {
		return latestDir
	}
	if len(allInstalled) > 0 {
		sort.Slice(allInstalled, func(i, j int) bool {
			return compareMiseVersions(allInstalled[i], allInstalled[j]) > 0
		})
		return pickMiseVersionBinDir(toolInstallDir, allInstalled[0])
	}
	return ""
}

func scanMiseInstalledBins(miseDataDir string) []string {
	installsRoot := filepath.Join(miseDataDir, "installs")
	tools, err := os.ReadDir(installsRoot)
	if err != nil {
		return nil
	}
	var dirs []string
	for _, t := range tools {
		name := t.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		if binDir := resolveMiseToolBinDir(filepath.Join(installsRoot, name), ""); binDir != "" {
			dirs = append(dirs, binDir)
		}
	}
	return dirs
}

func hasMiseVersionPrefix(installed, pin string) bool {
	if installed == pin {
		return true
	}
	if !strings.HasPrefix(installed, pin) {
		return false
	}
	lastPin := pin[len(pin)-1]
	nextInst := installed[len(pin)]
	if lastPin >= '0' && lastPin <= '9' && nextInst >= '0' && nextInst <= '9' {
		return false
	}
	return true
}

func compareMiseVersions(a, b string) int {
	pa := splitMiseVersionParts(a)
	pb := splitMiseVersionParts(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		if errA == nil && errB == nil {
			if na != nb {
				if na > nb {
					return 1
				}
				return -1
			}
			continue
		}
		if pa[i] != pb[i] {
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

func splitMiseVersionParts(v string) []string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	return strings.FieldsFunc(v, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || r == '+'
	})
}

// ApprovalPrefix computes a conservative session-approval prefix for argv
// (never allowing blanket prefix approval for shell interpreters, wrappers,
// or package-downloading commands where package names must be eyeballed).
func ApprovalPrefix(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	base := strings.ToLower(filepath.Base(strings.TrimSpace(argv[0])))
	sub := ""
	if len(argv) >= 2 && !strings.HasPrefix(argv[1], "-") {
		sub = strings.ToLower(strings.TrimSpace(argv[1]))
	}
	switch base {
	case "", "sh", "bash", "zsh", "dash", "ksh", "fish", "env", "sudo", "su", "pkexec", "doas", "run0",
		"xargs", "eval", "python", "python3", "perl", "ruby", "node",
		"pip", "pip3", "npx", "bunx":
		// Interpreters, privilege tools, and pip installs require per-invocation approval!
		return ""
	case "npm", "pnpm", "yarn", "bun":
		switch sub {
		case "", "install", "i", "add", "ci", "update", "up", "dlx", "exec", "create":
			return ""
		default:
			return base + " " + sub
		}
	case "uv":
		switch sub {
		case "", "pip", "add", "sync", "tool":
			return ""
		default:
			return base + " " + sub
		}
	case "mise":
		switch sub {
		case "", "install", "i", "use", "u":
			return ""
		default:
			return base + " " + sub
		}
	case "go":
		if sub == "get" || sub == "install" {
			return ""
		}
		if sub != "" {
			return base + " " + sub
		}
		return base
	case "cargo":
		if sub == "add" || sub == "install" {
			return ""
		}
		if sub != "" {
			return base + " " + sub
		}
		return base
	case "git", "docker", "podman", "kubectl", "tofu", "terragrunt", "vagrant", "virsh":
		if sub != "" {
			return base + " " + sub
		}
		return base
	default:
		return base
	}
}

type compiledShellPolicy struct {
	cleanHost      bool
	protectedVMRe  *regexp.Regexp
	infraTargetRe  *regexp.Regexp
	blockedBins    map[string]bool
	blockedCmdRegs []*regexp.Regexp
}

func compileRuntimeShellPolicy(workDir string, pol policy.ShellConfig) (compiledShellPolicy, error) {
	merged := policy.MergeWorkspaceShellRestrictions(pol, workDir)
	vmRe, err := policy.CompileTokenPatterns(merged.ProtectedVMPatterns)
	if err != nil {
		return compiledShellPolicy{}, fmt.Errorf("%w: invalid protected_vm_patterns: %v", ErrShellBlockedByGuardrail, err)
	}
	infraRe, err := policy.CompileTokenPatterns(merged.EffectiveProtectedInfraTargets())
	if err != nil {
		return compiledShellPolicy{}, fmt.Errorf("%w: invalid protected_infra_targets: %v", ErrShellBlockedByGuardrail, err)
	}
	bins := make(map[string]bool, len(merged.BlockedBinaries))
	for _, b := range merged.BlockedBinaries {
		trimmed := strings.ToLower(filepath.Base(strings.TrimSpace(b)))
		if trimmed != "" {
			bins[trimmed] = true
		}
	}
	var cmdRegs []*regexp.Regexp
	for _, expr := range merged.BlockedCommandRegexes {
		trimmed := strings.TrimSpace(expr)
		if trimmed == "" {
			continue
		}
		re, cErr := regexp.Compile(trimmed)
		if cErr != nil {
			return compiledShellPolicy{}, fmt.Errorf("%w: invalid blocked_command_regexes %q: %v", ErrShellBlockedByGuardrail, trimmed, cErr)
		}
		cmdRegs = append(cmdRegs, re)
	}
	return compiledShellPolicy{
		cleanHost:      merged.CleanHostEnabled(),
		protectedVMRe:  vmRe,
		infraTargetRe:  infraRe,
		blockedBins:    bins,
		blockedCmdRegs: cmdRegs,
	}, nil
}

// EvaluateShellGuardrails enforces Galt's generic built-in workstation safety
// policies (plus any additive restrictions in <workDir>/.galt/policy.yaml).
// Call EvaluateShellGuardrailsWithPolicy to layer user rules from ~/.config/galt/policy.yaml.
func EvaluateShellGuardrails(workDir string, argv []string) error {
	return EvaluateShellGuardrailsWithPolicy(workDir, argv, policy.Default().Shell)
}

// EvaluateShellGuardrailsWithPolicy enforces built-in workstation safety policies
// together with the operator's configured policy.ShellConfig across outer argv
// arrays, wrapper binaries (sudo/env/timeout/mise), and inner shell `-c` scripts.
func EvaluateShellGuardrailsWithPolicy(workDir string, argv []string, pol policy.ShellConfig) error {
	cp, err := compileRuntimeShellPolicy(workDir, pol)
	if err != nil {
		return err
	}
	return evaluateGuardrailsDepth(workDir, argv, cp, 0)
}

func evaluateGuardrailsDepth(workDir string, argv []string, cp compiledShellPolicy, depth int) error {
	cleanRoot := canonicalizeShellWorkDir(workDir)
	_, err := evaluateGuardrailsWithState(cleanRoot, cleanRoot, argv, cp, depth)
	return err
}

func canonicalizeShellWorkDir(workDir string) string {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return ""
	}
	cleanWD := filepath.Clean(trimmed)
	if realWD, err := filepath.EvalSymlinks(cleanWD); err == nil {
		return realWD
	}
	return cleanWD
}

func evaluateGuardrailsWithState(rootWorkDir string, curWorkDir string, argv []string, cp compiledShellPolicy, depth int) (string, error) {
	if curWorkDir == "" {
		curWorkDir = rootWorkDir
	}
	if depth > 6 {
		return curWorkDir, fmt.Errorf("%w: excessive wrapper nesting", ErrShellBlockedByGuardrail)
	}
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return curWorkDir, fmt.Errorf("%w: empty command", ErrShellBlockedByGuardrail)
	}

	// Subshell grouping markers `(` and `)` emitted by splitShellScriptSegments at depth > 0.
	if depth > 0 && len(argv) == 1 && (argv[0] == "(" || argv[0] == ")") {
		return curWorkDir, nil
	}

	fullJoined := strings.Join(argv, " ")

	// 1. Operator policy.yaml: protected VMs and custom blocked command regexes.
	if cp.protectedVMRe != nil && cp.protectedVMRe.MatchString(fullJoined) {
		return curWorkDir, fmt.Errorf("%w: protected VM pattern matched in policy.yaml (%q is off-limits)", ErrShellBlockedByGuardrail, cp.protectedVMRe.FindString(fullJoined))
	}
	for _, re := range cp.blockedCmdRegs {
		if re.MatchString(fullJoined) {
			return curWorkDir, fmt.Errorf("%w: command blocked by policy.yaml pattern %q", ErrShellBlockedByGuardrail, re.String())
		}
	}

	// 1b. Hard-block host privilege escalation binaries (sudo / su / pkexec / doas / run0)
	// before unwrapping wrappers (guest VM `sudo` inside `vagrant ssh <vm> -c "..."`
	// remains allowed because `vagrant` is not unwrapped as a local shell).
	if escBin := detectHostPrivilegeEscalationWrapper(argv); escBin != "" {
		return curWorkDir, fmt.Errorf(
			"%w: host privilege escalation via %q is forbidden on the developer workstation (run privileged commands only inside guest Vagrant VMs via `vagrant ssh <vm> -c 'sudo ...'`)",
			ErrShellBlockedByGuardrail, escBin,
		)
	}

	// 1c. Validate path containment on all leading KEY=VALUE assignments (e.g. PID=$!,
	// KUBECONFIG=$PWD/kubeconfig, VAGRANT_CWD=.) and allow pure variable-assignment
	// segments or standalone shell block clause headers (`then`, `do`, `else`, `fi`, `done`, `}`)
	// inside shell `-c` scripts (`depth > 0`).
	pureNoCmd, assignErr := validateLeadingAssignmentsAndClauses(rootWorkDir, curWorkDir, argv, depth)
	if assignErr != nil {
		return curWorkDir, assignErr
	}
	if pureNoCmd {
		return curWorkDir, nil
	}

	// Unwrap leading shell control keywords and env/timeout/nice/nohup/mise/exec wrappers.
	unwrapped, effectiveWorkDir, unwrapErr := stripLeadingWrappersWithDir(rootWorkDir, curWorkDir, argv)
	if unwrapErr != nil {
		return curWorkDir, unwrapErr
	}
	if len(unwrapped) == 0 {
		return curWorkDir, fmt.Errorf("%w: wrapper without target command", ErrShellBlockedByGuardrail)
	}

	bin := strings.ToLower(filepath.Base(strings.TrimSpace(unwrapped[0])))
	args := unwrapped[1:]

	if cp.blockedBins[bin] {
		return curWorkDir, fmt.Errorf("%w: binary %q is blocked by policy.yaml", ErrShellBlockedByGuardrail, bin)
	}

	// Track directory changes across segments (`cd` / `pushd`) while strictly
	// enforcing containment within rootWorkDir.
	if bin == "cd" || bin == "pushd" {
		nextWD, cdErr := resolveAndValidateCdTarget(rootWorkDir, effectiveWorkDir, bin, args)
		if cdErr != nil {
			return curWorkDir, cdErr
		}
		return nextWD, nil
	}

	// Recursively split and evaluate `eval` arguments so `eval "sudo dnf ..."` or
	// `eval docker system prune -af` can never bypass guardrails.
	if bin == "eval" {
		evalArgs := args
		if len(evalArgs) > 0 && strings.TrimSpace(evalArgs[0]) == "--" {
			evalArgs = evalArgs[1:]
		}
		if len(evalArgs) == 0 {
			if depth > 0 {
				return effectiveWorkDir, nil
			}
			return curWorkDir, fmt.Errorf("%w: eval without target command", ErrShellBlockedByGuardrail)
		}
		nextWD, evalErr := evaluateScriptSegmentsWithState(rootWorkDir, effectiveWorkDir, strings.Join(evalArgs, " "), cp, depth+1)
		if evalErr != nil {
			return curWorkDir, evalErr
		}
		return nextWD, nil
	}

	// 2. If invoking a shell with `-c`, split chained subcommands and validate every segment,
	// tracking `segWorkDir` across `cd <dir>` segments and subshell `(...)` scopes!
	if isShellInterpreter(bin) {
		for i := 0; i < len(args); i++ {
			flagTok := strings.TrimSpace(args[i])
			if (flagTok == "-c" || (strings.HasPrefix(flagTok, "-") && !strings.HasPrefix(flagTok, "--") && strings.Contains(flagTok, "c"))) && i+1 < len(args) {
				script := args[i+1]
				if _, err := evaluateScriptSegmentsWithState(rootWorkDir, effectiveWorkDir, script, cp, depth+1); err != nil {
					return curWorkDir, err
				}
			}
		}
	}

	// 3. Destructive disk, partition, LUKS, RAID, and host power binaries.
	if strings.HasPrefix(bin, "mkfs") || isBlockedSystemBinary(bin) {
		return curWorkDir, fmt.Errorf("%w: destructive host disk/boot binary %q is forbidden", ErrShellBlockedByGuardrail, bin)
	}
	// Clean Host & Control-Workstation Guardrails (enabled by default, configurable in policy.yaml):
	if cp.cleanHost {
		if isHostPackageManagerBinary(bin) {
			return curWorkDir, fmt.Errorf(
				"%w: Clean Host Rule — direct host OS package manager %q is forbidden on the developer workstation (localhost is the control workstation, NOT a target server/VM; run target OS package queries or installs inside project Vagrant VMs via `vagrant ssh <vm> -c ...` or inside containers)",
				ErrShellBlockedByGuardrail, bin,
			)
		}
		if isTargetNodeOnlyBinary(bin) {
			return curWorkDir, fmt.Errorf(
				"%w: target-node provisioning binary %q is forbidden directly on the developer workstation host; execute inside guest Vagrant VMs (`vagrant ssh <vm> -c ...`) or via `ansible-playbook` against your VM inventory",
				ErrShellBlockedByGuardrail, bin,
			)
		}
		if bin == "systemctl" || bin == "service" {
			if hasAnyTokenCI(args, "poweroff", "reboot", "halt", "kexec", "rescue", "emergency", "isolate",
				"start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "edit", "daemon-reload", "set-default") {
				return curWorkDir, fmt.Errorf(
					"%w: mutating host systemd services via %q is forbidden on the developer workstation (manage services inside guest Vagrant VMs via `vagrant ssh <vm> -c ...` or Ansible)",
					ErrShellBlockedByGuardrail, bin,
				)
			}
		}
		if bin == "sysctl" && (hasAnyTokenCI(args, "-w", "--write", "--system", "-p", "--load") || hasEqualsArg(args)) {
			return curWorkDir, fmt.Errorf(
				"%w: mutating host kernel sysctls is forbidden on the developer workstation (apply sysctls inside guest Vagrant VMs)",
				ErrShellBlockedByGuardrail,
			)
		}
	}
	if bin == "dd" {
		for _, a := range args {
			lower := strings.ToLower(strings.TrimSpace(a))
			if strings.HasPrefix(lower, "of=/dev/") {
				return curWorkDir, fmt.Errorf("%w: raw block-device write %q is forbidden", ErrShellBlockedByGuardrail, a)
			}
		}
	}

	// 4. Standing Guardrail: Docker / Podman cleanup & ephemeral container containment rules.
	if bin == "docker" || bin == "podman" {
		if err := checkContainerGuardrails(rootWorkDir, effectiveWorkDir, bin, args); err != nil {
			return curWorkDir, err
		}
	}

	// 4b. Standing Guardrail: Project-local toolchain/package boundaries (.venv, node_modules, mise).
	if err := checkPackageToolchainGuardrails(rootWorkDir, effectiveWorkDir, unwrapped[0], bin, args); err != nil {
		return curWorkDir, err
	}

	// 5. Standing Guardrail: Libvirt (`virsh`) & `vagrant` scope rules.
	if bin == "virsh" {
		if err := checkVirshGuardrails(args); err != nil {
			return curWorkDir, err
		}
	}
	if bin == "vagrant" {
		if err := checkVagrantGuardrails(rootWorkDir, effectiveWorkDir, argv, args); err != nil {
			return curWorkDir, err
		}
	}

	// 6. Standing Guardrail: Production & sensitive Kubernetes / Cloud IaC targets (policy.yaml, default ["prod", "production"]).
	if isInfraOrchestratorBinary(bin) {
		if err := checkSensitiveInfraTargetGuardrails(bin, args, cp.infraTargetRe); err != nil {
			return curWorkDir, err
		}
	}

	// 7. File removal (`rm` / `shred` / `unlink`) containment inside workDir.
	if bin == "rm" || bin == "shred" || bin == "unlink" {
		if err := checkRemoveContainment(rootWorkDir, effectiveWorkDir, args); err != nil {
			return curWorkDir, err
		}
	}

	// 8. Workspace & Home-Directory Path Containment:
	// Prevent `run_command` from bypassing `read_file` containment to traverse
	// sibling repositories in $HOME (e.g. `find /home/operator`, `cat ~/other_repo/...`,
	// `cat ../secrets/...`) or read host credentials (`~/.ssh`, `~/.config/galt`).
	if !isShellInterpreter(bin) {
		if err := checkHostPathContainment(rootWorkDir, effectiveWorkDir, bin, args); err != nil {
			return curWorkDir, err
		}
	}

	return curWorkDir, nil
}

func evaluateScriptSegmentsWithState(rootWorkDir, startWorkDir, script string, cp compiledShellPolicy, depth int) (string, error) {
	segWorkDir := startWorkDir
	var subshellStack []string
	for _, seg := range splitShellScriptSegments(script) {
		if len(seg) == 1 && seg[0] == "(" {
			subshellStack = append(subshellStack, segWorkDir)
			continue
		}
		if len(seg) == 1 && seg[0] == ")" {
			if len(subshellStack) > 0 {
				segWorkDir = subshellStack[len(subshellStack)-1]
				subshellStack = subshellStack[:len(subshellStack)-1]
			} else {
				segWorkDir = startWorkDir
			}
			continue
		}
		nextWD, err := evaluateGuardrailsWithState(rootWorkDir, segWorkDir, seg, cp, depth)
		if err != nil {
			return startWorkDir, err
		}
		segWorkDir = nextWD
	}
	return segWorkDir, nil
}

func isShellEnvAssignment(tok string) (key string, val string, ok bool) {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return "", "", false
	}
	eq := strings.IndexByte(trimmed, '=')
	if eq <= 0 {
		return "", "", false
	}
	k := trimmed[:eq]
	for i := 0; i < len(k); i++ {
		ch := k[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isNum := ch >= '0' && ch <= '9'
		if i == 0 && !isAlpha {
			return "", "", false
		}
		if !isAlpha && !isNum {
			return "", "", false
		}
	}
	return k, trimmed[eq+1:], true
}

func isShellLeadingControlKeyword(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "if", "then", "else", "elif", "while", "until", "do", "!", "{":
		return true
	default:
		return false
	}
}

func isStandaloneShellClauseKeyword(tok string) bool {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "then", "else", "do", "{", "}", "fi", "done", "esac":
		return true
	default:
		return false
	}
}

func skipExecFlags(cur []string) []string {
	for len(cur) > 0 {
		t := strings.TrimSpace(cur[0])
		if t == "--" {
			return cur[1:]
		}
		if t == "-a" && len(cur) >= 2 {
			cur = cur[2:]
			continue
		}
		if t == "-c" || t == "-l" || t == "-cl" || t == "-lc" {
			cur = cur[1:]
			continue
		}
		break
	}
	return cur
}

func validateLeadingAssignmentsAndClauses(rootWorkDir, curWorkDir string, argv []string, depth int) (pureNoCommand bool, err error) {
	cur := argv
	sawAssignment := false
	allStandaloneClauses := len(cur) > 0
	for len(cur) > 0 {
		tok := strings.TrimSpace(cur[0])
		if isShellLeadingControlKeyword(tok) || isStandaloneShellClauseKeyword(tok) {
			if !isStandaloneShellClauseKeyword(tok) {
				allStandaloneClauses = false
			}
			cur = cur[1:]
			continue
		}
		allStandaloneClauses = false
		key, val, ok := isShellEnvAssignment(tok)
		if !ok {
			break
		}
		sawAssignment = true
		if err := validateEnvAssignmentContainment(rootWorkDir, curWorkDir, key, val); err != nil {
			return false, err
		}
		cur = cur[1:]
	}
	if depth > 0 && len(cur) == 0 && (sawAssignment || allStandaloneClauses) {
		return true, nil
	}
	return false, nil
}

func validateEnvAssignmentContainment(rootWorkDir, curWorkDir, key, val string) error {
	if strings.EqualFold(key, "VAGRANT_CWD") {
		if !isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir, val) {
			return fmt.Errorf("%w: VAGRANT_CWD=%q escapes work_dir", ErrShellBlockedByGuardrail, val)
		}
		return nil
	}
	if val == "" {
		return nil
	}
	if err := checkHostPathContainment(rootWorkDir, curWorkDir, "env", []string{val}); err != nil {
		return err
	}
	if strings.Contains(val, ":") && !strings.Contains(val, "://") {
		for _, part := range strings.Split(val, ":") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$HOME") ||
				strings.HasPrefix(p, "${HOME}") || strings.HasPrefix(p, "$PWD") || strings.HasPrefix(p, "${PWD}") ||
				p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "/../") {
				if err := checkHostPathContainment(rootWorkDir, curWorkDir, "env", []string{p}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func resolveAndValidateCdTarget(rootWorkDir, curWorkDir, bin string, args []string) (string, error) {
	i := 0
	for i < len(args) {
		t := strings.TrimSpace(args[i])
		if t == "--" {
			i++
			break
		}
		if t == "-L" || t == "-P" || t == "-e" || t == "-LP" || t == "-PL" {
			i++
			continue
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			return "", fmt.Errorf("%w: unsupported `%s %s` flag", ErrShellBlockedByGuardrail, bin, t)
		}
		break
	}
	if i >= len(args) {
		// Bare `cd` jumps to $HOME, which escapes work_dir unless work_dir contains $HOME.
		home, _ := os.UserHomeDir()
		if home == "" || !isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir, home) {
			return "", fmt.Errorf("%w: bare `%s` to $HOME escapes work_dir", ErrShellBlockedByGuardrail, bin)
		}
		return canonicalizeShellWorkDir(home), nil
	}
	target := strings.TrimSpace(args[i])
	if target == "-" {
		return "", fmt.Errorf("%w: `%s -` to $OLDPWD is forbidden (use an explicit relative path inside work_dir)", ErrShellBlockedByGuardrail, bin)
	}
	resolved, ok := resolveContainedShellDir(rootWorkDir, curWorkDir, target)
	if !ok {
		return "", fmt.Errorf("%w: `%s %s` escapes work_dir", ErrShellBlockedByGuardrail, bin, target)
	}
	return resolved, nil
}

func resolveContainedShellDir(rootWorkDir, curWorkDir, candidate string) (string, bool) {
	cleanRoot := canonicalizeShellWorkDir(rootWorkDir)
	if cleanRoot == "" {
		return "", false
	}
	cleanCur := canonicalizeShellWorkDir(curWorkDir)
	if cleanCur == "" {
		cleanCur = cleanRoot
	}
	expanded, ok := expandKnownShellVars(cleanCur, candidate)
	if !ok || expanded == "" || strings.Contains(expanded, "$") || strings.HasPrefix(expanded, "~") {
		return "", false
	}
	var joined string
	if filepath.IsAbs(expanded) {
		joined = filepath.Clean(expanded)
	} else {
		joined = filepath.Clean(filepath.Join(cleanCur, expanded))
	}

	// Evaluate symlinks on target (or deepest existing ancestor when `mkdir d && cd d` creates d at runtime).
	resolved := evalExistingOrProjectedPath(joined)
	if resolved == "" {
		return "", false
	}
	if resolved != cleanRoot && !isContained(cleanRoot, resolved) {
		return "", false
	}
	return resolved, true
}

func expandKnownShellVars(curWorkDir, raw string) (string, bool) {
	c := strings.TrimSpace(raw)
	if c == "" {
		return "", false
	}
	switch {
	case c == "$PWD" || c == "${PWD}":
		return curWorkDir, true
	case strings.HasPrefix(c, "$PWD/"):
		return filepath.Join(curWorkDir, c[len("$PWD/"):]), true
	case strings.HasPrefix(c, "${PWD}/"):
		return filepath.Join(curWorkDir, c[len("${PWD}/"):]), true
	case c == "~" || strings.HasPrefix(c, "~/") || c == "$HOME" || strings.HasPrefix(c, "$HOME/") || c == "${HOME}" || strings.HasPrefix(c, "${HOME}/"):
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", false
		}
		cleanHome := canonicalizeShellWorkDir(home)
		switch {
		case c == "~" || c == "$HOME" || c == "${HOME}":
			return cleanHome, true
		case strings.HasPrefix(c, "~/"):
			return filepath.Join(cleanHome, c[2:]), true
		case strings.HasPrefix(c, "$HOME/"):
			return filepath.Join(cleanHome, c[len("$HOME/"):]), true
		case strings.HasPrefix(c, "${HOME}/"):
			return filepath.Join(cleanHome, c[len("${HOME}/"):]), true
		}
	}
	return c, true
}

func evalExistingOrProjectedPath(joined string) string {
	if _, err := os.Lstat(joined); err == nil {
		realPath, evalErr := filepath.EvalSymlinks(joined)
		if evalErr != nil {
			return ""
		}
		return realPath
	}
	cur := filepath.Dir(joined)
	for {
		if _, err := os.Lstat(cur); err == nil {
			realAnc, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return ""
			}
			suffix, relErr := filepath.Rel(cur, joined)
			if relErr != nil {
				return ""
			}
			return filepath.Clean(filepath.Join(realAnc, suffix))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(joined)
		}
		cur = parent
	}
}

func stripLeadingWrappers(argv []string) []string {
	unwrapped, _, _ := stripLeadingWrappersWithDir("", "", argv)
	return unwrapped
}

func stripLeadingWrappersWithDir(rootWorkDir, curWorkDir string, argv []string) ([]string, string, error) {
	cur := argv
	effectiveWD := curWorkDir
	for len(cur) > 0 {
		tok := strings.TrimSpace(cur[0])
		if isShellLeadingControlKeyword(tok) {
			cur = cur[1:]
			continue
		}
		if key, val, ok := isShellEnvAssignment(tok); ok {
			if rootWorkDir != "" {
				if err := validateEnvAssignmentContainment(rootWorkDir, effectiveWD, key, val); err != nil {
					return nil, effectiveWD, err
				}
			}
			cur = cur[1:]
			continue
		}
		base := strings.ToLower(filepath.Base(tok))
		switch base {
		case "exec":
			cur = skipExecFlags(cur[1:])
		case "env":
			cur = cur[1:]
			for len(cur) > 0 {
				t := strings.TrimSpace(cur[0])
				if t == "--" {
					cur = cur[1:]
					break
				}
				if (t == "-u" || t == "--unset") && len(cur) >= 2 {
					cur = cur[2:]
					continue
				}
				if (t == "-C" || t == "--chdir") && len(cur) >= 2 {
					if rootWorkDir != "" {
						nextWD, ok := resolveContainedShellDir(rootWorkDir, effectiveWD, cur[1])
						if !ok {
							return nil, effectiveWD, fmt.Errorf("%w: `env %s %s` escapes work_dir", ErrShellBlockedByGuardrail, t, cur[1])
						}
						effectiveWD = nextWD
					}
					cur = cur[2:]
					continue
				}
				if strings.HasPrefix(t, "--chdir=") {
					dirVal := strings.TrimPrefix(t, "--chdir=")
					if rootWorkDir != "" {
						nextWD, ok := resolveContainedShellDir(rootWorkDir, effectiveWD, dirVal)
						if !ok {
							return nil, effectiveWD, fmt.Errorf("%w: `env %s` escapes work_dir", ErrShellBlockedByGuardrail, t)
						}
						effectiveWD = nextWD
					}
					cur = cur[1:]
					continue
				}
				if key, val, ok := isShellEnvAssignment(t); ok {
					if rootWorkDir != "" {
						if err := validateEnvAssignmentContainment(rootWorkDir, effectiveWD, key, val); err != nil {
							return nil, effectiveWD, err
						}
					}
					cur = cur[1:]
					continue
				}
				if strings.HasPrefix(t, "-") {
					cur = cur[1:]
					continue
				}
				break
			}
		case "nohup", "time", "command":
			cur = cur[1:]
			for len(cur) > 0 && strings.HasPrefix(strings.TrimSpace(cur[0]), "-") {
				if strings.TrimSpace(cur[0]) == "--" {
					cur = cur[1:]
					break
				}
				cur = cur[1:]
			}
		case "sudo":
			cur = cur[1:]
			for len(cur) > 0 && strings.HasPrefix(cur[0], "-") {
				if cur[0] == "-u" || cur[0] == "-g" || cur[0] == "-C" {
					if len(cur) >= 2 {
						cur = cur[2:]
						continue
					}
				}
				if cur[0] == "--" {
					cur = cur[1:]
					break
				}
				cur = cur[1:]
			}
		case "timeout", "nice":
			if len(cur) >= 3 {
				cur = cur[2:]
			} else {
				return cur, effectiveWD, nil
			}
		case "mise":
			idx := -1
			hasExec := false
			for i := 1; i < len(cur); i++ {
				t := strings.TrimSpace(cur[i])
				lowerT := strings.ToLower(t)
				if (lowerT == "-c" || lowerT == "--cd") && i+1 < len(cur) {
					if rootWorkDir != "" {
						nextWD, ok := resolveContainedShellDir(rootWorkDir, effectiveWD, cur[i+1])
						if !ok {
							return nil, effectiveWD, fmt.Errorf("%w: `mise %s %s` escapes work_dir", ErrShellBlockedByGuardrail, t, cur[i+1])
						}
						effectiveWD = nextWD
					}
					i++
					continue
				}
				if lowerT == "exec" || lowerT == "x" {
					hasExec = true
				}
				if t == "--" && hasExec && i+1 < len(cur) {
					idx = i + 1
					break
				}
			}
			if idx > 0 {
				cur = cur[idx:]
				continue
			}
			return cur, effectiveWD, nil
		default:
			return cur, effectiveWD, nil
		}
	}
	return cur, effectiveWD, nil
}

func isShellInterpreter(bin string) bool {
	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	default:
		return false
	}
}

func isBlockedSystemBinary(bin string) bool {
	switch bin {
	case "mke2fs", "wipefs", "fdisk", "sfdisk", "cfdisk", "parted", "gdisk", "sgdisk",
		"cryptsetup", "mdadm", "lvremove", "vgremove", "pvremove",
		"shutdown", "reboot", "poweroff", "halt", "telinit", "kexec":
		return true
	default:
		return false
	}
}

func isHostPackageManagerBinary(bin string) bool {
	switch bin {
	case "dnf", "dnf5", "yum", "rpm", "rpm-ostree", "ostree",
		"apt", "apt-get", "apt-cache", "dpkg",
		"pacman", "yay", "paru",
		"zypper", "apk", "snap", "flatpak":
		return true
	default:
		return false
	}
}

func isTargetNodeOnlyBinary(bin string) bool {
	switch bin {
	case "kubeadm", "kubelet", "swapoff", "swapon", "modprobe", "rmmod", "insmod", "depmod":
		return true
	default:
		return false
	}
}

func hasEqualsArg(args []string) bool {
	for _, a := range args {
		t := strings.TrimSpace(a)
		if !strings.HasPrefix(t, "-") && strings.Contains(t, "=") {
			return true
		}
	}
	return false
}

func extractOperatorFeedbackFromErr(err error) string {
	const marker = "— OPERATOR FEEDBACK (do NOT retry this host command; follow this instruction instead): "
	msg := err.Error()
	if idx := strings.Index(msg, marker); idx >= 0 {
		return strings.TrimSpace(msg[idx+len(marker):])
	}
	return ""
}

func checkContainerGuardrails(rootWorkDir string, curWorkDir string, bin string, args []string) error {
	nonFlags := nonFlagTokensLower(args)
	if len(nonFlags) >= 2 && nonFlags[0] == "system" && nonFlags[1] == "prune" {
		return fmt.Errorf("%w: `%s system prune` is strictly forbidden (wipes stopped Compose stacks)", ErrShellBlockedByGuardrail, bin)
	}
	if len(nonFlags) >= 2 && nonFlags[0] == "volume" && (nonFlags[1] == "prune" || nonFlags[1] == "rm") {
		return fmt.Errorf("%w: `%s volume %s` is forbidden to protect persistent Compose volumes", ErrShellBlockedByGuardrail, bin, nonFlags[1])
	}
	if len(nonFlags) >= 2 && nonFlags[0] == "container" && nonFlags[1] == "prune" {
		return fmt.Errorf("%w: `%s container prune` is forbidden (wipes stopped containers)", ErrShellBlockedByGuardrail, bin)
	}
	if len(nonFlags) >= 2 && nonFlags[0] == "image" && nonFlags[1] == "prune" {
		for _, a := range args {
			if a == "--all" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "a")) {
				return fmt.Errorf("%w: `%s image prune -a` is forbidden (use surgical dangling-only prune)", ErrShellBlockedByGuardrail, bin)
			}
		}
	}
	if len(nonFlags) >= 2 && nonFlags[0] == "compose" && nonFlags[1] == "down" {
		for _, a := range args {
			if a == "--volumes" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "v")) {
				return fmt.Errorf("%w: `%s compose down --volumes` is forbidden", ErrShellBlockedByGuardrail, bin)
			}
		}
	}
	if len(nonFlags) >= 1 && (nonFlags[0] == "run" || nonFlags[0] == "create") {
		if err := checkEphemeralContainerRunFlags(rootWorkDir, curWorkDir, bin, args); err != nil {
			return err
		}
	}
	return nil
}

func detectHostPrivilegeEscalationWrapper(argv []string) string {
	cur := argv
	for len(cur) > 0 {
		tok := strings.TrimSpace(cur[0])
		if isShellLeadingControlKeyword(tok) {
			cur = cur[1:]
			continue
		}
		if _, _, ok := isShellEnvAssignment(tok); ok {
			cur = cur[1:]
			continue
		}
		base := strings.ToLower(filepath.Base(tok))
		switch base {
		case "sudo", "su", "pkexec", "doas", "run0":
			return base
		case "exec":
			cur = skipExecFlags(cur[1:])
		case "eval":
			cur = cur[1:]
			if len(cur) > 0 && strings.TrimSpace(cur[0]) == "--" {
				cur = cur[1:]
			}
		case "env":
			cur = cur[1:]
			for len(cur) > 0 {
				t := strings.TrimSpace(cur[0])
				if t == "--" {
					cur = cur[1:]
					break
				}
				if (t == "-u" || t == "--unset" || t == "-C" || t == "--chdir") && len(cur) >= 2 {
					cur = cur[2:]
					continue
				}
				if _, _, ok := isShellEnvAssignment(t); ok || strings.HasPrefix(t, "-") {
					cur = cur[1:]
					continue
				}
				break
			}
		case "nohup", "time", "command":
			cur = cur[1:]
			for len(cur) > 0 && strings.HasPrefix(strings.TrimSpace(cur[0]), "-") {
				if strings.TrimSpace(cur[0]) == "--" {
					cur = cur[1:]
					break
				}
				cur = cur[1:]
			}
		case "timeout", "nice":
			if len(cur) >= 3 {
				cur = cur[2:]
			} else {
				return ""
			}
		case "mise":
			idx := -1
			hasExec := false
			for i := 1; i < len(cur); i++ {
				lowerT := strings.ToLower(strings.TrimSpace(cur[i]))
				if (lowerT == "-c" || lowerT == "--cd") && i+1 < len(cur) {
					i++
					continue
				}
				if lowerT == "exec" || lowerT == "x" {
					hasExec = true
				}
				if strings.TrimSpace(cur[i]) == "--" && hasExec && i+1 < len(cur) {
					idx = i + 1
					break
				}
			}
			if idx > 0 {
				cur = cur[idx:]
				continue
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}

// checkEphemeralContainerRunFlags allows temporary tool containers (`docker run --rm -v "$PWD:/work" ...`)
// while blocking root-equivalent host escapes (`--privileged`, host namespaces, `--cap-add`, `--device`,
// `docker.sock`, bind mounts outside work_dir / /tmp, and detached background daemons `-d`).
func checkEphemeralContainerRunFlags(rootWorkDir string, curWorkDir string, bin string, args []string) error {
	// Advance past leading global options (e.g. `--context foo`) to the `run` / `create` subcommand.
	runIdx := -1
	for i, a := range args {
		t := strings.ToLower(strings.TrimSpace(a))
		if t == "run" || t == "create" {
			runIdx = i
			break
		}
	}
	if runIdx < 0 {
		return nil
	}

	takesValue := func(flagName string) bool {
		switch flagName {
		case "-v", "--volume", "--mount", "-w", "--workdir", "-e", "--env", "--env-file",
			"-u", "--user", "-p", "--publish", "--name", "--network", "--net", "--entrypoint",
			"--platform", "--cpus", "-m", "--memory", "-l", "--label", "--add-host", "--dns",
			"--cap-add", "--cap-drop", "--security-opt", "--device", "--pid", "--ipc", "--uts",
			"--userns", "--cgroupns", "--gpus", "--runtime", "--restart", "--volumes-from":
			return true
		default:
			return false
		}
	}

	opts := args[runIdx+1:]
	for i := 0; i < len(opts); i++ {
		tok := strings.TrimSpace(opts[i])
		if tok == "" {
			continue
		}
		if tok == "--" || !strings.HasPrefix(tok, "-") {
			// Reached positional container IMAGE token; remaining tokens run inside the container.
			break
		}

		lower := strings.ToLower(tok)
		flagKey := lower
		flagVal := ""
		hasInlineVal := false
		if eq := strings.IndexByte(tok, '='); eq > 0 {
			flagKey = strings.ToLower(tok[:eq])
			flagVal = tok[eq+1:]
			hasInlineVal = true
		} else if takesValue(flagKey) && i+1 < len(opts) {
			flagVal = opts[i+1]
			i++
		}

		switch {
		case flagKey == "--privileged":
			return fmt.Errorf("%w: `%s run --privileged` is forbidden on the workstation", ErrShellBlockedByGuardrail, bin)
		case flagKey == "-d" || flagKey == "--detach" || (strings.HasPrefix(flagKey, "-") && !strings.HasPrefix(flagKey, "--") && strings.Contains(flagKey[1:], "d") && !takesValue(flagKey)):
			if !hasInlineVal || strings.ToLower(flagVal) != "false" {
				return fmt.Errorf("%w: detached `%s run -d` is forbidden (ephemeral tool containers must run in the foreground with --rm)", ErrShellBlockedByGuardrail, bin)
			}
		case flagKey == "--cap-add":
			return fmt.Errorf("%w: `%s run --cap-add` is forbidden on the workstation", ErrShellBlockedByGuardrail, bin)
		case flagKey == "--device":
			return fmt.Errorf("%w: `%s run --device` host device passthrough is forbidden", ErrShellBlockedByGuardrail, bin)
		case flagKey == "--volumes-from":
			return fmt.Errorf("%w: `%s run --volumes-from` is forbidden", ErrShellBlockedByGuardrail, bin)
		case (flagKey == "--pid" || flagKey == "--ipc" || flagKey == "--uts" || flagKey == "--network" || flagKey == "--net" || flagKey == "--userns" || flagKey == "--cgroupns") && strings.EqualFold(strings.TrimSpace(flagVal), "host"):
			return fmt.Errorf("%w: `%s run %s=host` namespace sharing is forbidden", ErrShellBlockedByGuardrail, bin, flagKey)
		case flagKey == "--security-opt" && strings.Contains(strings.ToLower(flagVal), "unconfined"):
			return fmt.Errorf("%w: `%s run --security-opt %s` is forbidden", ErrShellBlockedByGuardrail, bin, flagVal)
		case flagKey == "-v" || flagKey == "--volume":
			if err := validateContainerVolumeSpec(rootWorkDir, curWorkDir, bin, flagVal); err != nil {
				return err
			}
		case flagKey == "--mount":
			if err := validateContainerMountSpec(rootWorkDir, curWorkDir, bin, flagVal); err != nil {
				return err
			}
		}
	}
	return nil
}

var namedDockerVolumeRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

func validateContainerVolumeSpec(rootWorkDir, curWorkDir string, bin string, spec string) error {
	trimmed := strings.TrimSpace(spec)
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "docker.sock") || strings.Contains(lower, "podman.sock") {
		return fmt.Errorf("%w: mounting container runtime socket in `%s run` is forbidden", ErrShellBlockedByGuardrail, bin)
	}
	colon := strings.IndexByte(trimmed, ':')
	if colon < 0 {
		// Anonymous container volume (e.g. `-v /cache`) has no host source path.
		return nil
	}
	hostSrc := strings.TrimSpace(trimmed[:colon])
	if hostSrc == "" {
		return fmt.Errorf("%w: invalid empty volume source %q", ErrShellBlockedByGuardrail, spec)
	}
	// Named Docker/Podman volume (no slashes, doesn't start with '.' or '~' or '$')
	if namedDockerVolumeRegex.MatchString(hostSrc) {
		return nil
	}
	return validateContainerHostBindSource(rootWorkDir, curWorkDir, bin, hostSrc)
}

func validateContainerMountSpec(rootWorkDir, curWorkDir string, bin string, spec string) error {
	lower := strings.ToLower(spec)
	if strings.Contains(lower, "docker.sock") || strings.Contains(lower, "podman.sock") {
		return fmt.Errorf("%w: mounting container runtime socket in `%s run` is forbidden", ErrShellBlockedByGuardrail, bin)
	}
	mountType := "bind"
	hostSrc := ""
	for _, part := range strings.Split(spec, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "type":
			mountType = strings.ToLower(strings.TrimSpace(v))
		case "source", "src":
			hostSrc = strings.TrimSpace(v)
		}
	}
	if mountType == "tmpfs" || hostSrc == "" {
		return nil
	}
	if mountType == "volume" && namedDockerVolumeRegex.MatchString(hostSrc) {
		return nil
	}
	return validateContainerHostBindSource(rootWorkDir, curWorkDir, bin, hostSrc)
}

func validateContainerHostBindSource(rootWorkDir, curWorkDir string, bin string, hostSrc string) error {
	if strings.HasPrefix(hostSrc, "~") || strings.Contains(hostSrc, "$") {
		return fmt.Errorf("%w: `%s run` bind mount %q must use an explicit path inside work_dir", ErrShellBlockedByGuardrail, bin, hostSrc)
	}
	if isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir, hostSrc) {
		return nil
	}
	return fmt.Errorf("%w: `%s run` bind mount source %q escapes work_dir (only work_dir paths or named volumes may be mounted)", ErrShellBlockedByGuardrail, bin, hostSrc)
}

// checkPackageToolchainGuardrails enforces project-local containment for Python
// (.venv), Node (local node_modules), Rust, and mise toolchains so global user/host
// state is never polluted under the Clean Host Rule.
func checkPackageToolchainGuardrails(rootWorkDir, curWorkDir string, rawExe string, bin string, args []string) error {
	switch bin {
	case "mise":
		for i, a := range args {
			t := strings.TrimSpace(a)
			lower := strings.ToLower(t)
			if lower == "-g" || lower == "--global" || strings.HasPrefix(lower, "--global=") {
				return fmt.Errorf("%w: `mise %s` global mutation is forbidden (scope mise tools strictly to work_dir)", ErrShellBlockedByGuardrail, t)
			}
			if (lower == "--cd" || lower == "-c") && i+1 < len(args) {
				if !isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir, args[i+1]) {
					return fmt.Errorf("%w: `mise %s %s` escapes work_dir", ErrShellBlockedByGuardrail, t, args[i+1])
				}
			}
		}
		nonFlags := nonFlagTokensLower(args)
		if len(nonFlags) >= 1 && (nonFlags[0] == "self-update" || nonFlags[0] == "implode" || (nonFlags[0] == "settings" && len(nonFlags) >= 2 && nonFlags[1] == "set")) {
			return fmt.Errorf("%w: global `mise %s` is forbidden", ErrShellBlockedByGuardrail, nonFlags[0])
		}

	case "pip", "pip3":
		if hasAnyTokenCI(args, "--user", "--break-system-packages") {
			return fmt.Errorf("%w: Clean Host Rule — `pip --user` / `--break-system-packages` is forbidden (use a project-local `.venv` inside work_dir)", ErrShellBlockedByGuardrail)
		}
		if hasAnyTokenCI(args, "install", "uninstall") && !hasLocalVenvPip(rootWorkDir, curWorkDir, rawExe, bin) {
			return fmt.Errorf("%w: Clean Host Rule — create a project virtualenv first (`python3 -m venv .venv`) before running `%s install`", ErrShellBlockedByGuardrail, bin)
		}

	case "python", "python3":
		for i := 0; i+1 < len(args); i++ {
			if strings.TrimSpace(args[i]) == "-m" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(args[i+1])), "pip") {
				tail := args[i+2:]
				if hasAnyTokenCI(tail, "--user", "--break-system-packages") {
					return fmt.Errorf("%w: Clean Host Rule — `python -m pip --user` / `--break-system-packages` is forbidden", ErrShellBlockedByGuardrail)
				}
				if hasAnyTokenCI(tail, "install", "uninstall") && !hasLocalVenvPip(rootWorkDir, curWorkDir, rawExe, "pip") {
					return fmt.Errorf("%w: Clean Host Rule — create `.venv` (`python3 -m venv .venv`) and use `.venv/bin/python -m pip install`", ErrShellBlockedByGuardrail)
				}
			}
			if strings.TrimSpace(args[i]) == "-m" && strings.EqualFold(strings.TrimSpace(args[i+1]), "venv") && i+2 < len(args) {
				venvDir := strings.TrimSpace(args[i+2])
				if !strings.HasPrefix(venvDir, "-") && !isPathWithinRootWorkDirOrTmp(rootWorkDir, curWorkDir, venvDir, false) {
					return fmt.Errorf("%w: virtualenv target %q escapes work_dir", ErrShellBlockedByGuardrail, venvDir)
				}
			}
		}

	case "uv":
		nonFlags := nonFlagTokensLower(args)
		if len(nonFlags) >= 2 && nonFlags[0] == "tool" && (nonFlags[1] == "install" || nonFlags[1] == "uninstall" || nonFlags[1] == "upgrade") {
			return fmt.Errorf("%w: Clean Host Rule — global `uv tool %s` is forbidden (use `uv venv` / `uv pip` / `uv run` inside work_dir)", ErrShellBlockedByGuardrail, nonFlags[1])
		}
		if hasAnyTokenCI(args, "--system") {
			return fmt.Errorf("%w: Clean Host Rule — `uv --system` is forbidden (target project `.venv`)", ErrShellBlockedByGuardrail)
		}

	case "npm", "pnpm", "yarn", "bun":
		for _, a := range args {
			t := strings.ToLower(strings.TrimSpace(a))
			if t == "-g" || t == "--global" || t == "--location=global" {
				return fmt.Errorf("%w: Clean Host Rule — global `%s %s` is forbidden (install into project-local node_modules)", ErrShellBlockedByGuardrail, bin, a)
			}
		}

	case "cargo":
		nonFlags := nonFlagTokensLower(args)
		if len(nonFlags) >= 1 && (nonFlags[0] == "install" || nonFlags[0] == "uninstall") {
			return fmt.Errorf("%w: Clean Host Rule — global `cargo %s` into ~/.cargo/bin is forbidden (use project `cargo build` / `cargo run`)", ErrShellBlockedByGuardrail, nonFlags[0])
		}
	}
	return nil
}

func isSameOrWithinWorkDir(workDir string, candidate string) bool {
	return isSameOrWithinRootWorkDir(workDir, workDir, candidate)
}

func isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir string, candidate string) bool {
	resolved, ok := resolveContainedShellDir(rootWorkDir, curWorkDir, candidate)
	return ok && resolved != ""
}

func hasLocalVenvPip(rootWorkDir, curWorkDir string, rawExe string, pipBin string) bool {
	trimmedExe := strings.TrimSpace(rawExe)
	if strings.Contains(trimmedExe, "/") && isPathWithinRootWorkDirOrTmp(rootWorkDir, curWorkDir, trimmedExe, false) {
		return true
	}
	for _, wd := range []string{curWorkDir, rootWorkDir} {
		if wd == "" {
			continue
		}
		venvPip := filepath.Join(wd, ".venv", "bin", pipBin)
		if fi, err := os.Stat(venvPip); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

func checkVirshGuardrails(args []string) error {
	// Parse past virsh global flags (especially `-c qemu:///system` / `--connect qemu:///system`)
	// so the connection URI is never misclassified as a mutating virsh subcommand!
	sub := ""
	for i := 0; i < len(args); i++ {
		tok := strings.TrimSpace(args[i])
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)
		if lower == "--" {
			if i+1 < len(args) {
				sub = strings.ToLower(strings.TrimSpace(args[i+1]))
			}
			break
		}
		if strings.HasPrefix(lower, "-") {
			// Global virsh flags that consume a separate following argument token.
			if (lower == "-c" || lower == "--connect" || lower == "-d" || lower == "--debug" ||
				lower == "-l" || lower == "--log" || lower == "-e" || lower == "--escape") && i+1 < len(args) {
				i++
			}
			continue
		}
		sub = lower
		break
	}
	if sub == "" {
		return nil
	}
	switch sub {
	case "list", "dominfo", "domstate", "domifaddr", "domid", "domuuid", "domname",
		"uri", "version", "nodeinfo", "net-list", "net-info", "net-dhcp-leases", "pool-list", "help":
		return nil
	default:
		return fmt.Errorf("%w: mutating `virsh %s` is forbidden (use project-scoped mise/vagrant tasks inside work_dir)", ErrShellBlockedByGuardrail, sub)
	}
}

func checkVagrantGuardrails(rootWorkDir, curWorkDir string, rawArgv []string, args []string) error {
	for _, tok := range rawArgv {
		if strings.HasPrefix(strings.ToUpper(tok), "VAGRANT_CWD=") {
			val := tok[len("VAGRANT_CWD="):]
			if !isSameOrWithinRootWorkDir(rootWorkDir, curWorkDir, val) {
				return fmt.Errorf("%w: VAGRANT_CWD=%q escapes work_dir", ErrShellBlockedByGuardrail, val)
			}
		}
	}
	nonFlags := nonFlagTokensLower(args)
	if len(nonFlags) >= 1 && nonFlags[0] == "global-status" && hasAnyTokenCI(args, "--prune") {
		return fmt.Errorf("%w: `vagrant global-status --prune` is forbidden", ErrShellBlockedByGuardrail)
	}
	if len(nonFlags) >= 2 && nonFlags[0] == "box" && (nonFlags[1] == "remove" || nonFlags[1] == "prune") {
		return fmt.Errorf("%w: `vagrant box %s` is forbidden", ErrShellBlockedByGuardrail, nonFlags[1])
	}
	// Reject explicit 7-hex global VM IDs passed to `vagrant destroy <global-id>`.
	if len(nonFlags) >= 2 && (nonFlags[0] == "destroy" || nonFlags[0] == "halt") {
		hex7 := regexp.MustCompile(`^[0-9a-f]{7}$`)
		for _, target := range nonFlags[1:] {
			if hex7.MatchString(target) {
				return fmt.Errorf("%w: `vagrant %s %s` by global VM ID is forbidden (must scope to local Vagrantfile VM names)", ErrShellBlockedByGuardrail, nonFlags[0], target)
			}
		}
	}
	return nil
}

func isInfraOrchestratorBinary(bin string) bool {
	switch bin {
	case "kubectl", "oc", "helm", "tk", "tofu", "terraform", "terragrunt":
		return true
	default:
		return false
	}
}

func checkSensitiveInfraTargetGuardrails(bin string, args []string, targetRe *regexp.Regexp) error {
	if targetRe == nil {
		return nil
	}
	joined := strings.Join(args, " ")
	if !targetRe.MatchString(joined) {
		return nil
	}
	mutating := []string{
		"apply", "delete", "destroy", "create", "patch", "replace", "edit",
		"scale", "autoscale", "rollout", "drain", "cordon", "uncordon", "taint",
		"install", "upgrade", "uninstall", "rollback", "import", "force-unlock", "rm",
	}
	for _, tok := range nonFlagTokensLower(args) {
		for _, m := range mutating {
			if tok == m {
				return fmt.Errorf("%w: mutating `%s %s` against protected target (%q in policy.yaml) is forbidden", ErrShellBlockedByGuardrail, bin, tok, strings.TrimSpace(targetRe.FindString(joined)))
			}
		}
	}
	return nil
}

func checkRemoveContainment(rootWorkDir, curWorkDir string, args []string) error {
	afterDoubleDash := false
	for _, raw := range args {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		if tok == "--" {
			afterDoubleDash = true
			continue
		}
		if !afterDoubleDash && strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "/" || tok == "/*" || tok == "~" || strings.HasPrefix(tok, "~/") || strings.HasPrefix(tok, "$HOME") || strings.HasPrefix(tok, "${HOME}") {
			return fmt.Errorf("%w: refusing destructive removal of %q", ErrShellBlockedByGuardrail, tok)
		}
		// Removal must stay strictly inside rootWorkDir (never removing rootWorkDir itself, escaping via `..`, or touching host `/tmp` sockets).
		if !isPathWithinRootWorkDirOrTmp(rootWorkDir, curWorkDir, tok, false) {
			return fmt.Errorf("%w: removal target %q escapes work_dir", ErrShellBlockedByGuardrail, tok)
		}
	}
	return nil
}

func isPathWithinWorkDirOrTmp(workDir string, candidate string, allowTmp bool) bool {
	return isPathWithinRootWorkDirOrTmp(workDir, workDir, candidate, allowTmp)
}

func isPathWithinRootWorkDirOrTmp(rootWorkDir, curWorkDir string, candidate string, allowTmp bool) bool {
	cleanRoot := canonicalizeShellWorkDir(rootWorkDir)
	if cleanRoot == "" || strings.TrimSpace(candidate) == "" {
		return false
	}
	cleanCur := canonicalizeShellWorkDir(curWorkDir)
	if cleanCur == "" {
		cleanCur = cleanRoot
	}
	expanded, ok := expandKnownShellVars(cleanCur, candidate)
	if !ok || expanded == "" || strings.HasPrefix(expanded, "~") || strings.Contains(expanded, "$") {
		return false
	}

	var abs string
	if filepath.IsAbs(expanded) {
		abs = filepath.Clean(expanded)
	} else {
		abs = filepath.Clean(filepath.Join(cleanCur, expanded))
	}
	resolved := evalExistingOrProjectedPath(abs)
	if resolved == "" {
		return false
	}

	if resolved != cleanRoot && isContained(cleanRoot, resolved) {
		return true
	}
	if allowTmp && isContained("/tmp", resolved) {
		return true
	}
	return false
}

func stripLeadingRedirOperator(raw string) string {
	s := raw
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	rest := s[i:]
	switch {
	case strings.HasPrefix(rest, "&>>"):
		rest = rest[3:]
	case strings.HasPrefix(rest, "&>"), strings.HasPrefix(rest, ">>"), strings.HasPrefix(rest, "<<"),
		strings.HasPrefix(rest, ">&"), strings.HasPrefix(rest, "<&"), strings.HasPrefix(rest, "<>"):
		if strings.HasPrefix(rest, ">&") || strings.HasPrefix(rest, "<&") {
			fdTarget := strings.TrimSpace(rest[2:])
			if fdTarget == "-" || isDigitsOnly(fdTarget) {
				return ""
			}
		}
		rest = rest[2:]
	case strings.HasPrefix(rest, ">"), strings.HasPrefix(rest, "<"):
		rest = rest[1:]
	default:
		return raw
	}
	return strings.TrimSpace(rest)
}

func isDirectFileDumpBinary(bin string) bool {
	switch strings.ToLower(strings.TrimSpace(bin)) {
	case "cat", "tac", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "base64", "strings", "bat":
		return true
	default:
		return false
	}
}

func isTextScanBinary(bin string) bool {
	switch strings.ToLower(strings.TrimSpace(bin)) {
	case "grep", "egrep", "fgrep", "rg", "sed", "awk", "gawk", "mawk":
		return true
	default:
		return false
	}
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func checkHostPathContainment(rootWorkDir, curWorkDir string, bin string, args []string) error {
	cleanRoot := canonicalizeShellWorkDir(rootWorkDir)
	cleanCur := canonicalizeShellWorkDir(curWorkDir)
	if cleanCur == "" {
		cleanCur = cleanRoot
	}
	homeDir, _ := os.UserHomeDir()
	cleanHome := ""
	if strings.TrimSpace(homeDir) != "" {
		cleanHome = canonicalizeShellWorkDir(homeDir)
	}

	// For `vagrant ssh <vm> -c "<guest-cmd>"`, stop checking host paths once `-c` / `--command`
	// or `--` is reached because the remote command runs inside the guest VM (e.g. `~/.kube`).
	limit := len(args)
	if bin == "vagrant" {
		nonFlags := nonFlagTokensLower(args)
		if len(nonFlags) >= 1 && nonFlags[0] == "ssh" {
			for i, a := range args {
				t := strings.TrimSpace(a)
				if t == "-c" || t == "--command" || t == "--" {
					limit = i
					break
				}
			}
		}
	}

	for i := 0; i < limit; i++ {
		raw := strings.TrimSpace(args[i])
		if raw == "" {
			continue
		}
		candidate := raw
		if strings.HasPrefix(raw, "-") {
			if eq := strings.IndexByte(raw, '='); eq > 0 {
				candidate = strings.TrimSpace(raw[eq+1:])
			} else {
				continue
			}
		} else {
			candidate = stripLeadingRedirOperator(raw)
		}
		if candidate == "" || strings.Contains(candidate, "://") {
			continue
		}

		// Expand $PWD / ${PWD} against cleanCur (current segment working dir) before checking containment against cleanRoot.
		if candidate == "$PWD" || candidate == "${PWD}" {
			candidate = cleanCur
		} else if strings.HasPrefix(candidate, "$PWD/") {
			candidate = filepath.Join(cleanCur, candidate[len("$PWD/"):])
		} else if strings.HasPrefix(candidate, "${PWD}/") {
			candidate = filepath.Join(cleanCur, candidate[len("${PWD}/"):])
		}

		lowerCand := strings.ToLower(candidate)
		if lowerCand == "/etc/shadow" || lowerCand == "/etc/gshadow" || strings.HasPrefix(lowerCand, "/etc/sudoers") {
			return fmt.Errorf("%w: access to sensitive host system file %q is forbidden", ErrShellBlockedByGuardrail, candidate)
		}

		// Block direct shell text/byte dumping of sensitive credential files (.env, private keys, kubeconfig)
		// so `run_command` cannot bypass `read_file` credential protection while still permitting CLI flags
		// like `kubectl --kubeconfig ./kubeconfig get nodes`.
		if pruner.IsSensitiveCredentialPath(candidate) {
			if isDirectFileDumpBinary(bin) {
				return fmt.Errorf("%w: direct shell dump of sensitive credential file %q via %q is blocked by security policy (use tool flags like `kubectl --kubeconfig ./kubeconfig config view -o jsonpath=...` instead of dumping raw credentials)", ErrShellBlockedByGuardrail, raw, bin)
			}
			baseCand := strings.ToLower(filepath.Base(candidate))
			if isTextScanBinary(bin) && !strings.Contains(baseCand, "kubeconfig") {
				return fmt.Errorf("%w: scanning sensitive credential file %q via %q is blocked by security policy", ErrShellBlockedByGuardrail, raw, bin)
			}
		}

		// 1. Tilde / $HOME expansion targeting the operator's home directory outside rootWorkDir.
		if candidate == "~" || strings.HasPrefix(candidate, "~/") ||
			candidate == "$HOME" || strings.HasPrefix(candidate, "$HOME/") ||
			candidate == "${HOME}" || strings.HasPrefix(candidate, "${HOME}/") {
			if cleanHome == "" {
				return fmt.Errorf("%w: home-directory path %q escapes work_dir", ErrShellBlockedByGuardrail, candidate)
			}
			relFromHome := ""
			switch {
			case strings.HasPrefix(candidate, "~/"):
				relFromHome = candidate[2:]
			case strings.HasPrefix(candidate, "$HOME/"):
				relFromHome = candidate[len("$HOME/"):]
			case strings.HasPrefix(candidate, "${HOME}/"):
				relFromHome = candidate[len("${HOME}/"):]
			}
			resolved := cleanHome
			if relFromHome != "" {
				resolved = evalExistingOrProjectedPath(filepath.Clean(filepath.Join(cleanHome, relFromHome)))
			}
			if resolved == "" || (resolved != cleanRoot && !isContained(cleanRoot, resolved)) {
				return fmt.Errorf("%w: host home-directory path %q escapes work_dir (stay strictly inside %s)", ErrShellBlockedByGuardrail, raw, cleanRoot)
			}
			continue
		}

		// 2. Explicit `/home/...` (or cleanHome) path outside rootWorkDir.
		if filepath.IsAbs(candidate) {
			cleanAbs := evalExistingOrProjectedPath(filepath.Clean(candidate))
			if cleanAbs == "" {
				cleanAbs = filepath.Clean(candidate)
			}
			underHome := (cleanHome != "" && (cleanAbs == cleanHome || isContained(cleanHome, cleanAbs))) ||
				cleanAbs == "/home" || isContained("/home", cleanAbs) || cleanAbs == "/root" || isContained("/root", cleanAbs)
			if underHome && cleanAbs != cleanRoot && !isContained(cleanRoot, cleanAbs) {
				return fmt.Errorf("%w: host path %q escapes work_dir (do not read or traverse other directories in /home; stay inside %s)", ErrShellBlockedByGuardrail, raw, cleanRoot)
			}
			continue
		}

		// 3. Relative traversal (`..` / `../...`) resolved against curWorkDir and checked against rootWorkDir.
		if candidate == ".." || strings.HasPrefix(candidate, "../") || strings.Contains(candidate, "/../") || strings.HasSuffix(candidate, "/..") {
			resolved := evalExistingOrProjectedPath(filepath.Clean(filepath.Join(cleanCur, candidate)))
			if resolved == "" || (resolved != cleanRoot && !isContained(cleanRoot, resolved)) {
				return fmt.Errorf("%w: relative path %q escapes work_dir", ErrShellBlockedByGuardrail, raw)
			}
		}
	}
	return nil
}

func splitShellScriptSegments(script string) [][]string {
	var segments [][]string
	var curTok strings.Builder
	var curSeg []string
	var quote byte
	escaped := false
	prevUnescapedRedir := false
	prevUnescapedAmp := false

	flushTok := func() {
		if curTok.Len() > 0 {
			curSeg = append(curSeg, curTok.String())
			curTok.Reset()
		}
	}
	flushSeg := func() {
		flushTok()
		if len(curSeg) > 0 {
			segments = append(segments, curSeg)
			curSeg = nil
		}
	}

	for i := 0; i < len(script); i++ {
		ch := script[i]
		if escaped {
			curTok.WriteByte(ch)
			escaped = false
			prevUnescapedRedir = false
			prevUnescapedAmp = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			prevUnescapedRedir = false
			prevUnescapedAmp = false
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				curTok.WriteByte(ch)
			}
			prevUnescapedRedir = false
			prevUnescapedAmp = false
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			prevUnescapedRedir = false
			prevUnescapedAmp = false
		case ' ', '\t':
			flushTok()
			prevUnescapedRedir = false
			prevUnescapedAmp = false
		case '>', '<':
			curTok.WriteByte(ch)
			prevUnescapedRedir = true
			prevUnescapedAmp = false
		case '&':
			// Keep fd redirections (`2>&1`, `1>&2`, `>&2`, `0<&1`, `&>file`, `&>>file`) intact as part of the current command segment.
			isRedirAfter := prevUnescapedRedir
			isRedirBefore := !prevUnescapedAmp && i+1 < len(script) && script[i+1] == '>'
			if isRedirAfter || isRedirBefore {
				curTok.WriteByte(ch)
				prevUnescapedRedir = false
				prevUnescapedAmp = false
			} else {
				flushSeg()
				prevUnescapedRedir = false
				prevUnescapedAmp = true
			}
		case '(', ')':
			flushSeg()
			segments = append(segments, []string{string(ch)})
			prevUnescapedRedir = false
			prevUnescapedAmp = false
		case ';', '\n', '|', '`':
			flushSeg()
			prevUnescapedRedir = false
			prevUnescapedAmp = false
		default:
			curTok.WriteByte(ch)
			prevUnescapedRedir = false
			prevUnescapedAmp = false
		}
	}
	flushSeg()
	return segments
}

func nonFlagTokensLower(args []string) []string {
	var out []string
	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "" || strings.HasPrefix(t, "-") {
			continue
		}
		out = append(out, strings.ToLower(t))
	}
	return out
}

func hasAnyTokenCI(args []string, targets ...string) bool {
	for _, a := range args {
		lower := strings.ToLower(strings.TrimSpace(a))
		for _, t := range targets {
			if lower == t {
				return true
			}
		}
	}
	return false
}

func formatCommandPreview(argv []string, maxBytes int) string {
	joined := strings.Join(argv, " ")
	if len(joined) <= maxBytes {
		return joined
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(joined[cut]) {
		cut--
	}
	return joined[:cut] + "..."
}

// headTailBuffer bounds captured subprocess output to headCap + tailCap bytes
// in constant memory so verbose tools (`vagrant up`, `ansible-playbook`, `go test -v`)
// keep both initial invocation headers and final failure stack traces without
// overflowing the model's context window.
type headTailBuffer struct {
	headCap int
	tailCap int
	head    []byte
	tail    []byte
	total   int
}

func newHeadTailBuffer(headCap, tailCap int) *headTailBuffer {
	return &headTailBuffer{
		headCap: headCap,
		tailCap: tailCap,
	}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	b.total += origLen

	if len(b.head) < b.headCap {
		need := b.headCap - len(b.head)
		if len(p) <= need {
			b.head = append(b.head, p...)
			return origLen, nil
		}
		b.head = append(b.head, p[:need]...)
		p = p[need:]
	}

	if b.tailCap <= 0 {
		return origLen, nil
	}
	if len(p) >= b.tailCap {
		b.tail = append(b.tail[:0], p[len(p)-b.tailCap:]...)
		return origLen, nil
	}
	if len(b.tail)+len(p) <= b.tailCap {
		b.tail = append(b.tail, p...)
		return origLen, nil
	}
	drop := (len(b.tail) + len(p)) - b.tailCap
	copy(b.tail, b.tail[drop:])
	b.tail = append(b.tail[:len(b.tail)-drop], p...)
	return origLen, nil
}

func (b *headTailBuffer) Render() string {
	if b.total == 0 {
		return "(no output)"
	}
	if len(b.tail) == 0 {
		return cleanUTF8Slice(b.head)
	}
	omitted := b.total - len(b.head) - len(b.tail)
	var out bytes.Buffer
	out.WriteString(cleanUTF8Slice(b.head))
	if omitted > 0 {
		fmt.Fprintf(&out, "\n... [truncated %d bytes of middle output to protect context budget] ...\n", omitted)
	}
	out.WriteString(cleanUTF8Slice(b.tail))
	return out.String()
}

func cleanUTF8Slice(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	return strings.ToValidUTF8(string(raw), "\uFFFD")
}
