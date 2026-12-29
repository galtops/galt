// Package verify executes deterministic Cartridge verification suites (linters,
// builds, unit tests) with fail-closed sandbox checks, bounded output capture,
// per-command timeouts, and ADR-001 vacuous-pass protection.
//
// Clean-room invariant (ADR-001): An execution may only earn VerifyPassed (and
// therefore become eligible for trainable=1 in provenance.Evaluate) when at
// least one required verification command runs and every required command exits
// cleanly with code 0. Cartridges with zero commands or only optional commands
// always yield VerifyNotRun.
package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"

	"github.com/galtops/galt/internal/provenance"
)

// Supported and planned sandbox mode identifiers matching cartridge.v1alpha1.schema.json.
const (
	SandboxNone   = "none"
	SandboxPodman = "podman"
	SandboxDocker = "docker"
)

// Execution safety defaults for subprocess verification runs.
const (
	DefaultPerCommandTimeout = 60 * time.Second
	DefaultMaxOutputBytes    = 256 * 1024 // 256 KiB combined stdout+stderr cap per step
	DefaultMaxExcerptChars   = 800        // Max UTF-8 byte/char length for persisted excerpts
	DefaultWaitDelay         = 3 * time.Second
)

var (
	// ErrSandboxUnsupported is returned when a Spec requests container isolation
	// ("podman", "docker", or any unrecognized mode other than "" / "none") so
	// Galt fails closed instead of running untrusted checks unsandboxed on the host.
	ErrSandboxUnsupported = errors.New("verify: sandbox mode is not supported")

	// ErrInvalidCommand is returned when a CommandSpec has an empty command argv
	// or a blank executable name.
	ErrInvalidCommand = errors.New("verify: invalid command specification")
)

// CommandSpec defines a single deterministic verification command from a
// Cartridge manifest's verification.commands list.
type CommandSpec struct {
	Name         string   `yaml:"name" json:"name"`
	Cmd          []string `yaml:"cmd" json:"cmd"`
	Required     *bool    `yaml:"required,omitempty" json:"required,omitempty"`
	FailOnOutput bool     `yaml:"fail_on_output,omitempty" json:"fail_on_output,omitempty"`
}

// IsRequired reports whether a step must succeed for verification to pass.
// Omitted required fields in YAML/JSON unmarshal to nil and default safe (true).
func (c CommandSpec) IsRequired() bool {
	return c.Required == nil || *c.Required
}

// Spec describes the verification configuration for a Cartridge or task run.
type Spec struct {
	Sandbox           string        `yaml:"sandbox,omitempty" json:"sandbox,omitempty"`
	Image             string        `yaml:"image,omitempty" json:"image,omitempty"`
	Commands          []CommandSpec `yaml:"commands,omitempty" json:"commands,omitempty"`
	PerCommandTimeout time.Duration `yaml:"-" json:"-"`
}

// StepResult records the outcome and bounded output excerpt of a single command.
type StepResult struct {
	Name          string   `json:"name"`
	Cmd           []string `json:"cmd"`
	Required      bool     `json:"required"`
	Passed        bool     `json:"passed"`
	ExitCode      int      `json:"exit_code"`
	DurationMS    int64    `json:"duration_ms"`
	OutputExcerpt string   `json:"output_excerpt,omitempty"`
}

// Result summarizes an entire verification suite run.
type Result struct {
	Status         provenance.VerifyStatus `json:"status"`
	Steps          []StepResult            `json:"steps,omitempty"`
	FailureExcerpt string                  `json:"failure_excerpt,omitempty"`
	TotalMS        int64                   `json:"total_ms"`
}

// Runner executes a verification Spec inside workDir.
type Runner interface {
	Verify(ctx context.Context, workDir string, spec Spec) (Result, error)
}

// ExecRunner runs verification commands locally via os/exec when sandbox is
// "" or "none", enforcing process-group timeouts and bounded output capture.
type ExecRunner struct {
	MaxOutputBytes int
	MaxExcerptLen  int
	WaitDelay      time.Duration
}

var _ Runner = (*ExecRunner)(nil)

// NewExecRunner constructs an ExecRunner configured with safe production limits.
func NewExecRunner() *ExecRunner {
	return &ExecRunner{
		MaxOutputBytes: DefaultMaxOutputBytes,
		MaxExcerptLen:  DefaultMaxExcerptChars,
		WaitDelay:      DefaultWaitDelay,
	}
}

// Verify validates spec, runs each verification command sequentially inside
// workDir, fails fast on required step failures, and enforces the ADR-001
// vacuous-pass and fail-closed sandbox invariants.
func (r *ExecRunner) Verify(ctx context.Context, workDir string, spec Spec) (Result, error) {
	// 1. Fail-closed sandbox guard: never silently downgrade podman/docker to host exec.
	if spec.Sandbox != "" && spec.Sandbox != SandboxNone {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("%w: %q", ErrSandboxUnsupported, spec.Sandbox)
	}

	// 2. Validate command specs upfront before executing any subprocesses.
	for i, c := range spec.Commands {
		if len(c.Cmd) == 0 || strings.TrimSpace(c.Cmd[0]) == "" {
			return Result{Status: provenance.VerifyNotRun}, fmt.Errorf(
				"%w: step %d (%q) must specify a non-empty command",
				ErrInvalidCommand, i, c.Name,
			)
		}
	}

	// 3. Validate workDir if specified so chdir mistakes surface as errors rather
	// than opaque step failures.
	trimmedDir := strings.TrimSpace(workDir)
	if trimmedDir != "" {
		info, err := os.Stat(trimmedDir)
		if err != nil {
			return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify: stat workDir %q: %w", trimmedDir, err)
		}
		if !info.IsDir() {
			return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify: workDir %q is not a directory", trimmedDir)
		}
	}

	// 4. Fast vacuous-pass exit when zero commands are configured.
	if len(spec.Commands) == 0 {
		return Result{Status: provenance.VerifyNotRun}, nil
	}

	if err := ctx.Err(); err != nil {
		return Result{Status: provenance.VerifyNotRun}, err
	}

	maxOut := DefaultMaxOutputBytes
	maxExcerpt := DefaultMaxExcerptChars
	waitDelay := DefaultWaitDelay
	if r != nil {
		if r.MaxOutputBytes > 0 {
			maxOut = r.MaxOutputBytes
		}
		if r.MaxExcerptLen > 0 {
			maxExcerpt = r.MaxExcerptLen
		}
		if r.WaitDelay > 0 {
			waitDelay = r.WaitDelay
		}
	}

	perCmdTimeout := spec.PerCommandTimeout
	if perCmdTimeout <= 0 {
		perCmdTimeout = DefaultPerCommandTimeout
	}

	suiteStart := time.Now()
	steps := make([]StepResult, 0, len(spec.Commands))
	hasRequired := false

	for i, c := range spec.Commands {
		if err := ctx.Err(); errors.Is(err, context.Canceled) {
			return Result{
				Status:  provenance.VerifyNotRun,
				Steps:   steps,
				TotalMS: time.Since(suiteStart).Milliseconds(),
			}, err
		}

		req := c.IsRequired()
		if req {
			hasRequired = true
		}

		stepName := c.Name
		displayStepName := strings.TrimSpace(c.Name)
		if displayStepName == "" {
			displayStepName = filepath.Base(c.Cmd[0])
			if displayStepName == "" {
				displayStepName = fmt.Sprintf("step-%d", i+1)
			}
		}

		step, canceledErr := runStep(ctx, trimmedDir, c, stepName, req, perCmdTimeout, waitDelay, maxOut, maxExcerpt)
		if canceledErr != nil {
			return Result{
				Status:  provenance.VerifyNotRun,
				Steps:   steps,
				TotalMS: time.Since(suiteStart).Milliseconds(),
			}, canceledErr
		}

		steps = append(steps, step)

		if !step.Passed && req {
			detail := step.OutputExcerpt
			if detail == "" {
				detail = fmt.Sprintf("command exited with code %d", step.ExitCode)
			}
			failureExcerpt := trimExcerpt(
				fmt.Sprintf("%s (exit %d): %s", displayStepName, step.ExitCode, detail),
				maxExcerpt,
			)
			return Result{
				Status:         provenance.VerifyFailed,
				Steps:          steps,
				FailureExcerpt: failureExcerpt,
				TotalMS:        time.Since(suiteStart).Milliseconds(),
			}, nil
		}
	}

	// 5. Vacuous-pass guard: if zero commands were required, never report VerifyPassed.
	status := provenance.VerifyNotRun
	if hasRequired {
		status = provenance.VerifyPassed
	}

	return Result{
		Status:  status,
		Steps:   steps,
		TotalMS: time.Since(suiteStart).Milliseconds(),
	}, nil
}

func runStep(
	parentCtx context.Context,
	workDir string,
	c CommandSpec,
	stepName string,
	required bool,
	timeout time.Duration,
	waitDelay time.Duration,
	maxOut int,
	maxExcerpt int,
) (StepResult, error) {
	stepCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	exePath, shimEnv := resolveMiseAndVenvCommand(c.Cmd[0], workDir)
	cmd := exec.CommandContext(stepCtx, exePath, c.Cmd[1:]...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(shimEnv) > 0 {
		cmd.Env = shimEnv
	}

	// Place each verification subprocess in its own process group so timeouts kill
	// the entire process tree (e.g. `go test` and its compiled `.test` children)
	// rather than orphaning grandchildren on the workstation.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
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
	cmd.WaitDelay = waitDelay

	// Assign the identical *boundedBuffer pointer to both Stdout and Stderr so
	// os/exec shares a single OS pipe fd, preserving chronological interleaving
	// while strictly capping memory at maxOut bytes.
	outBuf := newBoundedBuffer(maxOut)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	cmdCopy := append([]string(nil), c.Cmd...)

	start := time.Now()
	runErr := cmd.Run()
	durationMS := time.Since(start).Milliseconds()

	rawText := outBuf.SafeString()
	excerpt := trimExcerpt(rawText, maxExcerpt)

	if runErr == nil {
		if c.FailOnOutput && strings.TrimSpace(rawText) != "" {
			return StepResult{
				Name:          stepName,
				Cmd:           cmdCopy,
				Required:      required,
				Passed:        false,
				ExitCode:      1,
				DurationMS:    durationMS,
				OutputExcerpt: trimExcerpt("unexpected command output: "+rawText, maxExcerpt),
			}, nil
		}
		return StepResult{
			Name:          stepName,
			Cmd:           cmdCopy,
			Required:      required,
			Passed:        true,
			ExitCode:      0,
			DurationMS:    durationMS,
			OutputExcerpt: excerpt,
		}, nil
	}

	// Distinguish explicit caller cancellation (Ctrl+C / parent cancel) from
	// per-command or context deadline timeouts.
	if errors.Is(parentCtx.Err(), context.Canceled) && !errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		return StepResult{}, parentCtx.Err()
	}

	exitCode := -1
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		exitCode = exitErr.ExitCode()
	}

	if errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		timeoutMsg := fmt.Sprintf("timed out after %s (%v)", timeout, context.DeadlineExceeded)
		if excerpt != "" {
			excerpt = trimExcerpt(timeoutMsg+": "+excerpt, maxExcerpt)
		} else {
			excerpt = trimExcerpt(timeoutMsg, maxExcerpt)
		}
	} else if excerpt == "" {
		excerpt = trimExcerpt(runErr.Error(), maxExcerpt)
	}

	return StepResult{
		Name:          stepName,
		Cmd:           cmdCopy,
		Required:      required,
		Passed:        false,
		ExitCode:      exitCode,
		DurationMS:    durationMS,
		OutputExcerpt: excerpt,
	}, nil
}

// boundedBuffer captures up to max bytes of combined subprocess output and
// silently discards overflow so runaway test logs cannot exhaust memory or
// block child pipes with SIGPIPE.
type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newBoundedBuffer(max int) *boundedBuffer {
	return &boundedBuffer{max: max}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	origLen := len(p)
	rem := b.max - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *boundedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// SafeString returns the captured bytes sanitized to valid UTF-8, cleanly
// dropping any trailing multi-byte rune split at the buffer's byte cap.
func (b *boundedBuffer) SafeString() string {
	b.mu.Lock()
	s := b.buf.String()
	truncated := b.truncated
	b.mu.Unlock()

	if truncated {
		s = stripIncompleteTrailingRune(s)
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

// stripIncompleteTrailingRune removes 1..3 trailing bytes if they form an
// incomplete prefix of a multi-byte UTF-8 rune cut at an arbitrary byte cap.
func stripIncompleteTrailingRune(s string) string {
	n := len(s)
	for back := 1; back <= utf8.UTFMax-1 && back <= n; back++ {
		idx := n - back
		if utf8.RuneStart(s[idx]) {
			if !utf8.FullRuneInString(s[idx:]) {
				return s[:idx]
			}
			break
		}
	}
	return s
}

// trimExcerpt normalizes leading/trailing whitespace and truncates s to at most
// maxBytes bytes strictly on a valid UTF-8 rune boundary.
func trimExcerpt(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	s = stripIncompleteTrailingRune(s)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}

	const suffix = "..."
	if maxBytes <= len(suffix) {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}

	target := maxBytes - len(suffix)
	cut := target
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	prefix := strings.TrimRightFunc(s[:cut], unicode.IsSpace)
	return prefix + suffix
}

// resolveMiseAndVenvCommand resolves clean-host tool binaries located in
// workDir/.venv/bin or the user's mise shims directory, AND prepends those
// directories to the child's PATH.
//
// Why explicit binary resolution is required in Go: os/exec.CommandContext runs
// exec.LookPath against the parent process's os.Getenv("PATH") at struct
// construction time—before cmd.Env is ever read. Resolving the executable path
// explicitly ensures project-local .venv/bin/pytest or mise-managed cargo/tofu
// binaries are found even when absent from the host's global /usr/bin PATH.
func resolveMiseAndVenvCommand(binName, workDir string) (string, []string) {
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

	// Project-local .venv/bin takes highest priority per the Clean Host Rule.
	if workDir != "" {
		addDir(filepath.Join(workDir, ".venv", "bin"))
	}

	userHome, _ := os.UserHomeDir()
	miseDataDir := strings.TrimSpace(os.Getenv("MISE_DATA_DIR"))
	if miseDataDir == "" && userHome != "" {
		miseDataDir = filepath.Join(userHome, ".local", "share", "mise")
	}
	if userHome != "" {
		addDir(filepath.Join(userHome, ".local", "bin"))
	}

	// Inspect mise.toml / .mise.toml in workDir so pinned `[tools]` versions
	// resolve straight to <miseDataDir>/installs/<tool>/<version>/bin ahead of generic shims.
	if workDir != "" && miseDataDir != "" {
		for _, pinnedBin := range parseMisePinnedInstallBins(workDir, miseDataDir) {
			addDir(pinnedBin)
		}
	}

	// Scan installed mise tools (<miseDataDir>/installs/*/latest/bin or highest <tool>/*/bin)
	// so clean-host tools (e.g. kubectl, tk, jb, tofu) are on PATH even without local pins.
	if miseDataDir != "" {
		for _, instBin := range scanMiseInstalledBins(miseDataDir) {
			addDir(instBin)
		}
	}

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
	if !strings.ContainsRune(binName, filepath.Separator) {
		for _, dir := range shimDirs {
			cand := filepath.Join(dir, binName)
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				resolvedBin = cand
				break
			}
		}
	}

	baseEnv := os.Environ()
	out := make([]string, 0, len(baseEnv)+3)
	prefix := strings.Join(shimDirs, string(os.PathListSeparator))
	isShadowSnapshot := workDir != "" && strings.HasPrefix(filepath.Base(workDir), "shadow-verify-")
	pathUpdated := false
	miseTrustUpdated := false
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
		if isShadowSnapshot && strings.HasPrefix(kv, "MISE_TRUSTED_CONFIG_PATHS=") {
			cur := strings.TrimPrefix(kv, "MISE_TRUSTED_CONFIG_PATHS=")
			if cur != "" {
				out = append(out, "MISE_TRUSTED_CONFIG_PATHS="+cur+string(os.PathListSeparator)+workDir)
			} else {
				out = append(out, "MISE_TRUSTED_CONFIG_PATHS="+workDir)
			}
			miseTrustUpdated = true
			continue
		}
		out = append(out, kv)
	}
	if !pathUpdated {
		out = append(out, "PATH="+prefix)
	}
	if isShadowSnapshot && !miseTrustUpdated {
		out = append(out, "MISE_TRUSTED_CONFIG_PATHS="+workDir)
	}
	return resolvedBin, out
}

// parseMisePinnedInstallBins extracts `[tools]` `tool = "version"` pins from
// workDir/mise.toml (or .mise.toml) and resolves exact, prefix-matched
// (`<ver>*/bin`), `latest`, or highest installed mise tool `bin` directories.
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
