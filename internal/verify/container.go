package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

const (
	defaultContainerMemory  = "2g"
	defaultContainerCPUs    = "2"
	defaultContainerPIDsCap = 256
	maxStagingFileBytes     = 16 << 20  // 16 MiB single-file cap in staging workspace
	maxStagingTotalBytes    = 128 << 20 // 128 MiB total staging workspace cap
)

var (
	// ErrImageNotAllowed is returned when a Cartridge or Spec requests a
	// verification container image outside the configured allowlist.
	ErrImageNotAllowed = errors.New("verify: container image is not in allowlist")

	// ErrInvalidImageRef is returned when a container image reference is empty,
	// begins with '-' (CLI flag injection attempt), or contains whitespace/NULs.
	ErrInvalidImageRef = errors.New("verify: invalid container image reference")

	// ErrStagingSymlinkEscape is returned when a symlink inside workDir resolves
	// outside workDir or is swapped in during staging copy.
	ErrStagingSymlinkEscape = errors.New("verify: workspace symlink escapes workDir")

	validMemoryLimitRe = regexp.MustCompile(`^[1-9][0-9]*[bkmgBKMG]?$`)
	validCPULimitRe    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

	// DefaultAllowedVerifyImages defines the built-in clean-host verification
	// container images permitted without custom allowlist overrides.
	DefaultAllowedVerifyImages = []string{
		"golang:1.27-bookworm",
		"golang:1.27",
		"golang:1.27-alpine",
		"python:3.12-slim",
		"python:3.12-alpine",
		"rust:1-slim",
		"alpine:latest",
		"alpine:3",
		"alpine:3.24",
		"node:26-alpine",
		"galt-sandbox:local",
		"galtforge-sandbox:local",
		"insightforge-sandbox:local",
	}
)

// ContainerConfig configures air-gapped Docker / Podman verification execution.
type ContainerConfig struct {
	// AllowedImages restricts permitted container images. When empty, defaults
	// to DefaultAllowedVerifyImages plus comma-separated GALT_VERIFY_ALLOWED_IMAGES.
	AllowedImages []string

	// AllowImagePull permits the OCI runtime to pull missing allowlisted images.
	// Defaults to false (--pull=never) so air-gapped runs never trigger unexpected network pulls.
	AllowImagePull bool

	// RuntimePaths optionally overrides binary lookup for "docker" or "podman"
	// (used for deterministic sandbox unit tests without requiring a host daemon).
	RuntimePaths map[string]string

	MemoryLimit    string
	CPULimit       string
	PIDsLimit      int
	MaxOutputBytes int
	MaxExcerptLen  int
	WaitDelay      time.Duration
}

// ContainerRunner executes verification suites inside air-gapped (`--network=none`),
// capability-dropped (`--cap-drop=ALL`), non-root Docker or Podman containers
// mounted over an ephemeral staging copy of workDir.
//
// Workstation safety invariant: ContainerRunner cleans up strictly via `--rm` on
// each single container invocation and `os.RemoveAll` on its ephemeral staging
// directory; it NEVER runs `docker system prune` or touches named volumes.
type ContainerRunner struct {
	cfg     ContainerConfig
	allowed map[string]struct{}
}

var _ Runner = (*ContainerRunner)(nil)

// NewContainerRunner constructs an air-gapped OCI container verification runner.
func NewContainerRunner(cfg ContainerConfig) *ContainerRunner {
	allowed := make(map[string]struct{})
	baseList := cfg.AllowedImages
	if len(baseList) == 0 {
		baseList = DefaultAllowedVerifyImages
	}
	for _, img := range baseList {
		if trimmed := strings.TrimSpace(img); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	if extra := strings.TrimSpace(os.Getenv(brand.VerifyAllowedImagesEnvVar)); extra != "" {
		for _, part := range strings.Split(extra, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				allowed[trimmed] = struct{}{}
			}
		}
	}
	if strings.TrimSpace(cfg.MemoryLimit) == "" {
		cfg.MemoryLimit = defaultContainerMemory
	}
	if strings.TrimSpace(cfg.CPULimit) == "" {
		cfg.CPULimit = defaultContainerCPUs
	}
	if cfg.PIDsLimit <= 0 {
		cfg.PIDsLimit = defaultContainerPIDsCap
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if cfg.MaxExcerptLen <= 0 {
		cfg.MaxExcerptLen = DefaultMaxExcerptChars
	}
	if cfg.WaitDelay <= 0 {
		cfg.WaitDelay = DefaultWaitDelay
	}
	return &ContainerRunner{
		cfg:     cfg,
		allowed: allowed,
	}
}

// DispatchRunner routes verification specs to ExecRunner when sandbox is "" or
// "none", to ContainerRunner when sandbox is "docker" or "podman", and fails
// closed with ErrSandboxUnsupported on any unrecognized sandbox identifier.
type DispatchRunner struct {
	Host      Runner
	Container Runner
}

var _ Runner = (*DispatchRunner)(nil)

// NewDefaultRunner returns a DispatchRunner combining NewExecRunner() for
// sandbox="none" and NewContainerRunner() for sandbox="docker"|"podman".
func NewDefaultRunner() *DispatchRunner {
	return &DispatchRunner{
		Host:      NewExecRunner(),
		Container: NewContainerRunner(ContainerConfig{}),
	}
}

// Verify dispatches spec to the appropriate isolation backend.
func (d *DispatchRunner) Verify(ctx context.Context, workDir string, spec Spec) (Result, error) {
	switch spec.Sandbox {
	case "", SandboxNone:
		if d.Host == nil {
			return NewExecRunner().Verify(ctx, workDir, spec)
		}
		return d.Host.Verify(ctx, workDir, spec)
	case SandboxDocker, SandboxPodman:
		if d.Container == nil {
			return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("%w: %q", ErrSandboxUnsupported, spec.Sandbox)
		}
		return d.Container.Verify(ctx, workDir, spec)
	default:
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("%w: %q", ErrSandboxUnsupported, spec.Sandbox)
	}
}

// Verify validates the OCI runtime, image allowlist, and command list, stages an
// isolated copy of workDir, and runs each verification step inside `--network=none`.
func (r *ContainerRunner) Verify(ctx context.Context, workDir string, spec Spec) (Result, error) {
	if spec.Sandbox != SandboxDocker && spec.Sandbox != SandboxPodman {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("%w: %q", ErrSandboxUnsupported, spec.Sandbox)
	}

	for i, c := range spec.Commands {
		if len(c.Cmd) == 0 || strings.TrimSpace(c.Cmd[0]) == "" {
			return Result{Status: provenance.VerifyNotRun}, fmt.Errorf(
				"%w: step %d (%q) must specify a non-empty command",
				ErrInvalidCommand, i, c.Name,
			)
		}
	}

	trimmedDir := strings.TrimSpace(workDir)
	if trimmedDir == "" {
		return Result{Status: provenance.VerifyNotRun}, errors.New("verify container: explicit workDir is required")
	}
	absDir, err := filepath.Abs(trimmedDir)
	if err != nil {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify container: resolve workDir %q: %w", trimmedDir, err)
	}
	realWorkDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify container: eval symlinks %q: %w", trimmedDir, err)
	}
	fi, err := os.Stat(realWorkDir)
	if err != nil || !fi.IsDir() {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify container: workDir %q is not a directory", realWorkDir)
	}

	if len(spec.Commands) == 0 {
		return Result{Status: provenance.VerifyNotRun}, nil
	}

	if err := validateContainerResourceLimits(r.cfg.MemoryLimit, r.cfg.CPULimit); err != nil {
		return Result{Status: provenance.VerifyNotRun}, err
	}

	image, err := r.resolveAndValidateImage(spec)
	if err != nil {
		return Result{Status: provenance.VerifyNotRun}, err
	}

	runtimeBin, err := r.resolveRuntimeBinary(spec.Sandbox)
	if err != nil {
		return Result{Status: provenance.VerifyNotRun}, err
	}

	if err := ctx.Err(); err != nil {
		return Result{Status: provenance.VerifyNotRun}, err
	}

	stageRoot, stageWork, err := stageIsolatedWorkspace(realWorkDir)
	if err != nil {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify container: stage workspace: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageRoot) }()
	if strings.ContainsAny(stageWork, ":, \t\r\n\x00") {
		return Result{Status: provenance.VerifyNotRun}, fmt.Errorf("verify container: unsafe staging mount path %q", stageWork)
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

		displayStepName := strings.TrimSpace(c.Name)
		if displayStepName == "" {
			displayStepName = filepath.Base(c.Cmd[0])
			if displayStepName == "" {
				displayStepName = fmt.Sprintf("step-%d", i+1)
			}
		}

		step, canceledErr := r.runContainerStep(ctx, runtimeBin, spec.Sandbox, image, stageWork, c, c.Name, req, perCmdTimeout)
		if canceledErr != nil {
			return Result{
				Status:  provenance.VerifyNotRun,
				Steps:   steps,
				TotalMS: time.Since(suiteStart).Milliseconds(),
			}, canceledErr
		}
		steps = append(steps, step)

		if !step.Passed && req {
			failMsg := fmt.Sprintf("%s (exit %d)", displayStepName, step.ExitCode)
			if step.OutputExcerpt != "" {
				failMsg += ": " + step.OutputExcerpt
			}
			return Result{
				Status:         provenance.VerifyFailed,
				Steps:          steps,
				FailureExcerpt: trimExcerpt(failMsg, r.cfg.MaxExcerptLen),
				TotalMS:        time.Since(suiteStart).Milliseconds(),
			}, nil
		}
	}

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

func (r *ContainerRunner) runContainerStep(
	parentCtx context.Context,
	runtimeBin string,
	sandboxMode string,
	image string,
	stageWork string,
	c CommandSpec,
	stepName string,
	required bool,
	timeout time.Duration,
) (StepResult, error) {
	stepCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	containerName := newStepContainerName()
	ociArgs := r.buildContainerRunArgs(sandboxMode, containerName, image, stageWork, c.Cmd)
	cmd := exec.CommandContext(stepCtx, runtimeBin, ociArgs...)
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
	cmd.WaitDelay = r.cfg.WaitDelay

	outBuf := newBoundedBuffer(r.cfg.MaxOutputBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	cmdCopy := append([]string(nil), c.Cmd...)
	start := time.Now()
	runErr := cmd.Run()
	durationMS := time.Since(start).Milliseconds()

	// SIGKILLing the docker/podman CLI client on timeout or cancellation kills
	// the client before `--sig-proxy` can stop the daemon-owned container, so
	// `--rm` may not fire on its own. Explicitly `rm -f` ONLY this single step's
	// containerName before Verify unlinks stageRoot (never touching other containers).
	if runErr != nil && (stepCtx.Err() != nil || parentCtx.Err() != nil || isSignaledProcess(cmd.ProcessState)) {
		forceRemoveSingleContainer(runtimeBin, containerName)
	}

	rawText := outBuf.SafeString()
	excerpt := trimExcerpt(rawText, r.cfg.MaxExcerptLen)

	if runErr == nil {
		if c.FailOnOutput && strings.TrimSpace(rawText) != "" {
			return StepResult{
				Name:          stepName,
				Cmd:           cmdCopy,
				Required:      required,
				Passed:        false,
				ExitCode:      1,
				DurationMS:    durationMS,
				OutputExcerpt: trimExcerpt("unexpected command output: "+rawText, r.cfg.MaxExcerptLen),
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

	if errors.Is(parentCtx.Err(), context.Canceled) && !errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		return StepResult{}, parentCtx.Err()
	}

	exitCode := -1
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		exitCode = exitErr.ExitCode()
	}
	if errors.Is(stepCtx.Err(), context.DeadlineExceeded) {
		timeoutMsg := fmt.Sprintf("container timed out after %s (%v)", timeout, context.DeadlineExceeded)
		if excerpt != "" {
			excerpt = trimExcerpt(timeoutMsg+": "+excerpt, r.cfg.MaxExcerptLen)
		} else {
			excerpt = trimExcerpt(timeoutMsg, r.cfg.MaxExcerptLen)
		}
	} else if excerpt == "" {
		excerpt = trimExcerpt(runErr.Error(), r.cfg.MaxExcerptLen)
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

func (r *ContainerRunner) buildContainerRunArgs(sandboxMode, containerName, image, stageWork string, stepCmd []string) []string {
	args := []string{
		"run",
		"--rm",
		"--name", containerName,
		"--network=none",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		fmt.Sprintf("--pids-limit=%d", r.cfg.PIDsLimit),
		"--memory=" + r.cfg.MemoryLimit,
		"--memory-swap=" + r.cfg.MemoryLimit,
		"--cpus=" + r.cfg.CPULimit,
	}
	if !r.cfg.AllowImagePull {
		args = append(args, "--pull=never")
	}
	if sandboxMode == SandboxDocker {
		uid := os.Getuid()
		gid := os.Getgid()
		if uid > 0 {
			args = append(args, "--user", strconv.Itoa(uid)+":"+strconv.Itoa(gid))
		} else {
			// Drop root privileges inside verification containers even when the CLI is run as UID 0.
			args = append(args, "--user", "65534:65534")
		}
	} else if sandboxMode == SandboxPodman {
		if os.Getuid() > 0 {
			args = append(args, "--userns=keep-id")
		} else {
			args = append(args, "--user", "65534:65534")
		}
	}

	args = append(args,
		"--entrypoint", "",
		"--workdir", "/workspace",
		"-v", stageWork+":/workspace:rw",
		// exec is intentionally enabled on /tmp so `go test` and `rustc` can execute
		// compiled ephemeral test binaries inside $TMPDIR without host writes.
		"--tmpfs", "/tmp:rw,exec,nosuid,size=512m",
		"-e", "HOME=/tmp",
		"-e", "TMPDIR=/tmp",
		"-e", "GOCACHE=/tmp/gocache",
		"-e", "GOPATH=/tmp/gopath",
		"-e", "PYTHONDONTWRITEBYTECODE=1",
		image,
	)
	args = append(args, stepCmd...)
	return args
}

func (r *ContainerRunner) resolveAndValidateImage(spec Spec) (string, error) {
	img := strings.TrimSpace(spec.Image)
	if img == "" {
		img = inferDefaultVerifyImage(spec.Commands)
	}
	if img == "" || strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n\x00") {
		return "", fmt.Errorf("%w: %q", ErrInvalidImageRef, img)
	}
	if _, ok := r.allowed[img]; !ok {
		return "", fmt.Errorf("%w: %q", ErrImageNotAllowed, img)
	}
	return img, nil
}

func (r *ContainerRunner) resolveRuntimeBinary(sandbox string) (string, error) {
	if r.cfg.RuntimePaths != nil {
		if p := strings.TrimSpace(r.cfg.RuntimePaths[sandbox]); p != "" {
			return p, nil
		}
	}
	bin, err := exec.LookPath(sandbox)
	if err != nil {
		return "", fmt.Errorf("%w: %s runtime binary not found in PATH: %v", ErrSandboxUnsupported, sandbox, err)
	}
	return bin, nil
}

func inferDefaultVerifyImage(cmds []CommandSpec) string {
	if len(cmds) == 0 || len(cmds[0].Cmd) == 0 {
		return "alpine:latest"
	}
	exe := filepath.Base(strings.TrimSpace(cmds[0].Cmd[0]))
	switch exe {
	case "go", "gofmt":
		return "golang:1.27-bookworm"
	case "python", "python3", "pytest":
		return "python:3.12-slim"
	case "cargo", "rustc", "rustfmt":
		return "rust:1-slim"
	case "node", "npm", "npx":
		return "node:26-alpine"
	default:
		return "alpine:latest"
	}
}

// stageIsolatedWorkspace copies contained regular files from realWorkDir into a
// fresh ephemeral staging directory so container verification runs can neither
// follow escaping symlinks nor mutate the caller's live Git working tree.
func stageIsolatedWorkspace(realWorkDir string) (stageRoot string, stageWork string, err error) {
	root, err := os.MkdirTemp("", brand.AppName+"-verify-stage-*")
	if err != nil {
		return "", "", err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return "", "", err
	}
	workPerm := os.FileMode(0o700)
	if os.Getuid() == 0 {
		// When run as UID 0, container verification steps drop privileges to
		// --user 65534:65534, so stageWork (mounted at /workspace) must be 0777
		// for non-root test processes to write temp files while stageRoot stays 0700.
		workPerm = 0o777
	}
	work := filepath.Join(root, "workspace")
	if err := os.MkdirAll(work, workPerm); err != nil {
		_ = os.RemoveAll(root)
		return "", "", err
	}
	if os.Getuid() == 0 {
		if err := os.Chmod(work, 0o777); err != nil {
			_ = os.RemoveAll(root)
			return "", "", err
		}
	}

	rootDirFD, err := syscall.Open(realWorkDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = os.RemoveAll(root)
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return "", "", fmt.Errorf("%w: %q", ErrStagingSymlinkEscape, realWorkDir)
		}
		return "", "", err
	}
	defer func() { _ = syscall.Close(rootDirFD) }()

	// Preserve .git when <= 64 MiB so git-aware verification tests continue working,
	// skipping .git only when pack bloat exceeds 64 MiB.
	skipGitDir := dirSizeExceeds(filepath.Join(realWorkDir, ".git"), 64<<20)

	var totalCopied int64
	walkErr := filepath.WalkDir(realWorkDir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if path == realWorkDir {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" && skipGitDir {
				return filepath.SkipDir
			}
			if name == "."+brand.AppName {
				return filepath.SkipDir
			}
			switch name {
			case ".vagrant", ".venv", "venv", "node_modules", "target", ".terraform", ".terragrunt-cache", "__pycache__":
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(realWorkDir, path)
			if relErr != nil {
				return relErr
			}
			if err := verifyDirChainNoFollow(rootDirFD, rel); err != nil {
				return err
			}
			return os.MkdirAll(filepath.Join(work, rel), 0o755)
		}

		rel, relErr := filepath.Rel(realWorkDir, path)
		if relErr != nil {
			return relErr
		}

		openRel := rel
		if d.Type()&os.ModeSymlink != 0 {
			realTarget, evalErr := filepath.EvalSymlinks(path)
			if evalErr != nil || !isContainedWithin(realWorkDir, realTarget) {
				return fmt.Errorf("%w: %q", ErrStagingSymlinkEscape, path)
			}
			tInfo, statErr := os.Lstat(realTarget)
			if statErr != nil {
				return statErr
			}
			if tInfo.IsDir() {
				return fmt.Errorf("%w: directory symlink %q is not permitted", ErrStagingSymlinkEscape, path)
			}
			if !tInfo.Mode().IsRegular() {
				return fmt.Errorf("staging symlink target %q is not a regular file", rel)
			}
			targetRel, tRelErr := filepath.Rel(realWorkDir, realTarget)
			if tRelErr != nil || !isContainedWithin(realWorkDir, realTarget) {
				return fmt.Errorf("%w: %q", ErrStagingSymlinkEscape, path)
			}
			openRel = targetRel
		} else if !d.Type().IsRegular() {
			return fmt.Errorf("unsupported non-regular workspace entry %q", rel)
		}

		dstPath := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		n, copyErr := copyRelativeFileNoFollow(rootDirFD, openRel, dstPath, maxStagingTotalBytes-totalCopied)
		if copyErr != nil {
			return copyErr
		}
		totalCopied += n
		return nil
	})
	if walkErr != nil {
		_ = os.RemoveAll(root)
		return "", "", walkErr
	}

	return root, work, nil
}

// verifyDirChainNoFollow walks every directory component of relDir from rootDirFD
// using syscall.Openat(..., O_DIRECTORY|O_NOFOLLOW) so a parent-directory symlink
// swapped in after WalkDir classification fails closed at the kernel VFS boundary.
func verifyDirChainNoFollow(rootDirFD int, relDir string) error {
	cleanSlash := filepath.ToSlash(filepath.Clean(relDir))
	if cleanSlash == "." || cleanSlash == "" {
		return nil
	}
	curFD := rootDirFD
	ownsCur := false
	defer func() {
		if ownsCur {
			_ = syscall.Close(curFD)
		}
	}()

	for _, seg := range strings.Split(cleanSlash, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid relative directory %q", ErrStagingSymlinkEscape, relDir)
		}
		nextFD, err := syscall.Openat(curFD, seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return fmt.Errorf("%w: raced directory symlink on %q", ErrStagingSymlinkEscape, relDir)
			}
			return err
		}
		if ownsCur {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		ownsCur = true
	}
	return nil
}

// openRelativeFileNoFollow traverses every parent directory component with
// O_DIRECTORY|O_NOFOLLOW and opens the leaf file with O_NOFOLLOW relative to
// rootDirFD, closing both leaf and parent-directory TOCTOU symlink races.
func openRelativeFileNoFollow(rootDirFD int, relFile string) (*os.File, error) {
	cleanSlash := filepath.ToSlash(filepath.Clean(relFile))
	parts := strings.Split(cleanSlash, "/")
	if len(parts) == 0 || cleanSlash == "." || cleanSlash == "" {
		return nil, fmt.Errorf("%w: invalid relative file %q", ErrStagingSymlinkEscape, relFile)
	}

	curFD := rootDirFD
	ownsCur := false
	defer func() {
		if ownsCur {
			_ = syscall.Close(curFD)
		}
	}()

	for _, dirSeg := range parts[:len(parts)-1] {
		if dirSeg == "" || dirSeg == "." || dirSeg == ".." {
			return nil, fmt.Errorf("%w: invalid path segment in %q", ErrStagingSymlinkEscape, relFile)
		}
		nextFD, err := syscall.Openat(curFD, dirSeg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("%w: raced parent symlink on %q", ErrStagingSymlinkEscape, relFile)
			}
			return nil, err
		}
		if ownsCur {
			_ = syscall.Close(curFD)
		}
		curFD = nextFD
		ownsCur = true
	}

	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		return nil, fmt.Errorf("%w: invalid file name %q", ErrStagingSymlinkEscape, relFile)
	}
	fileFD, err := syscall.Openat(curFD, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: raced symlink on %q", ErrStagingSymlinkEscape, relFile)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fileFD), relFile), nil
}

func copyRelativeFileNoFollow(rootDirFD int, relSrc, dst string, remainingTotalBudget int64) (int64, error) {
	in, err := openRelativeFileNoFollow(rootDirFD, relSrc)
	if err != nil {
		return 0, err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("staging source %q is not a regular file", relSrc)
	}
	if info.Size() > maxStagingFileBytes {
		return 0, fmt.Errorf("staging file %q (%d bytes) exceeds %d MiB single-file cap", relSrc, info.Size(), maxStagingFileBytes>>20)
	}
	if info.Size() > remainingTotalBudget {
		return 0, fmt.Errorf("staging workspace exceeded %d MiB cap", maxStagingTotalBytes>>20)
	}

	perm := info.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return 0, err
	}
	maxRead := int64(maxStagingFileBytes)
	if remainingTotalBudget < maxRead {
		maxRead = remainingTotalBudget
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxRead+1))
	closeErr := out.Close()
	if copyErr != nil {
		return 0, copyErr
	}
	if n > maxRead {
		return 0, fmt.Errorf("file %q exceeded staging byte limit", relSrc)
	}
	return n, closeErr
}

func dirSizeExceeds(dir string, limit int64) bool {
	var total int64
	err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.Type().IsRegular() {
			if fi, sErr := d.Info(); sErr == nil {
				total += fi.Size()
				if total > limit {
					return io.EOF
				}
			}
		}
		return nil
	})
	return errors.Is(err, io.EOF)
}

func validateContainerResourceLimits(mem, cpus string) error {
	if !validMemoryLimitRe.MatchString(strings.TrimSpace(mem)) {
		return fmt.Errorf("verify container: invalid memory limit %q", mem)
	}
	cpuTrim := strings.TrimSpace(cpus)
	if !validCPULimitRe.MatchString(cpuTrim) {
		return fmt.Errorf("verify container: invalid CPU limit %q", cpus)
	}
	if parsed, err := strconv.ParseFloat(cpuTrim, 64); err != nil || parsed <= 0 {
		return fmt.Errorf("verify container: CPU limit must be > 0, got %q", cpus)
	}
	return nil
}

func newStepContainerName() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-verify-%d-%d", brand.AppName, os.Getpid(), time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-verify-%d-%s", brand.AppName, os.Getpid(), hex.EncodeToString(b[:]))
}

func isSignaledProcess(ps *os.ProcessState) bool {
	if ps == nil {
		return true
	}
	ws, ok := ps.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled()
}

func forceRemoveSingleContainer(runtimeBin, containerName string) {
	if strings.TrimSpace(containerName) == "" {
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(cleanupCtx, runtimeBin, "rm", "-f", containerName)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		err := cmd.Run()
		cancel()
		if err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func isContainedWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
