package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/provenance"
	"gopkg.in/yaml.v3"
)

func boolPtr(v bool) *bool { return &v }

func TestCommandSpecIsRequiredAndYAML(t *testing.T) {
	t.Parallel()

	rawYAML := `
sandbox: none
commands:
  - name: implicit-required
    cmd: ["go", "vet", "./..."]
  - name: explicit-required
    cmd: ["go", "test", "-race", "./..."]
    required: true
  - name: optional-lint
    cmd: ["golangci-lint", "run"]
    required: false
`
	var spec Spec
	if err := yaml.Unmarshal([]byte(rawYAML), &spec); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v", err)
	}

	if spec.Sandbox != SandboxNone {
		t.Fatalf("Sandbox = %q, want %q", spec.Sandbox, SandboxNone)
	}
	if len(spec.Commands) != 3 {
		t.Fatalf("len(Commands) = %d, want 3", len(spec.Commands))
	}
	if spec.Commands[0].Required != nil || !spec.Commands[0].IsRequired() {
		t.Errorf("omitted required should unmarshal nil and default IsRequired()=true")
	}
	if !spec.Commands[1].IsRequired() {
		t.Errorf("explicit required: true should report IsRequired()=true")
	}
	if spec.Commands[2].IsRequired() {
		t.Errorf("explicit required: false should report IsRequired()=false")
	}
}

func TestVerifyPassingMultiStepRequired(t *testing.T) {
	t.Parallel()

	workDir := t.TempDir()
	runner := NewExecRunner()

	spec := Spec{
		Sandbox: SandboxNone,
		Commands: []CommandSpec{
			{
				Name: "write-marker",
				Cmd:  []string{"sh", "-c", "printf 'verified' > marker.txt && echo 'step 1 ok'"},
			},
			{
				Name:     "check-marker",
				Cmd:      []string{"sh", "-c", "test \"$(cat marker.txt)\" = 'verified' && echo 'step 2 ok' >&2"},
				Required: boolPtr(true),
			},
		},
	}

	res, err := runner.Verify(context.Background(), workDir, spec)
	if err != nil {
		t.Fatalf("Verify returned unexpected error: %v", err)
	}
	if res.Status != provenance.VerifyPassed {
		t.Fatalf("Status = %q, want %q", res.Status, provenance.VerifyPassed)
	}
	if res.FailureExcerpt != "" {
		t.Errorf("FailureExcerpt = %q, want empty", res.FailureExcerpt)
	}
	if len(res.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2", len(res.Steps))
	}

	for i, step := range res.Steps {
		if !step.Passed {
			t.Errorf("Steps[%d].Passed = false, want true", i)
		}
		if !step.Required {
			t.Errorf("Steps[%d].Required = false, want true", i)
		}
		if step.ExitCode != 0 {
			t.Errorf("Steps[%d].ExitCode = %d, want 0", i, step.ExitCode)
		}
		if step.DurationMS < 0 {
			t.Errorf("Steps[%d].DurationMS = %d, want >= 0", i, step.DurationMS)
		}
	}
	if res.Steps[0].OutputExcerpt != "step 1 ok" {
		t.Errorf("Steps[0].OutputExcerpt = %q, want %q", res.Steps[0].OutputExcerpt, "step 1 ok")
	}
	if res.Steps[1].OutputExcerpt != "step 2 ok" {
		t.Errorf("Steps[1].OutputExcerpt = %q, want %q", res.Steps[1].OutputExcerpt, "step 2 ok")
	}
}

func TestVerifyFailingRequiredStopsSubsequentCommands(t *testing.T) {
	t.Parallel()

	workDir := t.TempDir()
	sentinelPath := filepath.Join(workDir, "should-not-run.txt")
	runner := NewExecRunner()

	// Emit >1200 bytes of diagnostic output containing multi-byte UTF-8 to test
	// clean FailureExcerpt formatting and truncation on required failure.
	longDiag := strings.Repeat("compile error on line 42 (λ): undefined symbol; ", 30)

	spec := Spec{
		Sandbox: "",
		Commands: []CommandSpec{
			{
				Name: "step-ok",
				Cmd:  []string{"sh", "-c", "echo 'fmt clean'"},
			},
			{
				Name: "go-test",
				Cmd:  []string{"sh", "-c", fmt.Sprintf("printf '%%s' %q >&2; exit 7", longDiag)},
			},
			{
				Name: "never-reached",
				Cmd:  []string{"sh", "-c", "touch should-not-run.txt"},
			},
		},
	}

	res, err := runner.Verify(context.Background(), workDir, spec)
	if err != nil {
		t.Fatalf("Verify returned unexpected error: %v", err)
	}
	if res.Status != provenance.VerifyFailed {
		t.Fatalf("Status = %q, want %q", res.Status, provenance.VerifyFailed)
	}
	if len(res.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2 (fail-fast must skip step 3)", len(res.Steps))
	}
	if _, statErr := os.Stat(sentinelPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("step 3 sentinel file exists or unexpected stat error: %v", statErr)
	}

	failedStep := res.Steps[1]
	if failedStep.Passed {
		t.Errorf("failedStep.Passed = true, want false")
	}
	if failedStep.ExitCode != 7 {
		t.Errorf("failedStep.ExitCode = %d, want 7", failedStep.ExitCode)
	}
	if len(failedStep.OutputExcerpt) > DefaultMaxExcerptChars {
		t.Errorf("len(OutputExcerpt) = %d, exceeds %d", len(failedStep.OutputExcerpt), DefaultMaxExcerptChars)
	}
	if !utf8.ValidString(failedStep.OutputExcerpt) {
		t.Errorf("OutputExcerpt contains invalid UTF-8")
	}

	wantPrefix := "go-test (exit 7): compile error on line 42"
	if !strings.HasPrefix(res.FailureExcerpt, wantPrefix) {
		t.Errorf("FailureExcerpt = %q, want prefix %q", res.FailureExcerpt, wantPrefix)
	}
	if len(res.FailureExcerpt) > DefaultMaxExcerptChars {
		t.Errorf("len(FailureExcerpt) = %d, exceeds %d", len(res.FailureExcerpt), DefaultMaxExcerptChars)
	}
	if !utf8.ValidString(res.FailureExcerpt) {
		t.Errorf("FailureExcerpt contains invalid UTF-8")
	}
}

func TestVerifyOptionalFailureAndVacuousPassGuard(t *testing.T) {
	t.Parallel()

	runner := NewExecRunner()

	t.Run("optional failure does not fail when required passes", func(t *testing.T) {
		t.Parallel()
		spec := Spec{
			Sandbox: SandboxNone,
			Commands: []CommandSpec{
				{
					Name:     "optional-pre-lint",
					Cmd:      []string{"sh", "-c", "echo 'minor lint warning' >&2; exit 3"},
					Required: boolPtr(false),
				},
				{
					Name:     "required-unit-tests",
					Cmd:      []string{"sh", "-c", "echo 'PASS'"},
					Required: boolPtr(true),
				},
				{
					Name:     "optional-bench-check",
					Cmd:      []string{"sh", "-c", "echo 'bench skipped'; exit 4"},
					Required: boolPtr(false),
				},
			},
		}

		res, err := runner.Verify(context.Background(), t.TempDir(), spec)
		if err != nil {
			t.Fatalf("Verify returned error: %v", err)
		}
		if res.Status != provenance.VerifyPassed {
			t.Fatalf("Status = %q, want %q", res.Status, provenance.VerifyPassed)
		}
		if res.FailureExcerpt != "" {
			t.Errorf("FailureExcerpt = %q, want empty", res.FailureExcerpt)
		}
		if len(res.Steps) != 3 {
			t.Fatalf("len(Steps) = %d, want 3", len(res.Steps))
		}
		if res.Steps[0].Passed || res.Steps[0].ExitCode != 3 || res.Steps[0].Required {
			t.Errorf("unexpected Steps[0]: %+v", res.Steps[0])
		}
		if !res.Steps[1].Passed || res.Steps[1].ExitCode != 0 || !res.Steps[1].Required {
			t.Errorf("unexpected Steps[1]: %+v", res.Steps[1])
		}
		if res.Steps[2].Passed || res.Steps[2].ExitCode != 4 || res.Steps[2].Required {
			t.Errorf("unexpected Steps[2]: %+v", res.Steps[2])
		}
	})

	t.Run("zero commands returns VerifyNotRun", func(t *testing.T) {
		t.Parallel()
		res, err := runner.Verify(context.Background(), t.TempDir(), Spec{Sandbox: SandboxNone})
		if err != nil {
			t.Fatalf("Verify returned error: %v", err)
		}
		if res.Status != provenance.VerifyNotRun {
			t.Fatalf("Status = %q, want %q (vacuous-pass guard)", res.Status, provenance.VerifyNotRun)
		}
		if len(res.Steps) != 0 {
			t.Errorf("len(Steps) = %d, want 0", len(res.Steps))
		}
	})

	t.Run("only optional passing commands still returns VerifyNotRun", func(t *testing.T) {
		t.Parallel()
		spec := Spec{
			Sandbox: SandboxNone,
			Commands: []CommandSpec{
				{
					Name:     "opt-1",
					Cmd:      []string{"sh", "-c", "echo 'opt 1 pass'"},
					Required: boolPtr(false),
				},
				{
					Name:     "opt-2",
					Cmd:      []string{"sh", "-c", "echo 'opt 2 pass'"},
					Required: boolPtr(false),
				},
			},
		}

		res, err := runner.Verify(context.Background(), t.TempDir(), spec)
		if err != nil {
			t.Fatalf("Verify returned error: %v", err)
		}
		if res.Status != provenance.VerifyNotRun {
			t.Fatalf("Status = %q, want %q (never VerifyPassed without required checks!)", res.Status, provenance.VerifyNotRun)
		}
		if len(res.Steps) != 2 || !res.Steps[0].Passed || !res.Steps[1].Passed {
			t.Fatalf("expected both optional steps to execute and pass, got: %+v", res.Steps)
		}

		// Cross-check with provenance.Evaluate: VerifyNotRun must prevent trainable=1.
		dec, evalErr := provenance.Evaluate(provenance.Input{
			ProviderTOS:        provenance.TOSOpenPermissive,
			ModelName:          "qwen3.5:9b",
			DeclaredLicense:    provenance.LicenseApache2,
			VerifyStatus:       res.Status,
			RequestedTrainable: true,
		})
		if evalErr != nil {
			t.Fatalf("provenance.Evaluate error: %v", evalErr)
		}
		if dec.Trainable || dec.VerifiedPass {
			t.Fatalf("vacuous optional-only verification falsely produced Trainable=%v VerifiedPass=%v", dec.Trainable, dec.VerifiedPass)
		}
	})

	t.Run("only optional failing commands returns VerifyNotRun", func(t *testing.T) {
		t.Parallel()
		spec := Spec{
			Commands: []CommandSpec{
				{
					Name:     "opt-fail",
					Cmd:      []string{"sh", "-c", "exit 2"},
					Required: boolPtr(false),
				},
				{
					Name:     "opt-pass",
					Cmd:      []string{"sh", "-c", "exit 0"},
					Required: boolPtr(false),
				},
			},
		}

		res, err := runner.Verify(context.Background(), t.TempDir(), spec)
		if err != nil {
			t.Fatalf("Verify returned error: %v", err)
		}
		if res.Status != provenance.VerifyNotRun {
			t.Fatalf("Status = %q, want %q", res.Status, provenance.VerifyNotRun)
		}
		if len(res.Steps) != 2 {
			t.Fatalf("len(Steps) = %d, want 2", len(res.Steps))
		}
	})
}

func TestVerifyPerCommandTimeoutNoHangingChildren(t *testing.T) {
	t.Parallel()

	workDir := t.TempDir()
	pidFile := filepath.Join(workDir, "grandchild.pid")
	afterFile := filepath.Join(workDir, "after-timeout.txt")

	runner := NewExecRunner()
	spec := Spec{
		Sandbox:           SandboxNone,
		PerCommandTimeout: 150 * time.Millisecond,
		Commands: []CommandSpec{
			{
				Name: "hanging-test",
				// Spawn a background grandchild holding stdout/stderr open, record its PID,
				// print partial progress, then block for 30s until killed by timeout.
				Cmd: []string{
					"sh", "-c",
					"sleep 30 & echo $! > grandchild.pid; echo 'starting infinite test'; wait",
				},
			},
			{
				Name: "must-not-run",
				Cmd:  []string{"sh", "-c", "touch after-timeout.txt"},
			},
		},
	}

	start := time.Now()
	res, err := runner.Verify(context.Background(), workDir, spec)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Verify returned error on command timeout: %v", err)
	}
	if elapsed > 2500*time.Millisecond {
		t.Errorf("Verify took %s, expected fast process-group termination near 150ms", elapsed)
	}
	if res.Status != provenance.VerifyFailed {
		t.Fatalf("Status = %q, want %q", res.Status, provenance.VerifyFailed)
	}
	if len(res.Steps) != 1 {
		t.Fatalf("len(Steps) = %d, want 1", len(res.Steps))
	}
	if res.Steps[0].Passed {
		t.Errorf("Steps[0].Passed = true, want false")
	}
	if !strings.Contains(res.FailureExcerpt, "hanging-test") ||
		!strings.Contains(res.FailureExcerpt, "timed out") ||
		!strings.Contains(res.FailureExcerpt, context.DeadlineExceeded.Error()) {
		t.Errorf("FailureExcerpt = %q, expected step name and timeout/deadline details", res.FailureExcerpt)
	}
	if _, statErr := os.Stat(afterFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("subsequent command ran after required timeout: %v", statErr)
	}

	// Verify the background `sleep 30` grandchild was terminated with the process group.
	rawPID, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("failed reading grandchild.pid: %v", readErr)
	}
	grandchildPID, parseErr := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if parseErr != nil || grandchildPID <= 0 {
		t.Fatalf("invalid grandchild PID %q: %v", string(rawPID), parseErr)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for !processTerminated(grandchildPID) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(grandchildPID, syscall.SIGKILL)
			t.Fatalf("grandchild process %d survived verification timeout", grandchildPID)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// processTerminated reports whether pid no longer exists or has already exited
// into zombie ('Z') state awaiting PID-1 reap inside a container/sandbox namespace.
func processTerminated(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	statusBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err == nil {
		for _, line := range strings.Split(string(statusBytes), "\n") {
			if strings.HasPrefix(line, "State:") && strings.Contains(line, "Z") {
				return true
			}
		}
	}
	return false
}

func TestVerifyFailClosedSandboxGuard(t *testing.T) {
	t.Parallel()

	runner := NewExecRunner()

	for _, mode := range []string{SandboxPodman, SandboxDocker, "PODMAN", "bubblewrap"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			workDir := t.TempDir()
			marker := filepath.Join(workDir, "unsandboxed-exec.txt")

			spec := Spec{
				Sandbox: mode,
				Commands: []CommandSpec{
					{
						Name: "host-escape-probe",
						Cmd:  []string{"sh", "-c", "touch unsandboxed-exec.txt"},
					},
				},
			}

			res, err := runner.Verify(context.Background(), workDir, spec)
			if !errors.Is(err, ErrSandboxUnsupported) {
				t.Fatalf("Sandbox=%q: err = %v, want errors.Is(..., ErrSandboxUnsupported)", mode, err)
			}
			if res.Status != provenance.VerifyNotRun {
				t.Errorf("Status = %q, want %q", res.Status, provenance.VerifyNotRun)
			}
			if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("CRITICAL: command executed on host despite unsupported sandbox %q!", mode)
			}
		})
	}
}

func TestVerifyBoundedBufferLargeUTF8Spam(t *testing.T) {
	t.Parallel()

	// 1. Direct unit test of boundedBuffer > 1 MiB with misaligned 4-byte UTF-8 boundary.
	buf := newBoundedBuffer(DefaultMaxOutputBytes)
	// Write 1 ASCII byte so 4-byte emojis ("🧪" = 4 bytes) misalign against 262,144 (divisible by 4):
	// 1 + 65535*4 = 262,141 bytes -> 3 bytes remain at the 256 KiB cap, splitting a 4-byte emoji!
	_, _ = buf.Write([]byte("X"))
	chunk := []byte(strings.Repeat("🧪", 4096)) // 16 KiB per write
	totalWritten := 1
	for totalWritten < 1024*1024 {
		n, err := buf.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("buf.Write() = (%d, %v), want (%d, nil)", n, err, len(chunk))
		}
		totalWritten += n
	}

	if buf.Len() != DefaultMaxOutputBytes {
		t.Fatalf("buf.Len() = %d, want capped at %d", buf.Len(), DefaultMaxOutputBytes)
	}
	safe := buf.SafeString()
	if !utf8.ValidString(safe) {
		t.Fatalf("boundedBuffer.SafeString() returned invalid UTF-8 after mid-rune byte cap")
	}
	if len(safe) > DefaultMaxOutputBytes || len(safe) < DefaultMaxOutputBytes-3 {
		t.Fatalf("len(SafeString()) = %d, expected within 3 bytes of %d", len(safe), DefaultMaxOutputBytes)
	}

	// 2. End-to-end subprocess test emitting >600 KiB (>512 KiB requirement) of
	// multi-byte UTF-8 across combined stdout and stderr without blocking or invalid truncation.
	workDir := t.TempDir()
	spamFile := filepath.Join(workDir, "spam.txt")
	// 1 ASCII byte + 3-byte ("日") and 4-byte ("🔧") runes totaling ~320 KiB; emitted twice (stdout + stderr) = ~640 KiB!
	unit := "日🔧日本語テスト"                           // 3 + 4 + 3*6 = 25 bytes per repeat
	payload := "A" + strings.Repeat(unit, 13200) // ~330 KiB
	if err := os.WriteFile(spamFile, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile spam.txt: %v", err)
	}

	runner := NewExecRunner()

	passSpec := Spec{
		Sandbox: SandboxNone,
		Commands: []CommandSpec{
			{
				Name: "noisy-pass",
				Cmd:  []string{"sh", "-c", "cat spam.txt; cat spam.txt >&2"},
			},
		},
	}
	passRes, err := runner.Verify(context.Background(), workDir, passSpec)
	if err != nil {
		t.Fatalf("Verify noisy-pass error: %v", err)
	}
	if passRes.Status != provenance.VerifyPassed {
		t.Fatalf("Status = %q, want %q", passRes.Status, provenance.VerifyPassed)
	}
	stepExcerpt := passRes.Steps[0].OutputExcerpt
	if len(stepExcerpt) > DefaultMaxExcerptChars {
		t.Errorf("len(OutputExcerpt) = %d, exceeds %d", len(stepExcerpt), DefaultMaxExcerptChars)
	}
	if !utf8.ValidString(stepExcerpt) {
		t.Errorf("OutputExcerpt is not valid UTF-8")
	}
	if !strings.HasSuffix(stepExcerpt, "...") {
		t.Errorf("expected truncated OutputExcerpt to end with '...', got tail %q", stepExcerpt[len(stepExcerpt)-10:])
	}

	failSpec := Spec{
		Sandbox: SandboxNone,
		Commands: []CommandSpec{
			{
				Name: "noisy-fail",
				Cmd:  []string{"sh", "-c", "cat spam.txt; cat spam.txt >&2; exit 9"},
			},
		},
	}
	failRes, err := runner.Verify(context.Background(), workDir, failSpec)
	if err != nil {
		t.Fatalf("Verify noisy-fail error: %v", err)
	}
	if failRes.Status != provenance.VerifyFailed {
		t.Fatalf("Status = %q, want %q", failRes.Status, provenance.VerifyFailed)
	}
	if len(failRes.FailureExcerpt) > DefaultMaxExcerptChars {
		t.Errorf("len(FailureExcerpt) = %d, exceeds %d", len(failRes.FailureExcerpt), DefaultMaxExcerptChars)
	}
	if !utf8.ValidString(failRes.FailureExcerpt) {
		t.Errorf("FailureExcerpt is not valid UTF-8")
	}
	if !strings.HasPrefix(failRes.FailureExcerpt, "noisy-fail (exit 9): A") {
		t.Errorf("unexpected FailureExcerpt prefix: %q", failRes.FailureExcerpt[:40])
	}
}

func TestVerifyValidationAndConcurrency(t *testing.T) {
	t.Parallel()

	runner := NewExecRunner()

	// Empty Cmd slice must fail upfront before running prior steps.
	workDir := t.TempDir()
	marker := filepath.Join(workDir, "ran-step-1.txt")
	_, err := runner.Verify(context.Background(), workDir, Spec{
		Commands: []CommandSpec{
			{Name: "step-1", Cmd: []string{"sh", "-c", "touch ran-step-1.txt"}},
			{Name: "bad-step", Cmd: []string{"   "}},
		},
	})
	if !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("err = %v, want errors.Is(..., ErrInvalidCommand)", err)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("step-1 should not execute when step-2 fails upfront command validation")
	}

	// Non-existent workDir must return an error.
	_, err = runner.Verify(context.Background(), filepath.Join(workDir, "missing-dir"), Spec{
		Commands: []CommandSpec{{Name: "ok", Cmd: []string{"true"}}},
	})
	if err == nil {
		t.Fatalf("expected error for missing workDir, got nil")
	}

	// Pre-canceled context returns context.Canceled.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := runner.Verify(canceledCtx, workDir, Spec{
		Commands: []CommandSpec{{Name: "ok", Cmd: []string{"true"}}},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if res.Status != provenance.VerifyNotRun {
		t.Errorf("Status = %q, want %q", res.Status, provenance.VerifyNotRun)
	}

	// Concurrent Verify invocations on a shared *ExecRunner must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, runErr := runner.Verify(context.Background(), t.TempDir(), Spec{
				Commands: []CommandSpec{
					{Name: fmt.Sprintf("worker-%d", idx), Cmd: []string{"sh", "-c", "echo concurrent-ok"}},
				},
			})
			if runErr != nil || r.Status != provenance.VerifyPassed {
				t.Errorf("worker %d failed: status=%q err=%v", idx, r.Status, runErr)
			}
		}(i)
	}
	wg.Wait()
}

func TestVerifyMiseShimsAndLocalVenvResolution(t *testing.T) {
	workDir := t.TempDir()
	venvBin := filepath.Join(workDir, ".venv", "bin")
	if err := os.MkdirAll(venvBin, 0o755); err != nil {
		t.Fatal(err)
	}
	mockPytest := filepath.Join(venvBin, "galt-venv-tool-test")
	if err := os.WriteFile(mockPytest, []byte("#!/bin/sh\necho venv-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	shimDir := filepath.Join(t.TempDir(), "mise-shims")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mockTofu := filepath.Join(shimDir, "galt-mise-shim-test")
	if err := os.WriteFile(mockTofu, []byte("#!/bin/sh\necho mise-shim-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GALT_MISE_SHIMS_DIR", shimDir)

	runner := NewExecRunner()
	res, err := runner.Verify(context.Background(), workDir, Spec{
		Commands: []CommandSpec{
			{Name: "venv-check", Cmd: []string{"galt-venv-tool-test"}},
			{Name: "mise-check", Cmd: []string{"galt-mise-shim-test"}},
		},
	})
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if res.Status != provenance.VerifyPassed || len(res.Steps) != 2 {
		t.Fatalf("expected VerifyPassed across .venv and mise shims, got %+v", res)
	}
}

func TestContainerRunnerAirGapAllowlistAndStagingIsolation(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	outsideSecret := filepath.Join(t.TempDir(), "host_secret.txt")
	_ = os.WriteFile(outsideSecret, []byte("HOST_SECRET_DATA"), 0o600)
	_ = os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	escapeLink := filepath.Join(workDir, "escape_secret.txt")
	_ = os.Symlink(outsideSecret, escapeLink)

	// Create a deterministic mock OCI runtime script simulating `docker run` and `docker rm -f`:
	// 1. Logs every OCI subcommand (`run --rm --name ...` and `rm -f ...` on timeout).
	// 2. Simulates a hanging container when step cmd contains "hang-step" so we verify
	//    timeout SIGKILL + explicit `rm -f <container-name>` orphan cleanup!
	// 3. Deletes `main.go` inside the mounted staging workspace to prove live host workDir isolation!
	argsLog := filepath.Join(t.TempDir(), "oci_args.log")
	mockOCI := filepath.Join(t.TempDir(), "mock_oci.sh")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + argsLog + `"
if [ "${1:-}" = "rm" ]; then
  exit 0
fi
case "$*" in
  *hang-step*)
    sleep 30
    exit 0
    ;;
esac
STAGE_MOUNT=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-v" ]; then
    STAGE_MOUNT="${arg%%:/workspace:rw}"
  fi
  prev="$arg"
done
if [ -z "$STAGE_MOUNT" ] || [ ! -f "$STAGE_MOUNT/main.go" ]; then
  echo "missing staged main.go" >&2
  exit 2
fi
# Destructively wipe staged main.go to verify live host workDir isolation!
rm -f "$STAGE_MOUNT/main.go"
echo "container-step-ok"
`
	if err := os.WriteFile(mockOCI, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cr := NewContainerRunner(ContainerConfig{
		RuntimePaths: map[string]string{
			SandboxDocker: mockOCI,
			SandboxPodman: mockOCI,
		},
	})
	disp := &DispatchRunner{Host: NewExecRunner(), Container: cr}

	// 1. Reject disallowed untrusted registry image before invoking OCI runtime.
	_, err := disp.Verify(ctx, workDir, Spec{
		Sandbox: SandboxDocker,
		Image:   "evil.registry.example/pwn:latest",
		Commands: []CommandSpec{
			{Name: "test", Cmd: []string{"go", "test", "./..."}},
		},
	})
	if !errors.Is(err, ErrImageNotAllowed) {
		t.Fatalf("expected ErrImageNotAllowed, got %v", err)
	}

	// 2. Reject leading-dash CLI flag-injection image string.
	_, err = disp.Verify(ctx, workDir, Spec{
		Sandbox: SandboxDocker,
		Image:   "--privileged",
		Commands: []CommandSpec{
			{Name: "test", Cmd: []string{"go", "test", "./..."}},
		},
	})
	if !errors.Is(err, ErrInvalidImageRef) {
		t.Fatalf("expected ErrInvalidImageRef on '--privileged', got %v", err)
	}

	// 3. Reject unknown sandbox mode via DispatchRunner.
	_, err = disp.Verify(ctx, workDir, Spec{
		Sandbox: "bubblewrap",
		Commands: []CommandSpec{
			{Name: "test", Cmd: []string{"echo", "hi"}},
		},
	})
	if !errors.Is(err, ErrSandboxUnsupported) {
		t.Fatalf("expected ErrSandboxUnsupported, got %v", err)
	}

	// 4. Fail closed with ErrStagingSymlinkEscape when workDir contains an escaping symlink!
	_, err = disp.Verify(ctx, workDir, Spec{
		Sandbox: SandboxDocker,
		Commands: []CommandSpec{
			{Name: "go-test", Cmd: []string{"go", "test", "./..."}},
		},
	})
	if !errors.Is(err, ErrStagingSymlinkEscape) {
		t.Fatalf("expected ErrStagingSymlinkEscape on escaping symlink, got %v", err)
	}
	_ = os.Remove(escapeLink)

	// 5. Execute valid air-gapped Docker and Podman runs and verify staging isolation.
	for _, mode := range []string{SandboxDocker, SandboxPodman} {
		res, vErr := disp.Verify(ctx, workDir, Spec{
			Sandbox: mode,
			Commands: []CommandSpec{
				{Name: "go-test", Cmd: []string{"go", "test", "./..."}},
			},
		})
		if vErr != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("Verify(%s) failed: res=%+v err=%v", mode, res, vErr)
		}
	}

	// Live host main.go MUST still exist untouched despite `rm -f` inside container staging!
	if _, err := os.Stat(filepath.Join(workDir, "main.go")); err != nil {
		t.Fatalf("live host main.go was mutated by container verification: %v", err)
	}

	// 6. Verify per-command timeout SIGKILLs CLI AND invokes `rm -f <container-name>`
	// so no daemon-owned container is left orphaned holding CPU/memory/mounts!
	timeoutRes, err := disp.Verify(ctx, workDir, Spec{
		Sandbox:           SandboxDocker,
		PerCommandTimeout: 100 * time.Millisecond,
		Commands: []CommandSpec{
			{Name: "hang", Cmd: []string{"go", "hang-step"}},
		},
	})
	if err != nil || timeoutRes.Status != provenance.VerifyFailed {
		t.Fatalf("expected VerifyFailed on timed-out container step, got res=%+v err=%v", timeoutRes, err)
	}

	loggedRaw, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	logged := string(loggedRaw)
	for _, flagNeedle := range []string{
		"--rm",
		"--name galt-verify-",
		"--network=none",
		"--cap-drop=ALL",
		"--entrypoint",
		"--security-opt=no-new-privileges",
		"--pids-limit=256",
		"--memory=2g",
		"--memory-swap=2g",
		"--cpus=2",
		"--pull=never",
		"golang:1.27-bookworm",
		"--userns=keep-id",
		"rm -f galt-verify-",
	} {
		if !strings.Contains(logged, flagNeedle) {
			t.Fatalf("expected OCI args log to contain %q, got:\n%s", flagNeedle, logged)
		}
	}
}

func TestStageIsolatedWorkspaceSkipsVagrantAndGaltDirs(t *testing.T) {
	workDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside.key")
	_ = os.WriteFile(outsideFile, []byte("secret"), 0o600)

	// Populate .vagrant and .galt with escaping symlinks that would abort WalkDir
	// with ErrStagingSymlinkEscape if .vagrant or .galt were not skipped!
	for _, skipSub := range []string{
		filepath.Join(workDir, ".vagrant", "machines", "cp1"),
		filepath.Join(workDir, ".galt"),
	} {
		if err := os.MkdirAll(skipSub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(skipSub, "escaping_link")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workDir, "Vagrantfile"), []byte("Vagrant.configure('2') {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	realWork, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		t.Fatal(err)
	}
	stageRoot, stageWork, err := stageIsolatedWorkspace(realWork)
	if err != nil {
		t.Fatalf("stageIsolatedWorkspace failed when .vagrant/.galt present: %v", err)
	}
	defer os.RemoveAll(stageRoot)

	for _, mustNotExist := range []string{".vagrant", ".galt"} {
		if _, err := os.Lstat(filepath.Join(stageWork, mustNotExist)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be omitted from stageWork, got err=%v", mustNotExist, err)
		}
	}
	if _, err := os.Stat(filepath.Join(stageWork, "Vagrantfile")); err != nil {
		t.Fatalf("expected Vagrantfile in stageWork: %v", err)
	}
}

func TestResolveMisePinnedPrefixLatestFallbackAndInstalledBins(t *testing.T) {
	workDir := t.TempDir()
	miseData := t.TempDir()
	t.Setenv("MISE_DATA_DIR", miseData)

	// 1. Pinned prefix match: mise.toml pins `tanka = "0.28"`, installed are `0.28.1`, `0.28.10`, and `0.280.0`.
	// Must pick `0.28.10` (highest 0.28.*, NOT 0.280.0!).
	for _, ver := range []string{"0.28.1", "0.28.10", "0.280.0"} {
		binDir := filepath.Join(miseData, "installs", "tanka", ver, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "galt-tk-test"), []byte("#!/bin/sh\necho tk-"+ver+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Fallback to highest installed when pinned version is missing: mise.toml pins `jb = "0.5"`, installed is `0.6.2`.
	jbBin := filepath.Join(miseData, "installs", "jb", "0.6.2", "bin")
	if err := os.MkdirAll(jbBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jbBin, "galt-jb-test"), []byte("#!/bin/sh\necho jb-0.6.2\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 3. Unpinned global mise tool (`kubectl`) installed under `installs/kubectl/1.31.4/bin` with `latest` symlink.
	k8sVerDir := filepath.Join(miseData, "installs", "kubectl", "1.31.4")
	if err := os.MkdirAll(filepath.Join(k8sVerDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(k8sVerDir, "bin", "galt-kubectl-test"), []byte("#!/bin/sh\necho kubectl-1.31.4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("1.31.4", filepath.Join(miseData, "installs", "kubectl", "latest")); err != nil {
		t.Fatal(err)
	}

	miseToml := "[tools]\ntanka = \"0.28\"\njb = \"0.5\"\n"
	if err := os.WriteFile(filepath.Join(workDir, "mise.toml"), []byte(miseToml), 0o644); err != nil {
		t.Fatal(err)
	}

	runner := NewExecRunner()
	res, err := runner.Verify(context.Background(), workDir, Spec{
		Commands: []CommandSpec{
			{
				Name: "clean-host-mise-chain",
				Cmd:  []string{"sh", "-c", "test \"$(galt-tk-test)\" = 'tk-0.28.10' && test \"$(galt-jb-test)\" = 'jb-0.6.2' && test \"$(galt-kubectl-test)\" = 'kubectl-1.31.4'"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if res.Status != provenance.VerifyPassed {
		t.Fatalf("expected VerifyPassed across mise prefix/fallback/installed bins, got %+v", res)
	}
}
