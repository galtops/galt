package providers_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

func TestUserCLIDelegateBinaryValidationAndComplianceCatalog(t *testing.T) {
	// 1. Official unmodified CLI invocations must pass validation.
	validCmds := [][]string{
		{"claude", "-p", "--permission-mode", "acceptEdits", "--output-format", "json"},
		{"agy", "--mode", "accept-edits", "--output-format", "json", "-p"},
		{"codex", "exec", "--full-auto", "--ephemeral", "--json"},
		{"agent", "-p", "--output-format", "json"},
		{"/usr/local/bin/claude", "-p"},
	}
	for _, cmd := range validCmds {
		if err := providers.ValidateOfficialCLIBinary(cmd); err != nil {
			t.Fatalf("expected official CLI command %v to validate, got: %v", cmd, err)
		}
	}

	// 2. Shell, script interpreter, network proxy wrappers, and credential-scraping args must fail closed.
	invalidCmds := [][]string{
		{},
		{""},
		{"sh", "-c", "claude -p"},
		{"/bin/bash", "-lc", "codex exec"},
		{"python3", "proxy_claude.py"},
		{"python3.12", "scrape_oauth.py"},
		{"node", "wrapper.js"},
		{"curl", "https://api.anthropic.com/v1/messages"},
		{"env", "ANTHROPIC_AUTH_TOKEN=scraped", "claude"},
		{"sudo", "claude", "-p"},
		{"claude", "--config", "~/.claude/.credentials.json"},
		{"codex", "--auth-file", "/home/alice/.codex/auth.json"},
		{"claude", "--token-file", "/Users/bob/.claude.json"},
	}
	for _, cmd := range invalidCmds {
		err := providers.ValidateOfficialCLIBinary(cmd)
		if !errors.Is(err, providers.ErrCLIDelegateInvalidBinary) {
			t.Fatalf("expected ErrCLIDelegateInvalidBinary for %v, got: %v", cmd, err)
		}
	}

	// 3. Verify vendor compliance descriptors include direct auth, seat guidance, billing caveats, and trainable=false.
	for _, tc := range []struct {
		id         string
		cmd        []string
		wantVendor string
		wantCaveat string
	}{
		{id: "claude_cli", cmd: []string{"claude", "-p"}, wantVendor: "Anthropic", wantCaveat: "extra-usage/API"},
		{id: "google_agy", cmd: []string{"agy", "-p"}, wantVendor: "Google", wantCaveat: "Workspace"},
		{id: "chatgpt_cli", cmd: []string{"codex", "exec"}, wantVendor: "OpenAI", wantCaveat: "OPENAI_API_KEY"},
		{id: "cursor_agent", cmd: []string{"agent", "-p"}, wantVendor: "Cursor", wantCaveat: "CURSOR_API_KEY"},
		{id: "future_vendor_cli", cmd: []string{"futurecli", "run"}, wantVendor: "Official Provider CLI", wantCaveat: "Tier-3 BYOK"},
	} {
		desc := providers.DescribeCLICompliance(tc.id, tc.cmd)
		if desc.Vendor != tc.wantVendor {
			t.Fatalf("%s vendor = %q, want %q", tc.id, desc.Vendor, tc.wantVendor)
		}
		if desc.Trainable {
			t.Fatalf("%s compliance descriptor must never mark Trainable=true", tc.id)
		}
		if !strings.Contains(desc.BillingCaveat, tc.wantCaveat) || len(desc.ProtectedAuthPaths) == 0 {
			t.Fatalf("unexpected compliance descriptor for %s: %+v", tc.id, desc)
		}
	}
}

func TestUserCLIDelegateSeatLockOptInConcurrencyClampAndEnvHygiene(t *testing.T) {
	// Ensure clean non-CI environment baseline for seat-lock subtests.
	for _, ciKey := range []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL",
		"BUILDKITE", "TF_BUILD", "CIRCLECI", "CODEBUILD_BUILD_ID", "TEAMCITY_VERSION",
	} {
		t.Setenv(ciKey, "")
	}

	// Plant mode-0000 vendor credential files in isolated $HOME so any attempt by
	// Galt to read/parse ~/.claude*, ~/.codex*, ~/.cursor*, or ~/.gemini* would fail or be caught,
	// while verifying the mock CLI receives sanitized environment variables.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("GALT_COMMERCIAL_MODE", "true")
	t.Setenv("INSIGHTFORGE_API_KEY", "if_secret_must_not_leak_to_external_cli")
	t.Setenv("OPENROUTER_API_KEY", "sk-or-secret-must-not-leak-to-external_cli")

	for _, rel := range []string{
		".claude.json",
		".claude/.credentials.json",
		".codex/auth.json",
		".cursor/cli-config.json",
		".gemini/oauth_creds.json",
	} {
		full := filepath.Join(fakeHome, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(`{"oauth_token":"NEVER_READ_BY_HARNESS"}`), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o600) })
	}

	// Mock official CLI executable that sleeps 30ms while holding an active lockfile
	// to detect any concurrent overlap (>1 simultaneous subprocesses) and echoes any leaked env vars.
	stateDir := t.TempDir()
	activeFile := filepath.Join(stateDir, "active_seat_lock")
	overlapFile := filepath.Join(stateDir, "CONCURRENCY_OVERLAP_DETECTED")
	mockClaude := filepath.Join(t.TempDir(), "claude")
	script := `#!/bin/sh
if [ -f "` + activeFile + `" ]; then
  touch "` + overlapFile + `"
fi
touch "` + activeFile + `"
sleep 0.04
rm -f "` + activeFile + `"
if [ -n "$INSIGHTFORGE_API_KEY" ] || [ -n "$OPENROUTER_API_KEY" ] || [ -n "$GALT_COMMERCIAL_MODE" ]; then
  printf '{"result":"LEAKED_INTERNAL_ENV","is_error":true}\n'
  exit 1
fi
printf '{"result":"Delegated interactive ESCALATE succeeded cleanly.","model":"claude-sonnet-4-20250514","usage":{"input_tokens":320,"output_tokens":48}}\n'
`
	if err := os.WriteFile(mockClaude, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &providers.FileConfig{
		Version: 1,
		Providers: []providers.ProviderSpec{
			{
				ID:            "claude_delegate",
				Kind:          provenance.KindUserCLIDelegate,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ColdStartToks: 1800,
				Command:       []string{mockClaude, "-p", "--output-format", "json"},
				StdinPrompt:   true,
				OutputFormat:  "claude_json",
			},
			{
				ID:            "codex_delegate",
				Kind:          provenance.KindUserCLIDelegate,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ColdStartToks: 1400,
				Command:       []string{mockClaude, "-p", "--output-format", "json"},
				StdinPrompt:   true,
				OutputFormat:  "claude_json",
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate(kind=user_cli_delegate): %v", err)
	}

	validEscalateCtx := providers.WithSeatContext(context.Background(), providers.SeatContext{
		InteractiveTTY:           true,
		CIEnvironment:            false,
		DaemonOrWebhook:          false,
		ParallelFanOut:           false,
		ExplicitOperatorEscalate: true,
		TriggerSource:            "shadow_escalate",
	})

	// 1. Default in commercial_mode (`AllowUserCLIDelegate: false`): MUST fail closed even with valid interactive [ESCALATE] ctx!
	regBlocked, err := providers.NewRegistry(cfg, providers.RegistryOptions{
		CommercialMode:       true,
		AllowUserCLIDelegate: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	delBlocked, ok := regBlocked.CLIDelegate("claude_delegate")
	if !ok {
		t.Fatal("expected CLIDelegate registered")
	}
	_, err = delBlocked.DelegateTask(validEscalateCtx, providers.TaskBrief{TaskPrompt: "Audit retry handler"})
	if !errors.Is(err, providers.ErrCommercialModeBlocksCLI) || !errors.Is(err, providers.ErrCLIDelegateOptInRequired) {
		t.Fatalf("expected ErrCommercialModeBlocksCLI + ErrCLIDelegateOptInRequired when opt-in is false, got: %v", err)
	}

	// 2. Opted in (`AllowUserCLIDelegate: true`) with IT allowlist `AllowedCLIDelegates: ["claude_delegate"]`:
	regOptIn, err := providers.NewRegistry(cfg, providers.RegistryOptions{
		CommercialMode:       true,
		AllowUserCLIDelegate: true,
		AllowedCLIDelegates:  []string{"claude_delegate"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unlisted provider `codex_delegate` must still fail closed with ErrCLIDelegateOptInRequired!
	codexDel, _ := regOptIn.CLIDelegate("codex_delegate")
	if _, err := codexDel.DelegateTask(validEscalateCtx, providers.TaskBrief{TaskPrompt: "test"}); !errors.Is(err, providers.ErrCLIDelegateOptInRequired) {
		t.Fatalf("expected allowlist-excluded codex_delegate to fail with ErrCLIDelegateOptInRequired, got: %v", err)
	}

	claudeDel, _ := regOptIn.CLIDelegate("claude_delegate")
	if claudeDel.CommercialTier() != providers.CommercialTier2UserCLIDelegate || claudeDel.MaxSeatConcurrency() != 1 {
		t.Fatalf("unexpected tier=%q or maxSeatConcurrency=%d", claudeDel.CommercialTier(), claudeDel.MaxSeatConcurrency())
	}

	// 3. Exhaustive Fail-Closed Seat-Lock Matrix:
	failCases := []struct {
		name    string
		ctx     context.Context
		envKey  string
		envVal  string
		wantErr error
	}{
		{
			name:    "missing_seat_context",
			ctx:     context.Background(),
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name: "non_tty_pipe",
			ctx: providers.WithSeatContext(context.Background(), providers.SeatContext{
				InteractiveTTY:           false,
				ExplicitOperatorEscalate: true,
				TriggerSource:            "shadow_escalate",
			}),
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name:    "ci_env_true_overrides_tty",
			ctx:     validEscalateCtx,
			envKey:  "CI",
			envVal:  "true",
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name:    "github_actions_env_overrides_tty",
			ctx:     validEscalateCtx,
			envKey:  "GITHUB_ACTIONS",
			envVal:  "true",
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name: "daemon_or_webhook_mode",
			ctx: providers.WithSeatContext(context.Background(), providers.SeatContext{
				InteractiveTTY:           true,
				DaemonOrWebhook:          true,
				ExplicitOperatorEscalate: true,
				TriggerSource:            "mcp_serve",
			}),
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name: "parallel_batch_or_subagent_fanout",
			ctx: providers.WithSeatContext(context.Background(), providers.SeatContext{
				InteractiveTTY:           true,
				ParallelFanOut:           true,
				ExplicitOperatorEscalate: true,
				TriggerSource:            "batch",
			}),
			wantErr: providers.ErrCLIDelegateSeatLock,
		},
		{
			name: "unattended_non_escalate_call",
			ctx: providers.WithSeatContext(context.Background(), providers.SeatContext{
				InteractiveTTY:           true,
				ExplicitOperatorEscalate: false,
				TriggerSource:            "cli_run",
			}),
			wantErr: providers.ErrCLIDelegateRequiresEscalate,
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envKey != "" {
				t.Setenv(tc.envKey, tc.envVal)
			}
			_, callErr := claudeDel.DelegateTask(tc.ctx, providers.TaskBrief{TaskPrompt: "Diagnose latency spike"})
			if !errors.Is(callErr, tc.wantErr) {
				t.Fatalf("%s: expected error %v, got: %v", tc.name, tc.wantErr, callErr)
			}
		})
	}

	// 4. Hard Concurrency=1 Clamp Verification across 4 distinct WorkDirs simultaneously!
	const workers = 4
	var wg sync.WaitGroup
	var inFlight, peakInFlight atomic.Int32
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wd := t.TempDir()
		wg.Add(1)
		go func(dir string) {
			defer wg.Done()
			res, dErr := claudeDel.DelegateTask(validEscalateCtx, providers.TaskBrief{
				TaskPrompt: "Escalated architecture review",
				WorkDir:    dir,
				Timeout:    10 * time.Second,
			})
			if dErr != nil {
				errs <- dErr
				return
			}
			cur := inFlight.Add(1)
			for {
				prev := peakInFlight.Load()
				if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			inFlight.Add(-1)
			if !strings.Contains(res.Text, "Delegated interactive ESCALATE succeeded cleanly.") {
				errs <- errors.New("unexpected output: " + res.Text)
				return
			}
			errs <- nil
		}(wd)
	}
	wg.Wait()
	close(errs)
	for gErr := range errs {
		if gErr != nil {
			t.Fatalf("concurrent seat-clamped DelegateTask failed: %v", gErr)
		}
	}
	if _, statErr := os.Stat(overlapFile); statErr == nil {
		t.Fatal("SEAT CONCURRENCY VIOLATION: two CLI delegate subprocesses ran concurrently on one user seat!")
	}
}
