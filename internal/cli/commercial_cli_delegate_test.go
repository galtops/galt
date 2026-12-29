package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

// TestCommercialModeTier2UserCLIDelegateGuardrailsAndProvenance verifies the 3-tier
// commercial execution policy when `commercial_mode: true` AND `allow_user_cli_delegate: true`:
//   - Fails closed when TTY is absent, CI=true, daemon/MCP mode is active, batch fan-out runs,
//     or an execution is not an explicit operator `[ESCALATE]` / `/escalate` handoff.
//   - Emits the one-line operator compliance notice on first opt-in and surfaces
//     Tier-2 seat policy, max_concurrency=1, and vendor compliance caveats in
//     `providers capabilities` and `providers capabilities --json`.
//   - Permits interactive 1-human-1-seat TTY `[ESCALATE]` (Shadow Mode) and `/escalate` (Chat),
//     passing pruned/scrubbed context with zero access to vendor auth files (`~/.claude*`, `~/.codex*`, etc.),
//     and strictly enforces `trainable = false` (`Proprietary-NoTrain`) in SQLite.
func TestCommercialModeTier2UserCLIDelegateGuardrailsAndProvenance(t *testing.T) {
	ctx := context.Background()
	for _, ciKey := range []string{
		"CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL",
		"BUILDKITE", "TF_BUILD", "CIRCLECI", "CODEBUILD_BUILD_ID", "TEAMCITY_VERSION",
	} {
		t.Setenv(ciKey, "")
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	cfgDir := filepath.Join(fakeHome, ".config", brand.AppName)
	t.Setenv(brand.HomeEnvVar, cfgDir)

	// Plant unreadable (0000) vendor CLI credential files in $HOME to prove the
	// harness never reads, parses, or forwards vendor OAuth/cookie files.
	for _, rel := range []string{
		".claude.json",
		".claude/.credentials.json",
		".codex/auth.json",
		".cursor/cli-config.json",
		".gemini/oauth_creds.json",
	} {
		p := filepath.Join(fakeHome, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{"accessToken":"DO_NOT_TOUCH"}`), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	}

	// Mock official `claude` CLI binary that counts invocations, verifies raw secrets
	// were scrubbed before handoff, and writes valid Go code during Shadow/Chat escalation.
	cliCountFile := filepath.Join(t.TempDir(), "claude_invocations.log")
	cliPromptLog := filepath.Join(t.TempDir(), "claude_prompts.log")
	mockClaudeBin := filepath.Join(t.TempDir(), "claude")
	claudeScript := `#!/bin/sh
prompt="$(cat)"
echo "invoked" >> "` + cliCountFile + `"
printf '%s\n---\n' "$prompt" >> "` + cliPromptLog + `"
if [ -f "svc.go" ]; then
  cat << 'EOF' > svc.go
package svc

func ComputeBackoff(attempt int) int {
	if attempt < 0 {
		attempt = 0
	}
	return (1 << attempt) * 50
}
EOF
fi
printf '{"result":"Applied bounded bit-shift backoff via user-authenticated Claude CLI seat.","model":"claude-sonnet-4-20250514","usage":{"input_tokens":410,"output_tokens":65}}\n'
`
	if err := os.WriteFile(mockClaudeBin, []byte(claudeScript), 0o755); err != nil {
		t.Fatal(err)
	}

	cliInvocations := func() int {
		raw, err := os.ReadFile(cliCountFile)
		if err != nil {
			return 0
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) == 1 && lines[0] == "" {
			return 0
		}
		return len(lines)
	}

	// Mock Tier-1 Local OSS inference server.
	var localCalls atomic.Int32
	failLocalVet := atomic.Bool{}
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		localCalls.Add(1)
		var body struct {
			Messages []providers.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		last := body.Messages[len(body.Messages)-1]

		if last.Role == "tool" {
			_, _ = w.Write([]byte(`{"id":"loc-done","model":"qwen3.5:9b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Staged local draft for ComputeBackoff."}}],"usage":{"prompt_tokens":140,"completion_tokens":20}}`))
			return
		}
		if failLocalVet.Load() {
			badArgs, _ := json.Marshal(map[string]string{
				"path":    "svc.go",
				"content": "package svc\nfunc ComputeBackoff(attempt int) int { return BROKEN_IDENT }\n",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "loc-bad",
				"model": "qwen3.5:9b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":       "call_bad",
							"type":     "function",
							"function": map[string]any{"name": "write_file", "arguments": string(badArgs)},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 25},
			})
			return
		}
		if strings.Contains(last.Content, "CHAT_TURN") || strings.Contains(last.Content, "still wrong") || strings.Contains(last.Content, "FOLLOWUP_AFTER_TAINT") {
			_, _ = w.Write([]byte(`{"id":"loc-chat","model":"qwen3.5:9b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Local chat response."}}],"usage":{"prompt_tokens":95,"completion_tokens":15}}`))
			return
		}

		draftArgs, _ := json.Marshal(map[string]string{
			"path":    "svc.go",
			"content": "package svc\n\nfunc ComputeBackoff(attempt int) int {\n\treturn (attempt + 1) * 10\n}\n",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "loc-draft",
			"model": "qwen3.5:9b",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":       "call_draft",
						"type":     "function",
						"function": map[string]any{"name": "write_file", "arguments": string(draftArgs)},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 28},
		})
	}))
	defer localSrv.Close()

	provYAML := `version: 1
defaults:
  primary_local: local_oss
providers:
  - id: local_oss
    kind: local
    backend: vllm
    tos_class: open_permissive
    enabled: true
    base_url: "` + localSrv.URL + `/v1"
    default_model: "qwen3.5:9b"

  - id: claude_seat
    kind: user_cli_delegate
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1800
    command: ["` + mockClaudeBin + `", "-p", "--output-format", "json"]
    stdin_prompt: true
    output_format: claude_json

  - id: anthropic_byok
    kind: metered_api
    byok: true
    api_format: anthropic_messages
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: "https://api.anthropic.com/v1"
    api_key_env: ANTHROPIC_API_KEY
    default_model: "claude-sonnet-4-20250514"
    monthly_cap_usd: 0.0
`
	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	if err := os.WriteFile(provSrc, []byte(provYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	runApp := func(interactiveTTY bool, stdin string, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:               strings.NewReader(stdin),
			Stdout:              &outBuf,
			Stderr:              &errBuf,
			ForceInteractiveTTY: interactiveTTY,
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	if _, _, err := runApp(false, "", "init", "--providers", provSrc, "--commercial", "--no-seed"); err != nil {
		t.Fatalf("galt init --commercial: %v", err)
	}
	// Opt in to Tier-2 user_cli_delegate AND intentionally configure `subscription_cli: 4`
	// to prove commercial_mode hard-clamps Tier-2 concurrency strictly to 1!
	policyYAML := `version: 1
commercial_mode: true
allow_user_cli_delegate: true
allowed_cli_delegates:
  - claude_seat
concurrency:
  local_single_gpu: 2
  cloud_api: 4
  subscription_cli: 4
`
	if err := os.WriteFile(filepath.Join(cfgDir, "policy.yaml"), []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ensure no ANTHROPIC_API_KEY is set so Tier-2 `claude_seat` is the sole frontier candidate.
	if err := os.WriteFile(filepath.Join(cfgDir, ".env"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. First Opt-In Compliance Notice & `providers capabilities [--json]` IT/Security Audit:
	capTableOut, capStderr1, err := runApp(true, "", "providers", "capabilities")
	if err != nil {
		t.Fatalf("providers capabilities failed: %v", err)
	}
	if !strings.Contains(capStderr1, "[compliance] Tier-2 user_cli_delegate active (claude_seat)") {
		t.Fatalf("expected one-line compliance notice on first opt-in stderr, got:\n%s", capStderr1)
	}
	for _, want := range []string{
		"tier1_local_oss",
		"tier2_user_cli_delegate",
		"tier3_byok_enterprise_api",
		"1-human-1-seat(TTY+[ESCALATE]-only,cap=1,no-train)",
		"Tier-2 CLI Delegate Compliance Audit:",
		"Anthropic meters third-party harness traffic",
	} {
		if !strings.Contains(capTableOut, want) {
			t.Fatalf("providers capabilities output missing %q:\n%s", want, capTableOut)
		}
	}

	// Second call must NOT re-emit the one-line notice (ack persisted), and `--json` must expose max_concurrency=1!
	capJSONOut, capStderr2, err := runApp(true, "", "providers", "capabilities", "--json")
	if err != nil {
		t.Fatalf("providers capabilities --json failed: %v", err)
	}
	if strings.Contains(capStderr2, "[compliance]") {
		t.Fatalf("expected one-line compliance notice only once per config-dir opt-in, got:\n%s", capStderr2)
	}
	var audit struct {
		CommercialMode       bool `json:"commercial_mode"`
		AllowUserCLIDelegate bool `json:"allow_user_cli_delegate"`
		Providers            []struct {
			ID           string                         `json:"id"`
			Enabled      bool                           `json:"enabled"`
			Capabilities providers.ResolvedCapabilities `json:"capabilities"`
		} `json:"providers"`
	}
	if err := json.Unmarshal([]byte(capJSONOut), &audit); err != nil {
		t.Fatalf("decode capabilities --json: %v", err)
	}
	if !audit.CommercialMode || !audit.AllowUserCLIDelegate {
		t.Fatalf("unexpected audit flags: %+v", audit)
	}
	foundClaudeAudit := false
	for _, p := range audit.Providers {
		if p.ID == "claude_seat" {
			foundClaudeAudit = true
			// Even though policy.yaml set subscription_cli: 4, commercial_mode MUST clamp MaxConcurrency strictly to 1!
			if !p.Enabled || p.Capabilities.MaxConcurrency != 1 || p.Capabilities.Compliance == nil || p.Capabilities.Compliance.Trainable {
				t.Fatalf("expected claude_seat enabled=true, max_concurrency=1, trainable=false, got: %+v", p)
			}
		}
	}
	if !foundClaudeAudit {
		t.Fatal("claude_seat missing from capabilities --json")
	}

	// Scaffold Go Cartridge with `go vet ./...` verification.
	cartDir := t.TempDir()
	goCart := filepath.Join(cartDir, "lang-go")
	if _, _, err := runApp(false, "", "cartridge", "init", goCart, "--tag", "lang:go"); err != nil {
		t.Fatal(err)
	}
	manPath := filepath.Join(goCart, "cartridge.yaml")
	rawMan, _ := os.ReadFile(manPath)
	_ = os.WriteFile(manPath, []byte(strings.Replace(string(rawMan), "commands: []", "commands:\n    - name: go-vet\n      cmd: [\"go\", \"vet\", \"./...\"]", 1)), 0o644)
	if _, _, err := runApp(false, "", "cartridge", "load", goCart, "--no-embed"); err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/svc\n\ngo 1.23\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "svc.go"), []byte("package svc\n\nfunc ComputeBackoff(attempt int) int {\n\treturn 0\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "incident.log"), []byte("ERROR timeout with OPENAI_API_KEY=sk-proj- RawCustomerToken9988776655443322 and database_password=\"TopSecret2026!\"\n"), 0o644)

	// Verify WorkspaceTools blocks direct reads of nested vendor CLI credential files inside a workspace!
	_ = os.MkdirAll(filepath.Join(workDir, ".claude"), 0o700)
	_ = os.WriteFile(filepath.Join(workDir, ".claude", "credentials.json"), []byte(`{"oauth":"secret"}`), 0o600)
	_ = os.WriteFile(filepath.Join(workDir, ".claude.json"), []byte(`{"oauth":"secret"}`), 0o600)
	_ = os.MkdirAll(filepath.Join(workDir, ".codex"), 0o700)
	_ = os.WriteFile(filepath.Join(workDir, ".codex", "auth.json"), []byte(`{"oauth":"secret"}`), 0o600)

	wt, err := agent.NewWorkspaceTools(workDir, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, credRel := range []string{".claude.json", ".claude/credentials.json", ".codex/auth.json"} {
		out, rErr := wt.Call(ctx, "read_file", `{"path":"`+credRel+`"}`)
		if rErr != nil || !strings.Contains(out, "REDACTED_CREDENTIAL_FILE") {
			t.Fatalf("expected WorkspaceTools.read_file(%q) to block vendor CLI credential file, got out=%q err=%v", credRel, out, rErr)
		}
	}
	if wt.SensitiveReadsBlocked() != 3 {
		t.Fatalf("SensitiveReadsBlocked = %d, want 3", wt.SensitiveReadsBlocked())
	}

	// 2. Fail-Closed Guardrail Enforcement Across Non-TTY, CI, Unattended Run, Auto-Escalation & Batch:

	// 2a. Direct `galt run --provider claude_seat` (even on interactive TTY!) MUST fail closed with ErrCLIDelegateRequiresEscalate!
	if _, _, err := runApp(true, "", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--provider", "claude_seat", "--mode", "apply", "--no-embed", "--prompt", "Direct call"); !errors.Is(err, providers.ErrCLIDelegateRequiresEscalate) {
		t.Fatalf("expected direct --provider claude_seat without [ESCALATE] to fail with ErrCLIDelegateRequiresEscalate, got: %v", err)
	}

	// 2b. Non-TTY (`interactiveTTY=false`) Shadow Mode `ESCALATE` MUST fail closed with ErrCLIDelegateSeatLock!
	if _, _, err := runApp(false, "ESCALATE\n", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--mode", "shadow", "--work-dir", workDir, "--no-embed", "--prompt", "Fix ComputeBackoff"); !errors.Is(err, providers.ErrCLIDelegateSeatLock) {
		t.Fatalf("expected non-TTY shadow ESCALATE to fail closed with ErrCLIDelegateSeatLock, got: %v", err)
	}

	// 2c. `CI=true` Shadow Mode `ESCALATE` (even on interactiveTTY=true!) MUST fail closed with ErrCLIDelegateSeatLock!
	t.Setenv("CI", "true")
	listCIOut, _, _ := runApp(true, "", "providers", "list")
	if !strings.Contains(listCIOut, "BLOCKED (seat-lock: CI)") {
		t.Fatalf("expected providers list under CI=true to show BLOCKED (seat-lock: CI), got:\n%s", listCIOut)
	}
	if _, _, err := runApp(true, "ESCALATE\n", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--mode", "shadow", "--work-dir", workDir, "--no-embed", "--prompt", "Fix ComputeBackoff"); !errors.Is(err, providers.ErrCLIDelegateSeatLock) {
		t.Fatalf("expected CI=true shadow ESCALATE to fail closed with ErrCLIDelegateSeatLock, got: %v", err)
	}
	t.Setenv("CI", "")

	// 2d. Silent autonomous verification-failure loop (`--mode apply --agent --verify`) MUST NOT silently invoke Tier-2 CLI!
	failLocalVet.Store(true)
	_, _, autoVerifyErr := runApp(true, "", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--mode", "apply", "--agent", "--verify", "--work-dir", workDir, "--no-embed", "--prompt", "Fix ComputeBackoff")
	if autoVerifyErr == nil {
		t.Fatal("expected broken local vet without Tier-3 BYOK API to fail verification rather than silently invoking Tier-2 CLI")
	}
	failLocalVet.Store(false)
	_ = os.WriteFile(filepath.Join(workDir, "svc.go"), []byte("package svc\n\nfunc ComputeBackoff(attempt int) int {\n\treturn 0\n}\n"), 0o644)

	// 2e. `galt batch --architect claude_seat` MUST fail closed with ErrCLIDelegateSeatLock!
	if _, _, err := runApp(true, "", "batch", "--cartridges-dir", cartDir, "--architect", "claude_seat", "--work-dir", workDir, "--no-embed", "--goal", "Fan out across repo"); !errors.Is(err, providers.ErrCLIDelegateSeatLock) {
		t.Fatalf("expected batch --architect claude_seat to fail closed with ErrCLIDelegateSeatLock, got: %v", err)
	}

	// 2f. `galt mcp serve --transport http` (daemon/webhook mode) calling `galt_run_specialist`
	//     with `tier: "architect"` MUST fail closed via 1-human-1-seat lock even if ForceInteractiveTTY=true!
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe loopback port: %v", err)
	}
	mcpAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	mcpCtx, cancelMCP := context.WithCancel(ctx)
	defer cancelMCP()
	mcpDone := make(chan error, 1)
	go func() {
		var outB, errB bytes.Buffer
		mcpApp := &cli.App{
			Stdin:               strings.NewReader(""),
			Stdout:              &outB,
			Stderr:              &errB,
			ForceInteractiveTTY: true,
		}
		mcpDone <- mcpApp.Run(mcpCtx, []string{"mcp", "serve", "--transport", "http", "--listen", mcpAddr, "--cartridges-dir", cartDir})
	}()

	var ts *mcp.Toolset
	for attempt := 0; attempt < 30; attempt++ {
		ts, err = mcp.ConnectToolset(ctx, &mcp.ToolsetConfig{
			Version: 1,
			Servers: []mcp.ServerSpec{{
				ID:           "daemon-audit",
				Transport:    mcp.TransportStreamableHTTP,
				URL:          fmt.Sprintf("http://%s/mcp", mcpAddr),
				AllowedTools: []string{mcp.ToolRunSpecialist},
			}},
		}, mcp.ToolsetOptions{})
		if err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil || ts == nil {
		t.Fatalf("connect MCP daemon toolset: %v", err)
	}
	_, mcpCallErr := ts.CallTool(ctx, mcp.ToolRunSpecialist, `{"capability_tag":"lang:go","prompt":"Run via daemon","tier":"architect"}`)
	_ = ts.Close()
	cancelMCP()
	<-mcpDone
	if mcpCallErr == nil || !strings.Contains(mcpCallErr.Error(), "1-human-1-seat lock") {
		t.Fatalf("expected MCP daemon tools/call tier=architect to fail closed via 1-human-1-seat lock, got: %v", mcpCallErr)
	}

	if got := cliInvocations(); got != 0 {
		t.Fatalf("expected ZERO CLI invocations across all blocked/non-escalate/daemon/batch paths, got %d!", got)
	}

	// 3. Valid 1-Human-1-Seat Interactive TTY Shadow Mode `ESCALATE` -> `APPROVE`:
	shadowOut, shadowErr, err := runApp(
		true,
		"ESCALATE Use negative-attempt guard and bit-shift\nAPPROVE\n",
		"run",
		"--cartridges-dir", cartDir,
		"--tag", "lang:go",
		"--mode", "shadow",
		"--verify",
		"--capture-recipe",
		"--work-dir", workDir,
		"--no-embed",
		"--prompt", "Fix ComputeBackoff using incident.log",
	)
	if err != nil {
		t.Fatalf("interactive TTY shadow ESCALATE -> APPROVE failed: %v\nstdout:\n%s\nstderr:\n%s", err, shadowOut, shadowErr)
	}
	if got := cliInvocations(); got != 1 {
		t.Fatalf("expected exactly 1 CLI invocation after interactive shadow ESCALATE, got %d", got)
	}
	for _, want := range []string{
		"Escalated Frontier Proposal (via claude_seat/",
		"Verification: passed (verified_pass=true)",
		"tos_class=proprietary proprietary_lineage=true license=Proprietary-NoTrain trainable=false",
	} {
		if !strings.Contains(shadowOut, want) {
			t.Fatalf("shadow ESCALATE report missing %q:\n%s", want, shadowOut)
		}
	}

	// Verify the prompt passed to `claude` was pre-redacted (zero raw database_password or .claude contents!).
	rawSentPrompts, _ := os.ReadFile(cliPromptLog)
	if strings.Contains(string(rawSentPrompts), "TopSecret2026!") || strings.Contains(string(rawSentPrompts), "DO_NOT_TOUCH") || strings.Contains(string(rawSentPrompts), `"oauth":"secret"`) {
		t.Fatalf("SECRET OR CREDENTIAL LEAK in delegated CLI brief:\n%s", string(rawSentPrompts))
	}

	// 4. Interactive TTY `galt chat`:
	//    - Silent dissatisfaction streak ("still wrong" x 2) MUST NOT silently invoke Tier-2 CLI.
	//    - Explicit `/escalate` MUST invoke Tier-2 CLI once and taint subsequent local turns!
	chatInput := strings.Join([]string{
		"CHAT_TURN initial draft",
		"that is still wrong",
		"still wrong redo this",
		"/escalate Deliver authoritative architectural explanation",
		"/verify on",
		"FOLLOWUP_AFTER_TAINT",
		"/capture Tainted Followup Pattern",
		"/exit",
	}, "\n") + "\n"
	chatOut, chatStderr, err := runApp(true, chatInput, "chat", "--cartridges-dir", cartDir, "--tag", "lang:go", "--work-dir", workDir, "--no-warmup", "--no-embed")
	if err != nil {
		t.Fatalf("interactive TTY chat /escalate failed: %v\nstderr:\n%s", err, chatStderr)
	}
	// Invocations must be 2 total (1 from Shadow ESCALATE + 1 from explicit `/escalate`, 0 from auto-escalate streak!).
	if got := cliInvocations(); got != 2 {
		t.Fatalf("expected 2 total CLI invocations (1 shadow ESCALATE + 1 chat /escalate, 0 auto-streak), got %d", got)
	}
	if !strings.Contains(chatOut, "Applied bounded bit-shift backoff via user-authenticated Claude CLI seat.") {
		t.Fatalf("expected /escalate output in chat stdout:\n%s", chatOut)
	}

	// 5. Inspect SQLite directly to prove ADR-001 Clean-Room Taint (`trainable = false`, `Proprietary-NoTrain`)
	//    on BOTH `claude_seat` executions AND the downstream `FOLLOWUP_AFTER_TAINT` local turn + captured recipe!
	st, err := store.Open(ctx, store.Config{
		Path: filepath.Join(cfgDir, brand.DefaultDBFileName),
	})
	if err != nil {
		t.Fatalf("open sqlite store for provenance audit: %v", err)
	}
	defer st.Close()

	var claudeRecipes, taintedLocalFollowupRecipes int
	hits, err := st.SearchRecipes(ctx, store.SearchQuery{Text: "ComputeBackoff OR Tainted Followup", CapabilityTag: "lang:go", Limit: 10})
	if err != nil {
		t.Fatalf("SearchRecipes: %v", err)
	}
	for _, h := range hits {
		switch {
		case h.Recipe.OriginProvider == "claude_seat":
			if h.Recipe.Trainable || !h.Recipe.ProprietaryLineage || h.Recipe.TOSClass != provenance.TOSProprietary || h.Recipe.SourceLicense != provenance.LicenseProprietaryNoTrain {
				t.Fatalf("ADR-001 VIOLATION on delegated CLI recipe: %+v", h.Recipe)
			}
			claudeRecipes++
		case strings.Contains(h.Recipe.Title, "Tainted Followup Pattern"):
			// Even though FOLLOWUP_AFTER_TAINT ran on local_oss (qwen3.5:9b Apache-2.0) and passed `go vet`,
			// prior `/escalate` via Tier-2 claude_seat MUST transitively lock it to trainable=false!
			if h.Recipe.Trainable || !h.Recipe.ProprietaryLineage || h.Recipe.SourceLicense != provenance.LicenseProprietaryNoTrain {
				t.Fatalf("ADR-001 TRANSITIVE TAINT VIOLATION on post-escalate local recipe: %+v", h.Recipe)
			}
			taintedLocalFollowupRecipes++
		}
	}
	if claudeRecipes == 0 || taintedLocalFollowupRecipes == 0 {
		t.Fatalf("expected both claude_seat recipe (%d) and transitive-tainted local followup recipe (%d) in SQLite",
			claudeRecipes, taintedLocalFollowupRecipes)
	}

	// Confirm SQLite clean-room training queries return ZERO claude_seat or tainted executions/recipes!
	cleanExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	for _, e := range cleanExecs {
		if e.ProviderID == "claude_seat" || strings.Contains(e.PromptText, "FOLLOWUP_AFTER_TAINT") {
			t.Fatalf("ADR-001 TRAINING LEAK in clean-room executions: %+v", e)
		}
	}
	cleanRecipes, err := st.ListCleanRoomTrainingRecipes(ctx, "", 100)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingRecipes: %v", err)
	}
	for _, r := range cleanRecipes {
		if r.OriginProvider == "claude_seat" || strings.Contains(r.Title, "Tainted Followup Pattern") {
			t.Fatalf("ADR-001 TRAINING LEAK in clean-room recipes: %+v", r)
		}
	}

	// Verify Router.RecommendedConcurrency hard-clamps Tier-2 CLI delegate to 1
	// even when policy.yaml sets `concurrency.subscription_cli: 4`!
	polParsed, err := policy.LoadOrDefault(filepath.Join(cfgDir, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	fileParsed, err := providers.LoadConfigFile(filepath.Join(cfgDir, "providers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	regParsed, err := providers.NewRegistry(fileParsed, providers.RegistryOptions{
		CommercialMode:       polParsed.CommercialModeEnabled(),
		AllowUserCLIDelegate: polParsed.UserCLIDelegateEnabled(),
		AllowedCLIDelegates:  polParsed.AllowedCLIDelegates,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtParsed, err := router.New(router.Config{
		Store:         st,
		Registry:      regParsed,
		Policy:        polParsed,
		CartridgeDirs: []string{cartDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotConc := rtParsed.RecommendedConcurrency(ctx, store.ProviderRecord{ID: "claude_seat", Kind: provenance.KindSubscriptionCLI}, "claude_seat"); gotConc != 1 {
		t.Fatalf("Router.RecommendedConcurrency(claude_seat) = %d, want hard-clamped 1!", gotConc)
	}

	// Verify export training excludes 100% of claude_seat and tainted session outputs!
	exportDir := filepath.Join(t.TempDir(), "export")
	exportOut, _, err := runApp(false, "", "export", "training", "--out", exportDir, "--format", "chatml")
	if err != nil {
		t.Fatalf("export training: %v", err)
	}
	if !strings.Contains(exportOut, "Exported 0 ") {
		_ = filepath.WalkDir(exportDir, func(path string, d os.DirEntry, wErr error) error {
			if wErr == nil && !d.IsDir() {
				b, _ := os.ReadFile(path)
				if strings.Contains(string(b), "claude_seat") || strings.Contains(string(b), "user-authenticated Claude CLI seat") || strings.Contains(string(b), "Tainted Followup Pattern") {
					t.Fatalf("ADR-001 TRAINING LEAK: delegated CLI output appeared in training export %s!", path)
				}
			}
			return nil
		})
	}
}
