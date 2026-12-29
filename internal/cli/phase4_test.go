package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/forge"
)

func TestCLIPhase4ChatForgeAndCartridgeInstallEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "config")
	workDir := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/p4\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\n\nfunc Greeting() string { return \"hi\" }\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	// Stand up a deterministic local OpenAI-compatible mock TurnCompleter so
	// `galt chat` exercises multi-turn tool calls, verification, and recipe capture.
	var turnCalls int
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			turnCalls++
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastRole := ""
			if len(body.Messages) > 0 {
				lastRole = body.Messages[len(body.Messages)-1].Role
			}

			w.Header().Set("Content-Type", "application/json")
			if lastRole != "tool" && turnCalls == 1 {
				// Turn 1 step 1: invoke edit_file to update Greeting().
				_, _ = io.WriteString(w, `{
					"model": "qwen3.5:9b",
					"choices": [{
						"finish_reason": "tool_calls",
						"message": {
							"role": "assistant",
							"tool_calls": [{
								"id": "call_1",
								"type": "function",
								"function": {
									"name": "edit_file",
									"arguments": "{\"path\":\"main.go\",\"old_text\":\"return \\\"hi\\\"\",\"new_text\":\"return \\\"hello galt phase4\\\"\"}"
								}
							}]
						}
					}],
					"usage": {"prompt_tokens": 110, "completion_tokens": 35}
				}`)
				return
			}
			_, _ = io.WriteString(w, fmt.Sprintf(`{
				"model": "qwen3.5:9b",
				"choices": [{
					"finish_reason": "stop",
					"message": {
						"role": "assistant",
						"content": "Completed chat turn #%d cleanly."
					}
				}],
				"usage": {"prompt_tokens": 140, "completion_tokens": 22, "prompt_tokens_details": {"cached_tokens": 80}}
			}`, turnCalls))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()

	providersYAML := fmt.Sprintf(`version: 1
defaults:
  primary_local: mock_local
  embed_provider: ""
  embed_model: qwen3-embedding:0.6b
  embed_dim: 4
providers:
  - id: mock_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: %s/v1
    default_model: qwen3.5:9b
    cold_start_toks: 0
  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: true
    base_url: %s/v1
    api_key_env: TEST_OR_KEY
    default_model: deepseek/deepseek-chat
    monthly_cap_usd: 5.0
    input_cost_per_1m_usd: 0.28
    output_cost_per_1m_usd: 0.42
`, mockLLM.URL, mockLLM.URL)
	t.Setenv("TEST_OR_KEY", "sk-or-test-key")
	provFile := filepath.Join(tmp, "providers.yaml")
	if err := os.WriteFile(provFile, []byte(providersYAML), 0o600); err != nil {
		t.Fatalf("write providers.yaml: %v", err)
	}

	runCLI := func(stdinText string, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(stdinText),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	// 1. Initialize config directory and scaffold + load a clean-room Go Cartridge.
	if _, errOut, err := runCLI("", "init", "--config-dir", cfgDir, "--providers", provFile); err != nil {
		t.Fatalf("galt init failed: %v\nstderr: %s", err, errOut)
	}

	srcCartDir := filepath.Join(tmp, "src-cartridges", "lang-go")
	if _, errOut, err := runCLI("", "cartridge", "init", srcCartDir, "--tag", "lang:go", "--name", "lang-go"); err != nil {
		t.Fatalf("cartridge init failed: %v\nstderr: %s", err, errOut)
	}
	manifestPath := filepath.Join(srcCartDir, "cartridge.yaml")
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read scaffolded cartridge.yaml: %v", err)
	}
	withVerify := strings.Replace(
		string(rawManifest),
		"  commands: []",
		"  commands:\n    - name: go-vet\n      cmd: [\"go\", \"vet\", \"./...\"]\n      required: true",
		1,
	)
	if err := os.WriteFile(manifestPath, []byte(withVerify), 0o644); err != nil {
		t.Fatalf("update cartridge.yaml with go vet command: %v", err)
	}
	if _, errOut, err := runCLI("", "cartridge", "load", srcCartDir, "--config-dir", cfgDir, "--no-embed"); err != nil {
		t.Fatalf("cartridge load failed: %v\nstderr: %s", err, errOut)
	}

	// 2. Pack Cartridge bundle, install it into an isolated --dest directory via
	// `galt cartridge install`, verify duplicate rejection without --force, and
	// verify atomic upgrade with --force.
	bundlePath := filepath.Join(tmp, "lang-go.cartridge.tar.gz")
	if _, errOut, err := runCLI("", "cartridge", "pack", srcCartDir, "-o", bundlePath); err != nil {
		t.Fatalf("cartridge pack failed: %v\nstderr: %s", err, errOut)
	}

	installParent := filepath.Join(tmp, "installed-cartridges")
	instJSON, errOut, err := runCLI("", "cartridge", "install", bundlePath, "--dest", installParent, "--config-dir", cfgDir, "--no-embed", "--json")
	if err != nil {
		t.Fatalf("cartridge install failed: %v\nstderr: %s", err, errOut)
	}
	var instRep cartridge.InstallReport
	if uErr := json.Unmarshal([]byte(instJSON), &instRep); uErr != nil {
		t.Fatalf("decode InstallReport JSON: %v\nraw: %s", uErr, instJSON)
	}
	if instRep.ReplacedExisting || instRep.SeededRecipes < 1 {
		t.Fatalf("unexpected first InstallReport: %+v", instRep)
	}

	// Without --force, reinstalling must fail closed with ErrDestinationExists.
	if _, _, dupErr := runCLI("", "cartridge", "install", bundlePath, "--dest", installParent, "--config-dir", cfgDir, "--no-embed"); dupErr == nil {
		t.Fatalf("expected cartridge install without --force to fail on existing destination")
	}

	// With --force, atomic upgrade succeeds and marks ReplacedExisting=true.
	upJSON, errOut, err := runCLI("", "cartridge", "install", bundlePath, "--dest", installParent, "--force", "--config-dir", cfgDir, "--no-embed", "--json")
	if err != nil {
		t.Fatalf("cartridge install --force failed: %v\nstderr: %s", err, errOut)
	}
	if uErr := json.Unmarshal([]byte(upJSON), &instRep); uErr != nil {
		t.Fatalf("decode upgraded InstallReport JSON: %v", uErr)
	}
	if !instRep.ReplacedExisting {
		t.Fatalf("expected ReplacedExisting=true on --force upgrade, got %+v", instRep)
	}

	// 3. Exercise `galt chat` with multi-turn prompts, live tool trace,
	// verification, recipe capture, search, status, provider switch, and /exit.
	chatScript := strings.Join([]string{
		"/status",
		"/verify none",
		"Update Greeting() in main.go to say hello galt phase4",
		"/capture Phase 4 Greeting Recipe",
		"/search Greeting",
		"/provider metered",
		"Confirm the updated greeting text",
		"Summarize our two changes in one line",
		"/compact",
		"/exit",
		"",
	}, "\n")
	chatOut, chatErrOut, err := runCLI(
		chatScript,
		"chat",
		"--config-dir", cfgDir,
		"--work-dir", workDir,
		"--cartridges-dir", installParent,
		"--no-embed",
	)
	if err != nil {
		t.Fatalf("galt chat failed: %v\nstdout:\n%s\nstderr:\n%s", err, chatOut, chatErrOut)
	}

	updatedMain, err := os.ReadFile(filepath.Join(workDir, "main.go"))
	if err != nil {
		t.Fatalf("read updated main.go: %v", err)
	}
	if !strings.Contains(string(updatedMain), "hello galt phase4") {
		t.Fatalf("expected main.go to be edited by galt chat, got:\n%s", string(updatedMain))
	}
	for _, want := range []string{
		"=== Session Status ===",
		"Captured verified recipe",
		"Phase 4 Greeting Recipe",
		"Switched route: provider=auto tier=metered",
		"Compacted history: 6 -> 4 messages",
		"Session summary: 3 turn(s)",
	} {
		if !strings.Contains(chatOut, want) {
			t.Fatalf("expected chat stdout to contain %q, got:\n%s", want, chatOut)
		}
	}
	if !strings.Contains(chatErrOut, "[turn 1] edit_file: ") || !strings.Contains(chatErrOut, "/main.go") {
		t.Fatalf("expected live tool trace on chat stderr, got:\n%s", chatErrOut)
	}

	// 4. Exercise `galt forge sockets --json` and `galt forge train --dry-run --json`.
	sockJSON, errOut, err := runCLI("", "cartridge", "sockets", "--json")
	if err != nil {
		t.Fatalf("galt forge sockets failed: %v\nstderr: %s", err, errOut)
	}
	var sc forge.SocketsConfig
	if uErr := json.Unmarshal([]byte(sockJSON), &sc); uErr != nil || len(sc.Sockets) < 3 {
		t.Fatalf("unexpected forge sockets JSON (err=%v): %s", uErr, sockJSON)
	}

	installedGoDir := filepath.Join(installParent, "lang-go")
	trainJSON, errOut, err := runCLI(
		"",
		"cartridge", "train", installedGoDir,
		"--config-dir", cfgDir,
		"--dry-run",
		"--json",
	)
	if err != nil {
		t.Fatalf("galt forge train --dry-run failed: %v\nstderr: %s", err, errOut)
	}
	var trainRep forge.TrainReport
	if uErr := json.Unmarshal([]byte(trainJSON), &trainRep); uErr != nil {
		t.Fatalf("decode TrainReport JSON: %v\nraw: %s", uErr, trainJSON)
	}
	if !trainRep.DryRun || !trainRep.Attestation.CleanRoomVerified || trainRep.Attestation.RecordCount < 2 {
		t.Fatalf("unexpected dry-run TrainReport: %+v", trainRep)
	}

	// 5. Exercise `--no-shield` on `galt run --dry-run` and `--no-shield --auto-escalate-streak 1` on `galt chat`.
	dryWithShield, errOut, err := runCLI(
		"",
		"run",
		"--config-dir", cfgDir,
		"--cartridges-dir", installParent,
		"--tag", "lang:go",
		"--prompt", "Preview default shield route",
		"--no-embed",
		"--dry-run",
	)
	if err != nil || !strings.Contains(dryWithShield, "QuotaShield: openrouter") {
		t.Fatalf("expected QuotaShield: openrouter in default dry-run (err=%v, stderr=%s):\n%s", err, errOut, dryWithShield)
	}

	dryNoShield, errOut, err := runCLI(
		"",
		"run",
		"--config-dir", cfgDir,
		"--cartridges-dir", installParent,
		"--tag", "lang:go",
		"--prompt", "Preview bypassed shield route",
		"--no-shield",
		"--no-embed",
		"--dry-run",
	)
	if err != nil {
		t.Fatalf("galt run --no-shield --dry-run failed: %v\nstderr: %s", err, errOut)
	}
	if strings.Contains(dryNoShield, "QuotaShield:") || !strings.Contains(dryNoShield, "metered quota-shield bypassed") {
		t.Fatalf("expected QuotaShield omitted and bypass reason reported under --no-shield, got:\n%s", dryNoShield)
	}

	noShieldChatOut, noShieldChatErr, err := runCLI(
		"/status\n/exit\n",
		"chat",
		"--config-dir", cfgDir,
		"--work-dir", workDir,
		"--cartridges-dir", installParent,
		"--no-shield",
		"--auto-escalate-streak", "1",
		"--no-embed",
	)
	if err != nil {
		t.Fatalf("galt chat --no-shield --auto-escalate-streak 1 failed: %v\nstderr: %s", err, noShieldChatErr)
	}
	if !strings.Contains(noShieldChatOut, "bypassed (Local $0 -> Frontier CLI, skipping OpenRouter)") ||
		!strings.Contains(noShieldChatOut, "after 1 unsatisfactory turns") {
		t.Fatalf("expected /status to reflect --no-shield and --auto-escalate-streak 1, got:\n%s", noShieldChatOut)
	}

	// 6. Verify running `galt chat --warmup` from an external repository directory
	// (with NO local .env in that repo) authenticates cleanly using <config-dir>/.env!
	authSawBearer := false
	authLocalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-if-global-config-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"No API key provided"}}`))
			return
		}
		authSawBearer = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-auth-ok","model":"qwen3.8:27b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ready"}}],"usage":{"prompt_tokens":420,"completion_tokens":1}}`))
	}))
	defer authLocalSrv.Close()

	extCfgDir := filepath.Join(tmp, "global-auth-cfg")
	seedEnvFile := filepath.Join(tmp, "seed-galt.env")
	seedEnvText := fmt.Sprintf("INSIGHTFORGE_API_KEY=sk-if-global-config-key\nINSIGHTFORGE_BASE_URL=%s/v1\nINSIGHTFORGE_EMBED_DIM=4\n", authLocalSrv.URL)
	if err := os.WriteFile(seedEnvFile, []byte(seedEnvText), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runCLI("", "init", "--config-dir", extCfgDir, "--env-file", seedEnvFile); err != nil {
		t.Fatalf("init with seed env failed: %v\nstderr: %s", err, errOut)
	}
	// Remove seedEnvFile completely to prove <extCfgDir>/.env was persisted (0600)
	// and works from a totally separate directory like ~/Documents/PersonalRepos/kubeClusterTest!
	_ = os.Remove(seedEnvFile)
	if fi, sErr := os.Stat(filepath.Join(extCfgDir, ".env")); sErr != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected %s/.env created with 0600 permissions, got fi=%v err=%v", extCfgDir, fi, sErr)
	}

	// Also install bundle into <extCfgDir>/cartridges with NO --dest or --cartridges-dir flag!
	if _, errOut, err := runCLI("", "cartridge", "install", bundlePath, "--config-dir", extCfgDir, "--no-embed"); err != nil {
		t.Fatalf("default-dest cartridge install failed: %v\nstderr: %s", err, errOut)
	}
	if _, sErr := os.Stat(filepath.Join(extCfgDir, "cartridges", "lang-go", "cartridge.yaml")); sErr != nil {
		t.Fatalf("expected cartridge installed into %s/cartridges/lang-go by default: %v", extCfgDir, sErr)
	}

	externalRepoDir := filepath.Join(tmp, "kubeClusterTest")
	if err := os.MkdirAll(externalRepoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, _ := os.Getwd()
	if err := os.Chdir(externalRepoDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	_, extChatErr, err := runCLI(
		"exit\n",
		"chat",
		"--config-dir", extCfgDir,
		"--warmup",
		"--no-embed",
	)
	if err != nil {
		t.Fatalf("external repo galt chat --warmup failed: %v\nstderr:\n%s", err, extChatErr)
	}
	if !authSawBearer || strings.Contains(extChatErr, "HTTP 401") || !strings.Contains(extChatErr, "ready (") {
		t.Fatalf("expected external repo galt chat --warmup to authenticate via <config-dir>/.env, got authSawBearer=%v stderr:\n%s", authSawBearer, extChatErr)
	}
}
