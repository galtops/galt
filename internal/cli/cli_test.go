package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/tokenizer"
)

func TestCLIEndToEndPipeline(t *testing.T) {
	ctx := context.Background()
	// Isolate test from any exported INSIGHTFORGE_* variables in parent shell env.
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")
	t.Setenv("INSIGHTFORGE_EMBED_MODEL", "")
	t.Setenv("INSIGHTFORGE_EMBED_DIM", "")

	// Mock local InsightForge OpenAI-compatible server (embeddings + chat completions).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/embeddings":
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			type item struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			data := make([]item, len(req.Input))
			for i := range req.Input {
				vec := make([]float32, 1024)
				vec[0] = 0.9
				vec[1] = float32(i + 1)
				data[i] = item{Index: i, Embedding: vec}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  data,
			})

		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{
				"id": "cmpl-cli-1",
				"model": "qwen3.8:27b",
				"choices": [{
					"index": 0,
					"finish_reason": "stop",
					"message": {"role": "assistant", "content": "func RetryHTTP(ctx context.Context) error { return nil }"}
				}],
				"usage": {
					"prompt_tokens": 280,
					"completion_tokens": 42,
					"prompt_tokens_details": {"cached_tokens": 190}
				},
				"x_insightforge": {"resolved_model": "qwen3.8:27b", "raw_mode": true}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgDir := filepath.Join(t.TempDir(), "galt-cfg")
	envFile := filepath.Join(t.TempDir(), ".env")
	envContent := "INSIGHTFORGE_API_KEY=fb_live_mock\nINSIGHTFORGE_BASE_URL=" + srv.URL + "/v1\n"
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	now := time.Date(2026, 12, 23, 21, 0, 0, 0, time.UTC)
	runCmd := func(args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(""),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return now },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	// 1. galt init (auto-detects INSIGHTFORGE_API_KEY from --env-file)
	out, _, err := runCmd("init", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt init failed: %v", err)
	}
	if !strings.Contains(out, "primary_local=insightforge_local") || !strings.Contains(out, "1024 dims") {
		t.Fatalf("unexpected init output:\n%s", out)
	}

	// 2. galt providers list (checks active/disabled/BYOK status; claude_cli must NOT have hardcoded 2027-01-02 expiry!)
	out, _, err = runCmd("providers", "list", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt providers list failed: %v", err)
	}
	for _, want := range []string{"insightforge_local", "google_agy", "cursor_agent", "ACTIVE", "claude_cli", "openrouter", "DISABLED", "chatgpt_api", "anthropic_api", "google_gemini_api", "cursor_cloud_api"} {
		if !strings.Contains(out, want) {
			t.Fatalf("providers list missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "until 2027-01-02") {
		t.Fatalf("claude_cli must have # expires_at commented out by default:\n%s", out)
	}

	// Advance clock past 2027-01-02T23:59:59Z and verify claude_cli stays ACTIVE out of the box,
	// while uncommenting `# expires_at:` in providers.yaml still enforces EXPIRED (2027-01-02)!
	now = time.Date(2027, 1, 3, 12, 0, 0, 0, time.UTC)
	outStillActive, _, err := runCmd("providers", "list", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt providers list (2027-01-03 default) failed: %v", err)
	}
	if strings.Contains(outStillActive, "EXPIRED") {
		t.Fatalf("expected claude_cli not to expire on 2027-01-03 by default:\n%s", outStillActive)
	}
	provInitPath := filepath.Join(cfgDir, "providers.yaml")
	rawInitProv, err := os.ReadFile(provInitPath)
	if err != nil {
		t.Fatalf("read initial providers.yaml: %v", err)
	}
	uncommentedProv := strings.Replace(string(rawInitProv), `# expires_at: "2027-01-02T23:59:59Z"`, `expires_at: "2027-01-02T23:59:59Z"`, 1)
	if err := os.WriteFile(provInitPath, []byte(uncommentedProv), 0o600); err != nil {
		t.Fatalf("write uncommented expires_at providers.yaml: %v", err)
	}
	outExpired, _, err := runCmd("providers", "list", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt providers list (post-expiry) failed: %v", err)
	}
	if !strings.Contains(outExpired, "EXPIRED (2027-01-02)") {
		t.Fatalf("expected EXPIRED status when expires_at is uncommented:\n%s", outExpired)
	}
	if err := os.WriteFile(provInitPath, rawInitProv, 0o600); err != nil {
		t.Fatalf("restore initial providers.yaml: %v", err)
	}
	now = time.Date(2026, 12, 23, 21, 0, 0, 0, time.UTC)

	// 3. galt cartridge load ./cartridges/lang-go (with flags after positional arg!)
	langGoPath := filepath.Join("..", "..", "cartridges", "lang-go")
	out, _, err = runCmd("cartridge", "load", langGoPath, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt cartridge load failed: %v", err)
	}
	if !strings.Contains(out, `Loaded Cartridge "lang-go"`) || !strings.Contains(out, "2 upserted (2 vector-embedded)") {
		t.Fatalf("unexpected cartridge load output:\n%s", out)
	}
	// Reloading the exact same Cartridge is idempotent.
	if _, _, err := runCmd("cartridge", "load", langGoPath, "--config-dir", cfgDir, "--env-file", envFile); err != nil {
		t.Fatalf("idempotent cartridge reload failed: %v", err)
	}

	// 4. galt cache search "error wrapping"
	out, _, err = runCmd("cache", "search", "error wrapping", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("galt cache search failed: %v", err)
	}
	if !strings.Contains(out, "Hybrid FTS5 + sqlite-vec") || !strings.Contains(out, "Wrap errors with context") {
		t.Fatalf("unexpected cache search output:\n%s", out)
	}

	// 5. galt run --dry-run (even with --cartridges-dir="" because cartridge load registered the path!)
	out, _, err = runCmd(
		"run",
		"--tag", "lang:go",
		"--prompt", "Write a context-aware HTTP retry helper",
		"--cartridges-dir", "",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--dry-run",
	)
	if err != nil {
		t.Fatalf("galt run --dry-run failed: %v", err)
	}
	if !strings.Contains(out, "Projected Clean-Room Provenance (DRY-RUN)") || !strings.Contains(out, "insightforge_local") {
		t.Fatalf("unexpected dry-run output:\n%s", out)
	}

	// 6. galt run (live local turn against mock server)
	out, _, err = runCmd(
		"run",
		"--tag", "lang:go",
		"--prompt", "Write a context-aware HTTP retry helper",
		"--provider", "auto",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("galt run failed: %v", err)
	}
	for _, want := range []string{
		"Executed Via: insightforge_local",
		"280 prompt (190 cached) / 42 output",
		"tos_class=open_permissive",
		"license=Apache-2.0",
		"func RetryHTTP",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("live run output missing %q:\n%s", want, out)
		}
	}

	// 7. Subcommand --help returns nil error, and unknown flag fails cleanly.
	if _, _, err := runCmd("run", "--help"); err != nil {
		t.Fatalf("expected subcommand --help to exit cleanly, got %v", err)
	}
	if _, _, err := runCmd("cache", "search", "--unknown-flag", "error wrapping", "--config-dir", cfgDir); err == nil {
		t.Fatal("expected unknown flag on cache search to return error")
	}
	if _, _, err := runCmd("run", "--tag", "lang:go", "--prompt", "test", "--verify", "--config-dir", cfgDir, "--env-file", envFile); err == nil {
		t.Fatal("expected galt run --verify without --work-dir to fail at CLI layer")
	}

	// Verify CAPPED status display when openrouter is enabled with $0.00 monthly cap.
	provPath := filepath.Join(cfgDir, "providers.yaml")
	rawProv, err := os.ReadFile(provPath)
	if err != nil {
		t.Fatalf("read providers.yaml: %v", err)
	}
	cappedYAML := strings.Replace(string(rawProv), "  - id: openrouter\n    kind: metered_api\n    tos_class: proprietary\n    enabled: false", "  - id: openrouter\n    kind: metered_api\n    tos_class: proprietary\n    enabled: true", 1)
	if err := os.WriteFile(provPath, []byte(cappedYAML), 0o600); err != nil {
		t.Fatalf("write capped providers.yaml: %v", err)
	}
	outCapped, _, err := runCmd("providers", "list", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("providers list (capped): %v", err)
	}
	if !strings.Contains(outCapped, "CAPPED ($0.00/$0.00)") {
		t.Fatalf("expected CAPPED ($0.00/$0.00) for enabled $0-cap openrouter:\n%s", outCapped)
	}

	// 8. galt run --verify against a temporary passing Go module promotes trainable=true!
	// Uses a zero-CGO verification Cartridge ("go vet ./..." + "go test ./...") so the test
	// runs identically whether outer `go test` is invoked with CGO_ENABLED=0 or CGO_ENABLED=1 -race.
	verifyCartDir := filepath.Join(t.TempDir(), "go-nocgo-cart")
	_ = os.MkdirAll(verifyCartDir, 0o755)
	_ = os.WriteFile(filepath.Join(verifyCartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: go-nocgo
  version: 0.1.0
  capability_tag: lang:go-nocgo
  description: Zero-CGO verification test specialist
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  escalation_allowed: false
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: go-vet
      cmd: ["go", "vet", "./..."]
      required: true
    - name: go-test
      cmd: ["go", "test", "./..."]
      required: true
`), 0o644)
	_ = os.WriteFile(filepath.Join(verifyCartDir, "system.md"), []byte("Write clean Go."), 0o644)

	if _, _, err := runCmd("cartridge", "load", verifyCartDir, "--config-dir", cfgDir, "--env-file", envFile); err != nil {
		t.Fatalf("load go-nocgo cartridge: %v", err)
	}

	projDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(projDir, "go.mod"), []byte("module example.com/verifytest\n\ngo 1.22\n"), 0o644)
	_ = os.WriteFile(filepath.Join(projDir, "ok_test.go"), []byte("package verifytest\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {}\n"), 0o644)

	outVer, _, err := runCmd(
		"run",
		"--tag", "lang:go-nocgo",
		"--prompt", "Verify Go package cleanly",
		"--verify",
		"--work-dir", projDir,
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("galt run --verify failed: %v\noutput:\n%s", err, outVer)
	}
	if !strings.Contains(outVer, "verified_pass=true") || !strings.Contains(outVer, "trainable=true") {
		t.Fatalf("expected verified clean-room local run to achieve trainable=true:\n%s", outVer)
	}
}

func TestCLIPhase2CommandsEndToEnd(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")
	t.Setenv("INSIGHTFORGE_URL", "")

	// Build a minimal 256-byte GPT-2 byte-level vocabulary so /v1/tokenizer and
	// /v1/tokenize agree to the exact token on arbitrary UTF-8 strings.
	byteVocab := buildMinimal256ByteGPT2Vocab()
	tok, err := tokenizer.New(tokenizer.Spec{
		Model:          "qwen3.5:9b",
		TokenizerModel: "gpt2",
		Tokens:         byteVocab,
		BOSTokenID:     -1,
		EOSTokenID:     -1,
		PadTokenID:     -1,
	})
	if err != nil {
		t.Fatalf("tokenizer.New: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/tokenizer":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":              "qwen3.5:9b",
				"resolved_model":     "qwen3.5:9b",
				"tokenizer_model":    "gpt2",
				"tokenizer_pre":      "qwen35",
				"tokens":             byteVocab,
				"vocab_size":         len(byteVocab),
				"bos_token_id":       -1,
				"eos_token_id":       -1,
				"pad_token_id":       -1,
				"single_gpu_num_ctx": 32768,
			})

		case "/v1/tokenize":
			var req struct {
				Model string `json:"model"`
				Text  string `json:"text"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ids, _ := tok.Encode(req.Text, true)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":          req.Model,
				"count":          len(ids),
				"tokens":         ids,
				"num_ctx":        32768,
				"tokenizer_pre":  "qwen35",
				"tokenizer_type": "gpt2",
			})

		case "/v1/embeddings":
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			type item struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			data := make([]item, len(req.Input))
			for i := range req.Input {
				vec := make([]float32, 1024)
				vec[0] = 0.85
				vec[2] = float32(i + 1)
				data[i] = item{Index: i, Embedding: vec}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})

		case "/v1/chat/completions":
			var req struct {
				Messages []struct {
					Role string `json:"role"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			hasTool := false
			for _, m := range req.Messages {
				if m.Role == "tool" {
					hasTool = true
					break
				}
			}
			if !hasTool {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "tc1",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": `{"path":"mathx.go","old_text":"","new_text":"package verifytest\n\nfunc Add(a, b int) int { return a + b }\n","create_if_missing":true}`,
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 300, "completion_tokens": 55},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "func Add(a, b int) int { return a + b }"},
				}},
				"usage": map[string]any{
					"prompt_tokens":         340,
					"completion_tokens":     24,
					"prompt_tokens_details": map[string]any{"cached_tokens": 290},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgDir := filepath.Join(t.TempDir(), "cfg-p2")
	envFile := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(envFile, []byte("INSIGHTFORGE_API_KEY=fb_live_p2\nINSIGHTFORGE_BASE_URL="+srv.URL+"/v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runCmdCtx := func(c context.Context, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(""),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC) },
		}
		err := app.Run(c, args)
		return outBuf.String(), errBuf.String(), err
	}
	runCmd := func(args ...string) (string, string, error) {
		return runCmdCtx(ctx, args...)
	}

	if _, _, err := runCmd("init", "--config-dir", cfgDir, "--env-file", envFile); err != nil {
		t.Fatalf("init: %v", err)
	}

	// 1. galt cartridge init & cartridge list (9 base cartridges + scaffolded custom:demo)
	scaffoldDir := filepath.Join(t.TempDir(), "custom-demo")
	outInitCart, _, err := runCmd("cartridge", "init", scaffoldDir, "--tag", "custom:demo", "--with-mcp")
	if err != nil {
		t.Fatalf("cartridge init: %v", err)
	}
	if !strings.Contains(outInitCart, `Scaffolded Cartridge "custom-demo"`) || !strings.Contains(outInitCart, "tools.mcp.json") {
		t.Fatalf("unexpected cartridge init output:\n%s", outInitCart)
	}

	baseCartridgesDir := filepath.Join("..", "..", "cartridges")
	outListCart, _, err := runCmd("cartridge", "list", "--cartridges-dir", baseCartridgesDir, "--config-dir", cfgDir)
	if err != nil {
		t.Fatalf("cartridge list: %v", err)
	}
	for _, wantTag := range []string{"lang:go", "lang:python", "lang:rust", "ops:mise", "ops:containers", "ops:linux", "iac:opentofu", "k8s:tanka", "config:ansible"} {
		if !strings.Contains(outListCart, wantTag) {
			t.Fatalf("cartridge list missing base tag %q:\n%s", wantTag, outListCart)
		}
	}

	// 2. galt tokenize --verify-oracle
	outTok, _, err := runCmd("tokenize", "--model", "qwen3.5:9b", "--verify-oracle", "--config-dir", cfgDir, "--env-file", envFile, "func Add(a, b int) int { return a + b }")
	if err != nil {
		t.Fatalf("tokenize --verify-oracle: %v\noutput:\n%s", err, outTok)
	}
	if !strings.Contains(outTok, "Tier Source:    bpe") || !strings.Contains(outTok, "(delta=+0)") {
		t.Fatalf("unexpected tokenize output:\n%s", outTok)
	}

	// 3. galt prune --json
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/verifytest\n\ngo 1.22\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "existing.go"), []byte("package verifytest\n\n// Multiply multiplies two ints.\nfunc Multiply(a, b int) int {\n\tacc := a * b\n\treturn acc\n}\n"), 0o644)

	outPrune, _, err := runCmd("prune", "--work-dir", workDir, "--prompt", "Add helper", "--budget", "1024", "--json", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("prune --json: %v", err)
	}
	var parsedPrune struct {
		UsedTokens   int `json:"used_tokens"`
		BudgetTokens int `json:"budget_tokens"`
	}
	if err := json.Unmarshal([]byte(outPrune), &parsedPrune); err != nil {
		t.Fatalf("decode prune json: %v\nraw:\n%s", err, outPrune)
	}
	if parsedPrune.UsedTokens <= 0 || parsedPrune.UsedTokens > parsedPrune.BudgetTokens {
		t.Fatalf("invalid prune token accounting: %+v", parsedPrune)
	}

	// 4. galt run --agent --verify --capture-recipe
	verifyCartDir := filepath.Join(t.TempDir(), "go-nocgo-p2")
	_ = os.MkdirAll(verifyCartDir, 0o755)
	_ = os.WriteFile(filepath.Join(verifyCartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: go-nocgo-p2
  version: 0.1.0
  capability_tag: lang:go-nocgo
  description: Zero-CGO Phase 2 agent test specialist
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  escalation_allowed: false
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: go-vet
      cmd: ["go", "vet", "./..."]
      required: true
`), 0o644)
	_ = os.WriteFile(filepath.Join(verifyCartDir, "system.md"), []byte("Write clean Go."), 0o644)
	if _, _, err := runCmd("cartridge", "load", verifyCartDir, "--config-dir", cfgDir, "--env-file", envFile); err != nil {
		t.Fatalf("load verifyCartDir: %v", err)
	}

	outAgentRun, _, err := runCmd(
		"run",
		"--tag", "lang:go-nocgo",
		"--prompt", "Add integer addition function in mathx.go",
		"--agent",
		"--prune-budget", "1024",
		"--work-dir", workDir,
		"--verify",
		"--capture-recipe",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("run --agent --verify --capture-recipe: %v\n%s", err, outAgentRun)
	}
	if !strings.Contains(outAgentRun, "turns=2") || !strings.Contains(outAgentRun, "Edited Files: mathx.go") || !strings.Contains(outAgentRun, "Captured ID:") {
		t.Fatalf("unexpected agent run report:\n%s", outAgentRun)
	}

	// 5. galt batch --plan-file
	planPath := filepath.Join(t.TempDir(), "plan.json")
	_ = os.WriteFile(planPath, []byte(`{
  "goal": "Batch dry-run and execution test",
  "units": [
    {"id": "b1", "title": "Inspect mathx", "prompt": "Review mathx.go", "capability_tag": "lang:go-nocgo", "target_files": ["mathx.go"], "tier_hint": "local"}
  ]
}`), 0o644)
	outBatchDry, _, err := runCmd("batch", "--work-dir", workDir, "--plan-file", planPath, "--dry-run", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("batch --dry-run: %v", err)
	}
	if !strings.Contains(outBatchDry, "Dry-Run Summary") {
		t.Fatalf("unexpected batch dry-run output:\n%s", outBatchDry)
	}

	// 6. galt mcp serve --transport http: reject 0.0.0.0, then serve loopback Streamable HTTP!
	if _, _, err := runCmd("mcp", "serve", "--transport", "http", "--listen", "0.0.0.0:9091", "--config-dir", cfgDir, "--env-file", envFile); err == nil {
		t.Fatal("expected non-loopback 0.0.0.0 bind to fail without --allow-non-loopback")
	}

	// Find a free loopback TCP port for live HTTP MCP serving.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe loopback port: %v", err)
	}
	addr := probeLn.Addr().String()
	_ = probeLn.Close()

	mcpCtx, cancelMCP := context.WithCancel(ctx)
	defer cancelMCP()
	mcpErrCh := make(chan error, 1)
	go func() {
		_, _, sErr := runCmdCtx(mcpCtx, "mcp", "serve", "--transport", "http", "--listen", addr, "--config-dir", cfgDir, "--env-file", envFile)
		mcpErrCh <- sErr
	}()

	// Wait briefly for loopback listener startup and connect Galt's own MCP client Toolset!
	var ts *mcp.Toolset
	for attempt := 0; attempt < 25; attempt++ {
		ts, err = mcp.ConnectToolset(ctx, &mcp.ToolsetConfig{
			Version: 1,
			Servers: []mcp.ServerSpec{{
				ID:           "local-galt",
				Transport:    mcp.TransportStreamableHTTP,
				URL:          fmt.Sprintf("http://%s/mcp", addr),
				AllowedTools: []string{mcp.ToolProvidersStatus, mcp.ToolCacheSearch},
			}},
		}, mcp.ToolsetOptions{})
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		cancelMCP()
		t.Fatalf("connect MCP client to `galt mcp serve`: %v", err)
	}
	defer ts.Close()

	provStatusOut, err := ts.CallTool(ctx, mcp.ToolProvidersStatus, `{}`)
	if err != nil {
		t.Fatalf("call galt_providers_status over MCP HTTP: %v", err)
	}
	if !strings.Contains(provStatusOut, "insightforge_local") {
		t.Fatalf("unexpected MCP providers status output:\n%s", provStatusOut)
	}

	searchOut, err := ts.CallTool(ctx, mcp.ToolCacheSearch, `{"query":"integer addition"}`)
	if err != nil {
		t.Fatalf("call galt_cache_search over MCP HTTP: %v", err)
	}
	if !strings.Contains(searchOut, "Add integer addition function") {
		t.Fatalf("expected captured recipe to appear in MCP cache search:\n%s", searchOut)
	}

	_ = ts.Close()
	cancelMCP()
	if srvErr := <-mcpErrCh; srvErr != nil {
		t.Fatalf("mcp serve exited with error: %v", srvErr)
	}
}

func buildMinimal256ByteGPT2Vocab() []string {
	var bs []byte
	var cs []rune
	for b := byte('!'); b <= byte('~'); b++ {
		bs = append(bs, b)
		cs = append(cs, rune(b))
	}
	for b := byte(0xA1); b <= byte(0xAC); b++ {
		bs = append(bs, b)
		cs = append(cs, rune(b))
	}
	for b := int(0xAE); b <= int(0xFF); b++ {
		bs = append(bs, byte(b))
		cs = append(cs, rune(b))
	}
	n := 0
	inBS := func(target byte) bool {
		for _, x := range bs {
			if x == target {
				return true
			}
		}
		return false
	}
	for b := 0; b < 256; b++ {
		if !inBS(byte(b)) {
			bs = append(bs, byte(b))
			cs = append(cs, rune(256+n))
			n++
		}
	}
	vocab := make([]string, 256)
	for i, b := range bs {
		vocab[int(b)] = string(cs[i])
	}
	return vocab
}

func TestCLIAuditFixes_FlagsCommercialInitDotEnvMCPAndShadowReview(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")
	t.Setenv("OPENAI_API_KEY", "")

	byteVocab := buildMinimal256ByteGPT2Vocab()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/tokenizer":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":           "qwen3.5:9b",
				"resolved_model":  "qwen3.5:9b",
				"tokenizer_model": "gpt2",
				"tokenizer_pre":   "qwen35",
				"tokens":          byteVocab,
				"vocab_size":      len(byteVocab),
				"bos_token_id":    -1,
				"eos_token_id":    -1,
				"pad_token_id":    -1,
			})
		case "/v1/chat/completions":
			var body struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			last := body.Messages[len(body.Messages)-1]

			if strings.Contains(last.Content, "Review Brief") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-rev-pass",
					"model": "qwen3.5:9b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "VERDICT: PASS\nVerified shadow fix cleanly."},
					}},
					"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 15},
				})
				return
			}

			toolCount := 0
			for _, m := range body.Messages {
				if m.Role == "tool" {
					toolCount++
				}
			}
			switch toolCount {
			case 0:
				// Step 1: invoke host run_command under --shell prompt!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-shell-1",
					"model": "qwen3.5:9b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "tc_cmd_1",
								"type": "function",
								"function": map[string]any{
									"name":      "run_command",
									"arguments": `{"argv":["echo","probe-ok"],"reason":"check workspace"}`,
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 20},
				})
			case 1:
				// Step 2: stage write_file inside ShadowOverlay!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-write-2",
					"model": "qwen3.5:9b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "tc_write_2",
								"type": "function",
								"function": map[string]any{
									"name":      "write_file",
									"arguments": `{"path":"fix.go","content":"package demo\n\nconst Ready = true\n"}`,
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 25},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-done-3",
					"model": "qwen3.5:9b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "Staged fix.go after shell probe."},
					}},
					"usage": map[string]any{"prompt_tokens": 130, "completion_tokens": 15},
				})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	runApp := func(tty bool, stdin string, args ...string) (string, string, error) {
		var outB, errB bytes.Buffer
		app := &cli.App{
			Stdin:               strings.NewReader(stdin),
			Stdout:              &outB,
			Stderr:              &errB,
			ForceInteractiveTTY: tty,
			NowFunc:             func() time.Time { return time.Date(2027, 2, 1, 10, 0, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outB.String(), errB.String(), err
	}

	// 1. Commercial `galt init --commercial` (both without and with INSIGHTFORGE_API_KEY) + persistConfigDotEnv filtering!
	commOllamaCfg := filepath.Join(t.TempDir(), "comm-ollama")
	if _, _, err := runApp(false, "", "init", "--config-dir", commOllamaCfg, "--commercial", "--no-seed"); err != nil {
		t.Fatalf("galt init --commercial (ollama fallback) failed: %v", err)
	}
	rawCommOllama, _ := os.ReadFile(filepath.Join(commOllamaCfg, "providers.yaml"))
	for _, want := range []string{
		"primary_local: ollama_local",
		"kind: user_cli_delegate",
		"id: openrouter",
		"id: chatgpt_api",
		"id: anthropic_api",
		"id: google_gemini_api",
		"id: xai_grok_api",
		"id: cursor_cloud_api",
		"byok: true",
	} {
		if !strings.Contains(string(rawCommOllama), want) {
			t.Fatalf("commercial providers.yaml (ollama) missing %q:\n%s", want, string(rawCommOllama))
		}
	}

	dirtyDotEnv := filepath.Join(t.TempDir(), "project.env")
	_ = os.WriteFile(dirtyDotEnv, []byte(strings.Join([]string{
		"INSIGHTFORGE_API_KEY=fb_secret_1234",
		"INSIGHTFORGE_BASE_URL=" + srv.URL + "/v1",
		"OPENAI_API_KEY=sk-proj-12345678",
		"GOOGLE_API_KEY=AIzaSy-12345678",
		"GALT_CUSTOM_FLAG=1",
		"DATABASE_URL=postgres://admin:SuperSecret@db.internal:5432/app",
		"STRIPE_SECRET_KEY=sk_live_unrelated_app_secret",
	}, "\n")+"\n"), 0o600)

	commIFCfg := filepath.Join(t.TempDir(), "comm-if")
	if _, _, err := runApp(false, "", "init", "--config-dir", commIFCfg, "--env-file", dirtyDotEnv, "--commercial", "--no-seed"); err != nil {
		t.Fatalf("galt init --commercial (insightforge) failed: %v", err)
	}
	persistedEnvBytes, err := os.ReadFile(filepath.Join(commIFCfg, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	persistedEnv := string(persistedEnvBytes)
	for _, allowed := range []string{"INSIGHTFORGE_API_KEY=", "OPENAI_API_KEY=", "GOOGLE_API_KEY=", "GALT_CUSTOM_FLAG="} {
		if !strings.Contains(persistedEnv, allowed) {
			t.Fatalf("expected persisted .env to keep %q:\n%s", allowed, persistedEnv)
		}
	}
	for _, forbidden := range []string{"DATABASE_URL", "SuperSecret", "STRIPE_SECRET_KEY"} {
		if strings.Contains(persistedEnv, forbidden) {
			t.Fatalf("unrelated project env var %q leaked into global config .env!\n%s", forbidden, persistedEnv)
		}
	}

	// 2. parseInterspersedFlags: negative number literals, "---...", non-swallowed "--", and flag-only subcommand rejection!
	tokOut, _, err := runApp(false, "", "tokenize", "--config-dir", commIFCfg, "--env-file", dirtyDotEnv, "--model", "qwen3.5:9b", "-42", "-3.14", "---divider---")
	if err != nil || !strings.Contains(tokOut, "Tokens:") {
		t.Fatalf("expected tokenize with negative numbers and ---divider--- to succeed (err=%v):\n%s", err, tokOut)
	}
	if _, _, err := runApp(false, "", "run", "--tag", "--", "trailing"); err == nil {
		t.Fatal("expected `run --tag -- trailing` not to swallow '--' as --tag's value")
	}
	for _, badCmd := range [][]string{
		{"init", "--config-dir", filepath.Join(t.TempDir(), "unused"), "extra-arg"},
		{"run", "--tag", "lang:go", "--prompt", "hi", "extra-arg"},
		{"batch", "--work-dir", ".", "--goal", "hi", "extra-arg"},
		{"chat", "--config-dir", commIFCfg, "extra-arg"},
		{"mcp", "serve", "extra-arg"},
		{"export", "training", "--out", filepath.Join(t.TempDir(), "o"), "extra-arg"},
		{"critic", "run", "extra-arg"},
		{"critic", "status", "extra-arg"},
		{"eval", "list", "extra-arg"},
		{"providers", "list", "extra-arg"},
		{"providers", "capabilities", "extra-arg"},
		{"providers", "detect-context", "extra-arg"},
		{"cartridge", "list", "extra-arg"},
		{"cartridge", "sockets", "extra-arg"},
	} {
		if _, _, pErr := runApp(false, "", badCmd...); pErr == nil || !strings.Contains(pErr.Error(), "unexpected positional argument") {
			t.Fatalf("expected %v to reject unexpected trailing positional arg, got: %v", badCmd, pErr)
		}
	}

	// 3. `mcp serve --allow-non-loopback` requires `--auth-token-env`, and `RunSpecialist` requires `work_dir` when `verify=true`!
	if _, _, err := runApp(false, "", "mcp", "serve", "--transport", "http", "--listen", "127.0.0.1:0", "--allow-non-loopback", "--config-dir", commIFCfg); err == nil || !strings.Contains(err.Error(), "auth-token-env") {
		t.Fatalf("expected mcp serve --allow-non-loopback without --auth-token-env to fail, got: %v", err)
	}

	cartDir := t.TempDir()
	demoCart := filepath.Join(cartDir, "lang-go")
	_ = os.MkdirAll(demoCart, 0o755)
	_ = os.WriteFile(filepath.Join(demoCart, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  capability_tag: lang:go
  description: CLI test Go Cartridge
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  escalation_allowed: false
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: check
      cmd: ["true"]
      required: true
`), 0o644)
	_ = os.WriteFile(filepath.Join(demoCart, "system.md"), []byte("Go specialist.\n"), 0o644)

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mcpAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	mcpCtx, cancelMCP := context.WithCancel(ctx)
	defer cancelMCP()
	mcpDone := make(chan error, 1)
	go func() {
		var o, e bytes.Buffer
		mApp := &cli.App{Stdin: strings.NewReader(""), Stdout: &o, Stderr: &e}
		mcpDone <- mApp.Run(mcpCtx, []string{"mcp", "serve", "--transport", "http", "--listen", mcpAddr, "--config-dir", commIFCfg, "--env-file", dirtyDotEnv, "--cartridges-dir", cartDir})
	}()

	var ts *mcp.Toolset
	for attempt := 0; attempt < 25; attempt++ {
		ts, err = mcp.ConnectToolset(ctx, &mcp.ToolsetConfig{
			Version: 1,
			Servers: []mcp.ServerSpec{{
				ID:           "verify-audit",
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
		t.Fatalf("connect MCP toolset: %v", err)
	}
	_, callErr := ts.CallTool(ctx, mcp.ToolRunSpecialist, `{"capability_tag":"lang:go","prompt":"Fix code","verify":true}`)
	_ = ts.Close()
	cancelMCP()
	<-mcpDone
	if callErr == nil || !strings.Contains(callErr.Error(), "work_dir") {
		t.Fatalf("expected galt_run_specialist with verify=true and empty work_dir to fail, got: %v", callErr)
	}

	// 4. Shared *bufio.Reader across `--shell prompt` ("y\n") + `--mode shadow` ("APPROVE\n") + post-turn `--review local`!
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.23\n"), 0o644)
	shadowRevOut, shadowRevErr, err := runApp(
		true,
		"y\nAPPROVE\n",
		"run",
		"--config-dir", commIFCfg,
		"--env-file", dirtyDotEnv,
		"--cartridges-dir", cartDir,
		"--tag", "lang:go",
		"--mode", "shadow",
		"--shell", "prompt",
		"--review", "local",
		"--verify",
		"--no-embed",
		"--work-dir", workDir,
		"--prompt", "Probe with echo and write fix.go",
	)
	if err != nil {
		t.Fatalf("shadow + --shell prompt + --review local failed: %v\nstdout:\n%s\nstderr:\n%s", err, shadowRevOut, shadowRevErr)
	}
	if _, sErr := os.Stat(filepath.Join(workDir, "fix.go")); sErr != nil {
		t.Fatalf("expected approved fix.go written to disk: %v", sErr)
	}
	for _, want := range []string{
		"[shadow] Approved — applied 1 file(s): fix.go",
		"=== Peer Review Verdict: PASS",
	} {
		if !strings.Contains(shadowRevOut, want) {
			t.Fatalf("expected %q in shadow+review output:\n%s", want, shadowRevOut)
		}
	}
}
