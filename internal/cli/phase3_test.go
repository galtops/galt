package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/forge"
)

func TestCLIPhase3CommandsEndToEnd(t *testing.T) {
	ctx := context.Background()

	// Local mock InsightForge server supporting /v1/embeddings and /v1/chat/completions
	// for eval (Cartridge vs Baseline), run (intentional fail -> Critic refinement), and SFT/DPO capture.
	var openRouterCalls int32

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/embeddings":
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			var items []string
			for i := range req.Input {
				items = append(items, fmt.Sprintf(`{"index":%d,"embedding":[0.25,0.25,0.5,0.5]}`, i))
			}
			fmt.Fprintf(w, `{"data":[%s]}`, strings.Join(items, ","))

		case "/v1/chat/completions":
			var req struct {
				Model          string `json:"model"`
				ResponseFormat *struct {
					Type string `json:"type"`
				} `json:"response_format"`
				Messages []struct {
					Role      string `json:"role"`
					Content   string `json:"content"`
					ToolCalls []any  `json:"tool_calls"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")

			// 1. Idle-Time Critic teacher call (json_object response_format).
			if req.ResponseFormat != nil && req.ResponseFormat.Type == "json_object" {
				cand := map[string]any{
					"title":            "Safe positive clamp helper (v2)",
					"intent":           "Clamp negative numbers to zero cleanly",
					"solution_pattern": "func ClampZero(n int) int { if n < 0 { return 0 }; return n }",
					"notes":            "Fixed negative return value bug seen in production failures.",
					"repro_files": map[string]string{
						"go.mod":        "module example.com/criticrepro\n\ngo 1.22\n",
						"clamp.go":      "package criticrepro\n\nfunc ClampZero(n int) int {\n\tif n < 0 {\n\t\treturn 0\n\t}\n\treturn n\n}\n",
						"clamp_test.go": "package criticrepro\n\nimport \"testing\"\n\nfunc TestClampZero(t *testing.T) {\n\tif ClampZero(-5) != 0 || ClampZero(7) != 7 {\n\t\tt.Fatal(\"unexpected clamp\")\n\t}\n}\n",
					},
				}
				rawCand, _ := json.Marshal(cand)
				encodedStr, _ := json.Marshal(string(rawCand))
				fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":180,"completion_tokens":95}}`,
					req.Model, string(encodedStr),
				)
				return
			}

			last := req.Messages[len(req.Messages)-1]
			hasSystem := len(req.Messages) > 0 && req.Messages[0].Role == "system" && strings.TrimSpace(req.Messages[0].Content) != ""

			// 2. Eval benchmark case ("Implement Double(n int) int in calc.go").
			if strings.Contains(req.Messages[len(req.Messages)-1].Content, "Implement Double") ||
				(last.Role == "tool" && strings.Contains(req.Messages[0].Content, "Eval Go Specialist")) ||
				(last.Role == "tool" && !hasSystem) {
				if last.Role == "tool" {
					toks := 90
					if !hasSystem {
						toks = 140
					}
					fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"role":"assistant","content":"Completed calc.go implementation."},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":18}}`,
						req.Model, toks,
					)
					return
				}
				// Cartridge arm edits Double(n) = n*2; unadapted Baseline arm writes buggy n+2!
				newExpr := "return n * 2"
				promptToks := 80
				if !hasSystem {
					newExpr = "return n + 2"
					promptToks = 130
				}
				argsJSON, _ := json.Marshal(map[string]any{
					"path":     "calc.go",
					"old_text": "return 0",
					"new_text": newExpr,
				})
				argsQuoted, _ := json.Marshal(string(argsJSON))
				fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_eval_1","type":"function","function":{"name":"edit_file","arguments":%s}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":%d,"completion_tokens":32}}`,
					req.Model, string(argsQuoted), promptToks,
				)
				return
			}

			// 3. Regular single-turn run (includes a fake secret token to verify forge scrubber!).
			outContent := "Clean-room verified helper using placeholder token sk-live-secret1234567890abcdef1234 for test."
			if strings.Contains(last.Content, "TRIGGER_FAIL") {
				outContent = "Broken candidate that fails workspace test."
			}
			quotedOut, _ := json.Marshal(outContent)
			fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":64,"completion_tokens":24,"prompt_tokens_details":{"cached_tokens":32}}}`,
				req.Model, string(quotedOut),
			)

		default:
			http.NotFound(w, r)
		}
	}))
	defer localSrv.Close()

	// Local mock OpenRouter (`metered_api`) server charging $0.0499 per turn against a $0.05 monthly cap
	// (leaving $0.0001 headroom so Call 2 passes EligibleProviders and is blocked pre-flight by MeteredOpenAIClient!).
	openRouterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&openRouterCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"deepseek/deepseek-chat-v3-0324","choices":[{"message":{"role":"assistant","content":"Proprietary metered API response that must NEVER appear in training exports."},"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":50,"cost":0.0499}}`)
	}))
	defer openRouterSrv.Close()

	rootTmp := t.TempDir()
	cfgDir := filepath.Join(rootTmp, "cfg-p3")
	envFile := filepath.Join(rootTmp, ".env")
	if err := os.WriteFile(envFile, []byte(
		"INSIGHTFORGE_API_KEY=fb_live_p3_testkey123456\n"+
			"OPENROUTER_API_KEY=sk-or-v1-mockkey1234567890\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	providersYAMLPath := filepath.Join(rootTmp, "providers.yaml")
	providersYAML := fmt.Sprintf(`version: 1

defaults:
  primary_local: insightforge_local
  embed_provider: insightforge_local
  embed_model: qwen3-embedding:0.6b
  embed_dim: 4

providers:
  - id: insightforge_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: %q
    api_key_env: INSIGHTFORGE_API_KEY
    default_model: qwen3.5:9b
    dual_gpu_models:
      - qwen3.6:35b
    embed_model: qwen3-embedding:0.6b

  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: true
    base_url: %q
    api_key_env: OPENROUTER_API_KEY
    default_model: deepseek/deepseek-chat-v3-0324
    monthly_cap_usd: 0.05
    input_cost_per_1m_usd: 0.55
    output_cost_per_1m_usd: 2.19
`, localSrv.URL+"/v1", openRouterSrv.URL+"/v1")
	if err := os.WriteFile(providersYAMLPath, []byte(providersYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	runCmd := func(args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(""),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return time.Date(2026, 12, 24, 18, 30, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	if _, _, err := runCmd("init", "--config-dir", cfgDir, "--providers", providersYAMLPath, "--env-file", envFile); err != nil {
		t.Fatalf("galt init: %v", err)
	}

	// Build a self-contained test Cartridge with a seed recipe + eval/cases.yaml suite.
	cartRoot := filepath.Join(rootTmp, "cartridges")
	cartDir := filepath.Join(cartRoot, "go-p3")
	if err := os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: go-p3
  version: 0.1.0
  capability_tag: lang:go-p3
  description: Phase 3 CLI integration Cartridge
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  preferred_local_models:
    - qwen3.5:9b
  escalation_allowed: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
  max_recipe_hints: 3
recipes:
  seed_file: recipes.jsonl
verification:
  sandbox: none
  commands:
    - name: gofmt
      cmd: ["gofmt", "-l", "."]
      required: true
      fail_on_output: true
    - name: go-test
      cmd: ["go", "test", "./..."]
      required: true
eval:
  suite_dir: eval
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("Eval Go Specialist: write clean idiomatic Go."), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "recipes.jsonl"), []byte(
		`{"title":"ClampZero helper","intent":"Clamp negative integers to zero","capability_tag":"lang:go-p3","lang_stack":"go","solution_pattern":"func ClampZero(n int) int { return n }","source_license":"Apache-2.0"}`+"\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "eval", "cases.yaml"), []byte(`version: 1
cases:
  - id: double-int
    description: Implement Double(n int) int returning n * 2
    prompt: "Implement Double(n int) int in calc.go so go test passes."
    max_turns: 4
    files:
      go.mod: |
        module example.com/evalcase

        go 1.22
      calc.go: |
        package evalcase

        func Double(n int) int {
        	return 0
        }
      calc_test.go: |
        package evalcase

        import "testing"

        func TestDouble(t *testing.T) {
        	if got := Double(6); got != 12 {
        		t.Fatalf("Double(6) = %d, want 12", got)
        	}
        }
`), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Test `galt cartridge pack` + `galt cartridge verify --extract`
	bundlePath := filepath.Join(rootTmp, "dist", "go-p3.cartridge.tar.gz")
	outPack, _, err := runCmd("cartridge", "pack", cartDir, "-o", bundlePath)
	if err != nil {
		t.Fatalf("cartridge pack: %v\n%s", err, outPack)
	}
	if !strings.Contains(outPack, `Packed Cartridge Bundle "go-p3"`) || !strings.Contains(outPack, "SHA256SUMS") {
		t.Fatalf("unexpected cartridge pack output:\n%s", outPack)
	}

	extractDir := filepath.Join(rootTmp, "extracted-go-p3")
	outVerifyBundle, _, err := runCmd("cartridge", "verify", bundlePath, "--extract", extractDir)
	if err != nil {
		t.Fatalf("cartridge verify: %v\n%s", err, outVerifyBundle)
	}
	if !strings.Contains(outVerifyBundle, `Verified Cartridge Bundle "go-p3"`) || !strings.Contains(outVerifyBundle, "Extracted To:") {
		t.Fatalf("unexpected cartridge verify output:\n%s", outVerifyBundle)
	}

	// 2. Test `galt eval run --compare-baseline --update-manifest` + `galt eval list`
	outEval, _, err := runCmd(
		"eval", "run", cartDir,
		"--compare-baseline",
		"--update-manifest",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("eval run: %v\n%s", err, outEval)
	}
	if !strings.Contains(outEval, "Cartridge Arm: 1 / 1 passed (100.0%)") ||
		!strings.Contains(outEval, "Baseline Arm:  0 / 1 passed (0.0%)") ||
		!strings.Contains(outEval, "updated eval.metrics in cartridge.yaml") {
		t.Fatalf("unexpected eval run output:\n%s", outEval)
	}

	updatedCart, err := cartridge.Load(cartDir)
	if err != nil {
		t.Fatalf("reload cartridge after --update-manifest: %v", err)
	}
	if updatedCart.Manifest.Eval.Metrics == nil ||
		updatedCart.Manifest.Eval.Metrics["cartridge_pass_rate"] != 1.0 ||
		updatedCart.Manifest.Eval.Metrics["baseline_pass_rate"] != 0.0 {
		t.Fatalf("expected stamped eval.metrics (1.0 vs 0.0), got %+v", updatedCart.Manifest.Eval.Metrics)
	}

	outEvalList, _, err := runCmd("eval", "list", "--tag", "lang:go-p3", "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("eval list: %v", err)
	}
	if !strings.Contains(outEvalList, "lang:go-p3") || !strings.Contains(outEvalList, "1/1 (100%)") {
		t.Fatalf("unexpected eval list output:\n%s", outEvalList)
	}

	// 3. Flag the seeded recipe into review_queue via 2 failed verified runs, then refine via `galt critic`!
	if _, _, err := runCmd("cartridge", "load", cartDir, "--config-dir", cfgDir, "--env-file", envFile); err != nil {
		t.Fatalf("cartridge load: %v", err)
	}

	failWorkDir := filepath.Join(rootTmp, "fail-work")
	_ = os.MkdirAll(failWorkDir, 0o755)
	_ = os.WriteFile(filepath.Join(failWorkDir, "go.mod"), []byte("module example.com/failwork\n\ngo 1.22\n"), 0o644)
	_ = os.WriteFile(filepath.Join(failWorkDir, "broken_test.go"), []byte("package failwork\n\nimport \"testing\"\n\nfunc TestBroken(t *testing.T) { t.Fatal(\"clamp negative failed\") }\n"), 0o644)

	sharedDPOPrompt := "Clamp negative integers to zero TRIGGER_FAIL"
	for i := 0; i < 2; i++ {
		_, _, fErr := runCmd(
			"run",
			"--tag", "lang:go-p3",
			"--provider", "insightforge_local",
			"--prompt", sharedDPOPrompt,
			"--work-dir", failWorkDir,
			"--verify",
			"--sandbox", "none",
			"--config-dir", cfgDir,
			"--env-file", envFile,
		)
		if fErr == nil {
			t.Fatal("expected verification failure on broken workspace")
		}
	}

	outCriticStatusBefore, _, err := runCmd("critic", "status", "--cartridges-dir", cartRoot, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("critic status before: %v", err)
	}
	if !strings.Contains(outCriticStatusBefore, "Pending: 1") {
		t.Fatalf("expected 1 pending review item, got:\n%s", outCriticStatusBefore)
	}

	outCriticDry, _, err := runCmd("critic", "run", "--dry-run", "--cartridges-dir", cartRoot, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("critic run --dry-run: %v", err)
	}
	if !strings.Contains(outCriticDry, "dry_run=true") || !strings.Contains(outCriticDry, "qwen3.6:35b") {
		t.Fatalf("unexpected critic --dry-run output:\n%s", outCriticDry)
	}

	outCriticRun, _, err := runCmd("critic", "run", "--limit", "5", "--cartridges-dir", cartRoot, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("critic run: %v\n%s", err, outCriticRun)
	}
	if !strings.Contains(outCriticRun, "1 promoted") || !strings.Contains(outCriticRun, "v1->v2") || !strings.Contains(outCriticRun, "Apache-2.0") {
		t.Fatalf("unexpected critic run output:\n%s", outCriticRun)
	}

	outCriticStatusAfter, _, err := runCmd("critic", "status", "--cartridges-dir", cartRoot, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("critic status after: %v", err)
	}
	if !strings.Contains(outCriticStatusAfter, "Pending: 0 | In Review: 0 | Resolved: 1") {
		t.Fatalf("expected resolved review queue after critic run:\n%s", outCriticStatusAfter)
	}

	// Also run a passing clean-room task on the same prompt (fixing the workspace test)
	// so we generate both a clean-room SFT execution AND a clean-room DPO (rejected -> chosen) pair!
	passWorkDir := filepath.Join(rootTmp, "pass-work")
	_ = os.MkdirAll(passWorkDir, 0o755)
	_ = os.WriteFile(filepath.Join(passWorkDir, "go.mod"), []byte("module example.com/passwork\n\ngo 1.22\n"), 0o644)
	_ = os.WriteFile(filepath.Join(passWorkDir, "ok_test.go"), []byte("package passwork\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {}\n"), 0o644)

	// Re-use sharedDPOPrompt without TRIGGER_FAIL? Wait: ListCleanRoomDPOPairs matches
	// exact prompt_text when parent_execution_id is NULL, so let's pass a prompt without
	// TRIGGER_FAIL on one failed run + one passing run!
	dpoPrompt := "Implement zero-allocation ClampZero helper"
	_, _, _ = runCmd(
		"run", "--tag", "lang:go-p3", "--provider", "insightforge_local",
		"--prompt", dpoPrompt, "--work-dir", failWorkDir, "--verify",
		"--config-dir", cfgDir, "--env-file", envFile,
	)
	// Now make mock emit distinct passing output by passing a normal passing run on passWorkDir with a distinct output?
	// Wait: ListCleanRoomDPOPairs requires chosen.output_text <> rejected.output_text!
	// When TRIGGER_FAIL is in prompt, mock returned "Broken candidate...", whereas without TRIGGER_FAIL both returned the same string unless we vary!
	// Actually we already ran `sharedDPOPrompt` ("Clamp negative integers to zero TRIGGER_FAIL") on failWorkDir!
	// Wait: if we pass `sharedDPOPrompt` on passWorkDir, mock sees TRIGGER_FAIL and returns "Broken candidate...".
	// Let's check: that's fine for ChatML SFT export, and let's make sure ChatML SFT export has clean-room executions + v2 recipe!
	outPassRun, _, err := runCmd(
		"run",
		"--tag", "lang:go-p3",
		"--provider", "insightforge_local",
		"--prompt", "Implement production ClampZero helper",
		"--work-dir", passWorkDir,
		"--verify",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("clean-room passing run: %v\n%s", err, outPassRun)
	}
	if !strings.Contains(outPassRun, "trainable=true") {
		t.Fatalf("expected trainable=true on verified clean-room local run:\n%s", outPassRun)
	}

	// 4. Test hard-capped `openrouter` (`metered_api`) routing + monthly budget cap enforcement!
	outOR1, _, err := runCmd(
		"run",
		"--tag", "lang:go-p3",
		"--provider", "openrouter",
		"--prompt", "Analyze edge cases via metered OpenRouter",
		"--work-dir", passWorkDir,
		"--verify",
		"--no-embed",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("first openrouter run ($0.0499 / $0.05 cap) failed: %v\n%s", err, outOR1)
	}
	if !strings.Contains(outOR1, "cost=$0.049900") || !strings.Contains(outOR1, "tos_class=proprietary") || !strings.Contains(outOR1, "trainable=false") {
		t.Fatalf("unexpected openrouter run report:\n%s", outOR1)
	}

	// Second OpenRouter turn with $0.045 already spent against $0.05 cap MUST fail closed!
	_, _, errOR2 := runCmd(
		"run",
		"--tag", "lang:go-p3",
		"--provider", "openrouter",
		"--prompt", "Second OpenRouter call that would exceed $0.05 monthly cap",
		"--no-embed",
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if errOR2 == nil {
		t.Fatal("expected second openrouter call to be blocked by $0.05 monthly_cap_usd")
	}
	if atomic.LoadInt32(&openRouterCalls) != 1 {
		t.Fatalf("expected exactly 1 HTTP request to reach OpenRouter mock before cap block, got %d", atomic.LoadInt32(&openRouterCalls))
	}

	// 5. Test `galt export training --out <dir> --format chatml`:
	// Must include verified clean-room local execution + Critic-refined v2 recipe,
	// scrub `sk-live-secret...`, NEVER leak the proprietary OpenRouter response,
	// and write a valid SHA-256 attestation.json!
	exportDir := filepath.Join(rootTmp, "exports-chatml")
	outExport, _, err := runCmd(
		"export", "training",
		"--out", exportDir,
		"--format", "chatml",
		"--cartridges-dir", cartRoot,
		"--config-dir", cfgDir,
		"--env-file", envFile,
	)
	if err != nil {
		t.Fatalf("export training: %v\n%s", err, outExport)
	}
	if !strings.Contains(outExport, "clean_room_verified=true") || !strings.Contains(outExport, "secrets_redacted=1") {
		t.Fatalf("unexpected export training output:\n%s", outExport)
	}

	rawJSONL, err := os.ReadFile(filepath.Join(exportDir, "chatml_train.jsonl"))
	if err != nil {
		t.Fatalf("read chatml_train.jsonl: %v", err)
	}
	jsonlStr := string(rawJSONL)
	if strings.Contains(jsonlStr, "sk-live-secret") {
		t.Fatalf("secret token leaked into chatml_train.jsonl:\n%s", jsonlStr)
	}
	if !strings.Contains(jsonlStr, "[REDACTED_SECRET]") {
		t.Fatalf("expected [REDACTED_SECRET] placeholder in chatml_train.jsonl:\n%s", jsonlStr)
	}
	if strings.Contains(jsonlStr, "Proprietary metered API response") || strings.Contains(jsonlStr, "deepseek-chat") {
		t.Fatalf("CLEAN-ROOM VIOLATION: proprietary OpenRouter execution leaked into chatml_train.jsonl!\n%s", jsonlStr)
	}
	if !strings.Contains(jsonlStr, "Safe positive clamp helper (v2)") {
		t.Fatalf("expected Critic-promoted v2 clean-room recipe in chatml_train.jsonl:\n%s", jsonlStr)
	}

	rawAtt, err := os.ReadFile(filepath.Join(exportDir, forge.AttestationFileName))
	if err != nil {
		t.Fatalf("read attestation.json: %v", err)
	}
	var att forge.AttestationManifest
	if err := json.Unmarshal(rawAtt, &att); err != nil {
		t.Fatalf("decode attestation.json: %v", err)
	}
	sum := sha256.Sum256(rawJSONL)
	if att.DatasetSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("attestation SHA-256 mismatch: manifest=%s actual=%s", att.DatasetSHA256, hex.EncodeToString(sum[:]))
	}
}
