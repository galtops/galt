package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cli"
)

func TestPolicyYAMLTrainableModelsGuardrailsAndAutoCompactionE2E(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	t.Setenv(brand.HomeEnvVar, cfgDir)
	workDir := t.TempDir()
	cartDir := t.TempDir()

	var shellAttempt int32

	// Mock local server hosting:
	//  - "acme/custom-api-coder:32b" (65536 context window -> auto compaction 47104)
	//  - "acme/custom-api-coder:120b" (131072 context window -> auto compaction 94208)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "acme/custom-api-coder:32b", "max_model_len": 65536},
					{"id": "acme/custom-api-coder:120b", "max_model_len": 131072},
				},
			})
		case "/v1/chat/completions":
			var req struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			lastMsg := req.Messages[len(req.Messages)-1]

			// When testing custom policy.yaml shell guardrails:
			if strings.Contains(lastMsg.Content, "TEST_POLICY_SHELL_GUARD") && atomic.AddInt32(&shellAttempt, 1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": req.Model,
					"choices": []map[string]any{{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "call_1",
								"type": "function",
								"function": map[string]any{
									"name":      "run_command",
									"arguments": `{"argv":["vagrant","destroy","-f","corp_protected_db1"],"reason":"test policy block"}`,
								},
							}},
						},
						"finish_reason": "tool_calls",
					}},
					"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 25},
				})
				return
			}
			if lastMsg.Role == "tool" && strings.Contains(lastMsg.Content, "protected VM pattern matched in policy.yaml") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": req.Model,
					"choices": []map[string]any{{
						"message":       map[string]any{"role": "assistant", "content": "Policy guardrail cleanly blocked corp_protected_db1."},
						"finish_reason": "stop",
					}},
					"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 15},
				})
				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": req.Model,
				"choices": []map[string]any{{
					"message":       map[string]any{"role": "assistant", "content": "package api\n\nfunc Health() string { return \"ok\" }\n"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 20},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Write providers.yaml with a comment so we can verify --write preserves comments.
	provYAML := `# Operator local cluster config
version: 1
defaults:
  primary_local: local_vllm
  embed_provider: local_vllm
  embed_model: test-embed
  embed_dim: 4
providers:
  - id: local_vllm
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: "` + srv.URL + `/v1"
    default_model: "acme/custom-api-coder:32b"
    dual_gpu_models:
      - "acme/custom-api-coder:120b"
`
	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	if err := os.WriteFile(provSrc, []byte(provYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	runCLI := func(stdin string, args ...string) (string, string, error) {
		var out, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:  strings.NewReader(stdin),
			Stdout: &out,
			Stderr: &errBuf,
		}
		err := app.Run(ctx, args)
		return out.String(), errBuf.String(), err
	}

	// 2. `galt init` must create policy.yaml automatically alongside providers.yaml.
	initOut, _, err := runCLI("", "init", "--providers", provSrc)
	if err != nil {
		t.Fatalf("galt init failed: %v", err)
	}
	policyPath := filepath.Join(cfgDir, "policy.yaml")
	if _, statErr := os.Stat(policyPath); statErr != nil {
		t.Fatalf("expected galt init to create %s: %v\ninit output:\n%s", policyPath, statErr, initOut)
	}

	// 3. Configure custom trainable_models + protected_vm_patterns in policy.yaml!
	customPolicy := `version: 1
shell:
  default_mode: "off"
  clean_host_protection: true
  protected_vm_patterns:
    - "corp_protected_*"
  protected_infra_targets:
    - "prod"
    - "production"
compaction:
  default_budget_tokens: 0
  max_auto_budget_tokens: 98304
provenance:
  trainable_models:
    - pattern: "acme/custom-api-coder*"
      license: "Apache-2.0"
`
	if err := os.WriteFile(policyPath, []byte(customPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Scaffold & load a simple clean-room Cartridge with a passing verification gate.
	myCart := filepath.Join(cartDir, "lang-go")
	if _, _, err := runCLI("", "cartridge", "init", myCart, "--tag", "lang:go"); err != nil {
		t.Fatalf("cartridge init failed: %v", err)
	}
	cartManifestPath := filepath.Join(myCart, "cartridge.yaml")
	rawManifest, err := os.ReadFile(cartManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	withVerify := strings.Replace(string(rawManifest), "commands: []", "commands:\n    - name: go-vet\n      cmd: [\"go\", \"vet\", \"./...\"]", 1)
	if err := os.WriteFile(cartManifestPath, []byte(withVerify), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI("", "cartridge", "load", myCart, "--no-embed"); err != nil {
		t.Fatalf("cartridge load failed: %v", err)
	}
	// Make verification pass inside workDir (`go vet ./...` requires a minimal go.mod + .go file).
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/testapi\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "api.go"), []byte("package testapi\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5. `galt providers detect-context --write` must detect 65536 -> 47104 and 131072 -> 94208,
	// mark both trainable=true (Apache-2.0) via policy.yaml, and write model_context_windows preserving comments!
	detectOut, _, err := runCLI("", "providers", "detect-context", "--write")
	if err != nil {
		t.Fatalf("providers detect-context --write failed: %v", err)
	}
	for _, want := range []string{"acme/custom-api-coder:32b", "65536", "47104", "acme/custom-api-coder:120b", "131072", "94208", "true (Apache-2.0)"} {
		if !strings.Contains(detectOut, want) {
			t.Fatalf("expected detect-context output to contain %q, got:\n%s", want, detectOut)
		}
	}
	updatedProvBytes, err := os.ReadFile(filepath.Join(cfgDir, "providers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedProvBytes), "# Operator local cluster config") || !strings.Contains(string(updatedProvBytes), "model_context_windows:") {
		t.Fatalf("expected --write to preserve YAML comments and persist model_context_windows, got:\n%s", string(updatedProvBytes))
	}

	// 6. Run a verified clean-room task on custom model "acme/custom-api-coder:32b" AND export training data!
	// Both SQLite RecordExecution AND Forge's second-layer clean-room attestation must honor policy.yaml!
	runOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--work-dir", workDir, "--verify", "--sandbox", "none", "--no-embed", "--prompt", "Generate health check handler")
	if err != nil {
		t.Fatalf("galt run on custom trainable model failed: %v", err)
	}
	if !strings.Contains(runOut, "trainable=true") || !strings.Contains(runOut, "license=Apache-2.0") {
		t.Fatalf("expected custom policy.yaml model to record trainable=true (Apache-2.0), got:\n%s", runOut)
	}

	exportDir := filepath.Join(t.TempDir(), "export")
	expOut, _, err := runCLI("", "export", "training", "--cartridges-dir", cartDir, "--out", exportDir, "--format", "chatml", "--tag", "lang:go")
	if err != nil {
		t.Fatalf("export training for custom trainable model failed: %v\n%s", err, expOut)
	}

	// 7. Verify policy.yaml shell.protected_vm_patterns blocks corp_protected_db1 inside --agent --shell auto!
	guardOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--agent", "--shell", "auto", "--work-dir", workDir, "--no-embed", "--prompt", "TEST_POLICY_SHELL_GUARD")
	if err != nil {
		t.Fatalf("galt run --shell auto guard test failed: %v", err)
	}
	if !strings.Contains(guardOut, "Policy guardrail cleanly blocked corp_protected_db1") {
		t.Fatalf("expected policy.yaml protected_vm_patterns to block command, got:\n%s", guardOut)
	}

	// 8. Verify `galt chat` auto-scales compaction budget from 47,104 (64k model) -> 94,208 (128k model) on `/model` switch,
	// supports `/compact status`, `/compact budget 40960`, and `/compact budget auto`!
	chatInput := strings.Join([]string{
		"/compact status",
		"/model acme/custom-api-coder:120b",
		"/compact budget 40960",
		"/status",
		"/compact budget auto",
		"/exit",
	}, "\n") + "\n"
	chatOut, _, err := runCLI(chatInput, "chat", "--cartridges-dir", cartDir, "--tag", "lang:go", "--work-dir", workDir, "--no-warmup", "--no-embed")
	if err != nil {
		t.Fatalf("galt chat auto-compaction test failed: %v", err)
	}
	for _, want := range []string{
		"47104 tokens",
		"Auto-adjusted compaction ceiling: 94208 tokens",
		"Pinned session compaction ceiling to 40960 tokens.",
		"Compaction ceiling set to automatic detection: 94208 tokens",
	} {
		if !strings.Contains(chatOut, want) {
			t.Fatalf("expected chat output to contain %q, got:\n%s", want, chatOut)
		}
	}
}
