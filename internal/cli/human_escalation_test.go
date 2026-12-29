package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/providers"
)

func TestHumanEscalationScopedOptInCheckpointResumeAndGates(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")
	t.Setenv("OPENAI_API_KEY", "sk-proj-UnitTestFrontierKey1234567890")

	var mu sync.Mutex
	var lastWireTools []string
	frontierCalls := 0

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/embeddings" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  []map[string]any{{"index": 0, "embedding": []float32{0.1, 0.2, 0.3, 0.4}}},
			})
			return
		}
		var body struct {
			Model    string              `json:"model"`
			Messages []providers.Message `json:"messages"`
			Tools    []providers.ToolDef `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/chat/completions" || len(body.Messages) == 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
			return
		}

		var toolNames []string
		hasAskHuman := false
		for _, td := range body.Tools {
			toolNames = append(toolNames, td.Function.Name)
			if td.Function.Name == "ask_human" {
				hasAskHuman = true
			}
		}
		mu.Lock()
		lastWireTools = toolNames
		mu.Unlock()

		var allText strings.Builder
		for _, m := range body.Messages {
			allText.WriteString(m.Content)
			allText.WriteByte('\n')
		}
		joined := allText.String()
		lastMsg := body.Messages[len(body.Messages)-1]

		// Scenario A: Normal lang:go run with human_escalation default-off for lang:go.
		if strings.Contains(joined, "SCENARIO_DEFAULT_OFF") {
			writeArgs, _ := json.Marshal(map[string]string{
				"path":    "ok.go",
				"content": "package demo\n\nfunc Ready() bool { return true }\n",
			})
			if lastMsg.Role != "tool" {
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-w1", "write_file", writeArgs))
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("Created ok.go cleanly."))
			return
		}

		// Scenario B: Tag-scoped sec:vault run in Shadow Mode calls ask_human -> pauses -> resumed with --reply!
		if strings.Contains(joined, "SCENARIO_VAULT_CHECKPOINT") {
			// Resumed run already contains Operator Escalation Decision!
			if strings.Contains(joined, "Operator Escalation Decision (User-Authored)") && strings.Contains(joined, "external_lb") {
				if lastMsg.Role != "tool" {
					writeArgs, _ := json.Marshal(map[string]string{
						"path":    "vault.hcl",
						"content": "ui = true\nlistener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_disable = 1\n}\n# mode: external_lb\n",
					})
					_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-v2", "write_file", writeArgs))
					return
				}
				_ = json.NewEncoder(w).Encode(mockTextResponse("Configured vault.hcl for external_lb per operator decision."))
				return
			}
			// Initial run: stage draft file first, then call ask_human!
			if lastMsg.Role != "tool" {
				draftArgs, _ := json.Marshal(map[string]string{
					"path":    "draft.hcl",
					"content": "ui = true\n",
				})
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-v1", "write_file", draftArgs))
				return
			}
			if hasAskHuman {
				askArgs, _ := json.Marshal(map[string]any{
					"reason":          "architectural_fork",
					"question":        "Should Vault ingress use direct node DNS or external_lb?",
					"options":         []string{"direct", "external_lb"},
					"recommended":     "direct",
					"context_summary": "Staged initial draft.hcl; awaiting LB topology decision.",
				})
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-ask1", "ask_human", askArgs))
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("ask_human missing"))
			return
		}

		// Scenario C: Pre-frontier gate (interactive TTY) steers local model instead of calling frontier!
		if strings.Contains(joined, "SCENARIO_BEFORE_FRONTIER") {
			if strings.Contains(joined, "Fix syntax: return 42") {
				if lastMsg.Role != "tool" {
					writeArgs, _ := json.Marshal(map[string]string{
						"path":    "calc.go",
						"content": "package demo\n\nfunc Answer() int { return 42 }\n",
					})
					_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-c2", "write_file", writeArgs))
					return
				}
				_ = json.NewEncoder(w).Encode(mockTextResponse("Fixed calc.go using operator local hint."))
				return
			}
			// First attempt writes invalid Go syntax so verification fails!
			if lastMsg.Role != "tool" {
				badArgs, _ := json.Marshal(map[string]string{
					"path":    "calc.go",
					"content": "package demo\n\nfunc Answer() int { return }\n",
				})
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-c1", "write_file", badArgs))
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("Wrote broken calc.go."))
			return
		}

		// Scenario D: Air-gapped tier exhaustion (explicit local provider, no cloud fallback) -> checkpoint -> resume!
		if strings.Contains(joined, "SCENARIO_AIRGAPPED_EXHAUSTION") {
			if strings.Contains(joined, "Exported Answer() must return 99") {
				if lastMsg.Role != "tool" {
					fixArgs, _ := json.Marshal(map[string]string{
						"path":    "airgap.go",
						"content": "package demo\n\nfunc Airgap() int { return 99 }\n",
					})
					_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-d2", "write_file", fixArgs))
					return
				}
				_ = json.NewEncoder(w).Encode(mockTextResponse("Fixed airgap.go after resume."))
				return
			}
			if lastMsg.Role != "tool" {
				badArgs, _ := json.Marshal(map[string]string{
					"path":    "airgap.go",
					"content": "package demo\n\nfunc Airgap() int { return ??? }\n",
				})
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-d1", "write_file", badArgs))
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("Initial airgapped attempt failed."))
		}
	}))
	defer localSrv.Close()

	frontierSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		frontierCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mockTextResponse("Frontier fallback"))
	}))
	defer frontierSrv.Close()

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	envFile := filepath.Join(t.TempDir(), ".env")
	_ = os.WriteFile(envFile, []byte("OPENAI_API_KEY=sk-proj-UnitTestFrontierKey1234567890\n"), 0o600)

	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	provYAML := fmt.Sprintf(`version: 1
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
    base_url: %s/v1
    default_model: qwen3.8:27b
  - id: openai_api
    kind: metered_api
    byok: true
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: %s/v1
    api_key_env: OPENAI_API_KEY
    default_model: gpt-5
`, localSrv.URL, frontierSrv.URL)
	_ = os.WriteFile(provSrc, []byte(provYAML), 0o600)

	runCLI := func(interactive bool, stdinText string, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:               strings.NewReader(stdinText),
			Stdout:              &outBuf,
			Stderr:              &errBuf,
			ForceInteractiveTTY: interactive,
			NowFunc:             func() time.Time { return time.Date(2026, 12, 27, 5, 0, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	repoCarts := filepath.Join("..", "..", "cartridges")
	if _, _, err := runCLI(false, "", "init", "--config-dir", cfgDir, "--providers", provSrc, "--env-file", envFile, "--force-providers", "--commercial", "--cartridges-dir", repoCarts); err != nil {
		t.Fatalf("galt init: %v", err)
	}

	// Configure policy.yaml: mode "off" globally, enabled_tags: ["sec:vault"] ONLY!
	polPath := filepath.Join(cfgDir, "policy.yaml")
	if err := os.WriteFile(polPath, []byte(`version: 1
commercial_mode: true
human_escalation:
  mode: "off"
  enabled_tags:
    - "sec:vault"
  headless_behavior: "checkpoint"
  max_prompts_per_run: 2
`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Default-off invariant: lang:go MUST NOT receive ask_human in its wire tool schema!
	goWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(goWS, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644)
	if _, _, err := runCLI(false, "", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--mode", "apply", "--agent", "--verify", "--no-embed", "--work-dir", goWS, "--prompt", "SCENARIO_DEFAULT_OFF"); err != nil {
		t.Fatalf("lang:go default-off run failed: %v", err)
	}
	mu.Lock()
	goTools := append([]string(nil), lastWireTools...)
	mu.Unlock()
	for _, tn := range goTools {
		if tn == "ask_human" {
			t.Fatalf("ask_human leaked into default-off lang:go tool schema: %v", goTools)
		}
	}

	// 2. Tag-scoped opt-in (sec:vault) in headless Shadow Mode: saves checkpoint with staged draft.hcl (0 disk bytes written),
	// lists via `galt escalations`, and resumes cleanly via `galt resume <id> --reply ... --decision approve` with trainable=true!
	vaultWS := t.TempDir()
	pauseOut, _, pauseErr := runCLI(false, "", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "sec:vault", "--mode", "shadow", "--agent", "--verify", "--no-embed", "--work-dir", vaultWS, "--prompt", "SCENARIO_VAULT_CHECKPOINT")
	if pauseErr == nil {
		t.Fatalf("expected headless ask_human run to pause with non-zero checkpoint error, got nil; out:\n%s", pauseOut)
	}
	if !strings.Contains(pauseOut, "=== Human Escalation Checkpoint Saved ===") {
		t.Fatalf("expected saved checkpoint banner, got:\n%s", pauseOut)
	}
	if _, statErr := os.Stat(filepath.Join(vaultWS, "draft.hcl")); !os.IsNotExist(statErr) {
		t.Fatalf("Shadow Mode checkpoint must mutate 0 bytes on disk before resume+approve")
	}

	listOut, _, err := runCLI(false, "", "escalations", "list", "--json", "--config-dir", cfgDir)
	if err != nil {
		t.Fatalf("escalations list: %v", err)
	}
	var listed []struct {
		ID      string `json:"id"`
		Trigger string `json:"trigger"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 pending checkpoint, got %v (err=%v)\njson:\n%s", listed, err, listOut)
	}
	cpID := listed[0].ID
	if listed[0].Trigger != "ask_human" || listed[0].Status != "pending" {
		t.Fatalf("unexpected checkpoint metadata: %+v", listed[0])
	}

	if showOut, _, sErr := runCLI(false, "", "escalations", "show", cpID, "--config-dir", cfgDir); sErr != nil || !strings.Contains(showOut, "Staged Diff: 1 uncommitted shadow file(s)") {
		t.Fatalf("expected escalations show to report 1 staged shadow file, err=%v out:\n%s", sErr, showOut)
	}

	resOut, _, resErr := runCLI(true, "", "resume", cpID, "--reply", "Use external_lb with HAProxy VIP", "--decision", "approve",
		"--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts, "--no-embed")
	if resErr != nil {
		t.Fatalf("galt resume failed: %v\nout:\n%s", resErr, resOut)
	}
	// Both draft.hcl (from pre-pause ShadowOverlay!) AND vault.hcl (from resumed run!) must be flushed upon APPROVE,
	// and ADR-001 clean-room trainable=true must be preserved because operator guidance is User-Authored!
	if _, err := os.Stat(filepath.Join(vaultWS, "draft.hcl")); err != nil {
		t.Fatalf("expected pre-pause staged draft.hcl rehydrated and flushed on resume APPROVE: %v", err)
	}
	if rawVault, err := os.ReadFile(filepath.Join(vaultWS, "vault.hcl")); err != nil || !strings.Contains(string(rawVault), "external_lb") {
		t.Fatalf("expected vault.hcl written with external_lb, err=%v content=%q", err, string(rawVault))
	}
	if !strings.Contains(resOut, "proprietary_lineage=false") || !strings.Contains(resOut, "trainable=true") {
		t.Fatalf("expected User-Authored human resume to preserve ADR-001 clean-room trainable=true, got:\n%s", resOut)
	}

	// 3. Interactive TTY before_frontier_escalation gate: operator types 1-line fix hint -> $0 local retry passes -> 0 frontier calls!
	if err := os.WriteFile(polPath, []byte(`version: 1
commercial_mode: true
human_escalation:
  mode: "off"
  before_frontier_escalation: true
  on_tier_exhaustion: true
  headless_behavior: "checkpoint"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	gateWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(gateWS, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644)
	gateOut, gateErrOut, err := runCLI(true, "Fix syntax: return 42\n", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--mode", "apply", "--agent", "--max-turns", "4", "--verify", "--no-embed", "--work-dir", gateWS, "--prompt", "SCENARIO_BEFORE_FRONTIER")
	if err != nil {
		t.Fatalf("before_frontier_escalation guided local retry failed: %v\nstderr:\n%s\nstdout:\n%s", err, gateErrOut, gateOut)
	}
	mu.Lock()
	fc := frontierCalls
	mu.Unlock()
	if fc != 0 {
		t.Fatalf("expected 0 frontier calls after human steered local retry, got %d", fc)
	}
	if !strings.Contains(gateOut, "trainable=true") {
		t.Fatalf("expected guided local retry to preserve trainable=true, got:\n%s", gateOut)
	}

	// 4. Air-gapped tier exhaustion (explicit local provider, headless): saves tier_exhaustion checkpoint -> resumed cleanly!
	airWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(airWS, "go.mod"), []byte("module demo\n\ngo 1.22\n"), 0o644)
	airPauseOut, _, airErr := runCLI(false, "", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--provider", "insightforge_local", "--mode", "apply", "--agent", "--max-turns", "3", "--verify", "--no-embed",
		"--work-dir", airWS, "--prompt", "SCENARIO_AIRGAPPED_EXHAUSTION")
	if airErr == nil || !strings.Contains(airPauseOut, "tier_exhaustion") {
		t.Fatalf("expected air-gapped failure to save tier_exhaustion checkpoint, err=%v out:\n%s", airErr, airPauseOut)
	}
	listOut2, _, _ := runCLI(false, "", "escalations", "list", "--json", "--config-dir", cfgDir)
	var pending2 []struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(listOut2), &pending2)
	if len(pending2) != 1 {
		t.Fatalf("expected 1 pending tier_exhaustion checkpoint, got %s", listOut2)
	}
	airResOut, _, airResErr := runCLI(false, "", "resume", pending2[0].ID, "--reply", "Exported Answer() must return 99",
		"--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts, "--no-embed")
	if airResErr != nil {
		t.Fatalf("air-gapped resume failed: %v\nout:\n%s", airResErr, airResOut)
	}
	if !strings.Contains(airResOut, "verified_pass=true") {
		t.Fatalf("expected air-gapped resume to pass verification, got:\n%s", airResOut)
	}
}

func mockToolCallResponse(callID, name string, argsJSON []byte) map[string]any {
	return map[string]any{
		"id":    "cmpl-" + callID,
		"model": "qwen3.8:27b",
		"choices": []map[string]any{{
			"index":         0,
			"finish_reason": "tool_calls",
			"message": map[string]any{
				"role": "assistant",
				"tool_calls": []map[string]any{{
					"id":   callID,
					"type": "function",
					"function": map[string]any{
						"name":      name,
						"arguments": string(argsJSON),
					},
				}},
			},
		}},
		"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 24, "total_tokens": 144},
	}
}

func mockTextResponse(text string) map[string]any {
	return map[string]any{
		"id":    "cmpl-text",
		"model": "qwen3.8:27b",
		"choices": []map[string]any{{
			"index":         0,
			"finish_reason": "stop",
			"message": map[string]any{
				"role":    "assistant",
				"content": text,
			},
		}},
		"usage": map[string]any{"prompt_tokens": 140, "completion_tokens": 28, "total_tokens": 168},
	}
}
