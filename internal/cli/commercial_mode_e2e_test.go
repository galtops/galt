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

// TestCommercialModeAPIEndToEnd verifies a 100% ToS-compliant commercial product
// deployment (`commercial_mode: true`) where consumer subscription CLIs are
// hard-blocked and Galt executes 4-tier escalation, multi-provider frontier API
// failover (Anthropic Claude -> Google Gemini), interactive `/escalate` & `/review`,
// and `galt batch` strictly over commercial API keys with hard monthly USD caps
// and ADR-001 clean-room non-trainability guarantees.
func TestCommercialModeAPIEndToEnd(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	t.Setenv(brand.HomeEnvVar, cfgDir)
	workDir := t.TempDir()
	cartDir := t.TempDir()

	// Canary file that a consumer CLI script would create if ever invoked.
	cliCanary := filepath.Join(t.TempDir(), "FORBIDDEN_CONSUMER_CLI_INVOKED")
	cliScript := filepath.Join(t.TempDir(), "fake_claude_cli.sh")
	if err := os.WriteFile(cliScript, []byte("#!/bin/sh\ntouch "+cliCanary+"\necho '{\"result\":\"forbidden\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	var localCalls, shieldCalls, claudeCalls, geminiCalls atomic.Int32
	claudeOverloaded := atomic.Bool{}

	// 1. Mock Local $0 GPU server (intentionally writes broken Go syntax on escalation test).
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		localCalls.Add(1)
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		last := req.Messages[len(req.Messages)-1]
		if last.Role == "tool" {
			_, _ = w.Write([]byte(`{"id":"loc-2","model":"qwen3.5:9b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Local draft written."}}],"usage":{"prompt_tokens":80,"completion_tokens":10}}`))
			return
		}
		if strings.Contains(last.Content, "SHALLOW_LOCAL_ANSWER") {
			_, _ = w.Write([]byte(`{"id":"loc-chat","model":"qwen3.5:9b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Shallow local answer."}}],"usage":{"prompt_tokens":60,"completion_tokens":10}}`))
			return
		}
		// Write invalid Go syntax so `go vet ./...` fails and triggers escalation!
		args, _ := json.Marshal(map[string]any{"path": "calc.go", "content": "package calc\nfunc Add(a, b int) int { return INVALID_TOKEN }\n"})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "loc-1",
			"model": "qwen3.5:9b",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":       "call_loc_1",
						"type":     "function",
						"function": map[string]any{"name": "write_file", "arguments": string(args)},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 25},
		})
	}))
	defer localSrv.Close()

	// 2. Mock OpenRouter Shield (`role: shield`, also fails verification so Router escalates to Frontier Commercial API).
	shieldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		shieldCalls.Add(1)
		_, _ = w.Write([]byte(`{"id":"or-1","model":"deepseek/deepseek-chat","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Shield could not fix syntax."}}],"usage":{"prompt_tokens":150,"completion_tokens":20}}`))
	}))
	defer shieldSrv.Close()

	// 3. Mock Native Commercial Anthropic Claude API (`api_format: anthropic_messages`, `role: architect`).
	claudeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-commercial-key" {
			http.Error(w, "missing x-api-key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-4-20250514","max_input_tokens":200000}]}`))
			return
		}
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		claudeCalls.Add(1)
		if claudeOverloaded.Load() {
			http.Error(w, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`, http.StatusServiceUnavailable)
			return
		}

		var payload struct {
			System []struct {
				Text string `json:"text"`
			} `json:"system"`
			Messages []struct {
				Role    string `json:"role"`
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		lastMsg := payload.Messages[len(payload.Messages)-1]

		// Handle Batcher Architect JSON DAG decomposition!
		if len(payload.System) > 0 && strings.Contains(payload.System[0].Text, "Hierarchical Architect") {
			plan := `{"goal":"Build commercial API package","units":[{"id":"u1","title":"Write Add","prompt":"Write valid Add in calc.go","capability_tag":"lang:go","target_files":["calc.go"],"tier_hint":"frontier"}]}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "msg_arch",
				"model":       "claude-sonnet-4-20250514",
				"role":        "assistant",
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": plan}},
				"usage":       map[string]any{"input_tokens": 220, "output_tokens": 80},
			})
			return
		}

		// Handle /review architect read-only critique!
		if len(lastMsg.Content) > 0 && strings.Contains(lastMsg.Content[0].Text, "Review Brief") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "msg_rev",
				"model":       "claude-sonnet-4-20250514",
				"role":        "assistant",
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": "VERDICT: PASS\nClean idiomatic Go implementation."}},
				"usage":       map[string]any{"input_tokens": 300, "output_tokens": 25},
			})
			return
		}

		// Handle /escalate in chat!
		if len(lastMsg.Content) > 0 && strings.Contains(lastMsg.Content[0].Text, "SHALLOW_LOCAL_ANSWER") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "msg_esc",
				"model":       "claude-sonnet-4-20250514",
				"role":        "assistant",
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": "Deep Claude Commercial API architectural rescue."}},
				"usage":       map[string]any{"input_tokens": 260, "output_tokens": 45},
			})
			return
		}

		// Multi-turn tool loop: if last user content is a tool_result, finish!
		hasToolResult := false
		for _, blk := range lastMsg.Content {
			if blk.Type == "tool_result" {
				hasToolResult = true
				break
			}
		}
		if hasToolResult {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "msg_done",
				"model":       "claude-sonnet-4-20250514",
				"role":        "assistant",
				"stop_reason": "end_turn",
				"content":     []map[string]any{{"type": "text", "text": "Fixed calc.go via Anthropic Messages API."}},
				"usage":       map[string]any{"input_tokens": 120, "cache_read_input_tokens": 400, "output_tokens": 30},
			})
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":          "msg_tool",
			"model":       "claude-sonnet-4-20250514",
			"role":        "assistant",
			"stop_reason": "tool_use",
			"content": []map[string]any{{
				"type":  "tool_use",
				"id":    "toolu_fix_1",
				"name":  "write_file",
				"input": map[string]any{"path": "calc.go", "content": "package calc\n\nfunc Add(a, b int) int { return a + b }\n"},
			}},
			"usage": map[string]any{"input_tokens": 350, "cache_creation_input_tokens": 400, "output_tokens": 55},
		})
	}))
	defer claudeSrv.Close()

	// 4. Mock Native Commercial Google Gemini API (`api_format: google_gemini`, `role: architect`) for HA failover!
	geminiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIzaSy-commercial-gemini" {
			http.Error(w, "missing x-goog-api-key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1beta/models/gemini-2.5-pro" {
			_, _ = w.Write([]byte(`{"name":"models/gemini-2.5-pro","inputTokenLimit":1048576}`))
			return
		}
		if !strings.HasSuffix(r.URL.Path, ":generateContent") {
			http.NotFound(w, r)
			return
		}
		geminiCalls.Add(1)
		rawBytes, _ := json.Marshal(func() map[string]any {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			return m
		}())
		if strings.Contains(string(rawBytes), `"functionResponse"`) {
			_, _ = w.Write([]byte(`{
				"modelVersion": "models/gemini-2.5-pro",
				"candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"text": "Fixed calc.go via Google Gemini Commercial API failover."}]}}],
				"usageMetadata": {"promptTokenCount": 410, "candidatesTokenCount": 25, "cachedContentTokenCount": 200, "totalTokenCount": 435}
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"modelVersion": "models/gemini-2.5-pro",
			"candidates": [{
				"finishReason": "STOP",
				"content": {
					"role": "model",
					"parts": [{
						"functionCall": {
							"name": "write_file",
							"args": {"path": "calc.go", "content": "package calc\n\nfunc Sub(a, b int) int { return a - b }\n"}
						}
					}]
				}
			}],
			"usageMetadata": {"promptTokenCount": 380, "candidatesTokenCount": 45, "totalTokenCount": 425}
		}`))
	}))
	defer geminiSrv.Close()

	envFile := filepath.Join(cfgDir, ".env")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	envContent := strings.Join([]string{
		`OPENROUTER_API_KEY="sk-or-commercial"`,
		`ANTHROPIC_API_KEY="sk-ant-commercial-key"`,
		`GEMINI_API_KEY="AIzaSy-commercial-gemini"`,
	}, "\n") + "\n"
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}

	provYAML := `version: 1
defaults:
  primary_local: local_gpu
  embed_provider: local_gpu
  embed_model: qwen3-embedding:0.6b
  embed_dim: 4
providers:
  - id: local_gpu
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: "` + localSrv.URL + `/v1"
    default_model: "qwen3.5:9b"

  - id: openrouter
    kind: metered_api
    api_format: openai_compat
    role: shield
    tos_class: proprietary
    enabled: true
    base_url: "` + shieldSrv.URL + `/v1"
    api_key_env: OPENROUTER_API_KEY
    default_model: "deepseek/deepseek-chat"
    monthly_cap_usd: 5.00

  - id: anthropic_api
    kind: metered_api
    api_format: anthropic_messages
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: "` + claudeSrv.URL + `/v1"
    api_key_env: ANTHROPIC_API_KEY
    default_model: "claude-sonnet-4-20250514"
    monthly_cap_usd: 25.00

  - id: google_gemini_api
    kind: metered_api
    api_format: google_gemini
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: "` + geminiSrv.URL + `/v1beta"
    api_key_env: GEMINI_API_KEY
    default_model: "gemini-2.5-pro"
    monthly_cap_usd: 25.00

  - id: claude_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1500
    command: ["` + cliScript + `"]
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

	if _, _, err := runCLI("", "init", "--providers", provSrc); err != nil {
		t.Fatalf("galt init failed: %v", err)
	}
	// Enable commercial_mode: true in policy.yaml!
	if err := os.WriteFile(filepath.Join(cfgDir, "policy.yaml"), []byte("version: 1\ncommercial_mode: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Scaffold & load Go Cartridge with `go vet ./...` verification.
	goCart := filepath.Join(cartDir, "lang-go")
	if _, _, err := runCLI("", "cartridge", "init", goCart, "--tag", "lang:go"); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(goCart, "cartridge.yaml")
	rawMan, _ := os.ReadFile(manifestPath)
	if err := os.WriteFile(manifestPath, []byte(strings.Replace(string(rawMan), "commands: []", "commands:\n    - name: go-vet\n      cmd: [\"go\", \"vet\", \"./...\"]", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI("", "cartridge", "load", goCart, "--no-embed"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/calc\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A. Verify `providers list` shows BLOCKED (commercial_mode) on claude_cli and displays api_format/role!
	listOut, _, err := runCLI("", "providers", "list")
	if err != nil {
		t.Fatalf("providers list failed: %v", err)
	}
	for _, want := range []string{
		"BLOCKED (commercial_mode)",
		"metered_api(anthropic_messages/architect)",
		"metered_api(google_gemini/architect)",
		"metered_api(openai_compat/shield)",
	} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("providers list missing %q:\n%s", want, listOut)
		}
	}

	// B. Direct invocation of claude_cli must be hard-refused in commercial_mode!
	if _, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--provider", "claude_cli", "--no-embed", "--prompt", "test"); err == nil || !strings.Contains(err.Error(), "commercial_mode") {
		t.Fatalf("expected commercial_mode to refuse claude_cli, got err=%v", err)
	}

	// C. Full 3-Stage Commercial API Escalation: Local ($0) fails vet -> OpenRouter Shield fails vet -> Anthropic Claude Commercial API fixes calc.go & passes vet!
	escOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--agent", "--verify", "--work-dir", workDir, "--no-embed", "--prompt", "Implement Add in calc.go")
	if err != nil {
		t.Fatalf("3-stage commercial API escalation failed: %v\n%s", err, escOut)
	}
	for _, want := range []string{
		"Executed Via: anthropic_api",
		"escalated=true, attempts=3",
		"verified_pass=true",
		"tos_class=proprietary",
		"trainable=false",
	} {
		if !strings.Contains(escOut, want) {
			t.Fatalf("expected %q in escalation report:\n%s", want, escOut)
		}
	}

	// D. Commercial Frontier API High-Availability Failover: simulate Anthropic 503 Overloaded -> automatic failover to Google Gemini Commercial API!
	claudeOverloaded.Store(true)
	failoverOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--tier", "architect", "--agent", "--verify", "--work-dir", workDir, "--no-embed", "--prompt", "Implement Sub in calc.go")
	if err != nil {
		t.Fatalf("Anthropic -> Gemini frontier API failover failed: %v\n%s", err, failoverOut)
	}
	if !strings.Contains(failoverOut, "Executed Via: google_gemini_api") || !strings.Contains(failoverOut, "verified_pass=true") {
		t.Fatalf("expected automatic failover to google_gemini_api, got:\n%s", failoverOut)
	}
	claudeOverloaded.Store(false)

	// E. `galt batch --architect frontier` executes Stage 1 planning AND frontier WorkUnit via Anthropic Commercial API!
	batchOut, _, err := runCLI("", "batch", "--cartridges-dir", cartDir, "--architect", "frontier", "--verify", "--work-dir", workDir, "--no-embed", "--goal", "Build commercial API package")
	if err != nil {
		t.Fatalf("commercial API batch failed: %v\n%s", err, batchOut)
	}
	if !strings.Contains(batchOut, "Architect: anthropic_api") || !strings.Contains(batchOut, "passed") {
		t.Fatalf("unexpected commercial API batch output:\n%s", batchOut)
	}

	// F. `galt chat` `/escalate` and `/review architect` operate over Anthropic Commercial API with zero CLIs!
	chatScript := strings.Join([]string{
		"SHALLOW_LOCAL_ANSWER",
		"/escalate Need deeper architectural reasoning",
		"/review architect",
		"/exit",
	}, "\n") + "\n"
	chatOut, chatErr, err := runCLI(chatScript, "chat", "--cartridges-dir", cartDir, "--tag", "lang:go", "--work-dir", workDir, "--no-warmup", "--no-embed")
	if err != nil {
		t.Fatalf("commercial API chat failed: %v\nstderr:\n%s", err, chatErr)
	}
	if !strings.Contains(chatOut, "Deep Claude Commercial API architectural rescue.") || !strings.Contains(chatErr, "VERDICT: PASS (via anthropic_api/") {
		t.Fatalf("expected /escalate and /review architect via anthropic_api:\nstdout:\n%s\nstderr:\n%s", chatOut, chatErr)
	}

	// G. Confirm consumer CLI canary was NEVER touched across the entire commercial E2E run!
	if _, statErr := os.Stat(cliCanary); statErr == nil {
		t.Fatal("CRITICAL ToS VIOLATION: consumer subscription_cli binary was executed while commercial_mode=true!")
	}
	if localCalls.Load() == 0 || shieldCalls.Load() == 0 || claudeCalls.Load() == 0 || geminiCalls.Load() == 0 {
		t.Fatalf("expected all 4 HTTP servers exercised (local=%d shield=%d claude=%d gemini=%d)",
			localCalls.Load(), shieldCalls.Load(), claudeCalls.Load(), geminiCalls.Load())
	}
}

// TestDualModePersonalChatGPTCLIAndCommercialBYOKKeyDiscovery verifies BOTH:
//  1. Personal / Pilot / PoC mode (`commercial_mode: false`): ChatGPT Codex
//     subscription CLI (`chatgpt_cli`) works out of the box with zero API spend.
//  2. Commercial BYOK mode (`commercial_mode: true`, `byok: true`, `monthly_cap_usd: 0`):
//     all commercial providers can stay `enabled: true` in providers.yaml while
//     Galt dynamically activates ONLY the vendor(s) for which the user brought
//     their own key (`galt auth set chatgpt --stdin` on disk, or `/key set`
//     purely in-memory inside `galt chat` with zero disk persistence).
func TestDualModePersonalChatGPTCLIAndCommercialBYOKKeyDiscovery(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	t.Setenv(brand.HomeEnvVar, cfgDir)
	cartDir := t.TempDir()
	workDir := t.TempDir()

	// Mock ChatGPT Codex subscription CLI (`codex exec --full-auto --ephemeral --json`).
	codexCanary := filepath.Join(t.TempDir(), "codex_cli_invocations.log")
	codexScript := filepath.Join(t.TempDir(), "mock_codex_cli.sh")
	codexSh := "#!/bin/sh\necho invoked >> " + codexCanary + "\n" +
		`printf '{"type":"thread.started","model":"gpt-5-codex"}\n'` + "\n" +
		`printf '{"type":"item.completed","item":{"id":"m1","type":"agent_message","text":"Solved via personal ChatGPT Codex subscription CLI!"}}\n'` + "\n" +
		`printf '{"type":"turn.completed","usage":{"input_tokens":1400,"cached_input_tokens":900,"output_tokens":60}}\n'` + "\n"
	if err := os.WriteFile(codexScript, []byte(codexSh), 0o755); err != nil {
		t.Fatal(err)
	}

	// Mock ChatGPT / OpenAI Platform BYOK server (`OPENAI_API_KEY`).
	chatgptBYOKSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-proj-user-byok-7788" {
			http.Error(w, "invalid openai byok key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-byok-gpt5",
			"model": "gpt-5",
			"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "Solved via user BYOK ChatGPT/OpenAI API key!"}}],
			"usage": {"prompt_tokens": 200, "completion_tokens": 40}
		}`))
	}))
	defer chatgptBYOKSrv.Close()

	// Mock Anthropic Claude BYOK server (only succeeds when user supplies in-memory `/key set anthropic ...`).
	claudeBYOKSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-ephemeral-session-9911" {
			http.Error(w, "invalid anthropic byok key", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{
			"id": "msg_byok_1",
			"model": "claude-sonnet-4-20250514",
			"role": "assistant",
			"stop_reason": "end_turn",
			"content": [{"type": "text", "text": "Solved via ephemeral in-memory session Claude BYOK key!"}],
			"usage": {"input_tokens": 180, "output_tokens": 35}
		}`))
	}))
	defer claudeBYOKSrv.Close()

	// Both commercial BYOK APIs have `enabled: true, byok: true, monthly_cap_usd: 0.0`
	// AND `chatgpt_cli` is `enabled: true` for personal/pilot mode!
	provYAML := `version: 1
defaults:
  primary_local: chatgpt_api
providers:
  - id: chatgpt_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1400
    command: ["` + codexScript + `", "exec", "--full-auto", "--ephemeral", "--json"]
    stdin_prompt: false
    output_format: codex_jsonl

  - id: anthropic_api
    kind: metered_api
    byok: true
    api_format: anthropic_messages
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: "` + claudeBYOKSrv.URL + `/v1"
    api_key_env: ANTHROPIC_API_KEY
    default_model: "claude-sonnet-4-20250514"
    monthly_cap_usd: 0.0

  - id: chatgpt_api
    kind: metered_api
    byok: true
    api_format: openai_compat
    role: architect
    tos_class: proprietary
    enabled: true
    base_url: "` + chatgptBYOKSrv.URL + `/v1"
    api_key_env: OPENAI_API_KEY
    default_model: "gpt-5"
    monthly_cap_usd: 0.0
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

	if _, _, err := runCLI("", "init", "--providers", provSrc); err != nil {
		t.Fatalf("init: %v", err)
	}
	// Start with an empty .env inside isolated cfgDir so no host keys interfere.
	envPath := filepath.Join(cfgDir, ".env")
	if err := os.WriteFile(envPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	goCart := filepath.Join(cartDir, "lang-go")
	if _, _, err := runCLI("", "cartridge", "init", goCart, "--tag", "lang:go"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runCLI("", "cartridge", "load", goCart, "--no-embed"); err != nil {
		t.Fatal(err)
	}

	// 1. PERSONAL / PILOT / POC MODE (`commercial_mode: false`, default):
	// `chatgpt_cli` (Codex subscription CLI) is ACTIVE and executes `--tier architect` at $0 API cost!
	personalOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--tier", "architect", "--no-embed", "--prompt", "Audit concurrency in worker pool")
	if err != nil {
		t.Fatalf("personal mode chatgpt_cli failed: %v\n%s", err, personalOut)
	}
	if !strings.Contains(personalOut, "Executed Via: chatgpt_cli") || !strings.Contains(personalOut, "Solved via personal ChatGPT Codex subscription CLI!") {
		t.Fatalf("expected personal mode to run chatgpt_cli:\n%s", personalOut)
	}

	// 2. SWITCH TO COMMERCIAL BYOK MODE (`commercial_mode: true`):
	// Remove codexCanary to confirm chatgpt_cli is NEVER touched once commercial_mode=true!
	_ = os.Remove(codexCanary)
	if err := os.WriteFile(filepath.Join(cfgDir, "policy.yaml"), []byte("version: 1\ncommercial_mode: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// User brings ONLY their own ChatGPT / OpenAI API key via `galt auth set chatgpt --stdin`!
	setOut, _, err := runCLI("sk-proj-user-byok-7788\n", "auth", "set", "chatgpt", "--stdin")
	if err != nil {
		t.Fatalf("galt auth set chatgpt --stdin: %v", err)
	}
	if strings.Contains(setOut, "sk-proj-user-byok-7788") || !strings.Contains(setOut, "sk-p...7788") {
		t.Fatalf("auth set output must mask secret key, got: %s", setOut)
	}

	statusOut, _, err := runCLI("", "providers", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"BLOCKED (commercial_mode)",
		"BYOK (awaiting ANTHROPIC_API_KEY)",
		"BYOK ACTIVE (est=$0.0000)",
	} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("providers list missing %q:\n%s", want, statusOut)
		}
	}

	// Even though `anthropic_api` sorts alphabetically BEFORE `chatgpt_api` and has `enabled: true`,
	// Galt sees `anthropic_api` has no BYOK key and automatically routes `--tier architect` straight
	// to `chatgpt_api` (with monthly_cap_usd=0.0 uncapped BYOK)!
	byokRunOut, _, err := runCLI("", "run", "--cartridges-dir", cartDir, "--tag", "lang:go", "--tier", "architect", "--no-embed", "--prompt", "Design rate limiter")
	if err != nil {
		t.Fatalf("commercial BYOK chatgpt_api run failed: %v\n%s", err, byokRunOut)
	}
	if !strings.Contains(byokRunOut, "Executed Via: chatgpt_api") || !strings.Contains(byokRunOut, "Solved via user BYOK ChatGPT/OpenAI API key!") {
		t.Fatalf("expected dynamic BYOK key-presence routing to chatgpt_api:\n%s", byokRunOut)
	}

	// 3. Unset disk key (`galt auth unset chatgpt`) and test ephemeral in-memory `/key set anthropic` inside `galt chat`!
	if _, _, err := runCLI("", "auth", "unset", "chatgpt"); err != nil {
		t.Fatalf("auth unset: %v", err)
	}
	chatScript := strings.Join([]string{
		"/key set anthropic sk-ant-ephemeral-session-9911",
		"/key status",
		"/provider claude",
		"Explain lock-free ring buffer memory ordering",
		"/key clear",
		"/exit",
	}, "\n") + "\n"
	chatOut, chatErr, err := runCLI(chatScript, "chat", "--cartridges-dir", cartDir, "--tag", "lang:go", "--work-dir", workDir, "--provider", "architect", "--no-warmup", "--no-embed")
	if err != nil {
		t.Fatalf("chat ephemeral BYOK test failed: %v\nstderr:\n%s", err, chatErr)
	}
	for _, want := range []string{
		"Set in-memory session BYOK key for anthropic_api_key (sk-a...9911) — zero disk persistence.",
		"session (in-memory)",
		"Solved via ephemeral in-memory session Claude BYOK key!",
	} {
		if !strings.Contains(chatOut, want) {
			t.Fatalf("chat output missing %q:\n%s", want, chatOut)
		}
	}
	if strings.Contains(chatOut, "sk-ant-ephemeral-session-9911") {
		t.Fatal("SECURITY VIOLATION: raw BYOK secret leaked into chat stdout!")
	}
	rawEnvBytes, _ := os.ReadFile(envPath)
	if strings.Contains(string(rawEnvBytes), "9911") || strings.Contains(string(rawEnvBytes), "7788") {
		t.Fatalf("expected zero persisted keys in %s after unset + ephemeral /key, got: %s", envPath, string(rawEnvBytes))
	}
	if _, statErr := os.Stat(codexCanary); statErr == nil {
		t.Fatal("CRITICAL ToS VIOLATION: chatgpt_cli executed while commercial_mode=true!")
	}
}
