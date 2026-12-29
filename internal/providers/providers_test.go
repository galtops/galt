package providers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

func TestLoadExampleProvidersConfig(t *testing.T) {
	cfg, err := providers.LoadConfigFile(filepath.Join("..", "..", "configs", "providers.example.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile(providers.example.yaml): %v", err)
	}
	if cfg.Defaults.PrimaryLocal != "ollama_local" {
		t.Fatalf("unexpected primary_local %q", cfg.Defaults.PrimaryLocal)
	}

	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if _, ok := reg.Completer("ollama_local"); !ok {
		t.Fatal("expected ollama_local TurnCompleter")
	}
	if _, ok := reg.Delegator("cursor_agent"); !ok {
		t.Fatal("expected cursor_agent TaskDelegator")
	}
	if _, ok := reg.Delegator("google_agy"); !ok {
		t.Fatal("expected google_agy TaskDelegator")
	}

	// Reject subscription_cli attempting to claim open_permissive ToS.
	badYAML := `
version: 1
defaults:
  primary_local: bad_cli
providers:
  - id: bad_cli
    kind: subscription_cli
    tos_class: open_permissive
    enabled: true
    command: ["agy", "-p"]
`
	if _, err := providers.ParseConfig([]byte(badYAML)); err == nil {
		t.Fatal("expected ParseConfig to reject subscription_cli with open_permissive tos_class")
	}

	// Reject multi-document trailing YAML.
	multiDoc := `
version: 1
defaults:
  primary_local: loc
providers:
  - id: loc
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: http://localhost:11434/v1
---
extra: true
`
	if _, err := providers.ParseConfig([]byte(multiDoc)); err == nil {
		t.Fatal("expected ParseConfig to reject multiple YAML documents")
	}
}

func TestOpenAICompatClientChatEmbeddingsAndInsightForgeExtensions(t *testing.T) {
	ctx := context.Background()

	var gotRawHdr, gotLeaseHdr, gotAuthHdr string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawHdr = r.Header.Get("X-InsightForge-Raw")
		gotLeaseHdr = r.Header.Get("X-InsightForge-Auto-Lease")
		gotAuthHdr = r.Header.Get("Authorization")

		switch r.URL.Path {
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id": "chatcmpl-1",
				"model": "coder-moe",
				"choices": [{
					"index": 0,
					"finish_reason": "stop",
					"message": {
						"role": "assistant",
						"content": "<think>plan retry backoff</think>\nfunc Retry() error { return nil }"
					}
				}],
				"usage": {
					"prompt_tokens": 310,
					"completion_tokens": 48,
					"prompt_tokens_details": {"cached_tokens": 220},
					"completion_tokens_details": {"reasoning_tokens": 12}
				},
				"x_insightforge": {
					"auto_leased": true,
					"raw_mode": true,
					"resolved_model": "qwen3.6:35b",
					"prefill_tok_per_s": 1450.5,
					"decode_tok_per_s": 92.3
				}
			}`))
		case "/v1/embeddings":
			w.Header().Set("Content-Type", "application/json")
			// Intentionally return out-of-order indices to verify index sorting!
			_, _ = w.Write([]byte(`{
				"model": "qwen3-embedding:0.6b",
				"data": [
					{"index": 1, "embedding": [0.0, 1.0, 0.0, 0.0]},
					{"index": 0, "embedding": [1.0, 0.0, 0.0, 0.0]}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "insightforge_local",
		Kind:         provenance.KindLocal,
		TOSClass:     provenance.TOSOpenPermissive,
		Enabled:      true,
		BaseURL:      srv.URL + "/v1",
		APIKey:       "fb_live_secret",
		DefaultModel: "coder-moe",
		EmbedModel:   "qwen3-embedding:0.6b",
		Headers:      map[string]string{"X-InsightForge-Raw": "true"},
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatClient: %v", err)
	}

	turnResp, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{
			{Role: "system", Content: "You are a Go specialist."},
			{Role: "user", Content: "Write a retry helper"},
		},
	})
	if err != nil {
		t.Fatalf("CompleteTurn: %v", err)
	}
	if gotAuthHdr != "Bearer fb_live_secret" || gotRawHdr != "true" || gotLeaseHdr != "true" {
		t.Fatalf("unexpected headers: auth=%q raw=%q lease=%q", gotAuthHdr, gotRawHdr, gotLeaseHdr)
	}
	if turnResp.Model != "qwen3.6:35b" {
		t.Fatalf("expected resolved_model qwen3.6:35b, got %q", turnResp.Model)
	}
	if turnResp.Text != "func Retry() error { return nil }" || turnResp.ReasoningContent != "plan retry backoff" {
		t.Fatalf("unexpected content/think split: text=%q reasoning=%q", turnResp.Text, turnResp.ReasoningContent)
	}
	if turnResp.Usage.PromptTokens != 310 || turnResp.Usage.OutputTokens != 48 || turnResp.Usage.CachedTokens != 220 {
		t.Fatalf("unexpected usage: %+v", turnResp.Usage)
	}

	vecs, err := client.Embed(ctx, providers.EmbedRequest{
		Inputs:  []string{"first", "second"},
		Purpose: providers.EmbedPurposeDocument,
	})
	if err != nil {
		t.Fatalf("Embed: %v", err)
	}
	if len(vecs) != 2 || vecs[0][0] != 1.0 || vecs[1][1] != 1.0 {
		t.Fatalf("expected embeddings sorted by index, got %+v", vecs)
	}

	// Phase 2 AdapterLoader seam returns ErrAdaptersUnsupported in Phase 1.
	if _, err := client.ListAdapters(ctx); !errors.Is(err, providers.ErrAdaptersUnsupported) {
		t.Fatalf("expected ErrAdaptersUnsupported, got %v", err)
	}
}

func TestCLIRunnerParsersTimeoutStdinAndExpiry(t *testing.T) {
	ctx := context.Background()

	// 1. Verify ground-truth Cursor agent JSON usage parsing (matching real agent -p output).
	cursorRaw := `{
		"text": "Refactored retry loop",
		"result": "Refactored retry loop",
		"usage": {
			"input_tokens": 12293,
			"cache_read_input_tokens": 7808,
			"cache_creation_input_tokens": 0,
			"output_tokens": 32,
			"reasoning_tokens": 31,
			"total_tokens": 20133
		},
		"modelUsage": {"grok-4.7": {"inputTokens": 12293, "outputTokens": 32}}
	}`
	txt, mdl, usg := providers.ParseCLIOutput("cursor_json", cursorRaw, "prompt", 1500, "cursor_agent")
	if txt != "Refactored retry loop" || mdl != "grok-4.7" || usg.Estimated {
		t.Fatalf("unexpected cursor_json parse: txt=%q mdl=%q usg=%+v", txt, mdl, usg)
	}
	if usg.PromptTokens != 20101 || usg.CachedTokens != 7808 || usg.OutputTokens != 32 {
		t.Fatalf("unexpected cursor_json usage normalization: %+v", usg)
	}

	// 2. Real subprocess execution with stdin piping + JSON output via helper shell script.
	scriptPath := filepath.Join(t.TempDir(), "mock_cli.sh")
	script := "#!/bin/sh\ncat >/tmp/galt_cli_stdin_test_$$\nINPUT=$(cat /tmp/galt_cli_stdin_test_$$)\nrm -f /tmp/galt_cli_stdin_test_$$\n" +
		`printf '{"result":"ok from cli","usage":{"input_tokens":100,"cache_read_input_tokens":25,"output_tokens":15}}'` + "\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock_cli.sh: %v", err)
	}

	runner, err := providers.NewCLIRunner(providers.CLIRunnerConfig{
		ID:            "claude_cli",
		Enabled:       true,
		ColdStartToks: 1800,
		Command:       []string{scriptPath},
		StdinPrompt:   true,
		OutputFormat:  "claude_json",
	})
	if err != nil {
		t.Fatalf("NewCLIRunner: %v", err)
	}
	res, err := runner.DelegateTask(ctx, providers.TaskBrief{
		SystemGuidance: "Idiomatic Go only",
		TaskPrompt:     "Implement context retry",
		RecipeHints: []providers.RecipeHint{
			{ID: "r1", Title: "Wrap error", Intent: "error chain", SolutionPattern: `fmt.Errorf("%w", err)`},
		},
	})
	if err != nil {
		t.Fatalf("DelegateTask: %v", err)
	}
	if res.Text != "ok from cli" || res.Usage.PromptTokens != 125 || res.Usage.CachedTokens != 25 || res.Usage.OutputTokens != 15 {
		b, _ := json.Marshal(res)
		t.Fatalf("unexpected DelegationResult: %s", string(b))
	}

	// 3. Enforce context timeout cleanly without hanging.
	slowScript := filepath.Join(t.TempDir(), "slow_cli.sh")
	if err := os.WriteFile(slowScript, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatalf("write slow_cli.sh: %v", err)
	}
	slowRunner, _ := providers.NewCLIRunner(providers.CLIRunnerConfig{
		ID:          "slow_cli",
		Enabled:     true,
		Command:     []string{slowScript},
		StdinPrompt: true,
	})
	_, err = slowRunner.DelegateTask(ctx, providers.TaskBrief{
		TaskPrompt: "will timeout",
		Timeout:    80 * time.Millisecond,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on slow subprocess, got %v", err)
	}

	// 4. Enforce subscription expiration cutoff.
	past := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC)
	expiredRunner, _ := providers.NewCLIRunner(providers.CLIRunnerConfig{
		ID:        "claude_cli",
		Enabled:   true,
		ExpiresAt: &past,
		Command:   []string{scriptPath},
		NowFunc:   func() time.Time { return past },
	})
	if _, err := expiredRunner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "hi"}); !errors.Is(err, providers.ErrProviderExpired) {
		t.Fatalf("expected ErrProviderExpired, got %v", err)
	}

	// 5. Plain-text output fallback token estimation.
	plainTxt, plainMdl, plainUsg := providers.ParseCLIOutput("text", "plain cli answer", "twelve chars", 1200, "google_agy")
	if plainTxt != "plain cli answer" || plainMdl != "google_agy" || !plainUsg.Estimated || plainUsg.PromptTokens < 1200 || plainUsg.OutputTokens <= 0 {
		t.Fatalf("unexpected plain-text fallback usage: txt=%q mdl=%q usg=%+v", plainTxt, plainMdl, plainUsg)
	}
}

func TestOpenRouterStubGuardrails(t *testing.T) {
	ctx := context.Background()
	req := providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "hello"}}}

	disabled := providers.NewOpenRouterStub(providers.OpenRouterStubConfig{
		Enabled:       false,
		MonthlyCapUSD: 20.0,
	})
	if _, err := disabled.CompleteTurn(ctx, req); !errors.Is(err, providers.ErrProviderDisabled) {
		t.Fatalf("expected ErrProviderDisabled, got %v", err)
	}

	capped := providers.NewOpenRouterStub(providers.OpenRouterStubConfig{
		Enabled:       true,
		MonthlyCapUSD: 10.0,
		SpentMonthUSD: 10.0,
	})
	if _, err := capped.CompleteTurn(ctx, req); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("expected ErrBudgetCapReached, got %v", err)
	}

	zeroCap := providers.NewOpenRouterStub(providers.OpenRouterStubConfig{
		Enabled:       true,
		MonthlyCapUSD: 0.0,
		SpentMonthUSD: 0.0,
	})
	if _, err := zeroCap.CompleteTurn(ctx, req); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("expected ErrBudgetCapReached on $0 cap, got %v", err)
	}
}

func TestDotEnvResolution(t *testing.T) {
	envFile := filepath.Join(t.TempDir(), ".env")
	content := "# comment\nINSIGHTFORGE_API_KEY=\"fb_live_test123\"\nPLAIN_VAL=abc\n"
	if err := os.WriteFile(envFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	m, err := providers.LoadDotEnv(envFile)
	if err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if got := providers.ResolveEnv("INSIGHTFORGE_API_KEY", m); !strings.HasPrefix(got, "fb_live_test123") {
		t.Fatalf("ResolveEnv got %q", got)
	}
}

func TestToolCallsLoRAAdaptersAndVisionPolicy(t *testing.T) {
	ctx := context.Background()

	// 1. Multimodal Message Marshal/Unmarshal round-trip (plain string vs ContentPart array).
	plainMsg := providers.Message{Role: "user", Content: "hello"}
	plainJSON, err := json.Marshal(plainMsg)
	if err != nil || !strings.Contains(string(plainJSON), `"content":"hello"`) {
		t.Fatalf("expected string content JSON, got %s (%v)", string(plainJSON), err)
	}
	mmMsg := providers.Message{
		Role: "user",
		Parts: []providers.ContentPart{
			{Type: "text", Text: "check layout"},
			{Type: "image_url", ImageURL: &providers.ImageURLPart{URL: "data:image/png;base64,AAAA"}},
		},
	}
	mmJSON, err := json.Marshal(mmMsg)
	if err != nil || !strings.Contains(string(mmJSON), `"image_url"`) {
		t.Fatalf("expected multimodal array JSON, got %s (%v)", string(mmJSON), err)
	}
	var decoded providers.Message
	if err := json.Unmarshal(mmJSON, &decoded); err != nil || len(decoded.Parts) != 2 || decoded.PlainText() != "check layout" {
		t.Fatalf("unexpected multimodal unmarshal: %+v (%v)", decoded, err)
	}

	// 2. Mock server verifying tool_calls, llama-server /lora-adapters, and /v1/vision/digest.
	var gotScalePayload string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{
				"id": "cmpl-tools-1",
				"model": "qwen3.8:27b",
				"choices": [{
					"index": 0,
					"finish_reason": "tool_calls",
					"message": {
						"role": "assistant",
						"content": "",
						"tool_calls": [{
							"id": "call_1",
							"type": "function",
							"function": {"name": "read_file", "arguments": "{\"path\":\"main.go\"}"}
						}]
					}
				}],
				"usage": {"prompt_tokens": 120, "completion_tokens": 18}
			}`))
		case "/lora-adapters":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`[{"id":1,"path":"go.gguf","scale":0.0},{"id":0,"path":"base.gguf","scale":1.0}]`))
				return
			}
			var raw bytes.Buffer
			_, _ = raw.ReadFrom(r.Body)
			gotScalePayload = strings.TrimSpace(raw.String())
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/v1/vision/digest":
			_, _ = w.Write([]byte(`{
				"model": "qwen3.5:9b",
				"mode": "auto",
				"category": "ui_layout_or_visual",
				"contains_pii": false,
				"summary": "Navbar overlaps hero heading",
				"context_block": "[Vision Digest] Navbar overlaps hero heading at 768px",
				"routing": {"policy": "visual_fidelity_turn1_then_evict", "pass_raw_image": true, "evict_after_turn_1": true},
				"token_economics": {"est_raw_image_tokens": 1400, "digest_tokens": 45, "saved_30_turn_loopTokens": 40650}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "insightforge_local",
		Enabled:      true,
		BaseURL:      srv.URL + "/v1",
		DefaultModel: "qwen3.8:27b",
	})
	if err != nil {
		t.Fatal(err)
	}

	turnResp, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{plainMsg},
		Tools: []providers.ToolDef{{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:       "read_file",
				Parameters: json.RawMessage(`{"properties":{"path":{"type":"string"}},"type":"object"}`),
			},
		}},
	})
	if err != nil {
		t.Fatalf("CompleteTurn with tools: %v", err)
	}
	if len(turnResp.ToolCalls) != 1 || turnResp.ToolCalls[0].Function.Name != "read_file" {
		t.Fatalf("expected tool_call read_file, got %+v", turnResp)
	}

	loraClient, err := providers.NewLlamaServerAdapterClient(srv.URL+"/v1", "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	adapters, err := loraClient.ListAdapters(ctx)
	if err != nil || len(adapters) != 2 || adapters[0].ID != 0 {
		t.Fatalf("ListAdapters: %+v (%v)", adapters, err)
	}
	if err := loraClient.SetAdapterScales(ctx, map[int]float32{1: 1.0, 0: 0.0}); err != nil {
		t.Fatalf("SetAdapterScales: %v", err)
	}
	if gotScalePayload != `[{"id":0,"scale":0},{"id":1,"scale":1}]` {
		t.Fatalf("unexpected deterministic LoRA scale payload: %s", gotScalePayload)
	}

	// Vision 3-rule enforcement checks:
	// Rule 3: UI visual bug -> PassRawImage=true, EvictAfterTurn1=true
	visResp, err := client.DigestImage(ctx, providers.VisionDigestRequest{ImageDataURI: "data:image/png;base64,AAAA"})
	if err != nil || !visResp.Routing.PassRawImage || !visResp.Routing.EvictAfterTurn1 {
		t.Fatalf("expected visual_fidelity_turn1_then_evict, got %+v (%v)", visResp, err)
	}
	// Rule 1: PII containment overrides visual category -> PassRawImage=false ALWAYS
	piiPol := providers.EnforceVisionRoutingPolicy(providers.VisionDigestResponse{
		Category:    "ui_layout_or_visual",
		ContainsPII: true,
	}, false)
	if piiPol.PassRawImage || piiPol.Policy != providers.VisionPolicyPIIContainment {
		t.Fatalf("PII containment failed: %+v", piiPol)
	}
	// Rule 2: Terminal/logs distilled locally from Turn 1 -> PassRawImage=false
	termPol := providers.EnforceVisionRoutingPolicy(providers.VisionDigestResponse{
		Category: "terminal_or_logs",
	}, false)
	if termPol.PassRawImage || termPol.Policy != providers.VisionPolicyTextDistillLocally {
		t.Fatalf("terminal_or_logs local distillation failed: %+v", termPol)
	}

	// Verify CLIRunner rejects exit-0 JSON envelopes carrying "is_error": true.
	errScript := filepath.Join(t.TempDir(), "exit0_error.sh")
	_ = os.WriteFile(errScript, []byte("#!/usr/bin/env bash\ncat >/dev/null\necho 'permission required: Write blocked' >&2\nprintf '{\"type\":\"result\",\"subtype\":\"error\",\"is_error\":true,\"result\":\"cancelled\",\"usage\":{\"input_tokens\":100,\"output_tokens\":10}}\\n'\n"), 0o755)
	errRunner, err := providers.NewCLIRunner(providers.CLIRunnerConfig{
		ID:           "cursor_agent",
		Enabled:      true,
		Command:      []string{errScript},
		StdinPrompt:  true,
		OutputFormat: "cursor_json",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = errRunner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "write file"})
	if !errors.Is(err, providers.ErrCLIEnvelopeError) {
		t.Fatalf("expected ErrCLIEnvelopeError on exit-0 is_error=true JSON, got %v", err)
	}
}

func TestMeteredOpenAILocalMockAndHardMonthlyCap(t *testing.T) {
	ctx := context.Background()
	var upstreamCalls int32
	mockOR := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		if got := r.Header.Get("Authorization"); got != "Bearer sk-or-local-mock" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		// 1000 prompt @ $100/1M ($0.10) + 500 completion @ $700/1M ($0.35) = $0.45 actual cost,
		// strictly <= worst-case pre-flight reservation (promptBytes*100/1M + 1000*700/1M >= $0.70).
		_, _ = w.Write([]byte(`{
			"id": "or-1",
			"model": "deepseek/deepseek-chat-v3-0324",
			"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "metered answer"}}],
			"usage": {"prompt_tokens": 1000, "completion_tokens": 500, "cost": 0.45}
		}`))
	}))
	defer mockOR.Close()

	// 1. Remote non-loopback endpoint without API key must fail closed with ErrMeteredAPIKeyMissing before network.
	noKeyRemote, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:            "openrouter",
		Enabled:       true,
		BaseURL:       "https://openrouter.ai/api/v1",
		MonthlyCapUSD: 5.00,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noKeyRemote.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "hi"}},
	}); !errors.Is(err, providers.ErrMeteredAPIKeyMissing) {
		t.Fatalf("expected ErrMeteredAPIKeyMissing on remote keyless openrouter, got %v", err)
	}

	// 2. Local mock OpenRouter with $1.00 hard monthly cap and true worst-case turn reservation:
	//    - Turn 1 (~$0.702 worst-case reserved, $0.45 actual billed) succeeds ($0.45 <= $1.00).
	//    - Turn 2 ($0.45 spent + ~$0.702 worst-case reserved = $1.152 > $1.00) is hard-blocked
	//      BEFORE sending any HTTP request so total spend NEVER overshoots $1.00 (upstreamCalls stays 1!).
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	metered, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:                 "openrouter",
		Enabled:            true,
		BaseURL:            mockOR.URL + "/v1",
		APIKey:             "sk-or-local-mock",
		DefaultModel:       "deepseek/deepseek-chat-v3-0324",
		MonthlyCapUSD:      1.00,
		InputCostPer1MUSD:  100.0,
		OutputCostPer1MUSD: 700.0,
		MaxOutputTokens:    1000,
		NowFunc:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	resp1, err := metered.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "turn 1"}},
	})
	if err != nil || resp1.Usage.EstCostUSD != 0.45 {
		t.Fatalf("turn 1 failed: resp=%+v err=%v", resp1, err)
	}
	if _, err := metered.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "turn 2 would cross $1.00 cap under worst-case reservation"}},
	}); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("turn 2 expected pre-flight ErrBudgetCapReached without overshooting cap, got %v", err)
	}
	if atomic.LoadInt32(&upstreamCalls) != 1 {
		t.Fatalf("expected worst-case reservation to block Turn 2 before HTTP call (upstreamCalls=%d, want 1)", atomic.LoadInt32(&upstreamCalls))
	}

	// 3. Calendar UTC month rollover (2026-12 -> 2027-01) resets monthly spend cleanly!
	now = time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	if _, err := metered.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "january turn 1"}},
	}); err != nil {
		t.Fatalf("expected UTC month rollover to reset cap cleanly, got %v", err)
	}

	// 4. Cross-client / cross-process atomic SQLite BEGIN IMMEDIATE reservation test:
	//    8 independent MeteredOpenAIClient instances (simulating 8 concurrent processes
	//    sharing one SQLite database) race simultaneously against a $1.00 monthly cap
	//    where each turn reserves ~$0.702 and bills $0.45. Exactly ONE turn may reach
	//    the HTTP server and SQLite spent_month_usd must settle at $0.45 (<= $1.00)!
	atomic.StoreInt32(&upstreamCalls, 0)
	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "concurrent_cap.db"),
		EmbedModel: "test-embed",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "openrouter",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 1.00,
	}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var successes int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cliInstance, cErr := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
				ID:                 "openrouter",
				Enabled:            true,
				BaseURL:            mockOR.URL + "/v1",
				APIKey:             "sk-or-local-mock",
				DefaultModel:       "deepseek/deepseek-chat-v3-0324",
				MonthlyCapUSD:      1.00,
				InputCostPer1MUSD:  100.0,
				OutputCostPer1MUSD: 700.0,
				MaxOutputTokens:    1000,
				NowFunc:            func() time.Time { return now },
				ReserveSpend: func(c context.Context, id string, ts time.Time, rUSD float64) (providers.MeteredSpendState, error) {
					p, rErr := st.ReserveProviderSpend(c, id, ts, rUSD)
					if rErr != nil {
						return providers.MeteredSpendState{}, rErr
					}
					return providers.MeteredSpendState{
						Enabled:           p.Enabled,
						MonthlyCapUSD:     p.MonthlyCapUSD,
						EffectiveSpentUSD: p.EffectiveSpendUSD(ts),
						SpendMonth:        p.SpendMonth,
					}, nil
				},
				ReconcileSpend: func(c context.Context, id string, rMonth string, ts time.Time, rUSD, aUSD float64) error {
					return st.ReconcileProviderSpend(c, id, rMonth, ts, rUSD, aUSD)
				},
			})
			if cErr != nil {
				return
			}
			if resp, tErr := cliInstance.CompleteTurn(ctx, providers.TurnRequest{
				Messages: []providers.Message{{Role: "user", Content: "concurrent metered call"}},
			}); tErr == nil && resp.Usage.SpendCommitted {
				atomic.AddInt32(&successes, 1)
			}
		}()
	}
	wg.Wait()

	if successes != 1 || atomic.LoadInt32(&upstreamCalls) != 1 {
		t.Fatalf("expected atomic SQLite reservation to admit exactly 1 of 8 concurrent turns: successes=%d upstreamCalls=%d", successes, atomic.LoadInt32(&upstreamCalls))
	}
	finalProv, err := st.GetProvider(ctx, "openrouter")
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(finalProv.EffectiveSpendUSD(now)-0.45) > 1e-6 {
		t.Fatalf("expected reconciled SQLite spend $0.4500, got $%.6f", finalProv.EffectiveSpendUSD(now))
	}

	// 5. Missing/zero upstream usage fail-safe: a gateway returning HTTP 200 with
	//    no usage object must retain the full pre-flight worstCaseUSD reservation
	//    rather than releasing spend to $0.
	noUsageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"or-nousage","model":"deepseek/deepseek-chat-v3-0324","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"missing usage"}}]}`))
	}))
	defer noUsageSrv.Close()

	noUsageClient, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:                 "openrouter",
		Enabled:            true,
		BaseURL:            noUsageSrv.URL + "/v1",
		APIKey:             "sk-or-local-mock",
		DefaultModel:       "deepseek/deepseek-chat-v3-0324",
		MonthlyCapUSD:      1.00,
		InputCostPer1MUSD:  100.0,
		OutputCostPer1MUSD: 700.0,
		MaxOutputTokens:    1000,
		NowFunc:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	noUsageResp, err := noUsageClient.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "missing usage turn"}},
	})
	if err != nil || noUsageResp.Usage.EstCostUSD < 0.70 || !noUsageResp.Usage.Estimated {
		t.Fatalf("expected missing-usage response to bill full worst-case >= $0.70 (estimated=true), got resp=%+v err=%v", noUsageResp, err)
	}
	if _, err := noUsageClient.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "second missing-usage turn must block"}},
	}); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("expected second missing-usage turn to hit ErrBudgetCapReached, got %v", err)
	}

	// 6. OpenRouter `OPEN_ROUTER_API_KEY` alias + `openrouter/free` ("cost": 0) & paid ("cost": 0.00018):
	freeAndPaidSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if got := r.Header.Get("Authorization"); got != "Bearer sk-or-underscore-env" {
			http.Error(w, "missing underscore env bearer", http.StatusUnauthorized)
			return
		}
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Model == "openrouter/free" {
			_, _ = w.Write([]byte(`{"id":"or-free","model":"nvidia/nemotron-3-nano:free","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"PONG","reasoning":"think"}}],"usage":{"prompt_tokens":24,"completion_tokens":8,"cost":0}}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"or-paid","model":"google/gemini-2.5-flash-lite","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"PAID_OK"}}],"usage":{"prompt_tokens":100,"completion_tokens":40,"cost":0.00018}}`))
	}))
	defer freeAndPaidSrv.Close()

	fc, err := providers.ParseConfig([]byte(`version: 1
defaults:
  primary_local: openrouter
providers:
  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: true
    base_url: "` + freeAndPaidSrv.URL + `/v1"
    api_key_env: OPENROUTER_API_KEY
    default_model: openrouter/free
    monthly_cap_usd: 1.00
`))
	if err != nil {
		t.Fatal(err)
	}
	regAlias, err := providers.NewRegistry(fc, providers.RegistryOptions{
		DotEnv: map[string]string{"OPEN_ROUTER_API_KEY": "sk-or-underscore-env"},
		Now:    now,
	})
	if err != nil {
		t.Fatal(err)
	}
	orComp, ok := regAlias.Completer("openrouter")
	if !ok {
		t.Fatal("missing openrouter completer")
	}
	freeResp, err := orComp.CompleteTurn(ctx, providers.TurnRequest{
		Model:    "openrouter/free",
		Messages: []providers.Message{{Role: "user", Content: "ping"}},
	})
	if err != nil || freeResp.Usage.EstCostUSD != 0 || freeResp.ReasoningContent != "think" {
		t.Fatalf("expected $0.00 cost and reasoning parsing on openrouter/free, got resp=%+v err=%v", freeResp, err)
	}
	paidResp, err := orComp.CompleteTurn(ctx, providers.TurnRequest{
		Model:    "google/gemini-2.5-flash-lite",
		Messages: []providers.Message{{Role: "user", Content: "ping paid"}},
	})
	if err != nil || math.Abs(paidResp.Usage.EstCostUSD-0.00018) > 1e-9 {
		t.Fatalf("expected authoritative $0.000180 cost on unconfigured paid model, got resp=%+v err=%v", paidResp, err)
	}
}

func TestOpenAICompatRetriesTransient502GatewayBlip(t *testing.T) {
	ctx := context.Background()
	var chatCalls, embedCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/chat/completions":
			chatCalls++
			if chatCalls <= 2 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("502 Bad Gateway"))
				return
			}
			_, _ = w.Write([]byte(`{"id":"ok","model":"qwen3.8:27b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"recovered after 502"}}],"usage":{"prompt_tokens":12,"completion_tokens":4}}`))
		case "/v1/embeddings":
			embedCalls++
			if embedCalls == 1 {
				w.WriteHeader(http.StatusGatewayTimeout)
				_, _ = w.Write([]byte("504 Gateway Timeout"))
				return
			}
			_, _ = w.Write([]byte(`{"model":"qwen3-embedding:0.6b","data":[{"index":0,"embedding":[0.25,0.5,0.75,1.0]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "insightforge_local",
		Enabled:      true,
		BaseURL:      srv.URL + "/v1",
		DefaultModel: "qwen3.8:27b",
		EmbedModel:   "qwen3-embedding:0.6b",
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{Role: "user", Content: "hello"}},
	})
	if err != nil || resp.Text != "recovered after 502" || chatCalls != 3 {
		t.Fatalf("expected CompleteTurn to recover on 3rd attempt after 2x 502, got calls=%d resp=%+v err=%v", chatCalls, resp, err)
	}

	vecs, err := client.Embed(ctx, providers.EmbedRequest{Inputs: []string{"hello"}})
	if err != nil || len(vecs) != 1 || embedCalls != 2 {
		t.Fatalf("expected Embed to recover on 2nd attempt after 503, got calls=%d vecs=%v err=%v", embedCalls, vecs, err)
	}
}
