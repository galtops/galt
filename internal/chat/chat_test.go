// Package chat_test exercises Galt's zero-CGO interactive REPL (`internal/chat`)
// end-to-end without spawning external PTYs or requiring live GPUs.
//
// Educational Testing Notes:
//   - Stream Dependency Injection (`io.Reader` / `io.Writer`): Because `chat.Session`
//     reads from an injected `Stdin` (`strings.NewReader`) and separates assistant/
//     slash-command output (`Stdout`) from REPL prompts, live `[turn N] tool:`
//     traces, and 1-line cost/token footers (`Stderr`), every multi-turn session
//     runs deterministically in-memory in milliseconds with zero PTY race flakiness.
//   - Multi-Line Continuation & Fenced Code Parsing: Engineers paste multi-line Go
//     functions wrapped in ```go ... ``` fences or split long instructions across
//     lines with trailing `\`. `TestMultiTurnMemoryMultilineAndEOFExit` verifies
//     that `bufio.Reader` reassembles both forms faithfully and exits cleanly on
//     `io.EOF` (`Ctrl-D`) even when the final line lacks a trailing newline.
//   - KV-Cache-Safe History Compaction: Stateless `/v1/chat/completions` backends
//     re-evaluate prompt tokens whenever prefix bytes `0..N` change. In our multi-
//     turn tests we verify that `messages[0]` (`Cartridge.SystemPrompt`) stays
//     byte-identical across turns while older `[user, assistant]` pairs fold into
//     a bounded deterministic `[user, assistant]` summary pair when history tokens
//     exceed `CompactionBudgetTokens` (or when `/compact` is invoked).
package chat_test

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/chat"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/tokenizer"
	"github.com/galtops/galt/internal/verify"
)

type capturedChatPayload struct {
	Model          string                    `json:"model"`
	Messages       []providers.Message       `json:"messages"`
	Tools          []providers.ToolDef       `json:"tools"`
	ResponseFormat *providers.ResponseFormat `json:"response_format,omitempty"`
}

type chatFixture struct {
	rt           *router.Router
	st           *store.SQLite
	cartDir      string
	localSrv     *httptest.Server
	meteredSrv   *httptest.Server
	cliInputFile string
}

func setupChatFixture(
	t *testing.T,
	localHandler http.HandlerFunc,
	meteredHandler http.HandlerFunc,
	verifier verify.Runner,
	cartDirs []string,
) *chatFixture {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 6, 45, 0, 0, time.UTC)

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tokenizer":
			w.Header().Set("Content-Type", "application/json")
			if strings.EqualFold(r.URL.Query().Get("model"), "qwen3.6:35b") {
				_, _ = w.Write([]byte(`{"model":"qwen3.6:35b","resolved_model":"qwen3.6:35b","active_num_ctx":24576,"single_gpu_num_ctx":24576,"dual_gpu_num_ctx":98304,"dual_gpu_only":true,"native_context_length":262144}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","resolved_model":"qwen3.8:27b","active_num_ctx":24576,"single_gpu_num_ctx":24576,"dual_gpu_num_ctx":65536,"dual_gpu_only":false,"native_context_length":262144}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			localHandler(w, r)
		case r.Method == http.MethodPost && (r.URL.Path == "/v1/chat/completions" || r.URL.Path == "/v1/embeddings" || r.URL.Path == "/v1/vision/digest" || r.URL.Path == "/v1/tokenize"):
			localHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(localSrv.Close)

	if meteredHandler == nil {
		meteredHandler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id": "cmpl-metered-1",
				"model": "deepseek/deepseek-chat",
				"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "metered quota-shield answer"}}],
				"usage": {"prompt_tokens": 1000, "completion_tokens": 200}
			}`))
		}
	}
	meteredSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"deepseek/deepseek-chat","context_length":163840,"top_provider":{"context_length":163840}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			meteredHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(meteredSrv.Close)

	dbPath := filepath.Join(t.TempDir(), "chat_test.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Mock subscription CLI script that records its stdin TaskBrief to cliInputFile
	// so tests can verify multi-turn context propagation into TaskDelegator briefs.
	cliInputFile := filepath.Join(t.TempDir(), "cli_last_stdin.txt")
	cliBin := filepath.Join(t.TempDir(), "mock_cursor_agent.sh")
	cliScript := fmt.Sprintf("#!/bin/sh\ncat > %q\n"+
		`printf '{"result":"architect subscription cli answer","usage":{"input_tokens":320,"output_tokens":64}}'`+"\n",
		cliInputFile,
	)
	if err := os.WriteFile(cliBin, []byte(cliScript), 0o755); err != nil {
		t.Fatalf("write mock_cursor_agent.sh: %v", err)
	}

	cfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal:  "insightforge_local",
			EmbedProvider: "insightforge_local",
			EmbedModel:    "qwen3-embedding:0.6b",
			EmbedDim:      4,
		},
		Providers: []providers.ProviderSpec{
			{
				ID:           "insightforge_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      localSrv.URL + "/v1",
				DefaultModel: "qwen3.8:27b",
				EmbedModel:   "qwen3-embedding:0.6b",
			},
			{
				ID:                 "openrouter",
				Kind:               provenance.KindMeteredAPI,
				TOSClass:           provenance.TOSProprietary,
				Enabled:            true,
				BaseURL:            meteredSrv.URL + "/v1",
				APIKeyEnv:          "OPENROUTER_API_KEY",
				DefaultModel:       "deepseek/deepseek-chat",
				MonthlyCapUSD:      5.00,
				InputCostPer1MUSD:  0.27,
				OutputCostPer1MUSD: 1.10,
			},
			{
				ID:            "cursor_agent",
				Kind:          provenance.KindSubscriptionCLI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ColdStartToks: 1500,
				Command:       []string{cliBin},
				StdinPrompt:   true,
				OutputFormat:  "cursor_json",
			},
		},
	}

	storeRecs := make(map[string]store.ProviderRecord, len(cfg.Providers))
	for _, p := range cfg.Providers {
		rec, err := p.ToStoreRecord()
		if err != nil {
			t.Fatalf("ToStoreRecord(%s): %v", p.ID, err)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			t.Fatalf("UpsertProvider(%s): %v", p.ID, err)
		}
		storeRecs[rec.ID] = rec
	}

	dotEnv := map[string]string{"OPENROUTER_API_KEY": "sk-or-test-clean-key"}
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{
		DotEnv:       dotEnv,
		StoreRecords: storeRecs,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("providers.NewRegistry: %v", err)
	}

	if len(cartDirs) == 0 {
		cartDirs = []string{filepath.Join("..", "..", "cartridges")}
	}

	// Seed lang:go recipes into SQLite so hybrid FTS5 + sqlite-vec /search works out of the box.
	if langGo, err := cartridge.DiscoverByTag(cartDirs, "lang:go"); err == nil && len(langGo.SeedRecipes) > 0 {
		emb, _ := reg.DefaultEmbedder()
		if _, err := cartridge.Seed(ctx, langGo, st, emb); err != nil {
			t.Fatalf("cartridge.Seed(lang:go): %v", err)
		}
	}

	counter := tokenizer.NewThreeTierCounter(tokenizer.ThreeTierConfig{
		Calibration: st,
	})

	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      verifier,
		TokenCounter:  counter,
		DotEnv:        dotEnv,
		CartridgeDirs: cartDirs,
		ProjectName:   "galt-chat-test",
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	return &chatFixture{
		rt:           rt,
		st:           st,
		cartDir:      cartDirs[0],
		localSrv:     localSrv,
		meteredSrv:   meteredSrv,
		cliInputFile: cliInputFile,
	}
}

func writeEmbedResponse(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Input []string `json:"input"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	type item struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	}
	data := make([]item, len(body.Input))
	for i := range body.Input {
		data[i] = item{Index: i, Embedding: []float32{0.75, 0.25, 0.1, float32(i + 1)}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"model": "qwen3-embedding:0.6b",
		"data":  data,
	})
}

func TestDetectWorkspaceTag(t *testing.T) {
	cartDirs := []string{filepath.Join("..", "..", "cartridges")}

	cases := []struct {
		name     string
		filename string
		wantTag  string
	}{
		{name: "go_mod", filename: "go.mod", wantTag: "lang:go"},
		{name: "pyproject", filename: "pyproject.toml", wantTag: "lang:python"},
		{name: "python_file", filename: "worker.py", wantTag: "lang:python"},
		{name: "cargo", filename: "Cargo.toml", wantTag: "lang:rust"},
		{name: "tanka", filename: "jsonnetfile.json", wantTag: "k8s:tanka"},
		{name: "opentofu", filename: "main.tf", wantTag: "iac:opentofu"},
		{name: "mise", filename: "mise.toml", wantTag: "ops:mise"},
		{name: "empty_fallback", filename: "", wantTag: "lang:go"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.filename != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.filename), []byte("# marker\n"), 0o644); err != nil {
					t.Fatalf("write marker %s: %v", tc.filename, err)
				}
			}
			got := chat.DetectWorkspaceTag(dir, cartDirs)
			if got != tc.wantTag {
				t.Fatalf("DetectWorkspaceTag(%s) = %q, want %q", tc.name, got, tc.wantTag)
			}
		})
	}
}

func TestMultiTurnMemoryMultilineAndEOFExit(t *testing.T) {
	var mu sync.Mutex
	var payloads []capturedChatPayload

	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}

		var p capturedChatPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		turnNum := len(payloads) + 1
		payloads = append(payloads, p)
		mu.Unlock()

		reply := fmt.Sprintf("assistant-reply-turn-%d", turnNum)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    fmt.Sprintf("cmpl-%d", turnNum),
			"model": "qwen3.8:27b",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": reply,
				},
			}},
			"usage": map[string]any{
				"prompt_tokens":     200 + turnNum*50,
				"completion_tokens": 30,
				"prompt_tokens_details": map[string]any{
					"cached_tokens": 160,
				},
			},
		})
	}

	fx := setupChatFixture(t, handler, nil, nil, nil)
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Note: Turn 1 uses trailing '\' continuation; Turn 2 uses ```go ... ``` fenced
	// multi-line code; Turn 3 omits a trailing newline to test clean Ctrl-D / io.EOF exit!
	script := strings.Join([]string{
		"Explain sync.Once \\",
		"and why initialization is concurrency-safe",
		"```go",
		"func BrokenInit() {",
		"\tprintln(\"race\")",
		"}",
		"```",
		"Combine Turn 1 and Turn 2 into an idiomatic fix",
	}, "\n")

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:  fx.rt,
		Stdin:   strings.NewReader(script),
		Stdout:  &stdout,
		Stderr:  &stderr,
		WorkDir: workDir,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}
	if sess.ActiveTag() != "lang:go" {
		t.Fatalf("auto-detected ActiveTag = %q, want lang:go", sess.ActiveTag())
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v (stderr=%s)", err, stderr.String())
	}

	if stats.TurnsCompleted != 3 {
		t.Fatalf("TurnsCompleted = %d, want 3", stats.TurnsCompleted)
	}
	if stats.PromptTokens != (250 + 300 + 350) {
		t.Fatalf("PromptTokens = %d, want 900", stats.PromptTokens)
	}
	if stats.OutputTokens != 90 || stats.CachedTokens != 480 {
		t.Fatalf("unexpected OutputTokens=%d CachedTokens=%d", stats.OutputTokens, stats.CachedTokens)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) != 3 {
		t.Fatalf("captured %d chat payloads, want 3", len(payloads))
	}

	// Turn 1: [system, user] with '\' continuation joined across lines.
	if len(payloads[0].Messages) != 2 {
		t.Fatalf("Turn 1 messages len = %d, want 2", len(payloads[0].Messages))
	}
	if !strings.Contains(payloads[0].Messages[1].Content, "Explain sync.Once \nand why initialization is concurrency-safe") {
		t.Fatalf("Turn 1 user prompt missing joined backslash continuation: %q", payloads[0].Messages[1].Content)
	}

	// Turn 2: [system, prior_user_1, prior_assistant_1, user_2] — PriorHistory MUST be visible!
	if len(payloads[1].Messages) != 4 {
		t.Fatalf("Turn 2 messages len = %d, want 4 (%+v)", len(payloads[1].Messages), payloads[1].Messages)
	}
	if payloads[1].Messages[1].Role != "user" || !strings.Contains(payloads[1].Messages[1].Content, "Explain sync.Once") {
		t.Fatalf("Turn 2 missing Turn 1 user history: %+v", payloads[1].Messages[1])
	}
	if payloads[1].Messages[2].Role != "assistant" || payloads[1].Messages[2].Content != "assistant-reply-turn-1" {
		t.Fatalf("Turn 2 missing Turn 1 assistant history: %+v", payloads[1].Messages[2])
	}
	if !strings.Contains(payloads[1].Messages[3].Content, "```go\nfunc BrokenInit() {\n\tprintln(\"race\")\n}\n```") {
		t.Fatalf("Turn 2 fenced code block corrupted: %q", payloads[1].Messages[3].Content)
	}

	// Turn 3: [system, u1, a1, u2, a2, u3] with byte-identical messages[0] KV-cache prefix!
	if len(payloads[2].Messages) != 6 {
		t.Fatalf("Turn 3 messages len = %d, want 6", len(payloads[2].Messages))
	}
	if payloads[0].Messages[0].Content != payloads[1].Messages[0].Content ||
		payloads[1].Messages[0].Content != payloads[2].Messages[0].Content {
		t.Fatal("KV-cache prefix violation: messages[0] system prompt mutated across turns")
	}

	if !strings.Contains(stdout.String(), "assistant-reply-turn-1") ||
		!strings.Contains(stdout.String(), "assistant-reply-turn-3") {
		t.Fatalf("Stdout missing assistant replies: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "[via insightforge_local/qwen3.8:27b |") ||
		!strings.Contains(stderr.String(), "Session summary: 3 turn(s)") {
		t.Fatalf("Stderr missing turn footer or EOF session summary: %q", stderr.String())
	}
}

func TestProviderSwitchingTagVerifyPruneAndSearch(t *testing.T) {
	var mu sync.Mutex
	var localSysPrompts []string
	var localModels []string
	var meteredCalls int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		if len(p.Messages) > 0 {
			localSysPrompts = append(localSysPrompts, p.Messages[0].Content)
		}
		localModels = append(localModels, p.Model)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-local",
			"model": p.Model,
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": "local specialist response"},
			}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 25},
		})
	}

	meteredHandler := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&meteredCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-openrouter",
			"model": "deepseek/deepseek-chat",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": "openrouter metered response"},
			}},
			"usage": map[string]any{"prompt_tokens": 2000, "completion_tokens": 500},
		})
	}

	fx := setupChatFixture(t, localHandler, meteredHandler, nil, nil)
	workDir := t.TempDir()
	goSrc := "package sample\n\n// RetryOperation retries fn.\nfunc RetryOperation() error { return nil }\n"
	if err := os.WriteFile(filepath.Join(workDir, "retry.go"), []byte(goSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	script := strings.Join([]string{
		"/help",
		"First local turn on Go",
		"/provider metered",
		"Second turn on metered MoE shield",
		"/provider architect",
		"Third turn on architect CLI referencing earlier turns",
		"/provider insightforge_local",
		"/model qwen3.6:35b",
		"/tag lang:python",
		"Fourth turn on Python Cartridge with custom model",
		"/model default",
		"/verify on",
		"/verify docker",
		"/verify none",
		"/verify off",
		"/prune 2048",
		"/prune RetryOperation",
		"/prune off",
		"/search error",
		"/status",
		"/clear",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:     fx.rt,
		Stdin:      strings.NewReader(script),
		Stdout:     &stdout,
		Stderr:     &stderr,
		WorkDir:    workDir,
		InitialTag: "lang:go",
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v (stderr=%s)", err, stderr.String())
	}

	if stats.TurnsCompleted != 4 {
		t.Fatalf("TurnsCompleted = %d, want 4", stats.TurnsCompleted)
	}
	if atomic.LoadInt32(&meteredCalls) != 1 {
		t.Fatalf("meteredCalls = %d, want 1", meteredCalls)
	}
	if stats.TotalCostUSD <= 0 {
		t.Fatalf("expected positive TotalCostUSD from metered openrouter turn, got %.6f", stats.TotalCostUSD)
	}
	if len(sess.History()) != 0 {
		t.Fatalf("expected empty history after /clear, got %d messages", len(sess.History()))
	}

	// Verify TaskDelegator (cursor_agent) received Prior Session Context from Turns 1 & 2!
	cliBrief, err := os.ReadFile(fx.cliInputFile)
	if err != nil {
		t.Fatalf("read cli_last_stdin.txt: %v", err)
	}
	if !strings.Contains(string(cliBrief), "### Prior Session Context") ||
		!strings.Contains(string(cliBrief), "First local turn on Go") ||
		!strings.Contains(string(cliBrief), "openrouter metered response") {
		t.Fatalf("TaskDelegator brief missing multi-turn history context:\n%s", string(cliBrief))
	}

	// Verify /tag lang:python switched Cartridge system prompt and /model qwen3.6:35b applied!
	mu.Lock()
	if len(localSysPrompts) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 local turns (Turn 1 Go, Turn 4 Python), got %d", len(localSysPrompts))
	}
	goSys, pySys := localSysPrompts[0], localSysPrompts[1]
	turn4Model := localModels[1]
	mu.Unlock()

	if goSys == pySys {
		t.Fatal("expected /tag lang:python to load distinct Cartridge system prompt")
	}
	if turn4Model != "qwen3.6:35b" {
		t.Fatalf("expected Turn 4 model override qwen3.6:35b, got %q", turn4Model)
	}

	out := stdout.String()
	for _, want := range []string{
		"=== Galt Interactive Chat Commands ===",
		"Switched route: provider=auto tier=metered",
		"Switched route: provider=auto tier=architect",
		"Switched route: provider=insightforge_local tier=local",
		"Switched tag to lang:python",
		"preserved 6 history messages",
		"Verification: on (sandbox=docker)",
		"Per-turn workspace pruning budget set to 2048 tokens.",
		"=== Workspace Context Pruner",
		"RetryOperation",
		"Recipe cache search",
		"=== Session Status ===",
		"Cleared conversation history.",
		"Session summary: 4 turn(s)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("Stdout missing %q:\n%s", want, out)
		}
	}
}

func TestNewProjectCreationVerificationAndCaptureGate(t *testing.T) {
	// Create a clean-room lang:go Cartridge in a temp dir whose verification suite
	// runs real `gofmt -l .`, `go vet ./...`, and `go test -count=1 ./...` (works
	// identically under both CGO_ENABLED=0 and CGO_ENABLED=1!).
	cartRoot := t.TempDir()
	goCartDir := filepath.Join(cartRoot, "lang-go")
	if err := os.MkdirAll(goCartDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  capability_tag: lang:go
  description: Clean-room Go specialist with deterministic gofmt/vet/test verification.
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  preferred_local_models:
    - qwen3.8:27b
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: gofmt
      cmd: ["gofmt", "-l", "."]
      required: true
      fail_on_output: true
    - name: go-vet
      cmd: ["go", "vet", "./..."]
      required: true
    - name: go-test
      cmd: ["go", "test", "-count=1", "./..."]
      required: true
`
	if err := os.WriteFile(filepath.Join(goCartDir, "cartridge.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goCartDir, "system.md"), []byte("You are a Go specialist."), 0o644); err != nil {
		t.Fatal(err)
	}

	var callSeq int32
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}

		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		n := atomic.AddInt32(&callSeq, 1)

		w.Header().Set("Content-Type", "application/json")

		switch n {
		case 1:
			// Turn 1: Unverified conversational question (RunVerification=false).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-unverified",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "Unverified draft idea"},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
			})

		case 2:
			// Turn 2 (/new <dir> lang:go ...), Agent Loop Step 1: emit 3 edit_file tool calls
			// creating a complete, gofmt-clean Go module + unit test from scratch!
			goModArgs, _ := json.Marshal(map[string]any{
				"path":              "go.mod",
				"old_text":          "",
				"new_text":          "module example.com/adder\n\ngo 1.24\n",
				"create_if_missing": true,
			})
			adderGoArgs, _ := json.Marshal(map[string]any{
				"path":              "adder.go",
				"old_text":          "",
				"new_text":          "package adder\n\n// Add returns the sum of a and b.\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
				"create_if_missing": true,
			})
			adderTestArgs, _ := json.Marshal(map[string]any{
				"path":              "adder_test.go",
				"old_text":          "",
				"new_text":          "package adder\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif got := Add(19, 23); got != 42 {\n\t\tt.Fatalf(\"Add(19, 23) = %d, want 42\", got)\n\t}\n}\n",
				"create_if_missing": true,
			})

			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-new-tools",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":    "assistant",
						"content": "",
						"tool_calls": []map[string]any{
							{
								"id":   "call_gomod",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": string(goModArgs),
								},
							},
							{
								"id":   "call_src",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": string(adderGoArgs),
								},
							},
							{
								"id":   "call_test",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": string(adderTestArgs),
								},
							},
						},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 220, "completion_tokens": 95},
			})

		default:
			// Turn 2, Agent Loop Step 2: tool outputs succeeded -> return final summary.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-new-done",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": "Created example.com/adder with Add(a, b int) int and passing TestAdd.",
					},
				}},
				"usage": map[string]any{"prompt_tokens": 310, "completion_tokens": 28},
			})
		}
	}

	fx := setupChatFixture(t, localHandler, nil, verify.NewExecRunner(), []string{cartRoot})

	initialDir := t.TempDir()
	newPkgDir := filepath.Join(t.TempDir(), "fresh-adder-pkg")

	script := strings.Join([]string{
		"Sketch an adder package idea without verification",
		"/capture Should Fail Because Unverified",
		fmt.Sprintf("/new %s lang:go Create Go package adder with Add(a, b int) int and unit tests", newPkgDir),
		"/capture Verified Clean-Room Go Adder Package",
		"/search Verified Clean-Room Go Adder Package",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         initialDir,
		InitialTag:      "lang:go",
		RunVerification: false,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	// 1. Verify /new switched session WorkDir and created & verified the Go package on disk!
	wantRealDir, _ := filepath.EvalSymlinks(newPkgDir)
	if sess.WorkDir() != wantRealDir {
		t.Fatalf("sess.WorkDir() = %q, want %q", sess.WorkDir(), wantRealDir)
	}
	if _, err := os.Stat(filepath.Join(newPkgDir, "adder_test.go")); err != nil {
		t.Fatalf("expected adder_test.go created inside %s: %v", newPkgDir, err)
	}
	if stats.VerificationsPassed != 1 || stats.VerificationsFailed != 0 {
		t.Fatalf("unexpected verification stats: passed=%d failed=%d (stderr=%s)", stats.VerificationsPassed, stats.VerificationsFailed, stderr.String())
	}

	// 2. Verify first /capture (unverified) was refused and second /capture (verified) succeeded!
	if stats.RecipesCaptured != 1 {
		t.Fatalf("RecipesCaptured = %d, want 1", stats.RecipesCaptured)
	}
	if !strings.Contains(stderr.String(), `capture refused: last turn verification status is "not_run"`) {
		t.Fatalf("expected unverified /capture refusal in stderr, got:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "[turn 1] edit_file: ") || !strings.Contains(stderr.String(), "/adder.go") {
		t.Fatalf("expected live verbose OnToolCall trace in stderr, got:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "verify=passed | trainable=true") {
		t.Fatalf("expected verify=passed | trainable=true turn footer in stderr, got:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "Captured verified recipe") ||
		!strings.Contains(stdout.String(), "Verified Clean-Room Go Adder Package") {
		t.Fatalf("expected captured recipe confirmation & /search hit in stdout:\n%s", stdout.String())
	}
}

func TestBatchSlashCommand(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "alpha.go"), []byte("package pair\n\nfunc Alpha() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "beta.go"), []byte("package pair\n\nfunc Beta() int { return 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		w.Header().Set("Content-Type", "application/json")

		// Stage 1: Architect decomposition request sets response_format.type == "json_object".
		if p.ResponseFormat != nil && p.ResponseFormat.Type == "json_object" {
			planJSON := `{
				"goal": "Upgrade Alpha and Beta return values",
				"units": [
					{"id": "u1", "title": "Update Alpha", "prompt": "Change Alpha to return 10", "capability_tag": "lang:go", "target_files": ["alpha.go"], "tier_hint": "local"},
					{"id": "u2", "title": "Update Beta", "prompt": "Change Beta to return 20", "capability_tag": "lang:go", "target_files": ["beta.go"], "tier_hint": "local"}
				]
			}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-arch",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": planJSON}}},
				"usage":   map[string]any{"prompt_tokens": 180, "completion_tokens": 90},
			})
			return
		}

		// Stage 3: Worker agent loop turns. If last message is role=="tool", complete the unit;
		// otherwise emit edit_file for alpha.go or beta.go based on the unit prompt.
		lastMsg := p.Messages[len(p.Messages)-1]
		if lastMsg.Role == "tool" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-worker-done",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Unit edit complete."}}},
				"usage":   map[string]any{"prompt_tokens": 150, "completion_tokens": 15},
			})
			return
		}

		var editArgs []byte
		if strings.Contains(lastMsg.Content, "Change Alpha to return 10") {
			editArgs, _ = json.Marshal(map[string]any{
				"path":     "alpha.go",
				"old_text": "func Alpha() int { return 1 }",
				"new_text": "func Alpha() int { return 10 }",
			})
		} else {
			editArgs, _ = json.Marshal(map[string]any{
				"path":     "beta.go",
				"old_text": "func Beta() int { return 2 }",
				"new_text": "func Beta() int { return 20 }",
			})
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-worker-edit",
			"model": "qwen3.8:27b",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":   "call_edit_1",
						"type": "function",
						"function": map[string]any{
							"name":      "edit_file",
							"arguments": string(editArgs),
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 160, "completion_tokens": 45},
		})
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:     fx.rt,
		Stdin:      strings.NewReader("/batch Upgrade Alpha and Beta return values\n/quit\n"),
		Stdout:     &stdout,
		Stderr:     &stderr,
		WorkDir:    workDir,
		InitialTag: "lang:go",
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v (stderr=%s)", err, stderr.String())
	}
	if stats.TurnsCompleted != 1 {
		t.Fatalf("TurnsCompleted = %d, want 1", stats.TurnsCompleted)
	}

	alphaBytes, _ := os.ReadFile(filepath.Join(workDir, "alpha.go"))
	betaBytes, _ := os.ReadFile(filepath.Join(workDir, "beta.go"))
	if !strings.Contains(string(alphaBytes), "return 10") || !strings.Contains(string(betaBytes), "return 20") {
		t.Fatalf("expected both alpha.go and beta.go updated by /batch, got alpha=%q beta=%q", string(alphaBytes), string(betaBytes))
	}
	if !strings.Contains(stdout.String(), "=== Batch Execution Summary ===") ||
		!strings.Contains(stdout.String(), "2 unit(s) across 1 level(s)") {
		t.Fatalf("unexpected /batch summary output:\n%s", stdout.String())
	}
	if len(sess.History()) != 2 {
		t.Fatalf("expected /batch summary recorded as 1 history exchange, got %d msgs", len(sess.History()))
	}
}

func TestAutomaticAndManualHistoryCompaction(t *testing.T) {
	var mu sync.Mutex
	var payloads []capturedChatPayload

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		turn := len(payloads) + 1
		payloads = append(payloads, p)
		mu.Unlock()

		// Return a ~400-byte deterministic response so 2 exchanges exceed our tight
		// 140-token test CompactionBudgetTokens before Turn 3 runs!
		verboseReply := fmt.Sprintf(
			"Detailed response #%d: %s",
			turn,
			strings.Repeat("kv-cache-prefix-stability-and-zero-cgo-sqlite-hybrid-search ", 6),
		)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      fmt.Sprintf("cmpl-compact-%d", turn),
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": verboseReply}}},
			"usage":   map[string]any{"prompt_tokens": 180, "completion_tokens": 90},
		})
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	script := strings.Join([]string{
		"First architectural question about Go context cancellation propagation",
		"Second architectural question about SQLite WAL writer serialization",
		"Third architectural question triggering pre-turn automatic compaction",
		"Fourth architectural question before manual /compact",
		"/compact",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:                 fx.rt,
		Stdin:                  strings.NewReader(script),
		Stdout:                 &stdout,
		Stderr:                 &stderr,
		WorkDir:                t.TempDir(),
		InitialTag:             "lang:go",
		CompactionBudgetTokens: 160,
		SkipEmbedding:          true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v (stderr=%s)", err, stderr.String())
	}

	if stats.TurnsCompleted != 4 {
		t.Fatalf("TurnsCompleted = %d, want 4", stats.TurnsCompleted)
	}
	if stats.Compactions < 2 {
		t.Fatalf("expected >= 2 compactions (at least 1 automatic + 1 manual /compact), got %d", stats.Compactions)
	}
	if !strings.Contains(stderr.String(), "[auto-compact]") {
		t.Fatalf("expected [auto-compact] notice in stderr:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "Compacted history:") {
		t.Fatalf("expected manual /compact confirmation in stdout:\n%s", stdout.String())
	}

	// Verify final session history has exactly 4 strictly alternating messages:
	// [summaryUser, summaryAssistant, turn4User, turn4Assistant].
	hist := sess.History()
	if len(hist) != 4 {
		t.Fatalf("len(History()) = %d, want 4", len(hist))
	}
	wantRoles := []string{"user", "assistant", "user", "assistant"}
	for i, wantRole := range wantRoles {
		if hist[i].Role != wantRole {
			t.Fatalf("hist[%d].Role = %q, want %q", i, hist[i].Role, wantRole)
		}
	}
	if !strings.HasPrefix(hist[0].Content, "[Earlier session context summary]") ||
		!strings.HasPrefix(hist[1].Content, "[Earlier assistant responses summary]") {
		t.Fatalf("expected condensed summary pair at hist[0..1], got:\n0=%q\n1=%q", hist[0].Content, hist[1].Content)
	}
	if !strings.Contains(hist[2].Content, "Fourth architectural question") {
		t.Fatalf("expected most recent user turn preserved at hist[2], got %q", hist[2].Content)
	}

	// Confirm Turn 3 payload sent the compacted summary pair in PriorHistory!
	mu.Lock()
	turn3Msgs := payloads[2].Messages
	mu.Unlock()
	foundSummaryInWire := false
	for _, m := range turn3Msgs {
		if strings.Contains(m.Content, "[Earlier session context summary]") {
			foundSummaryInWire = true
			break
		}
	}
	if !foundSummaryInWire {
		t.Fatalf("expected compacted summary pair on Turn 3 wire payload, got: %+v", turn3Msgs)
	}
}

func TestConfigValidationAndRecoverableCommandErrors(t *testing.T) {
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-ok",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "still alive after command errors"}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 10},
		})
	}
	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	if _, err := chat.New(chat.Config{}); err == nil {
		t.Fatal("expected error when Router is nil")
	}
	if _, err := chat.New(chat.Config{Router: fx.rt, SandboxOverride: "chroot"}); err == nil {
		t.Fatal("expected error on unsupported SandboxOverride")
	}
	if _, err := chat.New(chat.Config{Router: fx.rt, ProviderID: "nonexistent_provider"}); err == nil {
		t.Fatal("expected error on unknown ProviderID")
	}
	if _, err := chat.New(chat.Config{Router: fx.rt, InitialTag: "unknown:domain"}); err == nil {
		t.Fatal("expected error on unknown InitialTag")
	}

	// Recoverable errors inside the REPL (/unknown, bad /tag, bad /provider, bad /verify)
	// must report cleanly to Stderr without terminating the interactive session!
	script := strings.Join([]string{
		"/unknowncmd",
		"/tag missing:cartridge",
		"/provider missing_provider",
		"/verify invalid_mode",
		"/etc/hosts starts with a slash path so treat this as a normal user prompt",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(script),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       t.TempDir(),
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}
	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v", err)
	}
	if stats.TurnsCompleted != 1 || sess.Stats().TurnsCompleted != 1 {
		t.Fatalf("expected 1 normal turn completed after recoverable command errors, got %d", stats.TurnsCompleted)
	}
	if !strings.Contains(stdout.String(), "still alive after command errors") {
		t.Fatalf("expected normal prompt starting with /etc/hosts to execute as LLM turn, stdout=%q", stdout.String())
	}
	for _, errFrag := range []string{
		`unknown command "/unknowncmd"`,
		`switch tag "missing:cartridge"`,
		`unknown provider "missing_provider"`,
		`invalid /verify argument "invalid_mode"`,
	} {
		if !strings.Contains(stderr.String(), errFrag) {
			t.Fatalf("Stderr missing expected recoverable error %q:\n%s", errFrag, stderr.String())
		}
	}
}

type alwaysPassVerifier struct{}

func (alwaysPassVerifier) Verify(_ context.Context, _ string, _ verify.Spec) (verify.Result, error) {
	return verify.Result{Status: provenance.VerifyPassed}, nil
}

func TestProprietaryHistoryTaintPropagationUntilClear(t *testing.T) {
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-local",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "local specialist output"}}},
			"usage":   map[string]any{"prompt_tokens": 90, "completion_tokens": 25},
		})
	}

	// Deterministic passing verifier so verified local turns WOULD be trainable=true
	// unless tainted by prior proprietary chat history (ADR-001 anti-laundering).
	fx := setupChatFixture(t, localHandler, nil, alwaysPassVerifier{}, nil)

	// Turn 1: Run on metered OpenRouter (proprietary) -> trainable=false.
	// Turn 2: Switch to /provider local -> still conditioned on Turn 1's proprietary assistant reply, MUST stay trainable=false!
	// Turn 3: Run another turn + /compact -> Turn 4 on /provider local is STILL conditioned on compacted proprietary summary, MUST stay trainable=false!
	// Turn 5: /clear wipes history -> Turn 6 on /provider local has zero proprietary lineage and MUST become trainable=true!
	script := strings.Join([]string{
		"/provider metered",
		"Draft a helper using proprietary OpenRouter",
		"/provider local",
		"Refine that helper locally while proprietary context is in PriorHistory",
		"Add one more refinement before compacting",
		"/compact",
		"Post-compact local turn still conditioned on proprietary summary",
		"/clear",
		"Fresh clean-room local turn after /clear",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         t.TempDir(),
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v\nstderr:\n%s", err, stderr.String())
	}
	if stats.TurnsCompleted != 5 {
		t.Fatalf("TurnsCompleted = %d, want 5", stats.TurnsCompleted)
	}

	// Count trainable footers across the 5 turns: turns 1..4 MUST be trainable=false,
	// and ONLY turn 5 (after /clear) may be trainable=true!
	errText := stderr.String()
	falseCount := strings.Count(errText, "trainable=false")
	trueCount := strings.Count(errText, "trainable=true")
	if falseCount != 4 || trueCount != 1 {
		t.Fatalf("ADR-001 chat taint regression: got trainable=false x%d and trainable=true x%d (want 4 and 1)\nstderr:\n%s", falseCount, trueCount, errText)
	}
}

func TestFailedProprietaryTurnAndBatchStillTaintSubsequentLocalTurnsUntilClear(t *testing.T) {
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-local",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "local clean answer"}}},
			"usage":   map[string]any{"prompt_tokens": 60, "completion_tokens": 15},
		})
	}
	failingMeteredHandler := func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"upstream failure"}}`, http.StatusBadGateway)
	}
	fx := setupChatFixture(t, localHandler, failingMeteredHandler, alwaysPassVerifier{}, nil)

	// 1. Clean local turn -> trainable=true
	// 2. Failing /provider metered turn -> returns error, taints session
	// 3. Subsequent /provider local turn -> MUST be trainable=false despite step 2 failing!
	// 4. /clear
	// 5. Failing /provider metered /batch -> returns error, taints session
	// 6. Subsequent /provider local turn -> MUST be trainable=false!
	// 7. /clear + final /provider local turn -> trainable=true again!
	script := strings.Join([]string{
		"Initial clean-room local turn",
		"/provider metered",
		"Failing proprietary metered turn",
		"/provider local",
		"Local turn after failed proprietary turn must remain non-trainable",
		"/clear",
		"/provider metered",
		"/batch Failing proprietary batch decomposition",
		"/provider local",
		"Local turn after failed proprietary batch must remain non-trainable",
		"/clear",
		"Final clean-room local turn after /clear",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         t.TempDir(),
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v\nstderr:\n%s", err, stderr.String())
	}
	if stats.TurnsCompleted != 4 {
		t.Fatalf("TurnsCompleted = %d, want 4", stats.TurnsCompleted)
	}
	errText := stderr.String()
	if gotFalse, gotTrue := strings.Count(errText, "trainable=false"), strings.Count(errText, "trainable=true"); gotFalse != 2 || gotTrue != 2 {
		t.Fatalf("ADR-001 failed-proprietary taint regression: trainable=false x%d, trainable=true x%d (want 2 and 2)\nstderr:\n%s", gotFalse, gotTrue, errText)
	}
}

func TestFailedCLIAutoEscalationBatchTaintInheritanceAndTagClear(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 7, 0, 0, 0, time.UTC)

	var localChatCalls atomic.Int32
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		// Fail ONLY the very first completion call so Turn 1 auto-escalates from
		// local -> cursor_agent (which also fails), while subsequent turns succeed locally.
		if localChatCalls.Add(1) == 1 {
			http.Error(w, "local gpu busy", http.StatusServiceUnavailable)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		w.Header().Set("Content-Type", "application/json")
		if p.ResponseFormat != nil && p.ResponseFormat.Type == "json_object" {
			planJSON := `{"goal":"Local batch in tainted session","units":[{"id":"u1","title":"Unit 1","prompt":"Inspect main.go","capability_tag":"lang:go","target_files":["main.go"],"tier_hint":"local"}]}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-arch",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": planJSON}}},
				"usage":   map[string]any{"prompt_tokens": 80, "completion_tokens": 40},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-ok",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "ok"}}},
			"usage":   map[string]any{"prompt_tokens": 50, "completion_tokens": 10},
		})
	}))
	defer localSrv.Close()

	// Subscription CLI that always exits non-zero (simulating a CLI that edited workDir then crashed).
	failCLIBin := filepath.Join(t.TempDir(), "fail_cli.sh")
	if err := os.WriteFile(failCLIBin, []byte("#!/bin/sh\ncat >/dev/null\necho 'cli crashed' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(ctx, store.Config{Path: filepath.Join(t.TempDir(), "cli_esc.db"), EmbedModel: "qwen3-embedding:0.6b", EmbedDim: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "insightforge_local", EmbedModel: "qwen3-embedding:0.6b", EmbedDim: 4},
		Providers: []providers.ProviderSpec{
			{ID: "insightforge_local", Kind: provenance.KindLocal, TOSClass: provenance.TOSOpenPermissive, Enabled: true, BaseURL: localSrv.URL + "/v1", DefaultModel: "qwen3.8:27b"},
			{ID: "cursor_agent", Kind: provenance.KindSubscriptionCLI, TOSClass: provenance.TOSProprietary, Enabled: true, ColdStartToks: 1500, Command: []string{failCLIBin}, StdinPrompt: true, OutputFormat: "cursor_json"},
		},
	}
	recs := make(map[string]store.ProviderRecord)
	for _, p := range cfg.Providers {
		r, _ := p.ToStoreRecord()
		_ = st.UpsertProvider(ctx, r)
		recs[p.ID] = r
	}
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{StoreRecords: recs, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      alwaysPassVerifier{},
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	script := strings.Join([]string{
		"Turn 1 fails local and fails CLI auto-escalation",
		"Turn 2 local after failed CLI auto-escalation must stay non-trainable",
		"/batch Local batch in tainted session must also stay non-trainable",
		"/tag ops:linux --clear",
		"Turn 3 clean-room turn after /tag --clear must become trainable",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         workDir,
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Run(ctx); err != nil {
		t.Fatalf("sess.Run: %v", err)
	}

	// Verify SQLite export query returns ONLY the single post-clear ops:linux execution
	// (0 tainted lang:go chat or /batch worker executions!).
	cleanExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 50)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	if len(cleanExecs) != 1 || cleanExecs[0].CapabilityTag != "ops:linux" {
		t.Fatalf("ADR-001 laundering regression: expected ONLY 1 post-clear ops:linux clean-room record, got %d: %+v\nstderr:\n%s",
			len(cleanExecs), cleanExecs, stderr.String())
	}
}

type sequenceVerifier struct {
	mu       sync.Mutex
	outcomes []verify.Result
	idx      int
}

func (sv *sequenceVerifier) Verify(_ context.Context, _ string, _ verify.Spec) (verify.Result, error) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	if len(sv.outcomes) == 0 {
		return verify.Result{Status: provenance.VerifyPassed}, nil
	}
	i := sv.idx
	if i >= len(sv.outcomes) {
		i = len(sv.outcomes) - 1
	}
	sv.idx++
	return sv.outcomes[i], nil
}

func TestPerSessionShieldToggleSkipsOpenRouterInChat(t *testing.T) {
	var meteredCalls atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-local",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "local attempt"}}},
			"usage":   map[string]any{"prompt_tokens": 80, "completion_tokens": 20},
		})
	}
	meteredHandler := func(w http.ResponseWriter, r *http.Request) {
		meteredCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-metered",
			"model":   "deepseek/deepseek-chat",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "openrouter shield rescue"}}},
			"usage":   map[string]any{"prompt_tokens": 110, "completion_tokens": 30},
		})
	}

	// Turn 1 (/shield off): local fails verify (#0) -> skips OpenRouter -> cursor_agent passes verify (#1).
	// Turn 2 (/shield on):  local fails verify (#2) -> OpenRouter quota-shield runs & passes verify (#3).
	sv := &sequenceVerifier{
		outcomes: []verify.Result{
			{Status: provenance.VerifyFailed, FailureExcerpt: "local fail 1"},
			{Status: provenance.VerifyPassed},
			{Status: provenance.VerifyFailed, FailureExcerpt: "local fail 2"},
			{Status: provenance.VerifyPassed},
		},
	}
	fx := setupChatFixture(t, localHandler, meteredHandler, sv, nil)

	script := strings.Join([]string{
		"/shield off",
		"Turn 1 escalates directly to frontier CLI without touching OpenRouter",
		"/shield on",
		"Turn 2 uses OpenRouter quota-shield when local fails",
		"/provider auto_no_shield",
		"/status",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         t.TempDir(),
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run: %v\nstderr:\n%s", err, stderr.String())
	}
	if stats.TurnsCompleted != 2 {
		t.Fatalf("TurnsCompleted = %d, want 2", stats.TurnsCompleted)
	}
	if got := meteredCalls.Load(); got != 1 {
		t.Fatalf("expected OpenRouter called ONLY once (on Turn 2 after /shield on), got %d", got)
	}
	if !sess.BypassMeteredShield() {
		t.Fatal("expected sess.BypassMeteredShield() == true after /provider auto_no_shield")
	}
	if !strings.Contains(stderr.String(), "[via cursor_agent/") || !strings.Contains(stderr.String(), "[via openrouter/deepseek/deepseek-chat") {
		t.Fatalf("expected Turn 1 via cursor_agent and Turn 2 via openrouter, got stderr:\n%s", stderr.String())
	}
}

func TestAutoEscalationOnUndesirablePassingTurnsAndManualEscalateCommand(t *testing.T) {
	ctx := context.Background()
	var localCalls, meteredCalls atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		n := localCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      fmt.Sprintf("cmpl-local-%d", n),
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": fmt.Sprintf("local-passing-but-undesirable-%d", n)}}},
			"usage":   map[string]any{"prompt_tokens": 90, "completion_tokens": 25},
		})
	}
	meteredHandler := func(w http.ResponseWriter, r *http.Request) {
		n := meteredCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      fmt.Sprintf("cmpl-or-%d", n),
			"model":   "deepseek/deepseek-chat",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": fmt.Sprintf("openrouter-passing-but-wrong-%d", n)}}},
			"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 30},
		})
	}

	// EVERY turn passes deterministic verification (verify=passed), simulating the exact
	// real-world scenario where unit tests pass even though behavior is undesirable!
	fx := setupChatFixture(t, localHandler, meteredHandler, alwaysPassVerifier{}, nil)

	// Part A: Manual 1-command `/escalate <feedback>` after a passing local turn:
	//   - Turn 1 runs on local ($0, verify=passed, trainable=true), producing `local-passing-but-undesirable-1`.
	//   - `/escalate Handle /31 RFC 3021 point-to-point subnets properly` immediately re-runs on
	//     Frontier `cursor_agent`, replaces Turn 1's assistant answer in History(), and taints the session!
	//   - Turn 2 runs on local again (confirming default local route stayed intact), and MUST be trainable=false
	//     due to ADR-001 frontier history taint!
	// Part B: Automatic dissatisfaction-streak escalation on OpenRouter (`/provider metered`):
	//   - `/clear` + `/provider metered`
	//   - Turn 3: OpenRouter returns `openrouter-passing-but-wrong-1` (verify=passed).
	//   - Turn 4: User pushes back ("That's wrong — it passes the test but /31 returns 0 hosts") -> streak=1,
	//     OpenRouter gets 1 retry (`openrouter-passing-but-wrong-2`, verify=passed).
	//   - Turn 5: User pushes back again ("Still wrong, doesn't work as expected for /31") -> streak=2 >= 2,
	//     Galt AUTOMATICALLY escalates Turn 5 directly to Frontier `cursor_agent` without calling OpenRouter a 3rd time!
	script := strings.Join([]string{
		"Write ParseSubnet usable host counter",
		"/escalate Handle /31 RFC 3021 point-to-point subnets properly",
		"Now add a helper comment while keeping the rescued logic",
		"/clear",
		"/provider metered",
		"Implement CIDR range splitter",
		"That's wrong — it passes the test but drops the final /31 block",
		"Still wrong, doesn't work as expected when prefix is /31",
		"/clear",
		"/provider local",
		"Fresh clean-room local turn after /clear",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         t.TempDir(),
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}

	stats, err := sess.Run(ctx)
	if err != nil {
		t.Fatalf("sess.Run: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}

	if stats.ManualEscalations != 1 {
		t.Fatalf("ManualEscalations = %d, want 1", stats.ManualEscalations)
	}
	if stats.AutoEscalations != 1 {
		t.Fatalf("AutoEscalations = %d, want 1 (stderr=%s)", stats.AutoEscalations, stderr.String())
	}
	if gotMetered := meteredCalls.Load(); gotMetered != 2 {
		t.Fatalf("expected OpenRouter called only twice before Turn 5 auto-escalated to Frontier CLI, got %d", gotMetered)
	}

	errOut := stderr.String()
	if !strings.Contains(errOut, "[escalate] re-executing rejected insightforge_local/qwen3.8:27b turn on frontier architect") {
		t.Fatalf("missing manual /escalate banner in stderr:\n%s", errOut)
	}
	if !strings.Contains(errOut, "[auto-escalate] 2 consecutive unsatisfactory non-frontier turns detected; escalating this turn to frontier architect") {
		t.Fatalf("missing [auto-escalate] banner in stderr:\n%s", errOut)
	}

	// Verify TaskDelegator stdin brief on the auto-escalated Turn 5 included the rejected OpenRouter attempt context!
	cliBrief, err := os.ReadFile(fx.cliInputFile)
	if err != nil {
		t.Fatalf("read cliInputFile: %v", err)
	}
	if !strings.Contains(string(cliBrief), "Previous Rejected Non-Frontier Attempt (openrouter / deepseek/deepseek-chat, verify=passed)") ||
		!strings.Contains(string(cliBrief), "openrouter-passing-but-wrong-2") {
		t.Fatalf("expected rejected OpenRouter attempt context inside auto-escalated Frontier brief, got:\n%s", string(cliBrief))
	}

	// Verify ADR-001 anti-laundering: ONLY Turn 1 (initial local before /escalate) and the final
	// post-/clear local turn may be trainable=true in SQLite (Turn 2 local after /escalate MUST be tainted!).
	cleanExecs, err := fx.st.ListCleanRoomTrainingExecutions(ctx, "lang:go", 50)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	if len(cleanExecs) != 2 {
		t.Fatalf("expected exactly 2 clean-room trainable executions (Turn 1 pre-escalate + final post-/clear), got %d: %+v\nstderr:\n%s",
			len(cleanExecs), cleanExecs, errOut)
	}
}

func TestBareExitAndQuitDoNotTriggerLLMCalls(t *testing.T) {
	var llmCalls atomic.Int32
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-exit-word",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "handled exit code prompt"}}},
			"usage":   map[string]any{"prompt_tokens": 40, "completion_tokens": 10},
		})
	}
	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	// 1. Bare `exit`, `quit`, and `:q` must exit immediately with 0 LLM calls!
	for _, token := range []string{"exit\n", "QUIT\n", ":q\n", "exit()\n"} {
		var stdout, stderr bytes.Buffer
		sess, err := chat.New(chat.Config{
			Router:        fx.rt,
			Stdin:         strings.NewReader(token),
			Stdout:        &stdout,
			Stderr:        &stderr,
			WorkDir:       t.TempDir(),
			InitialTag:    "lang:go",
			SkipEmbedding: true,
		})
		if err != nil {
			t.Fatalf("chat.New(%q): %v", token, err)
		}
		stats, err := sess.Run(context.Background())
		if err != nil {
			t.Fatalf("sess.Run(%q): %v", token, err)
		}
		if stats.TurnsCompleted != 0 || llmCalls.Load() != 0 {
			t.Fatalf("bare %q triggered LLM turn! TurnsCompleted=%d llmCalls=%d", token, stats.TurnsCompleted, llmCalls.Load())
		}
		if !strings.Contains(stdout.String(), "Session summary: 0 turn(s)") {
			t.Fatalf("bare %q missing Session summary on stdout: %q", token, stdout.String())
		}
	}

	// 2. Multi-word coding prompt starting with "exit" MUST still route to the LLM,
	// emit immediate `[thinking]` feedback on stderr, and then exit cleanly on bare `exit`.
	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader("exit code 2 handling in main.go\nexit\n"),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       t.TempDir(),
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.TurnsCompleted != 1 || llmCalls.Load() != 1 {
		t.Fatalf("expected multi-word prompt starting with 'exit' to execute 1 LLM turn, got turns=%d calls=%d", stats.TurnsCompleted, llmCalls.Load())
	}
	if !strings.Contains(stderr.String(), "[thinking] routing lang:go turn") {
		t.Fatalf("expected immediate [thinking] progress indicator on stderr, got:\n%s", stderr.String())
	}
}

func TestStartupWarmupPreloadsLocalVRAMAndKVCachePrefixBeforePrompt(t *testing.T) {
	var mu sync.Mutex
	var payloads []capturedChatPayload
	var maxTokensSeen []int
	var meteredCalls atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var raw struct {
			Model     string              `json:"model"`
			Messages  []providers.Message `json:"messages"`
			Tools     []providers.ToolDef `json:"tools"`
			MaxTokens int                 `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&raw)
		mu.Lock()
		payloads = append(payloads, capturedChatPayload{
			Model:    raw.Model,
			Messages: raw.Messages,
			Tools:    raw.Tools,
		})
		maxTokensSeen = append(maxTokensSeen, raw.MaxTokens)
		callNum := len(payloads)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      fmt.Sprintf("cmpl-warm-%d", callNum),
			"model":   raw.Model,
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "ready"}}},
			"usage":   map[string]any{"prompt_tokens": 512, "completion_tokens": 1},
		})
	}
	meteredHandler := func(w http.ResponseWriter, r *http.Request) {
		meteredCalls.Add(1)
		http.Error(w, "metered should never be called during warmup", http.StatusInternalServerError)
	}

	fx := setupChatFixture(t, localHandler, meteredHandler, nil, nil)
	workDir := t.TempDir()

	// 1. With WarmupOnStart=true on local tier:
	//    - Request #1 is the 1-token pre-prompt warmup (`MaxTokens == 1`) BEFORE reading input.
	//    - Request #2 is the real Turn 1 prompt, and its messages[0] + Tools JSON MUST match Request #1
	//      byte-for-byte so Turn 1 hits the pre-warmed GPU KV cache!
	//    - Warmup tokens MUST NOT inflate SessionStats.TurnsCompleted or PromptTokens.
	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader("Explain io.LimitReader\nexit\n"),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       workDir,
		InitialTag:    "lang:go",
		WarmupOnStart: true,
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.TurnsCompleted != 1 {
		t.Fatalf("TurnsCompleted = %d, want 1 (warmup must not count as a user turn)", stats.TurnsCompleted)
	}

	mu.Lock()
	if len(payloads) != 2 || maxTokensSeen[0] != 1 {
		mu.Unlock()
		t.Fatalf("expected 1-token warmup followed by Turn 1, got %d calls max_tokens=%v", len(payloads), maxTokensSeen)
	}
	warmSys := payloads[0].Messages[0].Content
	turn1Sys := payloads[1].Messages[0].Content
	warmTools, _ := json.Marshal(payloads[0].Tools)
	turn1Tools, _ := json.Marshal(payloads[1].Tools)
	mu.Unlock()

	if warmSys != turn1Sys || !bytes.Equal(warmTools, turn1Tools) {
		t.Fatal("KV-cache warmup prefix mismatch: warmup system prompt or sorted tool schemas differed from Turn 1")
	}

	// Verify `Loading local model ... ready (...)` appeared BEFORE the first `galt [lang:go]>` prompt!
	errStr := stderr.String()
	warmIdx := strings.Index(errStr, "Loading local model insightforge_local/qwen3.8:27b")
	readyIdx := strings.Index(errStr, "512 prefix tokens warm)")
	promptIdx := strings.Index(errStr, "galt [lang:go]>")
	if warmIdx < 0 || readyIdx < 0 || promptIdx < 0 || !(warmIdx < readyIdx && readyIdx < promptIdx) {
		t.Fatalf("expected warmup loading + ready notice BEFORE first prompt, got stderr:\n%s", errStr)
	}

	// 2. Non-local initial tier (e.g. `metered`) MUST NOT burn paid API credits during WarmupOnStart!
	var mOut, mErr bytes.Buffer
	mSess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader("exit\n"),
		Stdout:        &mOut,
		Stderr:        &mErr,
		WorkDir:       workDir,
		InitialTag:    "lang:go",
		ProviderID:    "metered",
		WarmupOnStart: true,
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mSess.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if meteredCalls.Load() != 0 {
		t.Fatalf("expected 0 OpenRouter calls during startup warmup, got %d", meteredCalls.Load())
	}
}

func TestSlashCommandAndArgumentAutocomplete(t *testing.T) {
	ctx := context.Background()
	var modelsCalls atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			modelsCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"object": "list",
				"data": [
					{"id": "qwen3.8:27b"},
					{"id": "qwen3.6:35b"},
					{"id": "gemma4:26b"},
					{"id": "qwen3-embedding:0.6b"}
				]
			}`))
		case "/v1/embeddings":
			writeEmbedResponse(w, r)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cmpl-1","model":"qwen3.8:27b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":5}}`))
		}
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(""),
		Stdout:        &bytes.Buffer{},
		Stderr:        &bytes.Buffer{},
		WorkDir:       t.TempDir(),
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Typing `/` returns the full slash command catalog; `/mo` narrows to `/model`.
	allCmds := sess.CompleteInput(ctx, "/")
	if len(allCmds) < 15 || allCmds[0].Display != "/model" {
		t.Fatalf("expected >=15 commands starting with /model on '/', got %d (%+v)", len(allCmds), allCmds)
	}
	moCmds := sess.CompleteInput(ctx, "/mo")
	if len(moCmds) == 0 || moCmds[0].Display != "/model" || moCmds[0].InsertText != "/model " || !moCmds[0].HasArgMenu {
		t.Fatalf("unexpected '/mo' completion: %+v", moCmds)
	}

	// 2. Unix filesystem paths like `/etc/hosts` must NOT pop up slash completions.
	if got := sess.CompleteInput(ctx, "/etc/hosts"); len(got) != 0 {
		t.Fatalf("expected 0 completions on Unix file path '/etc/hosts', got %+v", got)
	}

	// 3. `/model ` (with trailing space) queries live GET /v1/models, excludes embedding models,
	// and narrows as the user types (`/model 35` -> `qwen3.6:35b`).
	modelChoices := sess.CompleteInput(ctx, "/model ")
	if modelsCalls.Load() != 1 {
		t.Fatalf("expected 1 GET /v1/models call on '/model ', got %d", modelsCalls.Load())
	}
	found35B := false
	for _, it := range modelChoices {
		if strings.Contains(it.Display, "embed") {
			t.Fatalf("embedding model should be filtered out of /model choices: %+v", it)
		}
		if it.Display == "qwen3.6:35b" && it.InsertText == "/model qwen3.6:35b" {
			found35B = true
		}
	}
	if !found35B {
		t.Fatalf("expected live qwen3.6:35b in '/model ' choices, got %+v", modelChoices)
	}

	narrowModel := sess.CompleteInput(ctx, "/model 35")
	if len(narrowModel) == 0 || narrowModel[0].Display != "qwen3.6:35b" {
		t.Fatalf("expected '/model 35' to narrow to qwen3.6:35b, got %+v", narrowModel)
	}

	// 4. `/tag ans` narrows to `config:ansible`, and `/tag config:ansible ` suggests `--clear`.
	tagChoices := sess.CompleteInput(ctx, "/tag ans")
	if len(tagChoices) == 0 || tagChoices[0].Display != "config:ansible" || tagChoices[0].InsertText != "/tag config:ansible" {
		t.Fatalf("expected '/tag ans' -> config:ansible, got %+v", tagChoices)
	}
	tagClear := sess.CompleteInput(ctx, "/tag config:ansible ")
	if len(tagClear) != 1 || tagClear[0].Display != "--clear" {
		t.Fatalf("expected '/tag config:ansible ' -> --clear, got %+v", tagClear)
	}

	// 5. `/provider `, `/verify `, and `/shield ` expose and filter their choices.
	provChoices := sess.CompleteInput(ctx, "/provider no_shield")
	if len(provChoices) == 0 || provChoices[0].Display != router.ProviderAutoNoShield {
		t.Fatalf("expected '/provider no_shield' -> auto_no_shield, got %+v", provChoices)
	}
	verifyChoices := sess.CompleteInput(ctx, "/verify doc")
	if len(verifyChoices) == 0 || verifyChoices[0].Display != "docker" {
		t.Fatalf("expected '/verify doc' -> docker, got %+v", verifyChoices)
	}
	shieldChoices := sess.CompleteInput(ctx, "/shield ")
	if len(shieldChoices) != 3 {
		t.Fatalf("expected 3 '/shield ' choices (off, on, status), got %+v", shieldChoices)
	}
}

func TestLiveFollowUpQueueAndMidTurnInterrupt(t *testing.T) {
	turn1Started := make(chan struct{})
	releaseTurn1 := make(chan struct{})
	turn3Started := make(chan struct{})
	turn3Cancelled := make(chan struct{})

	var callNum, completedTurns atomic.Int32
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		lastUser := p.Messages[len(p.Messages)-1].Content
		n := callNum.Add(1)

		switch {
		case strings.Contains(lastUser, "Turn 1 slow prompt"):
			close(turn1Started)
			select {
			case <-releaseTurn1:
			case <-r.Context().Done():
				return
			}
		case strings.Contains(lastUser, "Turn 3 misguided slow prompt"):
			close(turn3Started)
			<-r.Context().Done()
			close(turn3Cancelled)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      fmt.Sprintf("cmpl-q-%d", n),
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "completed: " + lastUser}}},
			"usage":   map[string]any{"prompt_tokens": 60, "completion_tokens": 15},
		})
		completedTurns.Add(1)
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pipeR.Close()
	defer pipeW.Close()

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:                 fx.rt,
		Stdin:                  pipeR,
		Stdout:                 &stdout,
		Stderr:                 &stderr,
		WorkDir:                t.TempDir(),
		InitialTag:             "lang:go",
		EnableAsyncQueueOnPipe: true,
		SkipEmbedding:          true,
	})
	if err != nil {
		t.Fatal(err)
	}

	doneCh := make(chan error, 1)
	var finalStats chat.SessionStats
	go func() {
		var runErr error
		finalStats, runErr = sess.Run(context.Background())
		doneCh <- runErr
	}()

	// 1. Send Turn 1 and wait until it is blocked mid-turn on localSrv.
	if _, err := pipeW.WriteString("Turn 1 slow prompt\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-turn1Started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Turn 1 to start")
	}

	// 2. While Turn 1 is actively running, write two queued follow-ups!
	if _, err := pipeW.WriteString("/queue\nTurn 2 queued follow-up\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for sess.PendingQueueLen() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if gotQ := sess.PendingQueueLen(); gotQ != 2 {
		t.Fatalf("expected 2 items queued mid-turn via epoll watcher, got %d", gotQ)
	}
	close(releaseTurn1)

	// Wait for queued items (/queue + Turn 2) to drain before sending Turn 3.
	deadline = time.Now().Add(5 * time.Second)
	for (sess.PendingQueueLen() > 0 || completedTurns.Load() < 2) && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}

	// 3. Send Turn 3 (blocks in localSrv), then send `/interrupt Turn 4 immediate pivot` + `exit`!
	if _, err := pipeW.WriteString("Turn 3 misguided slow prompt\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-turn3Started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Turn 3 to start")
	}

	if _, err := pipeW.WriteString("/interrupt Turn 4 immediate pivot\nexit\n"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-turn3Cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for /interrupt to cancel Turn 3")
	}

	select {
	case runErr := <-doneCh:
		if runErr != nil {
			t.Fatalf("sess.Run returned error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for session to finish queued pivot + exit")
	}

	if finalStats.TurnsCompleted != 3 {
		t.Fatalf("TurnsCompleted = %d, want 3 (Turn 1 + queued Turn 2 + pivoted Turn 4)", finalStats.TurnsCompleted)
	}
	outStr := stdout.String()
	if !strings.Contains(outStr, "Queued follow-up items (1):") ||
		!strings.Contains(outStr, "Turn 2 queued follow-up") ||
		!strings.Contains(outStr, "Turn 4 immediate pivot") {
		t.Fatalf("missing queued Turn 2 or pivoted Turn 4 output:\n%s", outStr)
	}
}

func TestEmptyWorkspacePromptAutoDetectsDomainCartridge(t *testing.T) {
	var mu sync.Mutex
	var gotSystemPrompt string

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		if len(p.Messages) > 0 {
			gotSystemPrompt = p.Messages[0].Content
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-ansible",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Built full Ansible roles."}}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 40},
		})
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)
	emptyDir := t.TempDir() // Empty directory (no go.mod, no playbook.yaml yet)

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader("Can you build me an ansible playbook to deploy a kubeadm Kubernetes cluster across Ubuntu, Rocky, Fedora, and Arch?\nexit\n"),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       emptyDir, // InitialTag intentionally omitted!
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sess.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sess.ActiveTag() != "config:ansible" {
		t.Fatalf("ActiveTag() = %q, want config:ansible", sess.ActiveTag())
	}
	if !strings.Contains(stderr.String(), "[auto-tag] detected config:ansible domain from prompt in empty workspace") {
		t.Fatalf("expected [auto-tag] banner on stderr, got:\n%s", stderr.String())
	}
	mu.Lock()
	sys := gotSystemPrompt
	mu.Unlock()
	if !strings.Contains(sys, "Ansible") {
		t.Fatalf("expected Turn 1 to execute with config:ansible specialist system prompt, got:\n%s", sys)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (sb *syncBuffer) Write(p []byte) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.Write(p)
}

func (sb *syncBuffer) String() string {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.String()
}

func TestTwoTierShellPromptEpollApprovalAndGuardrailEndToEnd(t *testing.T) {
	workDir := t.TempDir()
	var turnNum atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		n := turnNum.Add(1)

		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Attempt 1: Forbidden workstation command (`virsh destroy hosta`) -> blocked automatically!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-sh-1",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-block",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["virsh","destroy","hosta"],"reason":"attempt forbidden VM touch"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 20},
			})
		case 2:
			// Attempt 2: Safe workspace command (`sh -c "printf approved-ok > marker.txt"`) -> triggers epoll [y/n/p] prompt!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-sh-2",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-safe",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["sh","-c","printf approved-ok > marker.txt"],"reason":"create verified marker"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 25},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-sh-3",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Host command approved and completed."}}},
				"usage":   map[string]any{"prompt_tokens": 150, "completion_tokens": 15},
			})
		}
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pipeR.Close()
	defer pipeW.Close()

	var stdout, stderr syncBuffer
	sess, err := chat.New(chat.Config{
		Router:                 fx.rt,
		Stdin:                  pipeR,
		Stdout:                 &stdout,
		Stderr:                 &stderr,
		WorkDir:                workDir,
		InitialTag:             "lang:go",
		EnableAsyncQueueOnPipe: true,
		SkipEmbedding:          true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify `/shell ` autocomplete choices while idle.
	shellChoices := sess.CompleteInput(context.Background(), "/shell ")
	if len(shellChoices) < 3 || shellChoices[0].Display != "off" {
		t.Fatalf("expected /shell autocomplete items starting with off, got: %+v", shellChoices)
	}

	doneCh := make(chan error, 1)
	go func() {
		_, runErr := sess.Run(context.Background())
		doneCh <- runErr
	}()

	// Enable `/shell prompt` and start the task.
	if _, err := pipeW.WriteString("/shell prompt\nRun workspace command test\n"); err != nil {
		t.Fatal(err)
	}

	// Wait until `[shell approval]` prompt appears on stderr for the safe command
	// (confirming `virsh destroy hosta` was blocked WITHOUT prompting!).
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(stderr.String(), "[shell approval] model requests host command") && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	errSnapshot := stderr.String()
	if !strings.Contains(errSnapshot, "[shell approval] model requests host command") {
		t.Fatalf("timed out waiting for [shell approval] prompt on stderr; got:\n%s", errSnapshot)
	}
	if strings.Contains(errSnapshot, "cmd:    virsh destroy hosta") {
		t.Fatalf("off-limits virsh destroy hosta must NEVER reach interactive approval prompt:\n%s", errSnapshot)
	}

	// Answer `y` over the live async epoll pipe, then `exit`.
	if _, err := pipeW.WriteString("y\nexit\n"); err != nil {
		t.Fatal(err)
	}

	select {
	case runErr := <-doneCh:
		if runErr != nil {
			t.Fatalf("sess.Run error: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for /shell prompt turn to complete")
	}

	// Confirm marker.txt was created in workDir, `"y"` was NOT misrouted into follow-up queue,
	// and ADR-001 marked the host-shell execution trainable=false!
	gotMarker, rErr := os.ReadFile(filepath.Join(workDir, "marker.txt"))
	if rErr != nil || string(gotMarker) != "approved-ok" {
		t.Fatalf("marker.txt = %q (err=%v), want approved-ok", string(gotMarker), rErr)
	}
	if strings.Contains(stderr.String(), "[queued #1] y") {
		t.Fatalf("approval reply 'y' must be routed to promptShellApproval, not follow-up queue:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "trainable=false") {
		t.Fatalf("expected ADR-001 trainable=false footer when host run_command executed, got:\n%s", stderr.String())
	}
}

type staticPassVerifier struct{}

func (staticPassVerifier) Verify(_ context.Context, _ string, _ verify.Spec) (verify.Result, error) {
	return verify.Result{Status: provenance.VerifyPassed}, nil
}

func TestThreeVerdictPeerReviewTierUpLocalCleanRoomAndEscalate(t *testing.T) {
	workDir := t.TempDir()

	var mu sync.Mutex
	var localModelsSeen []string
	var meteredReviewCalls int
	localStep := 0

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)

		mu.Lock()
		localModelsSeen = append(localModelsSeen, p.Model)
		// If called as local Reviewer (`gemma4:26b`), verify Review Brief is embedded and tools are empty!
		if p.Model == "gemma4:26b" {
			if len(p.Tools) != 0 {
				mu.Unlock()
				t.Errorf("reviewer call must be stateless read-only (0 tools), got %d tools", len(p.Tools))
				return
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-local-rev",
				"model": "gemma4:26b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": "VERDICT: REVISE\n1. Add `swapoff -a` to role.yml before kubelet starts.",
					},
				}},
				"usage": map[string]any{"prompt_tokens": 300, "completion_tokens": 35},
			})
			return
		}

		localStep++
		step := localStep
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch step {
		case 1:
			// Initial local worker writes broken kubeadm token command.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-w-1",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w1",
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": `{"path":"deploy.yml","content":"cmd: kubeadm token generate\n"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 25},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-w-2",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Wrote initial deploy.yml."}}},
				"usage":   map[string]any{"prompt_tokens": 130, "completion_tokens": 15},
			})
		case 3:
			// Worker revision pass triggered by OpenRouter `VERDICT: REVISE`!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-w-3",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w3",
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": `{"path":"deploy.yml","content":"cmd: kubeadm token create --print-join-command\n"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 220, "completion_tokens": 30},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-w-4",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Applied OpenRouter review fix."}}},
				"usage":   map[string]any{"prompt_tokens": 250, "completion_tokens": 15},
			})
		case 5:
			// Clean-room turn after /clear: writes role.yml.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-w-5",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w5",
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": `{"path":"role.yml","content":"tasks: []\n"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
			})
		case 6:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-w-6",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Wrote initial role.yml."}}},
				"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 15},
			})
		case 7:
			// Worker revision pass triggered by clean-room `gemma4:26b` local review!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-w-7",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-w7",
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": `{"path":"role.yml","content":"tasks:\n  - ansible.builtin.command: swapoff -a\n"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 190, "completion_tokens": 25},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-w-8",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Applied clean-room gemma4:26b review fix."}}},
				"usage":   map[string]any{"prompt_tokens": 210, "completion_tokens": 15},
			})
		}
	}

	meteredHandler := func(w http.ResponseWriter, r *http.Request) {
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		meteredReviewCalls++
		callIdx := meteredReviewCalls
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if callIdx == 1 {
			// Stateless review call: must include deploy.yml snapshot in brief!
			lastMsg := p.Messages[len(p.Messages)-1].Content
			if !strings.Contains(lastMsg, "kubeadm token generate") {
				t.Errorf("expected Review Brief to include deploy.yml contents, got:\n%s", lastMsg)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-or-rev-1",
				"model": "deepseek/deepseek-chat",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": "VERDICT: REVISE\n1. In `deploy.yml`, replace `kubeadm token generate` with `kubeadm token create --print-join-command`.",
					},
				}},
				"usage": map[string]any{"prompt_tokens": 450, "completion_tokens": 40},
			})
			return
		}
		// Call 2: ESCALATE verdict!
		if callIdx == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-or-rev-2",
				"model": "deepseek/deepseek-chat",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": "VERDICT: ESCALATE\nRequires full HA VIP takeover by stronger tier.",
					},
				}},
				"usage": map[string]any{"prompt_tokens": 400, "completion_tokens": 30},
			})
			return
		}
		// Call 3: Stronger-tier takeover execution!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-or-takeover",
			"model":   "deepseek/deepseek-chat",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Stronger tier completed HA VIP architecture."}}},
			"usage":   map[string]any{"prompt_tokens": 500, "completion_tokens": 60},
		})
	}

	fx := setupChatFixture(t, localHandler, meteredHandler, staticPassVerifier{}, nil)

	script := strings.Join([]string{
		"Build kubeadm deploy.yml",
		"/review", // Part 1: Tier-up OpenRouter review -> REVISE -> local qwen3.8:27b fixes deploy.yml (tainted -> trainable=false)
		"/clear",  // Reset history & proprietary lineage taint
		"Build clean-room role.yml",
		"/review local:gemma4:26b", // Part 2: Local cross-family swap review -> REVISE -> local qwen3.8:27b fixes role.yml (trainable=true!)
		"/review metered",          // Part 3: Metered review returns ESCALATE -> stronger tier takes over automatically!
		"exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         workDir,
		InitialTag:      "lang:go",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Check `/review ` autocomplete menu.
	revChoices := sess.CompleteInput(context.Background(), "/review ")
	if len(revChoices) < 5 || revChoices[0].Display != "tier-up" {
		t.Fatalf("unexpected /review autocomplete choices: %+v", revChoices)
	}

	stats, err := sess.Run(context.Background())
	if err != nil {
		t.Fatalf("sess.Run error: %v\nstderr:\n%s", err, stderr.String())
	}
	if stats.ReviewsRun != 3 {
		t.Fatalf("ReviewsRun = %d, want 3", stats.ReviewsRun)
	}

	// 1. Verify deploy.yml was updated by local worker from OpenRouter's REVISE punch-list.
	deployBytes, err := os.ReadFile(filepath.Join(workDir, "deploy.yml"))
	if err != nil || !strings.Contains(string(deployBytes), "kubeadm token create --print-join-command") {
		t.Fatalf("deploy.yml not updated by review revision: %q (%v)", string(deployBytes), err)
	}

	// 2. Verify role.yml was updated by local worker from gemma4:26b's clean-room REVISE punch-list,
	// AND verify that no review brief polluted workDir!
	roleBytes, err := os.ReadFile(filepath.Join(workDir, "role.yml"))
	if err != nil || !strings.Contains(string(roleBytes), "swapoff -a") {
		t.Fatalf("role.yml not updated by clean-room local review: %q (%v)", string(roleBytes), err)
	}
	entries, _ := os.ReadDir(workDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "review-") {
			t.Fatalf("saved review brief %q must not pollute workDir", e.Name())
		}
	}

	// 3. Verify stderr shows clean-room revision kept trainable=true while proprietary review/escalation marked trainable=false!
	errStr := stderr.String()
	if !strings.Contains(errStr, "[review] VERDICT: REVISE (via openrouter/deepseek/deepseek-chat") {
		t.Fatalf("missing OpenRouter REVISE verdict banner in stderr:\n%s", errStr)
	}
	if !strings.Contains(errStr, "[review] VERDICT: REVISE (via insightforge_local/gemma4:26b") {
		t.Fatalf("missing local gemma4:26b REVISE verdict banner in stderr:\n%s", errStr)
	}
	if !strings.Contains(errStr, "[review] VERDICT: ESCALATE") || !strings.Contains(stdout.String(), "Stronger tier completed HA VIP architecture.") {
		t.Fatalf("missing ESCALATE takeover output:\nstdout:\n%s\nstderr:\n%s", stdout.String(), errStr)
	}

	// Extract the footer right after `[review] VERDICT: REVISE (via insightforge_local/gemma4:26b`
	idxGemma := strings.Index(errStr, "via insightforge_local/gemma4:26b")
	afterGemma := errStr[idxGemma:]
	idxNextReview := strings.Index(afterGemma, "[review] auditing workspace via metered")
	gemmaWindow := afterGemma[:idxNextReview]
	if !strings.Contains(gemmaWindow, "trainable=true") {
		t.Fatalf("expected clean-room local-to-local review + revision to preserve trainable=true, got:\n%s", gemmaWindow)
	}
}

func TestOpenRouter401DuringAutoReviewEscalateFallsThroughToFrontierTakeover(t *testing.T) {
	workDir := t.TempDir()
	var localCalls, orCalls atomic.Int32

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		n := localCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-l1",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-1",
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": `{"path":"site.yml","content":"- hosts: kubernetes\n"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-l2",
			"model":   "qwen3.8:27b",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Wrote site.yml."}}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 10},
		})
	}

	// OpenRouter returns HTTP 401 (key expiry policy error) on EVERY call!
	or401Handler := func(w http.ResponseWriter, r *http.Request) {
		orCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"This API key expires later than this account allows.","code":401}}`))
	}

	fx := setupChatFixture(t, localHandler, or401Handler, staticPassVerifier{}, nil)

	// Swap the mock cursor_agent CLI binary to return VERDICT: ESCALATE on review,
	// and complete the takeover cleanly when handed the real workDir!
	cliScript := filepath.Join(t.TempDir(), "frontier-cli.sh")
	scriptBody := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
cat > %q
if grep -q "Principal Platform & Systems Engineering Code Reviewer" %q; then
  printf '{"type":"result","subtype":"success","is_error":false,"result":"VERDICT: ESCALATE\n1. Missing Vagrantfile and empty hosts: kubernetes group in file://%%s/site.yml."}\n' "$PWD"
else
  echo "--- fixed by frontier" > "$PWD/Vagrantfile"
  printf '{"type":"result","subtype":"success","is_error":false,"result":"Frontier CLI rebuilt Vagrantfile and fixed inventory hierarchy."}\n'
fi
`, fx.cliInputFile, fx.cliInputFile)
	if err := os.WriteFile(cliScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	// Update cursor_agent spec via a fresh session fixture isn't needed if we overwrite the mock CLI binary in place!
	if spec, ok := fx.rt.Registry().Spec("cursor_agent"); ok && len(spec.Command) > 0 {
		if err := os.WriteFile(spec.Command[0], []byte(scriptBody), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          fx.rt,
		Stdin:           strings.NewReader("Build full kubeadm + Vagrantfile cluster\nexit\n"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         workDir,
		InitialTag:      "lang:go",
		ReviewMode:      "tier-up",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sess.Run(context.Background()); err != nil {
		t.Fatalf("sess.Run failed: %v\nstderr:\n%s", err, stderr.String())
	}

	// 1. OpenRouter must only have been tried ONCE (during review fallback), NOT re-hit during takeover!
	if gotOR := orCalls.Load(); gotOR != 1 {
		t.Fatalf("expected OpenRouter 401 to be hit only once (during review fallback), got %d calls", gotOR)
	}
	// 2. Frontier CLI takeover must have run and written Vagrantfile inside workDir!
	vf, rErr := os.ReadFile(filepath.Join(workDir, "Vagrantfile"))
	if rErr != nil || !strings.Contains(string(vf), "fixed by frontier") {
		t.Fatalf("expected Frontier CLI takeover to write Vagrantfile in workDir; got %q (%v)\nstderr:\n%s", string(vf), rErr, stderr.String())
	}
	// 3. Temp scratch dir path (/tmp/galt-review-ro-*) must have been rewritten to real workDir in diagnosis!
	if strings.Contains(stderr.String(), "galt-review-ro-") {
		t.Fatalf("expected roScratch path to be rewritten to real workDir in review diagnosis:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "Frontier CLI rebuilt Vagrantfile and fixed inventory hierarchy.") {
		t.Fatalf("missing Frontier takeover completion output in stdout:\n%s", stdout.String())
	}
}

func TestShellApprovalInlineOperatorFeedbackSteersModelAndBlocksPrefix(t *testing.T) {
	workDir := t.TempDir()
	var turnIdx atomic.Int32
	var mu sync.Mutex
	var toolOutputs []string

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var p capturedChatPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		if last := p.Messages[len(p.Messages)-1]; last.Role == "tool" {
			mu.Lock()
			toolOutputs = append(toolOutputs, last.Content)
			mu.Unlock()
		}

		n := turnIdx.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Turn 1: Model attempts `dnf repoquery` on host -> blocked automatically by Clean Host guardrail without prompting!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-fb-1",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-dnf",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["dnf","repoquery","-q","kubeadm"],"reason":"check Fedora 45 host packages"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 20},
			})
		case 2:
			// Turn 2: Model attempts `uname -a` on host -> reaches [shell approval], operator types free-text steering feedback!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-fb-2",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-uname-1",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["uname","-a"],"reason":"check host kernel"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 20},
			})
		case 3:
			// Turn 3: Model tries `hostname` -> operator types `b Use vagrant ssh inside VMs instead` (blocking `hostname` for session).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-fb-3",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-host-1",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["hostname"],"reason":"check host name"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 130, "completion_tokens": 20},
			})
		case 4:
			// Turn 4: Model tries `hostname -f` again -> auto-blocked by session block store WITHOUT prompting!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-fb-4",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "tc-host-2",
							"type": "function",
							"function": map[string]any{
								"name":      "run_command",
								"arguments": `{"argv":["hostname","-f"],"reason":"check host fqdn"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 150, "completion_tokens": 20},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-fb-5",
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "Understood — pivoting to Vagrant VMs."}}},
				"usage":   map[string]any{"prompt_tokens": 170, "completion_tokens": 15},
			})
		}
	}

	fx := setupChatFixture(t, localHandler, nil, nil, nil)
	script := strings.Join([]string{
		"/shell prompt",
		"Test cluster setup",
		"Check inside the Vagrant VM via vagrant ssh, not on my localhost!",
		"b Use vagrant ssh inside VMs instead",
		"exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(script),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       workDir,
		InitialTag:    "config:ansible",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := sess.Run(context.Background()); err != nil {
		t.Fatalf("sess.Run error: %v\nstderr:\n%s", err, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(toolOutputs) != 4 {
		t.Fatalf("expected 4 tool outputs, got %d: %v", len(toolOutputs), toolOutputs)
	}
	if !strings.Contains(toolOutputs[0], `Clean Host Rule — direct host OS package manager "dnf" is forbidden`) {
		t.Fatalf("expected Clean Host Rule block on Turn 1 dnf, got: %s", toolOutputs[0])
	}
	if !strings.Contains(toolOutputs[1], "OPERATOR FEEDBACK") || !strings.Contains(toolOutputs[1], "Check inside the Vagrant VM via vagrant ssh") {
		t.Fatalf("expected free-text operator feedback in Turn 2 tool result, got: %s", toolOutputs[1])
	}
	if !strings.Contains(toolOutputs[2], "Use vagrant ssh inside VMs instead") || !strings.Contains(toolOutputs[3], "Use vagrant ssh inside VMs instead") {
		t.Fatalf("expected session-blocked prefix feedback on Turns 3 & 4 without re-prompting, got:\nT3=%s\nT4=%s", toolOutputs[2], toolOutputs[3])
	}
}

func TestAutoCompactionLiveContextScalingAndSlashCommands(t *testing.T) {
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","model":"qwen3.8:27b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":5}}`))
	}
	fx := setupChatFixture(t, localHandler, nil, nil, nil)

	script := strings.Join([]string{
		"/compact status",
		"/model qwen3.6:35b",
		"/compact status",
		"/provider metered",
		"/compact status",
		"/compact budget 49152",
		"/compact status",
		"/compact budget auto",
		"/provider insightforge_local",
		"/model default",
		"/compact detect",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(script),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       t.TempDir(),
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Run(context.Background()); err != nil {
		t.Fatalf("sess.Run: %v\nstderr:\n%s", err, stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"16640 tokens (auto from 24576 ctx via insightforge:/v1/tokenizer)",
		"Auto-adjusted compaction ceiling: 70656 tokens (auto from 98304 ctx, dual-GPU via insightforge:/v1/tokenizer)",
		"openrouter / deepseek/deepseek-chat (metered_api)",
		"Auto-adjusted compaction ceiling: 98304 tokens (auto from 163840 ctx via openai:/v1/models)",
		"Pinned session compaction ceiling to 49152 tokens.",
		"49152 tokens (pinned via --compaction-budget or /compact budget)",
		"Compaction ceiling set to automatic detection: 98304 tokens",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected stdout to contain %q, got:\n%s", want, out)
		}
	}
}
