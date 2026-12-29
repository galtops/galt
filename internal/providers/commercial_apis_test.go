package providers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

func TestAnthropicMessagesClient_PromptCachingCoalescedToolsVisionAndCountTokens(t *testing.T) {
	ctx := context.Background()
	var turnCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotKey := r.Header.Get("x-api-key"); gotKey != "sk-ant-test-secret" {
			t.Errorf("x-api-key = %q, want sk-ant-test-secret", gotKey)
		}
		if gotVer := r.Header.Get("anthropic-version"); gotVer != "2023-06-01" {
			t.Errorf("anthropic-version = %q, want 2023-06-01", gotVer)
		}
		if gotBeta := r.Header.Get("anthropic-beta"); gotBeta != "prompt-caching-2024-07-31" {
			t.Errorf("anthropic-beta = %q, want prompt-caching-2024-07-31", gotBeta)
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-4-20250514","max_input_tokens":200000},{"id":"claude-opus-4-20250514","max_input_tokens":200000}]}`))
			return

		case "/v1/messages/count_tokens":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode count_tokens: %v", err)
			}
			if _, hasMax := body["max_tokens"]; hasMax {
				t.Errorf("count_tokens request must omit max_tokens: %+v", body)
			}
			_, _ = w.Write([]byte(`{"input_tokens":412}`))
			return

		case "/v1/messages":
			turn := turnCount.Add(1)
			var payload struct {
				Model     string `json:"model"`
				MaxTokens int    `json:"max_tokens"`
				System    []struct {
					Type         string `json:"type"`
					Text         string `json:"text"`
					CacheControl *struct {
						Type string `json:"type"`
					} `json:"cache_control"`
				} `json:"system"`
				Tools []struct {
					Name         string          `json:"name"`
					InputSchema  json.RawMessage `json:"input_schema"`
					CacheControl *struct {
						Type string `json:"type"`
					} `json:"cache_control"`
				} `json:"tools"`
				Messages []struct {
					Role    string `json:"role"`
					Content []struct {
						Type      string          `json:"type"`
						Text      string          `json:"text"`
						ID        string          `json:"id"`
						Name      string          `json:"name"`
						Input     json.RawMessage `json:"input"`
						ToolUseID string          `json:"tool_use_id"`
						Content   string          `json:"content"`
						Source    *struct {
							Type      string `json:"type"`
							MediaType string `json:"media_type"`
							Data      string `json:"data"`
						} `json:"source"`
					} `json:"content"`
				} `json:"messages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode /v1/messages: %v", err)
			}

			// Verify ephemeral prompt caching is attached to system[0] and tools[last].
			if len(payload.System) == 0 || payload.System[0].CacheControl == nil || payload.System[0].CacheControl.Type != "ephemeral" {
				t.Fatalf("expected system[0].cache_control=ephemeral, got %+v", payload.System)
			}
			if len(payload.Tools) != 2 || payload.Tools[1].CacheControl == nil || payload.Tools[1].CacheControl.Type != "ephemeral" {
				t.Fatalf("expected last tool cache_control=ephemeral, got %+v", payload.Tools)
			}

			// Verify strict alternating user/assistant roles on every turn!
			for i := 1; i < len(payload.Messages); i++ {
				if payload.Messages[i].Role == payload.Messages[i-1].Role {
					t.Fatalf("Anthropic role alternation violated at messages[%d] (%s == %s)", i, payload.Messages[i-1].Role, payload.Messages[i].Role)
				}
			}

			if turn == 1 {
				// Verify multimodal base64 image block translation on Turn 1.
				if len(payload.Messages) != 1 || len(payload.Messages[0].Content) != 2 ||
					payload.Messages[0].Content[1].Type != "image" ||
					payload.Messages[0].Content[1].Source == nil ||
					payload.Messages[0].Content[1].Source.MediaType != "image/png" ||
					payload.Messages[0].Content[1].Source.Data != "iVBORw0KGgo=" {
					t.Fatalf("unexpected Turn 1 multimodal user blocks: %+v", payload.Messages)
				}

				// Emit thinking + two parallel tool_use blocks + cache_creation_input_tokens.
				_, _ = w.Write([]byte(`{
					"id": "msg_01",
					"type": "message",
					"role": "assistant",
					"model": "claude-sonnet-4-20250514",
					"stop_reason": "tool_use",
					"content": [
						{"type": "thinking", "thinking": "Inspecting both files first."},
						{"type": "text", "text": "Reading a.go and b.go."},
						{"type": "tool_use", "id": "toolu_a", "name": "read_file", "input": {"path": "a.go"}},
						{"type": "tool_use", "id": "toolu_b", "name": "read_file", "input": {"path": "b.go"}}
					],
					"usage": {
						"input_tokens": 200,
						"cache_creation_input_tokens": 2000,
						"cache_read_input_tokens": 0,
						"output_tokens": 100,
						"output_tokens_details": {"thinking_tokens": 40}
					}
				}`))
				return
			}

			// Turn 2: Verify the two consecutive Galt role=="tool" messages were coalesced
			// into ONE role=="user" message containing two tool_result blocks!
			if len(payload.Messages) != 3 {
				t.Fatalf("Turn 2 messages len = %d, want 3 (user, assistant, coalesced-user-tool-results)", len(payload.Messages))
			}
			toolMsg := payload.Messages[2]
			if toolMsg.Role != "user" || len(toolMsg.Content) != 2 ||
				toolMsg.Content[0].Type != "tool_result" || toolMsg.Content[0].ToolUseID != "toolu_a" ||
				toolMsg.Content[1].Type != "tool_result" || toolMsg.Content[1].ToolUseID != "toolu_b" {
				t.Fatalf("Turn 2 parallel tool_result blocks not coalesced cleanly: %+v", toolMsg)
			}

			_, _ = w.Write([]byte(`{
				"id": "msg_02",
				"type": "message",
				"role": "assistant",
				"model": "claude-sonnet-4-20250514",
				"stop_reason": "end_turn",
				"content": [{"type": "text", "text": "{\"status\":\"verified\"}"}],
				"usage": {
					"input_tokens": 100,
					"cache_creation_input_tokens": 0,
					"cache_read_input_tokens": 2000,
					"output_tokens": 50
				}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:            "anthropic_api",
		APIFormat:     providers.APIFormatAnthropicMessages,
		Enabled:       true,
		BaseURL:       srv.URL + "/v1",
		APIKey:        "sk-ant-test-secret",
		APIKeyEnv:     "ANTHROPIC_API_KEY",
		DefaultModel:  "claude-sonnet-4-20250514",
		MonthlyCapUSD: 10.00,
		Headers: map[string]string{
			"anthropic-beta": "prompt-caching-2024-07-31",
		},
	})
	if err != nil {
		t.Fatalf("NewMeteredOpenAIClient(anthropic): %v", err)
	}

	models, err := client.ListModels(ctx)
	if err != nil || len(models) != 2 {
		t.Fatalf("ListModels: %v (%v)", err, models)
	}
	ctxInfo, err := client.DetectModelContext(ctx, "claude-sonnet-4-20250514")
	if err != nil || ctxInfo.EffectiveContextTokens != 200000 {
		t.Fatalf("DetectModelContext: %v (%+v)", err, ctxInfo)
	}

	tools := []providers.ToolDef{
		{Type: "function", Function: providers.ToolFunctionDef{Name: "read_file", Parameters: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)}},
		{Type: "function", Function: providers.ToolFunctionDef{Name: "write_file", Parameters: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}}}`)}},
	}
	turn1Msgs := []providers.Message{
		{Role: "system", Content: "You are a clean Go systems architect."},
		{
			Role: "user",
			Parts: []providers.ContentPart{
				{Type: "text", Text: "Inspect diagram and read both files."},
				{Type: "image_url", ImageURL: &providers.ImageURLPart{URL: "data:image/png;base64,iVBORw0KGgo="}},
			},
		},
	}

	tokCount, err := client.CountTurnTokens(ctx, providers.TurnRequest{Messages: turn1Msgs, Tools: tools})
	if err != nil || tokCount != 412 {
		t.Fatalf("CountTurnTokens = %d, err=%v (want 412)", tokCount, err)
	}

	resp1, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Messages: turn1Msgs,
		Tools:    tools,
	})
	if err != nil {
		t.Fatalf("Turn 1 CompleteTurn: %v", err)
	}
	if resp1.FinishReason != "tool_calls" || len(resp1.ToolCalls) != 2 || resp1.ReasoningContent != "Inspecting both files first." {
		t.Fatalf("unexpected Turn 1 response: %+v", resp1)
	}
	if resp1.Usage.PromptTokens != 2200 || resp1.Usage.CacheCreationTokens != 2000 || resp1.Usage.ReasoningTokens != 40 {
		t.Fatalf("unexpected Turn 1 usage: %+v", resp1.Usage)
	}

	// Turn 2: feed assistant tool_calls + two consecutive tool results + ResponseFormat json_object.
	turn2Msgs := append(append([]providers.Message(nil), turn1Msgs...),
		providers.Message{Role: "assistant", Content: resp1.Text, ToolCalls: resp1.ToolCalls},
		providers.Message{Role: "tool", ToolCallID: "toolu_a", Content: "package main // a"},
		providers.Message{Role: "tool", ToolCallID: "toolu_b", Content: "package main // b"},
	)
	resp2, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Messages:       turn2Msgs,
		Tools:          tools,
		ResponseFormat: &providers.ResponseFormat{Type: "json_object"},
	})
	if err != nil {
		t.Fatalf("Turn 2 CompleteTurn: %v", err)
	}
	if resp2.Text != `{"status":"verified"}` || resp2.Usage.CachedTokens != 2000 || resp2.Usage.PromptTokens != 2100 {
		t.Fatalf("unexpected Turn 2 response: %+v", resp2)
	}
	// Claude Sonnet ($3/1M in, $15/1M out): 2000 cached read tokens must be discounted vs uncached!
	fullUncachedCost := (2100.0*3.0 + 50.0*15.0) / 1_000_000.0
	if resp2.Usage.EstCostUSD <= 0 || resp2.Usage.EstCostUSD >= fullUncachedCost || math.IsNaN(resp2.Usage.EstCostUSD) {
		t.Fatalf("expected discounted cached cost in (0, %.6f), got %.6f", fullUncachedCost, resp2.Usage.EstCostUSD)
	}
}

func TestGoogleGeminiClient_NativeGenerateContentToolsSchemaSanitizationAndCountTokens(t *testing.T) {
	ctx := context.Background()
	var genCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			t.Errorf("Gemini API key or params must not leak in URL query string: %q", r.URL.RawQuery)
		}
		if gotKey := r.Header.Get("x-goog-api-key"); gotKey != "AIzaSy-mock-gemini-key" {
			t.Errorf("x-goog-api-key = %q, want AIzaSy-mock-gemini-key", gotKey)
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/v1beta/models":
			_, _ = w.Write([]byte(`{
				"models": [
					{"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent", "countTokens"]},
					{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
					{"name": "models/text-embedding-004", "supportedGenerationMethods": ["embedContent"]}
				]
			}`))
			return

		case "/v1beta/models/gemini-2.5-pro":
			_, _ = w.Write([]byte(`{"name":"models/gemini-2.5-pro","inputTokenLimit":1048576,"outputTokenLimit":65536}`))
			return

		case "/v1beta/models/gemini-2.5-pro:countTokens":
			_, _ = w.Write([]byte(`{"totalTokens":289}`))
			return

		case "/v1beta/models/gemini-2.5-pro:generateContent":
			call := genCalls.Add(1)
			rawBody := make(map[string]any)
			if err := json.NewDecoder(r.Body).Decode(&rawBody); err != nil {
				t.Fatalf("decode generateContent: %v", err)
			}
			encoded, _ := json.Marshal(rawBody)
			if strings.Contains(string(encoded), "additionalProperties") || strings.Contains(string(encoded), "$schema") {
				t.Fatalf("Gemini payload still contained forbidden JSON Schema keys: %s", string(encoded))
			}

			if call == 1 {
				_, _ = w.Write([]byte(`{
					"modelVersion": "models/gemini-2.5-pro",
					"candidates": [{
						"finishReason": "STOP",
						"content": {
							"role": "model",
							"parts": [
								{"text": "Planning dual file edits.", "thought": true},
								{"functionCall": {"name": "write_file", "args": {"path": "x.go", "content": "package x"}}},
								{"functionCall": {"name": "write_file", "args": {"path": "y.go", "content": "package x"}}}
							]
						}
					}],
					"usageMetadata": {
						"promptTokenCount": 400,
						"candidatesTokenCount": 60,
						"thoughtsTokenCount": 35,
						"cachedContentTokenCount": 150,
						"totalTokenCount": 495
					}
				}`))
				return
			}

			// Call 2: verify both functionResponse parts were coalesced into one "user" turn with resolved function name "write_file"!
			if !strings.Contains(string(encoded), `"functionResponse"`) || !strings.Contains(string(encoded), `"name":"write_file"`) {
				t.Fatalf("expected coalesced functionResponse with resolved name write_file, got: %s", string(encoded))
			}
			_, _ = w.Write([]byte(`{
				"modelVersion": "models/gemini-2.5-pro",
				"candidates": [{
					"finishReason": "STOP",
					"content": {
						"role": "model",
						"parts": [{"text": "Completed both Go files."}]
					}
				}],
				"usageMetadata": {
					"promptTokenCount": 520,
					"candidatesTokenCount": 20,
					"cachedContentTokenCount": 300,
					"totalTokenCount": 540
				}
			}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:            "google_gemini_api",
		APIFormat:     providers.APIFormatGoogleGemini,
		Enabled:       true,
		BaseURL:       srv.URL + "/v1beta",
		APIKey:        "AIzaSy-mock-gemini-key",
		APIKeyEnv:     "GEMINI_API_KEY",
		DefaultModel:  "gemini-2.5-pro",
		MonthlyCapUSD: 10.00,
	})
	if err != nil {
		t.Fatalf("NewMeteredOpenAIClient(gemini): %v", err)
	}

	models, err := client.ListModels(ctx)
	if err != nil || len(models) != 2 || models[0] != "gemini-2.5-pro" {
		t.Fatalf("Gemini ListModels = %v, err=%v (expected 2 non-embedding models)", models, err)
	}
	info, err := client.DetectModelContext(ctx, "models/gemini-2.5-pro")
	if err != nil || info.EffectiveContextTokens != 1048576 {
		t.Fatalf("Gemini DetectModelContext = %+v, err=%v", info, err)
	}

	tools := []providers.ToolDef{{
		Type: "function",
		Function: providers.ToolFunctionDef{
			Name:        "write_file",
			Description: "Write a file",
			Parameters:  json.RawMessage(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","additionalProperties":false,"properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`),
		},
	}}
	msgs := []providers.Message{
		{Role: "system", Content: "You are a Go specialist."},
		{Role: "user", Content: "Create x.go and y.go"},
	}

	cnt, err := client.CountTurnTokens(ctx, providers.TurnRequest{Messages: msgs, Tools: tools})
	if err != nil || cnt != 289 {
		t.Fatalf("Gemini CountTurnTokens = %d, err=%v", cnt, err)
	}

	r1, err := client.CompleteTurn(ctx, providers.TurnRequest{Messages: msgs, Tools: tools})
	if err != nil {
		t.Fatalf("Gemini Turn 1: %v", err)
	}
	if r1.FinishReason != "tool_calls" || len(r1.ToolCalls) != 2 || r1.ReasoningContent != "Planning dual file edits." {
		t.Fatalf("unexpected Gemini Turn 1 response: %+v", r1)
	}
	if r1.Usage.OutputTokens != 95 || r1.Usage.ReasoningTokens != 35 || r1.Usage.CachedTokens != 150 {
		t.Fatalf("unexpected Gemini Turn 1 usage: %+v", r1.Usage)
	}

	msgs2 := append(append([]providers.Message(nil), msgs...),
		providers.Message{Role: "assistant", ToolCalls: r1.ToolCalls},
		providers.Message{Role: "tool", ToolCallID: r1.ToolCalls[0].ID, Content: "wrote x.go"},
		providers.Message{Role: "tool", ToolCallID: r1.ToolCalls[1].ID, Content: "wrote y.go"},
	)
	r2, err := client.CompleteTurn(ctx, providers.TurnRequest{Messages: msgs2, Tools: tools})
	if err != nil {
		t.Fatalf("Gemini Turn 2: %v", err)
	}
	if r2.Text != "Completed both Go files." || r2.Usage.EstCostUSD <= 0 {
		t.Fatalf("unexpected Gemini Turn 2 response: %+v", r2)
	}
}

func TestCursorCloudAgentsClient_LifecycleGitAutoDiscoveryStopOnCancelAndBudgetCap(t *testing.T) {
	ctx := context.Background()

	// Create a fake git repository with SSH origin URL + feature branch in .git/
	repoDir := t.TempDir()
	gitDir := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitConfig := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:acme-corp/platform-api.git\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(gitConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/feat/passkeys\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var polls atomic.Int32
	var stopCalled atomic.Int32
	hangMode := atomic.Bool{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth := r.Header.Get("Authorization"); gotAuth != "Bearer cur_live_secret" {
			t.Errorf("Authorization = %q, want Bearer cur_live_secret", gotAuth)
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/models":
			_, _ = w.Write([]byte(`{"models":["composer-2","claude-4-sonnet"]}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v0/agents":
			var req struct {
				Prompt struct {
					Text string `json:"text"`
				} `json:"prompt"`
				Model  string `json:"model"`
				Source struct {
					Repository string `json:"repository"`
					Ref        string `json:"ref"`
				} `json:"source"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode POST /v0/agents: %v", err)
			}
			if req.Source.Repository != "https://github.com/acme-corp/platform-api" || req.Source.Ref != "feat/passkeys" {
				t.Fatalf("unexpected auto-discovered git source: %+v", req.Source)
			}
			_, _ = w.Write([]byte(`{"id":"bc-agent-42","status":"CREATING","model":"composer-2"}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v0/agents/bc-agent-42":
			if hangMode.Load() {
				_, _ = w.Write([]byte(`{"id":"bc-agent-42","status":"ACTIVE","model":"composer-2"}`))
				return
			}
			n := polls.Add(1)
			if n < 2 {
				_, _ = w.Write([]byte(`{"id":"bc-agent-42","status":"ACTIVE","model":"composer-2"}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"id": "bc-agent-42",
				"status": "IDLE",
				"model": "composer-2",
				"usage": {"input_tokens": 1800, "output_tokens": 420, "cost_usd": 0.0142}
			}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v0/agents/bc-agent-42/conversation":
			_, _ = w.Write([]byte(`{
				"id": "bc-agent-42",
				"messages": [
					{"role": "user", "text": "Implement passkeys"},
					{"role": "assistant", "text": "Implemented WebAuthn passkey handler and tests on feat/passkeys."}
				]
			}`))

		case r.Method == http.MethodPost && r.URL.Path == "/v0/agents/bc-agent-42/stop":
			stopCalled.Add(1)
			_, _ = w.Write([]byte(`{"id":"bc-agent-42","status":"STOPPED"}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewCursorCloudAgentsClient(providers.CursorCloudAgentsConfig{
		ID:            "cursor_cloud_api",
		Enabled:       true,
		BaseURL:       srv.URL,
		APIKey:        "cur_live_secret",
		APIKeyEnv:     "CURSOR_API_KEY",
		DefaultModel:  "composer-2",
		MonthlyCapUSD: 0.07, // Allows first run ($0.0625 worst-case reservation -> $0.0142 reconciled), blocks second ($0.0558 left < $0.0625)!
		PollInterval:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewCursorCloudAgentsClient: %v", err)
	}

	models, err := client.ListModels(ctx)
	if err != nil || len(models) != 2 {
		t.Fatalf("Cursor ListModels = %v, err=%v", models, err)
	}

	res, err := client.DelegateTask(ctx, providers.TaskBrief{
		SystemGuidance: "Follow Go idioms.",
		TaskPrompt:     "Implement passkey middleware",
		WorkDir:        repoDir,
	})
	if err != nil {
		t.Fatalf("Cursor DelegateTask: %v", err)
	}
	if !strings.Contains(res.Text, "Implemented WebAuthn passkey handler") || res.Usage.EstCostUSD != 0.0142 {
		t.Fatalf("unexpected Cursor DelegationResult: %+v", res)
	}

	// Second call with only $0.0058 remaining cap must fail pre-flight with ErrBudgetCapReached!
	_, err = client.DelegateTask(ctx, providers.TaskBrief{
		TaskPrompt: strings.Repeat("Large refactor brief exceeding remaining $0.0058 budget. ", 25),
		WorkDir:    repoDir,
	})
	if !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("expected ErrBudgetCapReached on exhausted Cursor Cloud monthly cap, got: %v", err)
	}

	// Cancellation test: cancelling ctx while remote agent is ACTIVE must call POST /v0/agents/{id}/stop!
	hangMode.Store(true)
	cancelClient, err := providers.NewCursorCloudAgentsClient(providers.CursorCloudAgentsConfig{
		ID:            "cursor_cloud_cancel",
		Enabled:       true,
		BaseURL:       srv.URL,
		APIKey:        "cur_live_secret",
		MonthlyCapUSD: 5.00,
		PollInterval:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	cCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	_, err = cancelClient.DelegateTask(cCtx, providers.TaskBrief{
		TaskPrompt: "Long running cloud task",
		WorkDir:    repoDir,
	})
	if err == nil || stopCalled.Load() == 0 {
		t.Fatalf("expected context cancellation to invoke POST /v0/agents/{id}/stop (err=%v, stopCalled=%d)", err, stopCalled.Load())
	}
}

func TestCommercialOpenAIReasoningAndXaiGrokWireCompatibility(t *testing.T) {
	ctx := context.Background()
	var sawMaxComp, sawOmittedMaxToks, sawOmittedTemp atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-proj-openai-test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var raw map[string]any
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if _, ok := raw["max_completion_tokens"]; ok {
			sawMaxComp.Store(true)
		}
		if _, ok := raw["max_tokens"]; !ok {
			sawOmittedMaxToks.Store(true)
		}
		if _, ok := raw["temperature"]; !ok {
			sawOmittedTemp.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-o3",
			"model": "o3-2025-04-16",
			"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "o3 reasoning result"}}],
			"usage": {"prompt_tokens": 250, "completion_tokens": 120, "completion_tokens_details": {"reasoning_tokens": 80}}
		}`))
	}))
	defer srv.Close()

	// Route api.openai.com hostname through mock srv transport to test exact production URL behavior!
	mockTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "http"
		cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(cloned)
	})

	client, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:            "openai_api",
		APIFormat:     providers.APIFormatOpenAICompat,
		Enabled:       true,
		BaseURL:       "https://api.openai.com/v1",
		APIKey:        "sk-proj-openai-test",
		APIKeyEnv:     "OPENAI_API_KEY",
		DefaultModel:  "o3",
		MonthlyCapUSD: 10.00,
		HTTPClient:    &http.Client{Transport: mockTransport},
	})
	if err != nil {
		t.Fatal(err)
	}

	temp := 0.2
	resp, err := client.CompleteTurn(ctx, providers.TurnRequest{
		Model:       "o3",
		Messages:    []providers.Message{{Role: "user", Content: "Prove termination"}},
		Temperature: &temp,
		MaxTokens:   2048,
	})
	if err != nil {
		t.Fatalf("OpenAI o3 CompleteTurn: %v", err)
	}
	if !sawMaxComp.Load() || !sawOmittedMaxToks.Load() || !sawOmittedTemp.Load() {
		t.Fatalf("expected o3 on api.openai.com to send max_completion_tokens and omit max_tokens/temperature (maxComp=%v omitMax=%v omitTemp=%v)",
			sawMaxComp.Load(), sawOmittedMaxToks.Load(), sawOmittedTemp.Load())
	}
	if resp.Usage.ReasoningTokens != 80 || resp.Usage.EstCostUSD <= 0 {
		t.Fatalf("unexpected OpenAI o3 usage: %+v", resp.Usage)
	}

	// Verify catalog context-window detection on gpt-5 & grok-4 when /v1/models is unavailable.
	gpt5Ctx, err := client.DetectModelContext(ctx, "gpt-5")
	if err != nil || gpt5Ctx.EffectiveContextTokens != 400000 {
		t.Fatalf("expected gpt-5 catalog context 400000, got %+v (err=%v)", gpt5Ctx, err)
	}
	grokCtx, err := client.DetectModelContext(ctx, "grok-4")
	if err != nil || grokCtx.EffectiveContextTokens != 256000 {
		t.Fatalf("expected grok-4 catalog context 256000, got %+v (err=%v)", grokCtx, err)
	}
}

func TestChatGPTCodexSubscriptionCLIJSONLAndFailureDetection(t *testing.T) {
	ctx := context.Background()

	// 1. Mock `codex` binary simulating ChatGPT Plus/Pro subscription `codex exec --full-auto --ephemeral --json "<prompt>"`
	codexBin := filepath.Join(t.TempDir(), "mock_codex.sh")
	script := `#!/bin/sh
if echo "$*" | grep -q "TRIGGER_CODEX_FAIL"; then
  printf '{"type":"thread.started","model":"gpt-5-codex"}\n'
  printf '{"type":"turn.failed","error":{"message":"ChatGPT subscription rate window reached"}}\n'
  exit 0
fi
printf '{"type":"thread.started","model":"gpt-5-codex"}\n'
printf '{"type":"item.completed","item":{"id":"item_1","type":"reasoning","text":"Checking edge cases"}}\n'
printf '{"type":"item.completed","item":{"id":"item_2","type":"agent_message","text":"Implemented retry middleware via ChatGPT Codex subscription CLI."}}\n'
printf '{"type":"turn.completed","usage":{"input_tokens":18400,"cached_input_tokens":16000,"output_tokens":340,"reasoning_output_tokens":120}}\n'
`
	if err := os.WriteFile(codexBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	runner, err := providers.NewCLIRunner(providers.CLIRunnerConfig{
		ID:            "chatgpt_cli",
		Enabled:       true,
		ColdStartToks: 1400,
		Command:       []string{codexBin, "exec", "--full-auto", "--ephemeral", "--json"},
		StdinPrompt:   false,
		OutputFormat:  "codex_jsonl",
	})
	if err != nil {
		t.Fatalf("NewCLIRunner(chatgpt_cli): %v", err)
	}

	res, err := runner.DelegateTask(ctx, providers.TaskBrief{
		SystemGuidance: "Prefer Go stdlib.",
		TaskPrompt:     "Build retry middleware",
	})
	if err != nil {
		t.Fatalf("chatgpt_cli DelegateTask: %v", err)
	}
	if res.Model != "gpt-5-codex" || res.Text != "Implemented retry middleware via ChatGPT Codex subscription CLI." {
		t.Fatalf("unexpected codex_jsonl parsed output: %+v", res)
	}
	if res.Usage.PromptTokens != 18400 || res.Usage.CachedTokens != 16000 || res.Usage.OutputTokens != 340 || res.Usage.ReasoningTokens != 120 || res.Usage.Estimated {
		t.Fatalf("unexpected codex_jsonl usage: %+v", res.Usage)
	}

	// Verify `turn.failed` JSONL event fails closed with ErrCLIEnvelopeError even on exit 0!
	_, err = runner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "TRIGGER_CODEX_FAIL"})
	if !errors.Is(err, providers.ErrCLIEnvelopeError) {
		t.Fatalf("expected ErrCLIEnvelopeError on codex turn.failed event, got: %v", err)
	}
}

func TestMultiTenantBYOKUncappedAndContextIsolation(t *testing.T) {
	ctx := context.Background()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		// Echo which tenant key arrived on the wire so each concurrent caller can assert strict isolation!
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-byok",
			"model":   "gpt-5",
			"choices": []map[string]any{{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "tenant_auth=" + auth}}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 30},
		})
	}))
	defer srv.Close()

	// Configure chatgpt_api with byok: true and monthly_cap_usd: 0.0 (no key in .env — 100% caller-supplied BYOK!).
	cfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "chatgpt_api"},
		Providers: []providers.ProviderSpec{{
			ID:            "chatgpt_api",
			Kind:          "metered_api",
			TOSClass:      "proprietary",
			Enabled:       true,
			BYOK:          true,
			APIFormat:     providers.APIFormatOpenAICompat,
			Role:          providers.RoleArchitect,
			BaseURL:       srv.URL + "/v1",
			APIKeyEnv:     "OPENAI_API_KEY",
			DefaultModel:  "gpt-5",
			MonthlyCapUSD: 0.0, // Uncapped BYOK: user pays their own OpenAI account directly!
		}},
	}
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{})
	if err != nil {
		t.Fatalf("NewRegistry(BYOK): %v", err)
	}
	comp, ok := reg.Completer("chatgpt_api")
	if !ok {
		t.Fatal("missing chatgpt_api completer")
	}

	// 1. Without a BYOK key in ctx or env, BYOK fails closed with ErrMeteredAPIKeyMissing (even on loopback)!
	if reg.HasCredential(ctx, "chatgpt_api") {
		t.Fatal("expected HasCredential=false when no BYOK key supplied")
	}
	if _, err := comp.CompleteTurn(ctx, providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "hi"}}}); !errors.Is(err, providers.ErrMeteredAPIKeyMissing) {
		t.Fatalf("expected ErrMeteredAPIKeyMissing without BYOK key, got: %v", err)
	}

	// 2. Concurrent multi-tenant BYOK calls using CHATGPT_API_KEY vs OPENAI_API_KEY must never bleed credentials!
	errs := make(chan error, 20)
	for i := 0; i < 10; i++ {
		go func() {
			aliceCtx := providers.WithBYOKKeys(ctx, map[string]string{"CHATGPT_API_KEY": "sk-alice-secret-1111"})
			if !reg.HasCredential(aliceCtx, "chatgpt_api") {
				errs <- errors.New("expected HasCredential=true for Alice")
				return
			}
			r, cErr := comp.CompleteTurn(aliceCtx, providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "Alice"}}})
			if cErr != nil {
				errs <- cErr
				return
			}
			if r.Text != "tenant_auth=Bearer sk-alice-secret-1111" {
				errs <- errors.New("Alice credential mismatch: " + r.Text)
				return
			}
			errs <- nil
		}()
		go func() {
			bobCtx := providers.WithBYOKKeys(ctx, map[string]string{"OPENAI_API_KEY": "sk-bob-secret-2222"})
			r, cErr := comp.CompleteTurn(bobCtx, providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "Bob"}}})
			if cErr != nil {
				errs <- cErr
				return
			}
			if r.Text != "tenant_auth=Bearer sk-bob-secret-2222" {
				errs <- errors.New("Bob credential mismatch: " + r.Text)
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < 20; i++ {
		if gErr := <-errs; gErr != nil {
			t.Fatal(gErr)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestAuditFixesProvidersConfigsEnvThink64BitToolChoiceAndProbes(t *testing.T) {
	ctx := context.Background()

	// 1. Both example configs must validate cleanly, and claude_cli in providers.example.yaml must not have a hardcoded expires_at.
	exCfg, err := providers.LoadConfigFile(filepath.Join("..", "..", "configs", "providers.example.yaml"))
	if err != nil {
		t.Fatalf("LoadConfigFile(providers.example.yaml): %v", err)
	}
	for _, p := range exCfg.Providers {
		if p.ID == "claude_cli" && strings.TrimSpace(p.ExpiresAt) != "" {
			t.Fatalf("expected claude_cli expires_at commented out in providers.example.yaml, got %q", p.ExpiresAt)
		}
	}
	if _, err := providers.LoadConfigFile(filepath.Join("..", "..", "configs", "providers.commercial.example.yaml")); err != nil {
		t.Fatalf("LoadConfigFile(providers.commercial.example.yaml): %v", err)
	}

	// 2. Conflicting defaults.embed_model vs embed_provider.embed_model must fail Validate().
	conflictYAML := `
version: 1
defaults:
  primary_local: loc
  embed_provider: loc
  embed_model: nomic-embed-text
  embed_dim: 768
providers:
  - id: loc
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: http://127.0.0.1:11434/v1
    embed_model: qwen3-embedding:0.6b
`
	if _, err := providers.ParseConfig([]byte(conflictYAML)); err == nil {
		t.Fatal("expected ParseConfig to reject conflicting defaults.embed_model vs embed_provider.embed_model")
	}

	// 3. LoadDotEnv %q unquoting round-trip + raw backslash fallback.
	secret := `sk-test-"quoted"\backslash`
	envPath := filepath.Join(t.TempDir(), ".env")
	envContent := fmt.Sprintf("QUOTED_KEY=%q\nRAW_WIN_PATH=\"C:\\path\\key\"\n", secret)
	if err := os.WriteFile(envPath, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	dotMap, err := providers.LoadDotEnv(envPath)
	if err != nil {
		t.Fatalf("LoadDotEnv: %v", err)
	}
	if dotMap["QUOTED_KEY"] != secret {
		t.Fatalf("LoadDotEnv %%q round-trip = %q, want %q", dotMap["QUOTED_KEY"], secret)
	}
	if dotMap["RAW_WIN_PATH"] != `C:\path\key` {
		t.Fatalf("LoadDotEnv raw backslash fallback = %q, want C:\\path\\key", dotMap["RAW_WIN_PATH"])
	}

	// 4. SanitizeSubprocessEnv strips all canonical metered vendor API keys.
	sanitized := providers.SanitizeSubprocessEnv([]string{
		"HOME=/home/user",
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=sk-ant",
		"CLAUDE_API_KEY=sk-claude",
		"OPENAI_API_KEY=sk-oai",
		"CHATGPT_API_KEY=sk-cgpt",
		"GEMINI_API_KEY=aiza",
		"GOOGLE_API_KEY=aiza2",
		"CURSOR_API_KEY=cur_1",
		"XAI_API_KEY=xai_1",
		"GROK_API_KEY=grok_1",
		"DEEPSEEK_API_KEY=ds_1",
		"OPENROUTER_API_KEY=or_1",
	})
	if len(sanitized) != 2 {
		t.Fatalf("expected only HOME and PATH to survive SanitizeSubprocessEnv, got %v", sanitized)
	}

	// 5. OpenAICompatClient think-stripping: unmatched </think> prefix, truncated <think> suffix, and non-empty reasoning_content merge.
	var thinkCase atomic.Int32
	thinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch thinkCase.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","choices":[{"finish_reason":"stop","message":{"role":"assistant","reasoning_content":"server thought","content":"prefilled thought</think>\nClean visible reply\n<think>truncated tail"}}],"usage":{"prompt_tokens":10,"completion_tokens":10}}`))
		default:
			_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","choices":[{"finish_reason":"length","message":{"role":"assistant","content":"<think>ran out of max_tokens"}}],"usage":{"prompt_tokens":10,"completion_tokens":10}}`))
		}
	}))
	defer thinkSrv.Close()

	oaiCli, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "local_think",
		Enabled:      true,
		BaseURL:      thinkSrv.URL + "/v1",
		DefaultModel: "qwen3.8:27b",
	})
	if err != nil {
		t.Fatal(err)
	}
	tr1, err := oaiCli.CompleteTurn(ctx, providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	if tr1.Text != "Clean visible reply" || !strings.Contains(tr1.ReasoningContent, "server thought") || !strings.Contains(tr1.ReasoningContent, "prefilled thought") || !strings.Contains(tr1.ReasoningContent, "truncated tail") {
		t.Fatalf("unexpected think stripping/merge: text=%q reasoning=%q", tr1.Text, tr1.ReasoningContent)
	}
	tr2, err := oaiCli.CompleteTurn(ctx, providers.TurnRequest{Messages: []providers.Message{{Role: "user", Content: "hi"}}})
	if err != nil || tr2.Text != "" || tr2.ReasoningContent != "ran out of max_tokens" {
		t.Fatalf("expected truncated unclosed <think> stripped from Text, got text=%q reasoning=%q err=%v", tr2.Text, tr2.ReasoningContent, err)
	}

	// 6. Anthropic & Gemini 64-bit integer (> 2^53) preservation, structured ToolChoice, and Gemini HTTP image_url rejection.
	const snowID = "9007199254740993"
	var sawAnthropicToolChoice, sawGeminiToolChoice atomic.Bool
	vendorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		bodyStr := raw.String()
		switch r.URL.Path {
		case "/v1/messages":
			if strings.Contains(bodyStr, `"tool_choice":{"type":"tool","name":"lookup_order"}`) {
				sawAnthropicToolChoice.Store(true)
			}
			_, _ = w.Write([]byte(`{"id":"m1","model":"claude-sonnet-4-20250514","role":"assistant","stop_reason":"tool_use","content":[{"type":"tool_use","id":"tu_1","name":"lookup_order","input":{"order_id":` + snowID + `}}],"usage":{"input_tokens":50,"output_tokens":20}}`))
		case "/v1beta/models/gemini-2.5-pro:generateContent":
			if strings.Contains(bodyStr, `"allowedFunctionNames":["lookup_order"]`) {
				sawGeminiToolChoice.Store(true)
			}
			_, _ = w.Write([]byte(`{"modelVersion":"models/gemini-2.5-pro","candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[{"functionCall":{"name":"lookup_order","args":{"order_id":` + snowID + `}}}]}}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":20,"totalTokenCount":70}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer vendorSrv.Close()

	tools := []providers.ToolDef{{
		Type:     "function",
		Function: providers.ToolFunctionDef{Name: "lookup_order", Parameters: json.RawMessage(`{"type":"object","properties":{"order_id":{"type":"integer"}}}`)},
	}}
	structuredChoice := map[string]any{"type": "function", "function": map[string]any{"name": "lookup_order"}}

	antCli, err := providers.NewAnthropicMessagesClient(providers.AnthropicMessagesConfig{
		ID: "ant", Enabled: true, BaseURL: vendorSrv.URL + "/v1", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	antResp, err := antCli.CompleteTurn(ctx, providers.TurnRequest{
		Messages:   []providers.Message{{Role: "user", Content: "check order"}},
		Tools:      tools,
		ToolChoice: structuredChoice,
	})
	if err != nil || !sawAnthropicToolChoice.Load() || len(antResp.ToolCalls) != 1 || !strings.Contains(antResp.ToolCalls[0].Function.Arguments, snowID) {
		t.Fatalf("Anthropic 64-bit / structured ToolChoice failed: choice=%v resp=%+v err=%v", sawAnthropicToolChoice.Load(), antResp, err)
	}

	gemCli, err := providers.NewGoogleGeminiClient(providers.GoogleGeminiConfig{
		ID: "gem", Enabled: true, BaseURL: vendorSrv.URL + "/v1beta", APIKey: "k",
	})
	if err != nil {
		t.Fatal(err)
	}
	gemResp, err := gemCli.CompleteTurn(ctx, providers.TurnRequest{
		Messages:   []providers.Message{{Role: "user", Content: "check order"}},
		Tools:      tools,
		ToolChoice: structuredChoice,
	})
	if err != nil || !sawGeminiToolChoice.Load() || len(gemResp.ToolCalls) != 1 || !strings.Contains(gemResp.ToolCalls[0].Function.Arguments, snowID) {
		t.Fatalf("Gemini 64-bit / structured ToolChoice failed: choice=%v resp=%+v err=%v", sawGeminiToolChoice.Load(), gemResp, err)
	}

	// Non-data HTTP image URL must return an explicit error on Gemini rather than silently dropping it.
	_, err = gemCli.CompleteTurn(ctx, providers.TurnRequest{
		Messages: []providers.Message{{
			Role: "user",
			Parts: []providers.ContentPart{
				{Type: "text", Text: "inspect"},
				{Type: "image_url", ImageURL: &providers.ImageURLPart{URL: "https://example.com/diagram.png"}},
			},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported image_url") {
		t.Fatalf("expected Gemini explicit error on HTTP image_url, got: %v", err)
	}

	// 7. ContextDetector must NOT probe /tokenizer, /props, or /api/show on remote non-InsightForge endpoints.
	var leakedRemoteProbe atomic.Bool
	remoteProbeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/models" {
			leakedRemoteProbe.Store(true)
		}
		http.NotFound(w, r)
	}))
	defer remoteProbeSrv.Close()
	orTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "http"
		cloned.URL.Host = strings.TrimPrefix(remoteProbeSrv.URL, "http://")
		return http.DefaultTransport.RoundTrip(cloned)
	})
	remoteOR, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:         "openrouter",
		Kind:       provenance.KindMeteredAPI,
		TOSClass:   provenance.TOSProprietary,
		Enabled:    true,
		BaseURL:    "https://openrouter.ai/api/v1",
		APIKey:     "sk-or-secret",
		HTTPClient: &http.Client{Transport: orTransport},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = remoteOR.DetectModelContext(ctx, "unknown/custom-model")
	if leakedRemoteProbe.Load() {
		t.Fatal("ContextDetector leaked /tokenizer, /props, or /api/show probe to remote openrouter.ai host!")
	}

	// 8. CursorCloudAgentsClient context-only BYOK stop authentication on cancellation.
	var stopAuthed atomic.Bool
	repoDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = https://github.com/acme/app.git\n"), 0o644)
	cursorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/agents":
			_, _ = w.Write([]byte(`{"id":"ag-byok","status":"ACTIVE"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v0/agents/ag-byok":
			_, _ = w.Write([]byte(`{"id":"ag-byok","status":"ACTIVE"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v0/agents/ag-byok/stop":
			if r.Header.Get("Authorization") == "Bearer cur_ctx_only_key" {
				stopAuthed.Store(true)
			}
			_, _ = w.Write([]byte(`{"id":"ag-byok","status":"STOPPED"}`))
		}
	}))
	defer cursorSrv.Close()
	curBYOKClient, err := providers.NewCursorCloudAgentsClient(providers.CursorCloudAgentsConfig{
		ID:           "cursor_cloud_api",
		BYOK:         true,
		Enabled:      true,
		BaseURL:      cursorSrv.URL,
		APIKeyEnv:    "CURSOR_API_KEY",
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	byokCtx := providers.WithBYOKKeys(ctx, map[string]string{"CURSOR_API_KEY": "cur_ctx_only_key"})
	cCtx, cancel := context.WithTimeout(byokCtx, 25*time.Millisecond)
	defer cancel()
	_, _ = curBYOKClient.DelegateTask(cCtx, providers.TaskBrief{TaskPrompt: "cancel me", WorkDir: repoDir})
	if !stopAuthed.Load() {
		t.Fatal("expected POST /v0/agents/{id}/stop to authenticate using in-memory WithBYOKKeys credential on cancellation")
	}

	// 9. Registry syncs StoreRecords into reg.Spec(id), checks HasCredential on non-BYOK KindMeteredAPI in DefaultImageGenerator,
	//    and MeteredOpenAIClient.GenerateImage reserves realistic gpt-image-1 ($0.19+) worst-case USD.
	expAt := time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)
	regSyncCfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "openai_metered"},
		Providers: []providers.ProviderSpec{{
			ID:            "openai_metered",
			Kind:          provenance.KindMeteredAPI,
			TOSClass:      provenance.TOSProprietary,
			Enabled:       false, // disabled in YAML, enabled in SQLite StoreRecords!
			BaseURL:       "https://api.openai.com/v1",
			APIKeyEnv:     "UNSET_TEST_OPENAI_KEY_XYZ",
			DefaultModel:  "gpt-5",
			MonthlyCapUSD: 0.10,
		}},
	}
	regSynced, err := providers.NewRegistry(regSyncCfg, providers.RegistryOptions{
		StoreRecords: map[string]store.ProviderRecord{
			"openai_metered": {
				ID:            "openai_metered",
				Kind:          provenance.KindMeteredAPI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				MonthlyCapUSD: 0.15,
				ExpiresAt:     &expAt,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	syncedSpec, _ := regSynced.Spec("openai_metered")
	if !syncedSpec.Enabled || syncedSpec.MonthlyCapUSD != 0.15 || syncedSpec.ExpiresAt == "" {
		t.Fatalf("expected StoreRecords synced into reg.Spec, got %+v", syncedSpec)
	}
	if _, _, ok := regSynced.DefaultImageGenerator(ctx); ok {
		t.Fatal("expected DefaultImageGenerator=false when non-BYOK KindMeteredAPI lacks credentials")
	}
	withKeyCtx := providers.WithBYOKKeys(ctx, map[string]string{"UNSET_TEST_OPENAI_KEY_XYZ": "sk-test"})
	imgGen, _, ok := regSynced.DefaultImageGenerator(withKeyCtx)
	if !ok || imgGen == nil {
		t.Fatal("expected DefaultImageGenerator=true once BYOK credential is present")
	}
	// $0.15 cap must block gpt-image-1 default worst-case ($0.19) pre-flight before hitting network!
	if _, err := imgGen.GenerateImage(withKeyCtx, providers.ImageGenerateRequest{Prompt: "architecture diagram"}); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("expected gpt-image-1 worst-case reservation ($0.19) to fail pre-flight against $0.15 cap, got: %v", err)
	}

	// 10. LlamaServerAdapterClient forwards custom Headers + ResolveBYOKKey on /lora-adapters,
	//     and OpenAICompatClient.GenerateImage honors ResolveBYOKKey for INSIGHTFORGE_IMAGES_API_KEY.
	var sawLoRAHdrAndBYOK, sawImgBYOK atomic.Bool
	ifExtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/lora-adapters":
			if r.Header.Get("X-Custom-Edge") == "ok" && r.Header.Get("Authorization") == "Bearer lora_byok_secret" {
				sawLoRAHdrAndBYOK.Store(true)
			}
			_, _ = w.Write([]byte(`[{"id":0,"path":"a.gguf","scale":1.0}]`))
		case "/v1/images/generations":
			if r.Header.Get("Authorization") == "Bearer if_images_byok_secret" {
				sawImgBYOK.Store(true)
			}
			_, _ = w.Write([]byte(`{"model":"flux","data":[{"b64_json":"iVBORw0KGgo="}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ifExtSrv.Close()

	ifCli, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "insightforge_local",
		Enabled:      true,
		BaseURL:      ifExtSrv.URL + "/v1",
		APIKeyEnv:    "INSIGHTFORGE_API_KEY",
		DefaultModel: "qwen3.8:27b",
		Headers:      map[string]string{"X-Custom-Edge": "ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loraCtx := providers.WithBYOKKeys(ctx, map[string]string{
		"INSIGHTFORGE_API_KEY":        "lora_byok_secret",
		"INSIGHTFORGE_IMAGES_API_KEY": "if_images_byok_secret",
	})
	if _, err := ifCli.ListAdapters(loraCtx); err != nil || !sawLoRAHdrAndBYOK.Load() {
		t.Fatalf("expected custom header + BYOK key on /lora-adapters: saw=%v err=%v", sawLoRAHdrAndBYOK.Load(), err)
	}
	if _, err := ifCli.GenerateImage(loraCtx, providers.ImageGenerateRequest{Prompt: "diagram"}); err != nil || !sawImgBYOK.Load() {
		t.Fatalf("expected INSIGHTFORGE_IMAGES_API_KEY resolved from BYOK context: saw=%v err=%v", sawImgBYOK.Load(), err)
	}

	// 11. MeteredOpenAIClient.GenerateImage sets SpendCommitted=false when ReconcileSpend fails.
	metImg, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
		ID:            "openai_img_reconcile_fail",
		Enabled:       true,
		BaseURL:       ifExtSrv.URL + "/v1",
		APIKey:        "sk-test",
		MonthlyCapUSD: 1.00,
		ReserveSpend: func(_ context.Context, _ string, _ time.Time, rUSD float64) (providers.MeteredSpendState, error) {
			return providers.MeteredSpendState{Enabled: true, MonthlyCapUSD: 1.00, EffectiveSpentUSD: rUSD, SpendMonth: "2026-12"}, nil
		},
		ReconcileSpend: func(_ context.Context, _ string, _ string, _ time.Time, _, _ float64) error {
			return errors.New("simulated sqlite reconcile failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	failedImgRes, recErr := metImg.GenerateImage(ctx, providers.ImageGenerateRequest{Model: "dall-e-3", Quality: "hd", Prompt: "test"})
	if recErr == nil || failedImgRes.Usage.SpendCommitted {
		t.Fatalf("expected SpendCommitted=false when ReconcileSpend fails: res=%+v err=%v", failedImgRes.Usage, recErr)
	}
}
