package providers_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

func boolPtr(v bool) *bool { return &v }

func TestDirectPayAsYouGoRuntimeFlexibilityAndGuardrails(t *testing.T) {
	ctx := context.Background()

	t.Run("multi_turn_tool_loop_works_at_runtime_with_nontrainable_provenance", func(t *testing.T) {
		var turnCount atomic.Int32
		var sawAnthropicCacheControl atomic.Bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "cache_control") {
				sawAnthropicCacheControl.Store(true)
			}
			n := turnCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = io.WriteString(w, `{
					"id":"msg_1","model":"claude-sonnet-4-20250514","stop_reason":"tool_use",
					"content":[{"type":"tool_use","id":"toolu_1","name":"write_file","input":{"path":"hello.txt","content":"paid runtime ok\n"}}],
					"usage":{"input_tokens":100,"output_tokens":35}
				}`)
				return
			}
			_, _ = io.WriteString(w, `{
				"id":"msg_2","model":"claude-sonnet-4-20250514","stop_reason":"end_turn",
				"content":[{"type":"text","text":"Completed file write via paid commercial API."}],
				"usage":{"input_tokens":140,"output_tokens":20}
			}`)
		}))
		defer srv.Close()

		client, err := providers.NewAnthropicMessagesClient(providers.AnthropicMessagesConfig{
			ID:                 "anthropic_api",
			Kind:               provenance.KindMeteredAPI,
			Enabled:            true,
			BaseURL:            srv.URL,
			APIKey:             "sk-ant-test-key",
			DefaultModel:       "claude-sonnet-4-20250514",
			PrivacyTier:        provenance.PrivacyPaidZDR,
			RequirePaidBilling: true,
			RequireZDR:         true,
			HTTPClient:         srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewAnthropicMessagesClient: %v", err)
		}

		workDir := t.TempDir()
		loopRes, err := agent.RunLoop(ctx, agent.LoopRequest{
			Completer:      client,
			Model:          "claude-sonnet-4-20250514",
			SystemPrompt:   strings.Repeat("Commercial runtime specialist instructions. ", 120),
			InitialUserMsg: "Create hello.txt in the workspace.",
			WorkDir:        workDir,
			MaxTurns:       4,
		})
		if err != nil {
			t.Fatalf("RunLoop on paid ZDR Anthropic API failed: %v", err)
		}
		if turnCount.Load() != 2 {
			t.Fatalf("turnCount = %d, want 2", turnCount.Load())
		}
		if sawAnthropicCacheControl.Load() {
			t.Fatal("expected Anthropic ephemeral cache_control to be suppressed under paid_zdr / RequireZDR")
		}
		if loopRes.OriginClass != provenance.OriginPaidAPIFirstParty {
			t.Fatalf("OriginClass = %q, want %q", loopRes.OriginClass, provenance.OriginPaidAPIFirstParty)
		}
		if loopRes.BillingPrivacyTier != provenance.PrivacyPaidZDR {
			t.Fatalf("BillingPrivacyTier = %q, want %q", loopRes.BillingPrivacyTier, provenance.PrivacyPaidZDR)
		}
		gotBytes, err := os.ReadFile(filepath.Join(workDir, "hello.txt"))
		if err != nil || string(gotBytes) != "paid runtime ok\n" {
			t.Fatalf("hello.txt = %q (err=%v), want 'paid runtime ok'", string(gotBytes), err)
		}
	})

	t.Run("unpaid_gemini_tier_and_non_zdr_endpoints_fail_closed", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		unpaidGemini, err := providers.NewGoogleGeminiClient(providers.GoogleGeminiConfig{
			ID:                 "google_gemini_free",
			Kind:               provenance.KindMeteredAPI,
			Enabled:            true,
			BaseURL:            srv.URL,
			APIKey:             "AIzaSyTestFreeKey",
			DefaultModel:       "gemini-2.5-pro",
			BillingTier:        "unpaid_consumer",
			PrivacyTier:        provenance.PrivacyUnpaidConsumer,
			RequirePaidBilling: true,
			HTTPClient:         srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewGoogleGeminiClient unpaid: %v", err)
		}
		_, err = unpaidGemini.CompleteTurn(ctx, providers.TurnRequest{
			Messages: []providers.Message{{Role: "user", Content: "ping"}},
		})
		if !errors.Is(err, providers.ErrUnpaidAPITierBlocked) {
			t.Fatalf("expected ErrUnpaidAPITierBlocked on unpaid_consumer Gemini tier, got %v", err)
		}

		liveNonZDRGemini, err := providers.NewGoogleGeminiClient(providers.GoogleGeminiConfig{
			ID:                 "google_gemini_live",
			Kind:               provenance.KindMeteredAPI,
			Enabled:            true,
			BaseURL:            srv.URL + "/v1beta/interactions",
			APIKey:             "AIzaSyTestPaidKey",
			DefaultModel:       "gemini-2.5-pro",
			BillingTier:        "paid_verified",
			PrivacyTier:        provenance.PrivacyPaidZDR,
			RequirePaidBilling: true,
			RequireZDR:         true,
			HTTPClient:         srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewGoogleGeminiClient live: %v", err)
		}
		_, err = liveNonZDRGemini.CompleteTurn(ctx, providers.TurnRequest{
			Messages: []providers.Message{{Role: "user", Content: "ping"}},
		})
		if !errors.Is(err, providers.ErrZDRRequiredUnsupported) {
			t.Fatalf("expected ErrZDRRequiredUnsupported on stateful Gemini interactions endpoint, got %v", err)
		}

		cursorClient, err := providers.NewCursorCloudAgentsClient(providers.CursorCloudAgentsConfig{
			ID:         "cursor_cloud_api",
			Enabled:    true,
			BaseURL:    srv.URL,
			APIKey:     "cur_test_key",
			RequireZDR: true,
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewCursorCloudAgentsClient: %v", err)
		}
		_, err = cursorClient.DelegateTask(ctx, providers.TaskBrief{
			TaskPrompt: "refactor file",
			WorkDir:    t.TempDir(),
		})
		if !errors.Is(err, providers.ErrZDRRequiredUnsupported) {
			t.Fatalf("expected ErrZDRRequiredUnsupported on stateful Cursor Cloud Agents under RequireZDR, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 outbound network requests on pre-flight billing/ZDR blocks, got %d", hits.Load())
		}
	})

	t.Run("safety_or_policy_refusal_aborts_immediately_with_zero_retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"id":"chatcmpl-refusal","model":"gpt-5-2026-08-01",
				"choices":[{"index":0,"finish_reason":"content_filter","message":{"role":"assistant","content":""}}],
				"usage":{"prompt_tokens":20,"completion_tokens":1}
			}`)
		}))
		defer srv.Close()

		client, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:           "chatgpt_api",
			Kind:         provenance.KindMeteredAPI,
			Enabled:      true,
			BaseURL:      srv.URL,
			APIKey:       "sk-proj-test",
			DefaultModel: "gpt-5",
			OriginClass:  provenance.OriginPaidAPIFirstParty,
			PrivacyTier:  provenance.PrivacyPaidStandard,
			HTTPClient:   srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatClient: %v", err)
		}
		_, err = agent.RunLoop(ctx, agent.LoopRequest{
			Completer:      client,
			Model:          "gpt-5",
			InitialUserMsg: " Do we retry on content_filter?",
			WorkDir:        t.TempDir(),
			MaxTurns:       5,
		})
		if !errors.Is(err, agent.ErrModelRefusal) {
			t.Fatalf("expected agent.ErrModelRefusal, got %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 0 automated retries after refusal (1 total call), got %d", calls.Load())
		}
	})
}

func TestOpenRouterFailClosedFourFlagMatrixAndKillSwitch(t *testing.T) {
	ctx := context.Background()

	t.Run("order_or_only_without_allow_fallbacks_false_rejected", func(t *testing.T) {
		err := providers.ValidateOpenRouterStructurePrefs(&providers.OpenRouterProviderPrefs{
			Order: []string{"Fireworks"},
		}, false)
		if !errors.Is(err, providers.ErrOpenRouterFallbackLockRequired) {
			t.Fatalf("expected ErrOpenRouterFallbackLockRequired when order lacks allow_fallbacks:false, got %v", err)
		}
	})

	t.Run("missing_any_of_four_training_flags_rejected", func(t *testing.T) {
		badCases := []struct {
			name  string
			prefs *providers.OpenRouterProviderPrefs
		}{
			{"nil_prefs", nil},
			{"missing_enforce_distillable_text", &providers.OpenRouterProviderPrefs{
				DataCollection: "deny", ZDR: boolPtr(true), AllowFallbacks: boolPtr(false),
			}},
			{"data_collection_allow", &providers.OpenRouterProviderPrefs{
				EnforceDistillableText: boolPtr(true), DataCollection: "allow", ZDR: boolPtr(true), AllowFallbacks: boolPtr(false),
			}},
			{"missing_zdr", &providers.OpenRouterProviderPrefs{
				EnforceDistillableText: boolPtr(true), DataCollection: "deny", AllowFallbacks: boolPtr(false),
			}},
			{"allow_fallbacks_true", &providers.OpenRouterProviderPrefs{
				EnforceDistillableText: boolPtr(true), DataCollection: "deny", ZDR: boolPtr(true), AllowFallbacks: boolPtr(true),
			}},
		}
		for _, tc := range badCases {
			err := providers.ValidateOpenRouterStructurePrefs(tc.prefs, true)
			if !errors.Is(err, providers.ErrOpenRouterTrainingFlagsInvalid) {
				t.Errorf("%s: expected ErrOpenRouterTrainingFlagsInvalid, got %v", tc.name, err)
			}
		}
	})

	t.Run("kill_switch_variant_pinning_wire_flags_and_post_flight_check", func(t *testing.T) {
		var reqCount atomic.Int32
		var lastWireBody map[string]any
		servedModel := "qwen/qwen3.8-27b-202611"
		statusCode := http.StatusOK

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqCount.Add(1)
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &lastWireBody)
			w.Header().Set("Content-Type", "application/json")
			if statusCode != http.StatusOK {
				w.WriteHeader(statusCode)
				_, _ = io.WriteString(w, `{"error":{"message":"No endpoints found matching your data policy and ZDR constraints","code":404}}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                 "gen-or-1",
				"model":              servedModel,
				"system_fingerprint": "fp_qwen38_27b_fw",
				"provider":           "Fireworks",
				"choices": []map[string]any{
					{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "clean open-weight answer"}},
				},
				"usage": map[string]any{"prompt_tokens": 25, "completion_tokens": 12},
			})
		}))
		defer srv.Close()

		validPrefs := &providers.OpenRouterProviderPrefs{
			Order:                  []string{"Fireworks"},
			EnforceDistillableText: boolPtr(true),
			DataCollection:         "deny",
			ZDR:                    boolPtr(true),
			AllowFallbacks:         boolPtr(false),
		}

		// 1. Default kill switch (AllowOpenRouterTraining unset/false) blocks pre-flight with 0 HTTP calls.
		killBlockedClient, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:                     "openrouter_train",
			Kind:                   provenance.KindMeteredAPI,
			Enabled:                true,
			BaseURL:                srv.URL,
			APIKey:                 "sk-or-v1-test",
			DefaultModel:           "qwen/qwen3.8-27b",
			OriginClass:            provenance.OriginOpenRouterOpenWeight,
			PrivacyTier:            provenance.PrivacyPaidZDR,
			OpenRouterTrainingLane: true,
			OpenRouterPrefs:        validPrefs,
			ProvenancePolicy:       provenance.Policy{},
			HTTPClient:             srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatClient killBlocked: %v", err)
		}
		if _, err := killBlockedClient.CompleteTurn(ctx, providers.TurnRequest{
			Model:    "qwen/qwen3.8-27b",
			Messages: []providers.Message{{Role: "user", Content: "test"}},
		}); !errors.Is(err, providers.ErrOpenRouterTrainingDisabled) {
			t.Fatalf("expected ErrOpenRouterTrainingDisabled when kill switch is off, got %v", err)
		}
		if reqCount.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests when kill switch is off, got %d", reqCount.Load())
		}

		// 2. Opt-in training lane active: community-licensed / unpinned models fail pre-flight with 0 HTTP calls.
		clearedClient, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:                     "openrouter_train",
			Kind:                   provenance.KindMeteredAPI,
			Enabled:                true,
			BaseURL:                srv.URL,
			APIKey:                 "sk-or-v1-test",
			DefaultModel:           "qwen/qwen3.8-27b",
			OriginClass:            provenance.OriginOpenRouterOpenWeight,
			PrivacyTier:            provenance.PrivacyPaidZDR,
			OpenRouterTrainingLane: true,
			OpenRouterPrefs:        validPrefs,
			ProvenancePolicy:       provenance.Policy{AllowOpenRouterTraining: true},
			HTTPClient:             srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewOpenAICompatClient cleared: %v", err)
		}
		for _, badModel := range []string{
			"qwen/qwen3.8-flash-next",
			"minimax/minimax-m3.1-flash",
			"muse/muse-spark-open",
			"deepseek/deepseek-chat",
			"qwen/qwen3.8-27b:free",
		} {
			if _, err := clearedClient.CompleteTurn(ctx, providers.TurnRequest{
				Model:    badModel,
				Messages: []providers.Message{{Role: "user", Content: "test"}},
			}); !errors.Is(err, providers.ErrOpenRouterModelNotLicenseCleared) {
				t.Fatalf("model %q: expected ErrOpenRouterModelNotLicenseCleared, got %v", badModel, err)
			}
		}
		if reqCount.Load() != 0 {
			t.Fatalf("expected 0 HTTP requests on pre-flight license rejections, got %d", reqCount.Load())
		}

		// 3. Valid exact-pinned model sends all 4 orthogonal provider flags (and zero deprecated enforce_zdr).
		resp, err := clearedClient.CompleteTurn(ctx, providers.TurnRequest{
			Model:    "qwen/qwen3.8-27b",
			Messages: []providers.Message{{Role: "user", Content: "test"}},
		})
		if err != nil {
			t.Fatalf("cleared pinned OpenRouter call failed: %v", err)
		}
		if !resp.OpenRouterTrainingVerified || resp.OriginClass != provenance.OriginOpenRouterOpenWeight || resp.BillingPrivacyTier != provenance.PrivacyPaidZDR {
			t.Fatalf("unexpected response provenance: %+v", resp)
		}
		provObj, ok := lastWireBody["provider"].(map[string]any)
		if !ok {
			t.Fatalf("missing provider object on OpenRouter wire payload: %#v", lastWireBody)
		}
		if provObj["enforce_distillable_text"] != true || provObj["data_collection"] != "deny" ||
			provObj["zdr"] != true || provObj["allow_fallbacks"] != false {
			t.Fatalf("OpenRouter wire provider flags incomplete: %#v", provObj)
		}
		if _, hasDeprecated := provObj["enforce_zdr"]; hasDeprecated {
			t.Fatalf("deprecated enforce_zdr must never appear on wire: %#v", provObj)
		}

		// 4. Post-flight served-model mismatch (upstream serves qwen3.8-flash-next instead) fails closed!
		servedModel = "qwen/qwen3.8-flash-next"
		if _, err := clearedClient.CompleteTurn(ctx, providers.TurnRequest{
			Model:    "qwen/qwen3.8-27b",
			Messages: []providers.Message{{Role: "user", Content: "test"}},
		}); !errors.Is(err, providers.ErrOpenRouterModelNotLicenseCleared) {
			t.Fatalf("expected post-flight ErrOpenRouterModelNotLicenseCleared on variant swap, got %v", err)
		}

		// 5. Upstream 404 (no ZDR+distillable host available) fails closed in 1 call without stripping flags.
		servedModel = "qwen/qwen3.8-27b-202611"
		statusCode = http.StatusNotFound
		before404 := reqCount.Load()
		if _, err := clearedClient.CompleteTurn(ctx, providers.TurnRequest{
			Model:    "qwen/qwen3.8-27b",
			Messages: []providers.Message{{Role: "user", Content: "test"}},
		}); err == nil {
			t.Fatal("expected fail-closed error on OpenRouter 404")
		}
		if gotDelta := reqCount.Load() - before404; gotDelta != 1 {
			t.Fatalf("expected single fail-closed request on 404 (no fallback retry), got %d requests", gotDelta)
		}
	})
}

func TestAgyTier1ABoundariesAndCircuitBreaker(t *testing.T) {
	ctx := context.Background()

	t.Run("credential_and_antigravity_dir_flags_rejected", func(t *testing.T) {
		for _, badArg := range []string{
			"--config=/home/user/.gemini/antigravity/oauth.json",
			"--token-file=~/.gemini/antigravity-cli/creds",
			"--auth-token=ya29.secret",
		} {
			err := providers.ValidateOfficialCLIBinary([]string{"agy", "-p", badArg})
			if !errors.Is(err, providers.ErrCLIDelegateInvalidBinary) {
				t.Errorf("arg %q: expected ErrCLIDelegateInvalidBinary, got %v", badArg, err)
			}
		}
	})

	t.Run("daemon_review_empty_workdir_and_403_permanent_circuit_breaker", func(t *testing.T) {
		binDir := t.TempDir()
		invocationsFile := filepath.Join(binDir, "count.txt")
		modeFile := filepath.Join(binDir, "mode.txt")
		fakeAgy := filepath.Join(binDir, "agy")

		script := `#!/bin/sh
echo "x" >> "` + invocationsFile + `"
MODE=$(cat "` + modeFile + `" 2>/dev/null || echo "ok")
if [ "$MODE" = "403" ]; then
  echo "HTTP 403 Forbidden: Terms of Service automated burst violation" >&2
  exit 1
fi
if [ "$MODE" = "429" ]; then
  echo "HTTP 429 Too Many Requests: rate limit exceeded" >&2
  exit 1
fi
printf '{"response":"Fixed workspace cleanly.","agent_model":"gemini-2.5-pro-preview-06-05","stats":{"input_tokens":40,"output_tokens":15}}\n'
`
		if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
			t.Fatalf("write fake agy: %v", err)
		}

		minInterval := 10 * time.Millisecond
		runner, err := providers.NewCLIRunner(providers.CLIRunnerConfig{
			ID:                 "google_agy",
			Kind:               provenance.KindSubscriptionCLI,
			Enabled:            true,
			Command:            []string{fakeAgy, "--mode", "accept-edits", "--output-format", "json", "-p"},
			OutputFormat:       "agy_json",
			StrictSubagentOnly: true,
			MinCallInterval:    &minInterval,
			RateLimitCooldown:  10 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewCLIRunner: %v", err)
		}

		countInvocations := func() int {
			b, err := os.ReadFile(invocationsFile)
			if err != nil {
				return 0
			}
			return strings.Count(string(b), "x")
		}

		workDir := t.TempDir()

		// 1. Daemon/mcp serve context blocked before spawning agy.
		daemonCtx := providers.WithSeatContext(ctx, providers.SeatContext{DaemonOrWebhook: true})
		if _, err := runner.DelegateTask(daemonCtx, providers.TaskBrief{TaskPrompt: "fix", WorkDir: workDir}); !errors.Is(err, providers.ErrCLIBareCompletionForbidden) {
			t.Fatalf("expected ErrCLIBareCompletionForbidden in daemon context, got %v", err)
		}

		// 2. Workspace review classifier context blocked before spawning agy.
		revCtx := providers.WithSeatContext(ctx, providers.SeatContext{TriggerSource: "workspace_review"})
		if _, err := runner.DelegateTask(revCtx, providers.TaskBrief{TaskPrompt: "VERDICT:", WorkDir: workDir}); !errors.Is(err, providers.ErrCLIBareCompletionForbidden) {
			t.Fatalf("expected ErrCLIBareCompletionForbidden in workspace_review context, got %v", err)
		}

		// 3. Bare completion without WorkDir blocked before spawning agy.
		if _, err := runner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "complete text", WorkDir: ""}); !errors.Is(err, providers.ErrCLIBareCompletionForbidden) {
			t.Fatalf("expected ErrCLIBareCompletionForbidden with empty WorkDir, got %v", err)
		}
		if countInvocations() != 0 {
			t.Fatalf("expected 0 subprocess spawns across blocked bare/daemon calls, got %d", countInvocations())
		}

		// 4. Legitimate task-executing subagent call extracts downstream agy model & origin_class.
		delRes, err := runner.DelegateTask(ctx, providers.TaskBrief{
			TaskPrompt: "Fix bug in workspace",
			WorkDir:    workDir,
		})
		if err != nil {
			t.Fatalf("valid agy subagent call failed: %v", err)
		}
		if delRes.OriginClass != provenance.OriginAgySubagent || delRes.BillingPrivacyTier != provenance.PrivacyUnpaidConsumer {
			t.Fatalf("unexpected agy provenance: %+v", delRes)
		}
		if delRes.DownstreamModel != "gemini-2.5-pro-preview-06-05" {
			t.Fatalf("DownstreamModel = %q, want gemini-2.5-pro-preview-06-05", delRes.DownstreamModel)
		}
		if countInvocations() != 1 {
			t.Fatalf("expected 1 subprocess spawn, got %d", countInvocations())
		}

		// 5. 429 trips cooldown circuit breaker without spawning a retry subprocess.
		_ = os.WriteFile(modeFile, []byte("429"), 0o600)
		time.Sleep(15 * time.Millisecond)
		if _, err := runner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "task 2", WorkDir: workDir}); !errors.Is(err, providers.ErrCLIRateLimited) {
			t.Fatalf("expected ErrCLIRateLimited on 429, got %v", err)
		}
		if countInvocations() != 2 {
			t.Fatalf("expected 2 spawns after first 429, got %d", countInvocations())
		}
		if _, err := runner.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "task 3 during cooldown", WorkDir: workDir}); !errors.Is(err, providers.ErrCLIRateLimited) {
			t.Fatalf("expected immediate ErrCLIRateLimited during cooldown, got %v", err)
		}
		if countInvocations() != 2 {
			t.Fatalf("expected 0 spawns during 429 cooldown, got %d", countInvocations())
		}

		// 6. 403 / ToS suspension trips permanent fail-stop circuit breaker (0 retries).
		zeroInterval := time.Duration(0)
		runner403, err := providers.NewCLIRunner(providers.CLIRunnerConfig{
			ID:                 "google_agy",
			Kind:               provenance.KindSubscriptionCLI,
			Enabled:            true,
			Command:            []string{fakeAgy, "-p"},
			OutputFormat:       "agy_json",
			StrictSubagentOnly: true,
			MinCallInterval:    &zeroInterval,
		})
		if err != nil {
			t.Fatalf("NewCLIRunner 403: %v", err)
		}
		_ = os.WriteFile(modeFile, []byte("403"), 0o600)
		if _, err := runner403.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "trip 403", WorkDir: workDir}); !errors.Is(err, providers.ErrCLITOSOrAuthForbidden) {
			t.Fatalf("expected ErrCLITOSOrAuthForbidden on 403, got %v", err)
		}
		afterFirst403 := countInvocations()
		_ = os.WriteFile(modeFile, []byte("ok"), 0o600)
		if _, err := runner403.DelegateTask(ctx, providers.TaskBrief{TaskPrompt: "retry after 403", WorkDir: workDir}); !errors.Is(err, providers.ErrCLITOSOrAuthForbidden) {
			t.Fatalf("expected permanent fail-stop ErrCLITOSOrAuthForbidden on subsequent call, got %v", err)
		}
		if countInvocations() != afterFirst403 {
			t.Fatalf("expected 0 subprocess spawns after permanent 403 circuit breaker tripped")
		}
	})
}
