package router_test

import (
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

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

type scriptVerifier struct {
	outcomes []verify.Result
	calls    int32
}

func (sv *scriptVerifier) Verify(_ context.Context, _ string, _ verify.Spec) (verify.Result, error) {
	idx := int(atomic.AddInt32(&sv.calls, 1)) - 1
	if idx < len(sv.outcomes) {
		return sv.outcomes[idx], nil
	}
	return verify.Result{Status: provenance.VerifyPassed}, nil
}

func setupRouterFixture(t *testing.T, localHandler http.HandlerFunc, cliScript string, now time.Time) (*router.Router, *store.SQLite, *httptest.Server) {
	t.Helper()
	ctx := context.Background()

	srv := httptest.NewServer(localHandler)
	t.Cleanup(srv.Close)

	dbPath := filepath.Join(t.TempDir(), "router_test.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cliBin := filepath.Join(t.TempDir(), "mock_agent.sh")
	if err := os.WriteFile(cliBin, []byte(cliScript), 0o755); err != nil {
		t.Fatalf("write mock_agent.sh: %v", err)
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
				BaseURL:      srv.URL + "/v1",
				DefaultModel: "qwen3.8:27b",
				EmbedModel:   "qwen3-embedding:0.6b",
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
			{
				ID:            "claude_cli",
				Kind:          provenance.KindSubscriptionCLI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ExpiresAt:     "2027-01-02T23:59:59Z",
				ColdStartToks: 1100, // Lower cold-start than cursor_agent when unexpired!
				Command:       []string{cliBin},
				StdinPrompt:   true,
				OutputFormat:  "claude_json",
			},
			{
				ID:            "openrouter",
				Kind:          provenance.KindMeteredAPI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       false,
				BaseURL:       "https://openrouter.ai/api/v1",
				MonthlyCapUSD: 0.0,
			},
		},
	}

	storeRecs := make(map[string]store.ProviderRecord)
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

	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{
		StoreRecords: storeRecs,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	cartDir := filepath.Join("..", "..", "cartridges")
	langGo, err := cartridge.Load(filepath.Join(cartDir, "lang-go"))
	if err != nil {
		t.Fatalf("cartridge.Load(lang-go): %v", err)
	}
	emb, _ := reg.DefaultEmbedder()
	if _, err := cartridge.Seed(ctx, langGo, st, emb); err != nil {
		t.Fatalf("cartridge.Seed: %v", err)
	}

	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		CartridgeDirs: []string{cartDir},
		ProjectName:   "galt-test",
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	return rt, st, srv
}

func defaultMockLocalHandler(t *testing.T, chatCalls *int32, capturedSysPrompt *string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/embeddings":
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
				data[i] = item{Index: i, Embedding: []float32{0.8, 0.2, 0.1, float32(i + 1)}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"model": "qwen3-embedding:0.6b", "data": data})
		case "/v1/chat/completions":
			atomic.AddInt32(chatCalls, 1)
			var payload struct {
				Messages []providers.Message `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if capturedSysPrompt != nil && len(payload.Messages) > 0 {
				*capturedSysPrompt = payload.Messages[0].Content
			}
			_, _ = w.Write([]byte(`{
				"id": "cmpl-local-1",
				"model": "qwen3.8:27b",
				"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "func Retry(ctx context.Context) error { return nil }"}}],
				"usage": {"prompt_tokens": 240, "completion_tokens": 35, "prompt_tokens_details": {"cached_tokens": 180}}
			}`))
		default:
			http.NotFound(w, r)
		}
	}
}

func TestDryRunHasZeroSideEffectsAndFindsHybridRecipes(t *testing.T) {
	ctx := context.Background()
	var chatCalls int32
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	cliScript := "#!/bin/sh\nexit 1\n"

	rt, st, _ := setupRouterFixture(t, defaultMockLocalHandler(t, &chatCalls, nil), cliScript, now)

	res, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag: "lang:go",
		Prompt:        "Write a context-aware HTTP retry helper with error wrapping",
		ProviderID:    router.ProviderAuto,
		DryRun:        true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(DryRun): %v", err)
	}
	if !res.DryRun || len(res.Attempts) != 0 || atomic.LoadInt32(&chatCalls) != 0 {
		t.Fatalf("expected zero LLM calls on dry-run, got calls=%d attempts=%d", chatCalls, len(res.Attempts))
	}
	execCount, err := st.CountExecutions(ctx)
	if err != nil || execCount != 0 {
		t.Fatalf("expected 0 SQLite executions written during dry-run, got %d (%v)", execCount, err)
	}
	if res.Plan.SelectedProvider.ID != "insightforge_local" || res.Plan.SelectedModel != "qwen3.8:27b" {
		t.Fatalf("unexpected dry-run provider/model: %+v", res.Plan)
	}
	if len(res.Plan.CacheHits) == 0 {
		t.Fatal("expected hybrid recipe cache hits on dry-run")
	}
}

func TestLocalHappyPathKVCachePrefixAndCleanRoomTrainable(t *testing.T) {
	ctx := context.Background()
	var chatCalls int32
	var sysPrompt1, sysPrompt2 string
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	cliScript := "#!/bin/sh\nexit 1\n"

	_, st, srv := setupRouterFixture(t, defaultMockLocalHandler(t, &chatCalls, &sysPrompt1), cliScript, now)

	// Wire a passing verifier to prove verified local Apache-2.0 runs set Trainable=true.
	sv := &scriptVerifier{outcomes: []verify.Result{{Status: provenance.VerifyPassed}}}
	cfg, _ := providers.ParseConfig([]byte(`
version: 1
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
    base_url: ` + srv.URL + `/v1
    default_model: qwen3.8:27b
    embed_model: qwen3-embedding:0.6b
`))
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{Now: now})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      sv,
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	res1, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:   "lang:go",
		Prompt:          "Wrap error chains with fmt.Errorf",
		WorkDir:         t.TempDir(),
		RunVerification: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun 1: %v", err)
	}
	savedSys1 := sysPrompt1

	// Run a completely different prompt -> system message bytes 0..N MUST be identical for KV-cache hits!
	sysPrompt2 = ""
	res2, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Run os/exec subprocess with timeout and stdin",
		WorkDir:            t.TempDir(),
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun 2: %v", err)
	}
	sysPrompt2 = sysPrompt1
	if savedSys1 == "" || savedSys1 != sysPrompt2 || strings.Contains(savedSys1, "Cached Recipe Hints") {
		t.Fatalf("KV-cache violation: system prompt was polluted with dynamic recipe hints: %q", savedSys1)
	}

	// Reject RunVerification=true when WorkDir is empty.
	if _, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:   "lang:go",
		Prompt:          "missing workdir check",
		RunVerification: true,
	}); err == nil {
		t.Fatal("expected error when RunVerification=true with empty WorkDir")
	}

	if !res1.Final.Execution.Trainable || res1.Final.Execution.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("expected clean verified local qwen3.8:27b run to be Trainable=true Apache-2.0, got %+v", res1.Final.Execution)
	}
	if !res2.Final.Execution.Trainable {
		t.Fatalf("expected second verified run Trainable=true, got %+v", res2.Final.Execution)
	}
}

func TestLocalVerificationFailureEscalatesAndLocksProprietaryProvenance(t *testing.T) {
	ctx := context.Background()
	var chatCalls int32
	// Choose timestamp AFTER Claude expiration (2027-01-02T23:59:59Z) so router must skip
	// expired claude_cli (1100 cold-start) and escalate to active cursor_agent (1500 cold-start)!
	afterClaudeExpiry := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)

	cliScript := "#!/bin/sh\ncat >/dev/null\n" +
		`printf '{"result":"fixed by cursor agent","usage":{"input_tokens":500,"cache_read_input_tokens":200,"output_tokens":90},"modelUsage":{"grok-4.7":{"inputTokens":500,"outputTokens":90}}}'` + "\n"

	_, st, srv := setupRouterFixture(t, defaultMockLocalHandler(t, &chatCalls, nil), cliScript, afterClaudeExpiry)

	cliBin := filepath.Join(t.TempDir(), "cursor_ok.sh")
	if err := os.WriteFile(cliBin, []byte(cliScript), 0o755); err != nil {
		t.Fatalf("write cursor_ok.sh: %v", err)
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
				BaseURL:      srv.URL + "/v1",
				DefaultModel: "qwen3.8:27b",
				EmbedModel:   "qwen3-embedding:0.6b",
			},
			{
				ID:            "claude_cli",
				Kind:          provenance.KindSubscriptionCLI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ExpiresAt:     "2027-01-02T23:59:59Z",
				ColdStartToks: 1100,
				Command:       []string{cliBin},
				StdinPrompt:   true,
				OutputFormat:  "claude_json",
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
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{Now: afterClaudeExpiry})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Attempt 1 (local) fails go-vet; Attempt 2 (escalated cursor_agent) passes!
	sv := &scriptVerifier{
		outcomes: []verify.Result{
			{Status: provenance.VerifyFailed, FailureExcerpt: "go-vet (exit 1): unreachable code"},
			{Status: provenance.VerifyPassed},
		},
	}

	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      sv,
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		NowFunc:       func() time.Time { return afterClaudeExpiry },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	res, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:   "lang:go",
		Prompt:          "Refactor context cancellation handler",
		WorkDir:         t.TempDir(),
		RunVerification: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun with escalation: %v", err)
	}
	if !res.Escalated || len(res.Attempts) != 2 {
		t.Fatalf("expected 2 attempts with Escalated=true, got escalated=%v len=%d", res.Escalated, len(res.Attempts))
	}
	if res.Attempts[0].ProviderID != "insightforge_local" || res.Attempts[0].Execution.Trainable {
		t.Fatalf("failed local attempt 0 must not be trainable: %+v", res.Attempts[0].Execution)
	}
	if res.Final.ProviderID != "cursor_agent" || res.Final.Model != "grok-4.7" {
		t.Fatalf("expected escalation to skip expired claude_cli and pick cursor_agent, got %+v", res.Final)
	}
	if res.Final.Execution.ParentExecutionID != res.Attempts[0].Execution.ID {
		t.Fatalf("expected ParentExecutionID=%s, got %s", res.Attempts[0].Execution.ID, res.Final.Execution.ParentExecutionID)
	}
	if res.Final.Execution.Trainable || !res.Final.Execution.ProprietaryLineage || res.Final.Execution.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("escalated proprietary CLI run violated clean-room invariant: %+v", res.Final.Execution)
	}

	// Explicitly requesting expired claude_cli must return ErrProviderIneligible.
	if _, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag: "lang:go",
		Prompt:        "test",
		ProviderID:    "claude_cli",
		DryRun:        true,
	}); !errors.Is(err, router.ErrProviderIneligible) {
		t.Fatalf("expected ErrProviderIneligible for expired claude_cli, got %v", err)
	}
}

func TestEscalationDisallowedEnforced(t *testing.T) {
	ctx := context.Background()
	var chatCalls int32
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	rt, st, srv := setupRouterFixture(t, defaultMockLocalHandler(t, &chatCalls, nil), "#!/bin/sh\nexit 0\n", now)
	_ = rt

	// Create a strict local-only Cartridge with escalation_allowed: false.
	strictCartDir := filepath.Join(t.TempDir(), "local-only")
	if err := os.MkdirAll(strictCartDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: local-only
  version: 0.1.0
  capability_tag: sec:airgap
  description: Air-gapped local-only specialist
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
`
	_ = os.WriteFile(filepath.Join(strictCartDir, "cartridge.yaml"), []byte(manifest), 0o644)
	_ = os.WriteFile(filepath.Join(strictCartDir, "system.md"), []byte("Stay local."), 0o644)

	cfg, _ := providers.ParseConfig([]byte(`
version: 1
defaults:
  primary_local: insightforge_local
providers:
  - id: insightforge_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: ` + srv.URL + `/v1
    default_model: qwen3.8:27b
  - id: cursor_agent
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    command: ["/bin/true"]
`))
	reg, _ := providers.NewRegistry(cfg, providers.RegistryOptions{Now: now})
	strictRouter, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		CartridgeDirs: []string{strictCartDir},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	if _, err := strictRouter.Plan(ctx, router.RunRequest{
		CapabilityTag: "sec:airgap",
		Prompt:        "Audit local secret config",
		Tier:          router.TierArchitect,
	}); !errors.Is(err, router.ErrEscalationDisallowed) {
		t.Fatalf("expected ErrEscalationDisallowed for --tier architect, got %v", err)
	}
}

func TestNoLocalProviderDoesNotAutoEscalateAndExplicitRoutesWork(t *testing.T) {
	ctx := context.Background()
	var chatCalls int32
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	cliScript := "#!/bin/sh\ncat >/dev/null\n" +
		`printf '{"result":"architect response","usage":{"input_tokens":200,"output_tokens":40}}'` + "\n"

	rt, st, _ := setupRouterFixture(t, defaultMockLocalHandler(t, &chatCalls, nil), cliScript, now)

	// 1. --tier architect before Claude expires picks claude_cli (1100 cold-start < cursor_agent 1500).
	archRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag: "lang:go",
		Prompt:        "Design clean-room export architecture",
		Tier:          router.TierArchitect,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(--tier architect): %v", err)
	}
	if archRes.Final.ProviderID != "claude_cli" || archRes.Final.Execution.Trainable {
		t.Fatalf("expected claude_cli non-trainable architect run, got %+v", archRes.Final)
	}

	// 2. Explicit --provider cursor_agent routes directly to cursor_agent.
	expRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag: "lang:go",
		Prompt:        "Explicit cursor run",
		ProviderID:    "cursor_agent",
	})
	if err != nil {
		t.Fatalf("RouteAndRun(--provider cursor_agent): %v", err)
	}
	if expRes.Final.ProviderID != "cursor_agent" {
		t.Fatalf("expected cursor_agent, got %s", expRes.Final.ProviderID)
	}

	// 3. Disable insightforge_local in SQLite -> default local/auto MUST fail with
	// ErrNoEligibleProvider rather than silently sending local work to proprietary CLIs!
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "insightforge_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  false,
	}); err != nil {
		t.Fatalf("disable insightforge_local: %v", err)
	}
	if _, err := rt.Plan(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Local-only intent",
		ProviderID:         router.ProviderAuto,
		SkipQueryEmbedding: true,
	}); !errors.Is(err, router.ErrNoEligibleProvider) {
		t.Fatalf("expected ErrNoEligibleProvider when no local provider is active, got %v", err)
	}
}

func TestLocalExecutionErrorRecordsAttemptAndEscalates(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	failingLocal := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"qwen3-embedding:0.6b","data":[{"index":0,"embedding":[1,0,0,0]},{"index":1,"embedding":[0,1,0,0]}]}`))
			return
		}
		http.Error(w, "upstream model crashed", http.StatusBadGateway)
	}
	cliScript := "#!/bin/sh\ncat >/dev/null\n" +
		`printf '{"result":"recovered via cli","usage":{"input_tokens":300,"output_tokens":50}}'` + "\n"

	rt, _, _ := setupRouterFixture(t, failingLocal, cliScript, now)
	res, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Recover from local 502",
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(local 502 -> escalate): %v", err)
	}
	if !res.Escalated || len(res.Attempts) != 2 {
		t.Fatalf("expected 2 recorded attempts (failed local + escalated CLI), got %d", len(res.Attempts))
	}
	if res.Attempts[0].ProviderID != "insightforge_local" || !strings.Contains(res.Attempts[0].Execution.FailureExcerpt, "502") {
		t.Fatalf("expected failed local attempt recorded with 502 excerpt, got %+v", res.Attempts[0].Execution)
	}
	if res.Final.Execution.ParentExecutionID != res.Attempts[0].Execution.ID {
		t.Fatalf("expected escalated execution ParentExecutionID=%s, got %s", res.Attempts[0].Execution.ID, res.Final.Execution.ParentExecutionID)
	}
}

func TestRouterAuditFixesConcurrencyReviewCalibrationDedupVerifyAndHistory(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// 1. ParseReviewVerdict: unmatched </think> prefix & fail-closed ReviewVerdictRevise on empty/truncated output.
	if v, _ := router.ParseReviewVerdict(""); v != router.ReviewVerdictRevise {
		t.Fatalf("ParseReviewVerdict(\"\") = %q, want REVISE", v)
	}
	if v, _ := router.ParseReviewVerdict("<think>truncated reasoning without close"); v != router.ReviewVerdictRevise {
		t.Fatalf("ParseReviewVerdict(truncated <think>) = %q, want REVISE", v)
	}
	if v, fb := router.ParseReviewVerdict("prefilled reasoning\n</think>\nVERDICT: PASS\nClean implementation."); v != router.ReviewVerdictPass || fb != "Clean implementation." {
		t.Fatalf("ParseReviewVerdict(unmatched </think>) = (%q, %q), want (PASS, Clean implementation.)", v, fb)
	}

	// 2. BuildKVCacheMessagesWithHistory: preserves multimodal Parts PlainText() & strips <think>/</think> from assistant turns.
	histMsgs := router.BuildKVCacheMessagesWithHistory("STATIC_SYS", []providers.Message{
		{
			Role: "user",
			Parts: []providers.ContentPart{
				{Type: "text", Text: "multimodal user prompt"},
				{Type: "image_url", ImageURL: &providers.ImageURLPart{URL: "data:image/png;base64,AAAA"}},
			},
		},
		{
			Role:    "assistant",
			Content: "prefilled</think>\n<think>scratchpad</think>\nclean assistant reply",
		},
	}, nil, "", "next question")
	if len(histMsgs) != 4 {
		t.Fatalf("len(histMsgs) = %d, want 4: %+v", len(histMsgs), histMsgs)
	}
	if histMsgs[1].Content != "multimodal user prompt" {
		t.Fatalf("expected multimodal PlainText preserved, got %q", histMsgs[1].Content)
	}
	if histMsgs[2].Content != "clean assistant reply" || strings.Contains(histMsgs[2].Content, "think") {
		t.Fatalf("expected assistant <think> stripped from history, got %q", histMsgs[2].Content)
	}

	// 3. Exclusive Dual-GPU ConcurrencyScheduler: default dual-GPU model (qwen3.6:35b)
	//    blocks subsequent single-GPU workers until released, AND waits for active single-GPU slots to hit 0.
	var chatTurn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/embeddings" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"index": 0, "embedding": []float32{0.5, 0.5, 0.5, 0.5}}}})
			return
		}
		var req struct {
			Messages []providers.Message `json:"messages"`
			Tools    []providers.ToolDef `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Tools) > 0 {
			n := chatTurn.Add(1)
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id": "c1", "type": "function",
								"function": map[string]any{"name": "write_file", "arguments": `{"path":"ok.go","content":"package p\n"}`},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 500, "completion_tokens": 30},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model":   "qwen3.8:27b",
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "done loop"}}},
				"usage":   map[string]any{"prompt_tokens": 800, "completion_tokens": 20},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "qwen3.5:9b",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "VERDICT: PASS\nAll checks clean."}}},
			"usage":   map[string]any{"prompt_tokens": 200, "completion_tokens": 15},
		})
	}))
	defer srv.Close()

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "audit_router.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "ollama_local", EmbedProvider: "ollama_local", EmbedModel: "qwen3-embedding:0.6b", EmbedDim: 4},
		Providers: []providers.ProviderSpec{
			{
				ID:           "ollama_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      srv.URL + "/v1",
				DefaultModel: "qwen3.5:9b",
				EmbedModel:   "qwen3-embedding:0.6b",
			},
			{
				ID:            "cursor_cloud_api",
				Kind:          provenance.KindMeteredAPI,
				APIFormat:     providers.APIFormatCursorCloudAgents,
				Role:          providers.RoleArchitect,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				BaseURL:       srv.URL,
				APIKeyEnv:     "TEST_CURSOR_CLOUD_KEY",
				MonthlyCapUSD: 5.00,
			},
		},
	}
	recs := make(map[string]store.ProviderRecord)
	for _, p := range cfg.Providers {
		rec, _ := p.ToStoreRecord()
		_ = st.UpsertProvider(ctx, rec)
		recs[p.ID] = rec
	}
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{
		StoreRecords: recs,
		DotEnv:       map[string]string{"TEST_CURSOR_CLOUD_KEY": "cur_test"},
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.Default()
	pol.Concurrency.LocalSingleGPU = 2
	pol.Concurrency.LocalDualGPU = 1

	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Policy:        pol,
		Verifier:      &scriptVerifier{outcomes: nil},
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	localProv := recs["ollama_local"]
	// Dual-GPU default model ("qwen3.6:35b") acquired first must block single-GPU ("qwen3.5:9b")!
	relDual, limDual, err := rt.AcquireSlot(ctx, localProv, "qwen3.6:35b")
	if err != nil || limDual != 1 {
		t.Fatalf("AcquireSlot(qwen3.6:35b): lim=%d err=%v", limDual, err)
	}
	singleAcquired := atomic.Bool{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		relSingle, _, sErr := rt.AcquireSlot(ctx, localProv, "qwen3.5:9b")
		if sErr == nil {
			singleAcquired.Store(true)
			relSingle()
		}
	}()
	time.Sleep(25 * time.Millisecond)
	if singleAcquired.Load() {
		t.Fatal("single-GPU worker acquired slot while exclusive Dual-GPU slot was active!")
	}
	relDual()
	wg.Wait()
	if !singleAcquired.Load() {
		t.Fatal("expected single-GPU worker to acquire slot after Dual-GPU slot released")
	}

	// 4. Single-turn CompleteTurn calibrates full serialized messages bytes/tokens,
	//    while multi-turn UseAgentLoop reuses mid-loop verification (1 verify call, not 2!)
	//    and does not poison calibration.
	countingVerifier := &scriptVerifier{}
	rtLoop, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Policy:        pol,
		Verifier:      countingVerifier,
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = rtLoop.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "short prompt",
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("single-turn RouteAndRun: %v", err)
	}
	calSingle, foundCal, err := st.GetTokenCalibration(ctx, "ollama_local", "qwen3.5:9b")
	if err != nil || !foundCal || calSingle.EWMABytesPerToken <= 1.5 {
		t.Fatalf("expected realistic full-message calibration > 1.5 B/tok (not short prompt / tokens), got found=%v cal=%+v err=%v", foundCal, calSingle, err)
	}

	loopWD := t.TempDir()
	_, err = rtLoop.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "write ok.go",
		Model:              "qwen3.8:27b",
		WorkDir:            loopWD,
		UseAgentLoop:       true,
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("agent-loop RouteAndRun: %v", err)
	}
	if gotCalls := atomic.LoadInt32(&countingVerifier.calls); gotCalls != 1 {
		t.Fatalf("expected mid-loop VerifyBeforeStop result reused without running verification twice, got %d Verify calls", gotCalls)
	}
	if _, foundLoopCal, _ := st.GetTokenCalibration(ctx, "ollama_local", "qwen3.8:27b"); foundLoopCal {
		t.Fatal("multi-turn agent loop must not write cumulative PromptTokens into model_token_calibration")
	}

	// 5. ShadowOverlay rejects cursor_cloud_agents clearly (--mode apply required).
	_, err = rtLoop.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "remote cloud edit",
		ProviderID:         "cursor_cloud_api",
		WorkDir:            loopWD,
		ShadowOverlay:      &agent.ShadowOverlay{},
		SkipQueryEmbedding: true,
	})
	if err == nil || !strings.Contains(err.Error(), "--mode apply") {
		t.Fatalf("expected cursor_cloud_api shadow mode error mentioning --mode apply, got: %v", err)
	}

	// 6. ReviewWorkspace filters sensitive files (.env, id_rsa, .galt/*) and scrubs secrets from brief!
	revWD := t.TempDir()
	_ = os.MkdirAll(filepath.Join(revWD, ".galt"), 0o755)
	_ = os.WriteFile(filepath.Join(revWD, ".env"), []byte("OPENROUTER_API_KEY=sk-or-v1-supersecret1234567890abcdef\n"), 0o600)
	_ = os.WriteFile(filepath.Join(revWD, ".galt", "policy.yaml"), []byte("INTERNAL_GALT_POLICY_MARKER\n"), 0o600)
	_ = os.WriteFile(filepath.Join(revWD, "app.go"), []byte("package app\nconst tok = \"sk-proj-1234567890abcdefghijklmnop\"\n"), 0o644)

	briefDir := t.TempDir()
	revRes, err := rtLoop.ReviewWorkspace(ctx, router.ReviewRequest{
		CapabilityTag: "lang:go",
		TaskPrompt:    "Audit app.go",
		WorkDir:       revWD,
		ModifiedFiles: []string{".env", ".galt/policy.yaml", "app.go"},
		WorkerOutput:  "Used key sk-ant-api03-1234567890abcdefghijklmnop",
		VerifyExcerpt: "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
		ReviewMode:    router.ReviewModeLocal,
		BriefDir:      briefDir,
	})
	if err != nil {
		t.Fatalf("ReviewWorkspace: %v", err)
	}
	if revRes.Verdict != router.ReviewVerdictPass || revRes.BriefPath == "" {
		t.Fatalf("unexpected ReviewResult: %+v", revRes)
	}
	savedBriefBytes, err := os.ReadFile(revRes.BriefPath)
	if err != nil {
		t.Fatal(err)
	}
	savedBrief := string(savedBriefBytes)
	for _, forbidden := range []string{
		"sk-or-v1-supersecret",
		"INTERNAL_GALT_POLICY_MARKER",
		"sk-proj-1234567890",
		"sk-ant-api03-1234567890",
		"### `.env`",
	} {
		if strings.Contains(savedBrief, forbidden) {
			t.Fatalf("Review Brief leaked sensitive path or secret %q:\n%s", forbidden, savedBrief)
		}
	}
	if math.IsNaN(0) {
		t.Fatal("unreachable")
	}

	// 7. RunRequest.RecipeQuery preserves canonical user prompt across synthetic REVISE/ESCALATE wrappers.
	wrappedPrompt := router.FormatWorkerRevisionPrompt("Deploy HA kubeadm cluster with HAProxy", router.ReviewResult{
		Verdict:  router.ReviewVerdictRevise,
		Feedback: "Fix Jinja2 template syntax in haproxy.cfg.j2",
	})
	revCaptureRes, err := rtLoop.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             wrappedPrompt,
		RecipeQuery:        "Deploy HA kubeadm cluster with HAProxy",
		Model:              "qwen3.8:27b",
		WorkDir:            loopWD,
		RunVerification:    true,
		CaptureRecipe:      true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun with RecipeQuery: %v", err)
	}
	if !strings.Contains(revCaptureRes.Final.CapturedRecipeSlug, "deploy-ha-kubeadm-cluster-with-haproxy") {
		t.Fatalf("CapturedRecipeSlug = %q, want canonical RecipeQuery slug instead of synthetic reviewer wrapper", revCaptureRes.Final.CapturedRecipeSlug)
	}
}
