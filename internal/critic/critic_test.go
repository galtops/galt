package critic_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/critic"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

type capturedTeacherTurn struct {
	Model          string
	RawHeader      string
	AutoLeaseHdr   string
	ResponseFormat string
	Messages       []providers.Message
}

type criticTestHarness struct {
	critic      *critic.Critic
	store       *store.SQLite
	cartDir     string
	server      *httptest.Server
	mu          sync.Mutex
	chatReplyFn func(req capturedTeacherTurn) string
	turns       []capturedTeacherTurn
	embedCalls  int
}

// writeGoTestCartridge creates an isolated lang:go Cartridge fixture using
// `gofmt -l .`, `go vet ./...`, and `go test ./...` (intentionally omitting
// `-race` on the inner child `go test` command so verification runs identically
// whether the outer test suite runs under CGO_ENABLED=0 or CGO_ENABLED=1 -race).
func writeGoTestCartridge(t *testing.T) string {
	t.Helper()
	parentDir := filepath.Join(t.TempDir(), "cartridges")
	goDir := filepath.Join(parentDir, "lang-go")
	if err := os.MkdirAll(goDir, 0o755); err != nil {
		t.Fatalf("mkdir cartridge dir: %v", err)
	}

	manifestYAML := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  capability_tag: lang:go
  description: Idiomatic Go specialist for Critic unit tests.
  license: Apache-2.0
  authors:
    - name: test
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  preferred_local_models:
    - qwen3.5:9b
    - qwen3.6:35b
  escalation_allowed: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
  max_recipe_hints: 3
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
      cmd: ["go", "test", "./..."]
      required: true
`
	if err := os.WriteFile(filepath.Join(goDir, "cartridge.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatalf("write cartridge.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(goDir, "system.md"), []byte("You are a Go specialist. Always check errors and guard nil/zero inputs.\n"), 0o644); err != nil {
		t.Fatalf("write system.md: %v", err)
	}
	return parentDir
}

func setupCriticHarness(t *testing.T, now time.Time) *criticTestHarness {
	t.Helper()
	ctx := context.Background()
	h := &criticTestHarness{}

	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/embeddings":
			h.mu.Lock()
			h.embedCalls++
			h.mu.Unlock()

			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			type embItem struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			data := make([]embItem, len(req.Input))
			for i := range req.Input {
				data[i] = embItem{
					Index:     i,
					Embedding: []float32{0.75, 0.25, 0.5, 0.1},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  data,
			})

		case "/v1/chat/completions":
			var body struct {
				Model          string              `json:"model"`
				Messages       []providers.Message `json:"messages"`
				ResponseFormat struct {
					Type string `json:"type"`
				} `json:"response_format"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			turn := capturedTeacherTurn{
				Model:          body.Model,
				RawHeader:      r.Header.Get("X-InsightForge-Raw"),
				AutoLeaseHdr:   r.Header.Get("X-InsightForge-Auto-Lease"),
				ResponseFormat: body.ResponseFormat.Type,
				Messages:       body.Messages,
			}

			h.mu.Lock()
			h.turns = append(h.turns, turn)
			replyFn := h.chatReplyFn
			h.mu.Unlock()

			replyContent := "{}"
			if replyFn != nil {
				replyContent = replyFn(turn)
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-critic-1",
				"model": body.Model,
				"choices": []map[string]any{
					{
						"index":         0,
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": replyContent,
						},
					},
				},
				"usage": map[string]any{
					"prompt_tokens":     420,
					"completion_tokens": 210,
					"prompt_tokens_details": map[string]any{
						"cached_tokens": 180,
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(h.server.Close)

	dbPath := filepath.Join(t.TempDir(), "critic_test.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h.store = st

	cliBin := filepath.Join(t.TempDir(), "mock_cursor.sh")
	if err := os.WriteFile(cliBin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write mock_cursor.sh: %v", err)
	}

	fileCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal:  "insightforge_local",
			EmbedProvider: "insightforge_local",
			EmbedModel:    "qwen3-embedding:0.6b",
			EmbedDim:      4,
		},
		Providers: []providers.ProviderSpec{
			{
				ID:            "insightforge_local",
				Kind:          provenance.KindLocal,
				TOSClass:      provenance.TOSOpenPermissive,
				Enabled:       true,
				BaseURL:       h.server.URL + "/v1",
				DefaultModel:  "qwen3.5:9b",
				DualGPUModels: []string{"qwen3.6:35b", "qwen3.8:27b-q5"},
				EmbedModel:    "qwen3-embedding:0.6b",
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

	storeRecs := make(map[string]store.ProviderRecord, len(fileCfg.Providers))
	for _, spec := range fileCfg.Providers {
		rec, err := spec.ToStoreRecord()
		if err != nil {
			t.Fatalf("ToStoreRecord(%s): %v", spec.ID, err)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			t.Fatalf("UpsertProvider(%s): %v", spec.ID, err)
		}
		storeRecs[rec.ID] = rec
	}

	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		StoreRecords: storeRecs,
		Now:          now,
		NowFunc:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("providers.NewRegistry: %v", err)
	}

	h.cartDir = writeGoTestCartridge(t)
	cr, err := critic.New(critic.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      verify.NewDefaultRunner(),
		CartridgeDirs: []string{h.cartDir},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("critic.New: %v", err)
	}
	h.critic = cr
	return h
}

func validPassingGoCandidateJSON(t *testing.T) string {
	t.Helper()
	// Tabs and canonical Go formatting ensure `gofmt -l .` (fail_on_output: true),
	// `go vet ./...`, and `go test ./...` all succeed with exit code 0.
	goMod := "module example.com/safediv\n\ngo 1.24\n"
	fixGo := "package safediv\n\nimport \"errors\"\n\nvar ErrDivideByZero = errors.New(\"divide by zero\")\n\nfunc Divide(a, b int) (int, error) {\n\tif b == 0 {\n\t\treturn 0, ErrDivideByZero\n\t}\n\treturn a / b, nil\n}\n"
	fixTestGo := "package safediv\n\nimport (\n\t\"errors\"\n\t\"testing\"\n)\n\nfunc TestDivide(t *testing.T) {\n\tq, err := Divide(12, 3)\n\tif err != nil || q != 4 {\n\t\tt.Fatalf(\"Divide(12, 3) = (%d, %v), want (4, nil)\", q, err)\n\t}\n\tif _, err := Divide(5, 0); !errors.Is(err, ErrDivideByZero) {\n\t\tt.Fatalf(\"Divide(5, 0) err = %v, want ErrDivideByZero\", err)\n\t}\n}\n"

	payload := critic.Candidate{
		Title:           "Safe integer division with explicit zero-divisor error",
		Intent:          "Prevent integer divide-by-zero panics by returning an explicit sentinel error when divisor is zero.",
		SolutionPattern: "Guard `b == 0` before `/` and return `(0, ErrDivideByZero)`:\n```go\nif b == 0 {\n\treturn 0, ErrDivideByZero\n}\nreturn a / b, nil\n```",
		ReproFiles: map[string]string{
			"go.mod":      goMod,
			"fix.go":      fixGo,
			"fix_test.go": fixTestGo,
		},
		Notes: "v1 divided directly without checking b == 0, causing runtime panics on zero input.",
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal candidate payload: %v", err)
	}
	return string(raw)
}

func TestCleanRoomPromotionV1ToV2(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 19, 30, 0, 0, time.UTC)
	h := setupCriticHarness(t, now)

	// 1. Seed a clean-room Apache-2.0 v1 Go recipe.
	v1ID, err := h.store.UpsertRecipe(ctx, store.Recipe{
		Title:           "Integer division helper",
		Intent:          "Divide two integers in Go",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "func Divide(a, b int) int { return a / b }",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.5:9b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, []float32{0.8, 0.2, 0.1, 0.1})
	if err != nil {
		t.Fatalf("UpsertRecipe(v1): %v", err)
	}

	// 2. Record two clean-room local verification failures -> auto-flags v1 into review_queue!
	for i, failMsg := range []string{
		"go-test (exit 2): panic: runtime error: integer divide by zero",
		"go-test (exit 2): Divide(5, 0) panicked during zero-divisor test",
	} {
		_, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
			ProjectName:    "galt-test",
			TaskTier:       "local",
			CapabilityTag:  "lang:go",
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			RecipeIDs:      []string{v1ID},
			PromptTokens:   200,
			OutputTokens:   60,
			VerifyStatus:   provenance.VerifyFailed,
			SourceLicense:  provenance.LicenseApache2,
			Trainable:      true,
			PromptText:     "Implement safe integer division handling zero divisors",
			FailureExcerpt: failMsg,
			CreatedAt:      now.Add(time.Duration(i+1) * time.Minute),
		})
		if err != nil {
			t.Fatalf("RecordExecution failure %d: %v", i+1, err)
		}
	}

	// 3. Verify Critic.Status surfaces the pending brittle recipe before refinement.
	stBefore, err := h.critic.Status(ctx)
	if err != nil {
		t.Fatalf("Status(before): %v", err)
	}
	if stBefore.PendingCount != 1 || stBefore.ResolvedCount != 0 || len(stBefore.PendingItems) != 1 {
		t.Fatalf("unexpected Status(before): %+v", stBefore)
	}
	pendingItem := stBefore.PendingItems[0]
	if pendingItem.CapabilityTag != "lang:go" || pendingItem.Version != 1 || pendingItem.FailCount != 2 {
		t.Fatalf("unexpected enriched pending item: %+v", pendingItem)
	}
	if pendingItem.ProprietaryLineage || pendingItem.TaintedByFailures || !pendingItem.Trainable {
		t.Fatalf("expected clean-room pending item before Critic run, got %+v", pendingItem)
	}

	// 4. Configure mock local teacher (`qwen3.6:35b` selected automatically via DualGPUModels)
	// emitting valid Go repro_files (`go.mod`, `fix.go`, `fix_test.go`).
	h.chatReplyFn = func(_ capturedTeacherTurn) string {
		return validPassingGoCandidateJSON(t)
	}

	report, err := h.critic.Run(ctx, critic.RunOptions{})
	if err != nil {
		t.Fatalf("Critic.Run: %v", err)
	}

	if report.PendingTotal != 1 || report.Processed != 1 || report.Promoted != 1 || report.RejectedVerify != 0 || report.Errors != 0 {
		t.Fatalf("unexpected RunReport counts: %+v", report)
	}
	if report.TeacherProvider != "insightforge_local" || report.TeacherModel != "qwen3.6:35b" {
		t.Fatalf("expected DualGPUModels default qwen3.6:35b on insightforge_local, got provider=%q model=%q",
			report.TeacherProvider, report.TeacherModel)
	}

	// Verify white-box InsightForge headers and structured output request sent to TurnCompleter.
	h.mu.Lock()
	turns := append([]capturedTeacherTurn(nil), h.turns...)
	h.mu.Unlock()
	if len(turns) != 1 {
		t.Fatalf("expected 1 teacher turn, got %d", len(turns))
	}
	if turns[0].Model != "qwen3.6:35b" || turns[0].RawHeader != "true" || turns[0].AutoLeaseHdr != "true" || turns[0].ResponseFormat != "json_object" {
		t.Fatalf("unexpected teacher wire headers/options: %+v", turns[0])
	}
	if len(turns[0].Messages) != 2 || !strings.Contains(turns[0].Messages[1].Content, "integer divide by zero") {
		t.Fatalf("expected failure trace injected into user prompt, got messages=%+v", turns[0].Messages)
	}

	// 5. Verify v1 -> v2 atomic superseding, clean-room preservation, and review_queue resolution.
	itemRes := report.Items[0]
	if itemRes.Outcome != store.CriticOutcomePromoted || itemRes.NewRecipe == nil {
		t.Fatalf("expected CriticOutcomePromoted with NewRecipe, got %+v", itemRes)
	}
	if itemRes.VerifyResult.Status != provenance.VerifyPassed || len(itemRes.VerifyResult.Steps) != 3 {
		t.Fatalf("expected all 3 ExecRunner steps (gofmt, go-vet, go-test) to pass, got %+v", itemRes.VerifyResult)
	}

	v1After, err := h.store.GetRecipe(ctx, v1ID)
	if err != nil {
		t.Fatalf("GetRecipe(v1): %v", err)
	}
	v2, err := h.store.GetRecipe(ctx, itemRes.NewRecipe.ID)
	if err != nil {
		t.Fatalf("GetRecipe(v2): %v", err)
	}

	if v1After.Status != store.RecipeStatusSuperseded || v1After.SupersededBy != v2.ID {
		t.Fatalf("expected v1 superseded by %q, got status=%q superseded_by=%q", v2.ID, v1After.Status, v1After.SupersededBy)
	}
	if v2.Version != 2 || v2.Status != store.RecipeStatusActive || !v2.VerifiedPass {
		t.Fatalf("expected active verified v2 recipe, got %+v", v2)
	}
	if !v2.Trainable || v2.ProprietaryLineage || v2.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("expected clean-room Apache-2.0 Trainable=true on v2, got trainable=%v lineage=%v license=%q",
			v2.Trainable, v2.ProprietaryLineage, v2.SourceLicense)
	}

	stAfter, err := h.critic.Status(ctx)
	if err != nil {
		t.Fatalf("Status(after): %v", err)
	}
	if stAfter.PendingCount != 0 || stAfter.ResolvedCount != 1 {
		t.Fatalf("expected review_queue resolved (pending=0, resolved=1), got %+v", stAfter)
	}

	// Verify hybrid FTS5 + sqlite-vec search returns active v2 and hides superseded v1.
	hits, err := h.store.SearchRecipes(ctx, store.SearchQuery{
		Text:          "safe integer division zero divisor",
		Embedding:     []float32{0.75, 0.25, 0.5, 0.1},
		CapabilityTag: "lang:go",
		Limit:         5,
	})
	if err != nil {
		t.Fatalf("SearchRecipes: %v", err)
	}
	if len(hits) != 1 || hits[0].Recipe.ID != v2.ID {
		t.Fatalf("expected hybrid search to return only active v2 (%s), got %+v", v2.ID, hits)
	}
}

func TestHardAntiLaunderingInvariantTaintedFailureTrace(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	h := setupCriticHarness(t, now)

	// 1. Seed an originally clean-room Apache-2.0 recipe (ProprietaryLineage=false, Trainable=true).
	v1ID, err := h.store.UpsertRecipe(ctx, store.Recipe{
		Title:           "Clean-room division v1",
		Intent:          "Divide two ints safely",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "func Divide(a, b int) int { return a / b }",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.6:35b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, []float32{0.6, 0.4, 0.2, 0.1})
	if err != nil {
		t.Fatalf("UpsertRecipe(v1): %v", err)
	}

	v1Before, err := h.store.GetRecipe(ctx, v1ID)
	if err != nil {
		t.Fatalf("GetRecipe(v1Before): %v", err)
	}
	if v1Before.ProprietaryLineage || !v1Before.Trainable || v1Before.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("precondition failed: v1 must start clean-room Apache-2.0 trainable, got %+v", v1Before)
	}

	// 2. First failure is local clean-room; SECOND failure comes from proprietary
	// `cursor_agent` (TOSProprietary -> ProprietaryLineage=true), flagging v1!
	if _, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:    "galt-test",
		TaskTier:       "local",
		CapabilityTag:  "lang:go",
		ProviderID:     "insightforge_local",
		ModelName:      "qwen3.5:9b",
		RecipeIDs:      []string{v1ID},
		VerifyStatus:   provenance.VerifyFailed,
		SourceLicense:  provenance.LicenseApache2,
		PromptText:     "Divide numbers cleanly",
		FailureExcerpt: "go-test: panic on zero divisor",
		CreatedAt:      now.Add(1 * time.Minute),
	}); err != nil {
		t.Fatalf("RecordExecution(local fail): %v", err)
	}

	taintedExec, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:    "galt-test",
		TaskTier:       "escalated",
		CapabilityTag:  "lang:go",
		ProviderID:     "cursor_agent",
		ModelName:      "claude-4.5-sonnet",
		RecipeIDs:      []string{v1ID},
		VerifyStatus:   provenance.VerifyFailed,
		SourceLicense:  provenance.LicenseApache2,
		PromptText:     "Divide numbers cleanly after escalation",
		FailureExcerpt: "proprietary trace: unhandled Divide(x, 0) edge case",
		CreatedAt:      now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("RecordExecution(proprietary fail): %v", err)
	}
	if !taintedExec.ProprietaryLineage {
		t.Fatalf("expected cursor_agent execution to carry ProprietaryLineage=true")
	}

	// Status must warn that pending clean-room v1 has proprietary failure taint.
	stPending, err := h.critic.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(stPending.PendingItems) != 1 || !stPending.PendingItems[0].TaintedByFailures {
		t.Fatalf("expected Status to surface TaintedByFailures=true, got %+v", stPending.PendingItems)
	}

	// 3. Apache-2.0 local teacher `qwen3.6:35b` refines v1 and passes verification
	// (even wrapped in ```json fences with embedded ```go fences in solution_pattern).
	h.chatReplyFn = func(_ capturedTeacherTurn) string {
		return "```json\n" + validPassingGoCandidateJSON(t) + "\n```"
	}

	report, err := h.critic.Run(ctx, critic.RunOptions{})
	if err != nil {
		t.Fatalf("Critic.Run: %v", err)
	}
	if report.Promoted != 1 || len(report.Items) != 1 || report.Items[0].NewRecipe == nil {
		t.Fatalf("expected v2 promotion into private local cache, got %+v", report)
	}

	// 4. HARD ADR-001 ANTI-LAUNDERING ASSERTIONS:
	// Even though v1 was Apache-2.0 AND teacher qwen3.6:35b is Apache-2.0, the
	// proprietary failure trace injected into the Critic prompt MUST permanently
	// lock v2 to ProprietaryLineage=true, SourceLicense="Proprietary-NoTrain", Trainable=false!
	v2 := report.Items[0].NewRecipe
	if v2.Version != 2 || v2.Status != store.RecipeStatusActive {
		t.Fatalf("expected active v2 in local cache, got %+v", v2)
	}
	if !v2.ProprietaryLineage {
		t.Fatalf("ANTI-LAUNDERING VIOLATION: expected NewRecipe.ProprietaryLineage=true, got false")
	}
	if v2.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("ANTI-LAUNDERING VIOLATION: expected SourceLicense=%q, got %q",
			provenance.LicenseProprietaryNoTrain, v2.SourceLicense)
	}
	if v2.Trainable {
		t.Fatalf("ANTI-LAUNDERING VIOLATION: expected NewRecipe.Trainable=false, got true")
	}

	criticRun := report.Items[0].CriticRun
	if !criticRun.ProprietaryLineage || criticRun.Trainable {
		t.Fatalf("expected critic_runs audit row to enforce ProprietaryLineage=true Trainable=false, got %+v", criticRun)
	}

	exportable, err := h.store.ListCleanRoomTrainingRecipes(ctx, "lang:go", 10)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingRecipes: %v", err)
	}
	if len(exportable) != 0 {
		t.Fatalf("ANTI-LAUNDERING VIOLATION: tainted v2 appeared in clean-room training export query: %+v", exportable)
	}
}

func TestVerificationRejectionLeavesRecipeFlaggedAndQueuePending(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 20, 30, 0, 0, time.UTC)
	h := setupCriticHarness(t, now)

	v1ID, err := h.store.UpsertRecipe(ctx, store.Recipe{
		Title:           "Broken concurrency helper",
		Intent:          "Collect worker results",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "func Collect() int { return 0 }",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.5:9b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, nil)
	if err != nil {
		t.Fatalf("UpsertRecipe(v1): %v", err)
	}

	for i := 0; i < 2; i++ {
		if _, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
			ProjectName:    "galt-test",
			TaskTier:       "local",
			CapabilityTag:  "lang:go",
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			RecipeIDs:      []string{v1ID},
			VerifyStatus:   provenance.VerifyFailed,
			SourceLicense:  provenance.LicenseApache2,
			PromptText:     "Fix Collect()",
			FailureExcerpt: "Collect() returned 0 instead of 42",
			CreatedAt:      now.Add(time.Duration(i+1) * time.Minute),
		}); err != nil {
			t.Fatalf("RecordExecution %d: %v", i+1, err)
		}
	}

	// Teacher emits Go code with a failing unit test (and broken expectation).
	h.chatReplyFn = func(_ capturedTeacherTurn) string {
		badCandidate := critic.Candidate{
			Title:           "Still broken Collect helper",
			Intent:          "Collect worker results",
			SolutionPattern: "func Collect() int { return 13 }",
			ReproFiles: map[string]string{
				"go.mod":      "module example.com/badfix\n\ngo 1.24\n",
				"bad.go":      "package badfix\n\nfunc Collect() int {\n\treturn 13\n}\n",
				"bad_test.go": "package badfix\n\nimport \"testing\"\n\nfunc TestCollect(t *testing.T) {\n\tif got := Collect(); got != 42 {\n\t\tt.Fatalf(\"got %d, want 42\", got)\n\t}\n}\n",
			},
			Notes: "attempted fix that fails unit test",
		}
		b, _ := json.Marshal(badCandidate)
		return string(b)
	}

	report, err := h.critic.Run(ctx, critic.RunOptions{SkipEmbedding: true})
	if err != nil {
		t.Fatalf("Critic.Run: %v", err)
	}
	if report.Promoted != 0 || report.RejectedVerify != 1 || report.Errors != 0 || len(report.Items) != 1 {
		t.Fatalf("expected 1 rejected_verify item and 0 promotions, got %+v", report)
	}

	item := report.Items[0]
	if item.Outcome != store.CriticOutcomeRejectedVerify || item.NewRecipe != nil {
		t.Fatalf("expected CriticOutcomeRejectedVerify with nil NewRecipe, got %+v", item)
	}
	if item.VerifyResult.Status != provenance.VerifyFailed || !strings.Contains(item.CriticRun.Notes, "want 42") {
		t.Fatalf("expected VerifyFailed with failing test excerpt in critic_runs notes, got verify=%+v run=%+v",
			item.VerifyResult, item.CriticRun)
	}

	// Old recipe MUST stay flagged (never superseded by broken code) and review_queue MUST stay pending!
	v1After, err := h.store.GetRecipe(ctx, v1ID)
	if err != nil {
		t.Fatalf("GetRecipe(v1After): %v", err)
	}
	if v1After.Status != store.RecipeStatusFlagged || v1After.SupersededBy != "" {
		t.Fatalf("expected v1 to remain flagged and unsuperseded, got status=%q superseded_by=%q",
			v1After.Status, v1After.SupersededBy)
	}

	stAfter, err := h.critic.Status(ctx)
	if err != nil {
		t.Fatalf("Status(after rejection): %v", err)
	}
	if stAfter.PendingCount != 1 || stAfter.ResolvedCount != 0 {
		t.Fatalf("expected review_queue item to remain pending after verification rejection, got %+v", stAfter)
	}
}

func TestTeacherGuardrailsAndCandidatePathSecurity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 21, 0, 0, 0, time.UTC)
	h := setupCriticHarness(t, now)

	// 1. Explicitly requesting a proprietary subscription_cli provider MUST be rejected.
	if _, err := h.critic.Run(ctx, critic.RunOptions{ProviderID: "cursor_agent"}); !errors.Is(err, critic.ErrInvalidTeacherProvider) {
		t.Fatalf("expected ErrInvalidTeacherProvider for subscription_cli cursor_agent, got %v", err)
	}

	// 2. Invalid sandbox override MUST fail closed.
	if _, err := h.critic.Run(ctx, critic.RunOptions{SandboxOverride: "chroot-magic"}); !errors.Is(err, critic.ErrInvalidSandboxOverride) {
		t.Fatalf("expected ErrInvalidSandboxOverride, got %v", err)
	}

	// 3. Disable insightforge_local while leaving cursor_agent enabled:
	// Critic MUST return ErrNoLocalTeacher and NEVER fall back to cursor_agent!
	if err := h.store.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "insightforge_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  false,
	}); err != nil {
		t.Fatalf("disable local provider: %v", err)
	}
	if _, err := h.critic.Run(ctx, critic.RunOptions{}); !errors.Is(err, critic.ErrNoLocalTeacher) {
		t.Fatalf("expected ErrNoLocalTeacher when all local backends are disabled, got %v", err)
	}

	// 4. ParseCandidateJSON path traversal, NUL, absolute, and embedded code-fence checks.
	goodFenced := "Reasoning:\n```json\n" + `{
		"title": "Fenced test",
		"intent": "Preserve inner code fences",
		"solution_pattern": "Example:\n` + "```go\\nfunc Ok() {}\\n```" + `",
		"repro_files": {"sub/ok_test.go": "package sub\n"},
		"notes": "clean"
	}` + "\n```"
	parsed, err := critic.ParseCandidateJSON(goodFenced)
	if err != nil {
		t.Fatalf("ParseCandidateJSON failed on outer fence + inner go fence: %v", err)
	}
	if !strings.Contains(parsed.SolutionPattern, "```go") {
		t.Fatalf("expected inner ```go fence preserved, got %q", parsed.SolutionPattern)
	}

	badPayloads := []struct {
		name string
		raw  string
	}{
		{
			name: "empty solution_pattern",
			raw:  `{"solution_pattern":"   ","repro_files":{"a.go":"package a"}}`,
		},
		{
			name: "empty repro_files",
			raw:  `{"solution_pattern":"ok","repro_files":{}}`,
		},
		{
			name: "absolute path",
			raw:  `{"solution_pattern":"ok","repro_files":{"/etc/passwd":"bad"}}`,
		},
		{
			name: "parent traversal prefix",
			raw:  `{"solution_pattern":"ok","repro_files":{"../escape.go":"package bad"}}`,
		},
		{
			name: "intermediate parent traversal",
			raw:  `{"solution_pattern":"ok","repro_files":{"sub/../../escape.go":"package bad"}}`,
		},
		{
			name: "sneaky normalized parent segment",
			raw:  `{"solution_pattern":"ok","repro_files":{"sub/../sneaky.go":"package bad"}}`,
		},
		{
			name: "nul byte in path",
			raw:  "{\"solution_pattern\":\"ok\",\"repro_files\":{\"bad\\u0000.go\":\"package bad\"}}",
		},
		{
			name: "backslash path",
			raw:  `{"solution_pattern":"ok","repro_files":{"..\\escape.go":"package bad"}}`,
		},
		{
			name: "git directory injection",
			raw:  `{"solution_pattern":"ok","repro_files":{".git/hooks/pre-commit":"#!/bin/sh"}}`,
		},
		{
			name: "file and directory prefix collision",
			raw:  `{"solution_pattern":"ok","repro_files":{"pkg":"file","pkg/a.go":"package pkg"}}`,
		},
	}

	for _, tc := range badPayloads {
		if _, err := critic.ParseCandidateJSON(tc.raw); !errors.Is(err, critic.ErrInvalidCandidate) {
			t.Fatalf("case %q: expected ErrInvalidCandidate, got %v", tc.name, err)
		}
	}
}

func TestDryRunCapabilityFilterAndMissingCartridgeFailClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 21, 30, 0, 0, time.UTC)
	h := setupCriticHarness(t, now)

	// Enqueue a recipe whose capability_tag ("lang:rust-missing") has no Cartridge on disk.
	missingID, err := h.store.UpsertRecipe(ctx, store.Recipe{
		Title:           "Missing cartridge recipe",
		Intent:          "Exercise missing Cartridge fail-closed handling",
		CapabilityTag:   "lang:rust-missing",
		LangStack:       "rust",
		SolutionPattern: "fn demo() {}",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.5:9b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, nil)
	if err != nil {
		t.Fatalf("UpsertRecipe(missing): %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
			ProjectName:    "galt-test",
			TaskTier:       "local",
			CapabilityTag:  "lang:rust-missing",
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			RecipeIDs:      []string{missingID},
			VerifyStatus:   provenance.VerifyFailed,
			SourceLicense:  provenance.LicenseApache2,
			PromptText:     "Run missing tag",
			FailureExcerpt: "failed",
			CreatedAt:      now.Add(time.Duration(i+1) * time.Minute),
		}); err != nil {
			t.Fatalf("RecordExecution(missing %d): %v", i+1, err)
		}
	}

	// Also enqueue a valid lang:go recipe so we can verify CapabilityTag filtering + DryRun.
	goID, err := h.store.UpsertRecipe(ctx, store.Recipe{
		Title:           "Dry-run Go recipe",
		Intent:          "Preview without mutating SQLite",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "func Demo() {}",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.5:9b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, nil)
	if err != nil {
		t.Fatalf("UpsertRecipe(go): %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.store.RecordExecution(ctx, store.ExecutionRecord{
			ProjectName:    "galt-test",
			TaskTier:       "local",
			CapabilityTag:  "lang:go",
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			RecipeIDs:      []string{goID},
			VerifyStatus:   provenance.VerifyFailed,
			SourceLicense:  provenance.LicenseApache2,
			PromptText:     "Run go tag",
			FailureExcerpt: "failed go",
			CreatedAt:      now.Add(time.Duration(i+5) * time.Minute),
		}); err != nil {
			t.Fatalf("RecordExecution(go %d): %v", i+1, err)
		}
	}

	// 1. DryRun filtered to lang:go with Limit=1 must skip the earlier lang:rust-missing
	// item, make zero LLM calls, and leave both items pending.
	dryRep, err := h.critic.Run(ctx, critic.RunOptions{
		CapabilityTag: "lang:go",
		Limit:         1,
		DryRun:        true,
	})
	if err != nil {
		t.Fatalf("Run(DryRun): %v", err)
	}
	if !dryRep.DryRun || dryRep.PendingTotal != 2 || dryRep.Processed != 1 || len(dryRep.Items) != 1 {
		t.Fatalf("unexpected DryRun report: %+v", dryRep)
	}
	if dryRep.Items[0].OldRecipe.ID != goID {
		t.Fatalf("expected CapabilityTag filter to select lang:go item %q, got %q", goID, dryRep.Items[0].OldRecipe.ID)
	}
	h.mu.Lock()
	turnCount := len(h.turns)
	h.mu.Unlock()
	if turnCount != 0 {
		t.Fatalf("expected 0 teacher HTTP calls during DryRun, got %d", turnCount)
	}

	// 2. Live run filtered to lang:rust-missing must record CriticOutcomeError
	// and leave review_queue pending.
	errRep, err := h.critic.Run(ctx, critic.RunOptions{
		CapabilityTag: "lang:rust-missing",
	})
	if err != nil {
		t.Fatalf("Run(missing cartridge): %v", err)
	}
	if errRep.Processed != 1 || errRep.Errors != 1 || errRep.Promoted != 0 {
		t.Fatalf("expected 1 error and 0 promotions for missing Cartridge, got %+v", errRep)
	}
	if errRep.Items[0].Outcome != store.CriticOutcomeError || errRep.Items[0].CriticRun.ID == "" {
		t.Fatalf("expected persisted CriticOutcomeError audit row, got %+v", errRep.Items[0])
	}

	stAfter, err := h.critic.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if stAfter.PendingCount != 2 {
		t.Fatalf("expected both items to remain pending, got %+v", stAfter)
	}
}
