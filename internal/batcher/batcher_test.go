package batcher_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/batcher"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

type fnVerifier struct {
	fn func(workDir string, spec verify.Spec) verify.Result
}

func (v *fnVerifier) Verify(_ context.Context, workDir string, spec verify.Spec) (verify.Result, error) {
	return v.fn(workDir, spec), nil
}

func TestValidateAndLevelizeAndDisjointPacking(t *testing.T) {
	t.Parallel()

	plan := batcher.BatchPlan{
		Goal: "Multi-stage refactor",
		Units: []batcher.WorkUnit{
			{ID: "u1", Title: "Base types", CapabilityTag: "lang:go", TargetFiles: []string{"internal/base/types.go"}},
			{ID: "u2", Title: "Service A", CapabilityTag: "lang:go", TargetFiles: []string{"internal/a/a.go"}, TierHint: "frontier", DependsOn: []string{"u1"}},
			{ID: "u3", Title: "Service B", CapabilityTag: "lang:go", TargetFiles: []string{"internal/b/b.go"}, TierHint: "frontier", DependsOn: []string{"u1"}},
			{ID: "u4", Title: "Wire CLI", CapabilityTag: "lang:go", TargetFiles: []string{"cmd/app/main.go"}, DependsOn: []string{"u2", "u3"}},
		},
	}

	norm, levels, err := batcher.ValidateAndLevelize(plan)
	if err != nil {
		t.Fatalf("ValidateAndLevelize: %v", err)
	}
	if len(norm.Units) != 4 || len(levels) != 3 {
		t.Fatalf("got %d units across %d levels, want 4 units across 3 levels", len(norm.Units), len(levels))
	}
	if len(levels[0]) != 1 || levels[0][0].ID != "u1" {
		t.Fatalf("level 0 = %+v, want [u1]", levels[0])
	}
	if len(levels[1]) != 2 || levels[1][0].ID != "u2" || levels[1][1].ID != "u3" {
		t.Fatalf("level 1 = %+v, want [u2 u3]", levels[1])
	}
	if len(levels[2]) != 1 || levels[2][0].ID != "u4" {
		t.Fatalf("level 2 = %+v, want [u4]", levels[2])
	}

	// Cycle rejection.
	_, _, err = batcher.ValidateAndLevelize(batcher.BatchPlan{
		Goal: "cycle",
		Units: []batcher.WorkUnit{
			{ID: "a", Prompt: "p", CapabilityTag: "lang:go", DependsOn: []string{"b"}},
			{ID: "b", Prompt: "p", CapabilityTag: "lang:go", DependsOn: []string{"a"}},
		},
	})
	if !errors.Is(err, batcher.ErrCycleDetected) {
		t.Fatalf("cycle err = %v, want ErrCycleDetected", err)
	}

	// Path escape rejection in target_files.
	_, _, err = batcher.ValidateAndLevelize(batcher.BatchPlan{
		Goal: "escape",
		Units: []batcher.WorkUnit{
			{ID: "a", Prompt: "p", CapabilityTag: "lang:go", TargetFiles: []string{"../../etc/passwd"}},
		},
	})
	if !errors.Is(err, batcher.ErrInvalidWorkUnit) {
		t.Fatalf("path escape err = %v, want ErrInvalidWorkUnit", err)
	}

	// Symlink escape rejection in ValidateAndLevelizeInWorkDir (even for relative symlink inside workDir!).
	wsDir := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "outside.go")
	_ = os.WriteFile(outsideFile, []byte("package outside\n"), 0o600)
	_ = os.Symlink(outsideFile, filepath.Join(wsDir, "rel_symlink.go"))
	_, _, _, err = batcher.ValidateAndLevelizeInWorkDir(batcher.BatchPlan{
		Goal: "symlink escape",
		Units: []batcher.WorkUnit{
			{ID: "s1", Prompt: "p", CapabilityTag: "lang:go", TargetFiles: []string{"rel_symlink.go"}, TierHint: "frontier"},
		},
	}, wsDir)
	if !errors.Is(err, batcher.ErrInvalidWorkUnit) {
		t.Fatalf("expected relative escaping symlink in target_files to fail with ErrInvalidWorkUnit, got %v", err)
	}

	// Disjoint packing vs overlapping vs wildcard empty target_files.
	packed := batcher.PackDisjointBatches([]batcher.WorkUnit{
		{ID: "f1", TargetFiles: []string{"a.go", "b.go"}},
		{ID: "f2", TargetFiles: []string{"c.go"}},         // Disjoint from f1 -> Batch 1
		{ID: "f3", TargetFiles: []string{"b.go", "d.go"}}, // Overlaps b.go -> Batch 2
		{ID: "f4", TargetFiles: nil},                      // Wildcard -> isolated Batch 3
	}, 4)
	if len(packed) != 3 {
		t.Fatalf("len(packed) = %d, want 3 batches", len(packed))
	}
	if len(packed[0]) != 2 || packed[0][0].ID != "f1" || packed[0][1].ID != "f2" {
		t.Fatalf("batch[0] = %+v, want [f1, f2]", packed[0])
	}
	if len(packed[1]) != 1 || packed[1][0].ID != "f3" {
		t.Fatalf("batch[1] = %+v, want [f3]", packed[1])
	}
	if len(packed[2]) != 1 || packed[2][0].ID != "f4" {
		t.Fatalf("batch[2] = %+v, want [f4]", packed[2])
	}
}

func TestBatcherArchitectAgentAmortizedFrontierAndCleanRoomLineage(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	var localChatCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/embeddings":
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			type item struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			data := make([]item, len(req.Input))
			for i := range req.Input {
				data[i] = item{Index: i, Embedding: []float32{0.5, 0.5, 0.5, 0.5}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})

		case "/v1/chat/completions":
			callNo := atomic.AddInt32(&localChatCalls, 1)
			var req struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
				ResponseFormat *struct {
					Type string `json:"type"`
				} `json:"response_format"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)

			// Stage 1 Architect decomposition request (json_object).
			if req.ResponseFormat != nil && req.ResponseFormat.Type == "json_object" {
				planJSON := "```json\n" + `{
  "goal": "Add greeting helper and two independent adapters",
  "units": [
    {
      "id": "u1",
      "title": "Create local greeting helper",
      "prompt": "Create greet.go with Greet() string",
      "capability_tag": "lang:go",
      "target_files": ["greet.go"],
      "tier_hint": "local"
    },
    {
      "id": "u2",
      "title": "Implement adapter alpha",
      "prompt": "Implement alpha.go using Greet",
      "capability_tag": "lang:go",
      "target_files": ["alpha.go"],
      "tier_hint": "frontier",
      "depends_on": ["u1"]
    },
    {
      "id": "u3",
      "title": "Implement adapter beta",
      "prompt": "Implement beta.go using Greet",
      "capability_tag": "lang:go",
      "target_files": ["beta.go"],
      "tier_hint": "frontier",
      "depends_on": ["u1"]
    }
  ]
}` + "\n```"
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"message":       map[string]any{"role": "assistant", "content": planJSON},
						"finish_reason": "stop",
					}},
					"usage": map[string]any{"prompt_tokens": 320, "completion_tokens": 140},
				})
				return
			}

			// Local agent Turn 1: call edit_file to create greet.go.
			hasToolRole := false
			for _, m := range req.Messages {
				if m.Role == "tool" {
					hasToolRole = true
					break
				}
			}
			if !hasToolRole {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"message": map[string]any{
							"role":    "assistant",
							"content": "",
							"tool_calls": []map[string]any{{
								"id":   "call_1",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": `{"path":"greet.go","old_text":"","new_text":"package main\n\nfunc Greet() string { return \"hello\" }\n","create_if_missing":true}`,
								},
							}},
						},
						"finish_reason": "tool_calls",
					}},
					"usage": map[string]any{"prompt_tokens": 400, "completion_tokens": 60},
				})
				return
			}

			// Local agent Turn 2: return final clean-room solution summary.
			_ = callNo
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role":    "assistant",
						"content": "Created greet.go with Greet() returning \"hello\".",
					},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{
					"prompt_tokens":         450,
					"completion_tokens":     30,
					"prompt_tokens_details": map[string]any{"cached_tokens": 380},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cliCounterFile := filepath.Join(t.TempDir(), "cli_calls.count")
	cliScript := filepath.Join(t.TempDir(), "mock_cursor.sh")
	scriptBody := `#!/usr/bin/env bash
set -euo pipefail
cat >/dev/null
echo "x" >> "` + cliCounterFile + `"
printf '{"type":"result","result":"Implemented alpha.go and beta.go cleanly in one batch.","model":"cursor-frontier","usage":{"input_tokens":2001,"cache_read_input_tokens":12000,"output_tokens":500}}\n'
`
	if err := os.WriteFile(cliScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write mock_cursor.sh: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "batcher.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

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
				Command:       []string{cliScript},
				StdinPrompt:   true,
				OutputFormat:  "cursor_json",
			},
		},
	}

	storeRecs := make(map[string]store.ProviderRecord)
	for _, p := range fileCfg.Providers {
		rec, err := p.ToStoreRecord()
		if err != nil {
			t.Fatalf("ToStoreRecord: %v", err)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			t.Fatalf("UpsertProvider: %v", err)
		}
		storeRecs[rec.ID] = rec
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		StoreRecords: storeRecs,
		Now:          now,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	cartDir := filepath.Join("..", "..", "cartridges")
	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      &fnVerifier{fn: func(string, verify.Spec) verify.Result { return verify.Result{Status: provenance.VerifyPassed} }},
		CartridgeDirs: []string{cartDir},
		ProjectName:   "batcher-demo",
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	langGo, err := cartridge.Load(filepath.Join(cartDir, "lang-go"))
	if err != nil {
		t.Fatalf("load lang-go: %v", err)
	}
	emb, _ := reg.DefaultEmbedder()
	if _, err := cartridge.Seed(ctx, langGo, st, emb); err != nil {
		t.Fatalf("seed lang-go: %v", err)
	}

	b, err := batcher.New(rt)
	if err != nil {
		t.Fatalf("batcher.New: %v", err)
	}

	res, err := b.Run(ctx, batcher.Request{
		Goal:            "Add greeting helper and two independent adapters",
		WorkDir:         workDir,
		RunVerification: true,
		CaptureRecipe:   true,
	})
	if err != nil {
		t.Fatalf("Batcher.Run: %v", err)
	}

	// Verify greet.go was created by local multi-turn agent loop.
	greetBytes, err := os.ReadFile(filepath.Join(workDir, "greet.go"))
	if err != nil || !strings.Contains(string(greetBytes), "func Greet()") {
		t.Fatalf("greet.go not created by local agent loop: err=%v content=%q", err, string(greetBytes))
	}

	// Verify u2 and u3 (disjoint target_files) coalesced into ONE CLI subprocess invocation!
	if res.FrontierSubprocessInvocations != 1 {
		t.Fatalf("FrontierSubprocessInvocations = %d, want 1", res.FrontierSubprocessInvocations)
	}
	if res.CoalescedFrontierUnits != 2 || res.ColdStartTokensSaved != 1500 {
		t.Fatalf("coalesced=%d saved=%d, want coalesced=2 saved=1500", res.CoalescedFrontierUnits, res.ColdStartTokensSaved)
	}
	cliInvocationsRaw, _ := os.ReadFile(cliCounterFile)
	if strings.Count(string(cliInvocationsRaw), "x") != 1 {
		t.Fatalf("physical CLI subprocess count = %d, want 1", strings.Count(string(cliInvocationsRaw), "x"))
	}

	if len(res.UnitResults) != 3 {
		t.Fatalf("len(UnitResults) = %d, want 3", len(res.UnitResults))
	}

	// ADR-001 Clean-Room Check 1: u1 ran locally under Apache-2.0 Architect + Apache-2.0 worker + VerifyPassed -> trainable=true!
	u1Res := res.UnitResults[0]
	if !u1Res.Execution.Trainable || u1Res.Execution.ProprietaryLineage || u1Res.CapturedRecipeID == "" {
		t.Fatalf("u1 expected clean-room trainable=true + captured recipe, got %+v (recipe=%q)", u1Res.Execution, u1Res.CapturedRecipeID)
	}
	u1Recipe, err := st.GetRecipe(ctx, u1Res.CapturedRecipeID)
	if err != nil {
		t.Fatalf("GetRecipe(u1): %v", err)
	}
	if !u1Recipe.Trainable || u1Recipe.ProprietaryLineage || u1Recipe.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("u1 captured recipe provenance mismatch: %+v", u1Recipe)
	}

	// ADR-001 Clean-Room Check 2: u2 and u3 ran via proprietary CLI -> trainable=false, ProprietaryLineage=true!
	for _, idx := range []int{1, 2} {
		fRes := res.UnitResults[idx]
		if fRes.Execution.Trainable || !fRes.Execution.ProprietaryLineage || fRes.Execution.SourceLicense != provenance.LicenseProprietaryNoTrain {
			t.Fatalf("frontier unit %s must be untrainable Proprietary-NoTrain, got %+v", fRes.Unit.ID, fRes.Execution)
		}
		if fRes.CapturedRecipeID == "" {
			t.Fatalf("expected frontier unit %s recipe cached as untrainable local hint", fRes.Unit.ID)
		}
		fRec, err := st.GetRecipe(ctx, fRes.CapturedRecipeID)
		if err != nil {
			t.Fatalf("GetRecipe(%s): %v", fRes.Unit.ID, err)
		}
		if fRec.Trainable || !fRec.ProprietaryLineage || fRec.SourceLicense != provenance.LicenseProprietaryNoTrain {
			t.Fatalf("frontier captured recipe %s leaked trainable/open provenance: %+v", fRes.Unit.ID, fRec)
		}
	}
	// Exact split token accounting across u2 + u3 (14001 total prompt tokens -> 7001 + 7000).
	if gotPrompt := res.UnitResults[1].Usage.PromptTokens + res.UnitResults[2].Usage.PromptTokens; gotPrompt != 14001 {
		t.Fatalf("split prompt tokens sum = %d, want 14001", gotPrompt)
	}

	// ADR-001 Clean-Room Check 3: Proprietary Architect taint propagation to local worker!
	archScript := filepath.Join(t.TempDir(), "mock_prop_architect.sh")
	propPlan := `{"type":"result","result":"{\"goal\":\"prop plan\",\"units\":[{\"id\":\"p1\",\"title\":\"Local edit under prop architect\",\"prompt\":\"Summarize greet.go\",\"capability_tag\":\"lang:go\",\"target_files\":[\"greet.go\"],\"tier_hint\":\"local\"}]}","model":"cursor-architect","usage":{"input_tokens":500,"output_tokens":120}}`
	if err := os.WriteFile(archScript, []byte("#!/usr/bin/env bash\ncat >/dev/null\nprintf '%s\\n' '"+propPlan+"'\n"), 0o755); err != nil {
		t.Fatalf("write archScript: %v", err)
	}
	fileCfg.Providers[1].Command = []string{archScript}
	reg2, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{StoreRecords: storeRecs, Now: now})
	if err != nil {
		t.Fatalf("NewRegistry2: %v", err)
	}
	rt2, err := router.New(router.Config{
		Store:         st,
		Registry:      reg2,
		Verifier:      &fnVerifier{fn: func(string, verify.Spec) verify.Result { return verify.Result{Status: provenance.VerifyPassed} }},
		CartridgeDirs: []string{cartDir},
		ProjectName:   "batcher-prop-arch",
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("router.New2: %v", err)
	}
	b2, _ := batcher.New(rt2)
	propRes, err := b2.Run(ctx, batcher.Request{
		Goal:              "Proprietary architect lineage test",
		WorkDir:           workDir,
		ArchitectProvider: "cursor_agent",
		RunVerification:   true,
		CaptureRecipe:     true,
	})
	if err != nil {
		t.Fatalf("b2.Run (proprietary architect): %v", err)
	}
	if len(propRes.UnitResults) != 1 {
		t.Fatalf("len(propRes.UnitResults) = %d, want 1", len(propRes.UnitResults))
	}
	localUnderProp := propRes.UnitResults[0]
	if localUnderProp.ProviderID != "insightforge_local" {
		t.Fatalf("expected worker to run locally on insightforge_local, got %q", localUnderProp.ProviderID)
	}
	if localUnderProp.Execution.Trainable || !localUnderProp.Execution.ProprietaryLineage || localUnderProp.Execution.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("local worker under proprietary Architect MUST inherit ProprietaryLineage=true & Trainable=false, got %+v", localUnderProp.Execution)
	}
	taintedRec, err := st.GetRecipe(ctx, localUnderProp.CapturedRecipeID)
	if err != nil {
		t.Fatalf("GetRecipe(taintedRec): %v", err)
	}
	if taintedRec.Trainable || !taintedRec.ProprietaryLineage {
		t.Fatalf("captured recipe under proprietary Architect MUST stay untrainable, got %+v", taintedRec)
	}
}

func TestBatcherCoalescesFailedLocalUnitsInSameLevel(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "b.go"), []byte("package demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/embeddings" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"index": 0, "embedding": []float32{0.1, 0.2, 0.3, 0.4}}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "qwen3.5:9b",
			"choices": []map[string]any{{
				"message":       map[string]any{"role": "assistant", "content": "incomplete local attempt"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
		})
	}))
	t.Cleanup(srv.Close)

	cliCountFile := filepath.Join(t.TempDir(), "esc.count")
	cliScript := filepath.Join(t.TempDir(), "esc_cli.sh")
	if err := os.WriteFile(cliScript, []byte("#!/usr/bin/env bash\ncat >/dev/null\necho 1 >> \""+cliCountFile+"\"\nprintf '{\"type\":\"result\",\"result\":\"fixed both a.go and b.go\",\"model\":\"agy-pro\",\"usage\":{\"input_tokens\":1400,\"output_tokens\":200}}\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "esc.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal:  "insightforge_local",
			EmbedProvider: "insightforge_local",
			EmbedModel:    "qwen3-embedding:0.6b",
			EmbedDim:      4,
		},
		Providers: []providers.ProviderSpec{
			{ID: "insightforge_local", Kind: provenance.KindLocal, TOSClass: provenance.TOSOpenPermissive, Enabled: true, BaseURL: srv.URL + "/v1", DefaultModel: "qwen3.5:9b", EmbedModel: "qwen3-embedding:0.6b"},
			{ID: "google_agy", Kind: provenance.KindSubscriptionCLI, TOSClass: provenance.TOSProprietary, Enabled: true, ColdStartToks: 1200, Command: []string{cliScript}, StdinPrompt: true, OutputFormat: "agy_json"},
		},
	}
	recs := make(map[string]store.ProviderRecord)
	for _, p := range cfg.Providers {
		r, _ := p.ToStoreRecord()
		_ = st.UpsertProvider(ctx, r)
		recs[r.ID] = r
	}
	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{StoreRecords: recs})
	if err != nil {
		t.Fatal(err)
	}

	// Verify fails on the 2 local attempts, then passes on the 1 coalesced frontier attempt!
	var verifyCalls int32
	rt, err := router.New(router.Config{
		Store:    st,
		Registry: reg,
		Verifier: &fnVerifier{fn: func(string, verify.Spec) verify.Result {
			c := atomic.AddInt32(&verifyCalls, 1)
			if c <= 2 {
				return verify.Result{Status: provenance.VerifyFailed, FailureExcerpt: "local unit test failed"}
			}
			return verify.Result{Status: provenance.VerifyPassed}
		}},
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := batcher.New(rt)

	explicitPlan := &batcher.BatchPlan{
		Goal: "Fix two disjoint files",
		Units: []batcher.WorkUnit{
			{ID: "u1", Title: "Fix a.go", Prompt: "Fix bug in a.go", CapabilityTag: "lang:go", TargetFiles: []string{"a.go"}, TierHint: "local"},
			{ID: "u2", Title: "Fix b.go", Prompt: "Fix bug in b.go", CapabilityTag: "lang:go", TargetFiles: []string{"b.go"}, TierHint: "local"},
		},
	}
	res, err := b.Run(ctx, batcher.Request{
		WorkDir:         workDir,
		Plan:            explicitPlan,
		RunVerification: true,
	})
	if err != nil {
		t.Fatalf("b.Run coalesced escalation: %v", err)
	}
	if res.FrontierSubprocessInvocations != 1 || res.CoalescedFrontierUnits != 2 || res.ColdStartTokensSaved != 1200 {
		t.Fatalf("expected 1 coalesced escalation batch saving 1200 cold-start tokens, got sub=%d units=%d saved=%d",
			res.FrontierSubprocessInvocations, res.CoalescedFrontierUnits, res.ColdStartTokensSaved)
	}
	for _, ur := range res.UnitResults {
		if ur.ExecutedTier != router.TierEscalated || ur.EscalatedFromID == "" {
			t.Fatalf("expected ExecutedTier=escalated with EscalatedFromID set, got %+v", ur)
		}
	}
}

func TestBatcherAuditFixesThinkPlanSubagentDeadlockAndMeteredShieldEscalation(t *testing.T) {
	ctx := context.Background()

	// 1. ParseBatchPlanJSON must strip <think>...</think> and unmatched </think> prefixes containing JSON braces!
	for _, raw := range []string{
		"<think>Drafting {\"id\":\"wrong\"} first</think>\n```json\n{\"goal\":\"real\",\"units\":[{\"id\":\"u1\",\"prompt\":\"do u1\",\"capability_tag\":\"lang:go\"}]}\n```",
		"Prefilled thought with {\"draft\":true}\n</think>\n{\"goal\":\"real\",\"units\":[{\"id\":\"u1\",\"prompt\":\"do u1\",\"capability_tag\":\"lang:go\"}]}",
	} {
		parsed, err := batcher.ParseBatchPlanJSON(raw)
		if err != nil || parsed.Goal != "real" || len(parsed.Units) != 1 || parsed.Units[0].ID != "u1" {
			t.Fatalf("ParseBatchPlanJSON failed on think-prefixed output: plan=%+v err=%v", parsed, err)
		}
	}

	// 2. Local unit attempting nested run_subagents inside a 1-slot local bucket MUST NOT self-deadlock
	//    (because Batcher sets SubagentDepth=1), AND failed local units must escalate to an eligible
	//    role=shield metered provider (openrouter) via executeFrontierLevelViaCompleter when !BypassMeteredShield,
	//    recording ParallelWaves and CapturedRecipeID after wave barrier verification!
	workDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(workDir, "f1.go"), []byte("package p\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "f2.go"), []byte("package p\n"), 0o644)

	var sawRunSubagentsTool atomic.Bool
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req struct {
			Tools []providers.ToolDef `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, td := range req.Tools {
			if td.Function.Name == "run_subagents" {
				sawRunSubagentsTool.Store(true)
			}
		}
		http.Error(w, "local GPU OOM", http.StatusServiceUnavailable)
	}))
	defer localSrv.Close()

	shieldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   "deepseek/deepseek-chat",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "shield rescued unit"}}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 30, "cost": 0.0005},
		})
	}))
	defer shieldSrv.Close()

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "batch_shield.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "ollama_local", EmbedModel: "qwen3-embedding:0.6b", EmbedDim: 4},
		Providers: []providers.ProviderSpec{
			{
				ID:           "ollama_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      localSrv.URL + "/v1",
				DefaultModel: "qwen3.6:35b", // Dual-GPU 1-slot model!
			},
			{
				ID:            "openrouter",
				Kind:          provenance.KindMeteredAPI,
				Role:          providers.RoleShield,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				BaseURL:       shieldSrv.URL + "/v1",
				APIKeyEnv:     "TEST_OR_SHIELD_KEY",
				DefaultModel:  "deepseek/deepseek-chat",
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
		DotEnv:       map[string]string{"TEST_OR_SHIELD_KEY": "sk-or-test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      &fnVerifier{fn: func(string, verify.Spec) verify.Result { return verify.Result{Status: provenance.VerifyPassed} }},
		CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := batcher.New(rt)
	if err != nil {
		t.Fatal(err)
	}

	res, err := b.Run(ctx, batcher.Request{
		WorkDir: workDir,
		Plan: &batcher.BatchPlan{
			Goal: "Two disjoint units rescued by metered shield in parallel wave",
			Units: []batcher.WorkUnit{
				{ID: "u1", Title: "Fix f1", Prompt: "Fix f1.go", CapabilityTag: "lang:go", TargetFiles: []string{"f1.go"}, TierHint: "local"},
				{ID: "u2", Title: "Fix f2", Prompt: "Fix f2.go", CapabilityTag: "lang:go", TargetFiles: []string{"f2.go"}, TierHint: "local"},
			},
		},
		RunVerification:    true,
		CaptureRecipe:      true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("Batcher.Run (shield escalation): %v", err)
	}
	if sawRunSubagentsTool.Load() {
		t.Fatal("expected SubagentDepth=1 in Batcher units to omit nested run_subagents tool and prevent slot self-deadlock")
	}
	if len(res.UnitResults) != 2 || res.ParallelWaves < 2 {
		t.Fatalf("expected 2 rescued units and ParallelWaves>=2 (local wave + frontier completer wave), got units=%d waves=%d", len(res.UnitResults), res.ParallelWaves)
	}
	for _, ur := range res.UnitResults {
		if ur.ProviderID != "openrouter" || ur.CapturedRecipeID == "" || ur.Execution.Trainable {
			t.Fatalf("expected openrouter rescue with untrainable CapturedRecipeID after parallel frontier wave barrier, got %+v", ur)
		}
	}
}
