package batcher_test

import (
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

	"github.com/galtops/galt/internal/batcher"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

func TestBatcherProviderAwareParallelWavesAndDynamicCapacityClamp(t *testing.T) {
	ctx := context.Background()

	var dualLeaseActive atomic.Bool
	var capacityOutage atomic.Bool
	var inFlightHTTP atomic.Int32
	var peakHTTP atomic.Int32
	var verifyWhileWriting atomic.Int32

	var turnMu sync.Mutex
	unitCallCount := make(map[string]int)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/runtime/capacity":
			if capacityOutage.Load() {
				http.Error(w, `{"error":"restarting"}`, http.StatusServiceUnavailable)
				return
			}
			if dualLeaseActive.Load() {
				_ = json.NewEncoder(w).Encode(providers.RuntimeCapacity{
					SingleGPUParallelSlots:          2,
					DualGPULeaseActive:              true,
					DualGPULeasedModel:              "qwen3.6:35b",
					RecommendedLocalChatConcurrency: 1,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(providers.RuntimeCapacity{
				SingleGPUParallelSlots:          2,
				DualGPULeaseActive:              false,
				RecommendedLocalChatConcurrency: 2,
			})

		case "/v1/embeddings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  []map[string]any{{"index": 0, "embedding": []float32{0.5, 0.5, 0.5, 0.5}}},
			})

		case "/v1/chat/completions":
			cur := inFlightHTTP.Add(1)
			for {
				prev := peakHTTP.Load()
				if cur <= prev || peakHTTP.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlightHTTP.Add(-1)

			// Hold turn briefly so concurrent goroutines overlap deterministically when slots >= 2.
			time.Sleep(35 * time.Millisecond)

			var payload struct {
				Model    string              `json:"model"`
				Messages []providers.Message `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)

			// Identify target file from the user task prompt ("Target files: <file>").
			targetFile := "out.go"
			for _, m := range payload.Messages {
				if m.Role == "user" {
					for _, f := range []string{"u1.go", "u2.go", "u3.go", "u4.go"} {
						if strings.Contains(m.Content, f) {
							targetFile = f
							break
						}
					}
				}
			}

			lastRole := payload.Messages[len(payload.Messages)-1].Role
			turnMu.Lock()
			unitCallCount[targetFile]++
			turnMu.Unlock()

			if lastRole == "tool" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-done",
					"model": payload.Model,
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "Completed " + targetFile},
					}},
					"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 20},
				})
				return
			}

			argsBytes, _ := json.Marshal(map[string]string{
				"path":    targetFile,
				"content": fmt.Sprintf("package p\nfunc Fn_%s() string { return %q }\n", strings.TrimSuffix(targetFile, ".go"), targetFile),
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-tool",
				"model": payload.Model,
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_" + targetFile,
							"type": "function",
							"function": map[string]any{
								"name":      "write_file",
								"arguments": string(argsBytes),
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 30},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	runScenario := func(name string, pol *policy.FileConfig) (batcher.Result, int32) {
		t.Helper()
		peakHTTP.Store(0)
		verifyWhileWriting.Store(0)

		workDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/p\ngo 1.23\n"), 0o644)

		st, err := store.Open(ctx, store.Config{
			Path:       filepath.Join(t.TempDir(), name+".db"),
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
			Providers: []providers.ProviderSpec{{
				ID:            "insightforge_local",
				Kind:          provenance.KindLocal,
				TOSClass:      provenance.TOSOpenPermissive,
				Enabled:       true,
				BaseURL:       srv.URL + "/v1",
				DefaultModel:  "qwen3.5:9b",
				DualGPUModels: []string{"qwen3.6:35b"},
				EmbedModel:    "qwen3-embedding:0.6b",
			}},
		}
		recs := make(map[string]store.ProviderRecord)
		for _, p := range cfg.Providers {
			rec, _ := p.ToStoreRecord()
			_ = st.UpsertProvider(ctx, rec)
			recs[rec.ID] = rec
		}
		reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{StoreRecords: recs})
		if err != nil {
			t.Fatal(err)
		}

		rt, err := router.New(router.Config{
			Store:    st,
			Registry: reg,
			Policy:   pol,
			Verifier: &fnVerifier{fn: func(wd string, _ verify.Spec) verify.Result {
				if inFlightHTTP.Load() > 0 {
					verifyWhileWriting.Add(1)
				}
				return verify.Result{Status: provenance.VerifyPassed}
			}},
			CartridgeDirs: []string{filepath.Join("..", "..", "cartridges")},
		})
		if err != nil {
			t.Fatal(err)
		}
		b, err := batcher.New(rt)
		if err != nil {
			t.Fatal(err)
		}

		plan := &batcher.BatchPlan{
			Goal: "Build 3 parallel modules then 1 dependent aggregator",
			Units: []batcher.WorkUnit{
				{ID: "u1", Title: "Write u1", Prompt: "Create u1.go", CapabilityTag: "lang:go", TargetFiles: []string{"u1.go"}, TierHint: "local"},
				{ID: "u2", Title: "Write u2", Prompt: "Create u2.go", CapabilityTag: "lang:go", TargetFiles: []string{"u2.go"}, TierHint: "local"},
				{ID: "u3", Title: "Write u3", Prompt: "Create u3.go", CapabilityTag: "lang:go", TargetFiles: []string{"u3.go"}, TierHint: "local"},
				{ID: "u4", Title: "Write u4", Prompt: "Create u4.go", CapabilityTag: "lang:go", TargetFiles: []string{"u4.go"}, TierHint: "local", DependsOn: []string{"u1", "u2", "u3"}},
			},
		}

		res, err := b.Run(ctx, batcher.Request{
			WorkDir:            workDir,
			Plan:               plan,
			RunVerification:    true,
			CaptureRecipe:      true,
			SkipQueryEmbedding: true,
		})
		if err != nil {
			t.Fatalf("%s: Batcher.Run failed: %v", name, err)
		}
		if verifyWhileWriting.Load() != 0 {
			t.Fatalf("%s: DAG Level-Barrier violation: verifier ran %d time(s) while sibling workers were active!", name, verifyWhileWriting.Load())
		}
		for _, ur := range res.UnitResults {
			if ur.Execution.VerifyStatus != provenance.VerifyPassed || !ur.Execution.Trainable {
				t.Fatalf("%s: unit %s expected VerifyPassed & Trainable=true after wave barrier, got verify=%s trainable=%v",
					name, ur.Unit.ID, ur.Execution.VerifyStatus, ur.Execution.Trainable)
			}
			if ur.CapturedRecipeID == "" {
				t.Fatalf("%s: unit %s expected CapturedRecipeID after wave barrier", name, ur.Unit.ID)
			}
		}
		return res, peakHTTP.Load()
	}

	// 1. Single-GPU active (2 parallel slots advertised by InsightForge /v1/runtime/capacity):
	//    Level 0 runs 2 workers concurrently, clamped cleanly at <= 2!
	pol := policy.Default()
	pol.Concurrency.LocalSingleGPU = 2
	pol.Concurrency.LocalDualGPU = 1

	dualLeaseActive.Store(false)
	capacityOutage.Store(false)
	resSingle, peakSingle := runScenario("single_gpu_parallel_2", pol)
	if resSingle.ParallelWaves < 1 || resSingle.MaxObservedConcurrency != 2 || peakSingle != 2 {
		t.Fatalf("expected 2 concurrent single-GPU workers, got waves=%d batcher_peak=%d http_peak=%d",
			resSingle.ParallelWaves, resSingle.MaxObservedConcurrency, peakSingle)
	}

	// 2. Dual-GPU lease active on InsightForge (`dual_gpu_lease_active: true`):
	//    Scheduler MUST dynamically clamp local concurrency to 1 so dual-GPU VRAM never thrashes!
	dualLeaseActive.Store(true)
	resDual, peakDual := runScenario("dual_gpu_clamped_1", pol)
	if resDual.MaxObservedConcurrency != 1 || peakDual != 1 {
		t.Fatalf("expected dual-GPU lease to clamp concurrency strictly to 1, got batcher_peak=%d http_peak=%d",
			resDual.MaxObservedConcurrency, peakDual)
	}

	// 3. InsightForge /v1/runtime/capacity returns HTTP 503 during rolling deploy:
	//    Must fall back silently with zero error to policy.yaml local_single_gpu=2!
	dualLeaseActive.Store(false)
	capacityOutage.Store(true)
	resOutage, peakOutage := runScenario("capacity_endpoint_outage_fallback", pol)
	if resOutage.MaxObservedConcurrency != 2 || peakOutage != 2 {
		t.Fatalf("expected seamless fallback to policy local_single_gpu=2 during /runtime/capacity 503, got batcher_peak=%d http_peak=%d",
			resOutage.MaxObservedConcurrency, peakOutage)
	}
}
