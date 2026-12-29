package router_test

import (
	"context"
	"encoding/binary"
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

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

func TestFourTierQuotaShieldEscalationAndDynamicLoRAActivation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)

	// Verify configs/sockets.yaml parses cleanly and matches built-in defaults.
	socketsCfg, err := forge.LoadSocketsFile(filepath.Join("..", "..", "configs", "sockets.yaml"))
	if err != nil {
		t.Fatalf("LoadSocketsFile(configs/sockets.yaml): %v", err)
	}
	sock9B, err := socketsCfg.Lookup("qwen3.5-9b-apache2")
	if err != nil || sock9B.License != provenance.LicenseApache2 {
		t.Fatalf("Lookup(qwen3.5-9b-apache2): %+v (%v)", sock9B, err)
	}

	var localCalls, meteredCalls, cliCalls int32
	var gotLoRAScaleJSON string

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/lora-adapters":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`[{"id":0,"path":"other.gguf","scale":1.0},{"id":1,"path":"/models/adapters/go-p4.gguf","scale":0.0}]`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			gotLoRAScaleJSON = strings.TrimSpace(string(body))
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/v1/chat/completions":
			atomic.AddInt32(&localCalls, 1)
			_, _ = w.Write([]byte(`{"model":"qwen3.5:9b","choices":[{"message":{"role":"assistant","content":"local attempt"},"finish_reason":"stop"}],"usage":{"prompt_tokens":80,"completion_tokens":20}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer localSrv.Close()

	meteredSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&meteredCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"deepseek/deepseek-chat","choices":[{"message":{"role":"assistant","content":"metered shield fix"},"finish_reason":"stop"}],"usage":{"prompt_tokens":120,"completion_tokens":40,"cost":0.0015}}`))
	}))
	defer meteredSrv.Close()

	cliFlagFile := filepath.Join(t.TempDir(), "cli_count.txt")
	cliBin := filepath.Join(t.TempDir(), "mock_cli.sh")
	cliScript := "#!/bin/sh\ncat >/dev/null\necho x >> " + cliFlagFile + "\n" +
		`printf '{"result":"frontier cli rescue","usage":{"input_tokens":400,"output_tokens":60}}'` + "\n"
	if err := os.WriteFile(cliBin, []byte(cliScript), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "p4_router.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	fileCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal: "insightforge_local",
			EmbedModel:   "qwen3-embedding:0.6b",
			EmbedDim:     4,
		},
		Providers: []providers.ProviderSpec{
			{
				ID:           "insightforge_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      localSrv.URL + "/v1",
				DefaultModel: "qwen3.5:9b",
			},
			{
				ID:            "openrouter",
				Kind:          provenance.KindMeteredAPI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				BaseURL:       meteredSrv.URL + "/v1",
				DefaultModel:  "deepseek/deepseek-chat",
				MonthlyCapUSD: 5.00,
			},
			{
				ID:            "claude_cli",
				Kind:          provenance.KindSubscriptionCLI,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				ColdStartToks: 1200,
				Command:       []string{cliBin},
				StdinPrompt:   true,
				OutputFormat:  "claude_json",
			},
		},
	}

	recMap := make(map[string]store.ProviderRecord)
	for _, spec := range fileCfg.Providers {
		rec, rErr := spec.ToStoreRecord()
		if rErr != nil {
			t.Fatal(rErr)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			t.Fatal(err)
		}
		recMap[rec.ID] = rec
	}

	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		StoreRecords: recMap,
		Now:          now,
		NowFunc:      func() time.Time { return now },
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
	if err != nil {
		t.Fatal(err)
	}

	// Build an adapter-mode Cartridge with a valid 24-byte GGUF v3 adapter header!
	cartRoot := t.TempDir()
	adapterCartDir := filepath.Join(cartRoot, "go-adapter-p4")
	if err := os.MkdirAll(filepath.Join(adapterCartDir, "adapters"), 0o755); err != nil {
		t.Fatal(err)
	}
	ggufFile := filepath.Join(adapterCartDir, "adapters", "go-p4.gguf")
	writeMinimalValidGGUFv3(t, ggufFile)

	if err := os.WriteFile(filepath.Join(adapterCartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: go-adapter-p4
  version: 0.1.0
  capability_tag: lang:go-p4
  description: Phase 4 LoRA + Quota-Shield test Cartridge
  license: Apache-2.0
runtime:
  mode: adapter
  base_socket: qwen3.5-9b-apache2
  adapter_gguf: adapters/go-p4.gguf
  escalation_allowed: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: check
      cmd: ["true"]
      required: true
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(adapterCartDir, "system.md"), []byte("Go specialist."), 0o644); err != nil {
		t.Fatal(err)
	}

	// Case A: Local fails verification -> OpenRouter quota shield (`TierMetered`) passes verification!
	// Subscription CLI (`claude_cli`) MUST NOT be called (saving flat-rate quota)!
	svA := &scriptVerifier{outcomes: []verify.Result{
		{Status: provenance.VerifyFailed, FailureExcerpt: "local test failed"},
		{Status: provenance.VerifyPassed},
	}}
	rtA, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      svA,
		CartridgeDirs: []string{cartRoot},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	resA, err := rtA.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go-p4",
		Prompt:             "Implement helper",
		WorkDir:            t.TempDir(),
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("Case A RouteAndRun: %v", err)
	}
	if !resA.Escalated || len(resA.Attempts) != 2 || resA.Final.ProviderID != "openrouter" || resA.Final.Tier != router.TierMetered {
		t.Fatalf("expected 2 attempts settling on openrouter TierMetered, got escalated=%v attempts=%d final=%+v", resA.Escalated, len(resA.Attempts), resA.Final)
	}
	if gotLoRAScaleJSON != `[{"id":0,"scale":0},{"id":1,"scale":1}]` {
		t.Fatalf("expected dynamic LoRA slot 1 activated to scale 1.0 before local turn, got %s", gotLoRAScaleJSON)
	}
	if _, statErr := os.Stat(cliFlagFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("expected 0 subscription CLI calls when metered quota-shield succeeded")
	}
	if resA.Final.Execution.Trainable || !resA.Final.Execution.ProprietaryLineage {
		t.Fatalf("expected metered shield output to stay non-trainable proprietary, got %+v", resA.Final.Execution)
	}

	// Case B: Local fails verification -> OpenRouter ALSO fails verification -> Frontier CLI (`claude_cli`) rescues!
	svB := &scriptVerifier{outcomes: []verify.Result{
		{Status: provenance.VerifyFailed, FailureExcerpt: "local fail"},
		{Status: provenance.VerifyFailed, FailureExcerpt: "metered fail"},
		{Status: provenance.VerifyPassed},
	}}
	rtB, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      svB,
		CartridgeDirs: []string{cartRoot},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	resB, err := rtB.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go-p4",
		Prompt:             "Hard architectural fix",
		WorkDir:            t.TempDir(),
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("Case B RouteAndRun: %v", err)
	}
	if len(resB.Attempts) != 3 || resB.Final.ProviderID != "claude_cli" || resB.Final.Tier != router.TierEscalated {
		t.Fatalf("expected 3-stage Local -> Metered -> CLI chain, got attempts=%d final=%+v", len(resB.Attempts), resB.Final)
	}
	if resB.Attempts[1].Execution.ParentExecutionID != resB.Attempts[0].Execution.ID ||
		resB.Attempts[2].Execution.ParentExecutionID != resB.Attempts[1].Execution.ID {
		t.Fatalf("broken ParentExecutionID lineage chain across 3 escalation stages")
	}
	rawCLICount, _ := os.ReadFile(cliFlagFile)
	cliCalls = int32(strings.Count(string(rawCLICount), "x"))
	if cliCalls != 1 {
		t.Fatalf("expected exactly 1 subscription CLI rescue call, got %d", cliCalls)
	}

	// Case C: Explicit --tier metered routes straight to openrouter.
	planC, err := rtB.Plan(ctx, router.RunRequest{
		CapabilityTag:      "lang:go-p4",
		Prompt:             "Direct metered tier",
		Tier:               router.TierMetered,
		SkipQueryEmbedding: true,
	})
	if err != nil || planC.SelectedProvider.ID != "openrouter" {
		t.Fatalf("expected --tier metered to select openrouter, got plan=%+v err=%v", planC, err)
	}

	// Case D: Corrupt GGUF magic bytes must fail closed with cartridge.ErrInvalidGGUF!
	if err := os.WriteFile(ggufFile, []byte("NOT_A_VALID_GGUF_FILE_HEADER!!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := rtB.Plan(ctx, router.RunRequest{
		CapabilityTag:      "lang:go-p4",
		Prompt:             "Must reject invalid GGUF",
		SkipQueryEmbedding: true,
	}); !errors.Is(err, cartridge.ErrInvalidGGUF) {
		t.Fatalf("expected ErrInvalidGGUF on corrupt adapter file, got %v", err)
	}

	// Restore valid GGUF header and verify SyncCartridgeLoRA fails closed when:
	//   (1) GET /lora-adapters returns [] (0 preloaded slots) in adapter mode
	//   (2) GET /lora-adapters returns HTTP 500 during unadapted baseline zeroing
	writeMinimalValidGGUFv3(t, ggufFile)
	loadedCart, err := cartridge.Load(adapterCartDir)
	if err != nil {
		t.Fatalf("Load(adapterCartDir): %v", err)
	}

	var loraMode atomic.Int32 // 0 = empty [], 1 = HTTP 500
	strictLoRASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lora-adapters" {
			if loraMode.Load() == 1 {
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		http.NotFound(w, r)
	}))
	defer strictLoRASrv.Close()

	strictReg, err := providers.NewRegistry(&providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "strict_llama", EmbedModel: "m", EmbedDim: 4},
		Providers: []providers.ProviderSpec{{
			ID:           "strict_llama",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      strictLoRASrv.URL + "/v1",
			DefaultModel: "qwen3.5:9b",
		}},
	}, providers.RegistryOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}

	if err := router.SyncCartridgeLoRA(ctx, strictReg, "strict_llama", provenance.KindLocal, loadedCart, true); err == nil {
		t.Fatal("expected SyncCartridgeLoRA(enableAdapter=true) to fail closed when /lora-adapters returns 0 slots")
	}

	loraMode.Store(1)
	if err := router.SyncCartridgeLoRA(ctx, strictReg, "strict_llama", provenance.KindLocal, loadedCart, false); err == nil {
		t.Fatal("expected SyncCartridgeLoRA(enableAdapter=false) to fail closed on HTTP 500 so baseline cannot run with stale LoRA scales")
	}

	// Case E: Per-session BypassMeteredShield (--no-shield / ProviderAutoNoShield)
	// skips OpenRouter completely even though OpenRouter is active and under cap,
	// escalating directly Local $0 -> Frontier Subscription CLI (`claude_cli`).
	meteredBefore := atomic.LoadInt32(&meteredCalls)
	planNoShield, err := rtB.Plan(ctx, router.RunRequest{
		CapabilityTag:       "lang:go-p4",
		Prompt:              "Bypass metered quota-shield preview",
		BypassMeteredShield: true,
		SkipQueryEmbedding:  true,
	})
	if err != nil {
		t.Fatalf("Plan(BypassMeteredShield=true): %v", err)
	}
	if planNoShield.SelectedProvider.ID != "insightforge_local" || planNoShield.MeteredShieldProvider != nil || planNoShield.EscalationProvider == nil || planNoShield.EscalationProvider.ID != "claude_cli" {
		t.Fatalf("expected MeteredShieldProvider=nil and EscalationProvider=claude_cli when BypassMeteredShield=true, got %+v", planNoShield)
	}

	svNoShield := &scriptVerifier{outcomes: []verify.Result{
		{Status: provenance.VerifyFailed, FailureExcerpt: "local fail"},
		{Status: provenance.VerifyPassed},
	}}
	rtNoShield, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Verifier:      svNoShield,
		CartridgeDirs: []string{cartRoot},
		NowFunc:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	resNoShield, err := rtNoShield.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go-p4",
		Prompt:             "Direct Local -> Frontier CLI escalation",
		ProviderID:         router.ProviderAutoNoShield,
		WorkDir:            t.TempDir(),
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(ProviderAutoNoShield): %v", err)
	}
	if !resNoShield.Escalated || len(resNoShield.Attempts) != 2 || resNoShield.Final.ProviderID != "claude_cli" || resNoShield.Final.Tier != router.TierEscalated {
		t.Fatalf("expected 2-stage insightforge_local -> claude_cli escalation when shield bypassed, got attempts=%d final=%+v", len(resNoShield.Attempts), resNoShield.Final)
	}
	if atomic.LoadInt32(&meteredCalls) != meteredBefore {
		t.Fatalf("expected 0 OpenRouter calls when BypassMeteredShield/ProviderAutoNoShield is active, got delta=%d", atomic.LoadInt32(&meteredCalls)-meteredBefore)
	}
}

func writeMinimalValidGGUFv3(t *testing.T, path string) {
	t.Helper()
	var buf [32]byte
	copy(buf[0:4], []byte(cartridge.GGUFMagic))
	binary.LittleEndian.PutUint32(buf[4:8], 3)  // GGUF v3
	binary.LittleEndian.PutUint64(buf[8:16], 4) // 4 tensors
	binary.LittleEndian.PutUint64(buf[16:24], 2)
	if err := os.WriteFile(path, buf[:], 0o644); err != nil {
		t.Fatal(err)
	}
}
