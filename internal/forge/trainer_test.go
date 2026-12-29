package forge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

type mockForgeBackend struct {
	mu       sync.Mutex
	calls    []ContainerTrainRequest
	emitFunc func(req ContainerTrainRequest) error
}

func (m *mockForgeBackend) RunForgeContainer(_ context.Context, req ContainerTrainRequest) error {
	m.mu.Lock()
	m.calls = append(m.calls, req)
	fn := m.emitFunc
	m.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return writeValidGGUFv3Artifact(filepath.Join(req.OutputDir, req.AdapterFileName), 8, 3)
}

func writeValidGGUFv3Artifact(path string, tensors, kvCount uint64) error {
	var buf [64]byte
	copy(buf[0:4], []byte(cartridge.GGUFMagic))
	binary.LittleEndian.PutUint32(buf[4:8], 3) // GGUF v3
	binary.LittleEndian.PutUint64(buf[8:16], tensors)
	binary.LittleEndian.PutUint64(buf[16:24], kvCount)
	copy(buf[24:], []byte("galt-clean-room-lora-payload"))
	return os.WriteFile(path, buf[:], 0o644)
}

const commentedSoftCartridgeYAML = `# Top-of-file human architectural comment that MUST survive promotion!
apiVersion: galtops.com/v1alpha1
kind: Cartridge

metadata:
  name: go-forge-specialist
  version: 0.1.0
  capability_tag: lang:go
  description: Clean-room Go QLoRA test specialist.
  license: Apache-2.0
  authors:
    - name: operator

runtime:
  # Keep mode comment intact after promotion
  mode: soft # inline mode comment
  base_socket: qwen3.5-9b-apache2
  adapter_gguf: "" # inline adapter path comment
  min_context_tokens: 16384
  preferred_local_models:
    - qwen3.5:9b
  escalation_allowed: true

provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true

prompt:
  system_file: system.md
  max_recipe_hints: 2

tools:
  # Inline tools comment that MUST remain untouched
  mcp_config: ""

verification:
  sandbox: none
  commands:
    # Flow-style argv array MUST stay flow-style!
    - name: check-answer
      cmd: ["grep", "-q", "VERIFIED_CLEAN_ANSWER", "answer.txt"]
      required: true

eval:
  suite_dir: eval/
  metrics:
    # Metric comments MUST survive AST updates
    baseline_pass_rate: null
    cartridge_pass_rate: null
    avg_tokens_saved_pct: null
`

func writeTestForgeCartridge(t *testing.T, manifestYAML string) string {
	t.Helper()
	cartDir := filepath.Join(t.TempDir(), "go-forge-specialist")
	if err := os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("You are the focused clean-room Go forge specialist.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	suiteYAML := `version: 1
cases:
  - id: case-1-core
    description: First deterministic verification case
    prompt: "Solve case-1-core cleanly."
    files:
      answer.txt: "INITIAL_BROKEN_1\n"
    verification:
      sandbox: none
      commands:
        - name: check-case-1
          cmd: ["grep", "-q", "SOLVED_CASE_1", "answer.txt"]
          required: true
  - id: case-2-advanced
    description: Second deterministic verification case requiring trained LoRA adapter
    prompt: "Solve case-2-advanced cleanly."
    files:
      answer.txt: "INITIAL_BROKEN_2\n"
    verification:
      sandbox: none
      commands:
        - name: check-case-2
          cmd: ["grep", "-q", "SOLVED_CASE_2", "answer.txt"]
          required: true
`
	if err := os.WriteFile(filepath.Join(cartDir, "eval", "suite.yaml"), []byte(suiteYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	return cartDir
}

func TestTrainCartridgeAdapter_CleanRoomSocketAndDataGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rejects_non_trainable_cartridge", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		nonTrainableYAML := strings.Replace(commentedSoftCartridgeYAML, "trainable: true", "trainable: false", 1)
		cartDir := writeTestForgeCartridge(t, nonTrainableYAML)
		backend := &mockForgeBackend{}

		_, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      backend,
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, ErrCleanRoomViolation) {
			t.Fatalf("expected ErrCleanRoomViolation for trainable=false Cartridge, got %v", err)
		}
		if len(backend.calls) != 0 {
			t.Fatalf("expected 0 container invocations on rejected Cartridge, got %d", len(backend.calls))
		}
	})

	t.Run("rejects_non_clean_room_cartridge", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		nonCleanYAML := strings.Replace(commentedSoftCartridgeYAML, "clean_room: true", "clean_room: false", 1)
		cartDir := writeTestForgeCartridge(t, nonCleanYAML)

		_, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, ErrCleanRoomViolation) {
			t.Fatalf("expected ErrCleanRoomViolation for clean_room=false Cartridge, got %v", err)
		}
	})

	t.Run("rejects_unknown_and_non_permissive_sockets", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		unknownSocketYAML := strings.Replace(commentedSoftCartridgeYAML, "base_socket: qwen3.5-9b-apache2", "base_socket: llama4-70b-custom", 1)
		cartDir := writeTestForgeCartridge(t, unknownSocketYAML)

		_, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, ErrUnknownBaseSocket) {
			t.Fatalf("expected ErrUnknownBaseSocket, got %v", err)
		}

		// Even if an unvalidated in-memory SocketsConfig sneaks in a restricted license,
		// TrainCartridgeAdapter MUST reject it with ErrCleanRoomViolation.
		taintedSockets := &SocketsConfig{
			Version: 1,
			Sockets: []BaseSocketSpec{{
				ID:               "llama4-70b-custom",
				HFRepo:           "meta-llama/Llama-4-70B",
				LocalModelTag:    "llama4:70b",
				License:          provenance.LicenseRestrictedModel,
				TargetModules:    []string{"q_proj", "v_proj"},
				DefaultLoRARank:  16,
				DefaultLoRAAlpha: 32,
				DefaultMaxSeqLen: 4096,
			}},
		}
		_, err = TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Sockets:      taintedSockets,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, ErrCleanRoomViolation) {
			t.Fatalf("expected ErrCleanRoomViolation on non-permissive socket license, got %v", err)
		}
	})

	t.Run("rejects_insufficient_training_data", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
		backend := &mockForgeBackend{}

		// fx.store has 3 unique clean-room lang:go records; requiring 10 must fail closed.
		_, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      backend,
			CartridgeDir: cartDir,
			MinRecords:   10,
		})
		if !errors.Is(err, ErrInsufficientTrainingData) {
			t.Fatalf("expected ErrInsufficientTrainingData, got %v", err)
		}
		if len(backend.calls) != 0 {
			t.Fatalf("expected 0 container calls when MinRecords is unmet, got %d", len(backend.calls))
		}
	})
}

func TestTrainCartridgeAdapter_DryRunOCIArgvAndImageAllowlist(t *testing.T) {
	ctx := context.Background()
	fx := seedCleanRoomTestStore(t)
	cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
	origManifest, err := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	offlineWeightsDir := filepath.Join(t.TempDir(), "qwen3-8b-cached")
	if err := os.MkdirAll(offlineWeightsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("docker_offline_weights_airgapped_dry_run", func(t *testing.T) {
		backend := &mockForgeBackend{}
		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:               fx.store,
			Backend:             backend,
			CartridgeDir:        cartDir,
			Runtime:             "docker",
			OfflineBaseModelDir: offlineWeightsDir,
			MinRecords:          2,
			Epochs:              4,
			LoRARank:            32,
			LoRAAlpha:           64,
			MaxSeqLen:           2048,
			DryRun:              true,
		})
		if err != nil {
			t.Fatalf("DryRun failed: %v", err)
		}
		if !rep.DryRun || rep.Promoted {
			t.Fatalf("unexpected DryRun flags: %+v", rep)
		}
		if len(backend.calls) != 0 {
			t.Fatalf("DryRun MUST NOT invoke ContainerBackend, got %d call(s)", len(backend.calls))
		}
		if !rep.Attestation.CleanRoomVerified || rep.Attestation.RecordCount != 3 {
			t.Fatalf("unexpected DryRun attestation: %+v", rep.Attestation)
		}
		if rep.AdapterRelPath != "adapters/go-forge-specialist-lora.gguf" {
			t.Fatalf("AdapterRelPath = %q", rep.AdapterRelPath)
		}

		args := rep.ContainerArgs
		for _, mustHave := range []string{
			"--rm",
			"--cap-drop=ALL",
			"--security-opt=no-new-privileges",
			"--pids-limit=512",
			"--pull=never",
			"--network=none",
			DefaultForgeImage,
		} {
			if !slices.Contains(args, mustHave) {
				t.Errorf("missing expected OCI arg %q in %v", mustHave, args)
			}
		}
		assertAdjacentArgPair(t, args, "--gpus", "all")
		assertAdjacentArgPair(t, args, "--base-model", "/models/base")
		assertAdjacentArgPair(t, args, "--lora-rank", "32")
		assertAdjacentArgPair(t, args, "--lora-alpha", "64")
		assertAdjacentArgPair(t, args, "--max-seq-len", "2048")
		assertAdjacentArgPair(t, args, "--epochs", "4")

		realOffline, _ := filepath.EvalSymlinks(offlineWeightsDir)
		if !slices.Contains(args, realOffline+":/models/base:ro") {
			t.Errorf("expected read-only offline weights mount %s:/models/base:ro in %v", realOffline, args)
		}

		// Verify cartridge.yaml and adapters/ were not mutated during DryRun.
		afterManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		if string(afterManifest) != string(origManifest) {
			t.Fatal("DryRun unexpectedly modified cartridge.yaml")
		}
		if _, err := os.Stat(filepath.Join(cartDir, "adapters")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("DryRun unexpectedly created adapters/ directory")
		}
	})

	t.Run("podman_online_hf_repo_dry_run", func(t *testing.T) {
		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			CartridgeDir: cartDir,
			Runtime:      "podman",
			DryRun:       true,
		})
		if err != nil {
			t.Fatalf("podman DryRun failed: %v", err)
		}
		assertAdjacentArgPair(t, rep.ContainerArgs, "--device", "nvidia.com/gpu=all")
		assertAdjacentArgPair(t, rep.ContainerArgs, "--base-model", "Qwen/Qwen3.5-9B")
		if slices.Contains(rep.ContainerArgs, "--network=none") {
			t.Fatalf("online HF run without OfflineBaseModelDir should not force --network=none: %v", rep.ContainerArgs)
		}
	})

	t.Run("image_allowlist_flag_injection_and_mount_guards", func(t *testing.T) {
		if _, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			CartridgeDir: cartDir,
			ForgeImage:   "evil.registry.io/miner:latest",
			DryRun:       true,
		}); !errors.Is(err, ErrForgeImageNotAllowed) {
			t.Fatalf("expected ErrForgeImageNotAllowed on unlisted image, got %v", err)
		}

		if _, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			CartridgeDir: cartDir,
			ForgeImage:   "--privileged",
			DryRun:       true,
		}); !errors.Is(err, ErrForgeImageNotAllowed) {
			t.Fatalf("expected ErrForgeImageNotAllowed on leading-dash image flag injection, got %v", err)
		}

		// Extending allowlist via GALT_TRAIN_ALLOWED_IMAGES permits custom enterprise image.
		t.Setenv("GALT_TRAIN_ALLOWED_IMAGES", "registry.homelab.local/galt-train-qlora:cu128")
		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			CartridgeDir: cartDir,
			ForgeImage:   "registry.homelab.local/galt-train-qlora:cu128",
			DryRun:       true,
		})
		if err != nil || rep.ForgeImage != "registry.homelab.local/galt-train-qlora:cu128" {
			t.Fatalf("expected GALT_TRAIN_ALLOWED_IMAGES image to pass DryRun, got rep=%+v err=%v", rep, err)
		}

		// Mount path containing ':' or ',' must be rejected to block volume option injection.
		badColonDir := filepath.Join(t.TempDir(), "bad:weights")
		if err := os.MkdirAll(badColonDir, 0o755); err == nil {
			if _, err := TrainCartridgeAdapter(ctx, TrainOptions{
				Store:               fx.store,
				CartridgeDir:        cartDir,
				OfflineBaseModelDir: badColonDir,
				DryRun:              true,
			}); err == nil {
				t.Fatal("expectedOfflineBaseModelDir containing ':' to be rejected")
			}
		}
	})
}

// buildForgeEvalHarness spins up an in-process httptest server speaking BOTH
// llama.cpp's GET/POST /lora-adapters AND OpenAI /v1/chat/completions, wired to
// a real Evaluator + ExecRunner so dynamic LoRA activation (scale=0.0 vs 1.0)
// drives deterministic A/B/C benchmark outcomes!
//
// mode controls how the simulated newly trained LoRA adapter behaves at scale=1.0:
//   - "improve":   baseline=0/2 (0%), soft=1/2 (50%), adapter=2/2 (100%) -> PASSES gate!
//   - "degrade":   baseline=0/2 (0%), soft=1/2 (50%), adapter=0/2 (0%)   -> REJECTED!
//   - "swap_fail": baseline=0/2 (0%), soft=1/2 (case-1 pass), adapter=1/2 (case-1 FAIL, case-2 pass) -> REJECTED on zero-regression rule!
func buildForgeEvalHarness(t *testing.T, st *store.SQLite, adapterSlotFile, mode string) *eval.Evaluator {
	t.Helper()
	ctx := context.Background()

	var mu sync.Mutex
	activeLoRAScale := float64(0.0)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/lora-adapters":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"id": 0, "path": "/models/adapters/" + adapterSlotFile, "scale": activeLoRAScale},
				})
				return
			}
			body, _ := io.ReadAll(r.Body)
			var updates []struct {
				ID    int     `json:"id"`
				Scale float64 `json:"scale"`
			}
			if err := json.Unmarshal(body, &updates); err == nil {
				mu.Lock()
				for _, u := range updates {
					if u.ID == 0 {
						activeLoRAScale = u.Scale
					}
				}
				mu.Unlock()
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
			return

		case "/v1/chat/completions":
			var req struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &req)

			mu.Lock()
			loraOn := activeLoRAScale >= 0.5
			mu.Unlock()

			hasSystem := len(req.Messages) > 0 && req.Messages[0].Role == "system" && strings.TrimSpace(req.Messages[0].Content) != ""
			var userMsg string
			toolTurns := 0
			for _, m := range req.Messages {
				if m.Role == "user" && userMsg == "" {
					userMsg = m.Content
				}
				if m.Role == "tool" {
					toolTurns++
				}
			}

			isCase1 := strings.Contains(userMsg, "case-1-core")
			shouldSolve := false
			promptToks := 300
			outputToks := 60

			switch {
			case !hasSystem && !loraOn:
				// Unadapted Base Socket (0/2 pass, 360 tokens/case).
				shouldSolve = false
			case hasSystem && !loraOn:
				// Soft Cartridge (1/2 pass: solves case-1-core, misses case-2-advanced; 220 tokens/case).
				promptToks = 180
				outputToks = 40
				shouldSolve = isCase1
			case hasSystem && loraOn:
				// Newly trained QLoRA Adapter Cartridge (compact 140 tokens/case).
				promptToks = 110
				outputToks = 30
				switch mode {
				case "improve":
					shouldSolve = true // 2/2 pass!
				case "degrade":
					shouldSolve = false // 0/2 pass!
				case "swap_fail":
					// Tied 50% aggregate pass rate, but regresses case-1-core!
					shouldSolve = !isCase1
				}
			}

			if toolTurns == 0 && shouldSolve {
				marker := "SOLVED_CASE_2\n"
				oldText := "INITIAL_BROKEN_2\n"
				if isCase1 {
					marker = "SOLVED_CASE_1\n"
					oldText = "INITIAL_BROKEN_1\n"
				}
				toolArgs, _ := json.Marshal(map[string]any{
					"path":              "answer.txt",
					"old_text":          oldText,
					"new_text":          marker,
					"create_if_missing": false,
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model": "qwen3.5:9b",
					"choices": []map[string]any{{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "call_edit_1",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": string(toolArgs),
								},
							}},
						},
					}},
					"usage": map[string]any{
						"prompt_tokens":     promptToks,
						"completion_tokens": outputToks,
					},
				})
				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3.5:9b",
				"choices": []map[string]any{{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": "Completed task.",
					},
				}},
				"usage": map[string]any{
					"prompt_tokens":     promptToks,
					"completion_tokens": outputToks,
				},
			})
			return

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	fileCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal: "insightforge_local",
			EmbedModel:   "qwen3-embedding:0.6b",
			EmbedDim:     4,
		},
		Providers: []providers.ProviderSpec{{
			ID:           "insightforge_local",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "qwen3.5:9b",
		}},
	}
	rec, err := fileCfg.Providers[0].ToStoreRecord()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProvider(ctx, rec); err != nil {
		t.Fatal(err)
	}
	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		StoreRecords: map[string]store.ProviderRecord{rec.ID: rec},
	})
	if err != nil {
		t.Fatal(err)
	}

	ev, err := eval.New(eval.Config{
		Store:    st,
		Registry: reg,
		Verifier: verify.NewExecRunner(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestTrainCartridgeAdapter_PromoteGatePassCommentPreservationAndRejections(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("passing_promotion_gate_upgrades_manifest_preserving_comments", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
		ev := buildForgeEvalHarness(t, fx.store, "go-forge-specialist-lora.gguf", "improve")

		backend := &mockForgeBackend{}
		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Evaluator:    ev,
			Backend:      backend,
			CartridgeDir: cartDir,
			Promote:      true,
		})
		if err != nil {
			t.Fatalf("TrainCartridgeAdapter(Promote=true) failed: %v", err)
		}
		if !rep.Promoted {
			t.Fatalf("expected Promoted=true, got report=%+v", rep)
		}
		if rep.AdapterGGUFHeader.Version != 3 || rep.AdapterGGUFHeader.TensorCount != 8 {
			t.Fatalf("unexpected GGUF header: %+v", rep.AdapterGGUFHeader)
		}

		// Verify installed GGUF SHA-256 matches report.AdapterSHA256.
		installedBytes, err := os.ReadFile(rep.AdapterAbsPath)
		if err != nil {
			t.Fatalf("read installed GGUF %q: %v", rep.AdapterAbsPath, err)
		}
		wantSum := sha256.Sum256(installedBytes)
		if rep.AdapterSHA256 != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("AdapterSHA256 = %s, want %x", rep.AdapterSHA256, wantSum)
		}

		// Reload Cartridge via cartridge.Load + AdapterGGUFPath to confirm full schema & GGUF validity.
		upgradedCart, err := cartridge.Load(cartDir)
		if err != nil {
			t.Fatalf("cartridge.Load after promotion: %v", err)
		}
		if upgradedCart.Manifest.Runtime.Mode != cartridge.ModeAdapter {
			t.Fatalf("Runtime.Mode = %q, want %q", upgradedCart.Manifest.Runtime.Mode, cartridge.ModeAdapter)
		}
		if upgradedCart.Manifest.Runtime.AdapterGGUF != "adapters/go-forge-specialist-lora.gguf" {
			t.Fatalf("Runtime.AdapterGGUF = %q", upgradedCart.Manifest.Runtime.AdapterGGUF)
		}
		resolvedGGUF, hasGGUF, err := upgradedCart.AdapterGGUFPath()
		if err != nil || !hasGGUF || resolvedGGUF != rep.AdapterAbsPath {
			t.Fatalf("AdapterGGUFPath = (%q, %v, %v), want %q", resolvedGGUF, hasGGUF, err, rep.AdapterAbsPath)
		}

		// Verify all human YAML comments and flow-style command arrays survived AST promotion!
		rawPromoted, err := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		promotedText := string(rawPromoted)
		for _, mustPreserve := range []string{
			"# Top-of-file human architectural comment that MUST survive promotion!",
			"# Keep mode comment intact after promotion",
			"# inline mode comment",
			"# inline adapter path comment",
			"# Inline tools comment that MUST remain untouched",
			"# Flow-style argv array MUST stay flow-style!",
			`cmd: ["grep", "-q", "VERIFIED_CLEAN_ANSWER", "answer.txt"]`,
			"# Metric comments MUST survive AST updates",
			"mode: adapter",
			"adapter_gguf: adapters/go-forge-specialist-lora.gguf",
			"baseline_pass_rate: 0.0",
			"cartridge_pass_rate: 1.0",
		} {
			if !strings.Contains(promotedText, mustPreserve) {
				t.Errorf("promoted cartridge.yaml lost expected content %q:\n%s", mustPreserve, promotedText)
			}
		}
	})

	t.Run("failing_promotion_gate_lower_pass_rate_leaves_manifest_soft", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
		origManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		ev := buildForgeEvalHarness(t, fx.store, "go-forge-specialist-lora.gguf", "degrade")

		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Evaluator:    ev,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
			Promote:      true,
		})
		if !errors.Is(err, ErrPromotionRejected) {
			t.Fatalf("expected ErrPromotionRejected, got %v", err)
		}
		if rep.Promoted {
			t.Fatalf("expected rep.Promoted=false on rejected adapter")
		}

		afterManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		if string(afterManifest) != string(origManifest) {
			t.Fatalf("rejected promotion MUST NOT modify cartridge.yaml!\ngot:\n%s", string(afterManifest))
		}
	})

	t.Run("failing_promotion_gate_per_case_regression_at_equal_pass_rate_leaves_manifest_soft", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
		origManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		ev := buildForgeEvalHarness(t, fx.store, "go-forge-specialist-lora.gguf", "swap_fail")

		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Evaluator:    ev,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
			Promote:      true,
		})
		if !errors.Is(err, ErrPromotionRejected) {
			t.Fatalf("expected ErrPromotionRejected on per-case regression, got %v", err)
		}
		if rep.Promoted || !strings.Contains(rep.PromotionNotes, "case-1-core") {
			t.Fatalf("expected case-1-core regression note, got Promoted=%v Notes=%q", rep.Promoted, rep.PromotionNotes)
		}

		afterManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		if string(afterManifest) != string(origManifest) {
			t.Fatal("rejected promotion mutated cartridge.yaml")
		}
	})

	t.Run("rejects_promotion_when_eval_provider_lacks_live_lora_adapters", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)
		origManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))

		// Stand up an Ollama-style OpenAI endpoint that returns HTTP 404 on /lora-adapters.
		noLoRASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/chat/completions" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"model":"qwen3.5:9b","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":5}}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer noLoRASrv.Close()

		fileCfg := &providers.FileConfig{
			Version:  1,
			Defaults: providers.DefaultsConfig{PrimaryLocal: "ollama_no_lora", EmbedModel: "m", EmbedDim: 4},
			Providers: []providers.ProviderSpec{{
				ID:           "ollama_no_lora",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      noLoRASrv.URL + "/v1",
				DefaultModel: "qwen3.5:9b",
			}},
		}
		rec, _ := fileCfg.Providers[0].ToStoreRecord()
		_ = fx.store.UpsertProvider(ctx, rec)
		reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
			StoreRecords: map[string]store.ProviderRecord{rec.ID: rec},
		})
		if err != nil {
			t.Fatal(err)
		}
		noLoRAEval, err := eval.New(eval.Config{
			Store:    fx.store,
			Registry: reg,
			Verifier: verify.NewExecRunner(),
		})
		if err != nil {
			t.Fatal(err)
		}

		rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Evaluator:    noLoRAEval,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
			Promote:      true,
		})
		if !errors.Is(err, ErrPromotionRejected) {
			t.Fatalf("expected ErrPromotionRejected when eval provider returns 404 on /lora-adapters, got %v", err)
		}
		if rep.Promoted {
			t.Fatal("expected Promoted=false when /lora-adapters is unsupported")
		}
		afterManifest, _ := os.ReadFile(filepath.Join(cartDir, "cartridge.yaml"))
		if string(afterManifest) != string(origManifest) {
			t.Fatal("rejected promotion mutated cartridge.yaml")
		}
	})

	t.Run("rejects_corrupt_gguf_and_symlinked_adapters_dir", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)
		cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)

		corruptBackend := &mockForgeBackend{
			emitFunc: func(req ContainerTrainRequest) error {
				return os.WriteFile(
					filepath.Join(req.OutputDir, req.AdapterFileName),
					[]byte("NOT_A_GGUF_BINARY_PAYLOAD_HEADER"),
					0o644,
				)
			},
		}
		_, err := TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      corruptBackend,
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, cartridge.ErrInvalidGGUF) {
			t.Fatalf("expected cartridge.ErrInvalidGGUF on corrupt GGUF output, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(cartDir, "adapters", "go-forge-specialist-lora.gguf")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("corrupt GGUF file must never be installed into <cartDir>/adapters/")
		}

		// Symlinked <cartDir>/adapters -> outside directory MUST fail closed!
		outsideDir := t.TempDir()
		_ = os.RemoveAll(filepath.Join(cartDir, "adapters"))
		if err := os.Symlink(outsideDir, filepath.Join(cartDir, "adapters")); err != nil {
			t.Fatal(err)
		}
		_, err = TrainCartridgeAdapter(ctx, TrainOptions{
			Store:        fx.store,
			Backend:      &mockForgeBackend{},
			CartridgeDir: cartDir,
		})
		if !errors.Is(err, cartridge.ErrPathEscapesCartridge) {
			t.Fatalf("expected cartridge.ErrPathEscapesCartridge on symlinked adapters/ dir, got %v", err)
		}
	})
}

func TestOCIGPUTrainer_MockRuntimeAndSingleContainerCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := seedCleanRoomTestStore(t)
	cartDir := writeTestForgeCartridge(t, commentedSoftCartridgeYAML)

	logFile := filepath.Join(t.TempDir(), "oci_invocations.log")
	mockDocker := filepath.Join(t.TempDir(), "mock-docker.sh")
	script := `#!/bin/sh
echo "$@" >> "` + logFile + `"
out_dir=""
adapter_name=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-v" ]; then
    case "$arg" in
      *:/output:rw) out_dir="${arg%:/output:rw}" ;;
    esac
  fi
  if [ "$prev" = "--adapter-name" ]; then
    adapter_name="$arg"
  fi
  prev="$arg"
done
if [ "$1" = "run" ] && [ -n "$out_dir" ] && [ -n "$adapter_name" ]; then
  python3 -c '
import struct, sys
with open(sys.argv[1], "wb") as f:
    f.write(b"GGUF" + struct.pack("<IQQ", 3, 4, 1) + b"\x00" * 16)
' "$out_dir/$adapter_name.gguf" 2>/dev/null || printf 'GGUF\003\000\000\000\004\000\000\000\000\000\000\000\001\000\000\000\000\000\000\000extra' > "$out_dir/$adapter_name.gguf"
fi
exit 0
`
	if err := os.WriteFile(mockDocker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	oci := NewOCIGPUTrainer(OCIGPUTrainerConfig{
		RuntimePaths: map[string]string{"docker": mockDocker},
	})
	rep, err := TrainCartridgeAdapter(ctx, TrainOptions{
		Store:        fx.store,
		Backend:      oci,
		CartridgeDir: cartDir,
	})
	if err != nil {
		t.Fatalf("TrainCartridgeAdapter with OCIGPUTrainer mock script: %v", err)
	}
	if rep.AdapterGGUFHeader.Version != 3 || rep.AdapterSHA256 == "" {
		t.Fatalf("unexpected installed GGUF report: %+v", rep)
	}
	logged, _ := os.ReadFile(logFile)
	if strings.Contains(string(logged), "prune") {
		t.Fatalf("SAFETY VIOLATION: OCIGPUTrainer invoked prune: %s", string(logged))
	}
	if !strings.Contains(string(logged), "--gpus all") || !strings.Contains(string(logged), "--cap-drop=ALL") {
		t.Fatalf("expected hardened GPU docker flags in invocation log, got: %s", string(logged))
	}

	// Verify timeout/cancellation kills the client process group and invokes
	// single-container `rm -f <containerName>` (never `system prune`).
	timeoutLog := filepath.Join(t.TempDir(), "oci_timeout.log")
	slowDocker := filepath.Join(t.TempDir(), "slow-docker.sh")
	slowScript := "#!/bin/sh\necho \"$@\" >> \"" + timeoutLog + "\"\nif [ \"$1\" = \"run\" ]; then sleep 10; fi\nexit 0\n"
	if err := os.WriteFile(slowDocker, []byte(slowScript), 0o755); err != nil {
		t.Fatal(err)
	}
	slowOCI := NewOCIGPUTrainer(OCIGPUTrainerConfig{
		RuntimePaths: map[string]string{"docker": slowDocker},
		WaitDelay:    100 * time.Millisecond,
	})
	shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	_, err = TrainCartridgeAdapter(shortCtx, TrainOptions{
		Store:        fx.store,
		Backend:      slowOCI,
		CartridgeDir: cartDir,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on hung GPU container, got %v", err)
	}
	rawTimeoutLog, _ := os.ReadFile(timeoutLog)
	timeoutText := string(rawTimeoutLog)
	if !strings.Contains(timeoutText, "rm -f galt-train-") {
		t.Fatalf("expected single-container rm -f galt-train-* cleanup on timeout, got:\n%s", timeoutText)
	}
	if strings.Contains(timeoutText, "prune") {
		t.Fatalf("SAFETY VIOLATION: timeout cleanup invoked prune:\n%s", timeoutText)
	}
}

func TestTrainQLoRAPythonScript_StdlibCleanRoomPreflightGuard(t *testing.T) {
	t.Parallel()
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found on host; skipping stdlib preflight check")
	}

	scriptPath := filepath.Join("..", "..", "hack", "galt-qlora", "train_qlora.py")

	// 1. AST + compile() check guarantees zero syntax errors without writing __pycache__ into the repo.
	compileCmd := exec.Command(
		pyBin, "-B", "-c",
		"import pathlib, sys; src = pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'); compile(src, sys.argv[1], 'exec')",
		scriptPath,
	)
	if out, err := compileCmd.CombinedOutput(); err != nil {
		t.Fatalf("python3 compile(train_qlora.py) failed: %v\n%s", err, string(out))
	}

	// 2. Step 1 pre-flight guards must reject tampered SHA-256, non-clean-room
	// attestation, disallowed licenses, and empty record_count with non-zero exit.
	ctx := context.Background()
	fx := seedCleanRoomTestStore(t)
	dsDir := filepath.Join(t.TempDir(), "ds")
	if _, err := ExportTrainingDataset(ctx, ExportOptions{
		Store:          fx.store,
		OutDir:         dsDir,
		Format:         FormatChatML,
		CapabilityTag:  "lang:go",
		IncludeRecipes: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Tamper chatml_train.jsonl after attestation.json was sealed -> MUST abort exit != 0!
	f, err := os.OpenFile(filepath.Join(dsDir, "chatml_train.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("\n")
	_ = f.Close()

	runTampered := exec.Command(
		pyBin, "-B", scriptPath,
		"--dataset-dir", dsDir,
		"--base-model", "Qwen/Qwen3-8B",
		"--output-dir", t.TempDir(),
	)
	out, err := runTampered.CombinedOutput()
	if err == nil {
		t.Fatalf("expected train_qlora.py preflight to reject tampered dataset SHA-256, but exited 0:\n%s", string(out))
	}
	if !strings.Contains(string(out), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error from train_qlora.py, got:\n%s", string(out))
	}

	// Disallowed license in attestation.json -> MUST abort exit != 0!
	badLicDir := filepath.Join(t.TempDir(), "bad_lic_ds")
	if err := os.MkdirAll(badLicDir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"}],"source_license":"Proprietary-NoTrain"}` + "\n")
	sum := sha256.Sum256(payload)
	_ = os.WriteFile(filepath.Join(badLicDir, "chatml_train.jsonl"), payload, 0o600)
	badAtt, _ := json.Marshal(AttestationManifest{
		SchemaVersion:     1,
		Format:            FormatChatML,
		DatasetFile:       "chatml_train.jsonl",
		DatasetSHA256:     hex.EncodeToString(sum[:]),
		DatasetBytes:      int64(len(payload)),
		RecordCount:       1,
		LicenseCounts:     map[string]int{"Proprietary-NoTrain": 1},
		CleanRoomVerified: true,
	})
	_ = os.WriteFile(filepath.Join(badLicDir, AttestationFileName), badAtt, 0o600)

	runBadLic := exec.Command(
		pyBin, "-B", scriptPath,
		"--dataset-dir", badLicDir,
		"--base-model", "Qwen/Qwen3-8B",
		"--output-dir", t.TempDir(),
	)
	outLic, err := runBadLic.CombinedOutput()
	if err == nil || !strings.Contains(string(outLic), "disallowed non-clean-room license") {
		t.Fatalf("expected disallowed license rejection from train_qlora.py, err=%v out=%s", err, string(outLic))
	}
}

func assertAdjacentArgPair(t *testing.T, args []string, flag, wantVal string) {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == wantVal {
			return
		}
	}
	t.Errorf("expected adjacent pair (%q, %q) in args: %v", flag, wantVal, args)
}
