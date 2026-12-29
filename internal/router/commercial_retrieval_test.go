package router_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

func buildTestEncryptedCommercialBundle(
	t *testing.T,
	dir string,
	embedModel string,
	embedDim int,
	vecs [][]float32,
) (bundlePath string, cfgDir string, extraPubs map[string]ed25519.PublicKey) {
	t.Helper()
	srcDir := filepath.Join(dir, "pro-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	manifest := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: pro-operator-migrations\n" +
		"  version: 0.2.0\n" +
		"  capability_tag: pro:operator-migrations\n" +
		"  description: Zero-deletion operator migration pack.\n" +
		"  license: GaltOps-Commercial\n" +
		"runtime:\n" +
		"  mode: soft\n" +
		"  base_socket: qwen3.5-9b-apache2\n" +
		"provenance:\n" +
		"  clean_room: false\n" +
		"  source_license: GaltOps-Commercial\n" +
		"  trainable: false\n" +
		"prompt:\n" +
		"  system_file: system.md\n" +
		"recipes:\n" +
		"  seed_file: recipes.jsonl\n"
	_ = os.WriteFile(filepath.Join(srcDir, "cartridge.yaml"), []byte(manifest), 0o644)
	_ = os.WriteFile(filepath.Join(srcDir, "system.md"), []byte("Commercial operator migration prompt.\n"), 0o644)
	recipes := `{"title":"CloudNativePG zero-deletion migration","intent":"Migrate CloudNativePG Postgres Cluster CRs from Helm to Tanka","capability_tag":"pro:operator-migrations","lang_stack":"kubernetes,tanka,cnpg","solution_pattern":"SSA apply clusters.postgresql.cnpg.io and detach Helm secrets.","source_license":"GaltOps-Commercial","trainable":false}` + "\n" +
		`{"title":"GitHub ARC RunnerScaleSet SSA migration","intent":"Migrate GitHub Actions RunnerScaleSet >262KiB CRDs","capability_tag":"pro:operator-migrations","lang_stack":"kubernetes,tanka,arc","solution_pattern":"Apply >262KiB CRD via --server-side --force-conflicts.","source_license":"GaltOps-Commercial","trainable":false}` + "\n"
	_ = os.WriteFile(filepath.Join(srcDir, "recipes.jsonl"), []byte(recipes), 0o644)

	privTok, pubTok, err := cartridge.GenerateEd25519SigningKeyPair("galtops-router-test")
	if err != nil {
		t.Fatalf("GenerateEd25519SigningKeyPair: %v", err)
	}
	sigID, sigPriv, _ := cartridge.ParseEd25519PrivateKeyToken(privTok)
	_, sigPub, _ := brand.ParseEd25519PublicKeyToken(pubTok)
	extraPubs = map[string]ed25519.PublicKey{sigID: sigPub}

	cfgDir = filepath.Join(dir, "cfg")
	custKP, err := cartridge.GenerateCustomerX25519Key()
	if err != nil {
		t.Fatalf("GenerateCustomerX25519Key: %v", err)
	}
	if err := cartridge.AppendCustomerKeyFile(filepath.Join(cfgDir, "cartridge.key"), custKP); err != nil {
		t.Fatalf("AppendCustomerKeyFile: %v", err)
	}

	cartsDir := filepath.Join(cfgDir, "cartridges")
	bundlePath = filepath.Join(cartsDir, "pro-operator-migrations.cartridge.enc")
	if _, err := cartridge.PackEncryptedBundle(srcDir, bundlePath, cartridge.PackEncryptedOptions{
		CustomerPublicKey:  custKP.PublicToken(),
		SigningKeyID:       sigID,
		SigningPrivateKey:  sigPriv,
		LicenseeID:         "design-partner-1",
		BundleSerial:       "galt-2026-000555",
		EmbeddingModel:     embedModel,
		EmbeddingDim:       embedDim,
		PrecomputedVectors: vecs,
	}); err != nil {
		t.Fatalf("PackEncryptedBundle: %v", err)
	}
	return bundlePath, cfgDir, extraPubs
}

func TestCommercialInRAMRetrievalModesAndProvenanceAudit(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	var batchDocEmbedCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/embeddings":
			var body struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Input) > 1 {
				batchDocEmbedCalls.Add(1)
			}
			type embItem struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			items := make([]embItem, len(body.Input))
			for i, txt := range body.Input {
				low := strings.ToLower(txt)
				vec := []float32{0, 1, 0, 0}
				if strings.Contains(low, "cloudnativepg") || strings.Contains(low, "postgres") {
					vec = []float32{1, 0, 0, 0}
				}
				items[i] = embItem{Index: i, Embedding: vec}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": items})

		case "/v1/chat/completions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3.8:27b",
				"choices": []map[string]any{
					{"message": map[string]any{"role": "assistant", "content": "migrated operator cleanly"}},
				},
				"usage": map[string]any{"prompt_tokens": 64, "completion_tokens": 32, "total_tokens": 96},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Bundle pre-computed with "qwen3-embedding:0.6b" (dim 4), while customer runs "nomic-embed-text" (dim 4) -> MISMATCH!
	preVecs := [][]float32{
		{1, 0, 0, 0},
		{0, 1, 0, 0},
	}
	_, cfgDir, extraPubs := buildTestEncryptedCommercialBundle(t, tmp, "qwen3-embedding:0.6b", 4, preVecs)

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(cfgDir, "store.db"),
		EmbedModel: "nomic-embed-text",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	_ = st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "ollama_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	})

	fileCfg, err := providers.ParseConfig([]byte(`
version: 1
defaults:
  primary_local: ollama_local
  embed_provider: ollama_local
  embed_model: nomic-embed-text
  embed_dim: 4
providers:
  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: ` + srv.URL + `/v1
    default_model: qwen3.8:27b
    embed_model: nomic-embed-text
`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	rt, err := router.New(router.Config{
		Store:                    st,
		Registry:                 reg,
		CartridgeDirs:            []string{filepath.Join(cfgDir, "cartridges")},
		ConfigDir:                cfgDir,
		ExtraSigningPublicKeys:   extraPubs,
		CommercialReembedTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	// 1. Single-shot CLI (`AllowLazyCommercialReembed: false`): MUST use instant in-RAM BM25F
	//    with ZERO document batch-embed calls, zero execution_recipes FK failures, and stamp GaltOps-Commercial!
	resSingle, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:              "pro:operator-migrations",
		Prompt:                     "Migrate CloudNativePG Postgres Cluster CRs from Helm to Tanka",
		AllowLazyCommercialReembed: false,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(single-shot): %v", err)
	}
	if batchDocEmbedCalls.Load() != 0 {
		t.Fatalf("single-shot run should perform 0 doc re-embeds on mismatch, got %d", batchDocEmbedCalls.Load())
	}
	if len(resSingle.Plan.CacheHits) == 0 || !strings.Contains(resSingle.Plan.CacheHits[0].Recipe.Title, "CloudNativePG") {
		t.Fatalf("expected in-RAM BM25F hit on CloudNativePG, got: %+v", resSingle.Plan.CacheHits)
	}
	if resSingle.Final.Execution.Trainable ||
		resSingle.Final.Execution.SourceLicense != provenance.LicenseGaltOpsCommercial ||
		resSingle.Final.Execution.CommercialCartridgeRef != "pro-operator-migrations@0.2.0" ||
		resSingle.Final.Execution.CommercialBundleSerial != "galt-2026-000555" {
		t.Fatalf("unexpected execution provenance on commercial run: %+v", resSingle.Final.Execution)
	}

	// 2. Long-lived session (`AllowLazyCommercialReembed: true`): batch-embeds once in RAM and caches for subsequent turns!
	resLong1, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:              "pro:operator-migrations",
		Prompt:                     "Migrate CloudNativePG Postgres Cluster CRs",
		AllowLazyCommercialReembed: true,
	})
	if err != nil {
		t.Fatalf("RouteAndRun(long-lived 1): %v", err)
	}
	if batchDocEmbedCalls.Load() != 1 || resLong1.Plan.CacheHits[0].VecRank != 1 {
		t.Fatalf("expected 1 lazy in-RAM doc batch embed + VecRank=1, got embeds=%d hits=%+v",
			batchDocEmbedCalls.Load(), resLong1.Plan.CacheHits)
	}

	// Second turn in the same session hits `ephemeralVecCache` with ZERO extra doc embeds!
	if _, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:              "pro:operator-migrations",
		Prompt:                     "Migrate RunnerScaleSet CRD",
		AllowLazyCommercialReembed: true,
	}); err != nil {
		t.Fatalf("RouteAndRun(long-lived 2): %v", err)
	}
	if batchDocEmbedCalls.Load() != 1 {
		t.Fatalf("expected ephemeralVecCache hit (1 total doc batch embed), got %d", batchDocEmbedCalls.Load())
	}

	// Zero vendor recipes were written to SQLite store.db!
	dbHits, err := st.SearchRecipes(ctx, store.SearchQuery{Text: "CloudNativePG", Limit: 10})
	if err != nil || len(dbHits) != 0 {
		t.Fatalf("expected 0 vendor recipes in store.db, got %d (err=%v)", len(dbHits), err)
	}
}
