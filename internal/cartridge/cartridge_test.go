package cartridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

func TestLoadRealLangGoCartridgeAndDiscoverByTag(t *testing.T) {
	t.Parallel()

	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	cart, err := Load(langGoDir)
	if err != nil {
		t.Fatalf("Load(%q) unexpected error: %v", langGoDir, err)
	}

	if cart.Manifest.APIVersion != brand.CartridgeAPIVersion {
		t.Fatalf("APIVersion = %q, want %q", cart.Manifest.APIVersion, brand.CartridgeAPIVersion)
	}
	if cart.Manifest.Kind != brand.CartridgeKind {
		t.Fatalf("Kind = %q, want %q", cart.Manifest.Kind, brand.CartridgeKind)
	}

	meta := cart.Manifest.Metadata
	if meta.Name != "lang-go" || meta.Version != "0.1.0" || meta.CapabilityTag != "lang:go" || meta.License != "Apache-2.0" {
		t.Fatalf("unexpected Metadata: %+v", meta)
	}
	if meta.Description == "" {
		t.Fatal("expected non-empty metadata.description")
	}
	if len(meta.Authors) != 1 || meta.Authors[0].Name != "community" {
		t.Fatalf("unexpected Authors: %+v", meta.Authors)
	}

	rt := cart.Manifest.Runtime
	if rt.Mode != ModeSoft || rt.BaseSocket != "qwen3.5-9b-apache2" || rt.MinContextTokens != 16384 {
		t.Fatalf("unexpected Runtime: %+v", rt)
	}
	if len(rt.PreferredLocalModels) != 3 || rt.PreferredLocalModels[0] != "qwen3.5:9b" {
		t.Fatalf("unexpected PreferredLocalModels: %+v", rt.PreferredLocalModels)
	}
	if !cart.EscalationAllowed() {
		t.Fatal("expected EscalationAllowed() == true")
	}

	prov := cart.Manifest.Provenance
	if !prov.CleanRoom || prov.SourceLicense != "Apache-2.0" || !prov.Trainable {
		t.Fatalf("unexpected Provenance: %+v", prov)
	}

	if cart.Manifest.Prompt.SystemFile != "system.md" {
		t.Fatalf("SystemFile = %q, want system.md", cart.Manifest.Prompt.SystemFile)
	}
	if got := cart.EffectiveMaxRecipeHints(); got != 3 {
		t.Fatalf("EffectiveMaxRecipeHints() = %d, want 3", got)
	}
	if cart.Manifest.Recipes.SeedFile != "recipes.jsonl" {
		t.Fatalf("SeedFile = %q, want recipes.jsonl", cart.Manifest.Recipes.SeedFile)
	}
	if cart.Manifest.Tools.MCPConfig != "tools.mcp.json" {
		t.Fatalf("MCPConfig = %q, want tools.mcp.json", cart.Manifest.Tools.MCPConfig)
	}

	ver := cart.Manifest.Verification
	if ver.Sandbox != SandboxNone || len(ver.Commands) != 3 {
		t.Fatalf("unexpected Verification: %+v", ver)
	}
	if ver.Commands[0].Name != "gofmt" || !ver.Commands[0].IsRequired() {
		t.Fatalf("unexpected verification command[0]: %+v", ver.Commands[0])
	}
	if ver.Commands[1].Name != "go-vet" || !ver.Commands[1].IsRequired() {
		t.Fatalf("unexpected verification command[1]: %+v", ver.Commands[1])
	}
	if ver.Commands[2].Name != "go-test-race" || len(ver.Commands[2].Cmd) < 3 || !ver.Commands[2].IsRequired() {
		t.Fatalf("unexpected verification command[2]: %+v", ver.Commands[2])
	}

	if cart.Manifest.Eval.SuiteDir != "eval/" || len(cart.Manifest.Eval.Metrics) != 3 {
		t.Fatalf("unexpected Eval section: %+v", cart.Manifest.Eval)
	}

	if !strings.Contains(cart.SystemPrompt, "focused Go engineering specialist") {
		t.Fatalf("unexpected SystemPrompt: %q", cart.SystemPrompt)
	}
	if len(cart.SeedRecipes) != 2 {
		t.Fatalf("len(SeedRecipes) = %d, want 2", len(cart.SeedRecipes))
	}
	if cart.SeedRecipes[0].Title != "Wrap errors with context" || cart.SeedRecipes[0].CapabilityTag != "lang:go" {
		t.Fatalf("unexpected SeedRecipes[0]: %+v", cart.SeedRecipes[0])
	}
	if cart.SeedRecipes[1].Title != "Context-bounded os/exec call" || !cart.SeedRecipes[1].Trainable {
		t.Fatalf("unexpected SeedRecipes[1]: %+v", cart.SeedRecipes[1])
	}

	// Discover via parent directory ("../../cartridges") and ignore missing higher-priority dirs.
	parentDir := filepath.Join("..", "..", "cartridges")
	discovered, err := DiscoverByTag([]string{filepath.Join(t.TempDir(), "nonexistent"), parentDir}, "lang:go")
	if err != nil {
		t.Fatalf("DiscoverByTag parent dir failed: %v", err)
	}
	if discovered.Name() != "lang-go" || discovered.CapabilityTag() != "lang:go" {
		t.Fatalf("unexpected discovered cartridge: %+v", discovered.Manifest.Metadata)
	}

	// Discover via direct Cartridge directory.
	direct, err := DiscoverByTag([]string{langGoDir}, "lang:go")
	if err != nil {
		t.Fatalf("DiscoverByTag direct dir failed: %v", err)
	}
	if direct.Name() != "lang-go" {
		t.Fatalf("direct discovered Name() = %q, want lang-go", direct.Name())
	}

	// Missing capability tag returns ErrCartridgeNotFound.
	_, err = DiscoverByTag([]string{parentDir}, "lang:cobol")
	if !errors.Is(err, ErrCartridgeNotFound) {
		t.Fatalf("DiscoverByTag missing tag err = %v, want ErrCartridgeNotFound", err)
	}
}

func TestManifestDefaultsForPointerFields(t *testing.T) {
	t.Parallel()

	// Omitted escalation_allowed -> true; omitted max_recipe_hints -> 3.
	omittedYAML := `
apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: minimal
  version: 0.1.0
  capability_tag: test:min
  description: Minimal valid manifest
  license: MIT
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
provenance:
  clean_room: true
  source_license: MIT
  trainable: false
prompt:
  system_file: system.md
`
	m1, err := ParseManifest([]byte(omittedYAML))
	if err != nil {
		t.Fatalf("ParseManifest omitted defaults failed: %v", err)
	}
	if !m1.EscalationAllowed() {
		t.Fatal("expected omitted escalation_allowed to default to true")
	}
	if got := m1.EffectiveMaxRecipeHints(); got != 3 {
		t.Fatalf("EffectiveMaxRecipeHints() = %d, want 3", got)
	}

	// Explicit escalation_allowed: false and max_recipe_hints: 0 must NOT be overwritten by defaults.
	explicitZeroYAML := `
apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: explicit-zero
  version: 0.1.0
  capability_tag: test:zero
  description: Explicit false and zero values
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
  max_recipe_hints: 0
`
	m2, err := ParseManifest([]byte(explicitZeroYAML))
	if err != nil {
		t.Fatalf("ParseManifest explicit zero failed: %v", err)
	}
	if m2.EscalationAllowed() {
		t.Fatal("expected explicit escalation_allowed: false to return false")
	}
	if got := m2.EffectiveMaxRecipeHints(); got != 0 {
		t.Fatalf("EffectiveMaxRecipeHints() = %d, want 0", got)
	}
}

func TestManifestAndSeedValidationFailures(t *testing.T) {
	t.Parallel()

	validBase := func() string {
		return `
apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: bad-cart
  version: 0.1.0
  capability_tag: test:bad
  description: Validation test cartridge
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  min_context_tokens: 4096
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
recipes:
  seed_file: recipes.jsonl
`
	}

	cases := []struct {
		name        string
		manifest    string
		recipesLine string
		wantErrSub  string
	}{
		{
			name:       "wrong apiVersion",
			manifest:   strings.Replace(validBase(), "apiVersion: galtops.com/v1alpha1", "apiVersion: galtops.com/v1beta1", 1),
			wantErrSub: "unsupported apiVersion",
		},
		{
			name:       "wrong kind",
			manifest:   strings.Replace(validBase(), "kind: Cartridge", "kind: Plugin", 1),
			wantErrSub: "invalid kind",
		},
		{
			name:       "missing required metadata field",
			manifest:   strings.Replace(validBase(), "capability_tag: test:bad", "capability_tag: \"  \"", 1),
			wantErrSub: "metadata.capability_tag is required",
		},
		{
			name:       "adapter mode missing adapter_gguf",
			manifest:   strings.Replace(validBase(), "mode: soft", "mode: adapter", 1),
			wantErrSub: "runtime.adapter_gguf is required",
		},
		{
			name:       "clean_room true with Proprietary license",
			manifest:   strings.Replace(validBase(), "source_license: Apache-2.0", "source_license: Proprietary", 1),
			wantErrSub: "permissive open license",
		},
		{
			name: "trainable true with Proprietary-NoTrain even when clean_room false",
			manifest: strings.NewReplacer(
				"clean_room: true", "clean_room: false",
				"source_license: Apache-2.0", "source_license: Proprietary-NoTrain",
			).Replace(validBase()),
			wantErrSub: "permissive open license",
		},
		{
			name:       "min_context_tokens below 1024",
			manifest:   strings.Replace(validBase(), "min_context_tokens: 4096", "min_context_tokens: 512", 1),
			wantErrSub: "min_context_tokens",
		},
		{
			name:       "min_context_tokens explicitly 0",
			manifest:   strings.Replace(validBase(), "min_context_tokens: 4096", "min_context_tokens: 0", 1),
			wantErrSub: "min_context_tokens",
		},
		{
			name:       "unknown YAML field rejected",
			manifest:   validBase() + "\nunexpected_top_level: true\n",
			wantErrSub: "field unexpected_top_level not found",
		},
		{
			name:        "malformed JSONL line",
			manifest:    validBase(),
			recipesLine: `{"title":"Broken JSON",`,
			wantErrSub:  "decode seed recipe json",
		},
		{
			name:        "unknown JSONL field rejected",
			manifest:    validBase(),
			recipesLine: `{"title":"T","intent":"I","capability_tag":"test:bad","lang_stack":"go","solution_pattern":"P","source_license":"Apache-2.0","trainable":true,"extra":"nope"}`,
			wantErrSub:  "unknown field",
		},
		{
			name:        "clean-room cartridge rejects proprietary seed recipe",
			manifest:    validBase(),
			recipesLine: `{"title":"T","intent":"I","capability_tag":"test:bad","lang_stack":"go","solution_pattern":"P","source_license":"Proprietary-NoTrain","trainable":false}`,
			wantErrSub:  "clean-room cartridge",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeTestFile(t, filepath.Join(dir, ManifestFileName), tc.manifest)
			writeTestFile(t, filepath.Join(dir, "system.md"), "You are a test specialist.\n")
			seedContent := tc.recipesLine
			if seedContent == "" {
				seedContent = `{"title":"Ok","intent":"Ok","capability_tag":"test:bad","lang_stack":"go","solution_pattern":"return nil","source_license":"Apache-2.0","trainable":true}`
			}
			writeTestFile(t, filepath.Join(dir, "recipes.jsonl"), seedContent+"\n")

			_, err := Load(dir)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("Load() error = %q, want substring %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestPathTraversalAndSymlinkContainment(t *testing.T) {
	t.Parallel()

	makeManifestWithPaths := func(systemFile, seedFile, mcpConfig string) string {
		return `
apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: sec-test
  version: 0.1.0
  capability_tag: test:sec
  description: Security containment test
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: false
prompt:
  system_file: "` + systemFile + `"
recipes:
  seed_file: "` + seedFile + `"
tools:
  mcp_config: "` + mcpConfig + `"
`
	}

	t.Run("rejects dot-dot relative traversal", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		writeTestFile(t, filepath.Join(parent, "outside.md"), "secret outside content")

		cartDir := filepath.Join(parent, "cart")
		if err := os.MkdirAll(cartDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), makeManifestWithPaths("../outside.md", "", ""))

		_, err := Load(cartDir)
		if !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("Load() err = %v, want ErrPathEscapesCartridge", err)
		}
	})

	t.Run("rejects absolute system_file path", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		outsidePath := filepath.Join(parent, "outside.md")
		writeTestFile(t, outsidePath, "secret outside content")

		cartDir := filepath.Join(parent, "cart")
		if err := os.MkdirAll(cartDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), makeManifestWithPaths(outsidePath, "", ""))

		_, err := Load(cartDir)
		if !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("Load() err = %v, want ErrPathEscapesCartridge", err)
		}
	})

	t.Run("rejects symlink escaping cartridge directory", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		outsidePath := filepath.Join(parent, "outside.md")
		writeTestFile(t, outsidePath, "secret outside content")

		cartDir := filepath.Join(parent, "cart")
		if err := os.MkdirAll(cartDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsidePath, filepath.Join(cartDir, "escape.md")); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), makeManifestWithPaths("escape.md", "", ""))

		_, err := Load(cartDir)
		if !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("Load() err = %v, want ErrPathEscapesCartridge", err)
		}
	})

	t.Run("rejects deferred optional mcp_config path traversal", func(t *testing.T) {
		t.Parallel()
		cartDir := t.TempDir()
		writeTestFile(t, filepath.Join(cartDir, "system.md"), "Valid system prompt")
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), makeManifestWithPaths("system.md", "", "../escape.mcp.json"))

		_, err := Load(cartDir)
		if !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("Load() err = %v, want ErrPathEscapesCartridge", err)
		}
	})

	t.Run("allows internal symlink staying inside cartridge directory", func(t *testing.T) {
		t.Parallel()
		cartDir := t.TempDir()
		subDir := filepath.Join(cartDir, "prompts")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(subDir, "real.md"), "Contained symlink prompt")
		if err := os.Symlink(filepath.Join("prompts", "real.md"), filepath.Join(cartDir, "system.md")); err != nil {
			t.Fatalf("create internal symlink: %v", err)
		}
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), makeManifestWithPaths("system.md", "", ""))

		cart, err := Load(cartDir)
		if err != nil {
			t.Fatalf("Load() unexpected error for internal symlink: %v", err)
		}
		if cart.SystemPrompt != "Contained symlink prompt" {
			t.Fatalf("SystemPrompt = %q, want %q", cart.SystemPrompt, "Contained symlink prompt")
		}
	})
}

type mockEmbedder struct {
	calls    int
	lastReq  providers.EmbedRequest
	model    string
	response [][]float32
}

func (m *mockEmbedder) ID() string                    { return "mock_local_embed" }
func (m *mockEmbedder) Kind() provenance.ProviderKind { return provenance.KindLocal }
func (m *mockEmbedder) TOSClass() provenance.TOSClass { return provenance.TOSOpenPermissive }
func (m *mockEmbedder) DefaultModel() string          { return "qwen3.5:9b" }
func (m *mockEmbedder) EmbedModel() string            { return m.model }
func (m *mockEmbedder) Embed(_ context.Context, req providers.EmbedRequest) ([][]float32, error) {
	m.calls++
	m.lastReq = req
	out := make([][]float32, len(req.Inputs))
	for i := range req.Inputs {
		if i < len(m.response) {
			out[i] = m.response[i]
		} else {
			out[i] = []float32{0.5, 0.5, 0.5, 0.5}
		}
	}
	return out, nil
}

func TestIdempotentSeedIntoSQLiteHybridSearch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	cart, err := Load(langGoDir)
	if err != nil {
		t.Fatalf("Load(lang-go) failed: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "seed_test.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "mock-4d",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	emb := &mockEmbedder{
		model: "mock-4d",
		response: [][]float32{
			{1.0, 0.0, 0.0, 0.0}, // Seed 0: Wrap errors with context
			{0.0, 1.0, 0.0, 0.0}, // Seed 1: Context-bounded os/exec call
		},
	}

	// First seed run.
	rep1, err := Seed(ctx, cart, st, emb)
	if err != nil {
		t.Fatalf("first Seed() failed: %v", err)
	}
	if rep1.CartridgeName != "lang-go" || rep1.CapabilityTag != "lang:go" || rep1.TotalSeeds != 2 || rep1.Upserted != 2 || rep1.Embedded != 2 {
		t.Fatalf("unexpected first SeedReport: %+v", rep1)
	}
	if emb.calls != 1 {
		t.Fatalf("expected single batch Embed call on first seed, got %d", emb.calls)
	}
	if emb.lastReq.Purpose != providers.EmbedPurposeDocument || len(emb.lastReq.Inputs) != 2 {
		t.Fatalf("unexpected EmbedRequest: %+v", emb.lastReq)
	}
	wantDoc0 := cart.SeedRecipes[0].Title + "\n" + cart.SeedRecipes[0].Intent + "\n" + cart.SeedRecipes[0].SolutionPattern
	if emb.lastReq.Inputs[0] != wantDoc0 {
		t.Fatalf("EmbedRequest.Inputs[0] = %q, want %q", emb.lastReq.Inputs[0], wantDoc0)
	}

	// Second seed run must be completely idempotent (no errors, no duplicate rows or vectors).
	rep2, err := Seed(ctx, cart, st, emb)
	if err != nil {
		t.Fatalf("second Seed() failed: %v", err)
	}
	if rep2 != rep1 {
		t.Fatalf("second SeedReport = %+v, want %+v", rep2, rep1)
	}

	// 1. FTS5 search verification & provenance check.
	ftsHits, err := st.SearchRecipes(ctx, store.SearchQuery{
		Text:          "errors.Is error chains fmt.Errorf",
		CapabilityTag: "lang:go",
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("SearchRecipes (FTS5) failed: %v", err)
	}
	if len(ftsHits) != 1 {
		t.Fatalf("expected exactly 1 FTS5 hit (no duplicate rows), got %d: %+v", len(ftsHits), ftsHits)
	}
	gotRec := ftsHits[0].Recipe
	if gotRec.Title != "Wrap errors with context" || ftsHits[0].FTSRank != 1 {
		t.Fatalf("unexpected FTS5 top hit: %+v", ftsHits[0])
	}
	if gotRec.OriginProvider != provenance.SystemProviderSeed {
		t.Fatalf("OriginProvider = %q, want %q", gotRec.OriginProvider, provenance.SystemProviderSeed)
	}
	if gotRec.VerifyStatus != provenance.VerifyNotRun || gotRec.VerifiedPass || gotRec.Trainable {
		t.Fatalf("expected unverified seed to have VerifyNotRun and Trainable=false until verified, got VerifyStatus=%q VerifiedPass=%v Trainable=%v",
			gotRec.VerifyStatus, gotRec.VerifiedPass, gotRec.Trainable)
	}
	if gotRec.SourceLicense != "Apache-2.0" {
		t.Fatalf("SourceLicense = %q, want Apache-2.0", gotRec.SourceLicense)
	}

	// 2. Vector KNN search verification (must return exactly 2 distinct seeded recipes, ranked by cosine distance).
	vecHits, err := st.SearchRecipes(ctx, store.SearchQuery{
		Embedding:     []float32{0.05, 0.99, 0.0, 0.0}, // Closest to Seed 1 ({0, 1, 0, 0})
		CapabilityTag: "lang:go",
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("SearchRecipes (vector) failed: %v", err)
	}
	if len(vecHits) != 2 {
		t.Fatalf("expected exactly 2 vector hits after double-seeding (no duplicates), got %d", len(vecHits))
	}
	if vecHits[0].Recipe.Title != "Context-bounded os/exec call" || vecHits[0].VecRank != 1 {
		t.Fatalf("unexpected vector rank 1 hit: %+v", vecHits[0])
	}
	if vecHits[1].Recipe.Title != "Wrap errors with context" || vecHits[1].VecRank != 2 {
		t.Fatalf("unexpected vector rank 2 hit: %+v", vecHits[1])
	}

	// 3. Zero-seed Cartridge returns clean zero report without invoking Embedder.
	emptyCart := &Cartridge{
		Manifest: Manifest{
			Metadata: MetadataSection{Name: "empty-cart", CapabilityTag: "test:empty"},
		},
	}
	prevCalls := emb.calls
	zeroRep, err := Seed(ctx, emptyCart, st, emb)
	if err != nil {
		t.Fatalf("Seed(empty) failed: %v", err)
	}
	if zeroRep.TotalSeeds != 0 || zeroRep.Upserted != 0 || zeroRep.Embedded != 0 || emb.calls != prevCalls {
		t.Fatalf("unexpected zero SeedReport=%+v or embedder calls=%d", zeroRep, emb.calls)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
}

func TestDiscoverByTagIsolatesBrokenSiblingAndSeedTagMismatch(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()

	// 00-broken comes lexicographically BEFORE zz-valid in os.ReadDir.
	brokenDir := filepath.Join(parent, "00-broken")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(brokenDir, ManifestFileName), "apiVersion: invalid\n")

	validDir := filepath.Join(parent, "zz-valid")
	if err := os.MkdirAll(validDir, 0o755); err != nil {
		t.Fatal(err)
	}
	validManifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: valid-sibling
  version: 0.1.0
  capability_tag: ops:k8s
  description: Valid sibling test
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
recipes:
  seed_file: recipes.jsonl
`
	writeTestFile(t, filepath.Join(validDir, ManifestFileName), validManifest)
	writeTestFile(t, filepath.Join(validDir, "system.md"), "You are a Kubernetes specialist.")
	writeTestFile(t, filepath.Join(validDir, "recipes.jsonl"),
		`{"title":"Pod probe","intent":"Readiness check","capability_tag":"ops:k8s","lang_stack":"yaml","solution_pattern":"readinessProbe: {}","source_license":"Apache-2.0","trainable":true}`+"\n")

	got, err := DiscoverByTag([]string{parent}, "ops:k8s")
	if err != nil {
		t.Fatalf("DiscoverByTag failed to isolate broken sibling: %v", err)
	}
	if got.Name() != "valid-sibling" {
		t.Fatalf("got %q, want valid-sibling", got.Name())
	}

	// Now write a mismatched capability_tag into recipes.jsonl and assert Load rejects it.
	writeTestFile(t, filepath.Join(validDir, "recipes.jsonl"),
		`{"title":"Wrong tag","intent":"Cross-tag leak","capability_tag":"lang:python","lang_stack":"py","solution_pattern":"pass","source_license":"Apache-2.0","trainable":true}`+"\n")
	if _, err := Load(validDir); err == nil {
		t.Fatal("expected Load to reject seed recipe with mismatched capability_tag")
	}
}

func TestAllNineBaseCartridgesAndInitScaffolder(t *testing.T) {
	t.Parallel()
	repoCartsDir := filepath.Join("..", "..", "cartridges")

	wantTags := []string{
		"ops:containers",
		"ops:linux",
		"iac:opentofu",
		"config:ansible",
		"k8s:tanka",
		"k8s:helm-kustomize",
		"ops:mise",
		"arch:diagrams",
		"sec:vault",
		"discover:infra",
		"discover:network",
		"finops:budget",
		"cloud:aws",
		"cloud:gcp",
		"cloud:azure",
		"cloud:cloudflare",
		"cloud:digitalocean",
		"obs:stack",
		"triage:alerts",
		"db:postgres",
		"cicd:pipelines",
		"lang:go",
		"lang:python",
		"lang:rust",
	}
	for _, tag := range wantTags {
		cart, err := DiscoverByTag([]string{repoCartsDir}, tag)
		if err != nil {
			t.Fatalf("DiscoverByTag(%q) failed: %v", tag, err)
		}
		if len(cart.SeedRecipes) == 0 {
			t.Fatalf("base cartridge %q (%s) must include seed recipes", cart.Name(), tag)
		}
		if !cart.Manifest.Provenance.CleanRoom {
			t.Fatalf("base cartridge %q must be clean_room=true", cart.Name())
		}
	}

	// Verify Init scaffolder creates an immediately loadable Cartridge and refuses accidental overwrite.
	newDir := filepath.Join(t.TempDir(), "custom-zig")
	created, err := Init(newDir, InitOptions{
		CapabilityTag: "lang:zig",
		WithMCP:       true,
	})
	if err != nil {
		t.Fatalf("Init(lang:zig): %v", err)
	}
	if created.CapabilityTag() != "lang:zig" || len(created.SeedRecipes) != 1 || created.Manifest.Tools.MCPConfig != "tools.mcp.json" {
		t.Fatalf("unexpected scaffolded cartridge: %+v", created)
	}
	if _, err := Init(newDir, InitOptions{CapabilityTag: "lang:zig"}); err == nil {
		t.Fatal("expected Init without Force=true to refuse overwriting existing cartridge.yaml")
	}
}
