package cli

import (
	"bytes"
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

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func TestCommercialCartridgeCLIEndToEnd(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "galt-cfg")

	// Mock local open-weight OpenAI-compatible TurnCompleter that records system prompts.
	var mu sync.Mutex
	var capturedPayloads []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		mu.Lock()
		capturedPayloads = append(capturedPayloads, raw.String())
		mu.Unlock()

		switch r.URL.Path {
		case "/v1/embeddings":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.25,0.5,0.75,0.25]}]}`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cmpl-1","model":"qwen3.8:27b","choices":[{"index":0,"message":{"role":"assistant","content":"Completed deterministic operation safely."},"finish_reason":"stop"}],"usage":{"prompt_tokens":140,"completion_tokens":32}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Verify `galt version --json` surfaces schema v4, galtcart.enc/v2, and compiled-in signing key ID.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"version", "--json", "--config-dir", cfgDir}); err != nil {
			t.Fatalf("galt version --json failed: %v", err)
		}
		var verRep VersionJSONReport
		if err := json.Unmarshal(out.Bytes(), &verRep); err != nil {
			t.Fatalf("decode VersionJSONReport: %v", err)
		}
		if verRep.BinarySchemaVersion != store.CurrentSchemaVersion {
			t.Fatalf("expected binary_schema_version=%d, got %d", store.CurrentSchemaVersion, verRep.BinarySchemaVersion)
		}
		hasEncV2 := false
		for _, env := range verRep.SupportedEnvelopeVersions {
			if env == brand.EnvelopeVersionEncV2 {
				hasEncV2 = true
			}
		}
		if !hasEncV2 {
			t.Fatalf("expected %q in supported_envelope_versions: %v", brand.EnvelopeVersionEncV2, verRep.SupportedEnvelopeVersions)
		}
		hasDefaultKey := false
		for _, kid := range verRep.EmbeddedSigningKeyIDs {
			if kid == brand.DefaultReleaseSigningKeyID {
				hasDefaultKey = true
			}
		}
		if !hasDefaultKey {
			t.Fatalf("expected %q in embedded_signing_key_ids: %v", brand.DefaultReleaseSigningKeyID, verRep.EmbeddedSigningKeyIDs)
		}
	}

	// 2. Initialize workspace pointing at mock local provider (`embed_dim: 4`).
	providersYAML := filepath.Join(tmp, "providers.yaml")
	provBody := "version: 1\n" +
		"defaults:\n" +
		"  primary_local: ollama_local\n" +
		"  embed_provider: ollama_local\n" +
		"  embed_model: nomic-embed-text\n" +
		"  embed_dim: 4\n" +
		"providers:\n" +
		"  - id: ollama_local\n" +
		"    kind: local\n" +
		"    tos_class: open_permissive\n" +
		"    enabled: true\n" +
		"    base_url: " + srv.URL + "/v1\n" +
		"    default_model: qwen3.8:27b\n" +
		"    embed_model: nomic-embed-text\n"
	if err := os.WriteFile(providersYAML, []byte(provBody), 0o600); err != nil {
		t.Fatalf("write providers.yaml: %v", err)
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"init", "--config-dir", cfgDir, "--providers", providersYAML, "--no-seed"}); err != nil {
			t.Fatalf("galt init failed: %v\nstderr=%s", err, errBuf.String())
		}
	}

	// 3. Generate customer X25519 key 1 AND rotate a second key to verify keyring rotation preserves key 1!
	var key1, key2 keygenJSONOutput
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "keygen", "--config-dir", cfgDir, "--json"}); err != nil {
			t.Fatalf("keygen #1 failed: %v", err)
		}
		if err := json.Unmarshal(out.Bytes(), &key1); err != nil {
			t.Fatalf("decode keygen #1: %v", err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "keygen", "--config-dir", cfgDir, "--json"}); err != nil {
			t.Fatalf("keygen #2 (rotation) failed: %v", err)
		}
		if err := json.Unmarshal(out.Bytes(), &key2); err != nil {
			t.Fatalf("decode keygen #2: %v", err)
		}
	}
	if key1.KeyID == "" || key2.KeyID == "" || key1.KeyID == key2.KeyID {
		t.Fatalf("expected two distinct rotated customer key IDs, got %q and %q", key1.KeyID, key2.KeyID)
	}
	keyFileInfo, err := os.Stat(filepath.Join(cfgDir, brand.DefaultCartridgeKeyFileName))
	if err != nil {
		t.Fatalf("stat cartridge.key: %v", err)
	}
	if keyFileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on cartridge.key, got %o", keyFileInfo.Mode().Perm())
	}

	// 4. Generate a partner/test Ed25519 signing keypair via CLI (`--signing`).
	sigKeyPath := filepath.Join(tmp, "galtops-partner.signing.key")
	var sigKeyOut keygenJSONOutput
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "keygen", "--signing", "--key-id", "galtops-partner-test", "-o", sigKeyPath, "--json"}); err != nil {
			t.Fatalf("signing keygen failed: %v", err)
		}
		if strings.Contains(out.String(), "galt-ed25519-priv:") {
			t.Fatalf("signing keygen --json leaked private key to stdout: %s", out.String())
		}
		if err := json.Unmarshal(out.Bytes(), &sigKeyOut); err != nil {
			t.Fatalf("decode signing keygen: %v", err)
		}
	}

	// 5. Author a Pro Commercial Cartridge + a sibling Apache-2.0 Clean-Room Cartridge.
	proSrcDir := filepath.Join(tmp, "src-pro-migrations")
	if err := os.MkdirAll(proSrcDir, 0o755); err != nil {
		t.Fatalf("mkdir proSrcDir: %v", err)
	}
	proYAML := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: pro-operator-migrations\n" +
		"  version: 1.0.0\n" +
		"  capability_tag: pro:operator-migrations\n" +
		"  description: Pro Zero-Deletion Operator Migration Pack (CNPG, ARC, OpenBao)\n" +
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
		"  seed_file: recipes.jsonl\n" +
		"verification:\n" +
		"  sandbox: none\n" +
		"  commands:\n" +
		"    - name: crd-ssa-dryrun-gate\n" +
		"      cmd: [\"kubectl\", \"apply\", \"--server-side\", \"--dry-run=server\", \"-f\", \"crds/\"]\n" +
		"      required: false\n" +
		"    - name: migration-preflight-ok\n" +
		"      cmd: [\"true\"]\n" +
		"      required: true\n"
	proSystem := "# Pro Zero-Deletion Operator Migration Heuristics\n\n" +
		"- Detach Helm release secret ownership via GALT_PRO_SENTINEL_MARKER_991 without helm uninstall.\n" +
		"- Enforce --server-side apply for CRDs exceeding 262144 bytes.\n" +
		"- Verify status.storedVersions contains only the target storage version before dropping deprecated schemas.\n"
	proRecipes := `{"title":"CloudNativePG Zero-Deletion Helm-to-Tanka Ownership Handoff","intent":"Migrate live CloudNativePG Cluster CRs from Helm to Tanka without deleting pods or PVCs","intent_variants":["Migrate live CloudNativePG Cluster CRs from Helm to Tanka without deleting pods or PVCs","Transfer live CloudNativePG Cluster resources from Helm to Tanka with intact CR UIDs"],"capability_tag":"pro:operator-migrations","lang_stack":"kubernetes","solution_pattern":"Label helm.sh/resource-policy=keep, delete sh.helm.release.v1 secret, then tk apply with GALT_PRO_RECIPE_HINT_772.","source_license":"GaltOps-Commercial","trainable":false}` + "\n"
	for name, content := range map[string]string{
		"cartridge.yaml": proYAML,
		"system.md":      proSystem,
		"recipes.jsonl":  proRecipes,
	} {
		if err := os.WriteFile(filepath.Join(proSrcDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// Pack encrypted TO KEY 1 (proving key rotation to key 2 still decrypts bundles issued to key 1!).
	encBundlePath := filepath.Join(tmp, "pro-operator-migrations.cartridge.enc")
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "pack", proSrcDir,
			"--encrypt-for", key1.PublicKey,
			"--signing-key-file", sigKeyPath,
			"--licensee", "acme-platform",
			"--serial", "galt-2026-0001",
			"-o", encBundlePath,
		}); err != nil {
			t.Fatalf("cartridge pack --encrypt-for failed: %v\nstderr=%s", err, errBuf.String())
		}
	}

	// Delete proSrcDir so zero plaintext commercial files remain anywhere on disk!
	if err := os.RemoveAll(proSrcDir); err != nil {
		t.Fatalf("remove proSrcDir: %v", err)
	}

	// 6. Keyless CISO Audit: `galt cartridge verify` in an isolated HOME with NO cartridge.key!
	keylessHome := filepath.Join(tmp, "ciso-keyless-home")
	if err := os.MkdirAll(keylessHome, 0o700); err != nil {
		t.Fatalf("mkdir keylessHome: %v", err)
	}
	t.Setenv("HOME", keylessHome)
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "verify", encBundlePath,
			"--signing-pubkey", sigKeyOut.PublicKey,
		}); err != nil {
			t.Fatalf("keyless cartridge verify failed: %v\nstderr=%s", err, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "kubectl apply --server-side --dry-run=server -f crds/") {
			t.Fatalf("expected plaintext verification.commands in keyless verify output, got:\n%s", got)
		}
		if !strings.Contains(got, "license=GaltOps-Commercial clean_room=false trainable=false") {
			t.Fatalf("expected GaltOps-Commercial provenance in verify output, got:\n%s", got)
		}

		// `--extract` MUST be rejected on commercial .cartridge.enc bundles.
		err := app.Run(ctx, []string{
			"cartridge", "verify", encBundlePath,
			"--signing-pubkey", sigKeyOut.PublicKey,
			"--extract", filepath.Join(tmp, "should-not-extract"),
		})
		if err == nil || !strings.Contains(err.Error(), "--extract is not supported") {
			t.Fatalf("expected --extract rejection on .cartridge.enc, got: %v", err)
		}
	}

	// Trust the partner signing public key via $GALT_CARTRIDGE_SIGNING_PUBKEYS for runtime commands.
	t.Setenv(brand.CartridgeSigningPubKeysEnvVar, sigKeyOut.PublicKey)

	// 7. Install `.cartridge.enc` into `<cfgDir>/cartridges` and confirm 0 extracted files & 0 store.db rows.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "install", encBundlePath,
			"--config-dir", cfgDir,
		}); err != nil {
			t.Fatalf("cartridge install .cartridge.enc failed: %v\nstderr=%s", err, errBuf.String())
		}
		if !strings.Contains(out.String(), "0 written to store.db") {
			t.Fatalf("expected 0 written to store.db confirmation, got:\n%s", out.String())
		}
	}
	installedCartsDir := filepath.Join(cfgDir, brand.DefaultCartridgesSubdir)
	entries, err := os.ReadDir(installedCartsDir)
	if err != nil {
		t.Fatalf("readdir installedCartsDir: %v", err)
	}
	if len(entries) != 1 || entries[0].IsDir() || !strings.HasSuffix(entries[0].Name(), cartridge.EncryptedBundleExt) {
		t.Fatalf("expected single unextracted .cartridge.enc file in %s, got %+v", installedCartsDir, entries)
	}

	// 8. `galt cartridge list` shows `pro:operator-migrations` with `GaltOps-Commercial`.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "list",
			"--config-dir", cfgDir,
			"--cartridges-dir", installedCartsDir,
		}); err != nil {
			t.Fatalf("cartridge list failed: %v", err)
		}
		if !strings.Contains(out.String(), "pro:operator-migrations") || !strings.Contains(out.String(), provenance.LicenseGaltOpsCommercial) {
			t.Fatalf("expected pro:operator-migrations (GaltOps-Commercial) in cartridge list, got:\n%s", out.String())
		}
	}

	// 9. Also scaffold an Apache-2.0 Base Cartridge in installedCartsDir so we test mixed commercial + clean-room runs.
	cleanCartDir := filepath.Join(installedCartsDir, "ops-clean")
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "init", cleanCartDir, "--tag", "ops:clean"}); err != nil {
			t.Fatalf("cartridge init ops:clean failed: %v", err)
		}
		cleanManifestPath := filepath.Join(cleanCartDir, "cartridge.yaml")
		rawClean, err := os.ReadFile(cleanManifestPath)
		if err != nil {
			t.Fatalf("read ops-clean cartridge.yaml: %v", err)
		}
		patchedClean := strings.Replace(
			string(rawClean),
			"  commands: []",
			"  commands:\n    - name: clean-smoke\n      cmd: [\"true\"]\n      required: true",
			1,
		)
		if err := os.WriteFile(cleanManifestPath, []byte(patchedClean), 0o644); err != nil {
			t.Fatalf("patch ops-clean cartridge.yaml: %v", err)
		}
	}

	// 10. Execute `galt run --tag pro:operator-migrations --capture-recipe` (single-shot BM25F in-RAM hints).
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"run",
			"--config-dir", cfgDir,
			"--cartridges-dir", installedCartsDir,
			"--tag", "pro:operator-migrations",
			"--prompt", "Migrate live CloudNativePG Cluster CRs from Helm to Tanka without deleting pods",
			"--verify",
			"--work-dir", tmp,
			"--capture-recipe",
			"--no-embed",
		}); err != nil {
			t.Fatalf("galt run pro:operator-migrations failed: %v\nstderr=%s", err, errBuf.String())
		}
		runOut := out.String()
		if !strings.Contains(runOut, "license=GaltOps-Commercial trainable=false") {
			t.Fatalf("expected GaltOps-Commercial trainable=false in run report, got:\n%s", runOut)
		}
		if !strings.Contains(runOut, "pro-operator-migrations@1.0.0 (serial=galt-2026-0001)") {
			t.Fatalf("expected commercial provenance audit stamp in run report, got:\n%s", runOut)
		}
	}

	// Confirm the local LLM received both the decrypted in-RAM system.md AND in-RAM recipe hint!
	mu.Lock()
	if len(capturedPayloads) == 0 {
		mu.Unlock()
		t.Fatal("expected local LLM HTTP request to be captured")
	}
	firstPayload := capturedPayloads[0]
	mu.Unlock()
	if !strings.Contains(firstPayload, "GALT_PRO_SENTINEL_MARKER_991") || !strings.Contains(firstPayload, "GALT_PRO_RECIPE_HINT_772") {
		t.Fatalf("expected decrypted in-RAM system prompt & recipe hint in LLM request payload, got:\n%s", firstPayload)
	}

	// 11. Execute `galt run --tag ops:clean --capture-recipe` (Apache-2.0 clean-room).
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"run",
			"--config-dir", cfgDir,
			"--cartridges-dir", installedCartsDir,
			"--tag", "ops:clean",
			"--prompt", "Write an idempotent POSIX healthcheck script",
			"--verify",
			"--work-dir", tmp,
			"--capture-recipe",
			"--no-embed",
		}); err != nil {
			t.Fatalf("galt run ops:clean failed: %v\nstderr=%s", err, errBuf.String())
		}
		if !strings.Contains(out.String(), "license=Apache-2.0 trainable=true") {
			t.Fatalf("expected Apache-2.0 trainable=true on ops:clean run, got:\n%s", out.String())
		}
	}

	// Verify SQLite v4 audit columns directly.
	st, err := store.Open(ctx, store.Config{Path: filepath.Join(cfgDir, brand.DefaultDBFileName), EmbedDim: 4})
	if err != nil {
		t.Fatalf("open store.db: %v", err)
	}
	cleanExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 50)
	if err != nil {
		_ = st.Close()
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	if len(cleanExecs) != 1 || cleanExecs[0].CapabilityTag != "ops:clean" {
		_ = st.Close()
		t.Fatalf("expected ONLY ops:clean in clean-room training executions, got %+v", cleanExecs)
	}
	_ = st.Close()

	// 12. Run `galt export training` and assert ZERO commercial traces, recipes, or system prompts leak!
	exportDir := filepath.Join(tmp, "training-export")
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"export", "training",
			"--config-dir", cfgDir,
			"--cartridges-dir", installedCartsDir,
			"--out", exportDir,
			"--format", "chatml",
			"--json",
		}); err != nil {
			t.Fatalf("galt export training failed: %v\nstderr=%s", err, errBuf.String())
		}
		var att forge.AttestationManifest
		if err := json.Unmarshal(out.Bytes(), &att); err != nil {
			t.Fatalf("decode AttestationManifest: %v", err)
		}
		if !att.CleanRoomVerified || att.ExecutionRecords != 1 {
			t.Fatalf("expected 1 clean-room execution record in export attestation, got %+v", att)
		}
		if _, tainted := att.LicenseCounts[provenance.LicenseGaltOpsCommercial]; tainted {
			t.Fatalf("GaltOps-Commercial must never appear in training export licenses: %+v", att.LicenseCounts)
		}
	}
	exportedJSONL, err := os.ReadFile(filepath.Join(exportDir, "chatml_train.jsonl"))
	if err != nil {
		t.Fatalf("read chatml_train.jsonl: %v", err)
	}
	for _, forbidden := range []string{
		"GALT_PRO_SENTINEL_MARKER_991",
		"GALT_PRO_RECIPE_HINT_772",
		"pro:operator-migrations",
		"GaltOps-Commercial",
		"galt-2026-0001",
	} {
		if strings.Contains(string(exportedJSONL), forbidden) {
			t.Fatalf("training dataset leaked commercial marker %q:\n%s", forbidden, string(exportedJSONL))
		}
	}
}

func writeTestCommercialSKU(t *testing.T, dir, name, tag, sentinel string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	manifest := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: " + name + "\n" +
		"  version: 1.0.0\n" +
		"  capability_tag: " + tag + "\n" +
		"  description: Commercial SKU " + name + "\n" +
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
		"  seed_file: recipes.jsonl\n" +
		"verification:\n" +
		"  sandbox: none\n" +
		"  commands:\n" +
		"    - name: ok\n" +
		"      cmd: [\"true\"]\n"
	sys := "# " + name + "\n- Enforce invariant " + sentinel + ".\n"
	rec := `{"title":"` + name + ` Playbook","intent":"Execute ` + name + ` workflow","capability_tag":"` + tag + `","lang_stack":"kubernetes","solution_pattern":"Apply ` + sentinel + `_RECIPE.","source_license":"GaltOps-Commercial","trainable":false}` + "\n"
	for fn, body := range map[string]string{"cartridge.yaml": manifest, "system.md": sys, "recipes.jsonl": rec} {
		if err := os.WriteFile(filepath.Join(dir, fn), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", fn, err)
		}
	}
}

func TestPartialSubscriptionSelectivePaidCartridgesRestricted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	var mu sync.Mutex
	var allPayloads []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(r.Body)
		mu.Lock()
		allPayloads = append(allPayloads, raw.String())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-sub","model":"qwen3.8:27b","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":80,"completion_tokens":8}}`))
	}))
	defer srv.Close()

	providersYAML := filepath.Join(tmp, "providers.yaml")
	provBody := "version: 1\n" +
		"defaults:\n" +
		"  primary_local: ollama_local\n" +
		"  embed_provider: ollama_local\n" +
		"  embed_model: nomic-embed-text\n" +
		"  embed_dim: 4\n" +
		"providers:\n" +
		"  - id: ollama_local\n" +
		"    kind: local\n" +
		"    tos_class: open_permissive\n" +
		"    enabled: true\n" +
		"    base_url: " + srv.URL + "/v1\n" +
		"    default_model: qwen3.8:27b\n" +
		"    embed_model: nomic-embed-text\n"
	if err := os.WriteFile(providersYAML, []byte(provBody), 0o600); err != nil {
		t.Fatalf("write providers.yaml: %v", err)
	}

	// GaltOps vendor signing keypair.
	sigKeyPath := filepath.Join(tmp, "vendor.signing.key")
	var sigKeyOut keygenJSONOutput
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "keygen", "--signing", "--key-id", "galtops-fulfillment-2026", "-o", sigKeyPath, "--json"}); err != nil {
			t.Fatalf("signing keygen: %v", err)
		}
		_ = json.Unmarshal(out.Bytes(), &sigKeyOut)
	}
	t.Setenv(brand.CartridgeSigningPubKeysEnvVar, sigKeyOut.PublicKey)

	// Author 3 distinct Paid Commercial Cartridges in GaltOps' source catalog:
	//   1. pro:operator-migrations (BOUGHT by Acme)
	//   2. pro:ha-failover         (BOUGHT by Acme)
	//   3. pro:cis-hardening       (NOT BOUGHT by Acme)
	srcMig := filepath.Join(tmp, "catalog-src", "pro-operator-migrations")
	srcHA := filepath.Join(tmp, "catalog-src", "pro-ha-failover")
	srcCIS := filepath.Join(tmp, "catalog-src", "pro-cis-hardening")
	writeTestCommercialSKU(t, srcMig, "pro-operator-migrations", "pro:operator-migrations", "PRO_SECRET_MIGRATION_111")
	writeTestCommercialSKU(t, srcHA, "pro-ha-failover", "pro:ha-failover", "PRO_SECRET_FAILOVER_222")
	writeTestCommercialSKU(t, srcCIS, "pro-cis-hardening", "pro:cis-hardening", "PRO_SECRET_CIS_UNPURCHASED_333")

	// =========================================================================
	// FLOW A: SaaS / Portal Per-Customer Key Fulfillment
	// Acme buys ONLY 2 of 3 paid SKUs; obtains 3rd unpurchased .cartridge.enc
	// (issued to another customer / unissued catalog key) and tries to use it.
	// =========================================================================
	acmeCfg := filepath.Join(tmp, "acme-saas-cfg")
	otherCustKeyPath := filepath.Join(tmp, "globex.key")
	var acmeKey, globexKey keygenJSONOutput
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"init", "--config-dir", acmeCfg, "--providers", providersYAML, "--no-seed"}); err != nil {
			t.Fatalf("init acmeCfg: %v", err)
		}
		out.Reset()
		if err := app.Run(ctx, []string{"cartridge", "keygen", "--config-dir", acmeCfg, "--json"}); err != nil {
			t.Fatalf("acme keygen: %v", err)
		}
		if err := json.Unmarshal(out.Bytes(), &acmeKey); err != nil {
			t.Fatalf("decode acmeKey: %v", err)
		}

		out.Reset()
		if err := app.Run(ctx, []string{"cartridge", "keygen", "-o", otherCustKeyPath, "--json"}); err != nil {
			t.Fatalf("globex keygen: %v", err)
		}
		if err := json.Unmarshal(out.Bytes(), &globexKey); err != nil {
			t.Fatalf("decode globexKey: %v", err)
		}
	}

	// GaltOps packs the 2 purchased SKUs for Acme's public key, while the 3rd SKU is NOT issued to Acme.
	migEnc := filepath.Join(tmp, "saas-bundles", "pro-operator-migrations.cartridge.enc")
	haEnc := filepath.Join(tmp, "saas-bundles", "pro-ha-failover.cartridge.enc")
	cisUnboughtEnc := filepath.Join(tmp, "saas-bundles", "pro-cis-hardening.cartridge.enc")
	_ = os.MkdirAll(filepath.Dir(migEnc), 0o700)
	for _, job := range []struct {
		src, pub, serial, out string
	}{
		{srcMig, acmeKey.PublicKey, "galt-acme-mig-01", migEnc},
		{srcHA, acmeKey.PublicKey, "galt-acme-ha-01", haEnc},
		{srcCIS, globexKey.PublicKey, "galt-globex-cis-99", cisUnboughtEnc},
	} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "pack", job.src,
			"--encrypt-for", job.pub,
			"--signing-key-file", sigKeyPath,
			"--serial", job.serial,
			"-o", job.out,
		}); err != nil {
			t.Fatalf("pack %s: %v", job.out, err)
		}
	}

	// Installing the 2 purchased bundles succeeds; installing the unpurchased 3rd bundle is REFUSED!
	for _, bought := range []string{migEnc, haEnc} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "install", bought, "--config-dir", acmeCfg}); err != nil {
			t.Fatalf("expected purchased bundle %s to install, got: %v", bought, err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{"cartridge", "install", cisUnboughtEnc, "--config-dir", acmeCfg})
		if !errors.Is(err, cartridge.ErrCustomerKeyMismatch) {
			t.Fatalf("expected unpurchased bundle install to fail with ErrCustomerKeyMismatch, got: %v", err)
		}
	}

	// Even if someone bypasses `galt cartridge install` and manually drops `pro-cis-hardening.cartridge.enc`
	// directly into `<acmeCfg>/cartridges/` alongside a free Apache-2.0 Base Cartridge:
	acmeCartsDir := filepath.Join(acmeCfg, brand.DefaultCartridgesSubdir)
	rawUnbought, err := os.ReadFile(cisUnboughtEnc)
	if err != nil {
		t.Fatalf("read cisUnboughtEnc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(acmeCartsDir, "pro-cis-hardening.cartridge.enc"), rawUnbought, 0o600); err != nil {
		t.Fatalf("manual copy unbought bundle: %v", err)
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "init", filepath.Join(acmeCartsDir, "ops-base"), "--tag", "ops:base"}); err != nil {
			t.Fatalf("init ops:base: %v", err)
		}
	}

	// 1. `galt cartridge list` shows free Base + 2 purchased Pro Cartridges, NOT the locked unpurchased SKU.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "list", "--config-dir", acmeCfg, "--cartridges-dir", acmeCartsDir}); err != nil {
			t.Fatalf("cartridge list: %v", err)
		}
		listed := out.String()
		for _, entitled := range []string{"ops:base", "pro:operator-migrations", "pro:ha-failover"} {
			if !strings.Contains(listed, entitled) {
				t.Fatalf("expected entitled tag %q in cartridge list:\n%s", entitled, listed)
			}
		}
		if strings.Contains(listed, "pro:cis-hardening") {
			t.Fatalf("unpurchased pro:cis-hardening must NOT appear as an active unlocked Cartridge:\n%s", listed)
		}
	}

	// 2. Free Base + both purchased Pro Cartridges execute cleanly, while unpurchased pro:cis-hardening is BLOCKED!
	for _, tag := range []string{"ops:base", "pro:operator-migrations", "pro:ha-failover"} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"run", "--config-dir", acmeCfg, "--cartridges-dir", acmeCartsDir,
			"--tag", tag, "--prompt", "Execute workflow", "--no-embed",
		}); err != nil {
			t.Fatalf("expected entitled tag %q to succeed, got: %v", tag, err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{
			"run", "--config-dir", acmeCfg, "--cartridges-dir", acmeCartsDir,
			"--tag", "pro:cis-hardening", "--prompt", "Execute workflow", "--no-embed",
		})
		if !errors.Is(err, cartridge.ErrCustomerKeyMismatch) {
			t.Fatalf("expected unpurchased pro:cis-hardening run to fail closed with ErrCustomerKeyMismatch, got: %v", err)
		}
	}

	// =========================================================================
	// FLOW B: Pre-Baked AMI / Air-Gapped Catalog (`keys/<sku>.key` Per-SKU Unlock)
	// All 3 .cartridge.enc bundles sit pre-installed on the AMI; customer receives
	// entitlement key files ONLY for purchased SKUs (and dropping a key revokes that SKU).
	// =========================================================================
	amiCfg := filepath.Join(tmp, "ami-cfg")
	amiCatalogDir := filepath.Join(amiCfg, brand.DefaultCartridgesSubdir)
	amiKeysDir := filepath.Join(amiCfg, "keys")
	if err := os.MkdirAll(amiCatalogDir, 0o700); err != nil {
		t.Fatalf("mkdir amiCatalogDir: %v", err)
	}
	if err := os.MkdirAll(amiKeysDir, 0o700); err != nil {
		t.Fatalf("mkdir amiKeysDir: %v", err)
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"init", "--config-dir", amiCfg, "--providers", providersYAML, "--no-seed"}); err != nil {
			t.Fatalf("init amiCfg: %v", err)
		}
	}

	// Generate 3 distinct per-SKU entitlement keypairs; deliver ONLY mig.key + ha.key to the customer AMI (hold back cis.key!).
	skuKeyMig := filepath.Join(amiKeysDir, "entitlement-mig.key")
	skuKeyHA := filepath.Join(amiKeysDir, "entitlement-ha.key")
	skuKeyCISHeldBack := filepath.Join(tmp, "galtops-vault-heldback-cis.key")
	var kMig, kHA, kCIS keygenJSONOutput
	for _, pair := range []struct {
		path string
		dst  *keygenJSONOutput
	}{
		{skuKeyMig, &kMig},
		{skuKeyHA, &kHA},
		{skuKeyCISHeldBack, &kCIS},
	} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "keygen", "-o", pair.path, "--json"}); err != nil {
			t.Fatalf("sku keygen %s: %v", pair.path, err)
		}
		_ = json.Unmarshal(out.Bytes(), pair.dst)
	}

	// Pre-bake ALL 3 .cartridge.enc bundles into the AMI's cartridges directory.
	for _, job := range []struct {
		src, pub, serial, name string
	}{
		{srcMig, kMig.PublicKey, "ami-mig-01", "pro-operator-migrations.cartridge.enc"},
		{srcHA, kHA.PublicKey, "ami-ha-01", "pro-ha-failover.cartridge.enc"},
		{srcCIS, kCIS.PublicKey, "ami-cis-01", "pro-cis-hardening.cartridge.enc"},
	} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"cartridge", "pack", job.src,
			"--encrypt-for", job.pub,
			"--signing-key-file", sigKeyPath,
			"--serial", job.serial,
			"-o", filepath.Join(amiCatalogDir, job.name),
		}); err != nil {
			t.Fatalf("ami pack %s: %v", job.name, err)
		}
	}

	// Delete catalog-src so zero plaintext source remains on disk.
	_ = os.RemoveAll(filepath.Join(tmp, "catalog-src"))

	// On the AMI: purchased pro:operator-migrations and pro:ha-failover work; unpurchased pro:cis-hardening is restricted!
	for _, boughtTag := range []string{"pro:operator-migrations", "pro:ha-failover"} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"run", "--config-dir", amiCfg, "--cartridges-dir", amiCatalogDir,
			"--tag", boughtTag, "--prompt", "Execute AMI workflow", "--no-embed",
		}); err != nil {
			t.Fatalf("AMI entitled tag %q failed: %v", boughtTag, err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{
			"run", "--config-dir", amiCfg, "--cartridges-dir", amiCatalogDir,
			"--tag", "pro:cis-hardening", "--prompt", "Execute AMI workflow", "--no-embed",
		})
		if !errors.Is(err, cartridge.ErrCustomerKeyMismatch) {
			t.Fatalf("AMI unpurchased pro:cis-hardening must fail closed with ErrCustomerKeyMismatch, got: %v", err)
		}
	}

	// Simulate subscription downgrade (removing `entitlement-ha.key`): `pro:operator-migrations` keeps working
	// while `pro:ha-failover` immediately becomes restricted!
	if err := os.Remove(skuKeyHA); err != nil {
		t.Fatalf("remove skuKeyHA: %v", err)
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{
			"run", "--config-dir", amiCfg, "--cartridges-dir", amiCatalogDir,
			"--tag", "pro:operator-migrations", "--prompt", "Still subscribed", "--no-embed",
		}); err != nil {
			t.Fatalf("remaining subscription pro:operator-migrations failed: %v", err)
		}
		err := app.Run(ctx, []string{
			"run", "--config-dir", amiCfg, "--cartridges-dir", amiCatalogDir,
			"--tag", "pro:ha-failover", "--prompt", "Downgraded SKU", "--no-embed",
		})
		if !errors.Is(err, cartridge.ErrCustomerKeyMismatch) {
			t.Fatalf("expected removed entitlement pro:ha-failover to become restricted, got: %v", err)
		}
	}

	// Confirm the unpurchased SKU's secret sentinel NEVER leaked into any LLM request across the entire test!
	mu.Lock()
	joinedPayloads := strings.Join(allPayloads, "\n")
	mu.Unlock()
	if !strings.Contains(joinedPayloads, "PRO_SECRET_MIGRATION_111") || !strings.Contains(joinedPayloads, "PRO_SECRET_FAILOVER_222") {
		t.Fatal("expected purchased SKU prompts to reach local LLM")
	}
	if strings.Contains(joinedPayloads, "PRO_SECRET_CIS_UNPURCHASED_333") {
		t.Fatal("CRITICAL: unpurchased pro:cis-hardening secret leaked into LLM payload!")
	}
}
