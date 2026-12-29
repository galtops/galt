package cartridge

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/galtops/galt/internal/store"
)

func buildValidGGUFv3Bytes(version uint32, tensorCount uint64, kvCount uint64) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], GGUFMagic)
	binary.LittleEndian.PutUint32(buf[4:8], version)
	binary.LittleEndian.PutUint64(buf[8:16], tensorCount)
	binary.LittleEndian.PutUint64(buf[16:24], kvCount)
	// Deterministic synthetic alignment/tensor payload tail.
	for i := 24; i < len(buf); i++ {
		buf[i] = byte(i)
	}
	return buf
}

func stageAdapterCartridgeDirForTest(
	t *testing.T,
	name string,
	version string,
	tag string,
	ggufBytes []byte,
	seedCount int,
) string {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), "src-"+name+"-"+version)
	adaptersDir := filepath.Join(srcDir, "adapters")
	if err := os.MkdirAll(adaptersDir, 0o755); err != nil {
		t.Fatalf("mkdir adapters: %v", err)
	}

	manifest := fmt.Sprintf(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: %q
  version: %q
  capability_tag: %q
  description: "Clean-room QLoRA adapter cartridge fixture"
  license: Apache-2.0
  authors:
    - name: community
runtime:
  mode: adapter
  base_socket: qwen3.5-9b-apache2
  adapter_gguf: adapters/demo.gguf
  min_context_tokens: 8192
  preferred_local_models:
    - qwen3.5:9b
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
  max_recipe_hints: 3
recipes:
  seed_file: recipes.jsonl
verification:
  sandbox: none
  commands: []
`, name, version, tag)

	writeTestFile(t, filepath.Join(srcDir, ManifestFileName), manifest)
	writeTestFile(t, filepath.Join(srcDir, "system.md"),
		fmt.Sprintf("You are the %s specialist (release %s).\n", name, version),
	)

	var seeds strings.Builder
	for i := 1; i <= seedCount; i++ {
		fmt.Fprintf(&seeds,
			`{"title":"%s idiom %d","intent":"Deterministic pattern %d for %s","capability_tag":%q,"lang_stack":"go","solution_pattern":"func Pattern%d() error { return nil }","source_license":"Apache-2.0","trainable":true}`+"\n",
			name, i, i, version, tag, i,
		)
	}
	writeTestFile(t, filepath.Join(srcDir, "recipes.jsonl"), seeds.String())

	if err := os.WriteFile(filepath.Join(adaptersDir, "demo.gguf"), ggufBytes, 0o644); err != nil {
		t.Fatalf("write adapters/demo.gguf: %v", err)
	}
	return srcDir
}

func buildSignedArchiveFromMapForTest(t *testing.T, files map[string][]byte) string {
	t.Helper()
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var sums strings.Builder
	for _, k := range keys {
		sum := sha256.Sum256(files[k])
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), k)
	}

	all := make(map[string][]byte, len(files)+1)
	for k, v := range files {
		all[k] = v
	}
	all[BundleSumsFileName] = []byte(sums.String())

	allKeys := make([]string, 0, len(all))
	for k := range all {
		allKeys = append(allKeys, k)
	}
	sort.Strings(allKeys)

	archivePath := filepath.Join(t.TempDir(), "custom.cartridge.tar.gz")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)
	for _, k := range allKeys {
		data := all[k]
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     k,
			Size:     int64(len(data)),
			Mode:     0o644,
		}); err != nil {
			t.Fatalf("WriteHeader(%q): %v", k, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("Write(%q): %v", k, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return archivePath
}

func assertNoStagingOrBackupArtifacts(t *testing.T, parentDir string) {
	t.Helper()
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", parentDir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".galt-install-") {
			t.Fatalf("unexpected leftover staging/backup entry %q in %q", e.Name(), parentDir)
		}
	}
}

func TestInstallBundleFreshAdapterGGUFAndSQLiteSeeding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	ggufV3 := buildValidGGUFv3Bytes(3, 8, 4)
	srcV1 := stageAdapterCartridgeDirForTest(t, "demo-go-lora", "0.1.0", "lang:go", ggufV3, 2)
	archiveV1 := filepath.Join(t.TempDir(), "demo-go-lora-0.1.0.cartridge.tar.gz")

	packRep, err := PackBundle(srcV1, archiveV1, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("PackBundle(demo-go-lora v0.1.0): %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "install_seed.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "mock-4d",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	emb := &mockEmbedder{
		model: "mock-4d",
		response: [][]float32{
			{1.0, 0.0, 0.0, 0.0},
			{0.0, 1.0, 0.0, 0.0},
		},
	}

	// Verify automatic creation of a nested non-existent destParentDir (0755).
	destParent := filepath.Join(t.TempDir(), "nested", "cartridges")
	installed, rep, err := InstallBundle(ctx, archiveV1, destParent, InstallOptions{
		RequireCleanRoom: true,
		Store:            st,
		Embedder:         emb,
	})
	if err != nil {
		t.Fatalf("InstallBundle fresh install failed: %v", err)
	}

	realParent, err := filepath.EvalSymlinks(destParent)
	if err != nil {
		t.Fatalf("EvalSymlinks(destParent): %v", err)
	}
	wantDir := filepath.Join(realParent, "demo-go-lora")

	if installed.Dir != wantDir || rep.InstalledDir != wantDir {
		t.Fatalf("installed dir mismatch: cart.Dir=%q rep.InstalledDir=%q want=%q", installed.Dir, rep.InstalledDir, wantDir)
	}
	if installed.ManifestPath != filepath.Join(wantDir, ManifestFileName) {
		t.Fatalf("installed.ManifestPath = %q, want %q", installed.ManifestPath, filepath.Join(wantDir, ManifestFileName))
	}
	if rep.ReplacedExisting {
		t.Fatal("expected ReplacedExisting=false on fresh install")
	}
	if rep.SeededRecipes != 2 || rep.EmbeddedRecipes != 2 || emb.calls != 1 {
		t.Fatalf("unexpected seeding stats: seeded=%d embedded=%d embCalls=%d", rep.SeededRecipes, rep.EmbeddedRecipes, emb.calls)
	}
	if rep.Bundle.ArchiveSHA256 != packRep.ArchiveSHA256 {
		t.Fatalf("Bundle.ArchiveSHA256 = %q, want %q", rep.Bundle.ArchiveSHA256, packRep.ArchiveSHA256)
	}

	ggufPath, hasGGUF, err := installed.AdapterGGUFPath()
	if err != nil || !hasGGUF {
		t.Fatalf("installed.AdapterGGUFPath() = (%q, %v, %v), want valid GGUF", ggufPath, hasGGUF, err)
	}
	hdr, err := ValidateGGUFFile(ggufPath)
	if err != nil {
		t.Fatalf("ValidateGGUFFile(%q): %v", ggufPath, err)
	}
	if hdr.Version != 3 || hdr.TensorCount != 8 || hdr.MetadataKVCount != 4 {
		t.Fatalf("unexpected GGUFHeader: %+v", hdr)
	}

	hits, err := st.SearchRecipes(ctx, store.SearchQuery{
		Text:          "Pattern1 Deterministic",
		CapabilityTag: "lang:go",
		Limit:         10,
	})
	if err != nil {
		t.Fatalf("SearchRecipes after install: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 seeded FTS5 recipes in SQLite, got %d", len(hits))
	}
	assertNoStagingOrBackupArtifacts(t, realParent)

	// Verify SkipEmbedding=true performs lexical-only seeding without calling Embedder.
	dbLexPath := filepath.Join(t.TempDir(), "install_lexical.db")
	stLex, err := store.Open(ctx, store.Config{
		Path:       dbLexPath,
		EmbedModel: "mock-4d",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open lexical: %v", err)
	}
	defer func() { _ = stLex.Close() }()

	embUnused := &mockEmbedder{model: "mock-4d"}
	_, repLex, err := InstallBundle(ctx, archiveV1, t.TempDir(), InstallOptions{
		RequireCleanRoom: true,
		Store:            stLex,
		Embedder:         embUnused,
		SkipEmbedding:    true,
	})
	if err != nil {
		t.Fatalf("InstallBundle with SkipEmbedding=true failed: %v", err)
	}
	if repLex.SeededRecipes != 2 || repLex.EmbeddedRecipes != 0 || embUnused.calls != 0 {
		t.Fatalf("expected lexical-only seeding (2/0, 0 embed calls), got seeded=%d embedded=%d calls=%d",
			repLex.SeededRecipes, repLex.EmbeddedRecipes, embUnused.calls)
	}
}

func TestInstallBundleDuplicateRejectionForceUpgradeAndRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	srcV1 := stageAdapterCartridgeDirForTest(t, "ops-upgrade", "0.1.0", "ops:linux", buildValidGGUFv3Bytes(3, 4, 1), 1)
	writeTestFile(t, filepath.Join(srcV1, "obsolete-v1.txt"), "present only in v0.1.0\n")
	archiveV1 := filepath.Join(t.TempDir(), "ops-upgrade-0.1.0.cartridge.tar.gz")
	if _, err := PackBundle(srcV1, archiveV1, PackOptions{RequireCleanRoom: true}); err != nil {
		t.Fatalf("PackBundle v0.1.0: %v", err)
	}

	srcV2 := stageAdapterCartridgeDirForTest(t, "ops-upgrade", "0.2.0", "ops:linux", buildValidGGUFv3Bytes(3, 16, 6), 3)
	archiveV2 := filepath.Join(t.TempDir(), "ops-upgrade-0.2.0.cartridge.tar.gz")
	if _, err := PackBundle(srcV2, archiveV2, PackOptions{RequireCleanRoom: true}); err != nil {
		t.Fatalf("PackBundle v0.2.0: %v", err)
	}

	destParent := t.TempDir()
	cartV1, rep1, err := InstallBundle(ctx, archiveV1, destParent, InstallOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("initial v0.1.0 install failed: %v", err)
	}
	if rep1.ReplacedExisting || cartV1.Manifest.Metadata.Version != "0.1.0" {
		t.Fatalf("unexpected v0.1.0 result: ver=%s rep=%+v", cartV1.Manifest.Metadata.Version, rep1)
	}

	// 1. Duplicate install without Force must fail with ErrDestinationExists and preserve v0.1.0.
	_, _, err = InstallBundle(ctx, archiveV2, destParent, InstallOptions{Force: false})
	if !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("duplicate install without Force err = %v, want ErrDestinationExists", err)
	}
	stillV1, err := Load(cartV1.Dir)
	if err != nil || stillV1.Manifest.Metadata.Version != "0.1.0" {
		t.Fatalf("expected v0.1.0 to remain intact after duplicate rejection, got cart=%+v err=%v", stillV1, err)
	}

	// 2. Simulated failure during commit swap (second rename: extractTarget -> finalDir)
	// must atomically roll back backupDir -> finalDir so v0.1.0 remains intact!
	renameCallCount := 0
	_, _, swapErr := installBundleWithRename(
		ctx,
		archiveV2,
		destParent,
		InstallOptions{Force: true, RequireCleanRoom: true},
		func(oldpath, newpath string) error {
			renameCallCount++
			if renameCallCount == 2 {
				return syscall.EIO
			}
			return os.Rename(oldpath, newpath)
		},
	)
	if !errors.Is(swapErr, syscall.EIO) {
		t.Fatalf("expected simulated EIO swap failure, got %v", swapErr)
	}
	rolledBack, err := Load(cartV1.Dir)
	if err != nil {
		t.Fatalf("Load after swap rollback failed: %v", err)
	}
	if rolledBack.Manifest.Metadata.Version != "0.1.0" {
		t.Fatalf("rollback version = %q, want 0.1.0", rolledBack.Manifest.Metadata.Version)
	}
	if _, err := os.Stat(filepath.Join(cartV1.Dir, "obsolete-v1.txt")); err != nil {
		t.Fatalf("expected obsolete-v1.txt preserved on rollback: %v", err)
	}
	assertNoStagingOrBackupArtifacts(t, destParent)

	// 3. Real --force upgrade to v0.2.0 atomically swaps directory and seeds new recipes.
	dbPath := filepath.Join(t.TempDir(), "upgrade.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "mock-4d",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	cartV2, rep2, err := InstallBundle(ctx, archiveV2, destParent, InstallOptions{
		Force:            true,
		RequireCleanRoom: true,
		Store:            st,
		SkipEmbedding:    true,
	})
	if err != nil {
		t.Fatalf("InstallBundle --force v0.2.0 failed: %v", err)
	}
	if !rep2.ReplacedExisting {
		t.Fatal("expected ReplacedExisting=true on --force upgrade")
	}
	if cartV2.Manifest.Metadata.Version != "0.2.0" || rep2.SeededRecipes != 3 {
		t.Fatalf("unexpected v0.2.0 install result: ver=%q seeded=%d", cartV2.Manifest.Metadata.Version, rep2.SeededRecipes)
	}
	if !strings.Contains(cartV2.SystemPrompt, "release 0.2.0") {
		t.Fatalf("unexpected upgraded SystemPrompt: %q", cartV2.SystemPrompt)
	}
	if _, statErr := os.Stat(filepath.Join(cartV2.Dir, "obsolete-v1.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected full atomic swap to remove obsolete-v1.txt, statErr=%v", statErr)
	}
	ggufPath, _, err := cartV2.AdapterGGUFPath()
	if err != nil {
		t.Fatalf("upgraded AdapterGGUFPath: %v", err)
	}
	hdr, err := ValidateGGUFFile(ggufPath)
	if err != nil || hdr.TensorCount != 16 {
		t.Fatalf("expected upgraded GGUF TensorCount=16, got hdr=%+v err=%v", hdr, err)
	}
	assertNoStagingOrBackupArtifacts(t, destParent)
}

func TestInstallBundleRefusesSymlinkTargetsEvenWithForce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	archivePath := filepath.Join(t.TempDir(), "lang-go.cartridge.tar.gz")
	if _, err := PackBundle(langGoDir, archivePath, PackOptions{RequireCleanRoom: true}); err != nil {
		t.Fatalf("PackBundle(lang-go): %v", err)
	}

	// 1. Symlink at finalDir (<destParent>/lang-go -> outsideVictimDir) refused even with Force: true.
	outsideVictim := t.TempDir()
	sentinel := filepath.Join(outsideVictim, "do-not-touch.txt")
	writeTestFile(t, sentinel, "protected host data\n")

	destParent := t.TempDir()
	symlinkFinal := filepath.Join(destParent, "lang-go")
	if err := os.Symlink(outsideVictim, symlinkFinal); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}

	for _, force := range []bool{false, true} {
		_, _, err := InstallBundle(ctx, archivePath, destParent, InstallOptions{Force: force})
		if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("InstallBundle(symlink finalDir, Force=%v) err = %v, want ErrInvalidBundle + ErrPathEscapesCartridge", force, err)
		}
	}
	rawSentinel, err := os.ReadFile(sentinel)
	if err != nil || string(rawSentinel) != "protected host data\n" {
		t.Fatalf("outside symlink target was modified or deleted: err=%v data=%q", err, string(rawSentinel))
	}
	assertNoStagingOrBackupArtifacts(t, destParent)

	// 2. Dangling symlink at finalDir must also be caught via os.Lstat (not os.Stat!) even with Force: true.
	destDangling := t.TempDir()
	if err := os.Symlink(filepath.Join(destDangling, "missing-target"), filepath.Join(destDangling, "lang-go")); err != nil {
		t.Fatalf("dangling symlink: %v", err)
	}
	_, _, err = InstallBundle(ctx, archivePath, destDangling, InstallOptions{Force: true})
	if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
		t.Fatalf("InstallBundle(dangling symlink, Force=true) err = %v, want ErrInvalidBundle + ErrPathEscapesCartridge", err)
	}

	// 3. Symlink at destParentDir itself (including trailing slash) must be refused.
	parentLink := filepath.Join(t.TempDir(), "symlink-parent")
	if err := os.Symlink(outsideVictim, parentLink); err != nil {
		t.Fatalf("parent symlink: %v", err)
	}
	for _, candidateParent := range []string{parentLink, parentLink + string(filepath.Separator)} {
		_, _, err = InstallBundle(ctx, archivePath, candidateParent, InstallOptions{Force: true})
		if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("InstallBundle(symlink parent %q) err = %v, want ErrInvalidBundle + ErrPathEscapesCartridge", candidateParent, err)
		}
	}
}

func TestInstallBundleRejectsTamperedArchiveWithZeroPartialFiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Tampered tar member failing SHA256SUMS verification.
	manifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: tampered-demo
  version: 0.1.0
  capability_tag: lang:go
  description: Tampered bundle test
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
`
	goodSum := sha256.Sum256([]byte("clean system prompt\n"))
	manSum := sha256.Sum256([]byte(manifest))
	forgedSums := fmt.Sprintf("%s  %s\n%s  system.md\n",
		hex.EncodeToString(manSum[:]), ManifestFileName,
		hex.EncodeToString(goodSum[:]),
	)

	tamperedArchive := filepath.Join(t.TempDir(), "tampered.cartridge.tar.gz")
	f, err := os.Create(tamperedArchive)
	if err != nil {
		t.Fatal(err)
	}
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)
	for _, entry := range []struct {
		name string
		body string
	}{
		{ManifestFileName, manifest},
		{"system.md", "INJECTED TAMPERED PAYLOAD\n"},
		{BundleSumsFileName, forgedSums},
	} {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.name,
			Size:     int64(len(entry.body)),
			Mode:     0o644,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gzw.Close()
	_ = f.Close()

	destParent := t.TempDir()
	_, _, err = InstallBundle(ctx, tamperedArchive, destParent, InstallOptions{Force: true})
	if !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("InstallBundle(tampered SHA256SUMS) err = %v, want ErrInvalidBundle", err)
	}
	entries, err := os.ReadDir(destParent)
	if err != nil {
		t.Fatalf("ReadDir(destParent): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 partial files/dirs in destParent after tampered bundle rejection, got %d (%v)", len(entries), entries)
	}

	// 2. Bit-flipped corrupt gzip stream bytes also leave zero partial files.
	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	validArchive := filepath.Join(t.TempDir(), "valid.cartridge.tar.gz")
	if _, err := PackBundle(langGoDir, validArchive, PackOptions{RequireCleanRoom: true}); err != nil {
		t.Fatalf("PackBundle: %v", err)
	}
	rawBytes, err := os.ReadFile(validArchive)
	if err != nil {
		t.Fatal(err)
	}
	rawBytes[len(rawBytes)/2] ^= 0xff
	corruptGzip := filepath.Join(t.TempDir(), "corrupt-gzip.cartridge.tar.gz")
	if err := os.WriteFile(corruptGzip, rawBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err = InstallBundle(ctx, corruptGzip, destParent, InstallOptions{Force: true})
	if !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("InstallBundle(corrupt gzip) err = %v, want ErrInvalidBundle", err)
	}
	entries, err = os.ReadDir(destParent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 partial files in destParent after corrupt gzip rejection, got len=%d err=%v", len(entries), err)
	}
}

func TestInstallBundleRejectsCorruptGGUFNonCleanRoomAndUnsafeNames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rejects corrupt gguf inside cryptographically signed adapter bundle", func(t *testing.T) {
		t.Parallel()
		// PackBundle + VerifyBundle verify SHA256SUMS and YAML schema, while
		// InstallBundle additionally enforces binary GGUF header validation via AdapterGGUFPath().
		corruptGGUF := []byte("NOT_A_VALID_GGUF_HEADER_AT_ALL_1234567890")
		srcCorrupt := stageAdapterCartridgeDirForTest(t, "bad-lora", "0.1.0", "lang:go", corruptGGUF, 1)
		corruptArchive := filepath.Join(t.TempDir(), "bad-lora.cartridge.tar.gz")
		if _, err := PackBundle(srcCorrupt, corruptArchive, PackOptions{RequireCleanRoom: true}); err != nil {
			t.Fatalf("PackBundle(srcCorrupt): %v", err)
		}

		destParent := t.TempDir()
		_, _, err := InstallBundle(ctx, corruptArchive, destParent, InstallOptions{Force: true})
		if !errors.Is(err, ErrInvalidGGUF) || !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("InstallBundle(corrupt GGUF) err = %v, want ErrInvalidGGUF and ErrInvalidBundle", err)
		}
		entries, readErr := os.ReadDir(destParent)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("expected zero files in destParent after corrupt GGUF rejection, got len=%d err=%v", len(entries), readErr)
		}
	})

	t.Run("enforces RequireCleanRoom option against non-clean-room archives", func(t *testing.T) {
		t.Parallel()
		nonCleanManifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: internal-only
  version: 0.1.0
  capability_tag: ops:internal
  description: Private non-clean-room bundle
  license: Proprietary-NoTrain
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
provenance:
  clean_room: false
  source_license: Proprietary-NoTrain
  trainable: false
prompt:
  system_file: system.md
`
		srcDir := t.TempDir()
		writeTestFile(t, filepath.Join(srcDir, ManifestFileName), nonCleanManifest)
		writeTestFile(t, filepath.Join(srcDir, "system.md"), "Private ops prompt.\n")

		archivePath := filepath.Join(t.TempDir(), "internal-only.cartridge.tar.gz")
		if _, err := PackBundle(srcDir, archivePath, PackOptions{RequireCleanRoom: false}); err != nil {
			t.Fatalf("PackBundle(RequireCleanRoom=false): %v", err)
		}

		destParent := t.TempDir()
		_, _, err := InstallBundle(ctx, archivePath, destParent, InstallOptions{RequireCleanRoom: true})
		if !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected RequireCleanRoom=true to reject non-clean-room bundle with ErrInvalidBundle, got %v", err)
		}
		if entries, _ := os.ReadDir(destParent); len(entries) != 0 {
			t.Fatalf("expected empty destParent after RequireCleanRoom rejection, got %d entries", len(entries))
		}

		// When RequireCleanRoom is false, local private installation is allowed.
		installed, _, err := InstallBundle(ctx, archivePath, destParent, InstallOptions{RequireCleanRoom: false})
		if err != nil || installed.Name() != "internal-only" {
			t.Fatalf("expected RequireCleanRoom=false install to succeed, got cart=%+v err=%v", installed, err)
		}
	})

	t.Run("rejects traversal and hidden metadata.name values in signed archives", func(t *testing.T) {
		t.Parallel()
		outerDir := t.TempDir()
		destParent := filepath.Join(outerDir, "cartridges")

		for _, evilName := range []string{
			"../escaped-cart",
			".hidden-cart",
			"nested/subcart",
			`win\subcart`,
			"double..dot",
		} {
			manifest := fmt.Sprintf(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: %q
  version: 0.1.0
  capability_tag: lang:go
  description: Adversarial metadata.name fixture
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
`, evilName)
			archivePath := buildSignedArchiveFromMapForTest(t, map[string][]byte{
				ManifestFileName: []byte(manifest),
				"system.md":      []byte("Prompt.\n"),
			})

			_, _, err := InstallBundle(ctx, archivePath, destParent, InstallOptions{Force: true})
			if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
				t.Fatalf("InstallBundle(metadata.name=%q) err = %v, want ErrInvalidBundle + ErrPathEscapesCartridge", evilName, err)
			}
			if _, statErr := os.Stat(filepath.Join(outerDir, "escaped-cart")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("metadata.name traversal %q escaped to outerDir!", evilName)
			}
		}
	})
}

func TestPackVerifyAndInstallLarge70MiBGGUFAdapterBundle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Rank-16 GGUF LoRA adapters for 9B-27B sockets typically range from 65-160 MiB.
	// Build a 70 MiB valid GGUF v3 adapter (> 64 MiB) and verify streaming PackBundle,
	// VerifyBundle, and InstallBundle succeed cleanly while >32 MiB non-adapter files fail.
	const adapterSize = 70 << 20 // 70 MiB
	srcDir := stageAdapterCartridgeDirForTest(t, "large-lora-go", "0.1.0", "lang:go", buildValidGGUFv3Bytes(3, 32, 8), 1)
	ggufPath := filepath.Join(srcDir, "adapters", "demo.gguf")
	if err := os.Truncate(ggufPath, adapterSize); err != nil {
		t.Fatalf("os.Truncate(70 MiB): %v", err)
	}

	archivePath := filepath.Join(t.TempDir(), "large-lora-go.cartridge.tar.gz")
	packRep, err := PackBundle(srcDir, archivePath, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("PackBundle(70 MiB GGUF adapter): %v", err)
	}

	destParent := t.TempDir()
	installed, instRep, err := InstallBundle(ctx, archivePath, destParent, InstallOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("InstallBundle(70 MiB GGUF adapter): %v", err)
	}
	if instRep.Bundle.ArchiveSHA256 != packRep.ArchiveSHA256 {
		t.Fatalf("ArchiveSHA256 mismatch: got %s, want %s", instRep.Bundle.ArchiveSHA256, packRep.ArchiveSHA256)
	}
	installedGGUF, ok, err := installed.AdapterGGUFPath()
	if err != nil || !ok {
		t.Fatalf("installed.AdapterGGUFPath(): ok=%v err=%v", ok, err)
	}
	hdr, err := ValidateGGUFFile(installedGGUF)
	if err != nil || hdr.FileSizeBytes != adapterSize {
		t.Fatalf("ValidateGGUFFile(70 MiB): hdr=%+v err=%v", hdr, err)
	}

	// Non-adapter files > 32 MiB must still fail closed during PackBundle.
	oversizedNonAdapter := filepath.Join(srcDir, "huge-notes.bin")
	if err := os.WriteFile(oversizedNonAdapter, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(oversizedNonAdapter, maxStandardEntryBytes+1024); err != nil {
		t.Fatal(err)
	}
	if _, err := PackBundle(srcDir, filepath.Join(t.TempDir(), "reject.tar.gz"), PackOptions{}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected >32 MiB non-adapter file to fail with ErrInvalidBundle, got %v", err)
	}
}
