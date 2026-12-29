package cartridge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPackBundleBitForBitReproducibility(t *testing.T) {
	t.Parallel()

	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	outDir := t.TempDir()
	archive1 := filepath.Join(outDir, "lang-go-1.cartridge.tar.gz")
	archive2 := filepath.Join(outDir, "lang-go-2.cartridge.tar.gz")

	rep1, err := PackBundle(langGoDir, archive1, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("first PackBundle(lang-go) failed: %v", err)
	}

	// Ensure wall-clock time advances between consecutive PackBundle runs so
	// any unpinned time.Now() leak into gzip or tar headers would diverge.
	time.Sleep(15 * time.Millisecond)

	rep2, err := PackBundle(langGoDir, archive2, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("second PackBundle(lang-go) failed: %v", err)
	}

	if rep1.ArchiveSHA256 == "" || rep1.ArchiveSHA256 != rep2.ArchiveSHA256 {
		t.Fatalf("ArchiveSHA256 mismatch across runs: %q vs %q", rep1.ArchiveSHA256, rep2.ArchiveSHA256)
	}
	if rep1.ArchiveBytes <= 0 || rep1.ArchiveBytes != rep2.ArchiveBytes {
		t.Fatalf("ArchiveBytes mismatch across runs: %d vs %d", rep1.ArchiveBytes, rep2.ArchiveBytes)
	}
	if !reflect.DeepEqual(rep1.Files, rep2.Files) {
		t.Fatalf("BundleReport.Files mismatch:\nrep1=%+v\nrep2=%+v", rep1.Files, rep2.Files)
	}

	raw1, err := os.ReadFile(archive1)
	if err != nil {
		t.Fatalf("read archive1: %v", err)
	}
	raw2, err := os.ReadFile(archive2)
	if err != nil {
		t.Fatalf("read archive2: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("packed .cartridge.tar.gz bytes differed across runs")
	}

	// Simulate Fedora (umask 0002 / 0664, newer mtime, editor junk files) vs
	// Arch (umask 0022 / 0644, older mtime, clean working tree) and verify
	// bit-for-bit identical output.
	fedoraCopy := copyCartridgeTreeForTest(t, langGoDir, 0o664, time.Date(2026, 12, 24, 18, 30, 0, 0, time.UTC))
	writeTestFile(t, filepath.Join(fedoraCopy, ".DS_Store"), "macos finder noise")
	writeTestFile(t, filepath.Join(fedoraCopy, ".cartridge.yaml.swp"), "vim swap noise")
	writeTestFile(t, filepath.Join(fedoraCopy, "system.md.un~"), "neovim undo noise")
	writeTestFile(t, filepath.Join(fedoraCopy, "notes~"), "backup file noise")
	writeTestFile(t, filepath.Join(fedoraCopy, BundleSumsFileName), "stale checksums that must be regenerated\n")
	if err := os.MkdirAll(filepath.Join(fedoraCopy, ".git", "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(fedoraCopy, ".git", "HEAD"), "ref: refs/heads/main\n")

	archCopy := copyCartridgeTreeForTest(t, langGoDir, 0o600, time.Date(2021, 5, 1, 0, 0, 0, 0, time.UTC))

	fedoraArchive := filepath.Join(outDir, "fedora.cartridge.tar.gz")
	archArchive := filepath.Join(outDir, "arch.cartridge.tar.gz")

	repFedora, err := PackBundle(fedoraCopy, fedoraArchive, PackOptions{})
	if err != nil {
		t.Fatalf("PackBundle(fedoraCopy) failed: %v", err)
	}
	repArch, err := PackBundle(archCopy, archArchive, PackOptions{})
	if err != nil {
		t.Fatalf("PackBundle(archCopy) failed: %v", err)
	}
	if repFedora.ArchiveSHA256 != rep1.ArchiveSHA256 || repArch.ArchiveSHA256 != rep1.ArchiveSHA256 {
		t.Fatalf("cross-host normalization SHA256 mismatch: base=%s fedora=%s arch=%s",
			rep1.ArchiveSHA256, repFedora.ArchiveSHA256, repArch.ArchiveSHA256)
	}

	// Verify normalized RFC 1952 gzip and POSIX PAX tar headers directly.
	gzr, err := gzip.NewReader(bytes.NewReader(raw1))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gzr.Close()
	if gzr.Header.OS != 255 || gzr.Header.Name != "" || (!gzr.Header.ModTime.IsZero() && gzr.Header.ModTime.Unix() != 0) {
		t.Fatalf("non-canonical gzip header: %+v", gzr.Header)
	}

	tr := tar.NewReader(gzr)
	var prevName string
	sawSums := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		if prevName != "" && hdr.Name <= prevName {
			t.Fatalf("tar entries not strictly sorted lexicographically: %q followed %q", hdr.Name, prevName)
		}
		prevName = hdr.Name
		if hdr.Name == BundleSumsFileName {
			sawSums = true
		}
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" || hdr.Mode != 0o644 || !hdr.ModTime.Equal(time.Unix(0, 0).UTC()) {
			t.Fatalf("non-canonical tar header for %q: uid=%d gid=%d uname=%q gname=%q mode=%o mtime=%v",
				hdr.Name, hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname, hdr.Mode, hdr.ModTime)
		}
	}
	if !sawSums {
		t.Fatalf("expected %s inside archive", BundleSumsFileName)
	}
}

func TestVerifyBundleRoundTripExtractAndRePack(t *testing.T) {
	t.Parallel()

	langGoDir := filepath.Join("..", "..", "cartridges", "lang-go")
	archivePath := filepath.Join(t.TempDir(), "lang-go.cartridge.tar.gz")

	packRep, err := PackBundle(langGoDir, archivePath, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("PackBundle(lang-go) failed: %v", err)
	}
	if packRep.Name != "lang-go" || packRep.CapabilityTag != "lang:go" || !packRep.CleanRoom || packRep.License != "Apache-2.0" {
		t.Fatalf("unexpected PackBundle report metadata: %+v", packRep)
	}

	// 1. Round-trip extraction into an existing empty t.TempDir().
	extractDir := t.TempDir()
	cart, verifyRep, err := VerifyBundle(archivePath, extractDir)
	if err != nil {
		t.Fatalf("VerifyBundle into t.TempDir() failed: %v", err)
	}
	if cart.Name() != "lang-go" || cart.CapabilityTag() != "lang:go" || len(cart.SeedRecipes) != 2 {
		t.Fatalf("unexpected verified Cartridge: name=%q tag=%q seeds=%d", cart.Name(), cart.CapabilityTag(), len(cart.SeedRecipes))
	}
	if !strings.Contains(cart.SystemPrompt, "focused Go engineering specialist") {
		t.Fatalf("unexpected verified SystemPrompt: %q", cart.SystemPrompt)
	}
	if verifyRep.ArchiveSHA256 != packRep.ArchiveSHA256 || verifyRep.ArchiveBytes != packRep.ArchiveBytes {
		t.Fatalf("VerifyBundle archive hash/size mismatch: got (%s, %d), want (%s, %d)",
			verifyRep.ArchiveSHA256, verifyRep.ArchiveBytes, packRep.ArchiveSHA256, packRep.ArchiveBytes)
	}
	if !reflect.DeepEqual(verifyRep.Files, packRep.Files) {
		t.Fatalf("VerifyBundle files mismatch:\ngot=%+v\nwant=%+v", verifyRep.Files, packRep.Files)
	}
	if _, err := os.Stat(filepath.Join(extractDir, BundleSumsFileName)); err != nil {
		t.Fatalf("expected extracted %s on disk: %v", BundleSumsFileName, err)
	}

	// 2. Re-packing the extracted directory (which now has SHA256SUMS on disk)
	// must skip the existing SHA256SUMS and produce the exact same SHA-256!
	repackPath := filepath.Join(t.TempDir(), "repacked.cartridge.tar.gz")
	repackRep, err := PackBundle(extractDir, repackPath, PackOptions{RequireCleanRoom: true})
	if err != nil {
		t.Fatalf("re-pack extracted bundle failed: %v", err)
	}
	if repackRep.ArchiveSHA256 != packRep.ArchiveSHA256 {
		t.Fatalf("re-packed ArchiveSHA256 = %s, want %s", repackRep.ArchiveSHA256, packRep.ArchiveSHA256)
	}

	// 3. Verify-only mode (extractToDir == "") uses and cleans up an ephemeral dir.
	ephemeralCart, ephemeralRep, err := VerifyBundle(archivePath, "")
	if err != nil {
		t.Fatalf("VerifyBundle with empty extractToDir failed: %v", err)
	}
	if ephemeralCart.Name() != "lang-go" || ephemeralCart.Dir != "" || ephemeralRep.ArchiveSHA256 != packRep.ArchiveSHA256 {
		t.Fatalf("unexpected ephemeral VerifyBundle result: dir=%q rep=%+v", ephemeralCart.Dir, ephemeralRep)
	}
}

func TestVerifyBundleAdversarialTarDefenses(t *testing.T) {
	t.Parallel()

	validFiles := map[string]string{
		ManifestFileName: `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: adv-test
  version: 0.1.0
  capability_tag: test:adv
  description: Adversarial tar defense fixture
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
`,
		"system.md": "Clean-room specialist instructions.\n",
	}

	sumsFor := func(m map[string]string) string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		// Keep canonical order.
		var buf strings.Builder
		for _, k := range []string{ManifestFileName, "system.md"} {
			if v, ok := m[k]; ok {
				sum := sha256.Sum256([]byte(v))
				fmt.Fprintf(&buf, "%s  %s\n", hex.EncodeToString(sum[:]), k)
			}
		}
		for _, k := range keys {
			if k == ManifestFileName || k == "system.md" {
				continue
			}
			sum := sha256.Sum256([]byte(m[k]))
			fmt.Fprintf(&buf, "%s  %s\n", hex.EncodeToString(sum[:]), k)
		}
		return buf.String()
	}

	type rawTarEntry struct {
		hdr  *tar.Header
		body io.Reader
	}

	buildCustomTarGz := func(t *testing.T, entries []rawTarEntry) string {
		t.Helper()
		archivePath := filepath.Join(t.TempDir(), "adversarial.cartridge.tar.gz")
		f, err := os.Create(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		gzw := gzip.NewWriter(f)
		tw := tar.NewWriter(gzw)
		for _, e := range entries {
			if e.hdr.Mode == 0 {
				e.hdr.Mode = 0o644
			}
			if err := tw.WriteHeader(e.hdr); err != nil {
				t.Fatalf("WriteHeader(%q): %v", e.hdr.Name, err)
			}
			if e.body != nil {
				if _, err := io.Copy(tw, e.body); err != nil {
					t.Fatalf("Write body(%q): %v", e.hdr.Name, err)
				}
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

	regEntry := func(name, content string) rawTarEntry {
		return rawTarEntry{
			hdr: &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     name,
				Size:     int64(len(content)),
				Mode:     0o644,
			},
			body: strings.NewReader(content),
		}
	}

	t.Run("tampered file content fails SHA256SUMS and cleans up destination", func(t *testing.T) {
		t.Parallel()
		origSums := sumsFor(validFiles)
		archivePath := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, validFiles[ManifestFileName]),
			regEntry("system.md", "TAMPERED MALICIOUS PROMPT INJECTION\n"),
			regEntry(BundleSumsFileName, origSums),
		})

		destDir := filepath.Join(t.TempDir(), "created-on-extract")
		_, _, err := VerifyBundle(archivePath, destDir)
		if !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("VerifyBundle tampered file err = %v, want ErrInvalidBundle", err)
		}
		if !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("expected sha256 mismatch message, got: %v", err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected failed VerifyBundle to clean up newly created destDir, statErr=%v", statErr)
		}
	})

	t.Run("zip-slip dot-dot tar header rejected without escaping root", func(t *testing.T) {
		t.Parallel()
		parentDir := t.TempDir()
		extractDir := filepath.Join(parentDir, "sub", "extract")

		for _, evilName := range []string{
			"../../evil.txt",
			"../evil.txt",
			"nested/../../../evil.txt",
			`..\..\evil.txt`,
			"/tmp/evil-abs.txt",
			"./non-canonical.txt",
			"double//slash.txt",
		} {
			archivePath := buildCustomTarGz(t, []rawTarEntry{
				regEntry(ManifestFileName, validFiles[ManifestFileName]),
				regEntry("system.md", validFiles["system.md"]),
				regEntry(evilName, "pwned\n"),
				regEntry(BundleSumsFileName, sumsFor(validFiles)),
			})

			_, _, err := VerifyBundle(archivePath, extractDir)
			if !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("VerifyBundle(%q) err = %v, want ErrInvalidBundle", evilName, err)
			}
			if _, statErr := os.Stat(filepath.Join(parentDir, "evil.txt")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("zip-slip file escaped to parentDir for header %q!", evilName)
			}
		}

		// Go's tar.Writer refuses to serialize NUL bytes in PAX headers, so test
		// both direct path validation and a NUL-injected SHA256SUMS entry.
		if err := validateArchiveEntryPath("bad\x00name.txt", false); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("validateArchiveEntryPath NUL err = %v, want ErrInvalidBundle", err)
		}
		nulSums := sumsFor(validFiles) + strings.Repeat("a", 64) + "  bad\x00name.txt\n"
		nulSumsArchive := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, validFiles[ManifestFileName]),
			regEntry("system.md", validFiles["system.md"]),
			regEntry(BundleSumsFileName, nulSums),
		})
		if _, _, err := VerifyBundle(nulSumsArchive, extractDir); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("VerifyBundle NUL in SHA256SUMS err = %v, want ErrInvalidBundle", err)
		}
	})

	t.Run("symlink hardlink and fifo tar headers rejected", func(t *testing.T) {
		t.Parallel()
		badHeaders := []*tar.Header{
			{Typeflag: tar.TypeSymlink, Name: "escape-sym", Linkname: "/etc/passwd"},
			{Typeflag: tar.TypeLink, Name: "escape-hard", Linkname: "../outside"},
			{Typeflag: tar.TypeFifo, Name: "named-pipe"},
		}
		for _, badHdr := range badHeaders {
			archivePath := buildCustomTarGz(t, []rawTarEntry{
				regEntry(ManifestFileName, validFiles[ManifestFileName]),
				{hdr: badHdr},
				regEntry("system.md", validFiles["system.md"]),
				regEntry(BundleSumsFileName, sumsFor(validFiles)),
			})
			_, _, err := VerifyBundle(archivePath, t.TempDir())
			if !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("VerifyBundle(type=%q) err = %v, want ErrInvalidBundle", badHdr.Typeflag, err)
			}
		}
	})

	t.Run("unlisted extra file missing sums and duplicate tar header rejected", func(t *testing.T) {
		t.Parallel()
		origSums := sumsFor(validFiles)

		// Unlisted extra file not in SHA256SUMS.
		unlistedArchive := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, validFiles[ManifestFileName]),
			regEntry("system.md", validFiles["system.md"]),
			regEntry("extra.sh", "echo smuggled\n"),
			regEntry(BundleSumsFileName, origSums),
		})
		if _, _, err := VerifyBundle(unlistedArchive, t.TempDir()); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected unlisted extra file rejection with ErrInvalidBundle, got %v", err)
		}

		// Missing SHA256SUMS completely.
		noSumsArchive := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, validFiles[ManifestFileName]),
			regEntry("system.md", validFiles["system.md"]),
		})
		if _, _, err := VerifyBundle(noSumsArchive, t.TempDir()); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected missing SHA256SUMS rejection with ErrInvalidBundle, got %v", err)
		}

		// Duplicate tar header desync attack.
		dupArchive := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, validFiles[ManifestFileName]),
			regEntry("system.md", validFiles["system.md"]),
			regEntry("system.md", "second poisoned system.md\n"),
			regEntry(BundleSumsFileName, origSums),
		})
		if _, _, err := VerifyBundle(dupArchive, t.TempDir()); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected duplicate tar entry rejection with ErrInvalidBundle, got %v", err)
		}
	})

	t.Run("gzip decompression bomb exceeding 128 MiB rejected", func(t *testing.T) {
		t.Parallel()
		// 129 MiB of zero bytes compresses down to ~130 KiB (well under the 64 MiB
		// compressed limit) while exceeding the 128 MiB extracted ceiling.
		const bombBytes = maxArchiveExtractedBytes + (1 << 20)
		archivePath := buildCustomTarGz(t, []rawTarEntry{
			{
				hdr: &tar.Header{
					Typeflag: tar.TypeReg,
					Name:     "bomb.bin",
					Size:     bombBytes,
					Mode:     0o644,
				},
				body: &zeroByteReader{remaining: bombBytes},
			},
		})
		_, _, err := VerifyBundle(archivePath, t.TempDir())
		if !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected decompression bomb to fail with ErrInvalidBundle, got %v", err)
		}
	})

	t.Run("forged clean-room bundle with tainted seed recipe rejected by schema load", func(t *testing.T) {
		t.Parallel()
		taintedManifest := validFiles[ManifestFileName] + "recipes:\n  seed_file: recipes.jsonl\n"
		taintedRecipes := `{"title":"Tainted","intent":"Laundered hint","capability_tag":"test:adv","lang_stack":"go","solution_pattern":"return nil","source_license":"Proprietary-NoTrain","trainable":false}` + "\n"
		forgedFiles := map[string]string{
			ManifestFileName: taintedManifest,
			"recipes.jsonl":  taintedRecipes,
			"system.md":      validFiles["system.md"],
		}
		archivePath := buildCustomTarGz(t, []rawTarEntry{
			regEntry(ManifestFileName, taintedManifest),
			regEntry("recipes.jsonl", taintedRecipes),
			regEntry("system.md", validFiles["system.md"]),
			regEntry(BundleSumsFileName, sumsFor(forgedFiles)),
		})
		_, _, err := VerifyBundle(archivePath, t.TempDir())
		if !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected tainted clean-room bundle to fail with ErrInvalidBundle, got %v", err)
		}
	})
}

func TestPackBundleCleanRoomAndSymlinkContainment(t *testing.T) {
	t.Parallel()

	t.Run("rejects unreferenced escaping or dangling symlinks inside cartridge dir", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		outsideSecret := filepath.Join(parent, "secret.txt")
		writeTestFile(t, outsideSecret, "top-secret host file")

		cartDir := filepath.Join(parent, "zig-cart")
		if _, err := Init(cartDir, InitOptions{CapabilityTag: "lang:zig"}); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if err := os.Symlink(outsideSecret, filepath.Join(cartDir, "unreferenced-escape.txt")); err != nil {
			t.Fatalf("symlink: %v", err)
		}

		outArchive := filepath.Join(parent, "zig.cartridge.tar.gz")
		_, err := PackBundle(cartDir, outArchive, PackOptions{})
		if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("expected escaping symlink to wrap ErrInvalidBundle and ErrPathEscapesCartridge, got %v", err)
		}

		// Replace escaping symlink with a dangling symlink and verify rejection.
		_ = os.Remove(filepath.Join(cartDir, "unreferenced-escape.txt"))
		if err := os.Symlink("does-not-exist.md", filepath.Join(cartDir, "dangling.md")); err != nil {
			t.Fatalf("dangling symlink: %v", err)
		}
		_, err = PackBundle(cartDir, outArchive, PackOptions{})
		if !errors.Is(err, ErrInvalidBundle) || !errors.Is(err, ErrPathEscapesCartridge) {
			t.Fatalf("expected dangling symlink to wrap ErrInvalidBundle and ErrPathEscapesCartridge, got %v", err)
		}
	})

	t.Run("rejects output archive path inside cartridge dir", func(t *testing.T) {
		t.Parallel()
		cartDir := filepath.Join(t.TempDir(), "self-pack")
		if _, err := Init(cartDir, InitOptions{CapabilityTag: "ops:test"}); err != nil {
			t.Fatalf("Init: %v", err)
		}
		if _, err := PackBundle(cartDir, filepath.Join(cartDir, "self.cartridge.tar.gz"), PackOptions{}); err == nil {
			t.Fatal("expected PackBundle to reject output path inside cartDir")
		}
	})

	t.Run("enforces RequireCleanRoom option even when manifest clean_room is false", func(t *testing.T) {
		t.Parallel()
		cartDir := t.TempDir()
		writeTestFile(t, filepath.Join(cartDir, ManifestFileName), `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: private-local
  version: 0.1.0
  capability_tag: ops:private
  description: Private local non-clean-room cartridge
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
`)
		writeTestFile(t, filepath.Join(cartDir, "system.md"), "Private local instructions.\n")

		outArchive := filepath.Join(t.TempDir(), "private.cartridge.tar.gz")
		if _, err := PackBundle(cartDir, outArchive, PackOptions{RequireCleanRoom: true}); err == nil {
			t.Fatal("expected PackBundle with RequireCleanRoom=true to reject non-permissive license")
		}
	})
}

func copyCartridgeTreeForTest(t *testing.T, srcDir string, fileMode os.FileMode, modTime time.Time) string {
	t.Helper()
	dstDir := filepath.Join(t.TempDir(), "cart-copy")
	err := filepath.WalkDir(srcDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, raw, fileMode); err != nil {
			return err
		}
		return os.Chtimes(target, modTime, modTime)
	})
	if err != nil {
		t.Fatalf("copyCartridgeTreeForTest(%q): %v", srcDir, err)
	}
	return dstDir
}

type zeroByteReader struct {
	remaining int64
}

func (z *zeroByteReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	clear(p)
	z.remaining -= int64(len(p))
	return len(p), nil
}
