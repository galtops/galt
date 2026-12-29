package cartridge

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

// Architectural & Go Mentorship Notes — Reproducible Packaging & Tar Hardening:
//
//  1. Why Standard `tar -czf` Is Non-Deterministic Across Hosts:
//     Packing the same directory on Fedora vs Arch Linux with stock `tar -czf`
//     produces different SHA-256 digests because:
//       - Filesystem directory iteration (`getdents64`) follows inode/hash-tree
//         order rather than lexicographical path order.
//       - Umask defaults differ across distros (e.g. Fedora user-private-group
//         `0002` yields `0664` files whereas Arch `0022` yields `0644`), and
//         host `uid`/`gid`/`uname`/`gname` and wall-clock `mtime` leak into
//         every 512-byte tar header and PAX extended attribute record.
//       - RFC 1952 gzip headers embed a 4-byte `MTIME`, original filename, and
//         host `OS` byte.
//     PackBundle eliminates all sources of host entropy by sorting slash-paths
//     lexicographically, pinning every tar.Header to PAX format with UID/GID 0,
//     empty user/group names, mode 0644, and Unix epoch (1970-01-01T00:00:00Z),
//     and pinning gzip's header to epochModTime with OS=255 (portable/unknown).
//
//  2. Why `archive/tar` + `compress/gzip` Require Explicit Security Guards:
//     Go's stdlib archive readers intentionally decode streams as-is without
//     enforcing filesystem policy:
//       - Gzip Bomb Defense: VerifyBundle enforces three orthogonal ceilings
//         before and during streaming extraction: compressed size (64 MiB),
//         tar header count (512), and cumulative uncompressed bytes (128 MiB).
//       - Gzip CRC32 Footer Verification: `tar.Reader.Next()` returns `io.EOF`
//         as soon as it reads the two 512-byte zero EOF blocks inside the tar
//         stream, BEFORE `gzip.Reader` necessarily consumes the trailing 8-byte
//         RFC 1952 CRC32 + ISIZE trailer. Explicitly draining `gzip.Reader` to
//         `io.EOF` forces checksum verification of the compressed stream.
//       - Zip-Slip, Symlink & Duplicate-Header Desync Defense: Every tar entry
//         must be `tar.TypeReg` or `tar.TypeDir` (blocking two-step symlink
//         escapes), pass raw segment checks against `..`, `\`, leading `/`, and
//         NUL bytes, appear at most once in the stream, and be created with
//         `O_CREATE|O_EXCL` before passing a strict two-way `SHA256SUMS`
//         bijection check and full `Load()` schema/clean-room validation.

const (
	// BundleSumsFileName is the canonical SHA-256 manifest embedded at the root
	// of every .cartridge.tar.gz archive in GNU `sha256sum -c` text format.
	BundleSumsFileName = "SHA256SUMS"

	// Defensive resource bounds enforced during bundle packing and verification
	// to prevent gzip decompression bombs and inode exhaustion while supporting
	// Phase 4 rank-16/32 GGUF LoRA adapters (typically 65–250 MiB).
	maxArchiveCompressedBytes int64 = 544 << 20 // 544 MiB compressed .tar.gz ceiling (512 MiB GGUF + Cartridge assets)
	maxArchiveExtractedBytes  int64 = 640 << 20 // 640 MiB cumulative uncompressed ceiling
	maxStandardEntryBytes     int64 = 32 << 20  // 32 MiB single-file ceiling for manifests/prompts/recipes/fixtures
	maxAdapterEntryBytes      int64 = 512 << 20 // 512 MiB single-file ceiling for adapters/*.gguf weights
	maxArchiveEntries         int   = 512       // Maximum tar headers per bundle
	maxTrailingTarPadBytes    int64 = 64 << 10  // Allowance for GNU/BSD tar block zero-padding

	// gzipOSUnknown is RFC 1952 Section 2.3.1's portable OS identifier (255).
	gzipOSUnknown byte = 255
)

var (
	// ErrInvalidBundle is returned when a Cartridge archive violates structural,
	// cryptographic, size, path-containment, or v1alpha1 schema/clean-room rules.
	ErrInvalidBundle = errors.New("cartridge bundle: invalid or unsafe archive")

	// canonicalBundleModTime pins all tar and gzip timestamps to Unix epoch UTC.
	canonicalBundleModTime = time.Unix(0, 0).UTC()
)

// PackOptions configures Cartridge bundle creation via PackBundle.
type PackOptions struct {
	// RequireCleanRoom enforces permissive open-source licenses (Apache-2.0,
	// MIT, or CC0-1.0) across metadata.license, provenance.source_license, and
	// every static SeedRecipe. When cart.Manifest.Provenance.CleanRoom is true,
	// clean-room checks are always enforced regardless of this field.
	RequireCleanRoom bool

	// AllowPrereleaseFloor permits packing a Cartridge whose runtime.min_galt_version
	// matches the running prerelease binary's (Major, Minor, Patch) core.
	AllowPrereleaseFloor bool

	// OnWarning receives any non-fatal prerelease-floor warning emitted during LoadWithOptions.
	OnWarning func(string)
}

// BundleFileEntry records the relative slash-path, hex SHA-256 digest, and byte
// length of one packaged Cartridge file covered by SHA256SUMS.
type BundleFileEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// BundleReport summarizes a packed or cryptographically verified Cartridge archive.
type BundleReport struct {
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	CapabilityTag string            `json:"capability_tag"`
	License       string            `json:"license"`
	CleanRoom     bool              `json:"clean_room"`
	ArchivePath   string            `json:"archive_path"`
	ArchiveSHA256 string            `json:"archive_sha256"`
	ArchiveBytes  int64             `json:"archive_bytes"`
	Files         []BundleFileEntry `json:"files"`
}

type stagedBundleFile struct {
	relSlash string
	srcPath  string // non-empty for on-disk files streamed via O_NOFOLLOW
	data     []byte // used only for small generated entries (SHA256SUMS)
	size     int64
	sha256   string
}

// PackBundle validates cartDir via Load, enforces clean-room license compliance,
// generates a canonical SHA256SUMS manifest, and atomically writes a bit-for-bit
// reproducible .cartridge.tar.gz archive to outArchivePath.
func PackBundle(cartDir string, outArchivePath string, opts PackOptions) (BundleReport, error) {
	trimmedOut := strings.TrimSpace(outArchivePath)
	if trimmedOut == "" {
		return BundleReport{}, errors.New("cartridge bundle: output archive path is required")
	}

	cart, err := LoadWithOptions(cartDir, LoadOptions{
		AllowPrereleaseFloor: opts.AllowPrereleaseFloor,
		OnWarning:            opts.OnWarning,
	})
	if err != nil {
		return BundleReport{}, fmt.Errorf("load cartridge for packing: %w", err)
	}

	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return BundleReport{}, fmt.Errorf("resolve output archive path %q: %w", trimmedOut, err)
	}
	if err := rejectOutputInsideCartridge(cart.Dir, absOut); err != nil {
		return BundleReport{}, err
	}

	requireCleanRoom := opts.RequireCleanRoom || cart.Manifest.Provenance.CleanRoom
	if requireCleanRoom {
		if err := validateCleanRoomCompliance(cart); err != nil {
			return BundleReport{}, err
		}
	}

	staged, err := collectDeterministicCartridgeFiles(cart.Dir)
	if err != nil {
		return BundleReport{}, err
	}

	files := make([]BundleFileEntry, len(staged))
	var sumsBuf bytes.Buffer
	for i, sf := range staged {
		files[i] = BundleFileEntry{
			Path:   sf.relSlash,
			SHA256: sf.sha256,
			Bytes:  sf.size,
		}
		// GNU coreutils `sha256sum` text-mode format uses two spaces so standard
		// `sha256sum -c SHA256SUMS` works directly on extracted directories.
		fmt.Fprintf(&sumsBuf, "%s  %s\n", sf.sha256, sf.relSlash)
	}

	sumsBytes := sumsBuf.Bytes()
	sumsSum := sha256.Sum256(sumsBytes)
	allEntries := make([]stagedBundleFile, 0, len(staged)+1)
	allEntries = append(allEntries, staged...)
	allEntries = append(allEntries, stagedBundleFile{
		relSlash: BundleSumsFileName,
		data:     sumsBytes,
		size:     int64(len(sumsBytes)),
		sha256:   hex.EncodeToString(sumsSum[:]),
	})
	sort.Slice(allEntries, func(i, j int) bool {
		return allEntries[i].relSlash < allEntries[j].relSlash
	})

	archiveSHA, archiveBytes, err := writeDeterministicTarGzAtomic(absOut, allEntries)
	if err != nil {
		return BundleReport{}, err
	}

	return BundleReport{
		Name:          cart.Manifest.Metadata.Name,
		Version:       cart.Manifest.Metadata.Version,
		CapabilityTag: cart.Manifest.Metadata.CapabilityTag,
		License:       cart.Manifest.Metadata.License,
		CleanRoom:     cart.Manifest.Provenance.CleanRoom,
		ArchivePath:   absOut,
		ArchiveSHA256: archiveSHA,
		ArchiveBytes:  archiveBytes,
		Files:         files,
	}, nil
}

// VerifyBundle safely extracts archivePath under strict decompression-bomb,
// entry-type, and path-traversal limits, verifies every extracted file against
// SHA256SUMS (with zero missing or unlisted extra files), and runs Load to
// validate the full v1alpha1 schema and ADR-001 clean-room invariants.
//
// When extractToDir is empty, extraction uses an ephemeral temporary directory
// that is removed before returning. When extractToDir is non-empty, it must
// either not yet exist or be an empty directory; on any verification failure,
// newly created files/directories are cleaned up before returning.
func VerifyBundle(archivePath string, extractToDir string) (*Cartridge, BundleReport, error) {
	return VerifyBundleWithOptions(archivePath, extractToDir, LoadOptions{})
}

// VerifyBundleWithOptions behaves like VerifyBundle while honoring opts.AllowPrereleaseFloor.
func VerifyBundleWithOptions(archivePath string, extractToDir string, opts LoadOptions) (*Cartridge, BundleReport, error) {
	trimmedArchive := strings.TrimSpace(archivePath)
	if trimmedArchive == "" {
		return nil, BundleReport{}, fmt.Errorf("%w: archive path is required", ErrInvalidBundle)
	}
	absArchive, err := filepath.Abs(trimmedArchive)
	if err != nil {
		return nil, BundleReport{}, fmt.Errorf("%w: resolve archive path %q: %v", ErrInvalidBundle, trimmedArchive, err)
	}

	f, err := os.OpenFile(absArchive, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, BundleReport{}, fmt.Errorf("%w: archive path %q must not be a symlink", ErrInvalidBundle, absArchive)
		}
		return nil, BundleReport{}, fmt.Errorf("open cartridge archive %q: %w", absArchive, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, BundleReport{}, fmt.Errorf("stat cartridge archive %q: %w", absArchive, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, BundleReport{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidBundle, absArchive)
	}
	if fi.Size() <= 0 {
		return nil, BundleReport{}, fmt.Errorf("%w: %q is empty", ErrInvalidBundle, absArchive)
	}
	if fi.Size() > maxArchiveCompressedBytes {
		return nil, BundleReport{}, fmt.Errorf(
			"%w: compressed size %d exceeds maximum %d bytes",
			ErrInvalidBundle, fi.Size(), maxArchiveCompressedBytes,
		)
	}

	workDir, ephemeral, cleanupOnFail, err := prepareExtractionTarget(extractToDir)
	if err != nil {
		return nil, BundleReport{}, err
	}
	succeeded := false
	defer func() {
		if ephemeral {
			_ = os.RemoveAll(workDir)
			return
		}
		if !succeeded && cleanupOnFail != nil {
			cleanupOnFail()
		}
	}()

	archiveHasher := sha256.New()
	compReader := &boundedHashReader{
		r:   f,
		max: maxArchiveCompressedBytes,
		h:   archiveHasher,
	}

	gzr, err := gzip.NewReader(compReader)
	if err != nil {
		return nil, BundleReport{}, fmt.Errorf("%w: invalid gzip header: %v", ErrInvalidBundle, err)
	}

	extractedFiles, totalExtracted, err := extractTarStreamBounded(gzr, workDir)
	if err != nil {
		_ = gzr.Close()
		return nil, BundleReport{}, err
	}

	// Drain any remaining tar record zero-padding inside the gzip stream so
	// compress/gzip reaches EOF and validates its trailing CRC32 + ISIZE footer.
	remAllow := maxArchiveExtractedBytes - totalExtracted
	if remAllow > maxTrailingTarPadBytes {
		remAllow = maxTrailingTarPadBytes
	}
	trailingN, err := io.Copy(io.Discard, io.LimitReader(gzr, remAllow+1))
	if err != nil {
		_ = gzr.Close()
		return nil, BundleReport{}, fmt.Errorf("%w: gzip stream corruption or CRC mismatch: %v", ErrInvalidBundle, err)
	}
	if trailingN > remAllow {
		_ = gzr.Close()
		return nil, BundleReport{}, fmt.Errorf("%w: excessive trailing uncompressed data past tar EOF", ErrInvalidBundle)
	}
	if err := gzr.Close(); err != nil {
		return nil, BundleReport{}, fmt.Errorf("%w: close gzip stream: %v", ErrInvalidBundle, err)
	}

	// Drain any remaining unread bytes on the underlying file handle so
	// archiveHasher covers 100% of the compressed file on disk while enforcing
	// the compressed byte cap even if the file grew concurrently.
	if _, err := io.Copy(io.Discard, compReader); err != nil {
		return nil, BundleReport{}, err
	}

	verifiedFiles, err := verifyExtractedChecksums(workDir, extractedFiles)
	if err != nil {
		return nil, BundleReport{}, err
	}

	cart, err := LoadWithOptions(workDir, opts)
	if err != nil {
		return nil, BundleReport{}, fmt.Errorf("%w: cartridge validation failed: %w", ErrInvalidBundle, err)
	}
	if cart.Manifest.Provenance.CleanRoom {
		if err := validateCleanRoomCompliance(cart); err != nil {
			return nil, BundleReport{}, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
		}
	}
	if _, _, err := cart.AdapterGGUFPath(); err != nil {
		return nil, BundleReport{}, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
	}

	if ephemeral {
		// Clear disk paths when using an ephemeral verification directory that
		// is deleted on return so callers do not hold stale /tmp references.
		cart.Dir = ""
		cart.ManifestPath = ""
	}

	succeeded = true
	return cart, BundleReport{
		Name:          cart.Manifest.Metadata.Name,
		Version:       cart.Manifest.Metadata.Version,
		CapabilityTag: cart.Manifest.Metadata.CapabilityTag,
		License:       cart.Manifest.Metadata.License,
		CleanRoom:     cart.Manifest.Provenance.CleanRoom,
		ArchivePath:   absArchive,
		ArchiveSHA256: hex.EncodeToString(archiveHasher.Sum(nil)),
		ArchiveBytes:  compReader.n,
		Files:         verifiedFiles,
	}, nil
}

func validateCleanRoomCompliance(cart *Cartridge) error {
	if !provenance.IsPermissiveOpenLicense(cart.Manifest.Metadata.License) {
		return fmt.Errorf(
			"cartridge bundle: clean-room packaging requires permissive open metadata.license, got %q",
			cart.Manifest.Metadata.License,
		)
	}
	if !provenance.IsPermissiveOpenLicense(cart.Manifest.Provenance.SourceLicense) {
		return fmt.Errorf(
			"cartridge bundle: clean-room packaging requires permissive open provenance.source_license, got %q",
			cart.Manifest.Provenance.SourceLicense,
		)
	}
	for i, sr := range cart.SeedRecipes {
		if !provenance.IsPermissiveOpenLicense(sr.SourceLicense) {
			return fmt.Errorf(
				"cartridge bundle: clean-room packaging requires permissive open license on seed recipe %d (%q), got %q",
				i, sr.Title, sr.SourceLicense,
			)
		}
	}
	return nil
}

func rejectOutputInsideCartridge(cartRealDir string, absOut string) error {
	checkCandidate := absOut
	if parentReal, err := filepath.EvalSymlinks(filepath.Dir(absOut)); err == nil {
		checkCandidate = filepath.Join(parentReal, filepath.Base(absOut))
	}
	if checkCandidate == cartRealDir || isStrictSubpath(cartRealDir, checkCandidate) {
		return fmt.Errorf(
			"cartridge bundle: output archive %q must not reside inside cartridge directory %q",
			absOut, cartRealDir,
		)
	}
	return nil
}

func shouldSkipPackEntry(relSlash string, base string, isDir bool, isSymlink bool) (skip bool, skipDir bool) {
	// Never skip a symlink before validating its target containment, even if an
	// attacker named the symlink ".DS_Store" or "foo.swp".
	if isSymlink {
		return false, false
	}
	if base == ".git" {
		return true, isDir
	}
	if isDir {
		return false, false
	}
	if relSlash == BundleSumsFileName {
		return true, false
	}
	if base == ".DS_Store" ||
		strings.HasSuffix(base, ".swp") ||
		strings.HasSuffix(base, ".un~") ||
		strings.HasSuffix(base, "~") {
		return true, false
	}
	return false, false
}

func collectDeterministicCartridgeFiles(cartRealDir string) ([]stagedBundleFile, error) {
	var staged []stagedBundleFile
	var totalBytes int64

	walkErr := filepath.WalkDir(cartRealDir, func(fullPath string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("walk cartridge directory %q: %w", fullPath, err)
		}
		rel, err := filepath.Rel(cartRealDir, fullPath)
		if err != nil {
			return fmt.Errorf("compute relative path for %q: %w", fullPath, err)
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		modeType := d.Type()
		isSymlink := modeType&os.ModeSymlink != 0

		skip, skipDir := shouldSkipPackEntry(relSlash, d.Name(), d.IsDir(), isSymlink)
		if skipDir {
			return filepath.SkipDir
		}
		if skip {
			return nil
		}

		readPath := fullPath
		if isSymlink {
			realTarget, err := filepath.EvalSymlinks(fullPath)
			if err != nil {
				return fmt.Errorf("%w: %w: dangling or broken symlink %q: %v", ErrInvalidBundle, ErrPathEscapesCartridge, relSlash, err)
			}
			if !isStrictSubpath(cartRealDir, realTarget) {
				return fmt.Errorf("%w: %w: symlink %q resolves outside cartridge directory", ErrInvalidBundle, ErrPathEscapesCartridge, relSlash)
			}
			targetInfo, err := os.Stat(realTarget)
			if err != nil {
				return fmt.Errorf("%w: stat symlink target %q: %v", ErrInvalidBundle, relSlash, err)
			}
			if targetInfo.IsDir() {
				return fmt.Errorf("%w: directory symlink %q is not permitted in cartridge bundles", ErrInvalidBundle, relSlash)
			}
			if !targetInfo.Mode().IsRegular() {
				return fmt.Errorf("%w: symlink %q points to non-regular file (%s)", ErrInvalidBundle, relSlash, targetInfo.Mode())
			}
			// Re-apply filename skip filter if an internal symlink had an ignored editor suffix.
			if skipTarget, _ := shouldSkipPackEntry(relSlash, d.Name(), false, false); skipTarget {
				return nil
			}
			readPath = realTarget
		} else {
			if d.IsDir() {
				return nil
			}
			if !modeType.IsRegular() {
				return fmt.Errorf("%w: unsupported non-regular file %q (%s)", ErrInvalidBundle, relSlash, modeType)
			}
		}

		if err := validateArchiveEntryPath(relSlash, false); err != nil {
			return err
		}
		// Reserve 1 header slot for the generated SHA256SUMS manifest.
		if len(staged)+1 >= maxArchiveEntries {
			return fmt.Errorf("%w: cartridge exceeds maximum %d files", ErrInvalidBundle, maxArchiveEntries-1)
		}

		entryCap := maxBundleEntryBytes(relSlash)
		remCap := maxArchiveExtractedBytes - totalBytes
		if entryCap > remCap {
			entryCap = remCap
		}
		size, shaHex, err := hashRegularFileBounded(readPath, entryCap)
		if err != nil {
			return fmt.Errorf("hash %q: %w", relSlash, err)
		}
		totalBytes += size

		staged = append(staged, stagedBundleFile{
			relSlash: relSlash,
			srcPath:  readPath,
			size:     size,
			sha256:   shaHex,
		})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	sort.Slice(staged, func(i, j int) bool {
		return staged[i].relSlash < staged[j].relSlash
	})
	return staged, nil
}

func maxBundleEntryBytes(relSlash string) int64 {
	if strings.HasPrefix(relSlash, "adapters/") && strings.HasSuffix(strings.ToLower(relSlash), ".gguf") {
		return maxAdapterEntryBytes
	}
	return maxStandardEntryBytes
}

func hashRegularFileBounded(filePath string, maxBytes int64) (int64, string, error) {
	if maxBytes < 0 {
		return 0, "", fmt.Errorf("%w: bundle payload exceeds %d uncompressed bytes", ErrInvalidBundle, maxArchiveExtractedBytes)
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return 0, "", fmt.Errorf("%w: %w: raced symlink on %q", ErrInvalidBundle, ErrPathEscapesCartridge, filePath)
		}
		return 0, "", err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if !fi.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%w: %q is not a regular file", ErrInvalidBundle, filePath)
	}
	if fi.Size() > maxBytes {
		return 0, "", fmt.Errorf("%w: file %q (%d bytes) exceeds bundle size cap (%d bytes)", ErrInvalidBundle, filePath, fi.Size(), maxBytes)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return 0, "", err
	}
	if n > maxBytes {
		return 0, "", fmt.Errorf("%w: file %q exceeds bundle size cap (%d bytes)", ErrInvalidBundle, filePath, maxBytes)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func streamVerifiedFileToTar(tw *tar.Writer, entry stagedBundleFile) error {
	f, err := os.OpenFile(entry.srcPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: %w: raced symlink on %q", ErrInvalidBundle, ErrPathEscapesCartridge, entry.relSlash)
		}
		return fmt.Errorf("open %q for tar stream: %w", entry.relSlash, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat %q for tar stream: %w", entry.relSlash, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file", ErrInvalidBundle, entry.relSlash)
	}
	if fi.Size() != entry.size {
		return fmt.Errorf("%w: file %q size changed during pack (%d -> %d)", ErrInvalidBundle, entry.relSlash, entry.size, fi.Size())
	}

	h := sha256.New()
	copied, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, entry.size+1))
	if err != nil {
		return fmt.Errorf("stream %q into tar: %w", entry.relSlash, err)
	}
	if copied != entry.size {
		return fmt.Errorf("%w: short or long copy on %q (%d != %d)", ErrInvalidBundle, entry.relSlash, copied, entry.size)
	}
	if gotSHA := hex.EncodeToString(h.Sum(nil)); gotSHA != entry.sha256 {
		return fmt.Errorf("%w: file %q mutated during pack (sha256 %s != %s)", ErrInvalidBundle, entry.relSlash, gotSHA, entry.sha256)
	}
	return nil
}

// writeDeterministicTarGzAtomic stages the reproducible .tar.gz archive in the
// destination's parent directory so os.Rename stays on the same mountpoint
// (avoiding EXDEV cross-device rename failures between tmpfs /tmp and NVMe).
func writeDeterministicTarGzAtomic(absOut string, entries []stagedBundleFile) (string, int64, error) {
	parentDir := filepath.Dir(absOut)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return "", 0, fmt.Errorf("create archive output directory %q: %w", parentDir, err)
	}

	tmpFile, err := os.CreateTemp(parentDir, ".galt-bundle-*.tmp")
	if err != nil {
		return "", 0, fmt.Errorf("create staging archive in %q: %w", parentDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	archiveHasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(tmpFile, archiveHasher)}

	gzw, err := gzip.NewWriterLevel(cw, gzip.BestCompression)
	if err != nil {
		return "", 0, fmt.Errorf("init gzip writer: %w", err)
	}
	// Configure RFC 1952 header fields BEFORE the first Write call flushes the
	// 10-byte gzip header to the underlying writer.
	gzw.Name = ""
	gzw.Comment = ""
	gzw.Extra = nil
	gzw.ModTime = canonicalBundleModTime
	gzw.OS = gzipOSUnknown

	tw := tar.NewWriter(gzw)
	for _, entry := range entries {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.relSlash,
			Size:     entry.size,
			Mode:     0o644,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  canonicalBundleModTime,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", 0, fmt.Errorf("write tar header for %q: %w", entry.relSlash, err)
		}
		if entry.srcPath == "" {
			if _, err := tw.Write(entry.data); err != nil {
				return "", 0, fmt.Errorf("write tar payload for %q: %w", entry.relSlash, err)
			}
			continue
		}
		if err := streamVerifiedFileToTar(tw, entry); err != nil {
			return "", 0, err
		}
	}

	if err := tw.Close(); err != nil {
		return "", 0, fmt.Errorf("finalize tar stream: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return "", 0, fmt.Errorf("finalize gzip stream: %w", err)
	}
	if cw.n > maxArchiveCompressedBytes {
		return "", 0, fmt.Errorf(
			"%w: packed archive size %d exceeds maximum %d bytes",
			ErrInvalidBundle, cw.n, maxArchiveCompressedBytes,
		)
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		return "", 0, fmt.Errorf("chmod staging archive: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", 0, fmt.Errorf("close staging archive: %w", err)
	}
	if err := os.Rename(tmpPath, absOut); err != nil {
		return "", 0, fmt.Errorf("commit archive %q: %w", absOut, err)
	}
	cleanupTmp = false

	return hex.EncodeToString(archiveHasher.Sum(nil)), cw.n, nil
}

// prepareExtractionTarget prepares either an ephemeral temp directory (when
// extractToDir is empty) or a clean destination directory (when non-empty),
// returning a rollback closure that removes only newly created filesystem state
// if verification fails.
func prepareExtractionTarget(extractToDir string) (workDir string, ephemeral bool, cleanupOnFail func(), err error) {
	trimmed := strings.TrimSpace(extractToDir)
	if trimmed == "" {
		tmpDir, err := os.MkdirTemp("", "galt-bundle-verify-*")
		if err != nil {
			return "", false, nil, fmt.Errorf("create verification temp dir: %w", err)
		}
		realTmp, err := filepath.EvalSymlinks(tmpDir)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", false, nil, fmt.Errorf("resolve verification temp dir: %w", err)
		}
		return realTmp, true, nil, nil
	}

	absTarget, err := filepath.Abs(trimmed)
	if err != nil {
		return "", false, nil, fmt.Errorf("resolve extractToDir %q: %w", trimmed, err)
	}

	lfi, statErr := os.Lstat(absTarget)
	if statErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return "", false, nil, fmt.Errorf("%w: extractToDir %q must not be a symlink", ErrInvalidBundle, absTarget)
		}
		if !lfi.IsDir() {
			return "", false, nil, fmt.Errorf("%w: extractToDir %q exists and is not a directory", ErrInvalidBundle, absTarget)
		}
		entries, err := os.ReadDir(absTarget)
		if err != nil {
			return "", false, nil, fmt.Errorf("read extractToDir %q: %w", absTarget, err)
		}
		if len(entries) > 0 {
			return "", false, nil, fmt.Errorf("%w: extractToDir %q must be empty before extraction", ErrInvalidBundle, absTarget)
		}
		realTarget, err := filepath.EvalSymlinks(absTarget)
		if err != nil {
			return "", false, nil, fmt.Errorf("eval symlinks for extractToDir %q: %w", absTarget, err)
		}
		cleanupChildren := func() {
			items, err := os.ReadDir(realTarget)
			if err != nil {
				return
			}
			for _, item := range items {
				_ = os.RemoveAll(filepath.Join(realTarget, item.Name()))
			}
		}
		return realTarget, false, cleanupChildren, nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return "", false, nil, fmt.Errorf("stat extractToDir %q: %w", absTarget, statErr)
	}

	// Track the highest non-existent ancestor so failure cleanup removes the
	// entire newly created directory chain without touching pre-existing parents.
	missingRoot := absTarget
	for {
		parent := filepath.Dir(missingRoot)
		if parent == missingRoot {
			break
		}
		if _, err := os.Lstat(parent); err == nil {
			break
		}
		missingRoot = parent
	}

	if err := os.MkdirAll(absTarget, 0o755); err != nil {
		return "", false, nil, fmt.Errorf("create extractToDir %q: %w", absTarget, err)
	}
	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		_ = os.RemoveAll(missingRoot)
		return "", false, nil, fmt.Errorf("eval symlinks for extractToDir %q: %w", absTarget, err)
	}
	return realTarget, false, func() { _ = os.RemoveAll(missingRoot) }, nil
}

func extractTarStreamBounded(r io.Reader, workDir string) (map[string]BundleFileEntry, int64, error) {
	tr := tar.NewReader(r)
	extracted := make(map[string]BundleFileEntry)
	seenEntries := make(map[string]struct{})
	var totalExtracted int64
	entryCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, totalExtracted, fmt.Errorf("%w: read tar header: %v", ErrInvalidBundle, err)
		}

		entryCount++
		if entryCount > maxArchiveEntries {
			return nil, totalExtracted, fmt.Errorf(
				"%w: archive exceeds maximum %d tar entries",
				ErrInvalidBundle, maxArchiveEntries,
			)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if hdr.Name == "." || hdr.Name == "./" {
				continue
			}
			if err := validateArchiveEntryPath(hdr.Name, true); err != nil {
				return nil, totalExtracted, err
			}
			cleanRel := strings.TrimSuffix(hdr.Name, "/")
			if _, dup := seenEntries[cleanRel]; dup {
				return nil, totalExtracted, fmt.Errorf("%w: duplicate tar entry %q", ErrInvalidBundle, cleanRel)
			}
			seenEntries[cleanRel] = struct{}{}

			destDir := filepath.Join(workDir, filepath.FromSlash(cleanRel))
			if !isStrictSubpath(workDir, destDir) {
				return nil, totalExtracted, fmt.Errorf("%w: directory %q escapes extraction root", ErrInvalidBundle, hdr.Name)
			}
			if err := os.MkdirAll(destDir, 0o755); err != nil {
				return nil, totalExtracted, fmt.Errorf("%w: create directory %q: %v", ErrInvalidBundle, cleanRel, err)
			}

		case tar.TypeReg:
			if err := validateArchiveEntryPath(hdr.Name, false); err != nil {
				return nil, totalExtracted, err
			}
			cleanRel := hdr.Name
			if _, dup := seenEntries[cleanRel]; dup {
				return nil, totalExtracted, fmt.Errorf("%w: duplicate tar entry %q", ErrInvalidBundle, cleanRel)
			}
			seenEntries[cleanRel] = struct{}{}

			if hdr.Size < 0 {
				return nil, totalExtracted, fmt.Errorf("%w: negative size %d for %q", ErrInvalidBundle, hdr.Size, cleanRel)
			}
			entryCap := maxBundleEntryBytes(cleanRel)
			if hdr.Size > entryCap {
				return nil, totalExtracted, fmt.Errorf(
					"%w: entry %q size %d exceeds maximum %d bytes",
					ErrInvalidBundle, cleanRel, hdr.Size, entryCap,
				)
			}
			if hdr.Size > maxArchiveExtractedBytes || totalExtracted+hdr.Size > maxArchiveExtractedBytes {
				return nil, totalExtracted, fmt.Errorf(
					"%w: extracted payload exceeds maximum %d bytes at %q",
					ErrInvalidBundle, maxArchiveExtractedBytes, cleanRel,
				)
			}

			destPath := filepath.Join(workDir, filepath.FromSlash(cleanRel))
			if !isStrictSubpath(workDir, destPath) {
				return nil, totalExtracted, fmt.Errorf("%w: file %q escapes extraction root", ErrInvalidBundle, cleanRel)
			}

			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return nil, totalExtracted, fmt.Errorf("%w: create parent directory for %q: %v", ErrInvalidBundle, cleanRel, err)
			}

			// O_EXCL|O_NOFOLLOW refuses to clobber any pre-existing file, directory, or symlink,
			// hardening against duplicate-entry and symlink-swap attacks at the syscall boundary.
			outFile, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
			if err != nil {
				return nil, totalExtracted, fmt.Errorf("%w: create extracted file %q: %v", ErrInvalidBundle, cleanRel, err)
			}

			fileHasher := sha256.New()
			budget := maxArchiveExtractedBytes - totalExtracted
			n, copyErr := io.Copy(io.MultiWriter(outFile, fileHasher), io.LimitReader(tr, budget+1))
			closeErr := outFile.Close()
			if copyErr != nil {
				return nil, totalExtracted, fmt.Errorf("%w: extract %q: %v", ErrInvalidBundle, cleanRel, copyErr)
			}
			if closeErr != nil {
				return nil, totalExtracted, fmt.Errorf("%w: close %q: %v", ErrInvalidBundle, cleanRel, closeErr)
			}
			if n > budget || n != hdr.Size {
				return nil, totalExtracted, fmt.Errorf(
					"%w: size mismatch extracting %q (copied %d, header %d)",
					ErrInvalidBundle, cleanRel, n, hdr.Size,
				)
			}

			totalExtracted += n
			extracted[cleanRel] = BundleFileEntry{
				Path:   cleanRel,
				SHA256: hex.EncodeToString(fileHasher.Sum(nil)),
				Bytes:  n,
			}

		default:
			return nil, totalExtracted, fmt.Errorf(
				"%w: disallowed tar entry type %q (0x%02x) for %q",
				ErrInvalidBundle, hdr.Typeflag, hdr.Typeflag, hdr.Name,
			)
		}
	}

	if entryCount == 0 {
		return nil, 0, fmt.Errorf("%w: tar archive contains zero entries", ErrInvalidBundle)
	}
	return extracted, totalExtracted, nil
}

// validateArchiveEntryPath inspects raw tar header paths prior to path.Clean so
// relative traversals ("a/../../evil"), Windows separators ("\"), leading "/",
// NUL bytes, and non-canonical segments (".", "//") are unconditionally rejected.
func validateArchiveEntryPath(rawName string, isDir bool) error {
	if rawName == "" {
		return fmt.Errorf("%w: empty tar entry path", ErrInvalidBundle)
	}
	if strings.ContainsRune(rawName, '\x00') {
		return fmt.Errorf("%w: NUL byte in tar entry path %q", ErrInvalidBundle, rawName)
	}
	if strings.ContainsRune(rawName, '\\') {
		return fmt.Errorf("%w: backslash in tar entry path %q", ErrInvalidBundle, rawName)
	}
	if strings.HasPrefix(rawName, "/") || filepath.IsAbs(rawName) || filepath.VolumeName(rawName) != "" {
		return fmt.Errorf("%w: absolute tar entry path %q is not allowed", ErrInvalidBundle, rawName)
	}

	trimmed := rawName
	if strings.HasSuffix(trimmed, "/") {
		if !isDir {
			return fmt.Errorf("%w: regular file tar entry %q must not end with '/'", ErrInvalidBundle, rawName)
		}
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	if trimmed == "" {
		return fmt.Errorf("%w: invalid root tar entry %q", ErrInvalidBundle, rawName)
	}

	for _, seg := range strings.Split(trimmed, "/") {
		switch seg {
		case "":
			return fmt.Errorf("%w: empty path segment in tar entry %q", ErrInvalidBundle, rawName)
		case ".":
			return fmt.Errorf("%w: non-canonical '.' segment in tar entry %q", ErrInvalidBundle, rawName)
		case "..":
			return fmt.Errorf("%w: path traversal '..' in tar entry %q", ErrInvalidBundle, rawName)
		}
	}

	if cleaned := path.Clean(trimmed); cleaned != trimmed {
		return fmt.Errorf("%w: non-canonical tar entry path %q", ErrInvalidBundle, rawName)
	}
	return nil
}

func verifyExtractedChecksums(workDir string, extracted map[string]BundleFileEntry) ([]BundleFileEntry, error) {
	if _, ok := extracted[BundleSumsFileName]; !ok {
		return nil, fmt.Errorf("%w: missing %s manifest", ErrInvalidBundle, BundleSumsFileName)
	}

	rawSums, err := os.ReadFile(filepath.Join(workDir, BundleSumsFileName))
	if err != nil {
		return nil, fmt.Errorf("%w: read extracted %s: %v", ErrInvalidBundle, BundleSumsFileName, err)
	}

	declared, err := parseSHA256Sums(rawSums)
	if err != nil {
		return nil, err
	}

	// Direction 1: Every file declared in SHA256SUMS must exist in the archive
	// and match its SHA-256 digest in constant time.
	verified := make([]BundleFileEntry, 0, len(declared))
	for relPath, wantHex := range declared {
		got, exists := extracted[relPath]
		if !exists {
			return nil, fmt.Errorf("%w: file %q declared in %s is missing from archive", ErrInvalidBundle, relPath, BundleSumsFileName)
		}
		if subtle.ConstantTimeCompare([]byte(got.SHA256), []byte(wantHex)) != 1 {
			return nil, fmt.Errorf(
				"%w: sha256 mismatch for %q (got %s, want %s)",
				ErrInvalidBundle, relPath, got.SHA256, wantHex,
			)
		}
		verified = append(verified, got)
	}

	// Direction 2: No unlisted extra files may exist in the extracted archive.
	for relPath := range extracted {
		if relPath == BundleSumsFileName {
			continue
		}
		if _, listed := declared[relPath]; !listed {
			return nil, fmt.Errorf(
				"%w: unlisted extra file %q in archive not covered by %s",
				ErrInvalidBundle, relPath, BundleSumsFileName,
			)
		}
	}

	sort.Slice(verified, func(i, j int) bool {
		return verified[i].Path < verified[j].Path
	})
	return verified, nil
}

func parseSHA256Sums(raw []byte) (map[string]string, error) {
	declared := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		digest, relPath, ok := strings.Cut(line, "  ")
		if !ok || len(digest) != sha256.Size*2 || !isLowerHex(digest) {
			return nil, fmt.Errorf("%w: malformed %s line %d", ErrInvalidBundle, BundleSumsFileName, lineNum)
		}
		if err := validateArchiveEntryPath(relPath, false); err != nil {
			return nil, fmt.Errorf("%w: invalid path %q on %s line %d: %v", ErrInvalidBundle, relPath, BundleSumsFileName, lineNum, err)
		}
		if relPath == BundleSumsFileName {
			return nil, fmt.Errorf("%w: %s cannot reference itself", ErrInvalidBundle, BundleSumsFileName)
		}
		if _, dup := declared[relPath]; dup {
			return nil, fmt.Errorf("%w: duplicate path %q in %s", ErrInvalidBundle, relPath, BundleSumsFileName)
		}
		declared[relPath] = digest
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan %s: %v", ErrInvalidBundle, BundleSumsFileName, err)
	}
	if len(declared) == 0 {
		return nil, fmt.Errorf("%w: %s contains zero file entries", ErrInvalidBundle, BundleSumsFileName)
	}
	return declared, nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

type boundedHashReader struct {
	r   io.Reader
	max int64
	n   int64
	h   hash.Hash
}

func (br *boundedHashReader) Read(p []byte) (int, error) {
	rem := br.max - br.n
	if rem < 0 {
		return 0, fmt.Errorf("%w: compressed stream exceeds maximum %d bytes", ErrInvalidBundle, br.max)
	}
	// Allow reading at most rem+1 bytes so we deterministically detect overflow.
	if int64(len(p)) > rem+1 {
		p = p[:rem+1]
	}
	n, err := br.r.Read(p)
	if n > 0 {
		br.n += int64(n)
		if br.n > br.max {
			return n, fmt.Errorf("%w: compressed stream exceeds maximum %d bytes", ErrInvalidBundle, br.max)
		}
		_, _ = br.h.Write(p[:n])
	}
	return n, err
}
