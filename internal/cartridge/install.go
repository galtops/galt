package cartridge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

// Architectural & Go Mentorship Notes — Atomic Same-Filesystem Bundle Installation:
//
//  1. Why Staging Lives Inside destParentDir Instead of /tmp (EXDEV Defense):
//     On Fedora and Arch Linux workstations, /tmp is mounted as an in-RAM tmpfs
//     while ~/.config/galt and project workspaces live on persistent NVMe/LUKS2
//     filesystems. Extracting into os.TempDir() and calling os.Rename across
//     mountpoints fails immediately with syscall.EXDEV ("invalid cross-device
//     link"). Creating a 0700 sibling staging directory (.galt-install-stage-*)
//     inside the canonicalized destParentDir guarantees final commit executes as
//     an O(1) atomic metadata rename on the same filesystem.
//
//  2. Two-Step Directory Swap & Transactional Rollback (--force Upgrades):
//     POSIX rename(2) refuses to overwrite a non-empty target directory with
//     another directory (ENOTEMPTY). When Force is true and <destParent>/<name>
//     already exists, InstallBundle moves the live directory into an isolated
//     0700 sibling backup container (.galt-install-backup-*), renames the
//     cryptographically verified staged directory into <destParent>/<name>,
//     reloads the manifest, and seeds SQLite. If the commit rename, reload, or
//     SQLite seeding fails, a deferred rollback restores the previous directory
//     before removing temporary staging state.
//
//  3. Symlink & TOCTOU Hardening:
//     os.Lstat (never os.Stat, which follows symlinks and misreports dangling
//     symlinks as os.ErrNotExist) inspects both destParentDir and finalDir so a
//     pre-planted symlink cannot redirect installation or deletion outside
//     destParentDir—even with Force: true. At the kernel boundary, because
//     extractTarget is a real directory, POSIX rename(2) also refuses to follow
//     or overwrite a raced symlink at finalDir (returning ENOTDIR).

const (
	installStageDirPattern  = ".galt-install-stage-*"
	installBackupDirPattern = ".galt-install-backup-*"
)

// ErrDestinationExists is returned by InstallBundle when <destParentDir>/<name>
// already exists on disk and InstallOptions.Force is false.
var ErrDestinationExists = errors.New("cartridge install: destination directory already exists (pass --force to replace)")

// InstallOptions configures Cartridge bundle verification, atomic directory
// installation, and optional SQLite hybrid recipe seeding.
type InstallOptions struct {
	// Force atomically replaces an existing Cartridge directory at
	// <destParentDir>/<cart.Name()> via a sibling backup swap with rollback on
	// failure. Symlinks at the destination are always refused even when Force is true.
	Force bool

	// RequireCleanRoom rejects bundles where provenance.clean_room is false or
	// where metadata.license, provenance.source_license, or any SeedRecipe uses
	// a non-permissive license.
	RequireCleanRoom bool

	// Store optionally seeds the installed Cartridge's SeedRecipes into SQLite
	// via Seed(ctx, installedCart, opts.Store, emb) after installation.
	Store *store.SQLite

	// Embedder optionally computes vector embeddings during Seed when Store is
	// non-nil and SkipEmbedding is false.
	Embedder providers.Embedder

	// SkipEmbedding forces lexical-only FTS5 seeding (passing a nil Embedder to
	// Seed) even when Embedder is non-nil.
	SkipEmbedding bool

	// AllowPrereleaseFloor permits installing a Cartridge whose runtime.min_galt_version
	// matches the running prerelease binary's (Major, Minor, Patch) core.
	AllowPrereleaseFloor bool

	// ConfigDir supplies the active ~/.config/galt directory for customer X25519 keyring resolution on .cartridge.enc installs.
	ConfigDir string

	// CustomerKeyFile optionally overrides the customer X25519 private key file path for .cartridge.enc verification.
	CustomerKeyFile string

	// ExtraSigningPublicKeys optionally supplies extra trusted Ed25519 verification keys.
	ExtraSigningPublicKeys map[string]ed25519.PublicKey

	// OnWarning receives any non-fatal prerelease-floor warning emitted during bundle verification.
	OnWarning func(string)
}

// InstallReport summarizes a verified and atomically installed Cartridge bundle.
type InstallReport struct {
	Bundle           BundleReport `json:"bundle"`
	InstalledDir     string       `json:"installed_dir"`
	ReplacedExisting bool         `json:"replaced_existing"`
	SeededRecipes    int          `json:"seeded_recipes"`
	EmbeddedRecipes  int          `json:"embedded_recipes"`
}

// InstallBundle cryptographically verifies archivePath via VerifyBundle,
// validates clean-room provenance and GGUF LoRA headers when applicable,
// atomically installs the Cartridge into <destParentDir>/<cart.Name()>, reloads
// the installed Cartridge from its final path, and optionally seeds SQLite.
func InstallBundle(
	ctx context.Context,
	archivePath string,
	destParentDir string,
	opts InstallOptions,
) (*Cartridge, InstallReport, error) {
	return installBundleWithRename(ctx, archivePath, destParentDir, opts, os.Rename)
}

func installBundleWithRename(
	ctx context.Context,
	archivePath string,
	destParentDir string,
	opts InstallOptions,
	renameFn func(oldpath, newpath string) error,
) (*Cartridge, InstallReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, InstallReport{}, err
	}
	if renameFn == nil {
		renameFn = os.Rename
	}

	trimmedArchive := strings.TrimSpace(archivePath)
	if trimmedArchive == "" {
		return nil, InstallReport{}, fmt.Errorf("%w: archive path is required", ErrInvalidBundle)
	}
	absArchive, err := filepath.Abs(trimmedArchive)
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("%w: resolve archive path %q: %v", ErrInvalidBundle, trimmedArchive, err)
	}

	realParent, err := prepareInstallParentDir(destParentDir)
	if err != nil {
		return nil, InstallReport{}, err
	}

	if IsEncryptedBundlePath(absArchive) {
		return installEncryptedBundleAtomic(ctx, absArchive, realParent, opts, renameFn)
	}

	stageRoot, err := os.MkdirTemp(realParent, installStageDirPattern)
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("create staging directory in %q: %w", realParent, err)
	}
	defer func() {
		_ = os.RemoveAll(stageRoot)
	}()

	loadOpts := LoadOptions{
		AllowPrereleaseFloor: opts.AllowPrereleaseFloor,
		OnWarning:            opts.OnWarning,
	}
	extractTarget := filepath.Join(stageRoot, "extracted")
	verifiedCart, bundleRep, err := VerifyBundleWithOptions(absArchive, extractTarget, loadOpts)
	if err != nil {
		return nil, InstallReport{}, err
	}

	if opts.RequireCleanRoom {
		if !verifiedCart.Manifest.Provenance.CleanRoom {
			return nil, InstallReport{}, fmt.Errorf(
				"%w: cartridge %q has provenance.clean_room=false (clean-room bundle required)",
				ErrInvalidBundle, verifiedCart.Name(),
			)
		}
		if err := validateCleanRoomCompliance(verifiedCart); err != nil {
			return nil, InstallReport{}, fmt.Errorf("%w: %w", ErrInvalidBundle, err)
		}
	}

	if _, _, err := verifiedCart.AdapterGGUFPath(); err != nil {
		return nil, InstallReport{}, fmt.Errorf("%w: validate adapter_gguf: %w", ErrInvalidBundle, err)
	}

	cartName, err := validateInstallCartridgeName(verifiedCart.Name())
	if err != nil {
		return nil, InstallReport{}, err
	}
	finalDir := filepath.Join(realParent, cartName)
	if !isStrictSubpath(realParent, finalDir) {
		return nil, InstallReport{}, fmt.Errorf(
			"%w: %w: install target %q escapes destination parent %q",
			ErrInvalidBundle, ErrPathEscapesCartridge, finalDir, realParent,
		)
	}

	realArchiveCheck := absArchive
	if archiveParentReal, evalErr := filepath.EvalSymlinks(filepath.Dir(absArchive)); evalErr == nil {
		realArchiveCheck = filepath.Join(archiveParentReal, filepath.Base(absArchive))
	}
	if realArchiveCheck == finalDir || isStrictSubpath(finalDir, realArchiveCheck) {
		return nil, InstallReport{}, fmt.Errorf(
			"%w: archive %q must not reside inside destination directory %q",
			ErrInvalidBundle, absArchive, finalDir,
		)
	}

	if err := os.Chmod(extractTarget, 0o755); err != nil {
		return nil, InstallReport{}, fmt.Errorf("chmod staged cartridge directory: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, InstallReport{}, err
	}

	var (
		replacedExisting bool
		backupRoot       string
		backupDir        string
		committed        bool
		installSucceeded bool
	)
	defer func() {
		if backupRoot != "" {
			if committed && !installSucceeded {
				_ = os.RemoveAll(finalDir)
				_ = os.Rename(backupDir, finalDir)
			}
			_ = os.RemoveAll(backupRoot)
		} else if committed && !installSucceeded {
			_ = os.RemoveAll(finalDir)
		}
	}()

	lfi, statErr := os.Lstat(finalDir)
	switch {
	case statErr == nil:
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, InstallReport{}, fmt.Errorf(
				"%w: %w: destination %q is a symlink and will not be overwritten",
				ErrInvalidBundle, ErrPathEscapesCartridge, finalDir,
			)
		}
		if !opts.Force {
			return nil, InstallReport{}, fmt.Errorf("%w: %q", ErrDestinationExists, finalDir)
		}
		if !lfi.IsDir() {
			return nil, InstallReport{}, fmt.Errorf(
				"%w: existing destination %q is not a directory",
				ErrInvalidBundle, finalDir,
			)
		}

		replacedExisting = true
		backupRoot, err = os.MkdirTemp(realParent, installBackupDirPattern)
		if err != nil {
			return nil, InstallReport{}, fmt.Errorf("create backup staging directory in %q: %w", realParent, err)
		}
		backupDir = filepath.Join(backupRoot, cartName)

		if err := renameFn(finalDir, backupDir); err != nil {
			return nil, InstallReport{}, fmt.Errorf("backup existing cartridge %q: %w", finalDir, err)
		}
		if err := renameFn(extractTarget, finalDir); err != nil {
			if rbErr := os.Rename(backupDir, finalDir); rbErr != nil {
				return nil, InstallReport{}, fmt.Errorf(
					"commit cartridge %q to %q: %w (rollback from backup also failed: %v)",
					cartName, finalDir, err, rbErr,
				)
			}
			return nil, InstallReport{}, fmt.Errorf("commit cartridge %q to %q: %w", cartName, finalDir, err)
		}
		committed = true

	case errors.Is(statErr, os.ErrNotExist):
		if err := renameFn(extractTarget, finalDir); err != nil {
			return nil, InstallReport{}, fmt.Errorf("commit cartridge %q to %q: %w", cartName, finalDir, err)
		}
		committed = true

	default:
		return nil, InstallReport{}, fmt.Errorf("lstat destination %q: %w", finalDir, statErr)
	}

	installedCart, err := LoadWithOptions(finalDir, LoadOptions{
		AllowPrereleaseFloor: opts.AllowPrereleaseFloor,
	})
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("reload installed cartridge %q: %w", finalDir, err)
	}
	if _, _, err := installedCart.AdapterGGUFPath(); err != nil {
		return nil, InstallReport{}, fmt.Errorf("%w: validate installed adapter_gguf: %w", ErrInvalidBundle, err)
	}

	var (
		seededRecipes   int
		embeddedRecipes int
	)
	if opts.Store != nil {
		var emb providers.Embedder
		if !opts.SkipEmbedding && !isNilEmbedder(opts.Embedder) {
			emb = opts.Embedder
		}
		seedRep, err := Seed(ctx, installedCart, opts.Store, emb)
		if err != nil {
			return nil, InstallReport{}, fmt.Errorf("seed installed cartridge %q: %w", installedCart.Name(), err)
		}
		seededRecipes = seedRep.Upserted
		embeddedRecipes = seedRep.Embedded
	}

	installSucceeded = true
	return installedCart, InstallReport{
		Bundle:           bundleRep,
		InstalledDir:     installedCart.Dir,
		ReplacedExisting: replacedExisting,
		SeededRecipes:    seededRecipes,
		EmbeddedRecipes:  embeddedRecipes,
	}, nil
}

func prepareInstallParentDir(destParentDir string) (string, error) {
	trimmed := strings.TrimSpace(destParentDir)
	if trimmed == "" {
		return "", errors.New("cartridge install: destination parent directory is required")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf(
			"%w: %w: NUL byte in destination parent directory",
			ErrInvalidBundle, ErrPathEscapesCartridge,
		)
	}

	absParent, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve destination parent directory %q: %w", trimmed, err)
	}

	lfi, statErr := os.Lstat(absParent)
	switch {
	case statErr == nil:
		if lfi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf(
				"%w: %w: destination parent directory %q must not be a symlink",
				ErrInvalidBundle, ErrPathEscapesCartridge, absParent,
			)
		}
		if !lfi.IsDir() {
			return "", fmt.Errorf(
				"%w: destination parent directory %q exists and is not a directory",
				ErrInvalidBundle, absParent,
			)
		}
	case errors.Is(statErr, os.ErrNotExist):
		if err := os.MkdirAll(absParent, 0o755); err != nil {
			return "", fmt.Errorf("create destination parent directory %q: %w", absParent, err)
		}
		createdInfo, createdErr := os.Lstat(absParent)
		if createdErr != nil {
			return "", fmt.Errorf("lstat created destination parent directory %q: %w", absParent, createdErr)
		}
		if createdInfo.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf(
				"%w: %w: destination parent directory %q must not be a symlink",
				ErrInvalidBundle, ErrPathEscapesCartridge, absParent,
			)
		}
		if !createdInfo.IsDir() {
			return "", fmt.Errorf(
				"%w: destination parent directory %q is not a directory",
				ErrInvalidBundle, absParent,
			)
		}
	default:
		return "", fmt.Errorf("lstat destination parent directory %q: %w", absParent, statErr)
	}

	realParent, err := filepath.EvalSymlinks(absParent)
	if err != nil {
		return "", fmt.Errorf("eval symlinks for destination parent directory %q: %w", absParent, err)
	}
	return realParent, nil
}

func validateInstallCartridgeName(rawName string) (string, error) {
	if rawName == "" || strings.TrimSpace(rawName) != rawName {
		return "", fmt.Errorf(
			"%w: %w: invalid cartridge name %q",
			ErrInvalidBundle, ErrPathEscapesCartridge, rawName,
		)
	}
	if strings.ContainsRune(rawName, '\x00') ||
		strings.ContainsAny(rawName, `/\`) ||
		strings.HasPrefix(rawName, ".") ||
		strings.Contains(rawName, "..") ||
		filepath.IsAbs(rawName) ||
		filepath.VolumeName(rawName) != "" ||
		filepath.Base(rawName) != rawName ||
		filepath.Clean(rawName) != rawName {
		return "", fmt.Errorf(
			"%w: %w: cartridge name %q must be a clean single directory name",
			ErrInvalidBundle, ErrPathEscapesCartridge, rawName,
		)
	}
	return rawName, nil
}

func installEncryptedBundleAtomic(
	ctx context.Context,
	absArchive string,
	realParent string,
	opts InstallOptions,
	renameFn func(oldpath, newpath string) error,
) (*Cartridge, InstallReport, error) {
	loadOpts := LoadOptions{
		AllowPrereleaseFloor:   opts.AllowPrereleaseFloor,
		ConfigDir:              opts.ConfigDir,
		CustomerKeyFile:        opts.CustomerKeyFile,
		ExtraSigningPublicKeys: opts.ExtraSigningPublicKeys,
		OnWarning:              opts.OnWarning,
	}

	// Verify Ed25519 signature, SemVer floor, and customer X25519 decryption strictly in RAM first.
	verifiedCart, err := LoadEncryptedBundle(absArchive, loadOpts)
	if err != nil {
		return nil, InstallReport{}, err
	}
	_, encRep, err := VerifyEncryptedBundle(absArchive, LoadOptions{
		AllowPrereleaseFloor:   opts.AllowPrereleaseFloor,
		ExtraSigningPublicKeys: opts.ExtraSigningPublicKeys,
	})
	if err != nil {
		return nil, InstallReport{}, err
	}

	cartName, err := validateInstallCartridgeName(verifiedCart.Name())
	if err != nil {
		return nil, InstallReport{}, err
	}
	finalFile := filepath.Join(realParent, cartName+EncryptedBundleExt)
	if !isStrictSubpath(realParent, finalFile) {
		return nil, InstallReport{}, fmt.Errorf(
			"%w: %w: install target %q escapes destination parent %q",
			ErrInvalidBundle, ErrPathEscapesCartridge, finalFile, realParent,
		)
	}

	realArchiveCheck := absArchive
	if archiveParentReal, evalErr := filepath.EvalSymlinks(filepath.Dir(absArchive)); evalErr == nil {
		realArchiveCheck = filepath.Join(archiveParentReal, filepath.Base(absArchive))
	}
	if realArchiveCheck == finalFile {
		return nil, InstallReport{}, fmt.Errorf(
			"%w: archive %q is already at destination %q",
			ErrInvalidBundle, absArchive, finalFile,
		)
	}

	replacedExisting := false
	if lfi, statErr := os.Lstat(finalFile); statErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return nil, InstallReport{}, fmt.Errorf(
				"%w: %w: destination %q is a symlink and will not be overwritten",
				ErrInvalidBundle, ErrPathEscapesCartridge, finalFile,
			)
		}
		if lfi.IsDir() {
			return nil, InstallReport{}, fmt.Errorf(
				"%w: destination %q is an existing directory",
				ErrInvalidBundle, finalFile,
			)
		}
		if !opts.Force {
			return nil, InstallReport{}, fmt.Errorf("%w: %q", ErrDestinationExists, finalFile)
		}
		replacedExisting = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, InstallReport{}, fmt.Errorf("lstat destination %q: %w", finalFile, statErr)
	}

	srcF, err := os.OpenFile(absArchive, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("open archive %q: %w", absArchive, err)
	}
	defer srcF.Close()

	tmpFile, err := os.CreateTemp(realParent, ".galt-enc-install-*")
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("stage encrypted cartridge in %q: %w", realParent, err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmpFile, io.LimitReader(srcF, maxEncryptedBundleBytes+1)); err != nil {
		_ = tmpFile.Close()
		return nil, InstallReport{}, err
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return nil, InstallReport{}, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return nil, InstallReport{}, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, InstallReport{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, InstallReport{}, err
	}

	if err := renameFn(tmpPath, finalFile); err != nil {
		return nil, InstallReport{}, fmt.Errorf("commit encrypted cartridge to %q: %w", finalFile, err)
	}
	committed = true

	installedCart, err := LoadEncryptedBundle(finalFile, loadOpts)
	if err != nil {
		return nil, InstallReport{}, fmt.Errorf("reload installed encrypted cartridge %q: %w", finalFile, err)
	}

	// Hard IP Hygiene Rule: NEVER seed commercial encrypted recipes into store.db!
	return installedCart, InstallReport{
		Bundle: BundleReport{
			Name:          encRep.Name,
			Version:       encRep.Version,
			CapabilityTag: encRep.CapabilityTag,
			License:       encRep.License,
			CleanRoom:     encRep.CleanRoom,
			ArchivePath:   finalFile,
			ArchiveSHA256: encRep.ArchiveSHA256,
			ArchiveBytes:  encRep.ArchiveBytes,
		},
		InstalledDir:     finalFile,
		ReplacedExisting: replacedExisting,
		SeededRecipes:    0,
		EmbeddedRecipes:  0,
	}, nil
}
