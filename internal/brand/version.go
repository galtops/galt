package brand

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// defaultDevVersion is the untagged development base string for the NEXT planned
// release on main.
//
// Post-tag SemVer rule: Immediately after cutting a release tag (e.g. v0.2.0),
// bump defaultDevVersion and Version on main to the NEXT target version
// ("0.3.0-dev") so post-release development builds stamp 0.3.0-dev+<sha> (which
// strictly orders > 0.2.0 and < 0.3.0 under SemVer 2.0.0) and NEVER regress to
// 0.2.0-dev+<sha>.
const defaultDevVersion = "0.4.0-dev"

// Build-source provenance labels emitted in `galt version --json`.
const (
	BuildSourceReleaseLDFlags = "release_ldflags"
	BuildSourceGoModule       = "go_module"
	BuildSourceVCSBuildInfo   = "vcs_buildinfo"
	BuildSourceDevDefault     = "dev_default"

	// EnvelopeVersionTarGzV1 identifies the SHA256SUMS-verified .cartridge.tar.gz bundle format.
	EnvelopeVersionTarGzV1 = "cartridge.tar.gz/v1"

	// EnvelopeVersionEncV2 identifies the Ed25519-signed, per-customer X25519-encrypted .cartridge.enc v2 format.
	EnvelopeVersionEncV2 = "galtcart.enc/v2"
)

// Linker-overridable build variables (`-ldflags "-X github.com/galtops/galt/internal/brand.Version=0.2.0 ..."`).
// Leave BuildDate unset during normal builds so ResolveBuildInfo() derives a
// bit-for-bit reproducible UTC timestamp from SOURCE_DATE_EPOCH or vcs.time.
var (
	Version   = defaultDevVersion
	Commit    = ""
	BuildDate = ""
	TreeState = ""
)

var goPseudoVersionCommitRe = regexp.MustCompile(`[-.]\d{14}-([0-9a-f]{12})(\+dirty)?$`)

// BuildInfo holds normalized, reproducible binary build metadata.
type BuildInfo struct {
	App          string `json:"app"`
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	Dirty        bool   `json:"dirty"`
	GitTreeState string `json:"git_tree_state"`
	BuildDate    string `json:"build_date"`
	BuildSource  string `json:"build_source"`
	GoVersion    string `json:"go_version"`
	Platform     string `json:"platform"`
	CGOEnabled   bool   `json:"cgo_enabled"`
}

// OneLine formats the single-line, 100% filesystem-free output for `galt --version` / `-V`.
func (b BuildInfo) OneLine() string {
	commitLabel := b.Commit
	if commitLabel == "" {
		commitLabel = "unknown"
	} else if len(commitLabel) > 12 {
		commitLabel = commitLabel[:12]
	}
	if b.Dirty && !strings.HasSuffix(commitLabel, "-dirty") {
		commitLabel += "-dirty"
	}
	cgoFlag := 0
	if b.CGOEnabled {
		cgoFlag = 1
	}
	dateLabel := b.BuildDate
	if dateLabel == "" {
		dateLabel = "unknown"
	}
	return fmt.Sprintf(
		"%s version %s (commit %s, built %s, %s, %s, cgo=%d)",
		b.App, b.Version, commitLabel, dateLabel, b.GoVersion, b.Platform, cgoFlag,
	)
}

// EffectiveVersion returns the resolved SemVer 2.0.0 version string of the running binary.
func EffectiveVersion() string {
	return ResolveBuildInfo().Version
}

// EmbeddedSigningKeyIDs returns the public Ed25519 release signing key IDs
// compiled into this binary (public key identifiers only; never private material).
// Always returns a non-nil slice so JSON marshals cleanly as `[]` when empty.
func EmbeddedSigningKeyIDs() []string {
	return sortedSigningKeyIDs(EmbeddedSigningPublicKeys())
}

// SupportedCartridgeAPIVersions returns all Cartridge manifest apiVersion strings
// accepted by this binary.
func SupportedCartridgeAPIVersions() []string {
	return []string{CartridgeAPIVersion}
}

// SupportedEnvelopeVersions returns all Cartridge archive/envelope wire formats
// supported by this binary.
func SupportedEnvelopeVersions() []string {
	return []string{EnvelopeVersionTarGzV1, EnvelopeVersionEncV2}
}

// RedactHomePath replaces a leading user home directory prefix with "~" so
// diagnostic `galt version --json` output can be pasted into tickets without
// leaking local OS usernames.
func RedactHomePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return p
	}
	return redactHomePathWithDir(p, home)
}

func redactHomePathWithDir(p string, home string) string {
	trimmedPath := strings.TrimSpace(p)
	trimmedHome := strings.TrimRight(strings.TrimSpace(home), `/\`)
	if trimmedPath == "" || trimmedHome == "" {
		return trimmedPath
	}
	cleanPath := filepath.Clean(trimmedPath)
	cleanHome := filepath.Clean(trimmedHome)
	if cleanPath == cleanHome {
		return "~"
	}
	prefix := cleanHome + string(filepath.Separator)
	if strings.HasPrefix(cleanPath, prefix) {
		return "~" + string(filepath.Separator) + strings.TrimPrefix(cleanPath, prefix)
	}
	return trimmedPath
}

// ResolveBuildInfo computes deterministic build metadata using linker overrides,
// Go module build info (`go install ...@vX.Y.Z`), embedded VCS settings, and
// reproducible SOURCE_DATE_EPOCH / vcs.time timestamps.
func ResolveBuildInfo() BuildInfo {
	var dbg *debug.BuildInfo
	if info, ok := debug.ReadBuildInfo(); ok {
		dbg = info
	}
	return resolveBuildInfoFrom(
		Version,
		Commit,
		BuildDate,
		TreeState,
		os.Getenv("SOURCE_DATE_EPOCH"),
		dbg,
	)
}

func resolveBuildInfoFrom(
	ldVersion string,
	ldCommit string,
	ldBuildDate string,
	ldTreeState string,
	sourceDateEpoch string,
	dbg *debug.BuildInfo,
) BuildInfo {
	var vcsRevision, vcsTime string
	var vcsModifiedSet, vcsModified bool
	var mainModVersion string

	if dbg != nil {
		mainModVersion = strings.TrimSpace(dbg.Main.Version)
		for _, s := range dbg.Settings {
			switch s.Key {
			case "vcs.revision":
				vcsRevision = strings.TrimSpace(s.Value)
			case "vcs.time":
				vcsTime = strings.TrimSpace(s.Value)
			case "vcs.modified":
				vcsModifiedSet = true
				vcsModified = strings.EqualFold(strings.TrimSpace(s.Value), "true")
			}
		}
	}

	// 1. Resolve commit SHA.
	commit := strings.TrimSpace(ldCommit)
	if commit == "" {
		commit = vcsRevision
	}
	if commit == "" && mainModVersion != "" {
		if m := goPseudoVersionCommitRe.FindStringSubmatch(mainModVersion); len(m) >= 2 {
			commit = m[1]
		}
	}

	// 2. Resolve dirty / git_tree_state.
	var dirty bool
	treeState := strings.ToLower(strings.TrimSpace(ldTreeState))
	switch treeState {
	case "dirty":
		dirty = true
	case "clean":
		dirty = false
	default:
		if vcsModifiedSet {
			dirty = vcsModified
			if dirty {
				treeState = "dirty"
			} else {
				treeState = "clean"
			}
		} else if strings.HasSuffix(mainModVersion, "+dirty") {
			dirty = true
			treeState = "dirty"
		} else if commit != "" || (mainModVersion != "" && mainModVersion != "(devel)") {
			treeState = "clean"
		} else {
			treeState = "unknown"
		}
	}

	// 3. Resolve canonical SemVer 2.0.0 version & build_source.
	// Priority:
	//   a) Explicit linker -X brand.Version (when overridden away from defaultDevVersion)
	//   b) debug.ReadBuildInfo().Main.Version (so `go install ...@v0.2.0` stamps cleanly)
	//   c) defaultDevVersion + VCS short SHA (+ ".dirty" if working tree modified)
	//   d) defaultDevVersion fallback
	trimmedLDVer := strings.TrimSpace(ldVersion)
	var resolvedVer, buildSource string
	switch {
	case trimmedLDVer != "" && trimmedLDVer != defaultDevVersion:
		resolvedVer = normalizeVersionToken(trimmedLDVer)
		buildSource = BuildSourceReleaseLDFlags

	case mainModVersion != "" && mainModVersion != "(devel)" && !isGoPseudoModuleVersion(mainModVersion):
		cleanMod := strings.TrimSuffix(mainModVersion, "+incompatible")
		cleanMod = strings.TrimSuffix(cleanMod, "+dirty")
		normMod := normalizeVersionToken(cleanMod)
		if _, err := ParseSemVer(normMod); err == nil {
			if dirty {
				if strings.Contains(normMod, "+") {
					resolvedVer = normMod + ".dirty"
				} else {
					resolvedVer = normMod + "+dirty"
				}
			} else {
				resolvedVer = normMod
			}
			buildSource = BuildSourceGoModule
		}
	}

	if resolvedVer == "" {
		baseVer := trimmedLDVer
		if baseVer == "" {
			baseVer = defaultDevVersion
		}
		baseVer = normalizeVersionToken(baseVer)
		if commit != "" {
			shortSHA := commit
			if len(shortSHA) > 8 {
				shortSHA = shortSHA[:8]
			}
			meta := shortSHA
			if dirty {
				meta += ".dirty"
			}
			if strings.Contains(baseVer, "+") {
				resolvedVer = baseVer + "." + meta
			} else {
				resolvedVer = baseVer + "+" + meta
			}
			buildSource = BuildSourceVCSBuildInfo
		} else {
			if dirty {
				resolvedVer = baseVer + "+dirty"
			} else {
				resolvedVer = baseVer
			}
			buildSource = BuildSourceDevDefault
		}
	}

	// 4. Resolve reproducible UTC build_date (never wall-clock time.Now()).
	// Priority: explicit ldflags BuildDate -> SOURCE_DATE_EPOCH -> vcs.time -> "unknown".
	buildDate := normalizeReproducibleTimestamp(ldBuildDate)
	if buildDate == "" {
		buildDate = parseEpochSecondsUTC(sourceDateEpoch)
	}
	if buildDate == "" {
		buildDate = normalizeReproducibleTimestamp(vcsTime)
	}
	if buildDate == "" {
		buildDate = "unknown"
	}

	shortCommit := commit
	if len(shortCommit) > 12 {
		shortCommit = shortCommit[:12]
	}

	return BuildInfo{
		App:          AppName,
		Version:      resolvedVer,
		Commit:       shortCommit,
		Dirty:        dirty,
		GitTreeState: treeState,
		BuildDate:    buildDate,
		BuildSource:  buildSource,
		GoVersion:    runtime.Version(),
		Platform:     runtime.GOOS + "/" + runtime.GOARCH,
		CGOEnabled:   CGOEnabled,
	}
}

func isGoPseudoModuleVersion(modVer string) bool {
	clean := strings.TrimSuffix(strings.TrimSpace(modVer), "+incompatible")
	clean = strings.TrimSuffix(clean, "+dirty")
	return goPseudoVersionCommitRe.MatchString(clean)
}

func normalizeVersionToken(v string) string {
	trimmed := strings.TrimSpace(v)
	if len(trimmed) > 1 && (trimmed[0] == 'v' || trimmed[0] == 'V') && trimmed[1] >= '0' && trimmed[1] <= '9' {
		return trimmed[1:]
	}
	return trimmed
}

func normalizeReproducibleTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "unknown") {
		return ""
	}
	if epochFormatted := parseEpochSecondsUTC(s); epochFormatted != "" {
		return epochFormatted
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC().Format(time.RFC3339)
	}
	return s
}

func parseEpochSecondsUTC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, ok := isDigitsOnly(s); !ok {
		return ""
	}
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil || sec < 0 {
		return ""
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
