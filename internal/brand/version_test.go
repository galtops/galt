package brand

import (
	"errors"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestSemVerPrecedenceAndPrereleaseFloor(t *testing.T) {
	ordered := []string{
		"0.1.9",
		"0.2.0-alpha",
		"0.2.0-alpha.1",
		"0.2.0-dev",
		"0.2.0-dev+fccaa43",
		"0.2.0-rc.1",
		"0.2.0-rc.2",
		"0.2.0-rc.10",
		"0.2.0",
		"0.3.0-dev+11223344",
		"0.3.0-rc.1",
		"0.3.0",
		"1.0.0",
	}

	parsed := make([]SemVer, len(ordered))
	for i, raw := range ordered {
		sv, err := ParseSemVer(raw)
		if err != nil {
			t.Fatalf("ParseSemVer(%q): %v", raw, err)
		}
		parsed[i] = sv
	}

	// Build metadata (+fccaa43) must NOT alter precedence against 0.2.0-dev.
	if CompareSemVer(parsed[3], parsed[4]) != 0 {
		t.Fatalf("expected 0.2.0-dev == 0.2.0-dev+fccaa43 in precedence, got %d", CompareSemVer(parsed[3], parsed[4]))
	}

	for i := 0; i < len(parsed); i++ {
		for j := i + 1; j < len(parsed); j++ {
			if (i == 3 && j == 4) || (i == 4 && j == 3) {
				continue
			}
			got := CompareSemVer(parsed[i], parsed[j])
			if got >= 0 {
				t.Fatalf("expected %s < %s, CompareSemVer=%d", ordered[i], ordered[j], got)
			}
		}
	}

	// Reject malformed SemVer strings.
	for _, bad := range []string{"", "v", "0.2", "01.2.0", "0.2.0-01", "0.2.0-", "0.2.0+", "0.2.0-rc..1", "latest"} {
		if _, err := ParseSemVer(bad); err == nil {
			t.Fatalf("expected ParseSemVer(%q) to fail", bad)
		}
	}

	// Crucial peer-review invariant: 0.3.0-dev+<sha> MUST NOT satisfy min_galt_version "0.3.0" by default!
	if _, err := CheckMinGaltVersion("0.3.0-dev+abcdef12", "0.3.0", false); !errors.Is(err, ErrVersionFloorUnsatisfied) {
		t.Fatalf("expected 0.3.0-dev to fail min_galt_version 0.3.0 by default, got err=%v", err)
	}

	// Explicit --allow-prerelease-floor permits matching 0.3.0-dev core with a warning...
	warn, err := CheckMinGaltVersion("0.3.0-dev+abcdef12", "0.3.0", true)
	if err != nil {
		t.Fatalf("expected --allow-prerelease-floor to allow 0.3.0-dev for 0.3.0 floor, got %v", err)
	}
	if !strings.Contains(warn, "--allow-prerelease-floor") {
		t.Fatalf("expected explicit dogfooding warning, got %q", warn)
	}

	// ...but NEVER permits a lower core version (0.2.0-dev vs 0.3.0)!
	if _, err := CheckMinGaltVersion("0.2.0-dev+abcdef12", "0.3.0", true); !errors.Is(err, ErrVersionFloorUnsatisfied) {
		t.Fatalf("expected 0.2.0-dev to fail 0.3.0 floor even with --allow-prerelease-floor, got %v", err)
	}

	// Prerelease floor "0.3.0-rc.1" is satisfied by 0.3.0-rc.1, 0.3.0-rc.2, and 0.3.0, but not 0.3.0-dev.
	if _, err := CheckMinGaltVersion("0.3.0-rc.1", "0.3.0-rc.1", false); err != nil {
		t.Fatalf("0.3.0-rc.1 should satisfy 0.3.0-rc.1: %v", err)
	}
	if _, err := CheckMinGaltVersion("0.3.0", "0.3.0-rc.1", false); err != nil {
		t.Fatalf("0.3.0 should satisfy 0.3.0-rc.1: %v", err)
	}
	if _, err := CheckMinGaltVersion("0.3.0-dev", "0.3.0-rc.1", false); !errors.Is(err, ErrVersionFloorUnsatisfied) {
		t.Fatalf("0.3.0-dev should NOT satisfy 0.3.0-rc.1 without override: %v", err)
	}

	// Post-tag 0.3.0-dev+<sha> DOES naturally satisfy prior release floor "0.2.0"!
	if _, err := CheckMinGaltVersion("0.3.0-dev+fccaa430", "0.2.0", false); err != nil {
		t.Fatalf("post-tag 0.3.0-dev+fccaa430 must satisfy 0.2.0 floor: %v", err)
	}
}

func TestResolveBuildInfoSourcesAndReproducibleTimestamp(t *testing.T) {
	// Case 1: `go install github.com/galtops/galt/cmd/galt@v0.2.0` (no ldflags).
	goInstallInfo := &debug.BuildInfo{
		Main: debug.Module{Path: "github.com/galtops/galt", Version: "v0.2.0"},
	}
	b1 := resolveBuildInfoFrom(defaultDevVersion, "", "", "", "1735320000", goInstallInfo)
	if b1.Version != "0.2.0" || b1.BuildSource != BuildSourceGoModule {
		t.Fatalf("go install build info mismatch: %+v", b1)
	}
	if b1.BuildDate != "2024-12-27T17:20:00Z" {
		t.Fatalf("expected SOURCE_DATE_EPOCH timestamp 2024-12-27T17:20:00Z, got %q", b1.BuildDate)
	}

	// Case 2: Local VCS build (dirty tree, vcs.time fallback when SOURCE_DATE_EPOCH is unset).
	vcsInfo := &debug.BuildInfo{
		Main: debug.Module{Path: "github.com/galtops/galt", Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "fccaa43099887766554433221100aabbccddeeff"},
			{Key: "vcs.time", Value: "2026-12-27T21:15:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	b2 := resolveBuildInfoFrom(defaultDevVersion, "", "", "", "", vcsInfo)
	if b2.Version != "0.3.0-dev+fccaa430.dirty" || !b2.Dirty || b2.GitTreeState != "dirty" || b2.BuildSource != BuildSourceVCSBuildInfo {
		t.Fatalf("dirty vcs build info mismatch: %+v", b2)
	}
	if b2.BuildDate != "2026-12-27T21:15:00Z" {
		t.Fatalf("expected vcs.time 2026-12-27T21:15:00Z, got %q", b2.BuildDate)
	}

	// Case 3: Go 1.24+/1.27 local `go build` pseudo-version (e.g. v0.2.1-0.20261227210941-fccaa432341a+dirty)
	// MUST fall through to defaultDevVersion+<sha> rather than emitting Go's patch pseudo-version!
	pseudoInfo := &debug.BuildInfo{
		Main: debug.Module{
			Path:    "github.com/galtops/galt",
			Version: "v0.2.1-0.20261227210941-fccaa432341a+dirty",
		},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "fccaa432341a99887766554433221100aabbccdd"},
			{Key: "vcs.time", Value: "2026-12-27T21:09:41Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	bPseudo := resolveBuildInfoFrom(defaultDevVersion, "", "", "", "", pseudoInfo)
	if bPseudo.Version != "0.3.0-dev+fccaa432.dirty" || bPseudo.BuildSource != BuildSourceVCSBuildInfo {
		t.Fatalf("Go 1.24+ pseudo-version must resolve to 0.3.0-dev+fccaa432.dirty, got: %+v", bPseudo)
	}

	// Case 4: Explicit release ldflags override.
	b3 := resolveBuildInfoFrom("v0.2.0", "fccaa4309988", "1735320000", "clean", "", vcsInfo)
	if b3.Version != "0.2.0" || b3.Dirty || b3.GitTreeState != "clean" || b3.BuildSource != BuildSourceReleaseLDFlags {
		t.Fatalf("release ldflags build info mismatch: %+v", b3)
	}
	if !strings.Contains(b3.OneLine(), "galt version 0.2.0 (commit fccaa4309988, built 2024-12-27T17:20:00Z") {
		t.Fatalf("unexpected OneLine(): %q", b3.OneLine())
	}
}

func TestRedactHomePath(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "alice")
	got := redactHomePathWithDir(filepath.Join(home, ".config", "galt", "store.db"), home)
	want := filepath.Join("~", ".config", "galt", "store.db")
	if got != want {
		t.Fatalf("redactHomePathWithDir = %q, want %q", got, want)
	}
	// Must not mangle sibling usernames with a shared prefix (/home/alice2).
	sibling := filepath.Join(string(filepath.Separator), "home", "alice2", "store.db")
	if gotSibling := redactHomePathWithDir(sibling, home); gotSibling != sibling {
		t.Fatalf("sibling path mangled: got %q, want %q", gotSibling, sibling)
	}
}
