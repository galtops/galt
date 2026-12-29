package cartridge

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/brand"
)

func writeMinVersionTestCartridge(t *testing.T, dir, name, tag, minGaltVer string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	minLine := ""
	if minGaltVer != "" {
		minLine = "  min_galt_version: " + minGaltVer + "\n"
	}
	yamlText := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: " + name + "\n" +
		"  version: 0.1.0\n" +
		"  capability_tag: " + tag + "\n" +
		"  description: Test cartridge for min_galt_version\n" +
		"  license: Apache-2.0\n" +
		"runtime:\n" +
		"  mode: soft\n" +
		"  base_socket: qwen3.5-9b-apache2\n" +
		minLine +
		"provenance:\n" +
		"  clean_room: true\n" +
		"  source_license: Apache-2.0\n" +
		"  trainable: true\n" +
		"prompt:\n" +
		"  system_file: system.md\n"
	if err := os.WriteFile(filepath.Join(dir, "cartridge.yaml"), []byte(yamlText), 0o644); err != nil {
		t.Fatalf("write cartridge.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "system.md"), []byte("You are a test specialist.\n"), 0o644); err != nil {
		t.Fatalf("write system.md: %v", err)
	}
}

func TestCartridgeMinGaltVersionFloorAndDiscoveryIsolation(t *testing.T) {
	parent := t.TempDir()
	okDir := filepath.Join(parent, "ops-ok")
	futureDir := filepath.Join(parent, "ops-future")
	rcDir := filepath.Join(parent, "ops-rc")
	badDir := filepath.Join(parent, "ops-bad")

	writeMinVersionTestCartridge(t, okDir, "ops-ok", "ops:ok", `"0.2.0"`)
	writeMinVersionTestCartridge(t, futureDir, "ops-future", "ops:future", `"0.3.0"`)
	writeMinVersionTestCartridge(t, rcDir, "ops-rc", "ops:rc", `"0.3.0-rc.1"`)
	writeMinVersionTestCartridge(t, badDir, "ops-bad", "ops:bad", `"not-a-semver"`)

	// 1. Malformed min_galt_version rejected at manifest validation time.
	if _, err := Load(badDir); err == nil || !strings.Contains(err.Error(), "min_galt_version") {
		t.Fatalf("expected invalid min_galt_version error, got: %v", err)
	}

	// 2. Post-tag 0.3.0-dev+<sha> satisfies "0.2.0" naturally, but FAILS "0.3.0" without override.
	if _, err := LoadWithOptions(okDir, LoadOptions{BinaryVersion: "0.3.0-dev+fccaa430"}); err != nil {
		t.Fatalf("0.3.0-dev+fccaa430 should satisfy 0.2.0 floor: %v", err)
	}
	_, err := LoadWithOptions(futureDir, LoadOptions{BinaryVersion: "0.3.0-dev+fccaa430"})
	if !errors.Is(err, brand.ErrVersionFloorUnsatisfied) {
		t.Fatalf("expected 0.3.0-dev+fccaa430 to fail 0.3.0 floor without override, got: %v", err)
	}

	// 3. Explicit AllowPrereleaseFloor allows 0.3.0-dev+fccaa430 for 0.3.0 with warning,
	//    while still rejecting 0.2.0-dev+fccaa430 for 0.3.0!
	var warnings []string
	if _, err := LoadWithOptions(futureDir, LoadOptions{
		BinaryVersion:        "0.3.0-dev+fccaa430",
		AllowPrereleaseFloor: true,
		OnWarning:            func(w string) { warnings = append(warnings, w) },
	}); err != nil {
		t.Fatalf("expected AllowPrereleaseFloor to succeed for matching 0.3.0 core: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "--allow-prerelease-floor") {
		t.Fatalf("expected 1 prerelease floor warning, got: %v", warnings)
	}

	if _, err := LoadWithOptions(futureDir, LoadOptions{
		BinaryVersion:        "0.2.0-dev+fccaa430",
		AllowPrereleaseFloor: true,
	}); !errors.Is(err, brand.ErrVersionFloorUnsatisfied) {
		t.Fatalf("expected 0.2.0-dev to fail 0.3.0 floor even with AllowPrereleaseFloor, got: %v", err)
	}

	// 4. Prerelease floor "0.3.0-rc.1" accepts 0.3.0-rc.2 without override.
	if _, err := LoadWithOptions(rcDir, LoadOptions{BinaryVersion: "0.3.0-rc.2"}); err != nil {
		t.Fatalf("0.3.0-rc.2 should satisfy 0.3.0-rc.1 floor: %v", err)
	}

	// 5. DiscoverByTagWithOptions isolates incompatible siblings when requesting ops:ok,
	//    yet surfaces MinVersionError (NOT ErrCartridgeNotFound) when requesting ops:future!
	gotOK, err := DiscoverByTagWithOptions([]string{parent}, "ops:ok", LoadOptions{BinaryVersion: "0.2.0"})
	if err != nil || gotOK.Name() != "ops-ok" {
		t.Fatalf("DiscoverByTag(ops:ok) failed across incompatible siblings: cart=%v err=%v", gotOK, err)
	}
	_, err = DiscoverByTagWithOptions([]string{parent}, "ops:future", LoadOptions{BinaryVersion: "0.2.0"})
	var minErr *MinVersionError
	if !errors.As(err, &minErr) || !errors.Is(err, brand.ErrVersionFloorUnsatisfied) {
		t.Fatalf("expected *MinVersionError for ops:future on 0.2.0 binary, got: %v", err)
	}
}
