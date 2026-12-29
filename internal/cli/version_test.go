package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/store"
)

func TestVersionFlagsReserveLowercaseVAndZeroFilesystemSideEffects(t *testing.T) {
	ctx := context.Background()

	// Point HOME and GALT_HOME into a non-existent path under a 0500 read-only directory
	// to prove --version, -V, -version, and `version --short` perform zero filesystem mutations
	// and `version` / `version --json` never call os.MkdirAll!
	roRoot := filepath.Join(t.TempDir(), "ro-parent")
	if err := os.MkdirAll(roRoot, 0o700); err != nil {
		t.Fatalf("mkdir roRoot: %v", err)
	}
	fakeHome := filepath.Join(roRoot, "alice")
	fakeCfg := filepath.Join(fakeHome, ".config", "galt")
	if err := os.Chmod(roRoot, 0o500); err != nil {
		t.Fatalf("chmod 0500 roRoot: %v", err)
	}
	defer func() { _ = os.Chmod(roRoot, 0o700) }()

	t.Setenv("HOME", fakeHome)
	t.Setenv(brand.HomeEnvVar, fakeCfg)
	t.Setenv("SOURCE_DATE_EPOCH", "1735320000")

	// 1. `-v` MUST NOT print version (strictly reserved for future verbose logging).
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{"-v"})
		if err == nil || !strings.Contains(err.Error(), `unknown subcommand "-v"`) {
			t.Fatalf("expected `galt -v` to fail as reserved flag, got err=%v stdout=%q", err, out.String())
		}
	}

	// 2. `--version`, `-V`, and `-version` succeed with single-line output.
	for _, flagArg := range []string{"--version", "-V", "-version"} {
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{flagArg}); err != nil {
			t.Fatalf("galt %s failed: %v", flagArg, err)
		}
		line := strings.TrimSpace(out.String())
		if !strings.HasPrefix(line, brand.AppName+" version ") || strings.Contains(line, "\n") {
			t.Fatalf("unexpected `galt %s` output: %q", flagArg, line)
		}
	}

	// 3. `galt version --short` prints bare SemVer 2.0.0 token only.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"version", "--short"}); err != nil {
			t.Fatalf("galt version --short failed: %v", err)
		}
		shortVer := strings.TrimSpace(out.String())
		if _, err := brand.ParseSemVer(shortVer); err != nil {
			t.Fatalf("`galt version --short` output %q is not valid SemVer 2.0.0: %v", shortVer, err)
		}
	}

	// 4. `galt version --json` pre-init succeeds with exit 0, redacts $HOME to ~,
	//    reports db_status="not_initialized", and creates zero directories.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"version", "--json"}); err != nil {
			t.Fatalf("galt version --json (pre-init) failed: %v (stderr=%s)", err, errBuf.String())
		}
		if _, statErr := os.Stat(fakeHome); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("galt version --json unexpectedly created %q", fakeHome)
		}

		var rep VersionJSONReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode VersionJSONReport: %v\nraw=%s", err, out.String())
		}
		if rep.OutputSchema != 1 || rep.App != brand.AppName {
			t.Fatalf("unexpected report header: %+v", rep)
		}
		if rep.DBStatus != store.DBStatusNotInitialized || rep.DBSchemaVersion != nil {
			t.Fatalf("expected not_initialized nil db_schema_version, got status=%q ver=%v", rep.DBStatus, rep.DBSchemaVersion)
		}
		wantRedacted := filepath.Join("~", ".config", "galt", "store.db")
		if rep.StoreDBPath != wantRedacted {
			t.Fatalf("expected $HOME-redacted store_db_path %q, got %q", wantRedacted, rep.StoreDBPath)
		}
		if strings.Contains(out.String(), "alice") {
			t.Fatalf("JSON output leaked local username 'alice': %s", out.String())
		}
		if rep.EmbeddedSigningKeyIDs == nil {
			t.Fatal("embedded_signing_key_ids must serialize as [] (non-nil), not null")
		}
		if len(rep.SupportedCartridgeAPIVersions) == 0 || len(rep.SupportedEnvelopeVersions) == 0 {
			t.Fatalf("expected non-empty supported API/envelope versions: %+v", rep)
		}
		if rep.SupportedConfigSchemas.Policy != 1 || rep.SupportedConfigSchemas.Providers != 1 || rep.SupportedConfigSchemas.Attestation != 1 {
			t.Fatalf("unexpected supported_config_schemas: %+v", rep.SupportedConfigSchemas)
		}
		if rep.MCPProtocolVersion == "" || rep.MCPProtocolVersion == "unknown" {
			t.Fatalf("expected valid mcp_protocol_version, got %q", rep.MCPProtocolVersion)
		}
		if !rep.SQLiteEngine.FTS5 || !rep.SQLiteEngine.SQLiteVec || !rep.SQLiteEngine.WASMZeroCGO {
			t.Fatalf("unexpected sqlite_engine capabilities: %+v", rep.SQLiteEngine)
		}
	}
}

func TestVersionInitializedHeaderProbeAndForwardSkewExemption(t *testing.T) {
	ctx := context.Background()
	cfgDir := filepath.Join(t.TempDir(), "galt-cfg")

	// Initialize a real workspace (`galt init --no-seed`).
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"init", "--config-dir", cfgDir, "--no-seed"}); err != nil {
			t.Fatalf("galt init failed: %v\nstderr=%s", err, errBuf.String())
		}
	}
	dbPath := filepath.Join(cfgDir, brand.DefaultDBFileName)

	// Force WAL truncation/removal so `galt version` exercises the 100-byte header fast-path.
	st, err := store.Open(ctx, store.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	_ = st.Close()
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	// 1. `galt version --json` reads schema v3 directly from SQLite header byte offset 60
	//    without creating -wal or -shm files!
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"version", "--json", "--config-dir", cfgDir}); err != nil {
			t.Fatalf("galt version --json failed: %v", err)
		}
		var rep VersionJSONReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if rep.DBStatus != store.DBStatusOK || rep.DBProbeSource != store.ProbeSourceSQLiteHeader {
			t.Fatalf("expected ok via sqlite_header, got status=%q source=%q", rep.DBStatus, rep.DBProbeSource)
		}
		if rep.DBSchemaVersion == nil || *rep.DBSchemaVersion != store.CurrentSchemaVersion {
			t.Fatalf("expected db_schema_version=%d, got %v", store.CurrentSchemaVersion, rep.DBSchemaVersion)
		}
		if _, err := os.Stat(dbPath + "-shm"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("galt version unexpectedly created -shm file")
		}
	}

	// 2. Simulate forward schema skew (store.db migrated by future binary to v99):
	//    - Normal runtime commands (`galt providers list`) MUST fail closed with ErrSchemaForwardSkew.
	//    - `galt version` and `galt version --json` MUST still exit 0 and report forward_skew!
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(dbPath): %v", err)
	}
	binary.BigEndian.PutUint32(rawDB[60:64], 99)
	if err := os.WriteFile(dbPath, rawDB, 0o600); err != nil {
		t.Fatalf("WriteFile(dbPath): %v", err)
	}

	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{"providers", "list", "--config-dir", cfgDir})
		if !errors.Is(err, store.ErrSchemaForwardSkew) {
			t.Fatalf("expected runtime command on v99 DB to fail with ErrSchemaForwardSkew, got: %v", err)
		}
	}

	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"version", "--config-dir", cfgDir}); err != nil {
			t.Fatalf("expected `galt version` to stay exempt from forward-skew crash, got: %v", err)
		}
		if !strings.Contains(out.String(), "status=forward_skew") || !strings.Contains(out.String(), "schema=v99") {
			t.Fatalf("expected forward_skew diagnostic in human output, got:\n%s", out.String())
		}
	}
}

func TestCLIAllowPrereleaseFloorDogfoodingFlag(t *testing.T) {
	// Save & restore brand.Version so we deterministically simulate a `0.3.0-dev` prerelease binary.
	origVer := brand.Version
	brand.Version = "0.3.0-dev"
	defer func() { brand.Version = origVer }()

	ctx := context.Background()
	tmp := t.TempDir()
	cartDir := filepath.Join(tmp, "ops-dogfood")
	if err := os.MkdirAll(cartDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	yamlText := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: ops-dogfood\n" +
		"  version: 0.3.0\n" +
		"  capability_tag: ops:dogfood\n" +
		"  description: Dogfood floor test\n" +
		"  license: Apache-2.0\n" +
		"runtime:\n" +
		"  mode: soft\n" +
		"  base_socket: qwen3.5-9b-apache2\n" +
		"  min_galt_version: \"0.3.0\"\n" +
		"provenance:\n" +
		"  clean_room: true\n" +
		"  source_license: Apache-2.0\n" +
		"  trainable: true\n" +
		"prompt:\n" +
		"  system_file: system.md\n"
	if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(yamlText), 0o644); err != nil {
		t.Fatalf("write cartridge.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("Test prompt.\n"), 0o644); err != nil {
		t.Fatalf("write system.md: %v", err)
	}

	archivePath := filepath.Join(tmp, "ops-dogfood.cartridge.tar.gz")

	// 1. Packing without --allow-prerelease-floor fails on 0.3.0-dev.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		err := app.Run(ctx, []string{"cartridge", "pack", cartDir, "-o", archivePath})
		if !errors.Is(err, brand.ErrVersionFloorUnsatisfied) {
			t.Fatalf("expected pack without --allow-prerelease-floor to fail, got: %v", err)
		}
	}

	// 2. Packing and verifying WITH --allow-prerelease-floor succeeds and emits warning to stderr.
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "pack", cartDir, "-o", archivePath, "--allow-prerelease-floor"}); err != nil {
			t.Fatalf("pack with --allow-prerelease-floor failed: %v", err)
		}
		if !strings.Contains(errBuf.String(), "--allow-prerelease-floor") {
			t.Fatalf("expected stderr warning on pack, got: %q", errBuf.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(ctx, []string{"cartridge", "verify", archivePath, "--allow-prerelease-floor"}); err != nil {
			t.Fatalf("verify with --allow-prerelease-floor failed: %v", err)
		}
		if !strings.Contains(errBuf.String(), "--allow-prerelease-floor") {
			t.Fatalf("expected stderr warning on verify, got: %q", errBuf.String())
		}
	}
}
