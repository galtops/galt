package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

// VersionOutputSchema identifies the JSON contract version of `galt version --json`.
const VersionOutputSchema = 1

// SupportedConfigSchemas lists the config & export attestation schema versions supported by this binary.
type SupportedConfigSchemas struct {
	Policy      int `json:"policy"`
	Providers   int `json:"providers"`
	Attestation int `json:"attestation"`
}

// SQLiteEngineInfo reports the embedded zero-CGO SQLite & hybrid retrieval capabilities.
type SQLiteEngineInfo struct {
	Version          string `json:"version"`
	WASMZeroCGO      bool   `json:"wasm_zero_cgo"`
	FTS5             bool   `json:"fts5"`
	SQLiteVec        bool   `json:"sqlite_vec"`
	SQLiteVecVersion string `json:"sqlite_vec_version"`
}

// VersionJSONReport is the machine-readable diagnostic payload emitted by `galt version --json`.
type VersionJSONReport struct {
	OutputSchema                  int                    `json:"output_schema"`
	App                           string                 `json:"app"`
	Version                       string                 `json:"version"`
	Commit                        string                 `json:"commit"`
	Dirty                         bool                   `json:"dirty"`
	GitTreeState                  string                 `json:"git_tree_state"`
	BuildDate                     string                 `json:"build_date"`
	BuildSource                   string                 `json:"build_source"`
	GoVersion                     string                 `json:"go_version"`
	Platform                      string                 `json:"platform"`
	CGOEnabled                    bool                   `json:"cgo_enabled"`
	CommercialModeDefault         bool                   `json:"commercial_mode_default"`
	TelemetryMode                 string                 `json:"telemetry_mode"`
	TelemetryOverrideEnv          string                 `json:"telemetry_override_env,omitempty"`
	EmbeddedSigningKeyIDs         []string               `json:"embedded_signing_key_ids"`
	SupportedCartridgeAPIVersions []string               `json:"supported_cartridge_api_versions"`
	SupportedEnvelopeVersions     []string               `json:"supported_envelope_versions"`
	SupportedConfigSchemas        SupportedConfigSchemas `json:"supported_config_schemas"`
	MCPProtocolVersion            string                 `json:"mcp_protocol_version"`
	SQLiteEngine                  SQLiteEngineInfo       `json:"sqlite_engine"`
	StoreDBPath                   string                 `json:"store_db_path"`
	StoreDBSource                 string                 `json:"store_db_source,omitempty"`
	DBStatus                      string                 `json:"db_status"`
	DBSchemaVersion               *int                   `json:"db_schema_version"`
	BinarySchemaVersion           int                    `json:"binary_schema_version"`
	DBProbeSource                 string                 `json:"db_probe_source"`
}

func (a *App) runVersion(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" version", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var configDir string
	var shortOut, jsonOut bool
	fs.StringVar(&configDir, "config-dir", "", "Override config directory for read-only store.db schema inspection")
	fs.BoolVar(&shortOut, "short", false, "Print bare SemVer 2.0.0 version token only (100% filesystem-free)")
	fs.BoolVar(&jsonOut, "json", false, "Emit structured SRE/security JSON version & compatibility report")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("version", posArgs); err != nil {
		return err
	}
	if shortOut && jsonOut {
		return fmt.Errorf("usage: %s version [--short | --json] [--config-dir <dir>] (cannot combine --short and --json)", brand.AppName)
	}

	bi := brand.ResolveBuildInfo()
	if shortOut {
		fmt.Fprintln(a.Stdout, bi.Version)
		return nil
	}

	rep := buildVersionReport(ctx, bi, configDir)
	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	commitDisplay := rep.Commit
	if commitDisplay == "" {
		commitDisplay = "unknown"
	}
	fmt.Fprintf(
		a.Stdout,
		"%s version %s (commit %s, %s, built %s, source=%s)\n",
		rep.App, rep.Version, commitDisplay, rep.GitTreeState, rep.BuildDate, rep.BuildSource,
	)
	fmt.Fprintf(a.Stdout, "  Runtime:          %s %s (cgo=%t, commercial_mode_default=%t, telemetry=%s)\n",
		rep.GoVersion, rep.Platform, rep.CGOEnabled, rep.CommercialModeDefault, rep.TelemetryMode,
	)
	fmt.Fprintf(a.Stdout, "  Cartridge API:    %s (envelopes: %s)\n",
		strings.Join(rep.SupportedCartridgeAPIVersions, ", "),
		strings.Join(rep.SupportedEnvelopeVersions, ", "),
	)
	fmt.Fprintf(a.Stdout, "  Config Schemas:   policy=v%d providers=v%d attestation=v%d\n",
		rep.SupportedConfigSchemas.Policy,
		rep.SupportedConfigSchemas.Providers,
		rep.SupportedConfigSchemas.Attestation,
	)
	fmt.Fprintf(a.Stdout, "  MCP Protocol:     %s\n", rep.MCPProtocolVersion)
	fmt.Fprintf(a.Stdout, "  SQLite Engine:    %s (wasm_zero_cgo=%t, fts5=%t, sqlite_vec=%t %s)\n",
		rep.SQLiteEngine.Version,
		rep.SQLiteEngine.WASMZeroCGO,
		rep.SQLiteEngine.FTS5,
		rep.SQLiteEngine.SQLiteVec,
		rep.SQLiteEngine.SQLiteVecVersion,
	)

	switch {
	case rep.DBSchemaVersion == nil:
		fmt.Fprintf(a.Stdout, "  Store DB:         %s (status=%s, binary_supports=v%d)\n",
			rep.StoreDBPath, rep.DBStatus, rep.BinarySchemaVersion,
		)
	case rep.DBStatus == store.DBStatusForwardSkew:
		fmt.Fprintf(a.Stdout, "  Store DB:         %s (status=%s, schema=v%d > binary_supports=v%d — upgrade %s)\n",
			rep.StoreDBPath, rep.DBStatus, *rep.DBSchemaVersion, rep.BinarySchemaVersion, rep.App,
		)
	default:
		fmt.Fprintf(a.Stdout, "  Store DB:         %s (status=%s, schema=v%d, binary_supports=v%d, probe=%s)\n",
			rep.StoreDBPath, rep.DBStatus, *rep.DBSchemaVersion, rep.BinarySchemaVersion, rep.DBProbeSource,
		)
	}

	if len(rep.EmbeddedSigningKeyIDs) == 0 {
		fmt.Fprintln(a.Stdout, "  Signing Key IDs:  (none embedded)")
	} else {
		fmt.Fprintf(a.Stdout, "  Signing Key IDs:  %s\n", strings.Join(rep.EmbeddedSigningKeyIDs, ", "))
	}
	return nil
}

func buildVersionReport(ctx context.Context, bi brand.BuildInfo, configDirOverride string) VersionJSONReport {
	var rawDBPath string
	var dbSource string
	var polCfg *policy.FileConfig
	if cfgDir, err := resolveConfigDir(configDirOverride); err == nil && strings.TrimSpace(cfgDir) != "" {
		if target, tErr := resolveRuntimeDBPath(cfgDir, ""); tErr == nil {
			rawDBPath = target.Path
			dbSource = target.Source
		} else {
			rawDBPath = filepath.Join(cfgDir, brand.DefaultDBFileName)
			dbSource = "default"
		}
		if loadedPol, pErr := policy.LoadOrDefault(filepath.Join(cfgDir, brand.DefaultPolicyFileName)); pErr == nil {
			polCfg = loadedPol
		}
	}
	probe := store.ProbeSchemaReadOnly(ctx, rawDBPath)
	telemetryMode := polCfg.EffectiveTelemetryMode()
	_, telemetryEnv := policy.IsTelemetryEnvDisabled()

	return VersionJSONReport{
		OutputSchema:                  VersionOutputSchema,
		App:                           bi.App,
		Version:                       bi.Version,
		Commit:                        bi.Commit,
		Dirty:                         bi.Dirty,
		GitTreeState:                  bi.GitTreeState,
		BuildDate:                     bi.BuildDate,
		BuildSource:                   bi.BuildSource,
		GoVersion:                     bi.GoVersion,
		Platform:                      bi.Platform,
		CGOEnabled:                    bi.CGOEnabled,
		CommercialModeDefault:         policy.Default().CommercialMode,
		TelemetryMode:                 telemetryMode,
		TelemetryOverrideEnv:          telemetryEnv,
		EmbeddedSigningKeyIDs:         brand.EmbeddedSigningKeyIDs(),
		SupportedCartridgeAPIVersions: brand.SupportedCartridgeAPIVersions(),
		SupportedEnvelopeVersions:     brand.SupportedEnvelopeVersions(),
		SupportedConfigSchemas: SupportedConfigSchemas{
			Policy:      policy.ConfigSchemaVersion,
			Providers:   providers.ConfigSchemaVersion,
			Attestation: forge.AttestationSchemaVersion,
		},
		MCPProtocolVersion: mcp.ProtocolVersion(),
		SQLiteEngine: SQLiteEngineInfo{
			Version:          store.SQLiteEngineVersion,
			WASMZeroCGO:      true,
			FTS5:             true,
			SQLiteVec:        true,
			SQLiteVecVersion: store.SQLiteVecVersion,
		},
		StoreDBPath:         brand.RedactHomePath(rawDBPath),
		StoreDBSource:       dbSource,
		DBStatus:            probe.Status,
		DBSchemaVersion:     probe.SchemaVersion,
		BinarySchemaVersion: probe.BinarySchemaVersion,
		DBProbeSource:       probe.ProbeSource,
	}
}
