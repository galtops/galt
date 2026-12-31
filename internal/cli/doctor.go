package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

// DoctorCheck represents a single preflight check item in `galt doctor`.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok", "warn", "fail"
	Detail string `json:"detail"`
}

// DoctorReport is the machine-readable JSON payload emitted by `galt doctor --json`.
type DoctorReport struct {
	OutputSchema         int           `json:"output_schema"`
	Healthy              bool          `json:"healthy"`
	ConfigDir            string        `json:"config_dir"`
	Initialized          bool          `json:"initialized"`
	CommercialMode       bool          `json:"commercial_mode"`
	TelemetryMode        string        `json:"telemetry_mode"`
	TelemetryOverrideEnv string        `json:"telemetry_override_env,omitempty"`
	CIDetected           bool          `json:"ci_detected"`
	CIVariable           string        `json:"ci_variable,omitempty"`
	InteractiveTTY       bool          `json:"interactive_tty"`
	ContainerRuntime     string        `json:"container_runtime,omitempty"`
	CartridgesDiscovered int           `json:"cartridges_discovered"`
	Checks               []DoctorCheck `json:"checks"`
}

func (a *App) runDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" doctor", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var cartridgeDir string
	var asJSON, skipNetwork bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&cartridgeDir, "cartridges-dir", "", "Optional Cartridge directory override")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON preflight diagnostic report")
	fs.BoolVar(&skipNetwork, "offline", false, "Skip live local-provider HTTP reachability probes")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	if err := rejectUnexpectedPositionalArgs("doctor", posArgs); err != nil {
		return WrapExitCode(ExitUsage, err)
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return WrapExitCode(ExitUsage, err)
	}
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	ciDetected, ciVar := providers.DetectCIEnvironment()

	rep := DoctorReport{
		OutputSchema:   1,
		Healthy:        true,
		ConfigDir:      brand.RedactHomePath(cfgDir),
		TelemetryMode:  policy.TelemetryModeOff,
		CIDetected:     ciDetected,
		CIVariable:     ciVar,
		InteractiveTTY: a.isInteractiveSeat(),
	}
	_, rep.TelemetryOverrideEnv = policy.IsTelemetryEnvDisabled()

	addCheck := func(name, status, detail string) {
		if status == "fail" {
			rep.Healthy = false
		}
		rep.Checks = append(rep.Checks, DoctorCheck{
			Name:   name,
			Status: status,
			Detail: detail,
		})
	}

	// 1. Policy check
	polPath := filepath.Join(cfgDir, brand.DefaultPolicyFileName)
	polCfg, polErr := policy.LoadOrDefault(polPath)
	if polErr != nil {
		addCheck("policy", "fail", polErr.Error())
		polCfg = policy.Default()
	} else {
		rep.CommercialMode = polCfg.CommercialModeEnabled()
		rep.TelemetryMode = polCfg.EffectiveTelemetryMode()
		telNote := rep.TelemetryMode
		if rep.TelemetryOverrideEnv != "" {
			telNote += " (forced off by $" + rep.TelemetryOverrideEnv + ")"
		}
		if _, sErr := os.Stat(polPath); errors.Is(sErr, os.ErrNotExist) {
			addCheck("policy", "warn", fmt.Sprintf("policy.yaml not initialized yet (defaults: commercial_mode=%t, telemetry=%s)", rep.CommercialMode, telNote))
		} else {
			addCheck("policy", "ok", fmt.Sprintf("commercial_mode=%t, allow_user_cli_delegate=%t, telemetry=%s", rep.CommercialMode, polCfg.UserCLIDelegateEnabled(), telNote))
		}
	}

	// 2. SQLite store read-only probe (zero side effects)
	dbTarget, dbResolveErr := resolveRuntimeDBPath(cfgDir, g.dbPath)
	dbPath := dbTarget.Path
	if dbResolveErr != nil {
		dbPath = filepath.Join(cfgDir, brand.DefaultDBFileName)
	}
	dbLabelSuffix := ""
	if dbTarget.IsCustom {
		dbLabelSuffix = fmt.Sprintf(", active_db=%s via %s", brand.RedactHomePath(dbPath), dbTarget.Source)
	}
	probe := store.ProbeSchemaReadOnly(ctx, dbPath)
	switch probe.Status {
	case "ok":
		ver := 0
		if probe.SchemaVersion != nil {
			ver = *probe.SchemaVersion
		}
		if ver < probe.BinarySchemaVersion {
			addCheck("sqlite_store", "ok", fmt.Sprintf("schema v%d ready (auto-migrates to v%d on next write%s)", ver, probe.BinarySchemaVersion, dbLabelSuffix))
		} else {
			addCheck("sqlite_store", "ok", fmt.Sprintf("schema v%d (zero-CGO WASM SQLite %s + sqlite-vec %s%s)", ver, store.SQLiteEngineVersion, store.SQLiteVecVersion, dbLabelSuffix))
		}
	case store.DBStatusForwardSkew:
		ver := 0
		if probe.SchemaVersion != nil {
			ver = *probe.SchemaVersion
		}
		addCheck("sqlite_store", "fail", fmt.Sprintf("forward schema skew: store.db is v%d > binary v%d (upgrade %s)", ver, probe.BinarySchemaVersion, brand.AppName))
	case store.DBStatusNotInitialized:
		if ciDetected {
			addCheck("sqlite_store", "ok", "not initialized (stateless `--ci` zero-init mode supported)")
		} else {
			addCheck("sqlite_store", "warn", fmt.Sprintf("store.db not initialized yet (run `%s init` or use `--ci`)", brand.AppName))
		}
	default:
		addCheck("sqlite_store", "fail", fmt.Sprintf("store.db status=%s", probe.Status))
	}

	// 3. DotEnv + Custom TLS CA check
	dotEnv, envErr := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if envErr != nil {
		addCheck("dotenv", "fail", envErr.Error())
		dotEnv = make(map[string]string)
	}
	caOpts := providers.ResolveCompanionCAOptions("", true, dotEnv)
	if !caOpts.Configured() {
		addCheck("custom_tls_ca", "ok", "system trust store active (no custom CA override configured)")
	} else if _, tlsErr := providers.BuildRootCAPool(caOpts); tlsErr != nil {
		addCheck("custom_tls_ca", "fail", tlsErr.Error())
	} else {
		addCheck("custom_tls_ca", "ok", "custom Root CA bundle & optional SHA-256 DER pin parsed cleanly")
	}

	// 4. Providers check
	provPath := filepath.Join(cfgDir, brand.DefaultProvidersFileName)
	if _, statErr := os.Stat(provPath); errors.Is(statErr, os.ErrNotExist) {
		if hasAnyBYOKCloudKey(dotEnv) || resolveCompanionInitProfile(dotEnv).configured || strings.TrimSpace(providers.ResolveEnv("GALT_LOCAL_BASE_URL", dotEnv)) != "" {
			addCheck("providers", "ok", "providers.yaml absent, but stateless CI env credentials detected")
		} else {
			addCheck("providers", "warn", fmt.Sprintf("providers.yaml absent (run `%s init` or export provider env vars for `--ci`)", brand.AppName))
		}
	} else {
		rep.Initialized = true
		fileCfg, pErr := providers.LoadConfigFile(provPath)
		if pErr != nil {
			addCheck("providers", "fail", pErr.Error())
		} else {
			enabledLocal := 0
			enabledCloud := 0
			for _, sp := range fileCfg.Providers {
				if !sp.Enabled {
					continue
				}
				if sp.Kind == provenance.KindLocal {
					enabledLocal++
					if !skipNetwork && strings.TrimSpace(sp.BaseURL) != "" {
						status, detail := probeLocalProviderEndpoint(ctx, sp, dotEnv)
						addCheck("provider:"+sp.ID, status, detail)
					}
				} else if sp.Kind == provenance.KindMeteredAPI {
					if strings.TrimSpace(sp.APIKeyEnv) == "" || strings.TrimSpace(providers.ResolveEnv(sp.APIKeyEnv, dotEnv)) != "" {
						enabledCloud++
					}
				}
			}
			addCheck("providers", "ok", fmt.Sprintf("%d configured (%d local active, %d cloud API credentialed)", len(fileCfg.Providers), enabledLocal, enabledCloud))
		}
	}

	// 5. Cartridges & Commercial Entitlement check
	searchDirs, sErr := resolveCartridgeSearchDirs(cfgDir, cartridgeDir, flagWasPassed(fs, "cartridges-dir"), allowHome)
	if sErr != nil {
		addCheck("cartridges", "fail", sErr.Error())
	} else {
		carts, dErr := cartridge.DiscoverAllWithOptions(searchDirs, a.cartridgeLoadOptions(false))
		if dErr != nil {
			addCheck("cartridges", "warn", fmt.Sprintf("cartridge discovery warning: %v", dErr))
		} else {
			rep.CartridgesDiscovered = len(carts)
			commCount := 0
			for _, c := range carts {
				if c.IsCommercial() {
					commCount++
				}
			}
			status := "ok"
			if len(carts) == 0 {
				status = "warn"
			}
			addCheck("cartridges", status, fmt.Sprintf("%d discovered (%d Apache-2.0 Base, %d Commercial Pro)", len(carts), len(carts)-commCount, commCount))
		}
	}

	entPath := filepath.Join(cfgDir, brand.DefaultEntitlementsFileName)
	if rawEnt, rErr := os.ReadFile(entPath); rErr == nil {
		em, _, vErr := cartridge.VerifyEntitlementManifestReader(bytes.NewReader(rawEnt), nil)
		if vErr != nil {
			addCheck("entitlements", "fail", vErr.Error())
		} else {
			addCheck("entitlements", "ok", fmt.Sprintf("org=%s kind=%s seq=%d expires=%s (%d entitled pack(s))",
				em.OrgID, em.PrincipalKind, em.ManifestSeq, em.ExpiresAt, len(em.EntitledCartridges)))
		}
	}

	// 6. Container runtime check (Docker / Podman)
	for _, rtName := range []string{"docker", "podman"} {
		if binPath, lErr := exec.LookPath(rtName); lErr == nil {
			rep.ContainerRuntime = rtName
			addCheck("container_runtime", "ok", fmt.Sprintf("%s found at %s", rtName, brand.RedactHomePath(binPath)))
			break
		}
	}
	if rep.ContainerRuntime == "" {
		addCheck("container_runtime", "warn", "neither docker nor podman found on PATH (`--sandbox none` / `--shell readonly` still work)")
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
		if !rep.Healthy {
			return WrapSilentExitCode(ExitUsage, errors.New("doctor reported failing preflight checks"))
		}
		return nil
	}

	fmt.Fprintf(a.Stdout, "=== %s Preflight Doctor ===\n", brand.AppName)
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
	for _, ch := range rep.Checks {
		fmt.Fprintf(tw, "[%s]\t%s\t%s\n", strings.ToUpper(ch.Status), ch.Name, ch.Detail)
	}
	_ = tw.Flush()
	if !rep.Healthy {
		return WrapExitCode(ExitUsage, errors.New("one or more preflight checks failed"))
	}
	return nil
}

func probeLocalProviderEndpoint(parentCtx context.Context, sp providers.ProviderSpec, dotEnv map[string]string) (string, string) {
	probeCtx, cancel := context.WithTimeout(parentCtx, 1500*time.Millisecond)
	defer cancel()

	caOpts := providers.ResolveProviderCAOptions(sp, dotEnv)
	client, err := providers.WrapHTTPClientWithCA(nil, 1500*time.Millisecond, caOpts)
	if err != nil {
		return "fail", fmt.Sprintf("TLS CA config error: %v", err)
	}

	target := strings.TrimRight(strings.TrimSpace(sp.BaseURL), "/") + "/models"
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
	if err != nil {
		return "warn", fmt.Sprintf("invalid base_url %q: %v", sp.BaseURL, err)
	}
	if strings.TrimSpace(sp.APIKeyEnv) != "" {
		if key := strings.TrimSpace(providers.ResolveEnv(sp.APIKeyEnv, dotEnv)); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "warn", fmt.Sprintf("unreachable at %s (%v)", sp.BaseURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "ok", fmt.Sprintf("reachable (%s -> HTTP %d, default_model=%s)", sp.BaseURL, resp.StatusCode, sp.DefaultModel)
	}
	return "warn", fmt.Sprintf("%s returned HTTP %d", target, resp.StatusCode)
}
