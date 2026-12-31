package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/tokenizer"
)

// openStatelessCIRuntime synthesizes an ephemeral zero-init runtime directly from
// environment variables (`GALTFORGE_*`, `GALT_LOCAL_BASE_URL`, `OLLAMA_HOST`, and
// BYOK API keys) inside a temporary directory that is deleted automatically on Close().
//
// This allows ephemeral GitHub Actions, GitLab CI, and Jenkins containers to run
// `galt run --ci ...` immediately without running `galt init` or persisting `store.db`.
func (a *App) openStatelessCIRuntime(ctx context.Context, g globalOpts) (*runtimeEnv, error) {
	ephemeralDir, err := os.MkdirTemp("", brand.AppName+"-stateless-ci-*")
	if err != nil {
		return nil, fmt.Errorf("create stateless CI runtime dir: %w", err)
	}
	cleanupDir := func() { _ = os.RemoveAll(ephemeralDir) }

	// Load optional explicit --env-file or ./.env (never reading personal home dotfiles in stateless CI).
	dotEnv := make(map[string]string)
	envTarget := strings.TrimSpace(g.envFile)
	if envTarget == "" {
		envTarget = ".env"
	}
	if loaded, lErr := providers.LoadDotEnv(envTarget); lErr == nil {
		for k, v := range loaded {
			dotEnv[k] = v
		}
	}

	rawYAML, err := buildStatelessCIProvidersYAML(dotEnv)
	if err != nil {
		cleanupDir()
		return nil, err
	}
	fileCfg, err := providers.ParseConfig(rawYAML)
	if err != nil {
		cleanupDir()
		return nil, err
	}

	// If an existing policy.yaml is present in --config-dir, honor it; otherwise default to commercial_mode: true.
	var polCfg *policy.FileConfig
	if cfgDir, cErr := resolveConfigDir(g.configDir); cErr == nil && strings.TrimSpace(cfgDir) != "" {
		polPath := filepath.Join(cfgDir, brand.DefaultPolicyFileName)
		if _, statErr := os.Stat(polPath); statErr == nil {
			loadedPol, pErr := policy.LoadOrDefault(polPath)
			if pErr != nil {
				cleanupDir()
				return nil, pErr
			}
			polCfg = loadedPol
		}
	}
	if polCfg == nil {
		polCfg = policy.Default()
		polCfg.CommercialMode = true
	}

	dbPath := filepath.Join(ephemeralDir, brand.DefaultDBFileName)
	st, err := store.Open(ctx, store.Config{
		Path:          dbPath,
		EmbedModel:    fileCfg.Defaults.EmbedModel,
		EmbedDim:      fileCfg.Defaults.EmbedDim,
		LicensePolicy: polCfg.Provenance,
	})
	if err != nil {
		cleanupDir()
		return nil, fmt.Errorf("open ephemeral CI sqlite store: %w", err)
	}
	if err := syncProvidersToStore(ctx, st, fileCfg); err != nil {
		_ = st.Close()
		cleanupDir()
		return nil, err
	}

	recs, err := st.ListProviders(ctx)
	if err != nil {
		_ = st.Close()
		cleanupDir()
		return nil, err
	}
	recMap := make(map[string]store.ProviderRecord, len(recs))
	for _, r := range recs {
		recMap[r.ID] = r
	}

	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		DotEnv:                dotEnv,
		CommercialMode:        polCfg.CommercialModeEnabled(),
		AllowUserCLIDelegate:  false, // Hard-disabled in stateless CI
		RequirePaidAPIBilling: polCfg.RequirePaidAPIBilling,
		RequireZDR:            polCfg.RequireZDR,
		ProvenancePolicy:      polCfg.Provenance,
		StoreRecords:          recMap,
		Now:                  a.now(),
		NowFunc:              a.now,
		SpendState: func(c context.Context, provID string) (providers.MeteredSpendState, error) {
			p, pErr := st.GetProvider(c, provID)
			if pErr != nil {
				return providers.MeteredSpendState{}, pErr
			}
			return providers.MeteredSpendState{
				Enabled:           p.Enabled,
				MonthlyCapUSD:     p.MonthlyCapUSD,
				EffectiveSpentUSD: p.EffectiveSpendUSD(a.now()),
				SpendMonth:        p.SpendMonth,
			}, nil
		},
		ReserveSpend: func(c context.Context, provID string, ts time.Time, reserveUSD float64) (providers.MeteredSpendState, error) {
			p, rErr := st.ReserveProviderSpend(c, provID, ts, reserveUSD)
			if rErr != nil {
				return providers.MeteredSpendState{}, rErr
			}
			return providers.MeteredSpendState{
				Enabled:           p.Enabled,
				MonthlyCapUSD:     p.MonthlyCapUSD,
				EffectiveSpentUSD: p.EffectiveSpendUSD(ts),
				SpendMonth:        p.SpendMonth,
			}, nil
		},
		ReconcileSpend: func(c context.Context, provID string, reservedMonth string, ts time.Time, reservedUSD float64, actualUSD float64) error {
			return st.ReconcileProviderSpend(c, provID, reservedMonth, ts, reservedUSD, actualUSD)
		},
	})
	if err != nil {
		_ = st.Close()
		cleanupDir()
		return nil, err
	}

	oracle, err := buildOracleClient(ephemeralDir, fileCfg, dotEnv)
	if err != nil {
		_ = st.Close()
		cleanupDir()
		return nil, err
	}
	counter := tokenizer.NewThreeTierCounter(tokenizer.ThreeTierConfig{
		Oracle:              oracle,
		Calibration:         st,
		AllowAutoFetchVocab: false,
	})

	// Preserve existing --config-dir if passed (for entitlements/cartridges discovery), falling back to ephemeralDir.
	effectiveCfgDir := ephemeralDir
	if cfgDir, cErr := resolveConfigDir(g.configDir); cErr == nil && strings.TrimSpace(cfgDir) != "" {
		if fi, sErr := os.Stat(cfgDir); sErr == nil && fi.IsDir() {
			effectiveCfgDir = cfgDir
		}
	}

	return &runtimeEnv{
		configDir:    effectiveCfgDir,
		allowHome:    strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == "",
		statelessCI:  true,
		ephemeralDir: ephemeralDir,
		dotEnv:       dotEnv,
		fileCfg:      fileCfg,
		policy:       polCfg,
		store:        st,
		registry:     reg,
		oracle:       oracle,
		tokenCounter: counter,
	}, nil
}

func buildStatelessCIProvidersYAML(dotEnv map[string]string) ([]byte, error) {
	comp := resolveCompanionInitProfile(dotEnv)
	if comp.configured {
		raw := []byte(fmt.Sprintf(`version: 1

defaults:
  primary_local: %s
  embed_provider: %s
  embed_model: %q
  embed_dim: %d

providers:
  - id: %s
    kind: local
    backend: %s
    tos_class: open_permissive
    enabled: true
    base_url: %q
    api_key_env: %s
    default_model: %q
    embed_model: %q
    cold_start_toks: 0
    raw_prefix_header: %q
`, comp.providerID, comp.providerID, comp.embedModel, comp.embedDim,
			comp.providerID, comp.backend, comp.baseURL, comp.apiKeyEnv, comp.defaultModel, comp.embedModel, comp.rawPrefixHeader) + commercialTier2AndTier3YAMLBlock)
		return raw, nil
	}

	localBase := strings.TrimSpace(providers.ResolveEnv("GALT_LOCAL_BASE_URL", dotEnv))
	localEnabled := localBase != ""
	if localBase == "" {
		if ollamaHost := strings.TrimSpace(providers.ResolveEnv("OLLAMA_HOST", dotEnv)); ollamaHost != "" {
			if !strings.HasPrefix(ollamaHost, "http://") && !strings.HasPrefix(ollamaHost, "https://") {
				ollamaHost = "http://" + ollamaHost
			}
			localBase = strings.TrimRight(ollamaHost, "/") + "/v1"
			localEnabled = true
		} else {
			localBase = "http://localhost:11434/v1"
			// Enable localhost Ollama when no cloud BYOK key is supplied; if only cloud BYOK keys
			// are injected in CI, disable unreachable localhost Ollama so `--tier metered|architect`
			// or `--provider auto` doesn't waste a connection attempt unless requested.
			localEnabled = !hasAnyBYOKCloudKey(dotEnv)
		}
	}
	localModel := strings.TrimSpace(providers.ResolveEnv("GALT_LOCAL_MODEL", dotEnv))
	if localModel == "" {
		localModel = "qwen3.5:9b"
	}

	header := fmt.Sprintf(`version: 1

defaults:
  primary_local: ollama_local
  embed_provider: ollama_local
  embed_model: nomic-embed-text
  embed_dim: 768

providers:
  - id: ollama_local
    kind: local
    tos_class: open_permissive
    enabled: %t
    base_url: %q
    api_key_env: GALT_LOCAL_API_KEY
    default_model: %q
    embed_model: nomic-embed-text
    cold_start_toks: 0
`, localEnabled, localBase, localModel)

	return []byte(header + commercialTier2AndTier3YAMLBlock), nil
}

func hasAnyBYOKCloudKey(dotEnv map[string]string) bool {
	for _, k := range []string{
		"OPENROUTER_API_KEY",
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"GEMINI_API_KEY",
		"GOOGLE_API_KEY",
		"XAI_API_KEY",
		"CURSOR_API_KEY",
	} {
		if strings.TrimSpace(providers.ResolveEnv(k, dotEnv)) != "" {
			return true
		}
	}
	return false
}
