package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

// runAuth manages local Bring-Your-Own-Key (BYOK) credentials stored in
// ~/.config/galt/.env (0600 permissions), never echoing unmasked secrets.
func (a *App) runAuth(args []string) error {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	switch sub {
	case "status", "list":
		return a.runAuthStatus(rest)
	case "set", "login":
		return a.runAuthSet(rest)
	case "unset", "clear", "remove", "logout":
		return a.runAuthUnset(rest)
	default:
		return fmt.Errorf("usage: %s auth <status | set <provider|ENV_VAR> [key|--stdin] | unset <provider|ENV_VAR>>", brand.AppName)
	}
}

func (a *App) runAuthStatus(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" auth status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	bindGlobalFlags(fs, &g)
	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("auth status", pos); err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	envPath := filepath.Join(cfgDir, brand.DefaultEnvFileName)
	if trimmed := strings.TrimSpace(g.envFile); trimmed != "" {
		envPath = trimmed
	}
	cfgEnv, err := providers.LoadDotEnv(envPath)
	if err != nil {
		return err
	}
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	mergedEnv, err := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if err != nil {
		return err
	}

	provPath := filepath.Join(cfgDir, brand.DefaultProvidersFileName)
	fileCfg, _ := providers.LoadConfigFile(provPath)

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROVIDER / VENDOR\tMODE\tENV_VAR\tKEY_STATUS\tSOURCE")

	seenEnv := make(map[string]bool)
	printRow := func(label, mode, envVar string) {
		if envVar == "" {
			return
		}
		seenEnv[envVar] = true
		val, source := lookupKeyWithSource(envVar, cfgEnv, mergedEnv, envPath)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			label, mode, envVar, providers.MaskSecretKey(val), source,
		)
	}

	if fileCfg != nil {
		for _, spec := range fileCfg.Providers {
			if provenance.IsCLIDelegateKind(spec.Kind) {
				continue
			}
			envs := providers.CanonicalVendorEnvVars(spec)
			if len(envs) == 0 {
				continue
			}
			primaryEnv := envs[0]
			for _, cand := range envs {
				if v, _ := lookupKeyWithSource(cand, cfgEnv, mergedEnv, envPath); v != "" {
					primaryEnv = cand
					break
				}
			}
			mode := string(spec.Kind)
			if spec.BYOK {
				mode = "byok"
			}
			printRow(spec.ID, mode, primaryEnv)
		}
	}

	// Also display standard commercial BYOK vendor keys not yet listed in providers.yaml.
	for _, std := range []struct {
		vendor string
		envVar string
	}{
		{"chatgpt / openai", "OPENAI_API_KEY"},
		{"claude / anthropic", "ANTHROPIC_API_KEY"},
		{"gemini / google", "GEMINI_API_KEY"},
		{"cursor_cloud", "CURSOR_API_KEY"},
		{"grok / xai", "XAI_API_KEY"},
		{"openrouter", "OPENROUTER_API_KEY"},
		{"galt_license", brand.LicenseKeyEnvVar},
	} {
		if !seenEnv[std.envVar] {
			mode := "byok"
			if std.envVar == brand.LicenseKeyEnvVar {
				mode = "entitlement"
			}
			printRow(std.vendor, mode, std.envVar)
		}
	}

	return tw.Flush()
}

func (a *App) runAuthSet(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" auth set", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var fromStdin bool
	bindGlobalFlags(fs, &g)
	fs.BoolVar(&fromStdin, "stdin", false, "Read API key from stdin (avoids storing secrets in shell history)")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || (!fromStdin && len(pos) < 2) || (fromStdin && len(pos) > 1) || len(pos) > 2 {
		return fmt.Errorf("usage: %s auth set <provider|vendor|ENV_VAR> (<key> | --stdin)", brand.AppName)
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return fmt.Errorf("create config dir %q: %w", cfgDir, err)
	}
	fileCfg, _ := providers.LoadConfigFile(filepath.Join(cfgDir, brand.DefaultProvidersFileName))
	envVar, err := resolveTargetEnvVar(pos[0], fileCfg)
	if err != nil {
		return err
	}

	var secret string
	if fromStdin {
		raw, rErr := io.ReadAll(io.LimitReader(a.Stdin, 16384))
		if rErr != nil {
			return fmt.Errorf("read key from stdin: %w", rErr)
		}
		secret = strings.TrimSpace(string(raw))
	} else {
		secret = strings.TrimSpace(pos[1])
	}
	if secret == "" {
		return errors.New("auth set: API key cannot be empty")
	}
	if strings.ContainsAny(secret, "\r\n\x00") {
		return errors.New("auth set: API key must be a single line without NUL bytes")
	}

	envPath := filepath.Join(cfgDir, brand.DefaultEnvFileName)
	if trimmed := strings.TrimSpace(g.envFile); trimmed != "" {
		envPath = trimmed
	}
	existing, err := providers.LoadDotEnv(envPath)
	if err != nil {
		return err
	}
	existing[envVar] = secret
	if err := writeSecureDotEnvFile(envPath, existing); err != nil {
		return err
	}

	fmt.Fprintf(
		a.Stdout,
		"Stored BYOK key %s=%s in %s (0600)\n",
		envVar, providers.MaskSecretKey(secret), envPath,
	)
	return nil
}

func (a *App) runAuthUnset(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" auth unset", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	bindGlobalFlags(fs, &g)

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return fmt.Errorf("usage: %s auth unset <provider|vendor|ENV_VAR>", brand.AppName)
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	fileCfg, _ := providers.LoadConfigFile(filepath.Join(cfgDir, brand.DefaultProvidersFileName))
	envVar, err := resolveTargetEnvVar(pos[0], fileCfg)
	if err != nil {
		return err
	}

	envPath := filepath.Join(cfgDir, brand.DefaultEnvFileName)
	if trimmed := strings.TrimSpace(g.envFile); trimmed != "" {
		envPath = trimmed
	}
	existing, err := providers.LoadDotEnv(envPath)
	if err != nil {
		return err
	}
	delete(existing, envVar)
	if err := writeSecureDotEnvFile(envPath, existing); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Removed %s from %s\n", envVar, envPath)
	return nil
}

func resolveTargetEnvVar(target string, fileCfg *providers.FileConfig) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", errors.New("provider or ENV_VAR name is required")
	}

	if fileCfg != nil {
		for _, spec := range fileCfg.Providers {
			if strings.EqualFold(spec.ID, trimmed) {
				if envs := providers.CanonicalVendorEnvVars(spec); len(envs) > 0 {
					return envs[0], nil
				}
				return "", fmt.Errorf("provider %q does not accept an API key", spec.ID)
			}
		}
	}

	switch strings.ToLower(trimmed) {
	case "chatgpt", "chatgpt_api", "openai", "openai_api":
		return "OPENAI_API_KEY", nil
	case "claude", "anthropic", "anthropic_api":
		return "ANTHROPIC_API_KEY", nil
	case "gemini", "google", "google_gemini_api":
		return "GEMINI_API_KEY", nil
	case "cursor", "cursor_cloud", "cursor_cloud_api":
		return "CURSOR_API_KEY", nil
	case "grok", "xai", "xai_grok_api":
		return "XAI_API_KEY", nil
	case "deepseek", "deepseek_api":
		return "DEEPSEEK_API_KEY", nil
	case "openrouter":
		return "OPENROUTER_API_KEY", nil
	case "galtforge", "galtforge_local":
		return "GALTFORGE_API_KEY", nil
	case "insightforge", "insightforge_local":
		return "INSIGHTFORGE_API_KEY", nil
	case "galt_license", "galtops", "license":
		return brand.LicenseKeyEnvVar, nil
	}

	upper := strings.ToUpper(trimmed)
	if strings.HasSuffix(upper, "_KEY") || strings.HasSuffix(upper, "_TOKEN") {
		for _, r := range upper {
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return "", fmt.Errorf("invalid environment variable name %q", target)
			}
		}
		return upper, nil
	}
	return "", fmt.Errorf("unknown BYOK target %q (expected chatgpt, anthropic, gemini, cursor, grok, openrouter, provider ID, or *_API_KEY)", target)
}

func lookupKeyWithSource(envVar string, cfgEnv, mergedEnv map[string]string, cfgEnvPath string) (val string, source string) {
	if osVal, ok := os.LookupEnv(envVar); ok && strings.TrimSpace(osVal) != "" {
		return strings.TrimSpace(osVal), "process env"
	}
	if v := strings.TrimSpace(cfgEnv[envVar]); v != "" {
		return v, cfgEnvPath
	}
	if v := strings.TrimSpace(mergedEnv[envVar]); v != "" {
		return v, "local/home .env"
	}
	return "", "-"
}

func writeSecureDotEnvFile(destPath string, kv map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	tmpPath := destPath + ".tmp"
	keys := make([]string, 0, len(kv))
	for k, v := range kv {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			keys = append(keys, k)
		}
	}
	sortStringsCaseSensitive(keys)

	var buf strings.Builder
	buf.WriteString("# Default Galt BYOK & provider API keys (permissions: 0600)\n")
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s=%q\n", k, kv[k])
	}
	if err := os.WriteFile(tmpPath, []byte(buf.String()), 0o600); err != nil {
		return fmt.Errorf("write %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit %q: %w", destPath, err)
	}
	return os.Chmod(destPath, 0o600)
}

func sortStringsCaseSensitive(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
