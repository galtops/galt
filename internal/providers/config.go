package providers

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

// ConfigSchemaVersion identifies the supported providers.yaml schema version.
const ConfigSchemaVersion = 1

// FileConfig models providers.yaml.
type FileConfig struct {
	Version   int            `yaml:"version"`
	Defaults  DefaultsConfig `yaml:"defaults"`
	Providers []ProviderSpec `yaml:"providers"`
}

// DefaultsConfig defines the default local primary and embedding settings.
type DefaultsConfig struct {
	PrimaryLocal  string `yaml:"primary_local"`
	EmbedProvider string `yaml:"embed_provider"`
	EmbedModel    string `yaml:"embed_model"`
	EmbedDim      int    `yaml:"embed_dim"`
}

// ProviderSpec configures one local, subscription_cli, or metered_api backend.
type ProviderSpec struct {
	ID                     string                   `yaml:"id"`
	Kind                   provenance.ProviderKind  `yaml:"kind"`
	TOSClass               provenance.TOSClass      `yaml:"tos_class"`
	Enabled                bool                     `yaml:"enabled"`
	BYOK                   bool                     `yaml:"byok,omitempty"`
	BillingTier            string                   `yaml:"billing_tier,omitempty"`             // local | paid_verified | unpaid_consumer
	PrivacyTier            string                   `yaml:"privacy_tier,omitempty"`             // local | paid_zdr | paid_standard | stateful_non_zdr | unpaid_consumer
	OpenRouterTrainingLane bool                     `yaml:"openrouter_training_lane,omitempty"` // Explicit opt-in OpenRouter open-weight distillation lane
	OpenRouterPrefs        *OpenRouterProviderPrefs `yaml:"openrouter_prefs,omitempty"`
	Backend                string                   `yaml:"backend,omitempty"`
	Capabilities           *ProviderCapabilities    `yaml:"capabilities,omitempty"`
	APIFormat              string                   `yaml:"api_format,omitempty"`
	Role                   string                   `yaml:"role,omitempty"`
	BaseURL                string                   `yaml:"base_url,omitempty"`
	CACertFile             string                   `yaml:"ca_cert_file,omitempty"`
	APIKeyEnv              string                   `yaml:"api_key_env,omitempty"`
	ImagesAPIKeyEnv        string                   `yaml:"images_api_key_env,omitempty"`
	DefaultModel           string                   `yaml:"default_model,omitempty"`
	Repository             string                   `yaml:"repository,omitempty"`
	RepositoryRef          string                   `yaml:"repository_ref,omitempty"`
	DualGPUModels          []string                 `yaml:"dual_gpu_models,omitempty"`
	EmbedModel             string                   `yaml:"embed_model,omitempty"`
	ContextWindow          int                      `yaml:"context_window,omitempty"`
	CompactionBudgetTokens int                      `yaml:"compaction_budget_tokens,omitempty"`
	ModelContextWindows    map[string]int           `yaml:"model_context_windows,omitempty"`
	ExpiresAt              string                   `yaml:"expires_at,omitempty"`
	MonthlyCapUSD          float64                  `yaml:"monthly_cap_usd,omitempty"`
	InputCostPer1MUSD      float64                  `yaml:"input_cost_per_1m_usd,omitempty"`
	OutputCostPer1MUSD     float64                  `yaml:"output_cost_per_1m_usd,omitempty"`
	ColdStartToks          int                      `yaml:"cold_start_toks,omitempty"`
	Command                []string                 `yaml:"command,omitempty"`
	StdinPrompt            bool                     `yaml:"stdin_prompt,omitempty"`
	OutputFormat           string                   `yaml:"output_format,omitempty"`
	TimeoutSeconds         int                      `yaml:"timeout_seconds,omitempty"`
	RawPrefixHeader        string                   `yaml:"raw_prefix_header,omitempty"`
	AutoLeaseHeader        string                   `yaml:"auto_lease_header,omitempty"`
	Headers                map[string]string        `yaml:"headers,omitempty"`
}

// LoadConfigFile reads and strictly validates a providers.yaml file.
func LoadConfigFile(path string) (*FileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read providers config %q: %w", path, err)
	}
	return ParseConfig(raw)
}

// ParseConfig parses and validates providers.yaml bytes with strict unknown-field checking.
func ParseConfig(raw []byte) (*FileConfig, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("decode providers yaml: empty config")
	}
	var cfg FileConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode providers yaml: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode providers yaml: multiple YAML documents are not allowed")
		}
		return nil, fmt.Errorf("decode providers yaml trailing content: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate enforces structural and clean-room invariants on FileConfig.
func (c *FileConfig) Validate() error {
	if c.Version != ConfigSchemaVersion {
		return fmt.Errorf("providers config: unsupported version %d (expected %d)", c.Version, ConfigSchemaVersion)
	}
	if c.Defaults.EmbedDim < 0 || c.Defaults.EmbedDim > 8192 {
		return fmt.Errorf("providers config: defaults.embed_dim %d out of range [1, 8192]", c.Defaults.EmbedDim)
	}
	if len(c.Providers) == 0 {
		return errors.New("providers config: at least one provider must be defined")
	}

	seen := make(map[string]ProviderSpec, len(c.Providers))
	for i, p := range c.Providers {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			return fmt.Errorf("providers config: providers[%d].id is required", i)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("providers config: duplicate provider id %q", id)
		}
		if !p.Kind.Valid() || p.Kind == provenance.KindSystem {
			return fmt.Errorf("providers config: provider %q has invalid kind %q", id, p.Kind)
		}
		if !p.TOSClass.Valid() {
			return fmt.Errorf("providers config: provider %q has invalid tos_class %q", id, p.TOSClass)
		}
		if b := strings.ToLower(strings.TrimSpace(p.Backend)); b != "" {
			switch b {
			case "ollama", "vllm", "llama_cpp", "llamacpp", "llama.cpp", "llama-server",
				"sglang", "lmstudio", "lm_studio", "lm-studio", "localai", "local_ai",
				"litellm", "lite_llm", "galtforge", "galt_forge", "galt-forge", "insightforge", "openai", "openai_compat":
			default:
				return fmt.Errorf("providers config: provider %q has unsupported backend %q (expected ollama, vllm, llama_cpp, sglang, lmstudio, localai, litellm, galtforge, insightforge, or openai_compat)", id, p.Backend)
			}
		}
		// Clean-room structural rule: CLI delegates and standard metered_api backends
		// wrap external commercial services and must declare tos_class=proprietary.
		// The sole exception is an explicit OpenRouter open-weight training lane
		// (`openrouter_training_lane: true`), which must satisfy all 4 OpenRouter
		// distillation/ZDR flags and remains fail-closed behind ALLOW_OPENROUTER_TRAINING.
		if provenance.IsCLIDelegateKind(p.Kind) && p.TOSClass != provenance.TOSProprietary {
			return fmt.Errorf("providers config: %s provider %q must declare tos_class=proprietary", p.Kind, id)
		}
		if p.Kind == provenance.KindMeteredAPI {
			if p.OpenRouterTrainingLane {
				if p.EffectiveAPIFormat() != APIFormatOpenAICompat {
					return fmt.Errorf("providers config: openrouter_training_lane provider %q requires api_format=%q", id, APIFormatOpenAICompat)
				}
				if err := ValidateOpenRouterStructurePrefs(p.OpenRouterPrefs, true); err != nil {
					return fmt.Errorf("providers config: provider %q: %w", id, err)
				}
			} else if p.TOSClass != provenance.TOSProprietary {
				return fmt.Errorf("providers config: %s provider %q must declare tos_class=proprietary", p.Kind, id)
			}
		} else if p.OpenRouterTrainingLane {
			return fmt.Errorf("providers config: openrouter_training_lane is only valid on kind=metered_api (provider %q has kind=%s)", id, p.Kind)
		}
		if p.OpenRouterPrefs != nil && !p.OpenRouterTrainingLane {
			if err := ValidateOpenRouterStructurePrefs(p.OpenRouterPrefs, false); err != nil {
				return fmt.Errorf("providers config: provider %q: %w", id, err)
			}
		}
		if bt := strings.ToLower(strings.TrimSpace(p.BillingTier)); bt != "" {
			switch bt {
			case "local", "paid_verified", "unpaid_consumer":
			default:
				return fmt.Errorf("providers config: provider %q has unsupported billing_tier %q (expected local, paid_verified, or unpaid_consumer)", id, p.BillingTier)
			}
		}
		if pt := strings.ToLower(strings.TrimSpace(p.PrivacyTier)); pt != "" {
			if !provenance.BillingPrivacyTier(pt).Valid() || pt == string(provenance.PrivacyUnknown) {
				return fmt.Errorf("providers config: provider %q has unsupported privacy_tier %q (expected local, paid_zdr, paid_standard, stateful_non_zdr, or unpaid_consumer)", id, p.PrivacyTier)
			}
		}
		if p.MonthlyCapUSD < 0 || p.InputCostPer1MUSD < 0 || p.OutputCostPer1MUSD < 0 || p.ColdStartToks < 0 || p.TimeoutSeconds < 0 || p.ContextWindow < 0 || p.CompactionBudgetTokens < 0 {
			return fmt.Errorf("providers config: provider %q has negative cap, context_window, compaction_budget_tokens, cold_start_toks, or timeout", id)
		}
		for mk, mw := range p.ModelContextWindows {
			if strings.TrimSpace(mk) == "" || mw < 0 {
				return fmt.Errorf("providers config: provider %q has invalid model_context_windows entry %q=%d", id, mk, mw)
			}
		}
		if strings.TrimSpace(p.ExpiresAt) != "" {
			if _, err := time.Parse(time.RFC3339, strings.TrimSpace(p.ExpiresAt)); err != nil {
				return fmt.Errorf("providers config: provider %q expires_at must be RFC3339: %w", id, err)
			}
		}
		switch p.Kind {
		case provenance.KindLocal:
			if strings.TrimSpace(p.BaseURL) == "" {
				return fmt.Errorf("providers config: local provider %q requires base_url", id)
			}
			if af := p.EffectiveAPIFormat(); af != APIFormatOpenAICompat {
				return fmt.Errorf("providers config: local provider %q only supports api_format=%q (got %q)", id, APIFormatOpenAICompat, p.APIFormat)
			}
		case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
			if len(p.Command) == 0 || strings.TrimSpace(p.Command[0]) == "" {
				return fmt.Errorf("providers config: %s provider %q requires non-empty command", p.Kind, id)
			}
			if err := ValidateOfficialCLIBinary(p.Command); err != nil {
				return fmt.Errorf("providers config: %s provider %q: %w", p.Kind, id, err)
			}
		case provenance.KindMeteredAPI:
			if strings.TrimSpace(p.BaseURL) == "" {
				switch p.EffectiveAPIFormat() {
				case APIFormatAnthropicMessages, APIFormatGoogleGemini, APIFormatCursorCloudAgents:
					// Native commercial API adapters supply canonical vendor base URLs when omitted.
				default:
					return fmt.Errorf("providers config: metered_api provider %q requires base_url", id)
				}
			}
			switch p.EffectiveAPIFormat() {
			case APIFormatOpenAICompat, APIFormatAnthropicMessages, APIFormatGoogleGemini, APIFormatCursorCloudAgents:
			default:
				return fmt.Errorf(
					"providers config: provider %q has unsupported api_format %q (expected %s, %s, %s, or %s)",
					id, p.APIFormat, APIFormatOpenAICompat, APIFormatAnthropicMessages, APIFormatGoogleGemini, APIFormatCursorCloudAgents,
				)
			}
			switch p.EffectiveRole() {
			case RoleShield, RoleArchitect:
			default:
				return fmt.Errorf("providers config: provider %q has unsupported role %q (expected shield or architect)", id, p.Role)
			}
		}
		seen[id] = p
	}

	if prim := strings.TrimSpace(c.Defaults.PrimaryLocal); prim != "" {
		if _, ok := seen[prim]; !ok {
			return fmt.Errorf("providers config: defaults.primary_local %q not found in providers", prim)
		}
	}
	if emb := strings.TrimSpace(c.Defaults.EmbedProvider); emb != "" {
		embSpec, ok := seen[emb]
		if !ok {
			return fmt.Errorf("providers config: defaults.embed_provider %q not found in providers", emb)
		}
		provEmbedModel := strings.TrimSpace(embSpec.EmbedModel)
		defEmbedModel := strings.TrimSpace(c.Defaults.EmbedModel)
		if provEmbedModel != "" && defEmbedModel != "" && !strings.EqualFold(provEmbedModel, defEmbedModel) {
			return fmt.Errorf(
				"providers config: defaults.embed_model %q conflicts with embed_provider %q embed_model %q",
				defEmbedModel, emb, provEmbedModel,
			)
		}
	}
	return nil
}

// ValidateOpenRouterStructurePrefs checks static structural invariants on OpenRouter
// `provider` preferences (pairing `order`/`only` with `allow_fallbacks: false`,
// validating `data_collection`, and verifying all 4 flags on the training lane).
func ValidateOpenRouterStructurePrefs(prefs *OpenRouterProviderPrefs, trainingLane bool) error {
	if prefs != nil {
		if (len(prefs.Order) > 0 || len(prefs.Only) > 0) && (prefs.AllowFallbacks == nil || *prefs.AllowFallbacks) {
			return ErrOpenRouterFallbackLockRequired
		}
		if dc := strings.ToLower(strings.TrimSpace(prefs.DataCollection)); dc != "" && dc != "deny" && dc != "allow" {
			return fmt.Errorf("openrouter_prefs.data_collection %q invalid (expected \"deny\" or \"allow\")", prefs.DataCollection)
		}
	}
	if trainingLane {
		if prefs == nil ||
			prefs.EnforceDistillableText == nil || !*prefs.EnforceDistillableText ||
			!strings.EqualFold(strings.TrimSpace(prefs.DataCollection), "deny") ||
			prefs.ZDR == nil || !*prefs.ZDR ||
			prefs.AllowFallbacks == nil || *prefs.AllowFallbacks {
			return ErrOpenRouterTrainingFlagsInvalid
		}
	}
	return nil
}

// ValidateOpenRouterRuntimeCall enforces the runtime kill switch, all 4 OpenRouter
// training flags, `order`/`only` fallback lock, and exact-pinned license allowlist.
func ValidateOpenRouterRuntimeCall(prefs *OpenRouterProviderPrefs, trainingLane bool, model string, pol provenance.Policy) error {
	if err := ValidateOpenRouterStructurePrefs(prefs, trainingLane); err != nil {
		return err
	}
	if !trainingLane {
		return nil
	}
	if !pol.AllowOpenRouterTrainingEnabled() {
		return ErrOpenRouterTrainingDisabled
	}
	if isOpenRouterFreeModel(model) {
		return fmt.Errorf("%w: %q is an unpaid/free endpoint", ErrOpenRouterModelNotLicenseCleared, model)
	}
	if _, _, ok := provenance.ClassifyPinnedOpenRouterTrainingModel(model, pol); !ok {
		return fmt.Errorf("%w: %q", ErrOpenRouterModelNotLicenseCleared, model)
	}
	return nil
}

// IsAgyCLI reports whether p invokes Google's Antigravity (`agy`) CLI subagent.
func (p ProviderSpec) IsAgyCLI() bool {
	if !provenance.IsCLIDelegateKind(p.Kind) {
		return false
	}
	if len(p.Command) > 0 {
		bin := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(p.Command[0])), ".exe"))
		if bin == "agy" {
			return true
		}
	}
	return strings.EqualFold(strings.TrimSpace(p.OutputFormat), "agy_json") ||
		strings.Contains(strings.ToLower(strings.TrimSpace(p.ID)), "agy")
}

// IsOpenRouterEndpoint reports whether p routes through OpenRouter.
func (p ProviderSpec) IsOpenRouterEndpoint() bool {
	if p.Kind != provenance.KindMeteredAPI {
		return false
	}
	lowURL := strings.ToLower(strings.TrimSpace(p.BaseURL))
	lowID := strings.ToLower(strings.TrimSpace(p.ID))
	return p.OpenRouterTrainingLane ||
		p.OpenRouterPrefs != nil ||
		strings.Contains(lowURL, "openrouter.ai") ||
		lowID == "openrouter" ||
		strings.HasPrefix(lowID, "openrouter_") ||
		strings.HasPrefix(lowID, "openrouter-")
}

// EffectiveOriginClass resolves the canonical response-boundary OriginClass for p.
func (p ProviderSpec) EffectiveOriginClass() provenance.OriginClass {
	switch p.Kind {
	case provenance.KindLocal:
		return provenance.OriginLocalOllama
	case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
		if p.IsAgyCLI() {
			return provenance.OriginAgySubagent
		}
		return provenance.OriginCLISubagent
	case provenance.KindMeteredAPI:
		if p.IsOpenRouterEndpoint() {
			if p.OpenRouterTrainingLane {
				return provenance.OriginOpenRouterOpenWeight
			}
			return provenance.OriginOpenRouterClosed
		}
		return provenance.OriginPaidAPIFirstParty
	default:
		return provenance.OriginUnknown
	}
}

// EffectiveBillingPrivacyTier resolves the data-retention and billing tier for (p, model).
func (p ProviderSpec) EffectiveBillingPrivacyTier(model string) provenance.BillingPrivacyTier {
	if strings.EqualFold(strings.TrimSpace(p.BillingTier), "unpaid_consumer") || isOpenRouterFreeModel(model) {
		return provenance.PrivacyUnpaidConsumer
	}
	if p.EffectiveAPIFormat() == APIFormatCursorCloudAgents {
		return provenance.PrivacyStatefulNonZDR
	}
	if pt := provenance.BillingPrivacyTier(strings.ToLower(strings.TrimSpace(p.PrivacyTier))); pt.Valid() && pt != provenance.PrivacyUnknown {
		return pt
	}
	switch p.Kind {
	case provenance.KindLocal:
		return provenance.PrivacyLocal
	case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
		return provenance.PrivacyUnpaidConsumer
	case provenance.KindMeteredAPI:
		if p.OpenRouterTrainingLane ||
			(p.OpenRouterPrefs != nil && p.OpenRouterPrefs.ZDR != nil && *p.OpenRouterPrefs.ZDR &&
				strings.EqualFold(strings.TrimSpace(p.OpenRouterPrefs.DataCollection), "deny")) {
			return provenance.PrivacyPaidZDR
		}
		return provenance.PrivacyPaidStandard
	default:
		return provenance.PrivacyUnknown
	}
}

// EffectiveAPIFormat returns the normalized wire protocol format for p.
func (p ProviderSpec) EffectiveAPIFormat() string {
	raw := strings.ToLower(strings.TrimSpace(p.APIFormat))
	switch raw {
	case "", "openai", APIFormatOpenAICompat:
		return APIFormatOpenAICompat
	case "anthropic", "claude", APIFormatAnthropicMessages:
		return APIFormatAnthropicMessages
	case "gemini", "google", APIFormatGoogleGemini:
		return APIFormatGoogleGemini
	case "cursor", "cursor_cloud", "cursor_agents", APIFormatCursorCloudAgents:
		return APIFormatCursorCloudAgents
	default:
		return raw
	}
}

// EffectiveRole returns the normalized routing role for a KindMeteredAPI provider:
//   - "architect" (aliases "frontier") for commercial frontier APIs
//   - "shield" (aliases "metered", "burst") by default for cheap MoE burst APIs
//
// When role is omitted on native Anthropic Claude, Google Gemini Pro, or Cursor
// Cloud Agents providers, EffectiveRole still defaults to "shield" unless set or
// unless api_format is cursor_cloud_agents (which is always a TaskDelegator frontier agent).
func (p ProviderSpec) EffectiveRole() string {
	raw := strings.ToLower(strings.TrimSpace(p.Role))
	switch raw {
	case "":
		if p.EffectiveAPIFormat() == APIFormatCursorCloudAgents {
			return RoleArchitect
		}
		return RoleShield
	case RoleShield, "metered", "burst":
		return RoleShield
	case RoleArchitect, "frontier":
		return RoleArchitect
	default:
		return raw
	}
}

// ToStoreRecord converts a ProviderSpec into a SQLite ProviderRecord.
func (p ProviderSpec) ToStoreRecord() (store.ProviderRecord, error) {
	storeKind := p.Kind
	if storeKind == provenance.KindUserCLIDelegate {
		// Normalize user_cli_delegate to subscription_cli in SQLite so existing v3
		// stores satisfy CHECK (kind IN ('local','subscription_cli','metered_api','system'))
		// and enforce identical ADR-001 Proprietary-NoTrain triggers without migration.
		storeKind = provenance.KindSubscriptionCLI
	}
	rec := store.ProviderRecord{
		ID:            strings.TrimSpace(p.ID),
		Kind:          storeKind,
		TOSClass:      p.TOSClass,
		Enabled:       p.Enabled,
		MonthlyCapUSD: p.MonthlyCapUSD,
		ColdStartToks: p.ColdStartToks,
	}
	if rawExp := strings.TrimSpace(p.ExpiresAt); rawExp != "" {
		t, err := time.Parse(time.RFC3339, rawExp)
		if err != nil {
			return store.ProviderRecord{}, fmt.Errorf("parse provider %q expires_at: %w", p.ID, err)
		}
		utc := t.UTC()
		rec.ExpiresAt = &utc
	}
	return rec, nil
}

// LoadDotEnv parses a simple KEY=VALUE .env file into a map without mutating
// global process environment state (keeping concurrent tests race-free).
// Missing files return an empty map and nil error.
func LoadDotEnv(path string) (map[string]string, error) {
	out := make(map[string]string)
	if strings.TrimSpace(path) == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("open dotenv %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			if unquoted, uErr := strconv.Unquote(v); uErr == nil {
				v = unquoted
			} else {
				v = v[1 : len(v)-1]
			}
		} else if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan dotenv %q: %w", path, err)
	}
	return out, nil
}

// ResolveEnv looks up key in os.LookupEnv first, falling back to dotEnv.
func ResolveEnv(key string, dotEnv map[string]string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	if val, ok := os.LookupEnv(key); ok && strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	if dotEnv != nil {
		return strings.TrimSpace(dotEnv[key])
	}
	return ""
}
