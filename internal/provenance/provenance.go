// Package provenance defines the clean-room IP classification types and
// deterministic policy rules shared across SQLite persistence, Cartridge
// seeding, and multi-model routing.
//
// Architectural note (ADR-001): Clean-room compliance cannot rely on caller
// discipline alone. We centralize the allowlists and taint propagation rules
// here AND mirror them in SQLite CHECK constraints and triggers so proprietary
// or unverified outputs can never become trainable=1.
package provenance

import (
	"fmt"
	"strings"
)

// ProviderKind categorizes how a model backend is billed and invoked.
type ProviderKind string

const (
	KindLocal           ProviderKind = "local"
	KindSubscriptionCLI ProviderKind = "subscription_cli"
	KindUserCLIDelegate ProviderKind = "user_cli_delegate"
	KindMeteredAPI      ProviderKind = "metered_api"
	KindSystem          ProviderKind = "system"
)

// Valid reports whether k is a recognized provider kind.
func (k ProviderKind) Valid() bool {
	switch k {
	case KindLocal, KindSubscriptionCLI, KindUserCLIDelegate, KindMeteredAPI, KindSystem:
		return true
	default:
		return false
	}
}

// IsCLIDelegateKind reports whether k invokes a locally installed provider CLI
// subprocess (either personal `subscription_cli` or commercial Tier-2 `user_cli_delegate`).
func IsCLIDelegateKind(k ProviderKind) bool {
	return k == KindSubscriptionCLI || k == KindUserCLIDelegate
}

// TOSClass classifies the legal/ToS training eligibility of a backend.
type TOSClass string

const (
	TOSOpenPermissive TOSClass = "open_permissive"
	TOSUserLocal      TOSClass = "user_local"
	TOSProprietary    TOSClass = "proprietary"
)

// Valid reports whether c is a recognized ToS classification.
func (c TOSClass) Valid() bool {
	switch c {
	case TOSOpenPermissive, TOSUserLocal, TOSProprietary:
		return true
	default:
		return false
	}
}

// VerifyStatus distinguishes deterministic check outcomes from unverified runs
// (e.g. --dry-run or Cartridges with zero verification commands) so unverified
// runs never inflate fail_count or falsely flag healthy recipes.
type VerifyStatus string

const (
	VerifyNotRun VerifyStatus = "not_run"
	VerifyPassed VerifyStatus = "passed"
	VerifyFailed VerifyStatus = "failed"
)

// Valid reports whether s is a recognized verification status.
func (s VerifyStatus) Valid() bool {
	switch s {
	case VerifyNotRun, VerifyPassed, VerifyFailed:
		return true
	default:
		return false
	}
}

// Built-in system provider IDs seeded into the providers table so recipes
// always satisfy a strict origin_provider foreign key.
const (
	SystemProviderSeed      = "system:cartridge_seed"
	SystemProviderUserLocal = "system:user_local"
)

// Canonical license identifiers used in clean-room guards and SQLite CHECK constraints.
const (
	LicenseApache2            = "Apache-2.0"
	LicenseMIT                = "MIT"
	LicenseCC0                = "CC0-1.0"
	LicenseUserAuthored       = "User-Authored"
	LicenseGaltOpsCommercial  = "GaltOps-Commercial"
	LicenseProprietaryNoTrain = "Proprietary-NoTrain"
	LicenseRestrictedModel    = "Restricted-Model-NoTrain"
	LicenseUnverifiedModel    = "Unverified-Model-NoTrain"
)

// IsPermissiveOpenLicense reports whether lic is one of the open-source
// licenses eligible for clean-room training exports under ADR-001.
func IsPermissiveOpenLicense(lic string) bool {
	switch strings.TrimSpace(lic) {
	case LicenseApache2, LicenseMIT, LicenseCC0:
		return true
	default:
		return false
	}
}

// IsTrainableLicense reports whether lic is eligible for trainable=1 under the
// given ToS class. User-Authored is only valid for user_local provenance.
func IsTrainableLicense(tos TOSClass, lic string) bool {
	lic = strings.TrimSpace(lic)
	switch tos {
	case TOSOpenPermissive:
		return IsPermissiveOpenLicense(lic)
	case TOSUserLocal:
		return lic == LicenseUserAuthored || IsPermissiveOpenLicense(lic)
	default:
		return false
	}
}

// ModelLicenseRule maps a user-configured open-weight model pattern (exact tag,
// model family prefix, or '*'/'?' glob such as "kimi-k2*", "my-org/claims-*:14b")
// to an ADR-001 permissive SPDX license ("Apache-2.0", "MIT", or "CC0-1.0").
type ModelLicenseRule struct {
	Pattern string `yaml:"pattern" json:"pattern"`
	License string `yaml:"license" json:"license"`
}

// Policy holds operator-configured open-weight model license overrides loaded
// from policy.yaml so newly released open-weight models or custom local
// fine-tunes can be marked trainable without editing Galt's Go source.
type Policy struct {
	TrainableModels  []ModelLicenseRule `yaml:"trainable_models,omitempty" json:"trainable_models,omitempty"`
	RestrictedModels []string           `yaml:"restricted_models,omitempty" json:"restricted_models,omitempty"`
}

// Validate checks that every configured trainable model rule specifies a
// non-empty pattern and an ADR-001 permissive open license.
func (p Policy) Validate() error {
	for i, r := range p.TrainableModels {
		if strings.TrimSpace(r.Pattern) == "" {
			return fmt.Errorf("provenance policy: trainable_models[%d].pattern is required", i)
		}
		if !IsPermissiveOpenLicense(r.License) {
			return fmt.Errorf(
				"provenance policy: trainable_models[%d] (%q) license %q must be one of %s, %s, or %s",
				i, r.Pattern, r.License, LicenseApache2, LicenseMIT, LicenseCC0,
			)
		}
	}
	for i, pat := range p.RestrictedModels {
		if strings.TrimSpace(pat) == "" {
			return fmt.Errorf("provenance policy: restricted_models[%d] pattern cannot be empty", i)
		}
	}
	return nil
}

// Clone returns a deep copy of Policy safe for concurrent reads.
func (p Policy) Clone() Policy {
	out := Policy{}
	if len(p.TrainableModels) > 0 {
		out.TrainableModels = append([]ModelLicenseRule(nil), p.TrainableModels...)
	}
	if len(p.RestrictedModels) > 0 {
		out.RestrictedModels = append([]string(nil), p.RestrictedModels...)
	}
	return out
}

func normalizeOpenWeightTag(model string) (rawLower string, stripped string) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return "", ""
	}
	normalized := m
	for _, prefix := range []string{"hf.co/", "unsloth/", "huihui_ai/", "huihui-ai/", "qwen/", "openai/", "google/", "deepseek-ai/", "mistralai/", "moonshotai/", "zai-org/", "thudm/"} {
		normalized = strings.TrimPrefix(normalized, prefix)
	}
	for _, prefix := range []string{"unsloth/", "huihui_ai/", "huihui-ai/", "qwen/", "openai/", "google/", "deepseek-ai/", "mistralai/", "moonshotai/", "zai-org/", "thudm/"} {
		normalized = strings.TrimPrefix(normalized, prefix)
	}
	return m, normalized
}

// MatchModelPattern reports whether model matches pattern (case-insensitive).
// Supports '*' and '?' globs as well as exact or family-boundary prefixes
// (e.g. "kimi-k2" matches "kimi-k2", "kimi-k2:instruct", and "kimi-k2.5:32b").
func MatchModelPattern(pattern, model string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	raw, stripped := normalizeOpenWeightTag(model)
	if pat == "" || raw == "" {
		return false
	}
	return matchSingleModelCandidate(pat, raw) || (stripped != raw && matchSingleModelCandidate(pat, stripped))
}

func matchSingleModelCandidate(pat, candidate string) bool {
	if strings.ContainsAny(pat, "*?") {
		return wildcardMatch(pat, candidate)
	}
	if candidate == pat {
		return true
	}
	if strings.HasPrefix(candidate, pat) && len(candidate) > len(pat) {
		next := candidate[len(pat)]
		return next == ':' || next == '-' || next == '.' || next == '/' || next == '_'
	}
	return false
}

func wildcardMatch(pat, str string) bool {
	for len(pat) > 0 {
		switch pat[0] {
		case '*':
			for len(pat) > 0 && pat[0] == '*' {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(str); i++ {
				if wildcardMatch(pat, str[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(str) == 0 {
				return false
			}
			pat = pat[1:]
			str = str[1:]
		default:
			if len(str) == 0 || pat[0] != str[0] {
				return false
			}
			pat = pat[1:]
			str = str[1:]
		}
	}
	return len(str) == 0
}

// ClassifyOpenWeightModel maps a concrete model identifier on a local/open
// backend to its SPDX license if known to be Apache-2.0 or MIT using built-in
// defaults. Use ClassifyOpenWeightModelWithPolicy when user policy overrides apply.
func ClassifyOpenWeightModel(model string) (license string, ok bool) {
	return ClassifyOpenWeightModelWithPolicy(model, Policy{})
}

// ClassifyOpenWeightModelWithPolicy evaluates user-configured restricted/trainable
// model rules from policy.yaml first, then falls back to built-in open-weight
// family classification.
//
// Note: Proprietary providers (OpenRouter, Subscription CLIs) and proprietary-tainted
// lineages are STILL hard-blocked by Hard Rule 1 in Evaluate before this runs.
func ClassifyOpenWeightModelWithPolicy(model string, pol Policy) (license string, ok bool) {
	raw, normalized := normalizeOpenWeightTag(model)
	if raw == "" {
		return LicenseUnverifiedModel, false
	}

	// 1. Operator-configured restricted_models always take highest precedence.
	for _, pat := range pol.RestrictedModels {
		if MatchModelPattern(pat, model) {
			return LicenseRestrictedModel, false
		}
	}

	// 2. Operator-configured trainable_models allow custom fine-tunes and new
	// permissive open-weight releases without modifying Galt's Go source.
	for _, rule := range pol.TrainableModels {
		lic := strings.TrimSpace(rule.License)
		if IsPermissiveOpenLicense(lic) && MatchModelPattern(rule.Pattern, model) {
			return lic, true
		}
	}

	// 3. Built-in restricted-terms families (checked BEFORE permissive prefixes
	// such as deepseek-r1, qwen2.5, and mistral-small).
	if strings.HasPrefix(normalized, "gemma3") || strings.HasPrefix(normalized, "gemma-3") ||
		strings.HasPrefix(normalized, "gemma2") || strings.HasPrefix(normalized, "gemma-2") ||
		strings.HasPrefix(normalized, "gemma:") ||
		strings.Contains(normalized, "llama") ||
		isRestrictedQwen25Variant(normalized) ||
		isRestrictedMistralSmallVariant(normalized) ||
		strings.HasPrefix(normalized, "phi-4-multimodal") ||
		strings.HasPrefix(normalized, "command-r") {
		return LicenseRestrictedModel, false
	}

	// 4. Built-in permissive Apache-2.0 model families.
	apache2Prefixes := []string{
		"qwen3", "qwen-3",
		"qwen2.5", "qwen-2.5",
		"gpt-oss",
		"gemma4", "gemma-4", // Gemma 4 transitioned to Apache-2.0
		"devstral", "ministral-3b", "ministral-8b", "mistral-nemo", "mistral-small",
		"olmo", "falcon3", "falcon-3", "granite",
	}
	for _, p := range apache2Prefixes {
		if strings.HasPrefix(normalized, p) {
			return LicenseApache2, true
		}
	}

	// 5. Built-in permissive MIT model families.
	mitPrefixes := []string{
		"deepseek-r1", "deepseek-v3",
		"phi-3", "phi3", "phi-4", "phi4",
		"kimi-k2", "glm-4",
	}
	for _, p := range mitPrefixes {
		if strings.HasPrefix(normalized, p) {
			return LicenseMIT, true
		}
	}

	return LicenseUnverifiedModel, false
}

func isRestrictedQwen25Variant(normalized string) bool {
	var rest string
	switch {
	case strings.HasPrefix(normalized, "qwen2.5"):
		rest = normalized[len("qwen2.5"):]
	case strings.HasPrefix(normalized, "qwen-2.5"):
		rest = normalized[len("qwen-2.5"):]
	default:
		return false
	}
	return hasModelVariantToken(rest, "3b", "72b")
}

func isRestrictedMistralSmallVariant(normalized string) bool {
	if !strings.HasPrefix(normalized, "mistral-small") {
		return false
	}
	rest := normalized[len("mistral-small"):]
	return hasModelVariantToken(rest, "22b", "2409")
}

func hasModelVariantToken(rest string, tokens ...string) bool {
	rest = strings.TrimPrefix(rest, ".")
	if rest == "" {
		return false
	}
	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ':' || r == '-' || r == '_' || r == '/' || r == '@' || r == '+'
	})
	for _, f := range fields {
		for _, tok := range tokens {
			if f == tok || strings.HasPrefix(f, tok+".") {
				return true
			}
		}
	}
	return false
}

// Input captures the raw provenance signals for a recipe or execution before
// clean-room enforcement rules are applied.
type Input struct {
	ProviderTOS        TOSClass
	ModelName          string
	DeclaredLicense    string
	VerifyStatus       VerifyStatus
	RequestedTrainable bool
	ProprietaryTainted bool   // True if any upstream prompt/recipe/parent execution was third-party proprietary
	CommercialTainted  bool   // True if assisted by or derived from a GaltOps-Commercial Cartridge
	IsSeedOrStatic     bool   // True for static Cartridge seed recipes with no model execution
	LicensePolicy      Policy // Optional user-configured open-weight model license overrides from policy.yaml
}

// Decision is the authoritative, sanitized provenance persisted to SQLite.
type Decision struct {
	TOSClass           TOSClass
	ProprietaryLineage bool
	VerifyStatus       VerifyStatus
	VerifiedPass       bool
	SourceLicense      string
	Trainable          bool
}

// Evaluate applies ADR-001 clean-room invariants deterministically.
// Any proprietary provider OR upstream proprietary lineage hard-locks
// ProprietaryLineage=true, SourceLicense="Proprietary-NoTrain", and Trainable=false.
func Evaluate(in Input) (Decision, error) {
	if !in.ProviderTOS.Valid() {
		return Decision{}, fmt.Errorf("invalid provider tos_class %q", in.ProviderTOS)
	}
	vs := in.VerifyStatus
	if vs == "" {
		vs = VerifyNotRun
	}
	if !vs.Valid() {
		return Decision{}, fmt.Errorf("invalid verify_status %q", vs)
	}

	d := Decision{
		TOSClass:     in.ProviderTOS,
		VerifyStatus: vs,
		VerifiedPass: vs == VerifyPassed,
	}

	// Hard Rule 1: Direct proprietary provider OR upstream proprietary taint
	// permanently taints lineage and forbids training regardless of caller flags.
	if in.ProviderTOS == TOSProprietary || in.ProprietaryTainted {
		d.ProprietaryLineage = true
		d.SourceLicense = LicenseProprietaryNoTrain
		d.Trainable = false
		return d, nil
	}

	// Hard Rule 1b (ADR-001 Commercial Cartridge Isolation): Runs assisted by or
	// derived from a GaltOps-Commercial Cartridge stamp source_license = "GaltOps-Commercial"
	// and trainable = false (keeping proprietary_lineage = false when executed on open-weight
	// or user_local backends) without tainting unrelated Apache-2.0 work.
	if in.CommercialTainted || strings.TrimSpace(in.DeclaredLicense) == LicenseGaltOpsCommercial {
		d.ProprietaryLineage = false
		d.SourceLicense = LicenseGaltOpsCommercial
		d.Trainable = false
		return d, nil
	}

	// Resolve authoritative source license.
	switch in.ProviderTOS {
	case TOSUserLocal:
		lic := strings.TrimSpace(in.DeclaredLicense)
		if IsPermissiveOpenLicense(lic) {
			d.SourceLicense = lic
		} else {
			d.SourceLicense = LicenseUserAuthored
		}
	case TOSOpenPermissive:
		if in.IsSeedOrStatic && strings.TrimSpace(in.ModelName) == "" {
			lic := strings.TrimSpace(in.DeclaredLicense)
			if IsPermissiveOpenLicense(lic) {
				d.SourceLicense = lic
			} else {
				d.SourceLicense = LicenseUnverifiedModel
			}
		} else {
			modelLic, ok := ClassifyOpenWeightModelWithPolicy(in.ModelName, in.LicensePolicy)
			if !ok {
				d.SourceLicense = modelLic
				d.Trainable = false
				return d, nil
			}
			// Allow caller to specify a matching permissive license (e.g. CC0-1.0),
			// otherwise use the model's canonical open license.
			if IsPermissiveOpenLicense(in.DeclaredLicense) {
				d.SourceLicense = strings.TrimSpace(in.DeclaredLicense)
			} else {
				d.SourceLicense = modelLic
			}
		}
	}

	// Hard Rule 2: Trainable requires verified_pass == true AND a trainable license.
	if in.RequestedTrainable && d.VerifiedPass && IsTrainableLicense(d.TOSClass, d.SourceLicense) {
		d.Trainable = true
	} else {
		d.Trainable = false
	}

	return d, nil
}
