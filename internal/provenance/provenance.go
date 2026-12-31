// Package provenance defines the clean-room IP classification types and
// deterministic policy rules shared across SQLite persistence, Cartridge
// seeding, and multi-model routing.
//
// Architectural note (ADR-001): Clean-room compliance cannot rely on caller
// discipline alone. We centralize the allowlists and taint propagation rules
// here AND mirror them in SQLite CHECK constraints and triggers so proprietary,
// judge-contaminated, community-restricted, or unpinned outputs can never become
// training_eligible=1 / trainable=1.
package provenance

import (
	"fmt"
	"os"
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

// OriginClass captures the exact execution origin recorded at the response boundary.
type OriginClass string

const (
	OriginLocalOllama          OriginClass = "local_ollama"
	OriginOpenRouterOpenWeight OriginClass = "openrouter_openweight"
	OriginOpenRouterClosed     OriginClass = "openrouter_closed"
	OriginPaidAPIFirstParty    OriginClass = "paid_api_first_party"
	OriginAgySubagent          OriginClass = "agy_subagent"
	OriginCLISubagent          OriginClass = "cli_subagent"
	OriginUserAuthored         OriginClass = "user_authored"
	OriginCartridgeSeed        OriginClass = "cartridge_seed"
	OriginUnknown              OriginClass = "unknown"
)

// Valid reports whether oc is a recognized OriginClass value.
func (oc OriginClass) Valid() bool {
	switch oc {
	case OriginLocalOllama, OriginOpenRouterOpenWeight, OriginOpenRouterClosed,
		OriginPaidAPIFirstParty, OriginAgySubagent, OriginCLISubagent,
		OriginUserAuthored, OriginCartridgeSeed, OriginUnknown:
		return true
	default:
		return false
	}
}

// IsUnconditionallyNonTrainable reports whether oc represents a closed/paid API,
// CLI subagent, or unknown source that must never feed model training or act as
// a training-dataset grader/filter.
func (oc OriginClass) IsUnconditionallyNonTrainable() bool {
	switch oc {
	case OriginLocalOllama, OriginOpenRouterOpenWeight, OriginUserAuthored, OriginCartridgeSeed:
		return false
	default:
		return true
	}
}

// BillingPrivacyTier records the data-retention and billing posture of a call.
type BillingPrivacyTier string

const (
	PrivacyLocal          BillingPrivacyTier = "local"
	PrivacyPaidZDR        BillingPrivacyTier = "paid_zdr"
	PrivacyPaidStandard   BillingPrivacyTier = "paid_standard"
	PrivacyStatefulNonZDR BillingPrivacyTier = "stateful_non_zdr"
	PrivacyUnpaidConsumer BillingPrivacyTier = "unpaid_consumer"
	PrivacyUnknown        BillingPrivacyTier = "unknown"
)

// Valid reports whether bpt is a recognized BillingPrivacyTier value.
func (bpt BillingPrivacyTier) Valid() bool {
	switch bpt {
	case PrivacyLocal, PrivacyPaidZDR, PrivacyPaidStandard,
		PrivacyStatefulNonZDR, PrivacyUnpaidConsumer, PrivacyUnknown:
		return true
	default:
		return false
	}
}

// PermitsTrainingEligibility reports whether bpt is eligible to store training data
// when combined with a permissive open-weight OriginClass.
func (bpt BillingPrivacyTier) PermitsTrainingEligibility() bool {
	return bpt == PrivacyLocal || bpt == PrivacyPaidZDR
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
	LicenseUnpinnedAlias      = "Unpinned-Model-Alias-NoTrain"
	LicenseQwenCommunity      = "qwen-community-1.0-NoTrain"
	LicenseMiniMaxCommunity   = "MiniMax-Community-NoTrain"
	LicenseMuseModel          = "Muse-Model-License-NoTrain"
)

// CanonicalLicenseRef returns the SPDX or custom license reference identifier for lic.
func CanonicalLicenseRef(lic string) string {
	switch strings.TrimSpace(lic) {
	case LicenseApache2:
		return "SPDX:Apache-2.0"
	case LicenseMIT:
		return "SPDX:MIT"
	case LicenseCC0:
		return "SPDX:CC0-1.0"
	case LicenseUserAuthored:
		return "local:user-authored"
	case LicenseGaltOpsCommercial:
		return "galtops:commercial-notrain"
	case LicenseQwenCommunity:
		return "license:qwen-community-1.0"
	case LicenseMiniMaxCommunity:
		return "license:minimax-community-m3"
	case LicenseMuseModel:
		return "license:muse-model-license"
	default:
		return "restricted:notrain"
	}
}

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

// ModelLicenseRule maps a user-configured local open-weight model pattern
// to an ADR-001 permissive SPDX license ("Apache-2.0", "MIT", or "CC0-1.0").
type ModelLicenseRule struct {
	Pattern    string `yaml:"pattern" json:"pattern"`
	License    string `yaml:"license" json:"license"`
	LicenseRef string `yaml:"license_ref,omitempty" json:"license_ref,omitempty"`
}

// PinnedModelLicenseRule maps an exact, immutable non-local OpenRouter model ID
// (zero wildcards or floating aliases allowed) to a verified permissive license.
type PinnedModelLicenseRule struct {
	ModelID    string `yaml:"model_id" json:"model_id"`
	License    string `yaml:"license" json:"license"`
	LicenseRef string `yaml:"license_ref,omitempty" json:"license_ref,omitempty"`
}

// Policy holds operator-configured open-weight model license overrides and
// OpenRouter / judge-isolation clean-room controls loaded from policy.yaml.
type Policy struct {
	// AllowOpenRouterTraining defaults strictly to false (local-only training data).
	// Even when true, ALLOW_OPENROUTER_TRAINING=false / GALT_ALLOW_OPENROUTER_TRAINING=false
	// in the environment overrides this as a hard global kill switch.
	AllowOpenRouterTraining bool                     `yaml:"allow_openrouter_training,omitempty" json:"allow_openrouter_training,omitempty"`
	StrictJudgeIsolation    bool                     `yaml:"strict_judge_isolation,omitempty" json:"strict_judge_isolation,omitempty"`
	TrainableModels         []ModelLicenseRule       `yaml:"trainable_models,omitempty" json:"trainable_models,omitempty"`
	PinnedOpenRouterModels  []PinnedModelLicenseRule `yaml:"pinned_openrouter_models,omitempty" json:"pinned_openrouter_models,omitempty"`
	RestrictedModels        []string                 `yaml:"restricted_models,omitempty" json:"restricted_models,omitempty"`
}

// AllowOpenRouterTrainingEnabled evaluates the effective OpenRouter training lane
// permission, honoring ALLOW_OPENROUTER_TRAINING and GALT_ALLOW_OPENROUTER_TRAINING
// as fail-closed environment kill switches.
func (p Policy) AllowOpenRouterTrainingEnabled() bool {
	for _, key := range []string{"ALLOW_OPENROUTER_TRAINING", "GALT_ALLOW_OPENROUTER_TRAINING"} {
		if raw, exists := os.LookupEnv(key); exists && strings.TrimSpace(raw) != "" {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "0", "false", "no", "off":
				return false
			case "1", "true", "yes", "on":
				return true
			default:
				return false
			}
		}
	}
	return p.AllowOpenRouterTraining
}

// Validate checks that every configured trainable model rule specifies a
// non-empty pattern, is not a mutable unpinned alias, and declares an ADR-001
// permissive open license.
func (p Policy) Validate() error {
	for i, r := range p.TrainableModels {
		pat := strings.TrimSpace(r.Pattern)
		if pat == "" {
			return fmt.Errorf("provenance policy: trainable_models[%d].pattern is required", i)
		}
		if IsMutableUnpinnedModelAlias(pat) {
			return fmt.Errorf("provenance policy: trainable_models[%d] (%q) cannot approve a mutable/unpinned model alias", i, r.Pattern)
		}
		if commLic, isComm := detectCommunityRestrictedVariant(pat); isComm {
			return fmt.Errorf("provenance policy: trainable_models[%d] (%q) conflicts with non-permissive community license (%s)", i, r.Pattern, commLic)
		}
		if !IsPermissiveOpenLicense(r.License) {
			return fmt.Errorf(
				"provenance policy: trainable_models[%d] (%q) license %q must be one of %s, %s, or %s",
				i, r.Pattern, r.License, LicenseApache2, LicenseMIT, LicenseCC0,
			)
		}
	}
	for i, pm := range p.PinnedOpenRouterModels {
		id := strings.TrimSpace(pm.ModelID)
		if id == "" {
			return fmt.Errorf("provenance policy: pinned_openrouter_models[%d].model_id is required", i)
		}
		if strings.ContainsAny(id, "*?") || !strings.Contains(id, "/") || IsMutableUnpinnedModelAlias(id) {
			return fmt.Errorf("provenance policy: pinned_openrouter_models[%d] (%q) must be an exact pinned '<org>/<model-version>' ID without wildcards or mutable aliases", i, pm.ModelID)
		}
		if commLic, isComm := detectCommunityRestrictedVariant(id); isComm {
			return fmt.Errorf("provenance policy: pinned_openrouter_models[%d] (%q) uses non-permissive community license (%s)", i, pm.ModelID, commLic)
		}
		if !IsPermissiveOpenLicense(pm.License) {
			return fmt.Errorf(
				"provenance policy: pinned_openrouter_models[%d] (%q) license %q must be one of %s, %s, or %s",
				i, pm.ModelID, pm.License, LicenseApache2, LicenseMIT, LicenseCC0,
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
	out := Policy{
		AllowOpenRouterTraining: p.AllowOpenRouterTraining,
		StrictJudgeIsolation:    p.StrictJudgeIsolation,
	}
	if len(p.TrainableModels) > 0 {
		out.TrainableModels = append([]ModelLicenseRule(nil), p.TrainableModels...)
	}
	if len(p.PinnedOpenRouterModels) > 0 {
		out.PinnedOpenRouterModels = append([]PinnedModelLicenseRule(nil), p.PinnedOpenRouterModels...)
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
	orgPrefixes := []string{
		"hf.co/", "unsloth/", "huihui_ai/", "huihui-ai/",
		"qwen/", "openai/", "google/", "deepseek-ai/", "deepseek/",
		"mistralai/", "moonshotai/", "zai-org/", "z-ai/", "thudm/",
		"minimax/", "minimaxai/", "muse/",
	}
	for pass := 0; pass < 2; pass++ {
		for _, prefix := range orgPrefixes {
			normalized = strings.TrimPrefix(normalized, prefix)
		}
	}
	return m, normalized
}

// IsMutableUnpinnedModelAlias reports whether model is a floating router/slot alias,
// `:latest` tag, or `:free` endpoint rather than a version-pinned model release.
func IsMutableUnpinnedModelAlias(model string) bool {
	raw, stripped := normalizeOpenWeightTag(model)
	if raw == "" {
		return true
	}
	if strings.HasSuffix(raw, ":latest") || strings.HasSuffix(raw, "-latest") ||
		strings.HasSuffix(raw, ":free") || raw == "openrouter/free" || raw == "openrouter/auto" ||
		raw == "auto" || raw == "default" {
		return true
	}
	switch stripped {
	case "deepseek-chat", "deepseek-reasoner", "coder-moe", "coder-deep", "multimodal", "uncensored-deep",
		"qwen", "qwen3", "qwen-3", "qwen3.8", "qwen-3.8", "deepseek", "glm", "gemma", "gemma4":
		return true
	default:
		return false
	}
}

// detectCommunityRestrictedVariant catches models inside open-weight families whose
// specific variant or release carries a custom community, attribution, revenue-cap,
// or MaaS-restricted license rather than MIT / Apache-2.0 / CC0-1.0.
func detectCommunityRestrictedVariant(model string) (license string, restricted bool) {
	raw, normalized := normalizeOpenWeightTag(model)
	if raw == "" {
		return "", false
	}
	// 1. Qwen community-licensed variants (e.g. Qwen3.8-Flash-Next under qwen-community-1.0,
	//    distinct from Apache-2.0 Qwen3.8-27B).
	if strings.Contains(normalized, "qwen3.8-flash-next") ||
		strings.Contains(normalized, "qwen-3.8-flash-next") ||
		(strings.HasPrefix(normalized, "qwen") && strings.Contains(normalized, "flash-next")) ||
		strings.Contains(normalized, "qwen-max") ||
		strings.Contains(normalized, "qwen-plus") ||
		strings.Contains(normalized, "qwen-turbo") {
		return LicenseQwenCommunity, true
	}
	// 2. MiniMax M3 / M3.1 Flash (MiniMax Community License: "Built with MiniMax M3"
	//    attribution, email notice <= $20M revenue, written authorization > $20M).
	if strings.HasPrefix(normalized, "minimax") || strings.Contains(raw, "minimax-m3") || strings.Contains(raw, "minimax/") {
		return LicenseMiniMaxCommunity, true
	}
	// 3. Muse Spark Open (Muse Model License: attribution, >$20M MaaS commercial
	//    agreement, derivative definition covers models distilled/trained on outputs).
	if strings.HasPrefix(normalized, "muse-spark") || strings.HasPrefix(raw, "muse/") || strings.Contains(normalized, "muse-spark-open") {
		return LicenseMuseModel, true
	}
	return "", false
}

// MatchModelPattern reports whether model matches pattern (case-insensitive).
// Supports '*' and '?' globs as well as exact or family-boundary prefixes.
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

// Built-in exact-pinned OpenRouter open-weight allowlist (Requirement 4).
// OpenRouter's `enforce_distillable_text` is best-effort routing only; non-local
// training eligibility requires an exact versioned ID in this table (or in
// policy.yaml `pinned_openrouter_models`).
var defaultPinnedOpenRouterLicenses = map[string]string{
	"qwen/qwen3.8-27b":                 LicenseApache2,
	"qwen/qwen3.8-27b-instruct":        LicenseApache2,
	"qwen/qwen3.6-35b-a3b":             LicenseApache2,
	"qwen/qwen3.5-9b":                  LicenseApache2,
	"qwen/qwen3.5-4b":                  LicenseApache2,
	"google/gemma-4-26b-it":            LicenseApache2,
	"deepseek/deepseek-v4.1-flash":     LicenseMIT,
	"deepseek-ai/deepseek-v4.1-flash":  LicenseMIT,
	"deepseek/deepseek-v3-0324":        LicenseMIT,
	"deepseek/deepseek-r1-0528":        LicenseMIT,
	"thudm/glm-5.3-flash":              LicenseMIT,
	"z-ai/glm-5.3-flash":               LicenseMIT,
	"zai-org/glm-5.3-flash":            LicenseMIT,
}

// ClassifyPinnedOpenRouterTrainingModel validates that model is an exact,
// immutable version-pinned open-weight ID cleared under MIT, Apache-2.0, or CC0-1.0.
// Wildcard prefixes, `:free` suffixes, `:latest` tags, floating aliases (`deepseek-chat`),
// and community-licensed variants (`qwen/qwen3.8-flash-next`, `minimax-m3.1-flash`,
// `muse-spark-open`) always return ok=false.
func ClassifyPinnedOpenRouterTrainingModel(model string, pol Policy) (license string, licenseRef string, ok bool) {
	trimmed := strings.ToLower(strings.TrimSpace(model))
	if trimmed == "" {
		return LicenseUnverifiedModel, CanonicalLicenseRef(LicenseUnverifiedModel), false
	}
	for _, pat := range pol.RestrictedModels {
		if MatchModelPattern(pat, trimmed) {
			return LicenseRestrictedModel, CanonicalLicenseRef(LicenseRestrictedModel), false
		}
	}
	if commLic, isComm := detectCommunityRestrictedVariant(trimmed); isComm {
		return commLic, CanonicalLicenseRef(commLic), false
	}
	if IsMutableUnpinnedModelAlias(trimmed) {
		return LicenseUnpinnedAlias, CanonicalLicenseRef(LicenseUnpinnedAlias), false
	}

	// Strip optional immutable `@sha256:...` digest suffix if present while
	// keeping the exact `<org>/<model-version>` base slug.
	lookupSlug := trimmed
	if atIdx := strings.Index(lookupSlug, "@sha256:"); atIdx > 0 {
		if len(lookupSlug[atIdx+len("@sha256:"):]) >= 16 {
			lookupSlug = lookupSlug[:atIdx]
		}
	}
	baseSlug := stripImmutableDateSnapshotSuffix(lookupSlug)

	for _, rule := range pol.PinnedOpenRouterModels {
		ruleSlug := strings.ToLower(strings.TrimSpace(rule.ModelID))
		if (ruleSlug == lookupSlug || (baseSlug != lookupSlug && ruleSlug == baseSlug)) && IsPermissiveOpenLicense(rule.License) {
			lic := strings.TrimSpace(rule.License)
			ref := strings.TrimSpace(rule.LicenseRef)
			if ref == "" {
				ref = CanonicalLicenseRef(lic)
			}
			return lic, ref, true
		}
	}

	if lic, exists := defaultPinnedOpenRouterLicenses[lookupSlug]; exists && IsPermissiveOpenLicense(lic) {
		return lic, CanonicalLicenseRef(lic), true
	}
	if baseSlug != lookupSlug {
		if lic, exists := defaultPinnedOpenRouterLicenses[baseSlug]; exists && IsPermissiveOpenLicense(lic) {
			return lic, CanonicalLicenseRef(lic), true
		}
	}
	return LicenseUnverifiedModel, CanonicalLicenseRef(LicenseUnverifiedModel), false
}

// stripImmutableDateSnapshotSuffix strips trailing numeric date/snapshot stamps
// echoed by OpenRouter / upstream inference hosts (e.g. "-202611", "-20261115",
// "-2026-11-15", "-0324", "-instruct") ONLY when strictly numeric date tokens
// (never stripping variant suffixes like "-next", "-preview", "-pro", or "-lite").
func stripImmutableDateSnapshotSuffix(slug string) string {
	allDigits := func(s string) bool {
		if len(s) == 0 {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	cur := slug
	// Handle `-YYYY-MM-DD` (11 chars: `-` + 4 digits + `-` + 2 digits + `-` + 2 digits).
	if len(cur) > 11 && cur[len(cur)-11] == '-' && cur[len(cur)-6] == '-' && cur[len(cur)-3] == '-' &&
		allDigits(cur[len(cur)-10:len(cur)-6]) && allDigits(cur[len(cur)-5:len(cur)-3]) && allDigits(cur[len(cur)-2:]) {
		return strings.TrimSuffix(cur[:len(cur)-11], "-instruct")
	}
	// Handle `-YYYYMMDD` (9 chars), `-YYYYMM` (7 chars), or `-MMDD` (5 chars).
	for _, dLen := range []int{8, 6, 4} {
		if len(cur) > dLen+1 && cur[len(cur)-(dLen+1)] == '-' && allDigits(cur[len(cur)-dLen:]) {
			// Guard against stripping parameter counts like `-2025` unless >= 4 digits without 'b' (already digits-only).
			sub := cur[:len(cur)-(dLen+1)]
			if strings.HasSuffix(sub, "-instruct") {
				if _, ok := defaultPinnedOpenRouterLicenses[sub]; ok {
					return sub
				}
				return strings.TrimSuffix(sub, "-instruct")
			}
			return sub
		}
	}
	if strings.HasSuffix(cur, "-instruct") {
		return strings.TrimSuffix(cur, "-instruct")
	}
	return cur
}

// ClassifyOpenWeightModel maps a concrete model identifier on a local/open
// backend to its SPDX license if known to be Apache-2.0 or MIT using built-in
// defaults. Use ClassifyOpenWeightModelWithPolicy when user policy overrides apply.
func ClassifyOpenWeightModel(model string) (license string, ok bool) {
	return ClassifyOpenWeightModelWithPolicy(model, Policy{})
}

// ClassifyOpenWeightModelWithPolicy evaluates restricted/community/unpinned
// model guards first, then operator-configured trainable_models rules, then
// versioned permissive open-weight releases.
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

	// 2. Non-permissive community / conditional licenses inside otherwise-open
	// families (Qwen3.8-Flash-Next, MiniMax M3.1 Flash, Muse Spark Open) MUST fail
	// closed before any family or wildcard rule runs.
	if commLic, isComm := detectCommunityRestrictedVariant(model); isComm {
		return commLic, false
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

	// 4. Reject mutable / unpinned aliases (`:latest`, `:free`, `deepseek-chat`, `coder-deep`, etc.).
	if IsMutableUnpinnedModelAlias(model) {
		if raw == "coder-deep" || raw == "coder-moe" || raw == "multimodal" || raw == "uncensored-deep" {
			return LicenseUnverifiedModel, false
		}
		return LicenseUnpinnedAlias, false
	}

	// 5. Operator-configured trainable_models allow custom fine-tunes and new
	// versioned permissive open-weight releases without modifying Go source.
	for _, rule := range pol.TrainableModels {
		lic := strings.TrimSpace(rule.License)
		if IsPermissiveOpenLicense(lic) && MatchModelPattern(rule.Pattern, model) {
			return lic, true
		}
	}

	// 6. Built-in permissive Apache-2.0 versioned open-weight models.
	apache2Prefixes := []string{
		"qwen3.8:", "qwen3.8-", "qwen-3.8-",
		"qwen3.6:", "qwen3.6-", "qwen-3.6-",
		"qwen3.5:", "qwen3.5-", "qwen-3.5-",
		"qwen3:", "qwen3-", "qwen-3-",
		"qwen2.5:", "qwen2.5-", "qwen-2.5:", "qwen-2.5-",
		"gpt-oss:", "gpt-oss-",
		"gemma4:", "gemma4-", "gemma-4:", "gemma-4-", // Gemma 4 transitioned to Apache-2.0
		"devstral:", "devstral-", "ministral-3b", "ministral-8b", "mistral-nemo", "mistral-small",
		"olmo:", "olmo-", "olmo2", "falcon3:", "falcon3-", "falcon-3", "granite:", "granite-", "granite3",
	}
	for _, p := range apache2Prefixes {
		if strings.HasPrefix(normalized, p) {
			return LicenseApache2, true
		}
	}

	// 7. Built-in permissive MIT versioned open-weight models.
	mitPrefixes := []string{
		"deepseek-v4.1-flash", "deepseek-v4.1:", "deepseek-v4.1-",
		"deepseek-r1:", "deepseek-r1-",
		"deepseek-v3:", "deepseek-v3-", "deepseek-v3.",
		"glm-5.3-flash", "glm-5.3:", "glm-5.3-",
		"glm-4:", "glm-4-", "glm-4.",
		"phi-3:", "phi-3-", "phi-3.", "phi3:", "phi3-",
		"phi-4:", "phi-4-", "phi4:", "phi4-",
		"kimi-k2:", "kimi-k2-", "kimi-k2.",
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
	ProviderTOS                TOSClass
	OriginClass                OriginClass        // Optional explicit origin; inferred from ProviderTOS when omitted ("")
	BillingPrivacyTier         BillingPrivacyTier // Optional explicit privacy tier; inferred from OriginClass when omitted ("")
	ModelName                  string
	ServedModelVersion         string
	DeclaredLicense            string
	LicenseRef                 string
	VerifyStatus               VerifyStatus
	RequestedTrainable         bool
	ProprietaryTainted         bool   // True if any upstream prompt/recipe/parent execution was third-party proprietary
	CommercialTainted          bool   // True if assisted by or derived from a GaltOps-Commercial Cartridge
	JudgeTainted               bool   // True if graded/selected by a non-judge-eligible model (excludes from training without RAG taint)
	OpenRouterTrainingVerified bool   // True ONLY when all 4 OpenRouter distillation/ZDR flags + kill switch passed
	IsSeedOrStatic             bool   // True for static Cartridge seed recipes with no model execution
	LicensePolicy              Policy // Optional user-configured open-weight model license overrides from policy.yaml
}

// Decision is the authoritative, sanitized provenance persisted to SQLite.
type Decision struct {
	TOSClass              TOSClass
	OriginClass           OriginClass
	BillingPrivacyTier    BillingPrivacyTier
	ProprietaryLineage    bool
	JudgeTainted          bool
	VerifyStatus          VerifyStatus
	VerifiedPass          bool
	SourceLicense         string
	LicenseRef            string
	Trainable             bool
	TrainingEligible      bool
	TrainingJudgeEligible bool
}

func inferDefaultOriginAndPrivacy(in Input) (OriginClass, BillingPrivacyTier) {
	oc := in.OriginClass
	if oc == "" {
		switch in.ProviderTOS {
		case TOSProprietary:
			oc = OriginPaidAPIFirstParty
		case TOSUserLocal:
			oc = OriginUserAuthored
		case TOSOpenPermissive:
			if in.IsSeedOrStatic && strings.TrimSpace(in.ModelName) == "" {
				oc = OriginCartridgeSeed
			} else {
				oc = OriginLocalOllama
			}
		default:
			oc = OriginUnknown
		}
	}
	bpt := in.BillingPrivacyTier
	if bpt == "" {
		switch oc {
		case OriginLocalOllama, OriginUserAuthored, OriginCartridgeSeed:
			bpt = PrivacyLocal
		case OriginOpenRouterOpenWeight:
			if in.OpenRouterTrainingVerified {
				bpt = PrivacyPaidZDR
			} else {
				bpt = PrivacyPaidStandard
			}
		case OriginAgySubagent, OriginCLISubagent:
			bpt = PrivacyUnpaidConsumer
		case OriginPaidAPIFirstParty, OriginOpenRouterClosed:
			bpt = PrivacyPaidStandard
		default:
			bpt = PrivacyUnknown
		}
	}
	return oc, bpt
}

// Evaluate applies ADR-001 clean-room, OpenRouter 4-flag, exact license-pinning,
// and judge-contamination invariants deterministically (fail-closed).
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

	oc, bpt := inferDefaultOriginAndPrivacy(in)
	if !oc.Valid() {
		oc = OriginUnknown
	}
	if !bpt.Valid() {
		bpt = PrivacyUnknown
	}

	d := Decision{
		TOSClass:              in.ProviderTOS,
		OriginClass:           oc,
		BillingPrivacyTier:    bpt,
		JudgeTainted:          in.JudgeTainted,
		VerifyStatus:          vs,
		VerifiedPass:          vs == VerifyPassed,
		TrainingEligible:      false,
		TrainingJudgeEligible: false,
	}

	// Hard Rule 1: Direct proprietary provider, closed/CLI OriginClass, or upstream
	// proprietary taint permanently taints lineage and forbids training & judge roles.
	if in.ProviderTOS == TOSProprietary || in.ProprietaryTainted ||
		oc == OriginPaidAPIFirstParty || oc == OriginOpenRouterClosed ||
		oc == OriginAgySubagent || oc == OriginCLISubagent {
		d.ProprietaryLineage = true
		d.SourceLicense = LicenseProprietaryNoTrain
		d.LicenseRef = CanonicalLicenseRef(LicenseProprietaryNoTrain)
		d.Trainable = false
		d.TrainingEligible = false
		d.TrainingJudgeEligible = false
		return d, nil
	}

	// Hard Rule 1b (ADR-001 Commercial Cartridge Isolation): Runs assisted by or
	// derived from a GaltOps-Commercial Cartridge stamp source_license = "GaltOps-Commercial"
	// and trainable = false without tainting unrelated Apache-2.0 work.
	if in.CommercialTainted || strings.TrimSpace(in.DeclaredLicense) == LicenseGaltOpsCommercial {
		d.ProprietaryLineage = false
		d.SourceLicense = LicenseGaltOpsCommercial
		d.LicenseRef = CanonicalLicenseRef(LicenseGaltOpsCommercial)
		d.Trainable = false
		d.TrainingEligible = false
		d.TrainingJudgeEligible = false
		return d, nil
	}

	// Hard Rule 1c: Unknown origin, unpaid_consumer, stateful_non_zdr, or unknown
	// privacy tier fail closed on both training and training-judge eligibility.
	if oc.IsUnconditionallyNonTrainable() || !bpt.PermitsTrainingEligibility() {
		d.SourceLicense = LicenseUnverifiedModel
		d.LicenseRef = CanonicalLicenseRef(LicenseUnverifiedModel)
		d.Trainable = false
		d.TrainingEligible = false
		d.TrainingJudgeEligible = false
		return d, nil
	}

	// Resolve authoritative model/source license (never overwriting a served
	// model's actual SPDX license with a different Cartridge manifest license).
	switch in.ProviderTOS {
	case TOSUserLocal:
		lic := strings.TrimSpace(in.DeclaredLicense)
		if IsPermissiveOpenLicense(lic) {
			d.SourceLicense = lic
		} else {
			d.SourceLicense = LicenseUserAuthored
		}
		d.LicenseRef = firstNonEmptyStr(strings.TrimSpace(in.LicenseRef), CanonicalLicenseRef(d.SourceLicense))
		d.TrainingJudgeEligible = !d.JudgeTainted

	case TOSOpenPermissive:
		if oc == OriginOpenRouterOpenWeight {
			if !in.OpenRouterTrainingVerified || !in.LicensePolicy.AllowOpenRouterTrainingEnabled() || bpt != PrivacyPaidZDR {
				d.SourceLicense = LicenseUnverifiedModel
				d.LicenseRef = CanonicalLicenseRef(LicenseUnverifiedModel)
				d.Trainable = false
				return d, nil
			}
			modelLic, licRef, ok := ClassifyPinnedOpenRouterTrainingModel(in.ModelName, in.LicensePolicy)
			if !ok {
				d.SourceLicense = modelLic
				d.LicenseRef = licRef
				d.Trainable = false
				return d, nil
			}
			d.SourceLicense = modelLic
			d.LicenseRef = firstNonEmptyStr(strings.TrimSpace(in.LicenseRef), licRef)
			d.TrainingJudgeEligible = !d.JudgeTainted
		} else if in.IsSeedOrStatic && strings.TrimSpace(in.ModelName) == "" {
			lic := strings.TrimSpace(in.DeclaredLicense)
			if IsPermissiveOpenLicense(lic) {
				d.SourceLicense = lic
				d.LicenseRef = firstNonEmptyStr(strings.TrimSpace(in.LicenseRef), CanonicalLicenseRef(lic))
				d.TrainingJudgeEligible = !d.JudgeTainted
			} else {
				d.SourceLicense = LicenseUnverifiedModel
				d.LicenseRef = CanonicalLicenseRef(LicenseUnverifiedModel)
				d.Trainable = false
				return d, nil
			}
		} else {
			modelLic, ok := ClassifyOpenWeightModelWithPolicy(in.ModelName, in.LicensePolicy)
			if !ok {
				d.SourceLicense = modelLic
				d.LicenseRef = CanonicalLicenseRef(modelLic)
				d.Trainable = false
				return d, nil
			}
			d.SourceLicense = modelLic
			d.LicenseRef = firstNonEmptyStr(strings.TrimSpace(in.LicenseRef), CanonicalLicenseRef(modelLic))
			d.TrainingJudgeEligible = !d.JudgeTainted
		}
	}

	// Hard Rule 2: TrainingEligible requires verified_pass == true, zero judge taint,
	// and a verified trainable license.
	if in.RequestedTrainable && d.VerifiedPass && !d.JudgeTainted && IsTrainableLicense(d.TOSClass, d.SourceLicense) {
		d.TrainingEligible = true
		d.Trainable = true
	} else {
		d.TrainingEligible = false
		d.Trainable = false
	}

	return d, nil
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
