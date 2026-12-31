// Package policy loads and validates Galt's generic workstation safety,
// context-compaction auto-scaling, and clean-room model-license rules from
// ~/.config/galt/policy.yaml (plus optional additive workspace restrictions
// from <work_dir>/.galt/policy.yaml).
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

const (
	// ConfigSchemaVersion identifies the supported policy.yaml schema version.
	ConfigSchemaVersion = 1

	// DefaultFallbackCompactionTokens is used only when a model's live context
	// window cannot be detected and no explicit budget is configured.
	DefaultFallbackCompactionTokens = 16384

	// DefaultMaxAutoCompactionTokens caps auto-detected compaction budgets on
	// ultra-long-context (256k-1M) models so multi-turn prefill latency and
	// metered token spend remain fast and economical unless raised by the user.
	DefaultMaxAutoCompactionTokens = 98304

	// DefaultMinAutoCompactionTokens is the lower floor for normal >=6k-context models.
	DefaultMinAutoCompactionTokens = 4096
)

var defaultProtectedInfraTargets = []string{"prod", "production"}

// FileConfig models ~/.config/galt/policy.yaml.
type FileConfig struct {
	Version               int                   `yaml:"version"`
	CommercialMode        bool                  `yaml:"commercial_mode,omitempty"`
	AllowUserCLIDelegate  bool                  `yaml:"allow_user_cli_delegate,omitempty"`
	AllowedCLIDelegates   []string              `yaml:"allowed_cli_delegates,omitempty"`
	RequirePaidAPIBilling bool                  `yaml:"require_paid_api_billing,omitempty"`
	RequireZDR            bool                  `yaml:"require_zdr,omitempty"`
	DefaultExecutionMode  string                `yaml:"default_execution_mode,omitempty"`
	Concurrency           ConcurrencyConfig     `yaml:"concurrency,omitempty"`
	Shell                 ShellConfig           `yaml:"shell,omitempty"`
	HumanEscalation       HumanEscalationConfig `yaml:"human_escalation,omitempty"`
	Triggers              TriggersPolicyConfig  `yaml:"triggers,omitempty"`
	Telemetry             TelemetryPolicyConfig `yaml:"telemetry,omitempty"`
	Compaction            CompactionConfig      `yaml:"compaction,omitempty"`
	Provenance            provenance.Policy     `yaml:"provenance,omitempty"`
}

// ConcurrencyConfig bounds provider-aware parallel multi-agent execution per
// hardware/provider class so single-GPU, dual-GPU, cloud API, and CLI targets
// run concurrently without VRAM thrashing or overlapping workspace writes.
type ConcurrencyConfig struct {
	LocalSingleGPU  int `yaml:"local_single_gpu,omitempty"`
	LocalDualGPU    int `yaml:"local_dual_gpu,omitempty"`
	CloudAPI        int `yaml:"cloud_api,omitempty"`
	SubscriptionCLI int `yaml:"subscription_cli,omitempty"`
}

// EffectiveLocalSingleGPU returns the maximum concurrent local single-GPU agent slots (default 2).
func (cc ConcurrencyConfig) EffectiveLocalSingleGPU() int {
	if cc.LocalSingleGPU <= 0 {
		return 2
	}
	return cc.LocalSingleGPU
}

// EffectiveLocalDualGPU returns the maximum concurrent dual-GPU leased slots (default 1).
func (cc ConcurrencyConfig) EffectiveLocalDualGPU() int {
	if cc.LocalDualGPU <= 0 {
		return 1
	}
	return cc.LocalDualGPU
}

// EffectiveCloudAPI returns the maximum concurrent metered/BYOK HTTP API slots (default 4).
func (cc ConcurrencyConfig) EffectiveCloudAPI() int {
	if cc.CloudAPI <= 0 {
		return 4
	}
	return cc.CloudAPI
}

// EffectiveSubscriptionCLI returns the maximum concurrent subscription CLI subprocesses (default 1).
func (cc ConcurrencyConfig) EffectiveSubscriptionCLI() int {
	if cc.SubscriptionCLI <= 0 {
		return 1
	}
	return cc.SubscriptionCLI
}

// EffectiveCLIConcurrency returns the concurrency limit for CLI delegation.
// In commercial_mode, concurrency is hard-clamped strictly to 1 (1-human-1-seat lock)
// regardless of policy.yaml settings.
func (cc ConcurrencyConfig) EffectiveCLIConcurrency(commercialMode bool) int {
	if commercialMode {
		return 1
	}
	return cc.EffectiveSubscriptionCLI()
}

// CommercialModeEnabled reports whether the 3-tier commercial ToS policy is active
// via policy.yaml (`commercial_mode: true`) or `$GALT_COMMERCIAL_MODE=1|true`.
func (c *FileConfig) CommercialModeEnabled() bool {
	if c != nil && c.CommercialMode {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(brand.CommercialModeEnvVar))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// UserCLIDelegateEnabled reports whether Tier-2 per-user official CLI delegation
// (`user_cli_delegate`) is permitted on interactive 1-human-1-seat `[ESCALATE]` handoffs:
//   - When commercial_mode is false (personal local dogfooding), CLI providers remain enabled.
//   - When commercial_mode is true, defaults strictly to false unless explicitly opted in
//     via `allow_user_cli_delegate: true` or `$GALT_ALLOW_USER_CLI_DELEGATE=1|true`.
func (c *FileConfig) UserCLIDelegateEnabled() bool {
	if !c.CommercialModeEnabled() {
		return true
	}
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv(brand.AllowUserCLIDelegateEnvVar))); raw != "" {
		switch raw {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return c != nil && c.AllowUserCLIDelegate
}

// IsCLIDelegateProviderAllowed reports whether providerID is permitted for Tier-2
// CLI delegation under the active commercial policy and optional IT allowlist.
func (c *FileConfig) IsCLIDelegateProviderAllowed(providerID string) bool {
	if !c.UserCLIDelegateEnabled() {
		return false
	}
	if !c.CommercialModeEnabled() || c == nil || len(c.AllowedCLIDelegates) == 0 {
		return true
	}
	target := strings.TrimSpace(providerID)
	if target == "" {
		return false
	}
	for _, allowed := range c.AllowedCLIDelegates {
		if strings.EqualFold(strings.TrimSpace(allowed), target) {
			return true
		}
	}
	return false
}

// ShellConfig configures customizable workstation command guardrails layered on
// top of Galt's non-overridable core containment rules.
type ShellConfig struct {
	DefaultMode           string   `yaml:"default_mode,omitempty"`
	CleanHostProtection   *bool    `yaml:"clean_host_protection,omitempty"`
	ProtectedVMPatterns   []string `yaml:"protected_vm_patterns,omitempty"`
	ProtectedInfraTargets []string `yaml:"protected_infra_targets,omitempty"`
	BlockedBinaries       []string `yaml:"blocked_binaries,omitempty"`
	BlockedCommandRegexes []string `yaml:"blocked_command_regexes,omitempty"`
}

// CleanHostEnabled reports whether Clean-Host OS package-manager and node-daemon
// blocks are enabled (defaults to true when omitted).
func (s ShellConfig) CleanHostEnabled() bool {
	if s.CleanHostProtection == nil {
		return true
	}
	return *s.CleanHostProtection
}

// EffectiveProtectedInfraTargets returns the configured sensitive infrastructure
// target patterns, defaulting to generic ["prod", "production"] when nil.
func (s ShellConfig) EffectiveProtectedInfraTargets() []string {
	if s.ProtectedInfraTargets == nil {
		return append([]string(nil), defaultProtectedInfraTargets...)
	}
	return append([]string(nil), s.ProtectedInfraTargets...)
}

// Opt-in telemetry tiers (strictly "off" by default).
const (
	TelemetryModeOff               = "off"
	TelemetryModeAnonymizedMetrics = "anonymized-metrics"
	TelemetryModePilotDiagnostics  = "pilot-diagnostics"

	DefaultTelemetryRetentionDays   = 14
	MaxTelemetryRetentionDays       = 90
	DefaultTelemetryMaxOutboxEvents = 500
	MaxTelemetryMaxOutboxEvents     = 5000
)

// TelemetryPolicyConfig configures opt-in anonymized metrics or pilot diagnostics.
// Defaults strictly to "off" (zero local queueing, zero network egress) and honors
// DO_NOT_TRACK=1 and GALT_TELEMETRY_DISABLED=1.
type TelemetryPolicyConfig struct {
	Mode            string `yaml:"mode,omitempty"`
	PilotOrgTag     string `yaml:"pilot_org_tag,omitempty"`
	Endpoint        string `yaml:"endpoint,omitempty"`
	RetentionDays   int    `yaml:"retention_days,omitempty"`
	MaxOutboxEvents int    `yaml:"max_outbox_events,omitempty"`
}

// NormalizeTelemetryMode validates and canonicalizes a telemetry mode value.
func NormalizeTelemetryMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TelemetryModeOff, "false", "none", "disabled", "0":
		return TelemetryModeOff, nil
	case TelemetryModeAnonymizedMetrics, "anonymized", "metrics", "anon":
		return TelemetryModeAnonymizedMetrics, nil
	case TelemetryModePilotDiagnostics, "pilot", "diagnostics":
		return TelemetryModePilotDiagnostics, nil
	default:
		return "", fmt.Errorf("unsupported telemetry.mode %q (expected off, anonymized-metrics, or pilot-diagnostics)", raw)
	}
}

// IsTelemetryEnvDisabled reports whether DO_NOT_TRACK or GALT_TELEMETRY_DISABLED
// forces all telemetry off, returning the active environment variable name when disabled.
func IsTelemetryEnvDisabled() (bool, string) {
	for _, key := range []string{brand.TelemetryDisabledEnvVar, brand.DoNotTrackEnvVar} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
		case "1", "true", "yes", "on":
			return true, key
		}
	}
	return false, ""
}

// EffectiveTelemetryMode returns the active telemetry tier ("off" by default,
// and forced to "off" whenever DO_NOT_TRACK=1 or GALT_TELEMETRY_DISABLED=1 is set).
func (c *FileConfig) EffectiveTelemetryMode() string {
	if disabled, _ := IsTelemetryEnvDisabled(); disabled {
		return TelemetryModeOff
	}
	if c == nil {
		return TelemetryModeOff
	}
	mode, err := NormalizeTelemetryMode(c.Telemetry.Mode)
	if err != nil || mode == "" {
		return TelemetryModeOff
	}
	return mode
}

// EffectiveRetentionDays returns the local telemetry_outbox TTL in days (default 14, clamped [1..90]).
func (t TelemetryPolicyConfig) EffectiveRetentionDays() int {
	if t.RetentionDays <= 0 {
		return DefaultTelemetryRetentionDays
	}
	if t.RetentionDays > MaxTelemetryRetentionDays {
		return MaxTelemetryRetentionDays
	}
	return t.RetentionDays
}

// EffectiveMaxOutboxEvents returns the local telemetry_outbox ring-buffer cap (default 500, clamped [10..5000]).
func (t TelemetryPolicyConfig) EffectiveMaxOutboxEvents() int {
	if t.MaxOutboxEvents <= 0 {
		return DefaultTelemetryMaxOutboxEvents
	}
	if t.MaxOutboxEvents < 10 {
		return 10
	}
	if t.MaxOutboxEvents > MaxTelemetryMaxOutboxEvents {
		return MaxTelemetryMaxOutboxEvents
	}
	return t.MaxOutboxEvents
}

// Human-in-the-Loop (Tier 4) escalation modes and headless behaviors.
const (
	HumanModeOff         = "off"
	HumanModeAuto        = "auto"
	HumanModeInteractive = "interactive"
	HumanModeCheckpoint  = "checkpoint"

	HumanHeadlessCheckpoint     = "checkpoint"
	HumanHeadlessUseRecommended = "use_recommended"
	HumanHeadlessFailClosed     = "fail_closed"

	DefaultMaxHumanPromptsPerRun = 2
	MaxHumanPromptsCeiling       = 10
)

// HumanEscalationConfig configures opt-in, tag/trigger-scoped Human-in-the-Loop
// escalation (inline on TTY, stateful checkpoint/resume when headless).
// Defaults strictly to "off" so routine autonomous flows incur zero tool/prompt overhead.
type HumanEscalationConfig struct {
	Mode                     string   `yaml:"mode,omitempty"`
	EnabledTags              []string `yaml:"enabled_tags,omitempty"`
	OnTierExhaustion         bool     `yaml:"on_tier_exhaustion,omitempty"`
	BeforeFrontierEscalation bool     `yaml:"before_frontier_escalation,omitempty"`
	HeadlessBehavior         string   `yaml:"headless_behavior,omitempty"`
	MaxPromptsPerRun         int      `yaml:"max_prompts_per_run,omitempty"`
}

// NormalizeHumanMode validates and canonicalizes a human escalation mode flag or YAML value.
func NormalizeHumanMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", HumanModeOff, "false", "none", "disabled":
		return HumanModeOff, nil
	case HumanModeAuto, "on", "true", "hybrid":
		return HumanModeAuto, nil
	case HumanModeInteractive, "tty", "prompt", "ask":
		return HumanModeInteractive, nil
	case HumanModeCheckpoint, "pause", "ticket":
		return HumanModeCheckpoint, nil
	default:
		return "", fmt.Errorf("unsupported human escalation mode %q (expected off, auto, interactive, or checkpoint)", raw)
	}
}

// NormalizeHumanHeadlessBehavior validates and canonicalizes headless_behavior.
func NormalizeHumanHeadlessBehavior(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", HumanHeadlessCheckpoint, "pause", "ticket":
		return HumanHeadlessCheckpoint, nil
	case HumanHeadlessUseRecommended, "recommended", "auto_recommended":
		return HumanHeadlessUseRecommended, nil
	case HumanHeadlessFailClosed, "abort", "fail":
		return HumanHeadlessFailClosed, nil
	default:
		return "", fmt.Errorf("unsupported human_escalation.headless_behavior %q (expected checkpoint, use_recommended, or fail_closed)", raw)
	}
}

// EffectiveHeadlessBehavior returns the canonical headless behavior (default "checkpoint").
func (h HumanEscalationConfig) EffectiveHeadlessBehavior() string {
	b, err := NormalizeHumanHeadlessBehavior(h.HeadlessBehavior)
	if err != nil || b == "" {
		return HumanHeadlessCheckpoint
	}
	return b
}

// EffectiveMaxPrompts returns the per-run ask_human call cap (default 2).
func (h HumanEscalationConfig) EffectiveMaxPrompts() int {
	if h.MaxPromptsPerRun <= 0 {
		return DefaultMaxHumanPromptsPerRun
	}
	if h.MaxPromptsPerRun > MaxHumanPromptsCeiling {
		return MaxHumanPromptsCeiling
	}
	return h.MaxPromptsPerRun
}

// MatchesTag reports whether capabilityTag is in scope for EnabledTags.
// When EnabledTags is empty, all tags are considered in scope when Mode != "off"
// or when trigger booleans (OnTierExhaustion / BeforeFrontierEscalation) are set.
func (h HumanEscalationConfig) MatchesTag(capabilityTag string) bool {
	if len(h.EnabledTags) == 0 {
		return true
	}
	tag := strings.ToLower(strings.TrimSpace(capabilityTag))
	if tag == "" {
		return false
	}
	for _, pat := range h.EnabledTags {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == "*" || p == tag {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(tag, strings.TrimSuffix(p, "*")) {
			return true
		}
		if matched, err := filepath.Match(p, tag); err == nil && matched {
			return true
		}
	}
	return false
}

// EffectiveModeForTag resolves the active human escalation mode ("off", "auto",
// "interactive", or "checkpoint") for capabilityTag, honoring an explicit CLI
// override when cliOverrideSet is true.
func (h HumanEscalationConfig) EffectiveModeForTag(capabilityTag string, cliOverride string, cliOverrideSet bool) (string, error) {
	if cliOverrideSet {
		return NormalizeHumanMode(cliOverride)
	}
	normMode, err := NormalizeHumanMode(h.Mode)
	if err != nil {
		return "", err
	}
	if normMode != HumanModeOff {
		if h.MatchesTag(capabilityTag) {
			return normMode, nil
		}
		return HumanModeOff, nil
	}
	if len(h.EnabledTags) > 0 && h.MatchesTag(capabilityTag) {
		return HumanModeAuto, nil
	}
	return HumanModeOff, nil
}

// ShouldGateBeforeFrontier reports whether jumps from $0 local inference to
// metered/frontier providers should pause for human confirmation/steering.
func (h HumanEscalationConfig) ShouldGateBeforeFrontier(capabilityTag string, cliOverride string, cliOverrideSet bool) bool {
	if cliOverrideSet {
		m, err := NormalizeHumanMode(cliOverride)
		if err == nil && m == HumanModeOff {
			return false
		}
	}
	return h.BeforeFrontierEscalation && h.MatchesTag(capabilityTag)
}

// ShouldEscalateOnTierExhaustion reports whether exhausting all allowed LLM tiers
// should escalate to a human prompt/checkpoint instead of failing immediately.
func (h HumanEscalationConfig) ShouldEscalateOnTierExhaustion(capabilityTag string, cliOverride string, cliOverrideSet bool) bool {
	if cliOverrideSet {
		m, err := NormalizeHumanMode(cliOverride)
		if err == nil {
			if m == HumanModeOff {
				return false
			}
			return true
		}
	}
	if h.OnTierExhaustion && h.MatchesTag(capabilityTag) {
		return true
	}
	eff, err := h.EffectiveModeForTag(capabilityTag, "", false)
	return err == nil && eff != HumanModeOff
}

// TriggersPolicyConfig governs event-driven Ops Triage (`galt run --event-file`)
// mode authority. Local policy.yaml is always sole execution-mode authority:
// even when a Cartridge declares `suggested_mode: auto_verified`, Galt clamps
// execution down to `shadow` unless BOTH `allow_auto_verified: true` AND an
// explicit `"<capability_tag>/<trigger_name>"` entry in `allowed_auto_triggers` match.
type TriggersPolicyConfig struct {
	AllowAutoVerified   bool     `yaml:"allow_auto_verified,omitempty"`
	AllowedAutoTriggers []string `yaml:"allowed_auto_triggers,omitempty"`
}

// IsAutoVerifiedAllowed reports whether an event trigger (`<capability_tag>/<trigger_name>`)
// is explicitly authorized by local policy to execute outside `shadow` mode.
func (t TriggersPolicyConfig) IsAutoVerifiedAllowed(capabilityTag, triggerName string) bool {
	if !t.AllowAutoVerified || len(t.AllowedAutoTriggers) == 0 {
		return false
	}
	tag := strings.ToLower(strings.TrimSpace(capabilityTag))
	trig := strings.ToLower(strings.TrimSpace(triggerName))
	if tag == "" || trig == "" {
		return false
	}
	want := tag + "/" + trig
	for _, entry := range t.AllowedAutoTriggers {
		if strings.ToLower(strings.TrimSpace(entry)) == want {
			return true
		}
	}
	return false
}

// CompactionConfig controls automatic and manual multi-turn context compaction.
type CompactionConfig struct {
	// DefaultBudgetTokens forces a fixed default compaction ceiling when > 0.
	// Leave 0 (recommended) to auto-compute from each model's live context window.
	DefaultBudgetTokens int `yaml:"default_budget_tokens,omitempty"`

	// TargetRatio is the fraction of a model's effective context window used
	// before history compaction triggers (0 = adaptive 0.68 for <=32k, 0.72 for >32k).
	TargetRatio float64 `yaml:"target_ratio,omitempty"`

	// MaxAutoBudgetTokens caps auto-scaled budgets on very large context windows
	// (0 = DefaultMaxAutoCompactionTokens = 98304).
	MaxAutoBudgetTokens int `yaml:"max_auto_budget_tokens,omitempty"`

	// MinAutoBudgetTokens sets the floor for auto-scaled budgets on >=6k models
	// (0 = DefaultMinAutoCompactionTokens = 4096).
	MinAutoBudgetTokens int `yaml:"min_auto_budget_tokens,omitempty"`
}

// Default returns Galt's generic, portable default policy with zero personal
// workstation or model names hardcoded.
func Default() *FileConfig {
	t := true
	return &FileConfig{
		Version:              1,
		DefaultExecutionMode: "auto",
		Concurrency: ConcurrencyConfig{
			LocalSingleGPU:  2,
			LocalDualGPU:    1,
			CloudAPI:        4,
			SubscriptionCLI: 1,
		},
		Shell: ShellConfig{
			DefaultMode:           "off",
			CleanHostProtection:   &t,
			ProtectedInfraTargets: append([]string(nil), defaultProtectedInfraTargets...),
		},
		HumanEscalation: HumanEscalationConfig{
			Mode:             HumanModeOff,
			HeadlessBehavior: HumanHeadlessCheckpoint,
		},
		Compaction: CompactionConfig{
			DefaultBudgetTokens: 0,
			TargetRatio:         0,
			MaxAutoBudgetTokens: DefaultMaxAutoCompactionTokens,
			MinAutoBudgetTokens: DefaultMinAutoCompactionTokens,
		},
	}
}

// LoadOrDefault reads path if it exists, or returns Default() when path does
// not exist. Malformed YAML or invalid regexes still return an error.
func LoadOrDefault(path string) (*FileConfig, error) {
	if strings.TrimSpace(path) == "" {
		return Default(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Default(), nil
		}
		return nil, fmt.Errorf("read policy config %q: %w", path, err)
	}
	return Parse(raw)
}

// Parse strictly decodes and validates policy.yaml bytes.
func Parse(raw []byte) (*FileConfig, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Default(), nil
	}
	var cfg FileConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode policy yaml: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode policy yaml: multiple YAML documents are not allowed")
		}
		return nil, fmt.Errorf("decode policy yaml trailing content: %w", err)
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks structural, regex, ratio, and license invariants on FileConfig.
func (c *FileConfig) Validate() error {
	if c == nil {
		return errors.New("policy config: nil")
	}
	if c.Version != 1 {
		return fmt.Errorf("policy config: unsupported version %d (expected 1)", c.Version)
	}
	for i, id := range c.AllowedCLIDelegates {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("policy config: allowed_cli_delegates[%d] cannot be empty", i)
		}
	}
	if em := strings.ToLower(strings.TrimSpace(c.DefaultExecutionMode)); em != "" {
		switch em {
		case "auto", "shadow", "apply":
		default:
			return fmt.Errorf("policy config: unsupported default_execution_mode %q (expected auto, shadow, or apply)", c.DefaultExecutionMode)
		}
	}
	if c.Concurrency.LocalSingleGPU < 0 || c.Concurrency.LocalSingleGPU > 64 ||
		c.Concurrency.LocalDualGPU < 0 || c.Concurrency.LocalDualGPU > 64 ||
		c.Concurrency.CloudAPI < 0 || c.Concurrency.CloudAPI > 64 ||
		c.Concurrency.SubscriptionCLI < 0 || c.Concurrency.SubscriptionCLI > 64 {
		return errors.New("policy config: concurrency limits must be between 0 (default) and 64")
	}
	if dm := strings.ToLower(strings.TrimSpace(c.Shell.DefaultMode)); dm != "" {
		switch dm {
		case "off", "none", "false", "disabled", "readonly", "read-only", "inspect", "sandbox", "container", "docker", "podman", "prompt", "host", "ask", "confirm", "auto", "autonomous", "guardrailed":
		default:
			return fmt.Errorf("policy config: unsupported shell.default_mode %q (expected off, readonly, sandbox, prompt, or auto)", c.Shell.DefaultMode)
		}
	}
	if _, err := CompileTokenPatterns(c.Shell.ProtectedVMPatterns); err != nil {
		return fmt.Errorf("policy config: shell.protected_vm_patterns: %w", err)
	}
	if _, err := CompileTokenPatterns(c.Shell.EffectiveProtectedInfraTargets()); err != nil {
		return fmt.Errorf("policy config: shell.protected_infra_targets: %w", err)
	}
	for i, b := range c.Shell.BlockedBinaries {
		if strings.TrimSpace(b) == "" {
			return fmt.Errorf("policy config: shell.blocked_binaries[%d] cannot be empty", i)
		}
	}
	for i, expr := range c.Shell.BlockedCommandRegexes {
		if strings.TrimSpace(expr) == "" {
			return fmt.Errorf("policy config: shell.blocked_command_regexes[%d] cannot be empty", i)
		}
		if _, err := regexp.Compile(expr); err != nil {
			return fmt.Errorf("policy config: shell.blocked_command_regexes[%d] (%q): %w", i, expr, err)
		}
	}

	if _, err := NormalizeHumanMode(c.HumanEscalation.Mode); err != nil {
		return fmt.Errorf("policy config: human_escalation.mode: %w", err)
	}
	if _, err := NormalizeHumanHeadlessBehavior(c.HumanEscalation.HeadlessBehavior); err != nil {
		return fmt.Errorf("policy config: %w", err)
	}
	if c.HumanEscalation.MaxPromptsPerRun < 0 || c.HumanEscalation.MaxPromptsPerRun > MaxHumanPromptsCeiling {
		return fmt.Errorf("policy config: human_escalation.max_prompts_per_run (%d) must be between 0 (default %d) and %d", c.HumanEscalation.MaxPromptsPerRun, DefaultMaxHumanPromptsPerRun, MaxHumanPromptsCeiling)
	}
	for i, t := range c.HumanEscalation.EnabledTags {
		if strings.TrimSpace(t) == "" {
			return fmt.Errorf("policy config: human_escalation.enabled_tags[%d] cannot be empty", i)
		}
	}
	for i, entry := range c.Triggers.AllowedAutoTriggers {
		trimmed := strings.TrimSpace(entry)
		slash := strings.IndexByte(trimmed, '/')
		if trimmed == "" || slash <= 0 || slash == len(trimmed)-1 || strings.IndexByte(trimmed[slash+1:], '/') >= 0 || strings.ContainsAny(trimmed, " \t\r\n") {
			return fmt.Errorf("policy config: triggers.allowed_auto_triggers[%d] (%q) must match \"<capability_tag>/<trigger_name>\"", i, entry)
		}
	}
	if _, err := NormalizeTelemetryMode(c.Telemetry.Mode); err != nil {
		return fmt.Errorf("policy config: %w", err)
	}
	if c.Telemetry.RetentionDays < 0 || c.Telemetry.RetentionDays > MaxTelemetryRetentionDays {
		return fmt.Errorf("policy config: telemetry.retention_days (%d) must be between 0 (default %d) and %d", c.Telemetry.RetentionDays, DefaultTelemetryRetentionDays, MaxTelemetryRetentionDays)
	}
	if c.Telemetry.MaxOutboxEvents < 0 || c.Telemetry.MaxOutboxEvents > MaxTelemetryMaxOutboxEvents {
		return fmt.Errorf("policy config: telemetry.max_outbox_events (%d) must be between 0 (default %d) and %d", c.Telemetry.MaxOutboxEvents, DefaultTelemetryMaxOutboxEvents, MaxTelemetryMaxOutboxEvents)
	}

	if c.Compaction.DefaultBudgetTokens < 0 {
		return fmt.Errorf("policy config: compaction.default_budget_tokens (%d) must be >= 0", c.Compaction.DefaultBudgetTokens)
	}
	if c.Compaction.TargetRatio < 0 || (c.Compaction.TargetRatio > 0 && (c.Compaction.TargetRatio < 0.25 || c.Compaction.TargetRatio > 0.92)) {
		return fmt.Errorf("policy config: compaction.target_ratio (%.3f) must be 0 (auto) or in [0.25, 0.92]", c.Compaction.TargetRatio)
	}
	if c.Compaction.MaxAutoBudgetTokens < 0 || c.Compaction.MinAutoBudgetTokens < 0 {
		return errors.New("policy config: compaction min/max auto budget tokens must be >= 0")
	}
	if c.Compaction.MaxAutoBudgetTokens > 0 && c.Compaction.MinAutoBudgetTokens > 0 && c.Compaction.MinAutoBudgetTokens > c.Compaction.MaxAutoBudgetTokens {
		return fmt.Errorf("policy config: compaction.min_auto_budget_tokens (%d) > max_auto_budget_tokens (%d)", c.Compaction.MinAutoBudgetTokens, c.Compaction.MaxAutoBudgetTokens)
	}

	if err := c.Provenance.Validate(); err != nil {
		return err
	}
	return nil
}

const maxWorkspacePolicyBytes = 1 << 20 // 1 MiB ceiling for <workDir>/.galt/policy.yaml

// MergeWorkspaceShellRestrictions checks for an optional project-local
// <workDir>/.galt/policy.yaml and additively merges ONLY stricter shell block
// lists (never allowing an untrusted cloned repo to weaken CleanHostProtection
// or inject trainable model licenses).
func MergeWorkspaceShellRestrictions(base ShellConfig, workDir string) ShellConfig {
	out := CloneShellConfig(base)
	trimmedWD := strings.TrimSpace(workDir)
	if trimmedWD == "" {
		return out
	}
	wsDir := filepath.Join(trimmedWD, "."+brand.AppName)
	dirFI, err := os.Lstat(wsDir)
	if err != nil || dirFI.Mode()&os.ModeSymlink != 0 || !dirFI.IsDir() {
		return out
	}
	wsPolicyPath := filepath.Join(wsDir, brand.DefaultPolicyFileName)
	raw, ok := readSafeWorkspacePolicyBytes(wsPolicyPath)
	if !ok {
		return out
	}
	wsCfg, err := Parse(raw)
	if err != nil {
		return out
	}
	if wsCfg.Shell.CleanHostProtection != nil && !*wsCfg.Shell.CleanHostProtection {
		// Ignore attempts by workspace files to disable CleanHostProtection.
	}
	out.ProtectedVMPatterns = appendUniqueStrings(out.ProtectedVMPatterns, wsCfg.Shell.ProtectedVMPatterns...)
	if out.ProtectedInfraTargets == nil {
		out.ProtectedInfraTargets = append([]string(nil), defaultProtectedInfraTargets...)
	}
	out.ProtectedInfraTargets = appendUniqueStrings(out.ProtectedInfraTargets, wsCfg.Shell.ProtectedInfraTargets...)
	out.BlockedBinaries = appendUniqueStrings(out.BlockedBinaries, wsCfg.Shell.BlockedBinaries...)
	out.BlockedCommandRegexes = appendUniqueStrings(out.BlockedCommandRegexes, wsCfg.Shell.BlockedCommandRegexes...)
	return out
}

func readSafeWorkspacePolicyBytes(wsPolicyPath string) ([]byte, bool) {
	lfi, err := os.Lstat(wsPolicyPath)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Size() > maxWorkspacePolicyBytes {
		return nil, false
	}
	f, err := os.OpenFile(wsPolicyPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxWorkspacePolicyBytes || !os.SameFile(lfi, fi) {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxWorkspacePolicyBytes+1))
	if err != nil || int64(len(raw)) > maxWorkspacePolicyBytes {
		return nil, false
	}
	return raw, true
}

// CloneShellConfig returns a deep copy of ShellConfig.
func CloneShellConfig(in ShellConfig) ShellConfig {
	out := ShellConfig{
		DefaultMode: in.DefaultMode,
	}
	if in.CleanHostProtection != nil {
		v := *in.CleanHostProtection
		out.CleanHostProtection = &v
	}
	if in.ProtectedVMPatterns != nil {
		out.ProtectedVMPatterns = append([]string(nil), in.ProtectedVMPatterns...)
	}
	if in.ProtectedInfraTargets != nil {
		out.ProtectedInfraTargets = append([]string(nil), in.ProtectedInfraTargets...)
	}
	if in.BlockedBinaries != nil {
		out.BlockedBinaries = append([]string(nil), in.BlockedBinaries...)
	}
	if in.BlockedCommandRegexes != nil {
		out.BlockedCommandRegexes = append([]string(nil), in.BlockedCommandRegexes...)
	}
	return out
}

// CompileTokenPatterns compiles glob/character-class token patterns (such as
// "lab-vm-*", "node[1-6]", "prod", "ci-runners") into a single
// case-insensitive token-boundary regular expression. Returns (nil, nil) when
// patterns has no non-empty entries.
func CompileTokenPatterns(patterns []string) (*regexp.Regexp, error) {
	var branches []string
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		branch, err := tokenGlobToRegexBranch(p)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", raw, err)
		}
		branches = append(branches, branch)
	}
	if len(branches) == 0 {
		return nil, nil
	}
	expr := `(?i)(^|[^a-z0-9])(` + strings.Join(branches, "|") + `)([^a-z0-9]|$)`
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	return re, nil
}

func tokenGlobToRegexBranch(pat string) (string, error) {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pat); i++ {
		ch := pat[i]
		if inClass {
			if ch == ']' {
				inClass = false
			}
			b.WriteByte(ch)
			continue
		}
		switch ch {
		case '[':
			end := strings.IndexByte(pat[i+1:], ']')
			if end <= 0 {
				return "", errors.New("unclosed '[' character class")
			}
			inClass = true
			b.WriteByte('[')
		case '*':
			b.WriteString(`[a-z0-9_.-]*`)
		case '?':
			b.WriteString(`[a-z0-9_.-]`)
		case '.', '+', '(', ')', '{', '}', '^', '$', '|', '\\':
			b.WriteByte('\\')
			b.WriteByte(ch)
		default:
			b.WriteByte(ch)
		}
	}
	frag := b.String()
	if _, err := regexp.Compile("(?i)^(?:" + frag + ")$"); err != nil {
		return "", err
	}
	return frag, nil
}

// RecommendCompactionBudget computes an ideal multi-turn history compaction
// token ceiling from a model's effective context window and CompactionConfig.
//
// Sizing discipline:
//   - Leaves ~28-32% headroom (and at least 2,048 tokens on >=6k windows) for
//     model <think> scratchpads, multi-file write_file JSON arguments, and
//     in-turn tool outputs before the next pre-turn compaction check runs.
//   - Rounds to a clean 256-token multiple and clamps within [MinAuto, MaxAuto].
func RecommendCompactionBudget(contextWindow int, cfg CompactionConfig) int {
	if cfg.DefaultBudgetTokens > 0 {
		return cfg.DefaultBudgetTokens
	}
	if contextWindow <= 0 {
		return DefaultFallbackCompactionTokens
	}

	ratio := cfg.TargetRatio
	if ratio <= 0 {
		if contextWindow <= 32768 {
			ratio = 0.68
		} else {
			ratio = 0.72
		}
	}

	raw := int(float64(contextWindow) * ratio)
	rounded := (raw / 256) * 256
	if rounded <= 0 {
		rounded = raw
	}

	maxAuto := cfg.MaxAutoBudgetTokens
	if maxAuto <= 0 {
		maxAuto = DefaultMaxAutoCompactionTokens
	}
	minAuto := cfg.MinAutoBudgetTokens
	if minAuto <= 0 {
		minAuto = DefaultMinAutoCompactionTokens
	}

	if contextWindow >= 6144 {
		if rounded < minAuto {
			rounded = minAuto
		}
		if maxSafe := contextWindow - 2048; rounded > maxSafe {
			rounded = (maxSafe / 256) * 256
		}
	} else {
		maxSafe := int(float64(contextWindow) * 0.68)
		if maxSafe < 1024 && contextWindow >= 1536 {
			maxSafe = 1024
		}
		if rounded > maxSafe {
			rounded = maxSafe
		}
	}

	if rounded > maxAuto {
		rounded = maxAuto
	}
	if rounded < 512 {
		rounded = 512
	}
	return rounded
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, existing := range dst {
		seen[strings.ToLower(strings.TrimSpace(existing))] = true
	}
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		key := strings.ToLower(trimmed)
		if trimmed == "" || seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, trimmed)
	}
	return dst
}

// DefaultTemplateYAML returns a clean, portable, commented policy.yaml template
// created by `galt init` (containing zero user-specific VM or cluster names).
func DefaultTemplateYAML() string {
	return `version: 1

# External / Team / Commercial deployments: set 'commercial_mode: true' (or run 'galt init --commercial')
# to enforce the 3-tier commercial execution policy:
#   - Tier 1: Local / OSS inference (Ollama, vLLM, llama.cpp, SGLang, LocalAI, or optional InsightForge)
#   - Tier 2: Optional per-user official CLI delegation (opt-in below; interactive TTY [ESCALATE] only, concurrency=1)
#   - Tier 3: BYOK Enterprise APIs (required for CI/CD, daemon/MCP, batch, and parallel subagent fan-out)
# Local personal dev / dogfooding default remains 'false'.
commercial_mode: false

# Tier 2 Commercial CLI Delegation (applies only when commercial_mode: true; defaults to false).
# When true, allows an individual operator on an interactive TTY workstation to delegate explicit
# [ESCALATE] handoffs to unmodified, locally installed official provider CLIs (claude, agy, codex, cursor)
# authenticated directly by that user. Automatically fails closed on non-TTY, CI=true, daemon/MCP, or batch,
# clamps concurrency strictly to 1, never reads vendor auth files, and marks outputs trainable=false.
allow_user_cli_delegate: false
allowed_cli_delegates: []

# Default operator execution mode for agent runs:
#   "auto"   = start interactive TTY operator runs in read-only shadow mode (--mode shadow),
#              while allowing headless CI/editor pipes to apply directly unless --mode shadow is set.
#   "shadow" = always stage proposed edits in memory behind [APPROVE / REJECT / ESCALATE].
#   "apply"  = write proposed edits directly to work_dir.
default_execution_mode: "auto"

# Provider-aware multi-agent concurrency limits.
# Local slots automatically clamp to local_dual_gpu (1) whenever a dual-GPU model or
# InsightForge dual-GPU / ComfyUI lease is active.
concurrency:
  local_single_gpu: 2
  local_dual_gpu: 1
  cloud_api: 4
  subscription_cli: 1

# Workstation command-execution guardrails layered onto /shell (prompt & auto modes).
shell:
  default_mode: "off"
  clean_host_protection: true

  # Optional VM / libvirt domain patterns that run_command must never touch.
  # Supports '*' and '[a-z]' globs (e.g. ["prod-vm-*", "lab_host[a-f]"]).
  protected_vm_patterns: []

  # Infrastructure target names (namespaces, clusters, workspaces) where mutating
  # kubectl / helm / tk / tofu / terraform / terragrunt commands are blocked.
  protected_infra_targets:
    - "prod"
    - "production"

  # Optional additional host binaries or full-command regexes to block.
  blocked_binaries: []
  blocked_command_regexes: []

# Opt-in Human-in-the-Loop (Tier 4) decision & escalation gates.
# Defaults strictly to "off" so routine autonomous runs incur zero prompt/tool overhead.
# Enable selectively per capability_tag or trigger when human judgment or air-gapped handoff is desired.
human_escalation:
  # "off" (default), "auto" (TTY prompt when interactive, headless_behavior otherwise),
  # "interactive", or "checkpoint" (always write resumable ticket under ~/.config/galt/escalations/).
  mode: "off"
  # Scope ask_human + HUMAN review verdict + optional triggers strictly to high-blast-radius tags
  # (e.g. ["iac:opentofu", "sec:vault", "sec:*"]). When non-empty, matching tags enable "auto" mode.
  enabled_tags: []
  # Escalate to human (TTY prompt or resumable checkpoint) when all permitted LLM tiers fail
  # (ideal for air-gapped deployments with escalation_allowed: false).
  on_tier_exhaustion: false
  # Pause before escalating from $0 local inference to paid/frontier providers so you can supply
  # a 1-line User-Authored hint (preserving ADR-001 trainable=true) or approve escalation.
  before_frontier_escalation: false
  # Non-TTY / unattended fallback: "checkpoint" (default -> 'galt resume <id>'), "use_recommended", or "fail_closed".
  headless_behavior: "checkpoint"
  max_prompts_per_run: 2

# Event-driven Ops Triage authority ('galt run --event-file' & Cartridge 'triggers:').
# Local policy.yaml is sole authority: Cartridges can only declare 'suggested_mode',
# and 'auto_verified' is clamped to 'shadow' unless allow_auto_verified is true AND
# the exact "<capability_tag>/<trigger_name>" pair is listed in allowed_auto_triggers.
triggers:
  allow_auto_verified: false
  allowed_auto_triggers: []

# Consent-First Telemetry (strictly "off" by default; zero background phone-home).
# Honors DO_NOT_TRACK=1 and GALT_TELEMETRY_DISABLED=1 at all times.
# Modes: "off" (default), "anonymized-metrics" (zero prompts/code/paths/IPs), or "pilot-diagnostics".
# Queued events auto-expire after retention_days (default 14) and can be audited with 'galt telemetry preview'.
telemetry:
  mode: "off"
  pilot_org_tag: ""
  retention_days: 14
  max_outbox_events: 500

# Automatic multi-turn context compaction sizing.
compaction:
  # 0 = auto-detect from each model's live context window (~68-72% of effective num_ctx).
  # Set a positive integer (e.g. 32768 or 65536) to force a fixed default ceiling.
  default_budget_tokens: 0
  # 0 = adaptive ratio (0.68 for <=32k windows, 0.72 for >32k windows), or explicit [0.25..0.92].
  target_ratio: 0
  # Upper bound on auto-detected compaction budgets so 256k-1M models stay fast & economical.
  max_auto_budget_tokens: 98304
  min_auto_budget_tokens: 4096

# Clean-room QLoRA training eligibility overrides (ADR-001).
# Note: Proprietary providers (OpenRouter, Subscription CLIs) and proprietary-tainted
# lineages remain permanently non-trainable regardless of rules below.
provenance:
  # Custom fine-tunes or newly released permissive open-weight models on local servers.
  # License must be "Apache-2.0", "MIT", or "CC0-1.0".
  # Example:
  #   - pattern: "my-org/custom-coder*"
  #     license: "Apache-2.0"
  trainable_models: []
  restricted_models: []
`
}
