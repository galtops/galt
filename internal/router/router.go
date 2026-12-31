// Package router implements Galt's local-first orchestration pipeline:
// Cartridge discovery -> hybrid FTS5+vector recipe cache lookup -> optional
// deterministic AST/diff context pruning -> KV-cache-friendly single-turn or
// multi-turn white-box specialist execution -> deterministic verification ->
// subscription CLI escalation -> clean-room provenance & recipe promotion.
package router

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/tokenizer"
	"github.com/galtops/galt/internal/verify"
)

// Tier constants control initial routing intent.
const (
	TierLocal     = "local"
	TierMetered   = "metered"
	TierArchitect = "architect"
	TierEscalated = "escalated"

	ProviderAuto         = "auto"
	ProviderAutoNoShield = "auto_no_shield"
)

var (
	// ErrNoEligibleProvider is returned when no configured provider satisfies
	// enabled, expiration, and monthly cap constraints for the requested route.
	ErrNoEligibleProvider = errors.New("router: no eligible provider available")

	// ErrProviderIneligible is returned when an explicitly requested --provider
	// is disabled, expired, or over its monthly budget cap.
	ErrProviderIneligible = errors.New("router: requested provider is not eligible")

	// ErrEscalationDisallowed is returned when a Cartridge sets
	// runtime.escalation_allowed=false and a non-local tier/provider is requested.
	ErrEscalationDisallowed = errors.New("router: cartridge forbids frontier escalation")
)

// Config wires the dependencies required by Router.
type Config struct {
	Store                    *store.SQLite
	Registry                 *providers.Registry
	Verifier                 verify.Runner
	TokenCounter             tokenizer.Counter
	Policy                   *policy.FileConfig
	DotEnv                   map[string]string
	CartridgeDirs            []string
	ConfigDir                string
	CustomerKeyFile          string
	ExtraSigningPublicKeys   map[string]ed25519.PublicKey
	CommercialRuntimeMode    string
	CommercialReembedTimeout time.Duration
	AllowPrereleaseFloor     bool
	OnCartridgeWarning       func(string)
	ProjectName              string
	NowFunc                  func() time.Time
}

// Router coordinates Cartridge loading, hybrid cache retrieval, context pruning,
// single-turn or multi-turn agent execution, verification, escalation, and
// clean-room recipe capture.
type Router struct {
	st                       *store.SQLite
	reg                      *providers.Registry
	verifier                 verify.Runner
	tokenCounter             tokenizer.Counter
	policy                   *policy.FileConfig
	dotEnv                   map[string]string
	cartridgeDirs            []string
	configDir                string
	customerKeyFile          string
	extraSigningPubs         map[string]ed25519.PublicKey
	commercialRuntimeMode    string
	commercialReembedTimeout time.Duration
	allowPrereleaseFloor     bool
	onCartridgeWarning       func(string)
	projectName              string
	nowFunc                  func() time.Time
	sched                    *ConcurrencyScheduler

	warnMu      sync.Mutex
	emittedWarn map[string]struct{}

	ephemeralVecMu    sync.RWMutex
	ephemeralVecCache map[string][][]float32

	ctxMu    sync.Mutex
	ctxCache map[string]cachedContextEntry
}

type cachedContextEntry struct {
	info providers.ModelContextInfo
	err  error
}

// New constructs a validated Router.
func New(cfg Config) (*Router, error) {
	if cfg.Store == nil {
		return nil, errors.New("router: store is required")
	}
	if cfg.Registry == nil {
		return nil, errors.New("router: provider registry is required")
	}
	nf := cfg.NowFunc
	if nf == nil {
		nf = func() time.Time { return time.Now().UTC() }
	}
	proj := strings.TrimSpace(cfg.ProjectName)
	if proj == "" {
		proj = "default"
	}
	v := cfg.Verifier
	if v == nil {
		v = verify.NewDefaultRunner()
	}
	var envCopy map[string]string
	if len(cfg.DotEnv) > 0 {
		envCopy = make(map[string]string, len(cfg.DotEnv))
		for k, val := range cfg.DotEnv {
			envCopy[k] = val
		}
	}
	pol := cfg.Policy
	if pol == nil {
		pol = policy.Default()
	} else if len(pol.Provenance.TrainableModels) > 0 || len(pol.Provenance.RestrictedModels) > 0 {
		cfg.Store.SetLicensePolicy(pol.Provenance)
	}
	var extraPubs map[string]ed25519.PublicKey
	if len(cfg.ExtraSigningPublicKeys) > 0 {
		extraPubs = make(map[string]ed25519.PublicKey, len(cfg.ExtraSigningPublicKeys))
		for k, pub := range cfg.ExtraSigningPublicKeys {
			extraPubs[k] = ed25519.PublicKey(append([]byte(nil), pub...))
		}
	}
	return &Router{
		st:                       cfg.Store,
		reg:                      cfg.Registry,
		verifier:                 v,
		tokenCounter:             cfg.TokenCounter,
		policy:                   pol,
		dotEnv:                   envCopy,
		cartridgeDirs:            append([]string(nil), cfg.CartridgeDirs...),
		configDir:                strings.TrimSpace(cfg.ConfigDir),
		customerKeyFile:          strings.TrimSpace(cfg.CustomerKeyFile),
		extraSigningPubs:         extraPubs,
		commercialRuntimeMode:    strings.ToLower(strings.TrimSpace(cfg.CommercialRuntimeMode)),
		commercialReembedTimeout: cfg.CommercialReembedTimeout,
		allowPrereleaseFloor:     cfg.AllowPrereleaseFloor,
		onCartridgeWarning:       cfg.OnCartridgeWarning,
		projectName:              proj,
		nowFunc:                  nf,
		sched:                    newConcurrencyScheduler(),
		emittedWarn:              make(map[string]struct{}),
		ephemeralVecCache:        make(map[string][][]float32),
		ctxCache:                 make(map[string]cachedContextEntry),
	}, nil
}

func (r *Router) emitCartridgeDiagnostic(msg string) {
	if r == nil || r.onCartridgeWarning == nil || strings.TrimSpace(msg) == "" {
		return
	}
	r.warnMu.Lock()
	_, seen := r.emittedWarn[msg]
	if !seen {
		r.emittedWarn[msg] = struct{}{}
	}
	r.warnMu.Unlock()
	if !seen {
		r.onCartridgeWarning(msg)
	}
}

// CartridgeLoadOptions returns the active Cartridge LoadOptions configured on r,
// deduplicating prerelease-floor warnings across multi-turn sessions.
func (r *Router) CartridgeLoadOptions() cartridge.LoadOptions {
	if r == nil {
		return cartridge.LoadOptions{}
	}
	return cartridge.LoadOptions{
		AllowPrereleaseFloor:   r.allowPrereleaseFloor,
		ConfigDir:              r.configDir,
		CustomerKeyFile:        r.customerKeyFile,
		ExtraSigningPublicKeys: r.extraSigningPubs,
		RuntimeMode:            r.commercialRuntimeMode,
		Now:                    r.nowFunc().UTC(),
		OnWarning:              r.emitCartridgeDiagnostic,
	}
}

// DiscoverCartridgeByTag resolves capabilityTag using the Router's configured search dirs and floor policy.
func (r *Router) DiscoverCartridgeByTag(capabilityTag string) (*cartridge.Cartridge, error) {
	return cartridge.DiscoverByTagWithOptions(r.cartridgeDirs, capabilityTag, r.CartridgeLoadOptions())
}

// DiscoverAllCartridges resolves all valid Cartridges using the Router's configured search dirs and floor policy.
func (r *Router) DiscoverAllCartridges() ([]*cartridge.Cartridge, error) {
	return cartridge.DiscoverAllWithOptions(r.cartridgeDirs, r.CartridgeLoadOptions())
}

// Accessors exposed so internal/batcher shares identical configuration and policy.
func (r *Router) Store() *store.SQLite            { return r.st }
func (r *Router) Registry() *providers.Registry   { return r.reg }
func (r *Router) Verifier() verify.Runner         { return r.verifier }
func (r *Router) TokenCounter() tokenizer.Counter { return r.tokenCounter }
func (r *Router) Policy() *policy.FileConfig      { return r.policy }
func (r *Router) ProjectName() string             { return r.projectName }
func (r *Router) Now() time.Time                  { return r.nowFunc().UTC() }
func (r *Router) CartridgeDirs() []string         { return append([]string(nil), r.cartridgeDirs...) }

// CommercialMode reports whether the 3-tier commercial ToS policy is active
// via policy.yaml (`commercial_mode: true`) or `$GALT_COMMERCIAL_MODE=1`.
func (r *Router) CommercialMode() bool {
	return (r.policy != nil && r.policy.CommercialModeEnabled()) || (r.reg != nil && r.reg.CommercialMode())
}

// validateCLIDelegateInContext enforces all Tier-2 commercial CLI delegation
// guardrails (explicit opt-in, allowlist, unmodified binary, 1-human-1-seat TTY
// lock, non-CI/daemon/fan-out, and explicit operator [ESCALATE] trigger).
func (r *Router) validateCLIDelegateInContext(ctx context.Context, providerID string) error {
	if !r.CommercialMode() {
		return nil
	}
	if r.policy != nil && !r.policy.IsCLIDelegateProviderAllowed(providerID) {
		return fmt.Errorf("%w: %w (%s)", providers.ErrCommercialModeBlocksCLI, providers.ErrCLIDelegateOptInRequired, providerID)
	}
	if r.reg == nil || !r.reg.IsCLIDelegateAllowedByPolicy(providerID) {
		return fmt.Errorf("%w: %w (%s)", providers.ErrCommercialModeBlocksCLI, providers.ErrCLIDelegateOptInRequired, providerID)
	}
	del, ok := r.reg.CLIDelegate(providerID)
	if !ok {
		return fmt.Errorf("%w: %s", providers.ErrCommercialModeBlocksCLI, providerID)
	}
	return del.ValidateCommercialCall(ctx)
}

// EligibleProviders returns all currently eligible providers from SQLite:
//   - When CommercialMode is active, admits Tier-2 CLI delegate records ONLY when
//     allow_user_cli_delegate is opted in AND ctx satisfies the 1-human-1-seat
//     interactive TTY `[ESCALATE]` seat lock.
//   - For `byok: true` metered_api providers, requires a user-supplied API key
//     (in ctx BYOK keys, OS env, or .env) and treats monthly_cap_usd == 0 as
//     uncapped user-billed BYOK (while still enforcing monthly_cap_usd > 0 when
//     the user configures an optional personal spend safety limit).
//   - For non-BYOK metered_api providers, enforces monthly_cap_usd > 0 && spent < cap.
func (r *Router) EligibleProviders(ctx context.Context) ([]store.ProviderRecord, error) {
	now := r.nowFunc().UTC()
	all, err := r.st.ListProviders(ctx)
	if err != nil {
		return nil, err
	}
	commercial := r.CommercialMode()
	out := make([]store.ProviderRecord, 0, len(all))
	for _, p := range all {
		if !p.Enabled {
			continue
		}
		if p.ExpiresAt != nil && !p.ExpiresAt.UTC().After(now) {
			continue
		}
		if commercial && provenance.IsCLIDelegateKind(p.Kind) {
			if r.validateCLIDelegateInContext(ctx, p.ID) != nil {
				continue
			}
		}
		if p.Kind == provenance.KindMeteredAPI {
			spec, hasSpec := r.reg.Spec(p.ID)
			spent := p.EffectiveSpendUSD(now)
			if hasSpec && spec.BYOK {
				if !r.reg.HasCredential(ctx, p.ID) {
					continue
				}
				if p.MonthlyCapUSD > 0 && spent >= p.MonthlyCapUSD {
					continue
				}
			} else {
				if p.MonthlyCapUSD <= 0 || spent >= p.MonthlyCapUSD {
					continue
				}
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := providerKindSortRank(out[i].Kind), providerKindSortRank(out[j].Kind)
		if ri != rj {
			return ri < rj
		}
		if out[i].ColdStartToks != out[j].ColdStartToks {
			return out[i].ColdStartToks < out[j].ColdStartToks
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func providerKindSortRank(k provenance.ProviderKind) int {
	switch k {
	case provenance.KindLocal:
		return 0
	case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
		return 1
	default:
		return 2
	}
}

// IsArchitectFrontierProvider reports whether p serves the highest-reasoning
// frontier/architect tier (a subscription_cli in personal mode, an opted-in
// Tier-2 user_cli_delegate on an approved [ESCALATE] handoff, or a commercial
// metered_api configured with `role: architect`).
func (r *Router) IsArchitectFrontierProvider(p store.ProviderRecord) bool {
	if provenance.IsCLIDelegateKind(p.Kind) {
		if !r.CommercialMode() {
			return true
		}
		if r.policy != nil && !r.policy.IsCLIDelegateProviderAllowed(p.ID) {
			return false
		}
		return r.reg != nil && r.reg.IsCLIDelegateAllowedByPolicy(p.ID)
	}
	if p.Kind == provenance.KindMeteredAPI {
		if spec, ok := r.reg.Spec(p.ID); ok {
			return spec.EffectiveRole() == providers.RoleArchitect
		}
	}
	return false
}

// HasEligibleArchitectFrontier reports whether at least one frontier architect
// provider (commercial API with role=architect or eligible CLI delegate) is eligible.
func (r *Router) HasEligibleArchitectFrontier(ctx context.Context) bool {
	elig, err := r.EligibleProviders(ctx)
	if err != nil {
		return false
	}
	for _, p := range elig {
		if r.IsArchitectFrontierProvider(p) {
			return true
		}
	}
	return false
}

// HasEligibleMeteredShield reports whether at least one metered_api provider
// is currently eligible in ctx.
func (r *Router) HasEligibleMeteredShield(ctx context.Context) bool {
	elig, err := r.EligibleProviders(ctx)
	if err != nil {
		return false
	}
	for _, p := range elig {
		if p.Kind == provenance.KindMeteredAPI {
			return true
		}
	}
	return false
}

// DiagnoseBlockedCLIDelegates returns the specific commercial guardrail error
// (ErrCLIDelegateOptInRequired, ErrCLIDelegateSeatLock, or ErrCLIDelegateRequiresEscalate)
// when commercial_mode is active and at least one enabled CLI delegate was
// filtered out in ctx.
func (r *Router) DiagnoseBlockedCLIDelegates(ctx context.Context) error {
	if !r.CommercialMode() || r.reg == nil {
		return nil
	}
	for _, spec := range r.reg.Specs() {
		if !spec.Enabled || !provenance.IsCLIDelegateKind(spec.Kind) {
			continue
		}
		if err := r.validateCLIDelegateInContext(ctx, spec.ID); err != nil {
			return err
		}
	}
	return nil
}

// RunRequest describes an incoming task for Plan or RouteAndRun.
type RunRequest struct {
	CapabilityTag               string
	Prompt                      string
	ProviderID                  string // "" or "auto" uses tier-based selection; otherwise explicit provider ID
	Model                       string // Optional model override for TurnCompleter backends
	Tier                        string // "local" (default) or "architect"
	WorkDir                     string
	TargetFiles                 []string // Optional focus files prioritized during context pruning
	ReadOnlyTools               bool     // Enforces read-only workspace access (e.g. explore subagents)
	AllowedWriteFiles           []string // Optional file-disjoint write allowlist for parallel workers/subagents
	ShadowOverlay               *agent.ShadowOverlay
	SubagentDepth               int
	PruneBudgetTokens           int // When > 0 and WorkDir != "", injects deterministic pruned repo context
	UseAgentLoop                bool
	MaxAgentTurns               int
	CompactionBudgetTokens      int
	PriorHistory                []providers.Message
	OnToolCall                  func(turn int, toolName string, targetPath string)
	OnEscalation                func(fromProvider string, toProvider string, tier string, reason string)
	OnPrune                     func(res pruner.Result)
	OnOutboundBrief             func(info OutboundBriefInfo)
	Images                      []agent.ImageAttachment
	RequireMCP                  bool // Fail closed if Cartridge tools.mcp_config cannot connect
	DisableMCP                  bool // Skip loading Cartridge tools.mcp_config even when present
	BypassMeteredShield         bool // Per-session toggle: skips KindMeteredAPI (OpenRouter) so escalation routes Local $0 -> Frontier CLI
	DisableAutoEscalation       bool // Used by internal/batcher to coalesce failed local units per DAG level
	CaptureRecipe               bool // Promotes verified execution output into hybrid recipe cache under ADR-001
	RecipeTitle                 string
	RecipeQuery                 string // Optional canonical task prompt for recipe cache lookup/capture when Prompt carries synthetic revision/escalation wrappers
	ParentExecutionID           string // Optional parent execution ID (e.g. Architect plan) for lineage propagation
	ForceProprietaryTaint       bool   // Marks execution proprietary_lineage=true (e.g. after partial proprietary chat edits)
	ForceCommercialTaint        bool   // Marks execution GaltOps-Commercial (trainable=false, sticky across chat turns until /clear)
	CommercialCartridgeRef      string // Optional sticky commercial Cartridge `name@version` provenance audit ref
	CommercialBundleSerial      string // Optional sticky `.cartridge.enc` `bundle_serial` provenance audit ref
	AllowLazyCommercialReembed  bool   // True in long-lived sessions (`chat`, `mcp`, `batch`); false on single-shot `run` (instant BM25F)
	RunVerification             bool   // When true, runs Cartridge verification.commands inside WorkDir (requires non-empty WorkDir)
	SandboxOverride             string // Optional verification sandbox override: "", "none", "docker", or "podman"
	ShellMode                   string // Optional Two-Tier Hybrid shell mode: "" / "off" (default), "sandbox", or "prompt"
	ShellApprover               agent.ShellApprover
	ShellAllowStore             *agent.ShellAllowStore
	HumanEscalator              agent.HumanEscalatorFunc // Optional opt-in Human-in-the-Loop (Tier 4) decision/checkpoint callback
	ExposeAskHumanTool          bool                     // Exposes `ask_human` inside RunLoop ONLY when true (0 schema tokens when false)
	MaxHumanPrompts             int                      // Max `ask_human` prompts per run when ExposeAskHumanTool is true
	GateBeforeFrontier          bool                     // Prompts/checkpoints before jumping from $0 local -> metered/frontier tiers
	EscalateToHumanOnExhaustion bool                     // Prompts/checkpoints when all permitted LLM tiers fail (e.g. air-gapped local)
	EscalationsDir              string                   // Directory for saved escalation checkpoints (~/.config/galt/escalations)
	CheckpointTTLSeconds        int                      // Optional TTL in seconds for saved escalation checkpoints (0 = default 24h)
	ExecutionModeLabel          string                   // "apply" or "shadow" persisted into checkpoints for `galt resume`
	ReviewModeLabel             string                   // Persisted into checkpoints for `galt resume`
	SkipQueryEmbedding          bool                     // Skips /v1/embeddings lookup and uses FTS5-only cache retrieval
	BYOKKeys                    map[string]string        // Optional per-request in-memory Bring-Your-Own-Key credentials (never persisted)
	DryRun                      bool                     // Computes Plan (read-only cache retrieval + routing decision) with zero LLM/CLI or SQLite write side effects
	VerifyTimeout               time.Duration
	DelegationTimeout           time.Duration
}

// OutboundBriefInfo summarizes a pre-scrubbed payload about to leave the local
// workstation for an external cloud/CLI provider (`--show-outbound-brief`).
type OutboundBriefInfo struct {
	ProviderID       string
	ProviderKind     provenance.ProviderKind
	Model            string
	PayloadBytes     int
	PrunedSlices     int
	PatternsScrubbed int
	PreviewText      string
}

// RoutePlan captures the side-effect-free routing decision and retrieved cache hits.
type RoutePlan struct {
	Cartridge             *cartridge.Cartridge
	SelectedProvider      store.ProviderRecord
	SelectedModel         string
	MeteredShieldProvider *store.ProviderRecord
	EscalationProvider    *store.ProviderRecord
	EscalationProviders   []store.ProviderRecord
	RoutingReason         string
	CacheHits             []store.ScoredRecipe
	PreviewProvenance     provenance.Decision
}

// AttemptSummary captures one execution attempt (initial local turn/loop or escalated CLI run).
type AttemptSummary struct {
	ProviderID            string
	Model                 string
	Tier                  string
	OutputText            string
	Usage                 providers.TokenUsage
	LatencyMS             int64
	AgentTurns            int
	SubagentsLaunched     int
	ModifiedFiles         []string
	PrunedTokens          int
	PrunedBudgetTokens    int
	PrunedSlices          int
	PrunedFilesScanned    int
	PatternsScrubbed      int
	SensitiveReadsBlocked int
	CapturedRecipeID      string
	CapturedRecipeSlug    string
	Verification          verify.Result
	Execution             store.ExecutionRecord
}

// RunResult returns the routing plan and all executed attempts (empty when DryRun=true).
type RunResult struct {
	Plan      RoutePlan
	DryRun    bool
	Escalated bool
	Final     AttemptSummary
	Attempts  []AttemptSummary
}

// LocalCallCount returns the number of local-inference attempts (plus any local
// subagents launched) across this run.
func (res RunResult) LocalCallCount() int {
	total := 0
	for _, a := range res.Attempts {
		if a.Execution.TOSClass == provenance.TOSOpenPermissive || a.Tier == TierLocal {
			total += 1 + a.SubagentsLaunched
		}
	}
	return total
}

// FrontierEscalationCount returns the number of metered/architect frontier
// escalation attempts executed across this run.
func (res RunResult) FrontierEscalationCount() int {
	total := 0
	for i, a := range res.Attempts {
		if a.Tier == TierEscalated || a.Tier == TierMetered || (i > 0 && a.Tier == TierArchitect) {
			total++
		} else if i == 0 && a.Tier == TierArchitect && res.Escalated {
			total++
		}
	}
	return total
}

// TotalPatternsScrubbed sums all credential/token patterns deterministically
// scrubbed across pre-flight context pruning and mid-loop tool reads.
func (res RunResult) TotalPatternsScrubbed() int {
	total := 0
	for _, a := range res.Attempts {
		total += a.PatternsScrubbed
	}
	return total
}

// TotalSensitiveReadsBlocked sums all blocked direct read attempts on sensitive
// credential files (.env, private keys, kubeconfig, etc.) across all attempts.
func (res RunResult) TotalSensitiveReadsBlocked() int {
	total := 0
	for _, a := range res.Attempts {
		total += a.SensitiveReadsBlocked
	}
	return total
}

// WarmupRequest configures a side-effect-free pre-flight local model & KV-cache
// prefix load before an interactive REPL begins accepting input.
type WarmupRequest struct {
	CapabilityTag       string
	ProviderID          string
	Tier                string
	Model               string
	WorkDir             string
	ShellMode           string
	BypassMeteredShield bool
}

// WarmupResult reports the outcome of a pre-flight local model warmup.
type WarmupResult struct {
	WarmupRun    bool
	ProviderID   string
	Model        string
	LatencyMS    int64
	PromptTokens int
	CachedTokens int
}

// PreviewLocalTarget resolves whether the given route targets a KindLocal
// TurnCompleter and returns (providerID, modelName, true) without network or DB writes.
func (r *Router) PreviewLocalTarget(
	ctx context.Context,
	tag string,
	providerID string,
	tier string,
	modelOverride string,
	bypassMeteredShield bool,
) (string, string, bool, error) {
	cart, err := r.DiscoverCartridgeByTag(strings.TrimSpace(tag))
	if err != nil {
		return "", "", false, err
	}
	eligible, err := r.EligibleProviders(ctx)
	if err != nil {
		return "", "", false, err
	}
	bypassShield := bypassMeteredShield || isAutoNoShieldAlias(providerID) || isAutoNoShieldAlias(tier)
	selected, _, _, _, err := r.selectProvider(ctx, cart, eligible, providerID, tier, bypassShield)
	if err != nil {
		return "", "", false, err
	}
	if selected.Kind != provenance.KindLocal {
		return selected.ID, "", false, nil
	}
	return selected.ID, r.ResolveModel(cart, selected, modelOverride), true, nil
}

// WarmupLocal pre-loads the target local model into GPU VRAM (acquiring any
// dual-GPU auto-lease and activating any Cartridge GGUF LoRA slot) while
// pre-evaluating the Cartridge's exact system prompt + canonical tool schemas
// into the GPU KV cache using a 1-token completion with zero SQLite writes.
// Non-local routes return WarmupRun=false immediately so metered/CLI quotas are untouched.
func (r *Router) WarmupLocal(ctx context.Context, req WarmupRequest) (WarmupResult, error) {
	cart, err := r.DiscoverCartridgeByTag(strings.TrimSpace(req.CapabilityTag))
	if err != nil {
		return WarmupResult{}, fmt.Errorf("discover cartridge for tag %q: %w", req.CapabilityTag, err)
	}
	if _, _, err := cart.AdapterGGUFPath(); err != nil {
		return WarmupResult{}, err
	}
	eligible, err := r.EligibleProviders(ctx)
	if err != nil {
		return WarmupResult{}, fmt.Errorf("query eligible providers: %w", err)
	}
	bypassShield := req.BypassMeteredShield || isAutoNoShieldAlias(req.ProviderID) || isAutoNoShieldAlias(req.Tier)
	selected, _, _, _, err := r.selectProvider(ctx, cart, eligible, req.ProviderID, req.Tier, bypassShield)
	if err != nil {
		return WarmupResult{}, err
	}
	if selected.Kind != provenance.KindLocal {
		return WarmupResult{WarmupRun: false, ProviderID: selected.ID}, nil
	}

	resolvedModel := r.ResolveModel(cart, selected, req.Model)
	if err := SyncCartridgeLoRA(ctx, r.reg, selected.ID, selected.Kind, cart, true); err != nil {
		return WarmupResult{}, err
	}
	comp, ok := r.reg.Completer(selected.ID)
	if !ok {
		return WarmupResult{}, fmt.Errorf("router: provider %q has no registered TurnCompleter", selected.ID)
	}

	mcpTools, closeFn, _ := r.connectCartridgeMCP(ctx, cart, req.WorkDir, false, false)
	if closeFn != nil {
		defer closeFn()
	}
	hasWorkDir := strings.TrimSpace(req.WorkDir) != ""
	hasVerify := hasWorkDir && len(cart.Manifest.Verification.Commands) > 0
	_, _, hasImgGen := r.reg.DefaultImageGenerator(ctx)
	tools, err := agent.CanonicalToolsWithOptions(agent.CanonicalToolsOptions{
		WorkDir:           req.WorkDir,
		ReadOnly:          false,
		ExternalTools:     mcpTools,
		IncludeVerify:     hasVerify,
		EnableVisualTools: hasWorkDir,
		HasImageGenerator: hasImgGen,
		EnableSubagents:   hasWorkDir,
		ShellMode:         req.ShellMode,
	})
	if err != nil {
		return WarmupResult{}, err
	}

	var msgs []providers.Message
	if sys := strings.TrimSpace(cart.SystemPrompt); sys != "" {
		msgs = append(msgs, providers.Message{Role: "system", Content: sys})
	}
	msgs = append(msgs, providers.Message{Role: "user", Content: "Ready?"})

	zeroTemp := 0.0
	resp, err := comp.CompleteTurn(ctx, providers.TurnRequest{
		Model:       resolvedModel,
		Messages:    msgs,
		Tools:       tools,
		Temperature: &zeroTemp,
		MaxTokens:   1,
		RawPrefix:   true,
	})
	if err != nil {
		return WarmupResult{}, err
	}
	finalModel := strings.TrimSpace(resp.Model)
	if finalModel == "" {
		finalModel = resolvedModel
	}
	return WarmupResult{
		WarmupRun:    true,
		ProviderID:   selected.ID,
		Model:        finalModel,
		LatencyMS:    resp.LatencyMS,
		PromptTokens: resp.Usage.PromptTokens,
		CachedTokens: resp.Usage.CachedTokens,
	}, nil
}

// Plan computes the Cartridge selection, hybrid cache lookup, provider choice,
// and projected clean-room provenance with zero database write side effects.
func (r *Router) Plan(ctx context.Context, req RunRequest) (RoutePlan, error) {
	if len(req.BYOKKeys) > 0 {
		ctx = providers.WithBYOKKeys(ctx, req.BYOKKeys)
	}
	tag := strings.TrimSpace(req.CapabilityTag)
	if tag == "" {
		return RoutePlan{}, errors.New("router: capability_tag is required")
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		return RoutePlan{}, errors.New("router: task prompt is required")
	}
	if req.RunVerification && strings.TrimSpace(req.WorkDir) == "" {
		return RoutePlan{}, errors.New("router: explicit work_dir is required when verification is enabled")
	}
	if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
		switch sb {
		case verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
		default:
			return RoutePlan{}, fmt.Errorf("%w: %q (expected none, docker, or podman)", verify.ErrSandboxUnsupported, req.SandboxOverride)
		}
	}
	if _, err := agent.NormalizeShellMode(req.ShellMode); err != nil {
		return RoutePlan{}, err
	}

	cart, err := r.DiscoverCartridgeByTag(tag)
	if err != nil {
		return RoutePlan{}, fmt.Errorf("discover cartridge for tag %q: %w", tag, err)
	}

	if _, _, err := cart.AdapterGGUFPath(); err != nil {
		return RoutePlan{}, err
	}

	hits, err := r.RetrieveRecipeHintsWithMode(ctx, cart, req.effectiveRecipePrompt(), req.SkipQueryEmbedding, req.AllowLazyCommercialReembed)
	if err != nil {
		return RoutePlan{}, err
	}

	eligible, err := r.EligibleProviders(ctx)
	if err != nil {
		return RoutePlan{}, fmt.Errorf("query eligible providers: %w", err)
	}

	bypassShield := req.BypassMeteredShield || isAutoNoShieldAlias(req.ProviderID) || isAutoNoShieldAlias(req.Tier)
	selected, shieldCandidate, escCandidate, allCLICandidates, reason, err := r.selectProviderWithFallbacks(ctx, cart, eligible, req.ProviderID, req.Tier, bypassShield)
	if err != nil {
		return RoutePlan{}, err
	}

	selectedModel := r.ResolveModel(cart, selected, req.Model)

	taintedByHits := false
	commercialByHits := false
	for _, h := range hits {
		if h.Recipe.ProprietaryLineage || h.Recipe.TOSClass == provenance.TOSProprietary {
			taintedByHits = true
		}
		if h.Recipe.SourceLicense == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(h.Recipe.CommercialCartridgeRef) != "" {
			commercialByHits = true
		}
	}
	taintedByParent := false
	commercialByParent := false
	if strings.TrimSpace(req.ParentExecutionID) != "" {
		var pErr error
		taintedByParent, pErr = r.st.IsExecutionTainted(ctx, req.ParentExecutionID)
		if pErr != nil {
			return RoutePlan{}, fmt.Errorf("check parent_execution_id lineage: %w", pErr)
		}
		commercialByParent, _, _, pErr = r.st.IsExecutionCommercialTainted(ctx, req.ParentExecutionID)
		if pErr != nil {
			return RoutePlan{}, fmt.Errorf("check parent_execution_id commercial lineage: %w", pErr)
		}
	}

	projectedVerify := provenance.VerifyNotRun
	if req.RunVerification && hasRequiredVerifyCmds(cart.Manifest.Verification) {
		projectedVerify = provenance.VerifyPassed
	}
	previewDec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        selected.TOSClass,
		ModelName:          selectedModel,
		DeclaredLicense:    cart.Manifest.Provenance.SourceLicense,
		VerifyStatus:       projectedVerify,
		RequestedTrainable: cart.Manifest.Provenance.Trainable,
		ProprietaryTainted: taintedByHits || taintedByParent || req.ForceProprietaryTaint,
		CommercialTainted:  cart.IsCommercial() || commercialByHits || commercialByParent || req.ForceCommercialTaint || strings.TrimSpace(req.CommercialCartridgeRef) != "",
		LicensePolicy:      r.st.LicensePolicy(),
	})
	if err != nil {
		return RoutePlan{}, fmt.Errorf("preview provenance: %w", err)
	}

	return RoutePlan{
		Cartridge:             cart,
		SelectedProvider:      selected,
		SelectedModel:         selectedModel,
		MeteredShieldProvider: shieldCandidate,
		EscalationProvider:    escCandidate,
		EscalationProviders:   allCLICandidates,
		RoutingReason:         reason,
		CacheHits:             hits,
		PreviewProvenance:     previewDec,
	}, nil
}

// RouteAndRun plans and (unless req.DryRun is true) executes the task, running
// deterministic verification when requested and escalating to an eligible
// subscription CLI if local execution or verification fails.
func (r *Router) RouteAndRun(ctx context.Context, req RunRequest) (RunResult, error) {
	if len(req.BYOKKeys) > 0 {
		ctx = providers.WithBYOKKeys(ctx, req.BYOKKeys)
	}
	plan, err := r.Plan(ctx, req)
	if err != nil {
		return RunResult{}, err
	}
	if req.DryRun {
		return RunResult{
			Plan:   plan,
			DryRun: true,
		}, nil
	}

	tier := normalizeTier(req.Tier)
	hints, hintIDs := ToProviderHints(plan.CacheHits)
	baseParentID := strings.TrimSpace(req.ParentExecutionID)

	initialAttempt, execErr := r.executeAttempt(
		ctx,
		plan.Cartridge,
		plan.SelectedProvider,
		plan.SelectedModel,
		tier,
		req,
		hints,
		hintIDs,
		baseParentID,
		"",
	)

	autoRoute := isAutoProvider(req.ProviderID) && (tier == TierLocal || tier == TierArchitect) && !req.DisableAutoEscalation
	hasNextEscalation := plan.MeteredShieldProvider != nil || len(plan.EscalationProviders) > 1 ||
		(plan.EscalationProvider != nil && plan.EscalationProvider.ID != plan.SelectedProvider.ID)
	canEscalate := autoRoute &&
		(plan.SelectedProvider.Kind == provenance.KindLocal ||
			provenance.IsCLIDelegateKind(plan.SelectedProvider.Kind) ||
			plan.SelectedProvider.Kind == provenance.KindMeteredAPI) &&
		plan.Cartridge.EscalationAllowed() &&
		hasNextEscalation

	if execErr != nil {
		if IsTerminalHumanOutcome(execErr) {
			var partialAttempts []AttemptSummary
			if initialAttempt.Execution.ID != "" {
				partialAttempts = []AttemptSummary{initialAttempt}
			}
			return RunResult{Plan: plan, Attempts: partialAttempts}, execErr
		}
		if errors.Is(execErr, agent.ErrHumanEscalateToFrontier) {
			sc, _ := providers.SeatContextFrom(ctx)
			sc.ExplicitOperatorEscalate = true
			ctx = providers.WithSeatContext(ctx, sc)
			// Re-plan if commercial Tier-2 CLI delegates were previously filtered out before explicit operator [ESCALATE].
			if refreshedPlan, pErr := r.Plan(ctx, req); pErr == nil {
				plan = refreshedPlan
				hasNextEscalation = plan.MeteredShieldProvider != nil || len(plan.EscalationProviders) > 1 ||
					(plan.EscalationProvider != nil && plan.EscalationProvider.ID != plan.SelectedProvider.ID)
				canEscalate = plan.Cartridge.EscalationAllowed() && hasNextEscalation
			}
		}
		if !canEscalate || ctx.Err() != nil || errors.Is(execErr, context.Canceled) || errors.Is(execErr, verify.ErrSandboxUnsupported) {
			var partialAttempts []AttemptSummary
			if initialAttempt.Execution.ID != "" {
				partialAttempts = []AttemptSummary{initialAttempt}
			}
			if ctx.Err() == nil && req.EscalateToHumanOnExhaustion && req.HumanEscalator != nil &&
				!errors.Is(execErr, context.Canceled) && !errors.Is(execErr, verify.ErrSandboxUnsupported) {
				return r.handleHumanTierExhaustion(
					ctx, plan, req, hints, hintIDs, partialAttempts,
					initialAttempt.Execution.ID, trimRouterExcerpt(execErr.Error(), 500), execErr,
				)
			}
			return RunResult{Plan: plan, Final: initialAttempt, Attempts: partialAttempts}, execErr
		}
		// Reuse any failed execution row already persisted by executeAttempt (e.g.
		// proprietary metered turns), or record the failed initial attempt with
		// VerifyNotRun so transport/auth failures do not inflate recipe fail_count.
		failedAttempt := initialAttempt
		if failedAttempt.Execution.ID == "" {
			commRef, commSerial := resolveEffectiveCommercialProvenance(plan.Cartridge, req)
			effLic := plan.Cartridge.Manifest.Provenance.SourceLicense
			if req.ForceCommercialTaint || commRef != "" {
				effLic = provenance.LicenseGaltOpsCommercial
			}
			recCtx, cancelRec := detachedRecordCtx(ctx)
			failedExec, recErr := r.st.RecordExecution(recCtx, store.ExecutionRecord{
				ParentExecutionID:      baseParentID,
				ProprietaryLineage:     req.ForceProprietaryTaint || plan.SelectedProvider.TOSClass == provenance.TOSProprietary,
				ProjectName:            r.projectName,
				TaskTier:               tier,
				CapabilityTag:          plan.Cartridge.CapabilityTag(),
				ProviderID:             plan.SelectedProvider.ID,
				ModelName:              plan.SelectedModel,
				RecipeIDs:              hintIDs,
				VerifyStatus:           provenance.VerifyNotRun,
				SourceLicense:          effLic,
				Trainable:              false,
				CommercialCartridgeRef: commRef,
				CommercialBundleSerial: commSerial,
				PromptText:             req.Prompt,
				FailureExcerpt:         trimRouterExcerpt(execErr.Error(), 500),
				CreatedAt:              r.nowFunc().UTC(),
			})
			cancelRec()
			if recErr != nil {
				return RunResult{Plan: plan}, fmt.Errorf("record failed %s execution before escalation: %w (cause: %v)", tier, recErr, execErr)
			}
			failedAttempt = AttemptSummary{
				ProviderID: plan.SelectedProvider.ID,
				Model:      plan.SelectedModel,
				Tier:       tier,
				Verification: verify.Result{
					Status:         provenance.VerifyNotRun,
					FailureExcerpt: failedExec.FailureExcerpt,
				},
				Execution: failedExec,
			}
		}

		priorDiag := fmt.Sprintf("%s provider %s failed: %v", tier, plan.SelectedProvider.ID, execErr)
		attemptsSoFar := []AttemptSummary{failedAttempt}
		if req.GateBeforeFrontier && req.HumanEscalator != nil &&
			plan.SelectedProvider.Kind == provenance.KindLocal && !errors.Is(execErr, agent.ErrHumanEscalateToFrontier) {
			retryRes, retryHandled, gCtx, gErr := r.handleBeforeFrontierGate(
				ctx, plan, req, tier, hints, hintIDs, attemptsSoFar, failedAttempt.Execution.ID, priorDiag,
			)
			if gErr != nil {
				return RunResult{Plan: plan, Attempts: attemptsSoFar}, gErr
			}
			if retryHandled {
				return retryRes, nil
			}
			ctx = gCtx
			if len(retryRes.Attempts) > len(attemptsSoFar) {
				attemptsSoFar = retryRes.Attempts
				lastAtt := attemptsSoFar[len(attemptsSoFar)-1]
				if lastAtt.Verification.FailureExcerpt != "" {
					priorDiag = lastAtt.Verification.FailureExcerpt
				}
			}
		}

		return r.runEscalationChain(
			ctx,
			plan,
			req,
			hints,
			hintIDs,
			attemptsSoFar,
			attemptsSoFar[len(attemptsSoFar)-1].Execution.ID,
			priorDiag,
			execErr,
		)
	}

	attempts := []AttemptSummary{initialAttempt}

	// Escalate when local verification ran and failed (trying metered MoE quota shield
	// first when eligible, then falling back to flat-rate frontier subscription CLI).
	if req.RunVerification && initialAttempt.Verification.Status == provenance.VerifyFailed {
		if canEscalate {
			priorDiag := initialAttempt.Verification.FailureExcerpt
			if req.GateBeforeFrontier && req.HumanEscalator != nil && plan.SelectedProvider.Kind == provenance.KindLocal {
				retryRes, retryHandled, gCtx, gErr := r.handleBeforeFrontierGate(
					ctx, plan, req, tier, hints, hintIDs, attempts, initialAttempt.Execution.ID, priorDiag,
				)
				if gErr != nil {
					return RunResult{Plan: plan, Final: initialAttempt, Attempts: attempts}, gErr
				}
				if retryHandled {
					return retryRes, nil
				}
				ctx = gCtx
				if len(retryRes.Attempts) > len(attempts) {
					attempts = retryRes.Attempts
					lastAtt := attempts[len(attempts)-1]
					if lastAtt.Verification.FailureExcerpt != "" {
						priorDiag = lastAtt.Verification.FailureExcerpt
					}
				}
			}
			return r.runEscalationChain(
				ctx,
				plan,
				req,
				hints,
				hintIDs,
				attempts,
				attempts[len(attempts)-1].Execution.ID,
				priorDiag,
				nil,
			)
		}
		if req.EscalateToHumanOnExhaustion && req.HumanEscalator != nil {
			return r.handleHumanTierExhaustion(
				ctx, plan, req, hints, hintIDs, attempts,
				initialAttempt.Execution.ID, initialAttempt.Verification.FailureExcerpt, nil,
			)
		}
	}

	return RunResult{
		Plan:     plan,
		Final:    initialAttempt,
		Attempts: attempts,
	}, nil
}

type escalationStage struct {
	prov store.ProviderRecord
	tier string
}

func (r *Router) runEscalationChain(
	ctx context.Context,
	plan RoutePlan,
	req RunRequest,
	hints []providers.RecipeHint,
	hintIDs []string,
	attempts []AttemptSummary,
	parentExecID string,
	priorFailure string,
	initialCause error,
) (RunResult, error) {
	var stages []escalationStage
	if plan.MeteredShieldProvider != nil && plan.MeteredShieldProvider.ID != plan.SelectedProvider.ID {
		stages = append(stages, escalationStage{prov: *plan.MeteredShieldProvider, tier: TierMetered})
	}
	if len(plan.EscalationProviders) > 0 {
		for _, cliProv := range plan.EscalationProviders {
			if cliProv.ID != plan.SelectedProvider.ID {
				stages = append(stages, escalationStage{prov: cliProv, tier: TierEscalated})
			}
		}
	} else if plan.EscalationProvider != nil && plan.EscalationProvider.ID != plan.SelectedProvider.ID {
		stages = append(stages, escalationStage{prov: *plan.EscalationProvider, tier: TierEscalated})
	}

	curParentID := parentExecID
	curFailure := priorFailure
	var lastErr error

	for idx, stg := range stages {
		hasNext := idx+1 < len(stages)
		stgModel := r.ResolveModel(plan.Cartridge, stg.prov, "")
		if req.OnEscalation != nil {
			fromProv := plan.SelectedProvider.ID
			if len(attempts) > 0 && attempts[len(attempts)-1].ProviderID != "" {
				fromProv = attempts[len(attempts)-1].ProviderID
			}
			req.OnEscalation(fromProv, stg.prov.ID, stg.tier, trimRouterExcerpt(curFailure, 180))
		}
		stgAttempt, stgErr := r.executeAttempt(
			ctx,
			plan.Cartridge,
			stg.prov,
			stgModel,
			stg.tier,
			req,
			hints,
			hintIDs,
			curParentID,
			curFailure,
		)
		if stgErr != nil {
			if stgAttempt.Execution.ID != "" {
				attempts = append(attempts, stgAttempt)
				curParentID = stgAttempt.Execution.ID
			}
			lastErr = stgErr
			if !hasNext || errors.Is(stgErr, context.Canceled) || errors.Is(stgErr, verify.ErrSandboxUnsupported) || IsTerminalHumanOutcome(stgErr) {
				if IsTerminalHumanOutcome(stgErr) {
					return RunResult{Plan: plan, Attempts: attempts}, stgErr
				}
				var combinedErr error
				if initialCause != nil {
					combinedErr = fmt.Errorf("local error (%v) followed by escalation error: %w", initialCause, stgErr)
				} else {
					combinedErr = fmt.Errorf("escalation after local verification failure failed: %w", stgErr)
				}
				if req.EscalateToHumanOnExhaustion && req.HumanEscalator != nil &&
					!errors.Is(stgErr, context.Canceled) && !errors.Is(stgErr, verify.ErrSandboxUnsupported) {
					return r.handleHumanTierExhaustion(
						ctx, plan, req, hints, hintIDs, attempts,
						curParentID, trimRouterExcerpt(combinedErr.Error(), 500), combinedErr,
					)
				}
				if initialCause != nil {
					return RunResult{Plan: plan, Attempts: attempts}, combinedErr
				}
				finalAttempt := attempts[len(attempts)-1]
				return RunResult{Plan: plan, Final: finalAttempt, Attempts: attempts}, combinedErr
			}
			curFailure = fmt.Sprintf("%s; %s provider %s error: %v", curFailure, stg.tier, stg.prov.ID, stgErr)
			continue
		}

		attempts = append(attempts, stgAttempt)
		if req.RunVerification && stgAttempt.Verification.Status == provenance.VerifyFailed {
			if hasNext {
				curParentID = stgAttempt.Execution.ID
				curFailure = stgAttempt.Verification.FailureExcerpt
				continue
			}
			if req.EscalateToHumanOnExhaustion && req.HumanEscalator != nil {
				return r.handleHumanTierExhaustion(
					ctx, plan, req, hints, hintIDs, attempts,
					stgAttempt.Execution.ID, stgAttempt.Verification.FailureExcerpt, nil,
				)
			}
		}
		return RunResult{
			Plan:      plan,
			Escalated: true,
			Final:     stgAttempt,
			Attempts:  attempts,
		}, nil
	}

	if lastErr == nil {
		lastErr = ErrNoEligibleProvider
	}
	return RunResult{Plan: plan, Attempts: attempts}, lastErr
}

func (r *Router) executeAttempt(
	ctx context.Context,
	cart *cartridge.Cartridge,
	prov store.ProviderRecord,
	model string,
	tier string,
	req RunRequest,
	hints []providers.RecipeHint,
	hintIDs []string,
	parentExecID string,
	priorFailure string,
) (AttemptSummary, error) {
	var outText string
	var resolvedModel string
	var respRequestedModel string
	var respServedVersion string
	var respOriginClass provenance.OriginClass
	var respPrivacyTier provenance.BillingPrivacyTier
	var respORTrainingVerified bool
	var usage providers.TokenUsage
	var latencyMS int64
	var agentTurns int
	var subagentsLaunched int
	var modifiedFiles []string
	var prunedTokens int
	var prunedBudget int
	var prunedSlices int
	var prunedFiles int
	var patternsScrubbed int
	var sensitiveReadsBlocked int
	var hostShellRuns int
	var calibratedPromptBytes int
	var calibratedPromptTokens int
	var midLoopVerifyPassed bool
	var lastMidVerifyRes verify.Result

	taskPrompt := strings.TrimSpace(req.Prompt)
	if strings.TrimSpace(priorFailure) != "" {
		cleanFailure, nRed := pruner.SanitizeContextText(strings.TrimSpace(priorFailure))
		patternsScrubbed += nRed
		taskPrompt = fmt.Sprintf(
			"%s\n\n### Prior Local Attempt Failure Context\n%s",
			taskPrompt, cleanFailure,
		)
	}

	var prunedBlock string
	if req.PruneBudgetTokens > 0 && strings.TrimSpace(req.WorkDir) != "" {
		est := r.EstimatorFor(prov.ID, model)
		prunedRes, pErr := pruner.Prune(ctx, pruner.Request{
			WorkDir:      req.WorkDir,
			Query:        req.effectiveRecipePrompt(),
			TargetFiles:  req.TargetFiles,
			BudgetTokens: req.PruneBudgetTokens,
			Estimator:    est,
		})
		if pErr != nil {
			return AttemptSummary{}, fmt.Errorf("prune workspace context: %w", pErr)
		}
		prunedBlock = strings.TrimSpace(prunedRes.Rendered)
		prunedTokens = prunedRes.UsedTokens
		prunedBudget = prunedRes.BudgetTokens
		prunedSlices = len(prunedRes.Slices)
		prunedFiles = prunedRes.FilesScanned
		patternsScrubbed += prunedRes.PatternsScrubbed
		if req.OnPrune != nil {
			req.OnPrune(prunedRes)
		}
	}

	effectiveTaskPrompt := taskPrompt
	if prunedBlock != "" {
		effectiveTaskPrompt = fmt.Sprintf("### Pruned Workspace Context\n%s\n\n### Task\n%s", prunedBlock, taskPrompt)
	}

	if del, hasDel := r.reg.Delegator(prov.ID); hasDel {
		delegatorPrompt := effectiveTaskPrompt
		if len(req.PriorHistory) > 0 && !strings.Contains(delegatorPrompt, "### Prior Session Context") {
			delegatorPrompt = appendPriorHistoryToDelegatorPrompt(delegatorPrompt, req.PriorHistory)
		}
		delegatorPrompt, delRed := pruner.SanitizeContextText(delegatorPrompt)
		patternsScrubbed += delRed
		if req.OnOutboundBrief != nil && prov.Kind != provenance.KindLocal {
			req.OnOutboundBrief(OutboundBriefInfo{
				ProviderID:       prov.ID,
				ProviderKind:     prov.Kind,
				Model:            model,
				PayloadBytes:     len(cart.SystemPrompt) + len(delegatorPrompt),
				PrunedSlices:     prunedSlices,
				PatternsScrubbed: patternsScrubbed,
				PreviewText:      delegatorPrompt,
			})
		}

		var res providers.DelegationResult
		var err error
		spec, hasSpec := r.reg.Spec(prov.ID)
		isAgy := hasSpec && spec.IsAgyCLI()
		if req.ShadowOverlay != nil && strings.TrimSpace(req.WorkDir) != "" {
			if hasSpec && spec.EffectiveAPIFormat() == providers.APIFormatCursorCloudAgents {
				return AttemptSummary{}, fmt.Errorf("router: provider %q (cursor_cloud_agents) runs against a remote GitHub repository and cannot stage local shadow edits (--mode apply required)", prov.ID)
			}
			res, modifiedFiles, err = delegateInShadowSandbox(ctx, del, providers.TaskBrief{
				SystemGuidance: cart.SystemPrompt,
				TaskPrompt:     delegatorPrompt,
				RecipeHints:    hints,
				WorkDir:        req.WorkDir,
				Timeout:        req.DelegationTimeout,
			}, req.ShadowOverlay)
		} else if isAgy && strings.TrimSpace(req.WorkDir) != "" {
			// Enforce confidential/secret file isolation before passing --add-dir to consumer
			// `agy -p`: clone into an ephemeral staging dir excluding `.env`, `kubeconfig`,
			// `*.key`, `*.pem`, `.aws/credentials`, etc., and flush only contained regular edits.
			res, modifiedFiles, err = delegateInSecretFilteredStage(ctx, del, providers.TaskBrief{
				SystemGuidance: cart.SystemPrompt,
				TaskPrompt:     delegatorPrompt,
				RecipeHints:    hints,
				WorkDir:        req.WorkDir,
				Timeout:        req.DelegationTimeout,
				AllowShell:     req.ShellMode == agent.ShellModeAuto && !req.ReadOnlyTools,
			})
		} else {
			res, err = del.DelegateTask(ctx, providers.TaskBrief{
				SystemGuidance: cart.SystemPrompt,
				TaskPrompt:     delegatorPrompt,
				RecipeHints:    hints,
				WorkDir:        req.WorkDir,
				Timeout:        req.DelegationTimeout,
				AllowShell:     req.ShellMode == agent.ShellModeAuto && !req.ReadOnlyTools,
			})
		}
		if err != nil {
			mName := strings.TrimSpace(res.Model)
			if mName == "" {
				mName = model
			}
			servedVer := strings.TrimSpace(res.DownstreamModel)
			if servedVer == "" {
				servedVer = mName
			}
			var partial AttemptSummary
			recCtx, cancelRec := detachedRecordCtx(ctx)
			rec, recErr := r.st.RecordExecution(recCtx, store.ExecutionRecord{
				ParentExecutionID:     parentExecID,
				ProprietaryLineage:    true,
				ProjectName:           r.projectName,
				TaskTier:              tier,
				CapabilityTag:         cart.CapabilityTag(),
				ProviderID:            prov.ID,
				ModelName:             mName,
				RequestedModel:        model,
				ServedModelVersion:    servedVer,
				OriginClass:           res.OriginClass,
				BillingPrivacyTier:    res.BillingPrivacyTier,
				RecipeIDs:             hintIDs,
				PromptTokens:          res.Usage.PromptTokens,
				OutputTokens:          res.Usage.OutputTokens,
				CachedTokens:          res.Usage.CachedTokens,
				EstCostUSD:            res.Usage.EstCostUSD,
				SpendAlreadyCommitted: res.Usage.SpendCommitted,
				VerifyStatus:          provenance.VerifyNotRun,
				SourceLicense:         cart.Manifest.Provenance.SourceLicense,
				Trainable:             false,
				LatencyMS:             res.LatencyMS,
				PromptText:            req.Prompt,
				FailureExcerpt:        trimRouterExcerpt(err.Error(), 500),
				CreatedAt:             r.nowFunc().UTC(),
			})
			cancelRec()
			if recErr == nil {
				partial = AttemptSummary{
					ProviderID: prov.ID,
					Model:      mName,
					Tier:       tier,
					Usage:      res.Usage,
					LatencyMS:  res.LatencyMS,
					Execution:  rec,
				}
			}
			return partial, fmt.Errorf("delegate task via %q: %w", prov.ID, err)
		}
		outText = res.Text
		resolvedModel = res.Model
		respRequestedModel = model
		respServedVersion = firstNonEmpty(strings.TrimSpace(res.DownstreamModel), strings.TrimSpace(res.Model))
		respOriginClass = res.OriginClass
		respPrivacyTier = res.BillingPrivacyTier
		usage = res.Usage
		latencyMS = res.LatencyMS
	} else if prov.Kind == provenance.KindLocal || prov.Kind == provenance.KindMeteredAPI {
		if err := SyncCartridgeLoRA(ctx, r.reg, prov.ID, prov.Kind, cart, true); err != nil {
			return AttemptSummary{}, err
		}
		comp, ok := r.reg.Completer(prov.ID)
		if !ok {
			return AttemptSummary{}, fmt.Errorf("router: provider %q has no registered TurnCompleter", prov.ID)
		}

		useLoop := req.UseAgentLoop || len(req.Images) > 0
		if useLoop {
			mcpTools, closeFn, mcpErr := r.connectCartridgeMCP(ctx, cart, req.WorkDir, req.DisableMCP, req.RequireMCP)
			if mcpErr != nil {
				return AttemptSummary{}, mcpErr
			}
			if closeFn != nil {
				defer closeFn()
			}

			var digester providers.VisionDigester
			if vd, hasVD := r.reg.VisionDigester(prov.ID); hasVD {
				digester = vd
			}
			compactBudget, _ := r.ResolveCompactionBudget(ctx, prov.ID, model, cart, req.CompactionBudgetTokens)
			hasWorkDir := strings.TrimSpace(req.WorkDir) != ""
			var verifyToolFn agent.VerificationToolFunc
			if hasWorkDir && !req.ReadOnlyTools && len(cart.Manifest.Verification.Commands) > 0 && (req.ShadowOverlay == nil || req.RunVerification) {
				vSpec := ToVerifySpec(cart.Manifest.Verification, req.VerifyTimeout)
				if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
					vSpec.Sandbox = sb
				}
				if req.ShadowOverlay == nil {
					verifyToolFn = func(vCtx context.Context) (bool, string, error) {
						vRes, vErr := r.verifier.Verify(vCtx, req.WorkDir, vSpec)
						if vErr != nil {
							return false, "", vErr
						}
						lastMidVerifyRes = vRes
						return vRes.Status == provenance.VerifyPassed, formatVerifyToolOutput(vRes), nil
					}
				} else {
					shadowRef := req.ShadowOverlay
					verifyToolFn = func(vCtx context.Context) (bool, string, error) {
						scratchDir, cleanup, snapErr := shadowRef.MaterializeEphemeralSnapshot(req.WorkDir)
						if snapErr != nil {
							return false, "", snapErr
						}
						defer cleanup()
						vRes, vErr := r.verifier.Verify(vCtx, scratchDir, vSpec)
						if vErr != nil {
							return false, "", vErr
						}
						out := strings.ReplaceAll(formatVerifyToolOutput(vRes), scratchDir, req.WorkDir)
						return vRes.Status == provenance.VerifyPassed, out, nil
					}
				}
			}

			imgGen, _, _ := r.reg.DefaultImageGenerator(ctx)
			diagRen := r.reg.DefaultDiagramRenderer()

			var subRunner agent.SubagentRunnerFunc
			if hasWorkDir && req.SubagentDepth == 0 {
				subRunner = r.makeSubagentRunner(cart.CapabilityTag(), prov.ID, tier, req, parentExecID)
			}

			var loopHumanEsc agent.HumanEscalatorFunc
			if req.ExposeAskHumanTool && req.HumanEscalator != nil && req.SubagentDepth == 0 && !req.ReadOnlyTools {
				loopHumanEsc = req.HumanEscalator
			}

			userMsgText := FormatUserTaskMessage(hints, prunedBlock, taskPrompt)
			if req.OnOutboundBrief != nil && prov.Kind != provenance.KindLocal {
				cleanPreview, _ := pruner.SanitizeContextText(userMsgText)
				req.OnOutboundBrief(OutboundBriefInfo{
					ProviderID:       prov.ID,
					ProviderKind:     prov.Kind,
					Model:            model,
					PayloadBytes:     len(cart.SystemPrompt) + len(cleanPreview),
					PrunedSlices:     prunedSlices,
					PatternsScrubbed: patternsScrubbed,
					PreviewText:      cleanPreview,
				})
			}
			loopRes, err := agent.RunLoop(ctx, agent.LoopRequest{
				Completer:         comp,
				VisionDigester:    digester,
				TokenCounter:      r.MessageCounterFor(prov.ID, model),
				Model:             model,
				SystemPrompt:      cart.SystemPrompt,
				PriorHistory:      req.PriorHistory,
				InitialUserMsg:    userMsgText,
				Images:            req.Images,
				WorkDir:           req.WorkDir,
				ReadOnlyTools:     req.ReadOnlyTools,
				AllowedWriteFiles: req.AllowedWriteFiles,
				ShadowOverlay:     req.ShadowOverlay,
				DiagramRenderer:   diagRen,
				ImageGenerator:    imgGen,
				EnableVisualTools: hasWorkDir && !req.ReadOnlyTools,
				SubagentRunner:    subRunner,
				ExternalTools:     mcpTools,
				VerificationTool:  verifyToolFn,
				VerifyBeforeStop:  req.RunVerification && !req.ReadOnlyTools,
				VerifyOnZeroEdits: strings.TrimSpace(priorFailure) != "" && req.ShadowOverlay == nil && !req.ReadOnlyTools,
				Shell: agent.ShellConfig{
					Mode:           req.ShellMode,
					WorkDir:        req.WorkDir,
					SandboxRuntime: req.SandboxOverride,
					SandboxImage:   cart.Manifest.Verification.Image,
					Approver:       req.ShellApprover,
					AllowStore:     req.ShellAllowStore,
					Policy:         &r.policy.Shell,
				},
				HumanEscalator:         loopHumanEsc,
				MaxHumanPrompts:        req.MaxHumanPrompts,
				OnToolCall:             req.OnToolCall,
				MaxTurns:               req.MaxAgentTurns,
				CompactionBudgetTokens: compactBudget,
			})
			if err != nil {
				var partial AttemptSummary
				if loopRes.TotalUsage.PromptTokens > 0 || loopRes.TotalUsage.OutputTokens > 0 || loopRes.TotalUsage.EstCostUSD > 0 || len(loopRes.ModifiedFiles) > 0 || prov.TOSClass == provenance.TOSProprietary {
					mName := strings.TrimSpace(loopRes.ResolvedModel)
					if mName == "" {
						mName = model
					}
					recCtx, cancelRec := detachedRecordCtx(ctx)
					rec, recErr := r.st.RecordExecution(recCtx, store.ExecutionRecord{
						ParentExecutionID:          parentExecID,
						ProprietaryLineage:         req.ForceProprietaryTaint,
						ProjectName:                r.projectName,
						TaskTier:                   tier,
						CapabilityTag:              cart.CapabilityTag(),
						ProviderID:                 prov.ID,
						ModelName:                  mName,
						RequestedModel:             firstNonEmpty(loopRes.RequestedModel, model),
						ServedModelVersion:         firstNonEmpty(loopRes.ServedModelVersion, mName),
						OriginClass:                loopRes.OriginClass,
						BillingPrivacyTier:         loopRes.BillingPrivacyTier,
						OpenRouterTrainingVerified: loopRes.OpenRouterTrainingVerified,
						RecipeIDs:                  hintIDs,
						PromptTokens:               loopRes.TotalUsage.PromptTokens,
						OutputTokens:               loopRes.TotalUsage.OutputTokens,
						CachedTokens:               loopRes.TotalUsage.CachedTokens,
						EstCostUSD:                 loopRes.TotalUsage.EstCostUSD,
						SpendAlreadyCommitted:      loopRes.TotalUsage.SpendCommitted,
						VerifyStatus:               provenance.VerifyNotRun,
						SourceLicense:              cart.Manifest.Provenance.SourceLicense,
						Trainable:                  false,
						LatencyMS:                  loopRes.TotalLatencyMS,
						PromptText:                 req.Prompt,
						FailureExcerpt:             trimRouterExcerpt(err.Error(), 500),
						CreatedAt:                  r.nowFunc().UTC(),
					})
					cancelRec()
					if recErr != nil && loopRes.TotalUsage.EstCostUSD > 0 {
						return AttemptSummary{}, errors.Join(
							fmt.Errorf("agent loop via %q: %w", prov.ID, err),
							fmt.Errorf("persist failed metered execution spend: %w", recErr),
						)
					}
					if recErr == nil {
						partial = AttemptSummary{
							ProviderID:    prov.ID,
							Model:         mName,
							Tier:          tier,
							Usage:         loopRes.TotalUsage,
							LatencyMS:     loopRes.TotalLatencyMS,
							AgentTurns:    len(loopRes.Turns),
							ModifiedFiles: loopRes.ModifiedFiles,
							Execution:     rec,
						}
					}
				}
				var chkErr *agent.HumanCheckpointError
				if errors.As(err, &chkErr) {
					pausedErr := r.savePausedCheckpointError(
						cart, prov.ID, model, tier, req, HumanTriggerAskHuman,
						chkErr.Question, "", "", loopRes.PausedHistory, loopRes.ModifiedFiles, partial.Execution.ID,
					)
					return partial, pausedErr
				}
				return partial, fmt.Errorf("agent loop via %q: %w", prov.ID, err)
			}
			outText = loopRes.FinalText
			resolvedModel = loopRes.ResolvedModel
			respRequestedModel = firstNonEmpty(loopRes.RequestedModel, model)
			respServedVersion = firstNonEmpty(loopRes.ServedModelVersion, loopRes.ResolvedModel)
			respOriginClass = loopRes.OriginClass
			respPrivacyTier = loopRes.BillingPrivacyTier
			respORTrainingVerified = loopRes.OpenRouterTrainingVerified
			usage = loopRes.TotalUsage
			latencyMS = loopRes.TotalLatencyMS
			agentTurns = len(loopRes.Turns)
			subagentsLaunched = loopRes.SubagentsLaunched
			patternsScrubbed += loopRes.PatternsScrubbed
			sensitiveReadsBlocked += loopRes.SensitiveReadsBlocked
			modifiedFiles = loopRes.ModifiedFiles
			hostShellRuns = loopRes.HostShellCommandsRun
			midLoopVerifyPassed = loopRes.LastCleanVerifyPassed
		} else {
			msgs := BuildKVCacheMessagesWithHistory(cart.SystemPrompt, req.PriorHistory, hints, prunedBlock, taskPrompt)
			if req.OnOutboundBrief != nil && prov.Kind != provenance.KindLocal {
				totalBytes := 0
				var preview string
				for _, m := range msgs {
					totalBytes += len(m.Content)
					if m.Role == "user" {
						preview = m.Content
					}
				}
				cleanPreview, _ := pruner.SanitizeContextText(preview)
				req.OnOutboundBrief(OutboundBriefInfo{
					ProviderID:       prov.ID,
					ProviderKind:     prov.Kind,
					Model:            model,
					PayloadBytes:     totalBytes,
					PrunedSlices:     prunedSlices,
					PatternsScrubbed: patternsScrubbed,
					PreviewText:      cleanPreview,
				})
			}
			resp, err := comp.CompleteTurn(ctx, providers.TurnRequest{
				Model:     model,
				Messages:  msgs,
				RawPrefix: true,
			})
			if err != nil {
				var partial AttemptSummary
				if resp.Usage.PromptTokens > 0 || resp.Usage.OutputTokens > 0 || resp.Usage.EstCostUSD > 0 || prov.TOSClass == provenance.TOSProprietary {
					mName := strings.TrimSpace(resp.Model)
					if mName == "" {
						mName = model
					}
					rec, recErr := r.st.RecordExecution(ctx, store.ExecutionRecord{
						ParentExecutionID:          parentExecID,
						ProprietaryLineage:         req.ForceProprietaryTaint,
						ProjectName:                r.projectName,
						TaskTier:                   tier,
						CapabilityTag:              cart.CapabilityTag(),
						ProviderID:                 prov.ID,
						ModelName:                  mName,
						RequestedModel:             firstNonEmpty(resp.RequestedModel, model),
						ServedModelVersion:         firstNonEmpty(resp.ServedModelVersion, mName),
						OriginClass:                resp.OriginClass,
						BillingPrivacyTier:         resp.BillingPrivacyTier,
						OpenRouterTrainingVerified: resp.OpenRouterTrainingVerified,
						RecipeIDs:                  hintIDs,
						PromptTokens:               resp.Usage.PromptTokens,
						OutputTokens:               resp.Usage.OutputTokens,
						CachedTokens:               resp.Usage.CachedTokens,
						EstCostUSD:                 resp.Usage.EstCostUSD,
						SpendAlreadyCommitted:      resp.Usage.SpendCommitted,
						VerifyStatus:               provenance.VerifyNotRun,
						SourceLicense:              cart.Manifest.Provenance.SourceLicense,
						Trainable:                  false,
						LatencyMS:                  resp.LatencyMS,
						PromptText:                 req.Prompt,
						FailureExcerpt:             trimRouterExcerpt(err.Error(), 500),
						CreatedAt:                  r.nowFunc().UTC(),
					})
					if recErr != nil && resp.Usage.EstCostUSD > 0 {
						return AttemptSummary{}, errors.Join(
							fmt.Errorf("complete turn via %q: %w", prov.ID, err),
							fmt.Errorf("persist failed metered execution spend: %w", recErr),
						)
					}
					if recErr == nil {
						partial = AttemptSummary{
							ProviderID: prov.ID,
							Model:      mName,
							Tier:       tier,
							Usage:      resp.Usage,
							LatencyMS:  resp.LatencyMS,
							AgentTurns: 1,
							Execution:  rec,
						}
					}
				}
				return partial, fmt.Errorf("complete turn via %q: %w", prov.ID, err)
			}
			outText = resp.Text
			resolvedModel = resp.Model
			respRequestedModel = firstNonEmpty(resp.RequestedModel, model)
			respServedVersion = firstNonEmpty(resp.ServedModelVersion, resp.Model)
			respOriginClass = resp.OriginClass
			respPrivacyTier = resp.BillingPrivacyTier
			respORTrainingVerified = resp.OpenRouterTrainingVerified
			usage = resp.Usage
			latencyMS = resp.LatencyMS
			agentTurns = 1
			if !messagesContainImages(msgs) && resp.Usage.PromptTokens > 0 && !resp.Usage.Estimated {
				if wireMsgs, mErr := json.Marshal(msgs); mErr == nil && len(wireMsgs) > 0 {
					calibratedPromptBytes = len(wireMsgs)
					calibratedPromptTokens = resp.Usage.PromptTokens
				}
			}
		}
	} else {
		return AttemptSummary{}, fmt.Errorf("router: unsupported provider kind %q", prov.Kind)
	}

	if strings.TrimSpace(resolvedModel) == "" {
		resolvedModel = model
	}

	verRes := verify.Result{Status: provenance.VerifyNotRun}
	if midLoopVerifyPassed && lastMidVerifyRes.Status == provenance.VerifyPassed && req.ShadowOverlay == nil && !req.ReadOnlyTools {
		verRes = lastMidVerifyRes
	} else if req.RunVerification && req.ShadowOverlay == nil && !req.ReadOnlyTools {
		vSpec := ToVerifySpec(cart.Manifest.Verification, req.VerifyTimeout)
		if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
			vSpec.Sandbox = sb
		}
		var vErr error
		verRes, vErr = r.verifier.Verify(ctx, req.WorkDir, vSpec)
		if vErr != nil {
			return AttemptSummary{}, fmt.Errorf("run verification suite: %w", vErr)
		}
	}

	commRef, commSerial := resolveEffectiveCommercialProvenance(cart, req)
	effSourceLic := cart.Manifest.Provenance.SourceLicense
	if req.ForceCommercialTaint || commRef != "" {
		effSourceLic = provenance.LicenseGaltOpsCommercial
	}

	execRec, err := r.st.RecordExecution(ctx, store.ExecutionRecord{
		ParentExecutionID:          parentExecID,
		ProprietaryLineage:         req.ForceProprietaryTaint,
		ProjectName:                r.projectName,
		TaskTier:                   tier,
		CapabilityTag:              cart.CapabilityTag(),
		ProviderID:                 prov.ID,
		ModelName:                  resolvedModel,
		RequestedModel:             firstNonEmpty(respRequestedModel, model),
		ServedModelVersion:         firstNonEmpty(respServedVersion, resolvedModel),
		OriginClass:                respOriginClass,
		BillingPrivacyTier:         respPrivacyTier,
		OpenRouterTrainingVerified: respORTrainingVerified,
		RecipeIDs:                  hintIDs,
		PromptTokens:               usage.PromptTokens,
		OutputTokens:               usage.OutputTokens,
		CachedTokens:               usage.CachedTokens,
		CalibratedPromptBytes:      calibratedPromptBytes,
		CalibratedPromptTokens:     calibratedPromptTokens,
		EstCostUSD:                 usage.EstCostUSD,
		SpendAlreadyCommitted:      usage.SpendCommitted,
		VerifyStatus:               verRes.Status,
		SourceLicense:              effSourceLic,
		Trainable:                  cart.Manifest.Provenance.Trainable && !cart.IsCommercial() && !req.ForceCommercialTaint && hostShellRuns == 0,
		CommercialCartridgeRef:     commRef,
		CommercialBundleSerial:     commSerial,
		LatencyMS:                  latencyMS,
		PromptText:                 req.Prompt,
		OutputText:                 outText,
		FailureExcerpt:             verRes.FailureExcerpt,
		CreatedAt:                  r.nowFunc().UTC(),
	})
	if err != nil {
		return AttemptSummary{}, fmt.Errorf("record execution telemetry: %w", err)
	}

	var capturedRecipeID string
	var capturedRecipeSlug string
	if req.CaptureRecipe && req.ShadowOverlay == nil && execRec.VerifyStatus == provenance.VerifyPassed {
		recipePrompt := req.effectiveRecipePrompt()
		cid, capErr := r.CaptureVerifiedRecipe(ctx, cart, execRec, req.RecipeTitle, recipePrompt, outText, modifiedFiles, req.SkipQueryEmbedding)
		if capErr != nil {
			return AttemptSummary{}, fmt.Errorf("capture verified recipe: %w", capErr)
		}
		capturedRecipeID = cid
		if cid != "" {
			capturedRecipeSlug = FormatRecipeSlug(cart.Name(), req.RecipeTitle, recipePrompt, cid)
		}
	}

	return AttemptSummary{
		ProviderID:            prov.ID,
		Model:                 resolvedModel,
		Tier:                  tier,
		OutputText:            outText,
		Usage:                 usage,
		LatencyMS:             latencyMS,
		AgentTurns:            agentTurns,
		SubagentsLaunched:     subagentsLaunched,
		ModifiedFiles:         modifiedFiles,
		PrunedTokens:          prunedTokens,
		PrunedBudgetTokens:    prunedBudget,
		PrunedSlices:          prunedSlices,
		PrunedFilesScanned:    prunedFiles,
		PatternsScrubbed:      patternsScrubbed,
		SensitiveReadsBlocked: sensitiveReadsBlocked,
		CapturedRecipeID:      capturedRecipeID,
		CapturedRecipeSlug:    capturedRecipeSlug,
		Verification:          verRes,
		Execution:             execRec,
	}, nil
}

// FinalizeDeferredAttempt runs Cartridge verification (when runVerify is true),
// updates the SQLite ExecutionRecord's verification & ADR-001 trainable flags,
// and captures a verified recipe (when captureRecipe is true). Used after a
// Shadow Mode operator enters `APPROVE` or after a parallel Batcher wave barrier.
func (r *Router) FinalizeDeferredAttempt(
	ctx context.Context,
	cart *cartridge.Cartridge,
	attempt AttemptSummary,
	workDir string,
	runVerify bool,
	sandboxOverride string,
	verifyTimeout time.Duration,
	captureRecipe bool,
	recipeTitle string,
	promptText string,
	skipEmbed bool,
) (AttemptSummary, error) {
	if cart == nil {
		return attempt, nil
	}
	if runVerify && strings.TrimSpace(workDir) != "" {
		vSpec := ToVerifySpec(cart.Manifest.Verification, verifyTimeout)
		if sb := strings.ToLower(strings.TrimSpace(sandboxOverride)); sb != "" {
			vSpec.Sandbox = sb
		}
		vRes, vErr := r.verifier.Verify(ctx, workDir, vSpec)
		if vErr != nil {
			return attempt, fmt.Errorf("run verification suite: %w", vErr)
		}
		attempt.Verification = vRes
		updatedExec, uErr := r.st.FinalizeExecutionVerification(
			ctx, attempt.Execution, vRes.Status, vRes.FailureExcerpt, cart.Manifest.Provenance.Trainable,
		)
		if uErr != nil {
			return attempt, uErr
		}
		attempt.Execution = updatedExec
	}
	if captureRecipe && attempt.Execution.VerifyStatus == provenance.VerifyPassed && attempt.CapturedRecipeID == "" {
		cid, capErr := r.CaptureVerifiedRecipe(
			ctx, cart, attempt.Execution, recipeTitle, promptText, attempt.OutputText, attempt.ModifiedFiles, skipEmbed,
		)
		if capErr != nil {
			return attempt, fmt.Errorf("capture verified recipe: %w", capErr)
		}
		attempt.CapturedRecipeID = cid
		if cid != "" {
			attempt.CapturedRecipeSlug = FormatRecipeSlug(cart.Name(), recipeTitle, promptText, cid)
		}
	}
	return attempt, nil
}

var reNonSlugChars = regexp.MustCompile(`[^a-z0-9]+`)

// FormatRecipeSlug builds a human-readable `<cartridge>/<kebab-slug>` identifier
// (e.g. `lang-go/fix-exponential-backoff-jitter`) for CLI recipe cache confirmations.
func FormatRecipeSlug(cartridgeName, titleOverride, promptText, recipeID string) string {
	cart := strings.TrimSpace(cartridgeName)
	if cart == "" {
		cart = "recipe"
	}
	rawTitle := strings.TrimSpace(titleOverride)
	if rawTitle == "" {
		rawTitle = strings.TrimSpace(promptText)
		if nl := strings.IndexByte(rawTitle, '\n'); nl >= 0 {
			rawTitle = strings.TrimSpace(rawTitle[:nl])
		}
	}
	slug := strings.ToLower(rawTitle)
	slug = reNonSlugChars.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	if slug == "" {
		shortID := strings.TrimSpace(recipeID)
		if len(shortID) > 8 {
			shortID = shortID[:8]
		}
		slug = firstNonEmpty(shortID, "verified-fix")
	}
	return cart + "/" + slug
}

func (req RunRequest) effectiveRecipePrompt() string {
	if q := strings.TrimSpace(req.RecipeQuery); q != "" {
		return q
	}
	return strings.TrimSpace(req.Prompt)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func detachedRecordCtx(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil || parent.Err() != nil {
		return context.WithTimeout(context.Background(), 3*time.Second)
	}
	return context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
}

func (r *Router) makeSubagentRunner(
	defaultTag string,
	parentProviderID string,
	parentTier string,
	parentReq RunRequest,
	parentExecID string,
) agent.SubagentRunnerFunc {
	return func(subCtx context.Context, task agent.SubagentTask) agent.SubagentOutcome {
		started := time.Now()
		subSeat, _ := providers.SeatContextFrom(subCtx)
		subSeat.ParallelFanOut = true
		subSeat.ExplicitOperatorEscalate = false
		subSeat.TriggerSource = "run_subagents"
		subCtx = providers.WithSeatContext(subCtx, subSeat)

		tag := strings.TrimSpace(task.CapabilityTag)
		if tag == "" {
			tag = defaultTag
		}
		childReq := RunRequest{
			CapabilityTag:              tag,
			Prompt:                     task.Prompt,
			ProviderID:                 parentReq.ProviderID,
			Model:                      parentReq.Model,
			Tier:                       parentTier,
			WorkDir:                    parentReq.WorkDir,
			TargetFiles:                task.TargetFiles,
			ReadOnlyTools:              task.Mode == agent.SubagentModeExplore || parentReq.ReadOnlyTools,
			AllowedWriteFiles:          task.TargetFiles,
			ShadowOverlay:              parentReq.ShadowOverlay,
			SubagentDepth:              parentReq.SubagentDepth + 1,
			PruneBudgetTokens:          minPositive(parentReq.PruneBudgetTokens, 4096),
			UseAgentLoop:               true,
			MaxAgentTurns:              16,
			CompactionBudgetTokens:     parentReq.CompactionBudgetTokens,
			DisableMCP:                 parentReq.DisableMCP,
			BypassMeteredShield:        parentReq.BypassMeteredShield,
			DisableAutoEscalation:      true,
			ParentExecutionID:          parentExecID,
			ForceProprietaryTaint:      parentReq.ForceProprietaryTaint,
			ForceCommercialTaint:       parentReq.ForceCommercialTaint,
			CommercialCartridgeRef:     parentReq.CommercialCartridgeRef,
			CommercialBundleSerial:     parentReq.CommercialBundleSerial,
			AllowLazyCommercialReembed: parentReq.AllowLazyCommercialReembed,
			RunVerification:            false,
			ShellMode:                  agent.ShellModeOff,
			SkipQueryEmbedding:         parentReq.SkipQueryEmbedding,
			BYOKKeys:                   parentReq.BYOKKeys,
		}
		plan, pErr := r.Plan(subCtx, childReq)
		if pErr != nil {
			return agent.SubagentOutcome{
				ID:            task.ID,
				Mode:          task.Mode,
				CapabilityTag: tag,
				ProviderID:    parentProviderID,
				Err:           pErr,
			}
		}
		release, _, sErr := r.AcquireSlot(subCtx, plan.SelectedProvider, plan.SelectedModel)
		if sErr != nil {
			return agent.SubagentOutcome{
				ID:            task.ID,
				Mode:          task.Mode,
				CapabilityTag: tag,
				ProviderID:    plan.SelectedProvider.ID,
				Model:         plan.SelectedModel,
				Err:           sErr,
			}
		}
		defer release()

		subRes, rErr := r.RouteAndRun(subCtx, childReq)
		return agent.SubagentOutcome{
			ID:            task.ID,
			Mode:          task.Mode,
			CapabilityTag: tag,
			ProviderID:    firstNonEmpty(subRes.Final.ProviderID, plan.SelectedProvider.ID),
			Model:         firstNonEmpty(subRes.Final.Model, plan.SelectedModel),
			OutputText:    subRes.Final.OutputText,
			ModifiedFiles: subRes.Final.ModifiedFiles,
			Usage:         subRes.Final.Usage,
			LatencyMS:     max64(subRes.Final.LatencyMS, time.Since(started).Milliseconds()),
			Err:           rErr,
		}
	}
}

func minPositive(a, b int) int {
	if a <= 0 {
		return 0
	}
	if a < b {
		return a
	}
	return b
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type stagedOrigFile struct {
	data []byte
	perm os.FileMode
}

func shouldSkipShadowStageDir(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "."+brand.AppName {
		return true
	}
	switch low {
	case ".git", ".vagrant", "node_modules", ".venv", "venv", "vendor", "target":
		return true
	default:
		return false
	}
}

func shouldSkipShadowStagePath(relSlash string) bool {
	if pruner.IsSensitiveCredentialPath(relSlash) {
		return true
	}
	for _, seg := range strings.Split(relSlash, "/") {
		if shouldSkipShadowStageDir(seg) {
			return true
		}
	}
	return false
}

// delegateInSecretFilteredStage clones workDir into an ephemeral secret-filtered
// staging directory (omitting `.env`, `kubeconfig`, `*.key`, `*.pem`, `.aws/credentials`,
// etc.) before invoking consumer `agy -p`, then flushes only contained regular
// edits back to workDir via O_NOFOLLOW writes.
func delegateInSecretFilteredStage(
	ctx context.Context,
	del providers.TaskDelegator,
	brief providers.TaskBrief,
) (providers.DelegationResult, []string, error) {
	tempOverlay := agent.NewShadowOverlay()
	res, modified, err := delegateInShadowSandbox(ctx, del, brief, tempOverlay)
	if err != nil {
		return res, nil, err
	}
	if tempOverlay.HasChanges() {
		applied, aErr := tempOverlay.ApplyToWorkDir(brief.WorkDir)
		if aErr != nil {
			return res, applied, fmt.Errorf("apply secret-filtered agy workspace edits: %w", aErr)
		}
		return res, applied, nil
	}
	return res, modified, nil
}

// delegateInShadowSandbox clones workDir into an ephemeral temporary staging
// directory, invokes a black-box TaskDelegator (e.g. dogfooding subscription CLI)
// inside the staging clone, and imports any created or modified files back into
// overlay while keeping the live workDir 100% untouched on disk.
func delegateInShadowSandbox(
	ctx context.Context,
	del providers.TaskDelegator,
	brief providers.TaskBrief,
	overlay *agent.ShadowOverlay,
) (providers.DelegationResult, []string, error) {
	if _, isCursorCloud := del.(*providers.CursorCloudAgentsClient); isCursorCloud {
		return providers.DelegationResult{}, nil, fmt.Errorf(
			"router: provider %q (cursor_cloud_agents) operates on remote GitHub branches and cannot run in local shadow staging (--mode apply required)",
			del.ID(),
		)
	}
	realRoot, err := pruner.CanonicalizeWorkDir(brief.WorkDir)
	if err != nil {
		return providers.DelegationResult{}, nil, err
	}
	stageDir, err := os.MkdirTemp("", brand.AppName+"-shadow-stage-*")
	if err != nil {
		return providers.DelegationResult{}, nil, fmt.Errorf("create shadow staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	origFiles := make(map[string]stagedOrigFile)
	err = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || path == realRoot {
			return nil
		}
		rel, rErr := filepath.Rel(realRoot, path)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if shouldSkipShadowStageDir(d.Name()) || pruner.IsSensitiveCredentialPath(relSlash) {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(stageDir, rel), 0o755)
		}
		if !d.Type().IsRegular() || shouldSkipShadowStagePath(relSlash) {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil || info.Size() > 4<<20 {
			return nil
		}
		data, rdErr := os.ReadFile(path)
		if rdErr != nil {
			return nil
		}
		if staged, ok := overlay.Lookup(relSlash); ok {
			data = staged
		}
		perm := info.Mode().Perm()
		origFiles[relSlash] = stagedOrigFile{data: data, perm: perm}
		dst := filepath.Join(stageDir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, data, perm)
	})
	if err != nil {
		return providers.DelegationResult{}, nil, fmt.Errorf("populate shadow staging dir: %w", err)
	}

	stagedBrief := brief
	stagedBrief.WorkDir = stageDir
	res, dErr := del.DelegateTask(ctx, stagedBrief)
	if dErr != nil {
		return res, nil, dErr
	}

	var modified []string
	presentAfter := make(map[string]struct{}, len(origFiles))
	_ = filepath.WalkDir(stageDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || path == stageDir {
			return nil
		}
		rel, rErr := filepath.Rel(stageDir, path)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if shouldSkipShadowStageDir(d.Name()) || pruner.IsSensitiveCredentialPath(relSlash) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || shouldSkipShadowStagePath(relSlash) {
			return nil
		}
		presentAfter[relSlash] = struct{}{}
		newBytes, rdErr := os.ReadFile(path)
		if rdErr != nil {
			return nil
		}
		orig, existed := origFiles[relSlash]
		if !existed || !bytes.Equal(orig.data, newBytes) {
			info, _ := d.Info()
			perm := os.FileMode(0o644)
			if info != nil {
				perm = info.Mode().Perm()
			}
			overlay.Stage(relSlash, orig.data, existed, newBytes, perm)
			modified = append(modified, relSlash)
		}
		return nil
	})
	for relSlash, orig := range origFiles {
		if _, stillThere := presentAfter[relSlash]; !stillThere {
			overlay.StageDelete(relSlash, orig.data, orig.perm)
			modified = append(modified, relSlash)
		}
	}
	sort.Strings(modified)
	return res, modified, nil
}

// CaptureVerifiedRecipe promotes a verification-passing execution into the
// hybrid recipe cache while strictly enforcing ADR-001 clean-room provenance
// via OriginExecutionID linkage in store.UpsertRecipe.
func (r *Router) CaptureVerifiedRecipe(
	ctx context.Context,
	cart *cartridge.Cartridge,
	execRec store.ExecutionRecord,
	titleOverride string,
	intentPrompt string,
	solutionOutput string,
	modifiedFiles []string,
	skipEmbed bool,
) (string, error) {
	if execRec.VerifyStatus != provenance.VerifyPassed {
		return "", nil
	}

	sol := strings.TrimSpace(solutionOutput)
	if sol == "" && len(modifiedFiles) > 0 {
		sol = "Verified workspace edits across: " + strings.Join(modifiedFiles, ", ")
	}
	if sol == "" {
		return "", nil
	}

	title := strings.TrimSpace(titleOverride)
	if title == "" {
		firstLine := strings.TrimSpace(intentPrompt)
		if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
			firstLine = strings.TrimSpace(firstLine[:idx])
		}
		title = truncateUTF8Clean(firstLine, 96)
	}
	if title == "" {
		title = fmt.Sprintf("Verified %s pattern", cart.CapabilityTag())
	}

	langStack := cart.CapabilityTag()
	if _, suffix, ok := strings.Cut(langStack, ":"); ok && strings.TrimSpace(suffix) != "" {
		langStack = strings.TrimSpace(suffix)
	}

	rec := store.Recipe{
		Title:                  title,
		Intent:                 truncateUTF8Clean(strings.TrimSpace(intentPrompt), 600),
		CapabilityTag:          cart.CapabilityTag(),
		LangStack:              langStack,
		SolutionPattern:        truncateUTF8Clean(sol, 8192),
		OriginProvider:         execRec.ProviderID,
		OriginModel:            execRec.ModelName,
		OriginExecutionID:      execRec.ID,
		OriginClass:            execRec.OriginClass,
		BillingPrivacyTier:     execRec.BillingPrivacyTier,
		RequestedModel:         execRec.RequestedModel,
		ServedModelVersion:     execRec.ServedModelVersion,
		LicenseRef:             execRec.LicenseRef,
		TOSClass:               execRec.TOSClass,
		ProprietaryLineage:     execRec.ProprietaryLineage,
		JudgeTainted:           execRec.JudgeTainted,
		VerifyStatus:           execRec.VerifyStatus,
		VerifiedPass:           execRec.VerifiedPass,
		SourceLicense:          execRec.SourceLicense,
		Trainable:              execRec.Trainable,
		TrainingEligible:       execRec.TrainingEligible,
		TrainingJudgeEligible:  execRec.TrainingJudgeEligible,
		CommercialCartridgeRef: execRec.CommercialCartridgeRef,
		CommercialBundleSerial: execRec.CommercialBundleSerial,
		Status:                 store.RecipeStatusActive,
	}

	var vec []float32
	if !skipEmbed {
		if emb, ok := r.reg.DefaultEmbedder(); ok && emb != nil {
			embedDoc := fmt.Sprintf("%s\n%s\n%s", rec.Title, rec.Intent, rec.SolutionPattern)
			vecs, embErr := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{embedDoc},
				Purpose: providers.EmbedPurposeDocument,
			})
			if embErr == nil && len(vecs) == 1 && len(vecs[0]) == r.st.EmbedDim() {
				vec = vecs[0]
			}
		}
	}

	return r.st.UpsertRecipe(ctx, rec, vec)
}

// EstimatorFor wraps Router's configured ThreeTierCounter (when present) as a
// pruner.TokenEstimator bound to (providerID, model).
func (r *Router) EstimatorFor(providerID, model string) pruner.TokenEstimator {
	if r.tokenCounter == nil {
		return nil
	}
	return pruner.EstimatorFunc(func(ctx context.Context, text string) int {
		est, err := r.tokenCounter.CountText(ctx, providerID, model, text)
		if err != nil || est.Tokens <= 0 {
			return pruner.DefaultEstimateTokens(text)
		}
		return est.Tokens
	})
}

// MessageCounterFor wraps Router's configured ThreeTierCounter (when present) as
// an agent.MessageTokenCounter bound to (providerID, model) for multi-turn
// compaction budgeting.
func (r *Router) MessageCounterFor(providerID, model string) agent.MessageTokenCounter {
	if r.tokenCounter == nil {
		return nil
	}
	return agent.MessageCounterFunc(func(ctx context.Context, msgs []providers.Message, tools []providers.ToolDef) (int, error) {
		est, err := r.tokenCounter.CountMessages(ctx, providerID, model, msgs, tools)
		if err != nil {
			return 0, err
		}
		return est.Tokens, nil
	})
}

func (r *Router) connectCartridgeMCP(
	ctx context.Context,
	cart *cartridge.Cartridge,
	workDir string,
	disableMCP bool,
	requireMCP bool,
) (agent.ExternalToolset, func(), error) {
	if disableMCP || cart == nil {
		return nil, nil, nil
	}
	mcpPath, exists, err := cart.MCPConfigPath()
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		if requireMCP {
			return nil, nil, fmt.Errorf("router: cartridge %q has no tools.mcp_config on disk", cart.Name())
		}
		return nil, nil, nil
	}

	cfg, err := mcp.LoadToolsetConfig(mcpPath)
	if err != nil {
		return nil, nil, err
	}

	// When MCP is opportunistic (!requireMCP), filter out HTTP servers whose
	// url_env / INSIGHTFORGE_URL is unconfigured (e.g. offline sandbox runs) so
	// local file primitives continue working cleanly.
	var activeServers []mcp.ServerSpec
	for _, srv := range cfg.Servers {
		if srv.IsHTTP() {
			if _, err := srv.ResolveEndpoint(r.dotEnv); err != nil {
				if requireMCP {
					return nil, nil, err
				}
				continue
			}
		}
		activeServers = append(activeServers, srv)
	}
	if len(activeServers) == 0 {
		return nil, nil, nil
	}

	ts, err := mcp.ConnectToolset(ctx, &mcp.ToolsetConfig{
		Version: cfg.Version,
		Servers: activeServers,
	}, mcp.ToolsetOptions{
		DotEnv:  r.dotEnv,
		WorkDir: workDir,
	})
	if err != nil {
		if requireMCP {
			return nil, nil, err
		}
		return nil, nil, nil
	}
	return ts, func() { _ = ts.Close() }, nil
}

// BuildKVCacheMessages structures stateless /v1/chat/completions messages for
// maximum KV-cache prefix reuse:
//   - messages[0] ("system") contains ONLY the Cartridge's static SystemPrompt
//     so bytes 0..N remain byte-identical across every task using that Cartridge.
//   - messages[1] ("user") carries dynamic per-task RecipeHints followed by the
//     user's task prompt.
func BuildKVCacheMessages(systemPrompt string, hints []providers.RecipeHint, taskPrompt string) []providers.Message {
	return BuildKVCacheMessagesWithContext(systemPrompt, hints, "", taskPrompt)
}

// BuildKVCacheMessagesWithContext preserves the static messages[0] system prefix
// while packing dynamic recipe hints, optional pruned workspace context, and the
// task prompt into messages[1].
func BuildKVCacheMessagesWithContext(systemPrompt string, hints []providers.RecipeHint, prunedContext string, taskPrompt string) []providers.Message {
	return BuildKVCacheMessagesWithHistory(systemPrompt, nil, hints, prunedContext, taskPrompt)
}

// BuildKVCacheMessagesWithHistory preserves the static messages[0] system prefix,
// appends any prior clean user/assistant conversation turns, and places dynamic
// recipe hints, optional pruned workspace context, and the new task prompt in the final user turn.
func BuildKVCacheMessagesWithHistory(
	systemPrompt string,
	priorHistory []providers.Message,
	hints []providers.RecipeHint,
	prunedContext string,
	taskPrompt string,
) []providers.Message {
	var msgs []providers.Message
	if sys := strings.TrimSpace(systemPrompt); sys != "" {
		msgs = append(msgs, providers.Message{
			Role:    "system",
			Content: sys,
		})
	}
	for _, pm := range priorHistory {
		role := strings.TrimSpace(pm.Role)
		if role != "user" && role != "assistant" {
			continue
		}
		txt := pm.PlainText()
		if role == "assistant" {
			txt = strings.TrimSpace(stripLeadingThinkBlock(txt))
		}
		if strings.TrimSpace(txt) != "" {
			msgs = append(msgs, providers.Message{
				Role:    role,
				Content: txt,
			})
		}
	}
	msgs = append(msgs, providers.Message{
		Role:    "user",
		Content: FormatUserTaskMessage(hints, prunedContext, taskPrompt),
	})
	return msgs
}

// FormatUserTaskMessage renders dynamic recipe hints, optional pruned workspace
// context, and the task prompt for the dynamic user turn after the static KV prefix.
func FormatUserTaskMessage(hints []providers.RecipeHint, prunedContext string, taskPrompt string) string {
	var userBuf strings.Builder
	if len(hints) > 0 {
		userBuf.WriteString("### Cached Recipe Hints\n")
		for i, h := range hints {
			fmt.Fprintf(&userBuf, "%d. %s — %s\nPattern: %s\n\n", i+1, h.Title, h.Intent, h.SolutionPattern)
		}
	}
	if strings.TrimSpace(prunedContext) != "" {
		userBuf.WriteString("### Pruned Workspace Context\n")
		userBuf.WriteString(strings.TrimSpace(prunedContext))
		userBuf.WriteString("\n\n")
	}
	userBuf.WriteString("### Task\n")
	userBuf.WriteString(strings.TrimSpace(taskPrompt))
	return userBuf.String()
}

// RetrieveRecipeHints queries the hybrid FTS5 + sqlite-vec recipe store (plus
// any in-RAM commercial Cartridge seeds via single-shot BM25F/vec.bin fusion) for cart.
func (r *Router) RetrieveRecipeHints(ctx context.Context, cart *cartridge.Cartridge, queryText string, skipEmbed bool) ([]store.ScoredRecipe, error) {
	return r.RetrieveRecipeHintsWithMode(ctx, cart, queryText, skipEmbed, false)
}

// SyncCartridgeLoRA validates any declared GGUF LoRA adapter on cart and, when
// provKind is KindLocal and reg exposes a live llama-server AdapterLoader
// (/lora-adapters), activates the Cartridge's LoRA slot (scale=1.0, others=0.0)
// when enableAdapter is true, or zeroes all LoRA slots when enableAdapter is false
// (e.g. Unadapted Base Socket control arm in galt eval --compare-baseline).
func SyncCartridgeLoRA(
	ctx context.Context,
	reg *providers.Registry,
	provID string,
	provKind provenance.ProviderKind,
	cart *cartridge.Cartridge,
	enableAdapter bool,
) error {
	return SyncCartridgeLoRAStrict(ctx, reg, provID, provKind, cart, enableAdapter, false)
}

// SyncCartridgeLoRAStrict behaves like SyncCartridgeLoRA, except when
// requireLiveAdapter is true (used by `galt forge train --promote`), it fails
// closed whenever provKind is not KindLocal, AdapterLoader is missing, or
// GET /lora-adapters returns ErrAdaptersUnsupported so an adapter promotion gate
// can never pass on a backend that silently ignored the GGUF LoRA file.
func SyncCartridgeLoRAStrict(
	ctx context.Context,
	reg *providers.Registry,
	provID string,
	provKind provenance.ProviderKind,
	cart *cartridge.Cartridge,
	enableAdapter bool,
	requireLiveAdapter bool,
) error {
	if cart == nil {
		return nil
	}
	ggufPath, hasGGUF, err := cart.AdapterGGUFPath()
	if err != nil {
		return err
	}
	isAdapterMode := strings.EqualFold(strings.TrimSpace(cart.Manifest.Runtime.Mode), cartridge.ModeAdapter)
	if !isAdapterMode && !hasGGUF {
		return nil
	}
	if provKind != provenance.KindLocal || reg == nil {
		if requireLiveAdapter {
			return fmt.Errorf("router: live /lora-adapters verification requires a local llama-server provider, got %q (%s)", provID, provKind)
		}
		return nil
	}
	al, ok := reg.AdapterLoader(provID)
	if !ok || al == nil {
		if requireLiveAdapter {
			return fmt.Errorf("router: provider %q has no registered AdapterLoader for live /lora-adapters verification", provID)
		}
		return nil
	}

	slots, err := al.ListAdapters(ctx)
	if err != nil {
		if errors.Is(err, providers.ErrAdaptersUnsupported) && !requireLiveAdapter {
			return nil
		}
		return fmt.Errorf("query /lora-adapters on %q: %w", provID, err)
	}
	if len(slots) == 0 {
		if (enableAdapter && isAdapterMode && hasGGUF) || (requireLiveAdapter && hasGGUF) {
			return fmt.Errorf("router: adapter %q requires preloaded /lora-adapters slots, but %q returned 0 slots", filepath.Base(ggufPath), provID)
		}
		return nil
	}

	scales := make(map[int]float32, len(slots))
	matched := false
	wantBase := ""
	if ggufPath != "" {
		wantBase = filepath.Base(ggufPath)
	}
	for _, s := range slots {
		scales[s.ID] = 0.0
		if enableAdapter && isAdapterMode && hasGGUF {
			if s.Path == ggufPath || (wantBase != "" && filepath.Base(s.Path) == wantBase) {
				scales[s.ID] = 1.0
				matched = true
			}
		}
	}
	if enableAdapter && isAdapterMode && hasGGUF && !matched {
		return fmt.Errorf("router: adapter %q is not preloaded in %q /lora-adapters slots", wantBase, provID)
	}
	return al.SetAdapterScales(ctx, scales)
}

func (r *Router) selectProvider(
	ctx context.Context,
	cart *cartridge.Cartridge,
	eligible []store.ProviderRecord,
	requestedID string,
	rawTier string,
	bypassMeteredShield bool,
) (selected store.ProviderRecord, shieldCandidate *store.ProviderRecord, escCandidate *store.ProviderRecord, reason string, err error) {
	sel, sh, esc, _, rsn, e := r.selectProviderWithFallbacks(ctx, cart, eligible, requestedID, rawTier, bypassMeteredShield)
	return sel, sh, esc, rsn, e
}

func (r *Router) selectProviderWithFallbacks(
	ctx context.Context,
	cart *cartridge.Cartridge,
	eligible []store.ProviderRecord,
	requestedID string,
	rawTier string,
	bypassMeteredShield bool,
) (selected store.ProviderRecord, shieldCandidate *store.ProviderRecord, escCandidate *store.ProviderRecord, allFrontierCandidates []store.ProviderRecord, reason string, err error) {
	tier := normalizeTier(rawTier)
	eligByID := make(map[string]store.ProviderRecord, len(eligible))
	var firstLocal *store.ProviderRecord
	var firstShield *store.ProviderRecord
	var cliCandidates []store.ProviderRecord
	var architectAPICandidates []store.ProviderRecord

	for i := range eligible {
		p := eligible[i]
		if r.CommercialMode() && provenance.IsCLIDelegateKind(p.Kind) {
			if r.validateCLIDelegateInContext(ctx, p.ID) != nil {
				continue
			}
		}
		eligByID[p.ID] = p
		switch p.Kind {
		case provenance.KindLocal:
			if firstLocal == nil {
				cp := p
				firstLocal = &cp
			}
		case provenance.KindMeteredAPI:
			role := providers.RoleShield
			if spec, ok := r.reg.Spec(p.ID); ok {
				role = spec.EffectiveRole()
			}
			if role == providers.RoleArchitect {
				architectAPICandidates = append(architectAPICandidates, p)
			} else if firstShield == nil {
				cp := p
				firstShield = &cp
			}
		case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
			cliCandidates = append(cliCandidates, p)
		}
	}

	allFrontierCandidates = append(allFrontierCandidates, cliCandidates...)
	allFrontierCandidates = append(allFrontierCandidates, architectAPICandidates...)
	var firstEscalation *store.ProviderRecord
	if len(allFrontierCandidates) > 0 {
		cp := allFrontierCandidates[0]
		firstEscalation = &cp
	}

	// Explicit --provider override (including vendor-neutral "local" / "local_only" / "primary_local"
	// aliases that pin to the configured primary_local provider with zero frontier auto-escalation).
	if !isAutoProvider(requestedID) {
		id := strings.TrimSpace(requestedID)
		spec, exists := r.reg.Spec(id)
		if !exists && (strings.EqualFold(id, TierLocal) || strings.EqualFold(id, "local_only") || strings.EqualFold(id, "primary_local")) {
			primaryID := strings.TrimSpace(r.reg.Defaults().PrimaryLocal)
			if primaryID != "" {
				if p, ok := eligByID[primaryID]; ok && p.Kind == provenance.KindLocal {
					return p, nil, firstEscalation, nil, fmt.Sprintf("explicit local provider %q selected via %q ($0 local-only)", p.ID, id), nil
				}
			}
			if firstLocal != nil {
				return *firstLocal, nil, firstEscalation, nil, fmt.Sprintf("explicit local provider %q selected via %q ($0 local-only)", firstLocal.ID, id), nil
			}
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: no eligible local provider configured for %q", ErrNoEligibleProvider, id)
		}
		if !exists {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: unknown provider %q", ErrProviderIneligible, id)
		}
		if r.CommercialMode() && provenance.IsCLIDelegateKind(spec.Kind) {
			if vErr := r.validateCLIDelegateInContext(ctx, id); vErr != nil {
				return store.ProviderRecord{}, nil, nil, nil, "", vErr
			}
		}
		p, ok := eligByID[id]
		if !ok {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: %q is disabled, expired, or over monthly cap", ErrProviderIneligible, id)
		}
		if p.Kind != provenance.KindLocal && !cart.EscalationAllowed() {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: cartridge %q forbids non-local provider %q", ErrEscalationDisallowed, cart.Name(), id)
		}
		return p, nil, firstEscalation, nil, fmt.Sprintf("explicit provider %q requested", id), nil
	}

	// --tier metered explicitly requests the hard-capped metered MoE quota-shield tier
	// (falling back to commercial architect APIs if no shield-role provider is configured).
	if tier == TierMetered {
		if !cart.EscalationAllowed() {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: cartridge %q has escalation_allowed=false", ErrEscalationDisallowed, cart.Name())
		}
		if bypassMeteredShield {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: metered quota-shield is bypassed for this session (--no-shield / /shield off)", ErrNoEligibleProvider)
		}
		if firstShield != nil {
			return *firstShield, nil, firstEscalation, allFrontierCandidates, fmt.Sprintf("metered quota-shield tier routed to %q", firstShield.ID), nil
		}
		if len(architectAPICandidates) > 0 {
			firstArch := architectAPICandidates[0]
			return firstArch, nil, firstEscalation, allFrontierCandidates, fmt.Sprintf("metered tier routed to commercial API %q", firstArch.ID), nil
		}
		return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: no eligible metered_api provider (enable openrouter or a commercial API with monthly_cap_usd > 0)", ErrNoEligibleProvider)
	}

	// --tier architect explicitly requests frontier reasoning (commercial role=architect APIs or subscription CLIs).
	if tier == TierArchitect {
		if !cart.EscalationAllowed() {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: cartridge %q has escalation_allowed=false", ErrEscalationDisallowed, cart.Name())
		}
		if firstEscalation != nil {
			if provenance.IsCLIDelegateKind(firstEscalation.Kind) {
				return *firstEscalation, nil, nil, allFrontierCandidates, fmt.Sprintf("architect tier routed to lowest-cold-start eligible CLI %q (%d cold-start toks)", firstEscalation.ID, firstEscalation.ColdStartToks), nil
			}
			return *firstEscalation, nil, nil, allFrontierCandidates, fmt.Sprintf("architect tier routed to commercial frontier API %q", firstEscalation.ID), nil
		}
		if firstShield != nil && !bypassMeteredShield {
			return *firstShield, nil, nil, nil, fmt.Sprintf("architect tier routed to metered provider %q", firstShield.ID), nil
		}
		if bErr := r.DiagnoseBlockedCLIDelegates(ctx); bErr != nil {
			return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: no eligible architect/frontier provider (%w)", ErrNoEligibleProvider, bErr)
		}
		return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf("%w: no eligible architect/frontier provider", ErrNoEligibleProvider)
	}

	shield := firstShield
	shieldNote := ""
	if bypassMeteredShield {
		if shield != nil {
			shieldNote = " (metered quota-shield bypassed)"
		}
		shield = nil
	}

	// Default local-first routing: strictly prefer defaults.primary_local if eligible,
	// otherwise any eligible local provider. Never silently send local-tier prompts
	// to proprietary providers when all local backends are disabled.
	primaryID := strings.TrimSpace(r.reg.Defaults().PrimaryLocal)
	if primaryID != "" {
		if p, ok := eligByID[primaryID]; ok && p.Kind == provenance.KindLocal {
			return p, shield, firstEscalation, allFrontierCandidates, fmt.Sprintf("local-first primary %q selected ($0 local tier)%s", p.ID, shieldNote), nil
		}
	}
	if firstLocal != nil {
		return *firstLocal, shield, firstEscalation, allFrontierCandidates, fmt.Sprintf("local-first provider %q selected ($0 local tier)%s", firstLocal.ID, shieldNote), nil
	}
	return store.ProviderRecord{}, nil, nil, nil, "", fmt.Errorf(
		"%w: no eligible local provider (pass --tier metered, --tier architect, or explicit --provider)",
		ErrNoEligibleProvider,
	)
}

func trimRouterExcerpt(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	return truncateUTF8Clean(s, maxBytes) + "..."
}

func truncateUTF8Clean(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// ResolveModel selects the model name for (cart, prov) honoring an optional override.
// ResolveModel chooses the model name for prov in priority order:
//  1. Explicit override (--model)
//  2. ProviderSpec.DefaultModel in providers.yaml
//  3. First Cartridge runtime.preferred_local_models entry (local providers only)
//  4. Provider ID
func (r *Router) ResolveModel(cart *cartridge.Cartridge, prov store.ProviderRecord, override string) string {
	if m := strings.TrimSpace(override); m != "" {
		return m
	}
	if spec, ok := r.reg.Spec(prov.ID); ok && strings.TrimSpace(spec.DefaultModel) != "" {
		return strings.TrimSpace(spec.DefaultModel)
	}
	if prov.Kind == provenance.KindLocal && cart != nil && len(cart.Manifest.Runtime.PreferredLocalModels) > 0 {
		return strings.TrimSpace(cart.Manifest.Runtime.PreferredLocalModels[0])
	}
	return prov.ID
}

// InvalidateContextCache clears cached live model context-window probe results so
// explicit interactive probes (such as `/compact detect`) re-query the backend.
func (r *Router) InvalidateContextCache() {
	r.ctxMu.Lock()
	clear(r.ctxCache)
	r.ctxMu.Unlock()
}

// DetectModelContext discovers the effective context window of (providerID, model),
// checking explicit providers.yaml overrides first, then probing the live HTTP
// backend once and caching the result in-memory for the Router's lifetime.
func (r *Router) DetectModelContext(ctx context.Context, providerID string, model string) (providers.ModelContextInfo, error) {
	provID := strings.TrimSpace(providerID)
	spec, hasSpec := r.reg.Spec(provID)
	targetModel := strings.TrimSpace(model)
	if targetModel == "" && hasSpec {
		targetModel = strings.TrimSpace(spec.DefaultModel)
	}

	if hasSpec {
		for mk, mw := range spec.ModelContextWindows {
			if mw > 0 && strings.EqualFold(strings.TrimSpace(mk), targetModel) {
				return providers.ModelContextInfo{
					ProviderID:             provID,
					Model:                  targetModel,
					EffectiveContextTokens: mw,
					Source:                 "providers.yaml:model_context_windows",
				}, nil
			}
		}
		if spec.ContextWindow > 0 {
			return providers.ModelContextInfo{
				ProviderID:             provID,
				Model:                  targetModel,
				EffectiveContextTokens: spec.ContextWindow,
				Source:                 "providers.yaml:context_window",
			}, nil
		}
	}

	cacheKey := strings.ToLower(provID) + "\x00" + strings.ToLower(targetModel)
	r.ctxMu.Lock()
	if cached, ok := r.ctxCache[cacheKey]; ok {
		r.ctxMu.Unlock()
		return cached.info, cached.err
	}
	r.ctxMu.Unlock()

	detector, ok := r.reg.ContextDetector(provID)
	if !ok || detector == nil {
		err := fmt.Errorf("provider %q does not support HTTP context detection", provID)
		info := providers.ModelContextInfo{ProviderID: provID, Model: targetModel}
		r.ctxMu.Lock()
		r.ctxCache[cacheKey] = cachedContextEntry{info: info, err: err}
		r.ctxMu.Unlock()
		return info, err
	}
	info, err := detector.DetectModelContext(ctx, targetModel)
	if ctx.Err() == nil {
		r.ctxMu.Lock()
		r.ctxCache[cacheKey] = cachedContextEntry{info: info, err: err}
		r.ctxMu.Unlock()
	}
	return info, err
}

// ResolveCompactionBudget determines the ideal multi-turn compaction token ceiling
// for (providerID, model) in priority order:
//  1. Explicit request/session override (explicitBudget > 0)
//  2. Per-provider compaction_budget_tokens in providers.yaml
//  3. Global compaction.default_budget_tokens in policy.yaml (when > 0)
//  4. Auto-computed ideal ceiling from live/configured DetectModelContext (~68-72% of num_ctx)
//  5. Fallback ceiling (max of 16384 and Cartridge min_context_tokens)
func (r *Router) ResolveCompactionBudget(
	ctx context.Context,
	providerID string,
	model string,
	cart *cartridge.Cartridge,
	explicitBudget int,
) (budget int, info providers.ModelContextInfo) {
	if explicitBudget > 0 {
		return explicitBudget, providers.ModelContextInfo{
			ProviderID: providerID,
			Model:      model,
			Source:     "explicit",
		}
	}
	if spec, ok := r.reg.Spec(strings.TrimSpace(providerID)); ok && spec.CompactionBudgetTokens > 0 {
		return spec.CompactionBudgetTokens, providers.ModelContextInfo{
			ProviderID: providerID,
			Model:      model,
			Source:     "providers.yaml:compaction_budget_tokens",
		}
	}
	compPol := policy.Default().Compaction
	if r.policy != nil {
		compPol = r.policy.Compaction
	}
	if compPol.DefaultBudgetTokens > 0 {
		return compPol.DefaultBudgetTokens, providers.ModelContextInfo{
			ProviderID: providerID,
			Model:      model,
			Source:     "policy.yaml:default_budget_tokens",
		}
	}

	detected, err := r.DetectModelContext(ctx, providerID, model)
	if err == nil && detected.EffectiveContextTokens > 0 {
		return policy.RecommendCompactionBudget(detected.EffectiveContextTokens, compPol), detected
	}

	fallback := policy.DefaultFallbackCompactionTokens
	if cart != nil && cart.Manifest.Runtime.MinContextTokens > fallback {
		fallback = cart.Manifest.Runtime.MinContextTokens
	}
	return fallback, providers.ModelContextInfo{
		ProviderID: providerID,
		Model:      model,
		Source:     "fallback",
	}
}

// ToProviderHints converts scored store recipes into prompt RecipeHints and ID slices.
func resolveEffectiveCommercialProvenance(cart *cartridge.Cartridge, req RunRequest) (string, string) {
	ref, serial := "", ""
	if cart != nil && cart.IsCommercial() {
		ref, serial = cart.CommercialProvenanceRefs()
	}
	if ref == "" {
		ref = strings.TrimSpace(req.CommercialCartridgeRef)
	}
	if serial == "" {
		serial = strings.TrimSpace(req.CommercialBundleSerial)
	}
	return ref, serial
}

func ToProviderHints(hits []store.ScoredRecipe) ([]providers.RecipeHint, []string) {
	if len(hits) == 0 {
		return nil, nil
	}
	hints := make([]providers.RecipeHint, len(hits))
	var ids []string
	for i, h := range hits {
		hints[i] = providers.RecipeHint{
			ID:              h.Recipe.ID,
			Title:           h.Recipe.Title,
			Intent:          h.Recipe.Intent,
			SolutionPattern: h.Recipe.SolutionPattern,
		}
		if !h.Recipe.InMemoryOnly && strings.TrimSpace(h.Recipe.ID) != "" {
			ids = append(ids, h.Recipe.ID)
		}
	}
	return hints, ids
}

// ToVerifySpec converts a Cartridge VerificationSection into a verify.Spec.
func ToVerifySpec(vs cartridge.VerificationSection, timeout time.Duration) verify.Spec {
	cmds := make([]verify.CommandSpec, len(vs.Commands))
	for i, c := range vs.Commands {
		cmds[i] = verify.CommandSpec{
			Name:         c.Name,
			Cmd:          append([]string(nil), c.Cmd...),
			Required:     c.Required,
			FailOnOutput: c.FailOnOutput,
		}
	}
	return verify.Spec{
		Sandbox:           vs.Sandbox,
		Image:             vs.Image,
		Commands:          cmds,
		PerCommandTimeout: timeout,
	}
}

func hasRequiredVerifyCmds(vs cartridge.VerificationSection) bool {
	for _, c := range vs.Commands {
		if c.IsRequired() {
			return true
		}
	}
	return false
}

func formatVerifyToolOutput(res verify.Result) string {
	var b strings.Builder
	for _, s := range res.Steps {
		state := "PASS"
		if !s.Passed {
			state = fmt.Sprintf("FAIL (exit=%d)", s.ExitCode)
		}
		fmt.Fprintf(&b, "- [%s] %s (%dms): %s\n", state, s.Name, s.DurationMS, strings.Join(s.Cmd, " "))
		if strings.TrimSpace(s.OutputExcerpt) != "" {
			fmt.Fprintf(&b, "  output:\n  %s\n", strings.ReplaceAll(strings.TrimSpace(s.OutputExcerpt), "\n", "\n  "))
		}
	}
	if strings.TrimSpace(res.FailureExcerpt) != "" && b.Len() == 0 {
		b.WriteString(res.FailureExcerpt)
	}
	return strings.TrimSpace(b.String())
}

func IsAutoNoShieldAlias(s string) bool {
	return isAutoNoShieldAlias(s)
}

func isAutoNoShieldAlias(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ProviderAutoNoShield, "auto-no-shield", "local_no_shield", "local-no-shield", "no_shield", "no-shield":
		return true
	default:
		return false
	}
}

func isAutoProvider(id string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(id))
	return trimmed == "" || trimmed == ProviderAuto || isAutoNoShieldAlias(trimmed)
}

func normalizeTier(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case TierArchitect, "frontier":
		return TierArchitect
	case TierMetered, "shield", "openrouter":
		return TierMetered
	default:
		return TierLocal
	}
}

func messagesContainImages(msgs []providers.Message) bool {
	for _, m := range msgs {
		for _, p := range m.Parts {
			if p.Type == "image_url" || p.ImageURL != nil {
				return true
			}
		}
	}
	return false
}

func appendPriorHistoryToDelegatorPrompt(taskPrompt string, history []providers.Message) string {
	var buf strings.Builder
	buf.WriteString(taskPrompt)
	buf.WriteString("\n\n### Prior Session Context\n")
	start := 0
	if len(history) > 8 {
		start = len(history) - 8
	}
	for _, m := range history[start:] {
		role := strings.TrimSpace(m.Role)
		if role != "user" && role != "assistant" {
			continue
		}
		roleLabel := "User"
		rawText := m.PlainText()
		if role == "assistant" {
			roleLabel = "Assistant"
			rawText = stripLeadingThinkBlock(rawText)
		}
		text := strings.TrimSpace(rawText)
		if text == "" {
			continue
		}
		if len(text) > 600 {
			cut := 600
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			text = text[:cut] + "..."
		}
		fmt.Fprintf(&buf, "%s: %s\n", roleLabel, text)
	}
	return buf.String()
}
