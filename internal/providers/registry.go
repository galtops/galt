package providers

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

// Registry holds instantiated provider clients built from providers.yaml + SQLite spend state.
type Registry struct {
	defaults             DefaultsConfig
	commercialMode       bool
	allowUserCLIDelegate bool
	allowedCLIDelegates  map[string]bool
	dotEnv               map[string]string
	specs                map[string]ProviderSpec
	resolvedKeys         map[string]string
	completers           map[string]TurnCompleter
	delegators           map[string]TaskDelegator
	embedders            map[string]Embedder
}

// RegistryOptions supplies runtime overrides (such as custom HTTP client, .env map,
// commercial_mode enforcement, Tier-2 user_cli_delegate opt-in, or live SQLite provider
// spend records) when building a Registry.
type RegistryOptions struct {
	DotEnv                map[string]string
	CommercialMode        bool
	AllowUserCLIDelegate  bool
	AllowedCLIDelegates   []string
	RequirePaidAPIBilling bool
	RequireZDR            bool
	ProvenancePolicy      provenance.Policy
	StoreRecords          map[string]store.ProviderRecord
	HTTPClient            *http.Client
	Now                   time.Time
	NowFunc               func() time.Time
	SpendState            SpendStateFunc
	ReserveSpend          SpendReserveFunc
	ReconcileSpend        SpendReconcileFunc
}

// NewRegistry instantiates TurnCompleter, TaskDelegator, and Embedder backends
// for every entry in cfg.
func NewRegistry(cfg *FileConfig, opts RegistryOptions) (*Registry, error) {
	if cfg == nil {
		return nil, fmt.Errorf("providers: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	dotCopy := make(map[string]string, len(opts.DotEnv))
	for k, v := range opts.DotEnv {
		dotCopy[k] = v
	}
	var allowedSet map[string]bool
	for _, rawID := range opts.AllowedCLIDelegates {
		if trimmed := strings.ToLower(strings.TrimSpace(rawID)); trimmed != "" {
			if allowedSet == nil {
				allowedSet = make(map[string]bool)
			}
			allowedSet[trimmed] = true
		}
	}
	reg := &Registry{
		defaults:             cfg.Defaults,
		commercialMode:       opts.CommercialMode,
		allowUserCLIDelegate: opts.AllowUserCLIDelegate,
		allowedCLIDelegates:  allowedSet,
		dotEnv:               dotCopy,
		specs:                make(map[string]ProviderSpec, len(cfg.Providers)),
		resolvedKeys:         make(map[string]string, len(cfg.Providers)),
		completers:           make(map[string]TurnCompleter),
		delegators:           make(map[string]TaskDelegator),
		embedders:            make(map[string]Embedder),
	}

	for _, spec := range cfg.Providers {
		id := strings.TrimSpace(spec.ID)
		spec.ID = id

		enabled := spec.Enabled
		var spentUSD float64
		monthlyCap := spec.MonthlyCapUSD
		var expiresAt *time.Time
		if rawExp := strings.TrimSpace(spec.ExpiresAt); rawExp != "" {
			t, err := time.Parse(time.RFC3339, rawExp)
			if err != nil {
				return nil, err
			}
			utc := t.UTC()
			expiresAt = &utc
		}
		if rec, ok := opts.StoreRecords[id]; ok {
			enabled = rec.Enabled
			monthlyCap = rec.MonthlyCapUSD
			spentUSD = rec.EffectiveSpendUSD(now)
			if rec.ExpiresAt != nil {
				utc := rec.ExpiresAt.UTC()
				expiresAt = &utc
				spec.ExpiresAt = utc.Format(time.RFC3339)
			} else {
				expiresAt = nil
				spec.ExpiresAt = ""
			}
			spec.Enabled = enabled
			spec.MonthlyCapUSD = monthlyCap
		}
		reg.specs[id] = spec

		switch spec.Kind {
		case provenance.KindLocal:
			apiKey := ResolveEnv(spec.APIKeyEnv, opts.DotEnv)
			reg.resolvedKeys[id] = apiKey
			embModel := strings.TrimSpace(spec.EmbedModel)
			if embModel == "" && id == strings.TrimSpace(cfg.Defaults.EmbedProvider) {
				embModel = strings.TrimSpace(cfg.Defaults.EmbedModel)
			}
			effBackend := spec.EffectiveBackend()
			imgEnv := strings.TrimSpace(spec.ImagesAPIKeyEnv)
			if imgEnv == "" {
				switch effBackend {
				case BackendGaltForge:
					imgEnv = "GALTFORGE_IMAGES_API_KEY"
				case BackendInsightForge:
					imgEnv = "INSIGHTFORGE_IMAGES_API_KEY"
				}
			}
			localHTTPClient, err := WrapHTTPClientWithCA(opts.HTTPClient, 180*time.Second, ResolveProviderCAOptions(spec, opts.DotEnv))
			if err != nil {
				return nil, fmt.Errorf("provider %q: %w", id, err)
			}
			client, err := NewOpenAICompatClient(OpenAICompatConfig{
				ID:               id,
				Backend:          effBackend,
				Kind:             spec.Kind,
				TOSClass:         spec.TOSClass,
				OriginClass:      spec.EffectiveOriginClass(),
				PrivacyTier:      spec.EffectiveBillingPrivacyTier(spec.DefaultModel),
				RequireZDR:       opts.RequireZDR,
				ProvenancePolicy: opts.ProvenancePolicy,
				Enabled:          enabled,
				BaseURL:          spec.BaseURL,
				APIKey:           apiKey,
				APIKeyEnv:        spec.APIKeyEnv,
				ImagesAPIKey:     ResolveEnv(imgEnv, opts.DotEnv),
				ImagesAPIKeyEnv:  imgEnv,
				DefaultModel:     spec.DefaultModel,
				EmbedModel:       embModel,
				DualGPUModels:    spec.DualGPUModels,
				RawPrefixHeader:  spec.RawPrefixHeader,
				AutoLeaseHeader:  spec.AutoLeaseHeader,
				Headers:          spec.Headers,
				HTTPClient:       localHTTPClient,
			})
			if err != nil {
				return nil, err
			}
			reg.completers[id] = client
			if embModel != "" {
				reg.embedders[id] = client
			}

		case provenance.KindSubscriptionCLI, provenance.KindUserCLIDelegate:
			var timeout time.Duration
			if spec.TimeoutSeconds > 0 {
				timeout = time.Duration(spec.TimeoutSeconds) * time.Second
			}
			disallowedByList := len(allowedSet) > 0 && !allowedSet[strings.ToLower(id)]
			cliEnabled := enabled && (!opts.CommercialMode || (opts.AllowUserCLIDelegate && !disallowedByList))
			runner, err := NewCLIRunner(CLIRunnerConfig{
				ID:                    id,
				Kind:                  spec.Kind,
				Enabled:               cliEnabled,
				CommercialMode:        opts.CommercialMode,
				AllowUserCLIDelegate:  opts.AllowUserCLIDelegate,
				DisallowedByAllowlist: disallowedByList,
				ExpiresAt:             expiresAt,
				ColdStartToks:         spec.ColdStartToks,
				Command:               spec.Command,
				StdinPrompt:           spec.StdinPrompt,
				OutputFormat:          spec.OutputFormat,
				DefaultTimeout:        timeout,
			})
			if err != nil {
				return nil, err
			}
			reg.delegators[id] = runner

		case provenance.KindMeteredAPI:
			apiKey := resolveCommercialAPIKey(spec, opts.DotEnv)
			reg.resolvedKeys[id] = apiKey
			nowFn := opts.NowFunc
			if nowFn == nil {
				if !opts.Now.IsZero() {
					fixedNow := opts.Now.UTC()
					nowFn = func() time.Time { return fixedNow }
				} else {
					nowFn = func() time.Time { return time.Now().UTC() }
				}
			}
			meteredCAOpts := ResolveProviderCAOptions(spec, opts.DotEnv)
			if spec.EffectiveAPIFormat() == APIFormatCursorCloudAgents {
				var timeout time.Duration
				if spec.TimeoutSeconds > 0 {
					timeout = time.Duration(spec.TimeoutSeconds) * time.Second
				}
				cursorTimeout := timeout
				if cursorTimeout <= 0 {
					cursorTimeout = 60 * time.Second
				}
				cursorHTTPClient, err := WrapHTTPClientWithCA(opts.HTTPClient, cursorTimeout, meteredCAOpts)
				if err != nil {
					return nil, fmt.Errorf("provider %q: %w", id, err)
				}
				cursorClient, err := NewCursorCloudAgentsClient(CursorCloudAgentsConfig{
					ID:                 id,
					BYOK:               spec.BYOK,
					TOSClass:           spec.TOSClass,
					RequireZDR:         opts.RequireZDR || strings.EqualFold(strings.TrimSpace(spec.PrivacyTier), string(provenance.PrivacyPaidZDR)),
					Enabled:            enabled,
					BaseURL:            spec.BaseURL,
					APIKey:             apiKey,
					APIKeyEnv:          spec.APIKeyEnv,
					DefaultModel:       spec.DefaultModel,
					Repository:         spec.Repository,
					RepositoryRef:      spec.RepositoryRef,
					MonthlyCapUSD:      monthlyCap,
					InitialSpentUSD:    spentUSD,
					InputCostPer1MUSD:  spec.InputCostPer1MUSD,
					OutputCostPer1MUSD: spec.OutputCostPer1MUSD,
					DefaultTimeout:     timeout,
					Headers:            spec.Headers,
					HTTPClient:         cursorHTTPClient,
					SpendState:         opts.SpendState,
					ReserveSpend:       opts.ReserveSpend,
					ReconcileSpend:     opts.ReconcileSpend,
					NowFunc:            nowFn,
				})
				if err != nil {
					return nil, err
				}
				reg.delegators[id] = cursorClient
				continue
			}

			meteredHTTPClient, err := WrapHTTPClientWithCA(opts.HTTPClient, 180*time.Second, meteredCAOpts)
			if err != nil {
				return nil, fmt.Errorf("provider %q: %w", id, err)
			}
			meteredClient, err := NewMeteredOpenAIClient(MeteredOpenAIConfig{
				ID:                     id,
				BYOK:                   spec.BYOK,
				APIFormat:              spec.EffectiveAPIFormat(),
				TOSClass:               spec.TOSClass,
				OriginClass:            spec.EffectiveOriginClass(),
				BillingTier:            spec.BillingTier,
				PrivacyTier:            spec.EffectiveBillingPrivacyTier(spec.DefaultModel),
				CommercialMode:         opts.CommercialMode,
				RequirePaidBilling:     opts.RequirePaidAPIBilling,
				RequireZDR:             opts.RequireZDR,
				OpenRouterTrainingLane: spec.OpenRouterTrainingLane,
				OpenRouterPrefs:        spec.OpenRouterPrefs,
				ProvenancePolicy:       opts.ProvenancePolicy,
				Enabled:                enabled,
				BaseURL:            spec.BaseURL,
				APIKey:             apiKey,
				APIKeyEnv:          spec.APIKeyEnv,
				DefaultModel:       spec.DefaultModel,
				MonthlyCapUSD:      monthlyCap,
				InitialSpentUSD:    spentUSD,
				InputCostPer1MUSD:  spec.InputCostPer1MUSD,
				OutputCostPer1MUSD: spec.OutputCostPer1MUSD,
				Headers:            spec.Headers,
				HTTPClient:         meteredHTTPClient,
				SpendState:         opts.SpendState,
				ReserveSpend:       opts.ReserveSpend,
				ReconcileSpend:     opts.ReconcileSpend,
				NowFunc:            nowFn,
			})
			if err != nil {
				return nil, err
			}
			reg.completers[id] = meteredClient
		}
	}

	return reg, nil
}

func (r *Registry) Defaults() DefaultsConfig            { return r.defaults }
func (r *Registry) CommercialMode() bool                { return r.commercialMode }
func (r *Registry) AllowUserCLIDelegate() bool          { return r.allowUserCLIDelegate }
func (r *Registry) Spec(id string) (ProviderSpec, bool) { s, ok := r.specs[id]; return s, ok }

// IsCLIDelegateAllowedByPolicy reports whether provider id is permitted under
// the active commercial_mode and allow_user_cli_delegate / allowed_cli_delegates policy.
func (r *Registry) IsCLIDelegateAllowedByPolicy(id string) bool {
	if !r.commercialMode {
		return true
	}
	if !r.allowUserCLIDelegate {
		return false
	}
	if len(r.allowedCLIDelegates) > 0 {
		return r.allowedCLIDelegates[strings.ToLower(strings.TrimSpace(id))]
	}
	return true
}

// CLIDelegate returns the UserCLIDelegate adapter for id when backed by a local
// provider CLI runner (claude, agy, codex, cursor agent, etc.).
func (r *Registry) CLIDelegate(id string) (UserCLIDelegate, bool) {
	d, ok := r.delegators[strings.TrimSpace(id)]
	if !ok {
		return nil, false
	}
	ud, ok := d.(UserCLIDelegate)
	return ud, ok
}

// EnabledCLIDelegateIDs returns the sorted IDs of CLI delegate providers that
// are enabled in providers.yaml and permitted by the active commercial policy.
func (r *Registry) EnabledCLIDelegateIDs() []string {
	var ids []string
	for _, spec := range r.Specs() {
		if !provenance.IsCLIDelegateKind(spec.Kind) || !spec.Enabled {
			continue
		}
		if r.IsCLIDelegateAllowedByPolicy(spec.ID) {
			ids = append(ids, spec.ID)
		}
	}
	return ids
}

// EffectiveAPIKey resolves the active credential for provider id (honoring
// context-scoped BYOK overrides first, then OS/.env credentials).
func (r *Registry) EffectiveAPIKey(ctx context.Context, id string) string {
	spec, ok := r.specs[strings.TrimSpace(id)]
	if !ok {
		return ""
	}
	return ResolveBYOKKey(ctx, spec.ID, spec.APIKeyEnv, spec.EffectiveAPIFormat(), spec.BaseURL, r.resolvedKeys[spec.ID])
}

// HasCredential reports whether provider id currently has a non-empty API key
// available via context-scoped BYOK injection, process env, or .env.
func (r *Registry) HasCredential(ctx context.Context, id string) bool {
	return r.EffectiveAPIKey(ctx, id) != ""
}

func resolveCommercialAPIKey(spec ProviderSpec, dotEnv map[string]string) string {
	for _, envVar := range CanonicalVendorEnvVars(spec) {
		if key := ResolveEnv(envVar, dotEnv); key != "" {
			return key
		}
	}
	return ""
}

// ModelLister returns a ModelLister for id when supported (on either TurnCompleter or TaskDelegator).
func (r *Registry) Completer(id string) (TurnCompleter, bool) {
	c, ok := r.completers[id]
	return c, ok
}
func (r *Registry) Delegator(id string) (TaskDelegator, bool) {
	d, ok := r.delegators[id]
	return d, ok
}
func (r *Registry) Embedder(id string) (Embedder, bool) { e, ok := r.embedders[id]; return e, ok }

// VisionDigester returns a local VisionDigester (POST /v1/vision/digest) for id
// when the underlying backend declares vision_digest support.
func (r *Registry) VisionDigester(id string) (VisionDigester, bool) {
	spec, hasSpec := r.specs[id]
	if hasSpec && !spec.ResolvedCapabilities().VisionDigest {
		return nil, false
	}
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	vd, ok := c.(VisionDigester)
	return vd, ok
}

// AdapterLoader returns a dynamic LoRA AdapterLoader (GET/POST /lora-adapters)
// for id when backed by an HTTP OpenAI-compatible / llama-server client.
func (r *Registry) AdapterLoader(id string) (AdapterLoader, bool) {
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	al, ok := c.(AdapterLoader)
	return al, ok
}

// DefaultEmbedder returns the configured defaults.embed_provider Embedder, if present.
func (r *Registry) DefaultEmbedder() (Embedder, bool) {
	id := strings.TrimSpace(r.defaults.EmbedProvider)
	if id == "" {
		id = strings.TrimSpace(r.defaults.PrimaryLocal)
	}
	return r.Embedder(id)
}

// ModelLister returns a ModelLister (GET /v1/models or /v0/models) for id when supported.
func (r *Registry) ModelLister(id string) (ModelLister, bool) {
	if c, ok := r.completers[id]; ok {
		if ml, ok := c.(ModelLister); ok {
			return ml, true
		}
	}
	if d, ok := r.delegators[id]; ok {
		if ml, ok := d.(ModelLister); ok {
			return ml, true
		}
	}
	return nil, false
}

// ContextDetector returns a ContextDetector for id when backed by an HTTP
// TurnCompleter capable of probing model context windows.
func (r *Registry) ContextDetector(id string) (ContextDetector, bool) {
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	cd, ok := c.(ContextDetector)
	return cd, ok
}

// DiagramRenderer returns a remote DiagramRenderer (e.g. InsightForge
// POST /v1/diagrams/render) for id when the backend supports remote diagram rendering.
func (r *Registry) DiagramRenderer(id string) (DiagramRenderer, bool) {
	spec, hasSpec := r.specs[id]
	if hasSpec && !spec.ResolvedCapabilities().RemoteDiagrams {
		return nil, false
	}
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	dr, ok := c.(DiagramRenderer)
	return dr, ok
}

// DefaultDiagramRenderer returns the primary local provider's remote DiagramRenderer
// ONLY when that backend declares `remote_diagrams` capability (such as InsightForge);
// standard Ollama/vLLM/llama.cpp backends return nil so Galt compiles diagrams
// directly via its built-in zero-CGO engine without wasted 404 probes.
func (r *Registry) DefaultDiagramRenderer() DiagramRenderer {
	primaryID := strings.TrimSpace(r.defaults.PrimaryLocal)
	if primaryID != "" {
		if spec, ok := r.specs[primaryID]; ok && spec.Enabled && spec.ResolvedCapabilities().RemoteDiagrams {
			if dr, ok := r.DiagramRenderer(primaryID); ok {
				return dr
			}
		}
	}
	for _, spec := range r.Specs() {
		if spec.Kind == provenance.KindLocal && spec.Enabled && spec.ResolvedCapabilities().RemoteDiagrams {
			if dr, ok := r.DiagramRenderer(spec.ID); ok {
				return dr
			}
		}
	}
	return nil
}

// ImageGenerator returns a generative raster ImageGenerator (POST /v1/images/generations)
// for id when the provider supports OpenAI-standard image generation.
func (r *Registry) ImageGenerator(id string) (ImageGenerator, bool) {
	spec, hasSpec := r.specs[id]
	if hasSpec && !spec.ResolvedCapabilities().Images {
		return nil, false
	}
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	ig, ok := c.(ImageGenerator)
	return ig, ok
}

// DefaultImageGenerator selects the best enabled ImageGenerator:
// prefers $0 local backends supporting `/v1/images/generations` (InsightForge ComfyUI,
// LocalAI, or any self-hosted server with `capabilities.images: true`), falling back
// to an eligible OpenAI/ChatGPT BYOK or metered provider.
func (r *Registry) DefaultImageGenerator(ctx context.Context) (ImageGenerator, string, bool) {
	isEligibleImageSpec := func(spec ProviderSpec) bool {
		if !spec.Enabled || !spec.ResolvedCapabilities().Images {
			return false
		}
		if spec.Kind == provenance.KindMeteredAPI && !r.HasCredential(ctx, spec.ID) {
			return false
		}
		return true
	}

	primaryID := strings.TrimSpace(r.defaults.PrimaryLocal)
	if primaryID != "" {
		if spec, ok := r.specs[primaryID]; ok && isEligibleImageSpec(spec) {
			if ig, ok := r.ImageGenerator(primaryID); ok {
				return ig, primaryID, true
			}
		}
	}
	allSpecs := r.Specs()
	for _, spec := range allSpecs {
		if spec.Kind != provenance.KindLocal || !isEligibleImageSpec(spec) {
			continue
		}
		if ig, ok := r.ImageGenerator(spec.ID); ok {
			return ig, spec.ID, true
		}
	}
	for _, spec := range allSpecs {
		if spec.Kind == provenance.KindLocal || !isEligibleImageSpec(spec) {
			continue
		}
		if ig, ok := r.ImageGenerator(spec.ID); ok {
			return ig, spec.ID, true
		}
	}
	return nil, "", false
}

// RuntimeCapacityProber returns a RuntimeCapacityProber (GET /v1/runtime/capacity)
// for id when the backend supports live GPU slot probing (e.g. InsightForge);
// standard Ollama/vLLM/llama.cpp backends use policy.yaml concurrency slots directly.
func (r *Registry) RuntimeCapacityProber(id string) (RuntimeCapacityProber, bool) {
	spec, hasSpec := r.specs[id]
	if hasSpec && !spec.ResolvedCapabilities().RuntimeCapacity {
		return nil, false
	}
	c, ok := r.completers[id]
	if !ok {
		return nil, false
	}
	rcp, ok := c.(RuntimeCapacityProber)
	return rcp, ok
}

// Specs returns all configured ProviderSpecs sorted by provider ID.
func (r *Registry) Specs() []ProviderSpec {
	out := make([]ProviderSpec, 0, len(r.specs))
	for _, s := range r.specs {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
