package providers

import (
	"fmt"
	"strings"

	"github.com/galtops/galt/internal/provenance"
)

// Canonical open-source & commercial inference backend profile identifiers.
const (
	BackendAuto            = ""
	BackendOllama          = "ollama"
	BackendVLLM            = "vllm"
	BackendLlamaCPP        = "llama_cpp"
	BackendSGLang          = "sglang"
	BackendLMStudio        = "lmstudio"
	BackendLocalAI         = "localai"
	BackendLiteLLM         = "litellm"
	BackendGaltForge       = "galtforge"
	BackendInsightForge    = "insightforge"
	BackendOpenAICompat    = "openai_compat"
	BackendAnthropic       = "anthropic"
	BackendGemini          = "google_gemini"
	BackendCursorCloud     = "cursor_cloud"
	BackendCLI             = "subscription_cli"
	BackendUserCLIDelegate = "user_cli_delegate"
)

// ProviderCapabilities declares which standardized and extended HTTP endpoints
// a configured inference backend supports. Pointer fields in YAML allow explicit
// per-provider overrides (e.g. enabling `images: true` on a self-hosted LiteLLM
// or LocalAI gateway) while nil fields auto-resolve from the backend profile.
type ProviderCapabilities struct {
	ChatCompletions *bool `yaml:"chat_completions,omitempty" json:"chat_completions"`
	ToolCalling     *bool `yaml:"tool_calling,omitempty" json:"tool_calling"`
	Embeddings      *bool `yaml:"embeddings,omitempty" json:"embeddings"`
	ModelListing    *bool `yaml:"model_listing,omitempty" json:"model_listing"`
	Images          *bool `yaml:"images,omitempty" json:"images"`
	LoRAAdapters    *bool `yaml:"lora_adapters,omitempty" json:"lora_adapters"`
	TokenizeOracle  *bool `yaml:"tokenize_oracle,omitempty" json:"tokenize_oracle"`
	VisionDigest    *bool `yaml:"vision_digest,omitempty" json:"vision_digest"`
	RemoteDiagrams  *bool `yaml:"remote_diagrams,omitempty" json:"remote_diagrams"`
	RuntimeCapacity *bool `yaml:"runtime_capacity,omitempty" json:"runtime_capacity"`
	DualGPULease    *bool `yaml:"dual_gpu_lease,omitempty" json:"dual_gpu_lease"`
}

// ResolvedCapabilities holds concrete boolean flags and commercial tier/seat
// governance metadata for a configured provider.
type ResolvedCapabilities struct {
	Backend         string                   `json:"backend"`
	CommercialTier  string                   `json:"commercial_tier"`
	OriginClass     string                   `json:"origin_class,omitempty"`
	PrivacyTier     string                   `json:"privacy_tier,omitempty"`
	RetentionCaveat string                   `json:"retention_caveat,omitempty"`
	MaxConcurrency  int                      `json:"max_concurrency,omitempty"`
	SeatPolicy      string                   `json:"seat_policy,omitempty"`
	Compliance      *CLIComplianceDescriptor `json:"compliance,omitempty"`
	ChatCompletions bool                     `json:"chat_completions"`
	ToolCalling     bool                     `json:"tool_calling"`
	Embeddings      bool                     `json:"embeddings"`
	ModelListing    bool                     `json:"model_listing"`
	Images          bool                     `json:"images"`
	LoRAAdapters    bool                     `json:"lora_adapters"`
	TokenizeOracle  bool                     `json:"tokenize_oracle"`
	VisionDigest    bool                     `json:"vision_digest"`
	RemoteDiagrams  bool                     `json:"remote_diagrams"`
	RuntimeCapacity bool                     `json:"runtime_capacity"`
	DualGPULease    bool                     `json:"dual_gpu_lease"`
}

// SummaryTags returns a compact human-readable list of active capabilities plus
// Galt's built-in client-side fallbacks when an optional backend feature is absent.
func (rc ResolvedCapabilities) SummaryTags() string {
	var tags []string
	if rc.CommercialTier == CommercialTier2UserCLIDelegate {
		tags = append(tags, "cli-delegate")
	}
	if rc.ChatCompletions {
		tags = append(tags, "chat")
	}
	if rc.ToolCalling {
		tags = append(tags, "tools")
	}
	if rc.Embeddings {
		tags = append(tags, "embeddings")
	}
	if rc.ModelListing {
		tags = append(tags, "models")
	}
	if rc.Images {
		tags = append(tags, "images")
	}
	if rc.LoRAAdapters {
		tags = append(tags, "lora-hotswap")
	}
	if rc.TokenizeOracle {
		tags = append(tags, "tokenize-oracle")
	} else if rc.ChatCompletions {
		tags = append(tags, "bpe-local")
	}
	if rc.VisionDigest {
		tags = append(tags, "vision-digest")
	}
	if rc.RemoteDiagrams {
		tags = append(tags, "diagrams(remote+builtin)")
	} else {
		tags = append(tags, "diagrams(builtin)")
	}
	if rc.RuntimeCapacity {
		tags = append(tags, "capacity-probe")
	}
	if rc.DualGPULease {
		tags = append(tags, "dual-gpu-lease")
	}
	if rc.SeatPolicy != "" {
		tags = append(tags, "seat:"+rc.SeatPolicy)
	}
	return strings.Join(tags, ",")
}

// EffectiveBackend resolves the normalized backend flavor for p without forcing
// vendor lock-in: explicit `backend:` wins; otherwise inferred from api_format,
// well-known default ports/hosts, or InsightForge headers.
func (p ProviderSpec) EffectiveBackend() string {
	if p.Kind == provenance.KindUserCLIDelegate {
		return BackendUserCLIDelegate
	}
	if p.Kind == provenance.KindSubscriptionCLI {
		return BackendCLI
	}
	switch p.EffectiveAPIFormat() {
	case APIFormatAnthropicMessages:
		return BackendAnthropic
	case APIFormatGoogleGemini:
		return BackendGemini
	case APIFormatCursorCloudAgents:
		return BackendCursorCloud
	}

	raw := strings.ToLower(strings.TrimSpace(p.Backend))
	switch raw {
	case "ollama":
		return BackendOllama
	case "vllm":
		return BackendVLLM
	case "llama_cpp", "llamacpp", "llama.cpp", "llama-server":
		return BackendLlamaCPP
	case "sglang":
		return BackendSGLang
	case "lmstudio", "lm_studio", "lm-studio":
		return BackendLMStudio
	case "localai", "local_ai":
		return BackendLocalAI
	case "litellm", "lite_llm":
		return BackendLiteLLM
	case "galtforge", "galt_forge", "galt-forge":
		return BackendGaltForge
	case "insightforge":
		return BackendInsightForge
	case "openai", "openai_compat":
		return BackendOpenAICompat
	}

	idLower := strings.ToLower(strings.TrimSpace(p.ID))
	urlLower := strings.ToLower(strings.TrimSpace(p.BaseURL))
	for k := range p.Headers {
		kl := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(kl, "x-galtforge-") {
			return BackendGaltForge
		}
		if strings.HasPrefix(kl, "x-insightforge-") {
			return BackendInsightForge
		}
	}
	switch {
	case strings.Contains(idLower, "galtforge") || strings.Contains(urlLower, "galtforge"):
		return BackendGaltForge
	case strings.Contains(idLower, "insightforge") || strings.Contains(urlLower, "insightforge"):
		return BackendInsightForge
	case strings.Contains(idLower, "ollama") || strings.Contains(urlLower, ":11434"):
		return BackendOllama
	case strings.Contains(idLower, "vllm"):
		return BackendVLLM
	case strings.Contains(idLower, "llama_cpp") || strings.Contains(idLower, "llamacpp") || strings.Contains(idLower, "llama-server"):
		return BackendLlamaCPP
	case strings.Contains(idLower, "sglang"):
		return BackendSGLang
	case strings.Contains(idLower, "lmstudio") || strings.Contains(urlLower, ":1234"):
		return BackendLMStudio
	case strings.Contains(idLower, "localai"):
		return BackendLocalAI
	case strings.Contains(idLower, "litellm"):
		return BackendLiteLLM
	default:
		return BackendOpenAICompat
	}
}

// CommercialTier classifies p under the 3-tier commercial execution policy.
func (p ProviderSpec) CommercialTier() string {
	switch {
	case p.Kind == provenance.KindLocal:
		return CommercialTier1Local
	case provenance.IsCLIDelegateKind(p.Kind):
		return CommercialTier2UserCLIDelegate
	default:
		return CommercialTier3BYOKAPI
	}
}

// ResolvedCapabilities merges backend-profile defaults with any explicit user
// `capabilities:` overrides in providers.yaml.
func (p ProviderSpec) ResolvedCapabilities() ResolvedCapabilities {
	backend := p.EffectiveBackend()
	isCLI := provenance.IsCLIDelegateKind(p.Kind)
	rc := ResolvedCapabilities{
		Backend:         backend,
		CommercialTier:  p.CommercialTier(),
		OriginClass:     string(p.EffectiveOriginClass()),
		PrivacyTier:     string(p.EffectiveBillingPrivacyTier(p.DefaultModel)),
		RetentionCaveat: describeProviderRetentionCaveat(p),
		ChatCompletions: !isCLI && p.EffectiveAPIFormat() != APIFormatCursorCloudAgents,
		ToolCalling:     !isCLI && p.EffectiveAPIFormat() != APIFormatCursorCloudAgents,
		Embeddings:      strings.TrimSpace(p.EmbedModel) != "",
		ModelListing:    !isCLI,
	}
	if isCLI {
		comp := DescribeCLICompliance(p.ID, p.Command)
		rc.Compliance = &comp
	}

	urlLower := strings.ToLower(strings.TrimSpace(p.BaseURL))
	idLower := strings.ToLower(strings.TrimSpace(p.ID))

	switch backend {
	case BackendGaltForge, BackendInsightForge:
		rc.Embeddings = true
		rc.Images = true
		rc.TokenizeOracle = true
		rc.VisionDigest = true
		rc.RemoteDiagrams = true
		rc.RuntimeCapacity = true
		rc.DualGPULease = true
	case BackendLlamaCPP:
		rc.LoRAAdapters = true
	case BackendLocalAI:
		rc.Embeddings = true
		rc.Images = true
	case BackendOpenAICompat:
		if strings.Contains(urlLower, "api.openai.com") || strings.Contains(idLower, "openai") || strings.Contains(idLower, "chatgpt") {
			rc.Images = true
		}
	}

	if c := p.Capabilities; c != nil {
		applyBoolOverride(&rc.ChatCompletions, c.ChatCompletions)
		applyBoolOverride(&rc.ToolCalling, c.ToolCalling)
		applyBoolOverride(&rc.Embeddings, c.Embeddings)
		applyBoolOverride(&rc.ModelListing, c.ModelListing)
		applyBoolOverride(&rc.Images, c.Images)
		applyBoolOverride(&rc.LoRAAdapters, c.LoRAAdapters)
		applyBoolOverride(&rc.TokenizeOracle, c.TokenizeOracle)
		applyBoolOverride(&rc.VisionDigest, c.VisionDigest)
		applyBoolOverride(&rc.RemoteDiagrams, c.RemoteDiagrams)
		applyBoolOverride(&rc.RuntimeCapacity, c.RuntimeCapacity)
		applyBoolOverride(&rc.DualGPULease, c.DualGPULease)
	}
	return rc
}

// ResolvedCapabilitiesWithPolicy enriches ResolvedCapabilities with active
// commercial_mode seat-lock status and effective concurrency ceilings for IT/security audit.
func (p ProviderSpec) ResolvedCapabilitiesWithPolicy(commercialMode bool, cliAllowedByPolicy bool, maxConc int) ResolvedCapabilities {
	rc := p.ResolvedCapabilities()
	rc.MaxConcurrency = maxConc
	if provenance.IsCLIDelegateKind(p.Kind) {
		if commercialMode {
			rc.Backend = BackendUserCLIDelegate
			if !cliAllowedByPolicy {
				rc.MaxConcurrency = 0
				rc.SeatPolicy = "blocked(opt-in_allow_user_cli_delegate_required)"
			} else if isCI, ciVar := DetectCIEnvironment(); isCI {
				rc.MaxConcurrency = 0
				rc.SeatPolicy = fmt.Sprintf("blocked(seat-lock:%s)", ciVar)
			} else {
				rc.MaxConcurrency = 1
				rc.SeatPolicy = "1-human-1-seat(TTY+[ESCALATE]-only,cap=1,no-train)"
			}
		} else {
			if rc.MaxConcurrency <= 0 {
				rc.MaxConcurrency = 1
			}
			rc.SeatPolicy = "personal_dogfooding"
		}
		return rc
	}
	if p.Kind == provenance.KindLocal {
		rc.SeatPolicy = "tier1_local_oss"
		return rc
	}
	if p.BYOK {
		rc.SeatPolicy = "tier3_byok_api(CI/daemon/fan-out_ready)"
	} else {
		rc.SeatPolicy = "tier3_metered_api(CI/daemon/fan-out_ready)"
	}
	return rc
}

func describeProviderRetentionCaveat(p ProviderSpec) string {
	switch p.EffectiveAPIFormat() {
	case APIFormatGoogleGemini:
		return "Gemini Paid Services require an active Cloud Billing account (unpaid AI Studio tier outside EEA/UK/CH permits model training and human review); Managed Agents / Live API do not support ZDR."
	case APIFormatAnthropicMessages:
		return "Anthropic commercial API does not train on customer prompts by default, but Covered Models retain data up to 30 days even under ZDR addenda."
	case APIFormatCursorCloudAgents:
		return "Stateful remote VM repository agent (POST /v0/agents + GET /v0/agents/{id}/conversation); not compatible with strict zero-data-retention (ZDR)."
	}
	if p.IsOpenRouterEndpoint() {
		if p.OpenRouterTrainingLane {
			return "Opt-in OpenRouter open-weight lane (requires ALLOW_OPENROUTER_TRAINING=true + enforce_distillable_text=true, data_collection=deny, zdr=true, allow_fallbacks=false + pinned SPDX model)."
		}
		return "OpenRouter multi-provider aggregator (defaults data_collection=deny on non-free routes; closed/unpinned routes locked to training_eligible=false)."
	}
	if p.IsAgyCLI() {
		return "Consumer/Workspace Antigravity subagent CLI (single-user workspace subagent only; 1-seat lock + 403 fail-stop; training_eligible=false)."
	}
	return ""
}

func applyBoolOverride(dst *bool, override *bool) {
	if override != nil {
		*dst = *override
	}
}
