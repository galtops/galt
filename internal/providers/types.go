// Package providers defines the execution backend contracts for Galt.
//
// Architectural decision (avoiding double tool-looping):
// Stateless HTTP inference APIs (/v1/chat/completions on InsightForge, Ollama,
// or OpenRouter) and stateful headless subscription CLIs (agy, Cursor agent,
// claude) are intentionally modeled as separate interfaces:
//   - TurnCompleter: Galt owns message history, KV-cache prefix bytes, MCP/file
//     tool schemas, structured output schemas, and Turn-2 vision eviction.
//   - TaskDelegator: The external CLI owns its internal agent/file/shell loop;
//     Galt passes a bounded TaskBrief + cached recipe hints and harvests
//     flat-rate subscription capacity without wrapping a tool loop inside a tool loop.
package providers

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

var (
	// ErrProviderDisabled is returned when invoking a provider with enabled=false.
	ErrProviderDisabled = errors.New("providers: provider is disabled")

	// ErrProviderExpired is returned when a subscription provider's expires_at <= now.
	ErrProviderExpired = errors.New("providers: provider subscription has expired")

	// ErrBudgetCapReached is returned when a metered_api provider has reached or
	// exceeded its configured monthly_cap_usd (or monthly_cap_usd <= 0).
	ErrBudgetCapReached = errors.New("providers: monthly metered budget cap reached")

	// ErrAdaptersUnsupported is returned by backends without dynamic
	// llama-server /lora-adapters control.
	ErrAdaptersUnsupported = errors.New("providers: dynamic LoRA adapter control not supported by backend")

	// ErrCommercialModeBlocksCLI is returned when a consumer subscription_cli
	// backend is invoked while commercial_mode is enabled.
	ErrCommercialModeBlocksCLI = errors.New("providers: consumer subscription_cli backends are forbidden in commercial_mode (use metered_api with commercial API keys)")

	// ErrOpenRouterTrainingDisabled is returned when an OpenRouter training-lane
	// provider is invoked while ALLOW_OPENROUTER_TRAINING is false (default).
	ErrOpenRouterTrainingDisabled = errors.New("providers: OpenRouter training lane is disabled (ALLOW_OPENROUTER_TRAINING=false; local-only training active)")

	// ErrOpenRouterTrainingFlagsInvalid is returned when an OpenRouter training-lane
	// call is missing any of the 4 mandatory provider privacy/distillation flags.
	ErrOpenRouterTrainingFlagsInvalid = errors.New("providers: OpenRouter training lane requires provider={enforce_distillable_text:true, data_collection:\"deny\", zdr:true, allow_fallbacks:false}")

	// ErrOpenRouterFallbackLockRequired is returned when OpenRouter `order` or `only`
	// routing is configured without `allow_fallbacks: false`.
	ErrOpenRouterFallbackLockRequired = errors.New("providers: OpenRouter order/only routing requires allow_fallbacks: false")

	// ErrOpenRouterModelNotLicenseCleared is returned when an OpenRouter training-lane
	// request or response uses an unpinned alias or non-permissive model variant.
	ErrOpenRouterModelNotLicenseCleared = errors.New("providers: OpenRouter training lane requires an exact-pinned permissive open-weight model in the license allowlist")

	// ErrUnpaidAPITierBlocked is returned when an unpaid/free API tier is used on
	// a workload requiring verified paid-tier privacy/no-training protections.
	ErrUnpaidAPITierBlocked = errors.New("providers: unpaid/free API tier blocked (active paid billing required to prevent upstream prompt training/review)")

	// ErrZDRRequiredUnsupported is returned when a stateful or non-ZDR endpoint is
	// invoked while require_zdr policy is active.
	ErrZDRRequiredUnsupported = errors.New("providers: stateful or non-ZDR endpoint blocked under require_zdr policy")
)

// Supported commercial/local HTTP wire formats for ProviderSpec.APIFormat.
const (
	APIFormatOpenAICompat      = "openai_compat"
	APIFormatAnthropicMessages = "anthropic_messages"
	APIFormatGoogleGemini      = "google_gemini"
	APIFormatCursorCloudAgents = "cursor_cloud_agents"
)

// Supported routing roles for KindMeteredAPI providers in ProviderSpec.Role.
const (
	RoleShield    = "shield"    // Default cheap burst / quota-shield tier (e.g. OpenRouter / DeepSeek / Gemini Flash)
	RoleArchitect = "architect" // Commercial API frontier tier (e.g. Claude Sonnet/Opus, Gemini Pro, GPT-5/o3, Cursor Cloud API)
)

// TokenUsage reports normalized token consumption across HTTP and CLI backends.
// PromptTokens always represents total input tokens processed (inclusive of CachedTokens).
type TokenUsage struct {
	PromptTokens        int
	OutputTokens        int
	CachedTokens        int
	CacheCreationTokens int
	ReasoningTokens     int
	EstCostUSD          float64
	HasReportedCost     bool // True when upstream JSON explicitly included usage.cost (including 0 on :free models)
	SpendCommitted      bool // True when EstCostUSD was already reserved & reconciled in SQLite providers.spent_month_usd
	Estimated           bool
}

// Backend exposes shared identity and clean-room ToS classification metadata.
type Backend interface {
	ID() string
	Kind() provenance.ProviderKind
	TOSClass() provenance.TOSClass
	DefaultModel() string
}

// ImageURLPart encodes an OpenAI-compatible image_url content block (typically
// a data:image/...;base64,... URI on Turn 1 before Turn-2 local digest eviction).
type ImageURLPart struct {
	URL    string `json:"url"`
	Detail string `json:"detail,omitempty"`
}

// ContentPart represents one element of a multimodal OpenAI chat message.
type ContentPart struct {
	Type     string        `json:"type"` // "text" or "image_url"
	Text     string        `json:"text,omitempty"`
	ImageURL *ImageURLPart `json:"image_url,omitempty"`
}

// ToolCallFunction carries the function name and raw JSON arguments string emitted by a model.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolCall represents a single tool invocation requested by an assistant turn.
type ToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"` // "function"
	Function ToolCallFunction `json:"function"`
}

// ToolFunctionDef defines one callable function schema in an OpenAI tools array.
// Parameters is kept as pre-canonicalized json.RawMessage so sorted JSON Schema
// key bytes remain bit-for-bit identical across turns for KV-cache prefix stability.
type ToolFunctionDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

// ToolDef wraps a ToolFunctionDef in OpenAI's {"type": "function", "function": ...} shape.
type ToolDef struct {
	Type     string          `json:"type"`
	Function ToolFunctionDef `json:"function"`
}

// ResponseJSONSchema specifies a structured output JSON Schema constraint.
type ResponseJSONSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict,omitempty"`
	Schema json.RawMessage `json:"schema"`
}

// ResponseFormat constrains assistant output (e.g. "json_object" or "json_schema").
type ResponseFormat struct {
	Type       string              `json:"type"`
	JSONSchema *ResponseJSONSchema `json:"json_schema,omitempty"`
}

// Message is a single chat message for stateless TurnCompleter requests.
// When Parts is empty, Content serializes as a plain JSON string for universal
// OpenAI/Ollama/InsightForge compatibility; when Parts is non-empty (multimodal
// vision turns), Content serializes as the Parts array.
type Message struct {
	Role       string        `json:"role"`
	Content    string        `json:"-"`
	Parts      []ContentPart `json:"-"`
	Name       string        `json:"name,omitempty"`
	ToolCalls  []ToolCall    `json:"tool_calls,omitempty"`
	ToolCallID string        `json:"tool_call_id,omitempty"`
}

// PlainText returns the textual content of m (concatenating text Parts when multimodal).
func (m Message) PlainText() string {
	if len(m.Parts) == 0 {
		return m.Content
	}
	var out string
	for _, p := range m.Parts {
		if p.Type == "text" && p.Text != "" {
			if out != "" {
				out += "\n"
			}
			out += p.Text
		}
	}
	return out
}

// MarshalJSON encodes Content as a string when Parts is empty, or as an array of
// ContentPart objects when multimodal Parts are present.
func (m Message) MarshalJSON() ([]byte, error) {
	type wireMsg struct {
		Role       string     `json:"role"`
		Content    any        `json:"content"`
		Name       string     `json:"name,omitempty"`
		ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
		ToolCallID string     `json:"tool_call_id,omitempty"`
	}
	var content any = m.Content
	if len(m.Parts) > 0 {
		content = m.Parts
	} else if m.Content == "" && len(m.ToolCalls) > 0 {
		// OpenAI tool-call assistant turns permit empty/null content.
		content = ""
	}
	return json.Marshal(wireMsg{
		Role:       m.Role,
		Content:    content,
		Name:       m.Name,
		ToolCalls:  m.ToolCalls,
		ToolCallID: m.ToolCallID,
	})
}

// UnmarshalJSON decodes both string-valued and array-valued OpenAI message content.
func (m *Message) UnmarshalJSON(data []byte) error {
	var raw struct {
		Role       string          `json:"role"`
		Content    json.RawMessage `json:"content"`
		Name       string          `json:"name,omitempty"`
		ToolCalls  []ToolCall      `json:"tool_calls,omitempty"`
		ToolCallID string          `json:"tool_call_id,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	m.Role = raw.Role
	m.Name = raw.Name
	m.ToolCalls = raw.ToolCalls
	m.ToolCallID = raw.ToolCallID
	m.Content = ""
	m.Parts = nil

	if len(raw.Content) == 0 || string(raw.Content) == "null" {
		return nil
	}
	if raw.Content[0] == '"' {
		return json.Unmarshal(raw.Content, &m.Content)
	}
	if raw.Content[0] == '[' {
		if err := json.Unmarshal(raw.Content, &m.Parts); err != nil {
			return err
		}
		m.Content = m.PlainText()
		return nil
	}
	return nil
}

// TurnRequest specifies one stateless /v1/chat/completions inference turn.
type TurnRequest struct {
	Model          string
	Messages       []Message
	Tools          []ToolDef
	ToolChoice     any // Optional "auto", "none", "required", or specific function object
	ResponseFormat *ResponseFormat
	Temperature    *float64
	MaxTokens      int
	RawPrefix      bool // Requests deterministic KV-cache pass-through (X-InsightForge-Raw: true)
	AutoLease      bool // Requests dual-GPU plane lease on InsightForge (X-InsightForge-Auto-Lease: true)
}

// InsightForgeTelemetry captures optional white-box timing and GPU lease metrics
// returned in InsightForge's x_insightforge response extension.
type InsightForgeTelemetry struct {
	AutoLeased       bool    `json:"auto_leased"`
	DecodeTokPerSec  float64 `json:"decode_tok_per_s"`
	PrefillTokPerSec float64 `json:"prefill_tok_per_s"`
	EvalMS           float64 `json:"eval_ms"`
	PromptEvalMS     float64 `json:"prompt_eval_ms"`
	LoadMS           float64 `json:"load_ms"`
	NumCtx           int     `json:"num_ctx"`
	RawMode          bool    `json:"raw_mode"`
	ResolvedModel    string  `json:"resolved_model"`
	DeskMode         string  `json:"desk_mode"`
}

// OpenRouterProviderPrefs configures OpenRouter's `provider` routing, privacy,
// zero-data-retention (`zdr`), fallback, and distillation-filtering contract.
// Note: Uses current `zdr` boolean exclusively (never deprecated `enforce_zdr`).
type OpenRouterProviderPrefs struct {
	Order                  []string `yaml:"order,omitempty" json:"order,omitempty"`
	Only                   []string `yaml:"only,omitempty" json:"only,omitempty"`
	AllowFallbacks         *bool    `yaml:"allow_fallbacks,omitempty" json:"allow_fallbacks,omitempty"`
	RequireParameters      bool     `yaml:"require_parameters,omitempty" json:"require_parameters,omitempty"`
	DataCollection         string   `yaml:"data_collection,omitempty" json:"data_collection,omitempty"`
	ZDR                    *bool    `yaml:"zdr,omitempty" json:"zdr,omitempty"`
	EnforceDistillableText *bool    `yaml:"enforce_distillable_text,omitempty" json:"enforce_distillable_text,omitempty"`
}

// Clone returns a deep copy of OpenRouterProviderPrefs.
func (p *OpenRouterProviderPrefs) Clone() *OpenRouterProviderPrefs {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.Order) > 0 {
		cp.Order = append([]string(nil), p.Order...)
	}
	if len(p.Only) > 0 {
		cp.Only = append([]string(nil), p.Only...)
	}
	if p.AllowFallbacks != nil {
		v := *p.AllowFallbacks
		cp.AllowFallbacks = &v
	}
	if p.ZDR != nil {
		v := *p.ZDR
		cp.ZDR = &v
	}
	if p.EnforceDistillableText != nil {
		v := *p.EnforceDistillableText
		cp.EnforceDistillableText = &v
	}
	return &cp
}

// TurnResponse contains the assistant reply, tool calls, authoritative resolved
// model name, response-boundary provenance, and normalized token usage from a
// stateless TurnCompleter call.
type TurnResponse struct {
	Text                       string
	ReasoningContent           string
	ToolCalls                  []ToolCall
	FinishReason               string
	Model                      string // Resolved concrete model name (prefers x_insightforge.resolved_model)
	RequestedModel             string
	ServedModelVersion         string
	ServedProvider             string
	OriginClass                provenance.OriginClass
	BillingPrivacyTier         provenance.BillingPrivacyTier
	OpenRouterTrainingVerified bool
	Usage                      TokenUsage
	LatencyMS                  int64
	InsightForge               *InsightForgeTelemetry
}

// TurnCompleter executes stateless HTTP /v1/chat/completions turns.
type TurnCompleter interface {
	Backend
	CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error)
}

// RecipeHint packages a cached solution pattern for prompt injection.
type RecipeHint struct {
	ID              string
	Title           string
	Intent          string
	SolutionPattern string
}

// TaskBrief defines a bounded unit of work delegated to a headless subscription CLI.
type TaskBrief struct {
	SystemGuidance string
	TaskPrompt     string
	RecipeHints    []RecipeHint
	WorkDir        string
	Timeout        time.Duration
	AllowShell     bool // Enabled only when operator explicitly runs --mode apply --shell auto
}

// DelegationResult captures the output and parsed/estimated token telemetry of
// a headless subscription CLI invocation.
type DelegationResult struct {
	Text               string
	Model              string
	DownstreamModel    string // Observable underlying model selected inside the CLI subagent (e.g. agy)
	OriginClass        provenance.OriginClass
	BillingPrivacyTier provenance.BillingPrivacyTier
	ExitCode           int
	Usage              TokenUsage
	LatencyMS          int64
}

// TaskDelegator executes bounded tasks via headless subscription CLIs (os/exec).
type TaskDelegator interface {
	Backend
	DelegateTask(ctx context.Context, brief TaskBrief) (DelegationResult, error)
}

// EmbedPurpose distinguishes search queries from indexed documents for embedding
// models that expect asymmetric task prefixes.
type EmbedPurpose string

const (
	EmbedPurposeDocument EmbedPurpose = "document"
	EmbedPurposeQuery    EmbedPurpose = "query"
)

// EmbedRequest specifies a batch of texts to embed via /v1/embeddings.
type EmbedRequest struct {
	Model   string
	Inputs  []string
	Purpose EmbedPurpose
}

// Embedder generates float32 vector embeddings for hybrid recipe indexing and search.
type Embedder interface {
	Backend
	EmbedModel() string
	Embed(ctx context.Context, req EmbedRequest) ([][]float32, error)
}

// AdapterInfo describes a LoRA adapter registered on a llama-server instance.
type AdapterInfo struct {
	ID    int     `json:"id"`
	Path  string  `json:"path"`
	Scale float32 `json:"scale"`
}

// AdapterLoader is the llama-server GET/POST /lora-adapters dynamic scale
// switching contract alongside standard /v1/chat/completions.
type AdapterLoader interface {
	ListAdapters(ctx context.Context) ([]AdapterInfo, error)
	SetAdapterScales(ctx context.Context, scales map[int]float32) error
}

// ModelLister is an optional capability exposed by OpenAI-compatible HTTP
// backends (GET /v1/models on InsightForge, Ollama, llama-server) for live
// interactive model discovery and slash-command completion.
type ModelLister interface {
	ListModels(ctx context.Context) ([]string, error)
}

// ModelContextInfo reports a model's live or configured effective context window
// (allocated KV-cache num_ctx) alongside optional native/dual-GPU capacities.
type ModelContextInfo struct {
	ProviderID             string `json:"provider_id"`
	Model                  string `json:"model"`
	ResolvedModel          string `json:"resolved_model,omitempty"`
	EffectiveContextTokens int    `json:"effective_context_tokens"`
	NativeContextTokens    int    `json:"native_context_tokens,omitempty"`
	DualGPUContextTokens   int    `json:"dual_gpu_context_tokens,omitempty"`
	DualGPUActive          bool   `json:"dual_gpu_active,omitempty"`
	Source                 string `json:"source"`
}

// ContextDetector probes a live HTTP inference backend (InsightForge /v1/tokenizer,
// OpenAI/vLLM/OpenRouter /v1/models, llama-server /props, or Ollama /api/show)
// to discover a model's effective context window for automatic compaction tuning.
type ContextDetector interface {
	DetectModelContext(ctx context.Context, model string) (ModelContextInfo, error)
}
