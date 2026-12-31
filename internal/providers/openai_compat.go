package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/provenance"
)

const maxHTTPResponseBytes = 8 << 20 // 8 MiB response ceiling

// Default dual-GPU-only models on InsightForge that require X-InsightForge-Auto-Lease.
// Single-GPU-capable models (such as qwen3.8:27b at 24k ctx, qwen3.5:9b, gpt-oss:20b)
// intentionally stay off this default map so 2 single-GPU slots can run concurrently
// without forcing an exclusive dual-GPU lease.
var defaultDualGPUModels = map[string]struct{}{
	"qwen3.6:35b":                      {},
	"qwen3.8:27b-q5":                   {},
	"gemma4:26b":                       {},
	"huihui_ai/qwen3.8-abliterated:q5": {},
	"coder-moe":                        {},
	"coder-deep":                       {},
	"multimodal":                       {},
	"uncensored-deep":                  {},
}

// IsDefaultDualGPUModel reports whether model is a known dual-GPU-only checkpoint
// by default when no live /v1/tokenizer metadata overrides it.
func IsDefaultDualGPUModel(model string) bool {
	_, ok := defaultDualGPUModels[strings.ToLower(strings.TrimSpace(model))]
	return ok
}

// OpenAICompatConfig configures an OpenAI-compatible /v1 client for Ollama, OpenRouter, OpenAI, or GaltForge.
type OpenAICompatConfig struct {
	ID                     string
	Backend                string
	Kind                   provenance.ProviderKind
	TOSClass               provenance.TOSClass
	OriginClass            provenance.OriginClass
	PrivacyTier            provenance.BillingPrivacyTier
	RequireZDR             bool
	OpenRouterTrainingLane bool
	OpenRouterPrefs        *OpenRouterProviderPrefs
	ProvenancePolicy       provenance.Policy
	Enabled                bool
	BaseURL                string
	APIKey                 string
	APIKeyEnv              string
	ImagesAPIKey           string
	ImagesAPIKeyEnv        string
	DefaultModel           string
	EmbedModel             string
	DualGPUModels          []string
	RawPrefixHeader        string
	AutoLeaseHeader        string
	Headers                map[string]string
	HTTPClient             *http.Client
}

// OpenAICompatClient implements TurnCompleter, Embedder, and the Phase 2 AdapterLoader seam.
type OpenAICompatClient struct {
	cfg        OpenAICompatConfig
	baseURL    string
	httpClient *http.Client
	dualModels map[string]struct{}
	lora       *LlamaServerAdapterClient
}

// NewOpenAICompatClient constructs a stateless HTTP /v1 client.
func NewOpenAICompatClient(cfg OpenAICompatConfig) (*OpenAICompatClient, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		return nil, errors.New("openai_compat: provider id is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		return nil, fmt.Errorf("openai_compat (%s): base_url is required", cfg.ID)
	}
	if cfg.Kind == "" {
		cfg.Kind = provenance.KindLocal
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSOpenPermissive
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 180 * time.Second}
	}
	dm := make(map[string]struct{}, len(defaultDualGPUModels)+len(cfg.DualGPUModels))
	for k := range defaultDualGPUModels {
		dm[k] = struct{}{}
	}
	for _, m := range cfg.DualGPUModels {
		if trimmed := strings.ToLower(strings.TrimSpace(m)); trimmed != "" {
			dm[trimmed] = struct{}{}
		}
	}
	loraClient, _ := NewLlamaServerAdapterClientWithConfig(LlamaServerAdapterConfig{
		ProviderID: cfg.ID,
		BaseURL:    base,
		APIKey:     cfg.APIKey,
		APIKeyEnv:  cfg.APIKeyEnv,
		Headers:    cfg.Headers,
		HTTPClient: hc,
	})
	return &OpenAICompatClient{
		cfg:        cfg,
		baseURL:    base,
		httpClient: hc,
		dualModels: dm,
		lora:       loraClient,
	}, nil
}

func (c *OpenAICompatClient) ID() string                    { return c.cfg.ID }
func (c *OpenAICompatClient) Kind() provenance.ProviderKind { return c.cfg.Kind }
func (c *OpenAICompatClient) TOSClass() provenance.TOSClass { return c.cfg.TOSClass }
func (c *OpenAICompatClient) DefaultModel() string          { return c.cfg.DefaultModel }
func (c *OpenAICompatClient) EmbedModel() string            { return c.cfg.EmbedModel }

type chatCompletionPayload struct {
	Model               string                   `json:"model"`
	Messages            []Message                `json:"messages"`
	Tools               []ToolDef                `json:"tools,omitempty"`
	ToolChoice          any                      `json:"tool_choice,omitempty"`
	ResponseFormat      *ResponseFormat          `json:"response_format,omitempty"`
	Provider            *OpenRouterProviderPrefs `json:"provider,omitempty"`
	Temperature         *float64                 `json:"temperature,omitempty"`
	MaxTokens           int                      `json:"max_tokens,omitempty"`
	MaxCompletionTokens int                      `json:"max_completion_tokens,omitempty"`
	Stream              bool                     `json:"stream"`
}

type chatCompletionWireResp struct {
	ID                string `json:"id"`
	Model             string `json:"model"`
	Provider          string `json:"provider,omitempty"`
	SystemFingerprint string `json:"system_fingerprint,omitempty"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role             string     `json:"role"`
			Content          string     `json:"content"`
			ReasoningContent string     `json:"reasoning_content"`
			Reasoning        string     `json:"reasoning"`
			ToolCalls        []ToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int      `json:"prompt_tokens"`
		CompletionTokens    int      `json:"completion_tokens"`
		TotalTokens         int      `json:"total_tokens"`
		Cost                *float64 `json:"cost"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
	XGaltForge    *InsightForgeTelemetry `json:"x_galtforge,omitempty"`
	XInsightForge *InsightForgeTelemetry `json:"x_insightforge,omitempty"`
}

// CompleteTurn executes one stateless POST /v1/chat/completions turn.
func (c *OpenAICompatClient) CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error) {
	if !c.cfg.Enabled {
		return TurnResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(c.cfg.DefaultModel)
	}
	if model == "" {
		return TurnResponse{}, fmt.Errorf("openai_compat (%s): model is required", c.cfg.ID)
	}
	if len(req.Messages) == 0 {
		return TurnResponse{}, fmt.Errorf("openai_compat (%s): at least one message is required", c.cfg.ID)
	}

	toolChoice := req.ToolChoice
	if len(req.Tools) > 0 && toolChoice == nil {
		toolChoice = "auto"
	}
	orPrefs, orTrainingVerified, err := c.buildAndValidateOpenRouterPrefs(model, len(req.Tools) > 0 || req.ResponseFormat != nil)
	if err != nil {
		return TurnResponse{}, err
	}

	maxTokens := req.MaxTokens
	maxCompTokens := 0
	temp := req.Temperature
	if requiresOpenAIMaxCompletionTokens(c.baseURL, model) {
		maxCompTokens = maxTokens
		maxTokens = 0
		if isOpenAIReasoningOnlyTempModel(model) {
			temp = nil
		}
	}

	payload := chatCompletionPayload{
		Model:               model,
		Messages:            req.Messages,
		Tools:               req.Tools,
		ToolChoice:          toolChoice,
		ResponseFormat:      req.ResponseFormat,
		Provider:            orPrefs,
		Temperature:         temp,
		MaxTokens:           maxTokens,
		MaxCompletionTokens: maxCompTokens,
		Stream:              false,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return TurnResponse{}, fmt.Errorf("marshal chat completion request: %w", err)
	}

	respBytes, statusCode, latencyMS, err := c.doPostWithGatewayRetry(ctx, "/chat/completions", bodyBytes, model, req.RawPrefix, req.AutoLease)
	if err != nil {
		return TurnResponse{}, err
	}
	if statusCode < 200 || statusCode >= 300 {
		return TurnResponse{}, fmt.Errorf("openai_compat (%s) HTTP %d: %s", c.cfg.ID, statusCode, trimExcerpt(string(respBytes), 400))
	}

	var wire chatCompletionWireResp
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return TurnResponse{}, fmt.Errorf("decode chat completion json: %w", err)
	}
	if len(wire.Choices) == 0 {
		return TurnResponse{}, fmt.Errorf("openai_compat (%s): response contained zero choices", c.cfg.ID)
	}

	content := wire.Choices[0].Message.Content
	reasoning := strings.TrimSpace(wire.Choices[0].Message.ReasoningContent)
	if reasoning == "" {
		reasoning = strings.TrimSpace(wire.Choices[0].Message.Reasoning)
	}
	cleanContent, inlineReasoning := extractAndStripThinkBlocks(content)
	content = cleanContent
	if inlineReasoning != "" {
		if reasoning == "" {
			reasoning = inlineReasoning
		} else if !strings.Contains(reasoning, inlineReasoning) {
			reasoning = reasoning + "\n\n" + inlineReasoning
		}
	}

	companionMeta := wire.XGaltForge
	if companionMeta == nil {
		companionMeta = wire.XInsightForge
	}
	resolvedModel := strings.TrimSpace(wire.Model)
	if companionMeta != nil && strings.TrimSpace(companionMeta.ResolvedModel) != "" {
		resolvedModel = strings.TrimSpace(companionMeta.ResolvedModel)
	}
	if resolvedModel == "" {
		resolvedModel = model
	}

	// Post-flight fail-closed check on the OpenRouter open-weight training lane:
	// verify the actual served model ID returned by OpenRouter still matches the
	// exact-pinned permissive SPDX allowlist (never trust best-effort routing alone).
	if c.cfg.OpenRouterTrainingLane {
		if _, _, ok := provenance.ClassifyPinnedOpenRouterTrainingModel(resolvedModel, c.cfg.ProvenancePolicy); !ok {
			return TurnResponse{}, fmt.Errorf("%w: upstream served %q (requested %q)", ErrOpenRouterModelNotLicenseCleared, resolvedModel, model)
		}
	}

	var reportedCost float64
	hasReportedCost := false
	if wire.Usage.Cost != nil && !math.IsNaN(*wire.Usage.Cost) && !math.IsInf(*wire.Usage.Cost, 0) && *wire.Usage.Cost >= 0 {
		reportedCost = *wire.Usage.Cost
		hasReportedCost = true
	}

	servedVer := resolvedModel
	if fp := strings.TrimSpace(wire.SystemFingerprint); fp != "" && !strings.Contains(servedVer, "@") {
		servedVer = servedVer + "@" + fp
	}
	effOrigin, effPrivacy := c.resolveResponseProvenance(model, orPrefs, orTrainingVerified)

	return TurnResponse{
		Text:                       strings.TrimSpace(content),
		ReasoningContent:           strings.TrimSpace(reasoning),
		ToolCalls:                  wire.Choices[0].Message.ToolCalls,
		FinishReason:               strings.TrimSpace(wire.Choices[0].FinishReason),
		Model:                      resolvedModel,
		RequestedModel:             model,
		ServedModelVersion:         servedVer,
		ServedProvider:             strings.TrimSpace(wire.Provider),
		OriginClass:                effOrigin,
		BillingPrivacyTier:         effPrivacy,
		OpenRouterTrainingVerified: orTrainingVerified,
		Usage: TokenUsage{
			PromptTokens:    wire.Usage.PromptTokens,
			OutputTokens:    wire.Usage.CompletionTokens,
			CachedTokens:    wire.Usage.PromptTokensDetails.CachedTokens,
			ReasoningTokens: wire.Usage.CompletionTokensDetails.ReasoningTokens,
			EstCostUSD:      reportedCost,
			HasReportedCost: hasReportedCost,
			Estimated:       false,
		},
		LatencyMS:    latencyMS,
		InsightForge: companionMeta,
	}, nil
}

func (c *OpenAICompatClient) isOpenRouterEndpoint() bool {
	lowURL := strings.ToLower(c.baseURL)
	lowID := strings.ToLower(strings.TrimSpace(c.cfg.ID))
	return c.cfg.OpenRouterTrainingLane ||
		c.cfg.OpenRouterPrefs != nil ||
		strings.Contains(lowURL, "openrouter.ai") ||
		lowID == "openrouter" ||
		strings.HasPrefix(lowID, "openrouter_") ||
		strings.HasPrefix(lowID, "openrouter-")
}

func (c *OpenAICompatClient) buildAndValidateOpenRouterPrefs(model string, needsParamSupport bool) (*OpenRouterProviderPrefs, bool, error) {
	if c.cfg.OpenRouterTrainingLane {
		if err := ValidateOpenRouterRuntimeCall(c.cfg.OpenRouterPrefs, true, model, c.cfg.ProvenancePolicy); err != nil {
			return nil, false, fmt.Errorf("openai_compat (%s): %w", c.cfg.ID, err)
		}
		prefs := c.cfg.OpenRouterPrefs.Clone()
		if needsParamSupport {
			prefs.RequireParameters = true
		}
		return prefs, true, nil
	}

	if !c.isOpenRouterEndpoint() {
		if c.cfg.RequireZDR && c.cfg.PrivacyTier == provenance.PrivacyUnpaidConsumer {
			return nil, false, fmt.Errorf("openai_compat (%s): %w", c.cfg.ID, ErrUnpaidAPITierBlocked)
		}
		return nil, false, nil
	}

	if err := ValidateOpenRouterStructurePrefs(c.cfg.OpenRouterPrefs, false); err != nil {
		return nil, false, fmt.Errorf("openai_compat (%s): %w", c.cfg.ID, err)
	}
	isFree := isOpenRouterFreeModel(model)
	if isFree && (c.cfg.RequireZDR || c.cfg.PrivacyTier == provenance.PrivacyPaidZDR ||
		(c.cfg.OpenRouterPrefs != nil && ((c.cfg.OpenRouterPrefs.ZDR != nil && *c.cfg.OpenRouterPrefs.ZDR) ||
			strings.EqualFold(strings.TrimSpace(c.cfg.OpenRouterPrefs.DataCollection), "deny")))) {
		return nil, false, fmt.Errorf("openai_compat (%s): %w (%q cannot satisfy ZDR / data_collection=deny)", c.cfg.ID, ErrUnpaidAPITierBlocked, model)
	}

	var prefs *OpenRouterProviderPrefs
	if c.cfg.OpenRouterPrefs != nil {
		prefs = c.cfg.OpenRouterPrefs.Clone()
	}
	// On live openrouter.ai runtime routes (or when ZDR/params are active), enforce
	// `data_collection: "deny"` by default on paid routes so OpenRouter's platform
	// default (`data_collection: "allow"`) never silently logs workspace code.
	onOpenRouterCloud := strings.Contains(strings.ToLower(c.baseURL), "openrouter.ai")
	if onOpenRouterCloud || c.cfg.RequireZDR || prefs != nil {
		if prefs == nil {
			prefs = &OpenRouterProviderPrefs{}
		}
		if strings.TrimSpace(prefs.DataCollection) == "" && !isFree {
			prefs.DataCollection = "deny"
		}
		if c.cfg.RequireZDR {
			t := true
			prefs.ZDR = &t
			prefs.DataCollection = "deny"
		}
		if needsParamSupport {
			prefs.RequireParameters = true
		}
	}
	return prefs, false, nil
}

func (c *OpenAICompatClient) resolveResponseProvenance(
	requestedModel string,
	prefs *OpenRouterProviderPrefs,
	orTrainingVerified bool,
) (provenance.OriginClass, provenance.BillingPrivacyTier) {
	oc := c.cfg.OriginClass
	if oc == "" {
		switch {
		case c.cfg.Kind == provenance.KindLocal:
			oc = provenance.OriginLocalOllama
		case orTrainingVerified:
			oc = provenance.OriginOpenRouterOpenWeight
		case c.isOpenRouterEndpoint():
			oc = provenance.OriginOpenRouterClosed
		default:
			oc = provenance.OriginPaidAPIFirstParty
		}
	} else if c.cfg.OpenRouterTrainingLane && !orTrainingVerified {
		oc = provenance.OriginOpenRouterClosed
	}

	bpt := c.cfg.PrivacyTier
	if isOpenRouterFreeModel(requestedModel) {
		bpt = provenance.PrivacyUnpaidConsumer
	}
	if bpt == "" {
		switch {
		case oc == provenance.OriginLocalOllama:
			bpt = provenance.PrivacyLocal
		case orTrainingVerified || (prefs != nil && prefs.ZDR != nil && *prefs.ZDR && strings.EqualFold(prefs.DataCollection, "deny")):
			bpt = provenance.PrivacyPaidZDR
		default:
			bpt = provenance.PrivacyPaidStandard
		}
	}
	return oc, bpt
}

type embedWireReq struct {
	Model          string   `json:"model"`
	Input          []string `json:"input"`
	EncodingFormat string   `json:"encoding_format,omitempty"`
}

type embedWireResp struct {
	Model string `json:"model"`
	Data  []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
}

// Embed generates float32 vector embeddings via POST /v1/embeddings.
func (c *OpenAICompatClient) Embed(ctx context.Context, req EmbedRequest) ([][]float32, error) {
	if !c.cfg.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if len(req.Inputs) == 0 {
		return nil, nil
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(c.cfg.EmbedModel)
	}
	if model == "" {
		return nil, fmt.Errorf("openai_compat (%s): embed_model is required", c.cfg.ID)
	}

	inputs := prepareEmbeddingInputs(model, req.Inputs, req.Purpose)
	bodyBytes, err := json.Marshal(embedWireReq{
		Model:          model,
		Input:          inputs,
		EncodingFormat: "float",
	})
	if err != nil {
		return nil, fmt.Errorf("marshal embeddings request: %w", err)
	}

	respBytes, statusCode, _, err := c.doPostWithGatewayRetry(ctx, "/embeddings", bodyBytes, model, false, false)
	if err != nil {
		return nil, err
	}
	if statusCode < 200 || statusCode >= 300 {
		return nil, fmt.Errorf("openai_compat (%s) embeddings HTTP %d: %s", c.cfg.ID, statusCode, trimExcerpt(string(respBytes), 400))
	}

	var wire embedWireResp
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return nil, fmt.Errorf("decode embeddings json: %w", err)
	}
	if len(wire.Data) != len(req.Inputs) {
		return nil, fmt.Errorf("openai_compat (%s): requested %d embeddings, got %d", c.cfg.ID, len(req.Inputs), len(wire.Data))
	}

	sort.Slice(wire.Data, func(i, j int) bool { return wire.Data[i].Index < wire.Data[j].Index })
	out := make([][]float32, len(wire.Data))
	for i, d := range wire.Data {
		if len(d.Embedding) == 0 {
			return nil, fmt.Errorf("openai_compat (%s): empty embedding at index %d", c.cfg.ID, i)
		}
		out[i] = d.Embedding
	}
	return out, nil
}

// ListAdapters queries llama-server GET /lora-adapters on the live provider endpoint,
// returning ErrAdaptersUnsupported when the backend is disabled or lacks /lora-adapters.
func (c *OpenAICompatClient) ListAdapters(ctx context.Context) ([]AdapterInfo, error) {
	if !c.cfg.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if c.lora == nil {
		return nil, ErrAdaptersUnsupported
	}
	return c.lora.ListAdapters(ctx)
}

type listModelsWireResp struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
	Models []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"models"`
}

// ListModels queries GET /v1/models on the OpenAI-compatible endpoint and returns
// non-embedding model identifiers for interactive `/model <space>` autocomplete.
func (c *OpenAICompatClient) ListModels(ctx context.Context) ([]string, error) {
	if !c.cfg.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/models", nil)
	if err != nil {
		return nil, fmt.Errorf("build models request: %w", err)
	}
	c.applyHeaders(httpReq, "", false, false)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("get %s/models: %w", c.baseURL, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read models response: %w", err)
	}
	if len(respBytes) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("openai_compat (%s): models response exceeded %d bytes", c.cfg.ID, maxHTTPResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openai_compat (%s) models HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 400))
	}

	var wire listModelsWireResp
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return nil, fmt.Errorf("decode models json: %w", err)
	}

	seen := make(map[string]struct{})
	var out []string
	addID := func(raw string) {
		id := strings.TrimSpace(raw)
		if id == "" || strings.Contains(strings.ToLower(id), "embed") {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, d := range wire.Data {
		addID(d.ID)
	}
	for _, m := range wire.Models {
		if strings.TrimSpace(m.ID) != "" {
			addID(m.ID)
		} else {
			addID(m.Name)
		}
	}
	return out, nil
}

// SetAdapterScales updates LoRA adapter scale weights via llama-server POST /lora-adapters.
func (c *OpenAICompatClient) SetAdapterScales(ctx context.Context, scales map[int]float32) error {
	if !c.cfg.Enabled {
		return fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if c.lora == nil {
		return ErrAdaptersUnsupported
	}
	return c.lora.SetAdapterScales(ctx, scales)
}

func (c *OpenAICompatClient) applyHeaders(req *http.Request, model string, rawPrefix bool, autoLease bool) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	effKey := ResolveBYOKKey(req.Context(), c.cfg.ID, c.cfg.APIKeyEnv, APIFormatOpenAICompat, c.baseURL, c.cfg.APIKey)
	if effKey != "" {
		req.Header.Set("Authorization", "Bearer "+effKey)
	}
	if rawPrefix {
		if hdr := c.effectiveRawPrefixHeader(); hdr != "" {
			req.Header.Set(hdr, "true")
		}
	}
	_, isDual := c.dualModels[strings.ToLower(strings.TrimSpace(model))]
	if autoLease || isDual {
		if hdr := c.effectiveAutoLeaseHeader(); hdr != "" {
			req.Header.Set(hdr, "true")
		}
	}
}

func (c *OpenAICompatClient) effectiveCompanionFlavor() string {
	b := strings.ToLower(strings.TrimSpace(c.cfg.Backend))
	switch b {
	case BackendGaltForge:
		return BackendGaltForge
	case BackendInsightForge:
		return BackendInsightForge
	case "":
	default:
		return ""
	}
	idLow := strings.ToLower(c.cfg.ID)
	urlLow := strings.ToLower(c.baseURL)
	if strings.Contains(idLow, "galtforge") || strings.Contains(urlLow, "galtforge") {
		return BackendGaltForge
	}
	if strings.Contains(idLow, "insightforge") || strings.Contains(urlLow, "insightforge") {
		return BackendInsightForge
	}
	for k := range c.cfg.Headers {
		kl := strings.ToLower(strings.TrimSpace(k))
		if strings.HasPrefix(kl, "x-galtforge-") {
			return BackendGaltForge
		}
		if strings.HasPrefix(kl, "x-insightforge-") {
			return BackendInsightForge
		}
	}
	return ""
}

func (c *OpenAICompatClient) effectiveRawPrefixHeader() string {
	if h := strings.TrimSpace(c.cfg.RawPrefixHeader); h != "" {
		return h
	}
	switch c.effectiveCompanionFlavor() {
	case BackendGaltForge:
		return "X-GaltForge-Raw"
	case BackendInsightForge:
		return "X-InsightForge-Raw"
	default:
		return ""
	}
}

func (c *OpenAICompatClient) effectiveAutoLeaseHeader() string {
	if h := strings.TrimSpace(c.cfg.AutoLeaseHeader); h != "" {
		return h
	}
	switch c.effectiveCompanionFlavor() {
	case BackendGaltForge:
		return "X-GaltForge-Auto-Lease"
	case BackendInsightForge:
		return "X-InsightForge-Auto-Lease"
	default:
		return ""
	}
}

func (c *OpenAICompatClient) hasInsightForgeExtension() bool {
	return c.effectiveCompanionFlavor() != "" ||
		strings.TrimSpace(c.cfg.RawPrefixHeader) != "" ||
		strings.TrimSpace(c.cfg.AutoLeaseHeader) != ""
}

// prepareEmbeddingInputs applies asymmetric task prefixes exclusively for models
// known to require them (nomic-embed-text), leaving modern instruction/symmetric
// models like qwen3-embedding:0.6b untouched.
func prepareEmbeddingInputs(model string, inputs []string, purpose EmbedPurpose) []string {
	m := strings.ToLower(strings.TrimSpace(model))
	if !strings.Contains(m, "nomic-embed-text") {
		return inputs
	}
	prefix := "search_document: "
	if purpose == EmbedPurposeQuery {
		prefix = "search_query: "
	}
	out := make([]string, len(inputs))
	for i, s := range inputs {
		if strings.HasPrefix(s, "search_document:") || strings.HasPrefix(s, "search_query:") {
			out[i] = s
		} else {
			out[i] = prefix + s
		}
	}
	return out
}

// extractAndStripThinkBlocks strips all <think>...</think> blocks, unmatched
// prompt-prefilled ...</think> prefixes, and truncated unclosed <think>...
// suffixes from s, returning both the cleaned visible text and concatenated
// extracted reasoning blocks.
func extractAndStripThinkBlocks(s string) (clean string, reasoning string) {
	cur := s
	var reasoningParts []string
	for {
		lower := strings.ToLower(cur)
		openIdx := strings.Index(lower, "<think>")
		closeIdx := strings.Index(lower, "</think>")

		// Handle prompt-prefilled unmatched </think> prefix occurring before any <think>.
		if closeIdx >= 0 && (openIdx < 0 || closeIdx < openIdx) {
			if prefixThought := strings.TrimSpace(cur[:closeIdx]); prefixThought != "" {
				reasoningParts = append(reasoningParts, prefixThought)
			}
			cur = cur[closeIdx+len("</think>"):]
			continue
		}
		if openIdx < 0 {
			break
		}

		afterOpen := cur[openIdx+len("<think>"):]
		relClose := strings.Index(strings.ToLower(afterOpen), "</think>")
		if relClose < 0 {
			// Truncated unclosed <think>... suffix (e.g. finish_reason="length").
			if tailThought := strings.TrimSpace(afterOpen); tailThought != "" {
				reasoningParts = append(reasoningParts, tailThought)
			}
			cur = cur[:openIdx]
			break
		}

		if midThought := strings.TrimSpace(afterOpen[:relClose]); midThought != "" {
			reasoningParts = append(reasoningParts, midThought)
		}
		cur = cur[:openIdx] + afterOpen[relClose+len("</think>"):]
	}
	return strings.TrimSpace(cur), strings.Join(reasoningParts, "\n\n")
}

func requiresOpenAIMaxCompletionTokens(baseURL, model string) bool {
	if !strings.Contains(strings.ToLower(baseURL), "api.openai.com") {
		return false
	}
	return isOpenAIReasoningOnlyTempModel(model)
}

func isOpenAIReasoningOnlyTempModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return strings.HasPrefix(m, "o1") ||
		strings.HasPrefix(m, "o3") ||
		strings.HasPrefix(m, "o4") ||
		strings.HasPrefix(m, "gpt-5")
}

func trimExcerpt(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func (c *OpenAICompatClient) doPostWithGatewayRetry(
	ctx context.Context,
	pathSuffix string,
	bodyBytes []byte,
	model string,
	rawPrefix, autoLease bool,
) ([]byte, int, int64, error) {
	backoffs := []time.Duration{300 * time.Millisecond, 900 * time.Millisecond, 2200 * time.Millisecond}
	var lastBytes []byte
	var lastStatus int
	var lastLatency int64

	for attempt := 0; attempt <= len(backoffs); attempt++ {
		if attempt > 0 {
			c.httpClient.CloseIdleConnections()
			timer := time.NewTimer(backoffs[attempt-1])
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0, 0, ctx.Err()
			case <-timer.C:
			}
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+pathSuffix, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, 0, 0, fmt.Errorf("build %s request: %w", pathSuffix, err)
		}
		c.applyHeaders(httpReq, model, rawPrefix, autoLease)

		start := time.Now()
		resp, err := c.httpClient.Do(httpReq)
		lastLatency = time.Since(start).Milliseconds()
		if err != nil {
			if attempt < len(backoffs) && ctx.Err() == nil && isTransientGatewayTransportErr(err) {
				continue
			}
			return nil, 0, lastLatency, fmt.Errorf("post %s%s: %w", c.baseURL, pathSuffix, err)
		}

		respBytes, rdErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
		_ = resp.Body.Close()
		if rdErr != nil {
			if attempt < len(backoffs) && ctx.Err() == nil && isTransientGatewayTransportErr(rdErr) {
				continue
			}
			return nil, 0, lastLatency, fmt.Errorf("read %s response: %w", pathSuffix, rdErr)
		}
		if len(respBytes) > maxHTTPResponseBytes {
			return nil, 0, lastLatency, fmt.Errorf("openai_compat (%s): %s response exceeded %d bytes", c.cfg.ID, pathSuffix, maxHTTPResponseBytes)
		}

		lastBytes = respBytes
		lastStatus = resp.StatusCode
		// Retry reverse-proxy gateway blips (502 Bad Gateway / 504 Gateway Timeout),
		// while letting 503 Service Unavailable ("local GPU busy") fail over immediately
		// through the Router's Quota-Shield / tier-escalation pipeline.
		if (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout) &&
			attempt < len(backoffs) && ctx.Err() == nil {
			continue
		}
		return lastBytes, lastStatus, lastLatency, nil
	}
	return lastBytes, lastStatus, lastLatency, nil
}

func isTransientGatewayTransportErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"connection reset by peer",
		"broken pipe",
		"server closed idle connection",
		"unexpected eof",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}
