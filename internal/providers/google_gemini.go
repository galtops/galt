package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

const (
	defaultGeminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"
	defaultGeminiModel   = "gemini-2.5-pro"
)

// GoogleGeminiConfig configures a native commercial Google Gemini REST API
// (/v1beta/models/{model}:generateContent) TurnCompleter client.
type GoogleGeminiConfig struct {
	ID                 string
	Kind               provenance.ProviderKind
	TOSClass           provenance.TOSClass
	BillingTier        string
	PrivacyTier        provenance.BillingPrivacyTier
	CommercialMode     bool
	RequirePaidBilling bool
	RequireZDR         bool
	Enabled            bool
	BaseURL            string
	APIKey             string
	APIKeyEnv          string
	DefaultModel       string
	Headers            map[string]string
	HTTPClient         *http.Client
}

// GoogleGeminiClient implements TurnCompleter, ModelLister, ContextDetector,
// and native POST :countTokens token counting against Google's commercial
// Gemini API using x-goog-api-key header authentication.
type GoogleGeminiClient struct {
	cfg        GoogleGeminiConfig
	baseURL    string
	httpClient *http.Client
}

// NewGoogleGeminiClient constructs a stateless commercial Google Gemini client.
func NewGoogleGeminiClient(cfg GoogleGeminiConfig) (*GoogleGeminiClient, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		return nil, errors.New("google_gemini: provider id is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultGeminiBaseURL
	}
	if cfg.Kind == "" {
		cfg.Kind = provenance.KindMeteredAPI
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSProprietary
	}
	if strings.TrimSpace(cfg.DefaultModel) == "" {
		cfg.DefaultModel = defaultGeminiModel
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 180 * time.Second}
	}
	return &GoogleGeminiClient{
		cfg:        cfg,
		baseURL:    base,
		httpClient: hc,
	}, nil
}

func (c *GoogleGeminiClient) ID() string                    { return c.cfg.ID }
func (c *GoogleGeminiClient) Kind() provenance.ProviderKind { return c.cfg.Kind }
func (c *GoogleGeminiClient) TOSClass() provenance.TOSClass { return c.cfg.TOSClass }
func (c *GoogleGeminiClient) DefaultModel() string          { return c.cfg.DefaultModel }

type geminiInlineData struct {
	MimeType string `json:"mimeType"`
	Data     string `json:"data"`
}

type geminiFunctionCall struct {
	ID   string         `json:"id,omitempty"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

type geminiFunctionResponse struct {
	ID       string         `json:"id,omitempty"`
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type geminiPart struct {
	Text             string                  `json:"text,omitempty"`
	Thought          bool                    `json:"thought,omitempty"`
	InlineData       *geminiInlineData       `json:"inlineData,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiFuncDecl struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

type geminiToolGroup struct {
	FunctionDeclarations []geminiFuncDecl `json:"functionDeclarations,omitempty"`
}

type geminiToolConfig struct {
	FunctionCallingConfig struct {
		Mode                 string   `json:"mode"`
		AllowedFunctionNames []string `json:"allowedFunctionNames,omitempty"`
	} `json:"functionCallingConfig"`
}

type geminiGenerationConfig struct {
	Temperature      *float64        `json:"temperature,omitempty"`
	MaxOutputTokens  int             `json:"maxOutputTokens,omitempty"`
	ResponseMimeType string          `json:"responseMimeType,omitempty"`
	ResponseSchema   json.RawMessage `json:"responseSchema,omitempty"`
}

type geminiGeneratePayload struct {
	SystemInstruction *geminiContent          `json:"systemInstruction,omitempty"`
	Contents          []geminiContent         `json:"contents"`
	Tools             []geminiToolGroup       `json:"tools,omitempty"`
	ToolConfig        *geminiToolConfig       `json:"toolConfig,omitempty"`
	GenerationConfig  *geminiGenerationConfig `json:"generationConfig,omitempty"`
}

type geminiGenerateWireResp struct {
	ModelVersion string `json:"modelVersion"`
	Candidates   []struct {
		FinishReason string `json:"finishReason"`
		Content      struct {
			Role  string       `json:"role"`
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	UsageMetadata struct {
		PromptTokenCount        int `json:"promptTokenCount"`
		CandidatesTokenCount    int `json:"candidatesTokenCount"`
		TotalTokenCount         int `json:"totalTokenCount"`
		CachedContentTokenCount int `json:"cachedContentTokenCount"`
		ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

// CompleteTurn executes one stateless POST /v1beta/models/{model}:generateContent turn.
func (c *GoogleGeminiClient) CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error) {
	if !c.cfg.Enabled {
		return TurnResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	payload, model, err := c.buildWirePayload(req)
	if err != nil {
		return TurnResponse{}, err
	}
	if err := c.validateBillingAndZDR(model); err != nil {
		return TurnResponse{}, err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s) marshal request: %w", c.cfg.ID, err)
	}

	endpoint := fmt.Sprintf("%s/models/%s:generateContent", c.baseURL, url.PathEscape(cleanGeminiModelID(model)))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s) build request: %w", c.cfg.ID, err)
	}
	c.applyHeaders(httpReq)

	start := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return TurnResponse{}, fmt.Errorf("post %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	latencyMS := time.Since(start).Milliseconds()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s) read response: %w", c.cfg.ID, err)
	}
	if len(respBytes) > maxHTTPResponseBytes {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s): response exceeded %d bytes", c.cfg.ID, maxHTTPResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s) HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 400))
	}

	var wire geminiGenerateWireResp
	dec := json.NewDecoder(bytes.NewReader(respBytes))
	dec.UseNumber()
	if err := dec.Decode(&wire); err != nil {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s) decode json: %w", c.cfg.ID, err)
	}
	if len(wire.Candidates) == 0 {
		return TurnResponse{}, fmt.Errorf("google_gemini (%s): response contained zero candidates", c.cfg.ID)
	}

	cand := wire.Candidates[0]
	var textParts []string
	var thoughtParts []string
	var toolCalls []ToolCall

	for idx, p := range cand.Content.Parts {
		if p.FunctionCall != nil {
			callID := strings.TrimSpace(p.FunctionCall.ID)
			if callID == "" {
				callID = fmt.Sprintf("gemini_call_%d", idx+1)
			}
			argsMap := p.FunctionCall.Args
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			argsBytes, _ := json.Marshal(argsMap)
			toolCalls = append(toolCalls, ToolCall{
				ID:   callID,
				Type: "function",
				Function: ToolCallFunction{
					Name:      strings.TrimSpace(p.FunctionCall.Name),
					Arguments: string(argsBytes),
				},
			})
			continue
		}
		if p.Thought {
			if strings.TrimSpace(p.Text) != "" {
				thoughtParts = append(thoughtParts, strings.TrimSpace(p.Text))
			}
			continue
		}
		if p.Text != "" {
			textParts = append(textParts, p.Text)
		}
	}

	resolvedModel := cleanGeminiModelID(wire.ModelVersion)
	if resolvedModel == "" {
		resolvedModel = cleanGeminiModelID(model)
	}

	finishReason := normalizeGeminiFinishReason(cand.FinishReason, len(toolCalls) > 0)
	outTokens := wire.UsageMetadata.CandidatesTokenCount + wire.UsageMetadata.ThoughtsTokenCount
	if outTokens == 0 && wire.UsageMetadata.TotalTokenCount > wire.UsageMetadata.PromptTokenCount {
		outTokens = wire.UsageMetadata.TotalTokenCount - wire.UsageMetadata.PromptTokenCount
	}

	effPrivacy := c.cfg.PrivacyTier
	if strings.EqualFold(strings.TrimSpace(c.cfg.BillingTier), "unpaid_consumer") {
		effPrivacy = provenance.PrivacyUnpaidConsumer
	} else if effPrivacy == "" {
		if c.cfg.RequireZDR {
			effPrivacy = provenance.PrivacyPaidZDR
		} else {
			effPrivacy = provenance.PrivacyPaidStandard
		}
	}
	servedVer := cleanGeminiModelID(wire.ModelVersion)
	if servedVer == "" {
		servedVer = resolvedModel
	}

	return TurnResponse{
		Text:               strings.TrimSpace(strings.Join(textParts, "\n")),
		ReasoningContent:   strings.TrimSpace(strings.Join(thoughtParts, "\n\n")),
		ToolCalls:          toolCalls,
		FinishReason:       finishReason,
		Model:              resolvedModel,
		RequestedModel:     cleanGeminiModelID(model),
		ServedModelVersion: servedVer,
		OriginClass:        provenance.OriginPaidAPIFirstParty,
		BillingPrivacyTier: effPrivacy,
		Usage: TokenUsage{
			PromptTokens:    wire.UsageMetadata.PromptTokenCount,
			OutputTokens:    outTokens,
			CachedTokens:    wire.UsageMetadata.CachedContentTokenCount,
			ReasoningTokens: wire.UsageMetadata.ThoughtsTokenCount,
		},
		LatencyMS: latencyMS,
	}, nil
}

func (c *GoogleGeminiClient) validateBillingAndZDR(model string) error {
	bt := strings.ToLower(strings.TrimSpace(c.cfg.BillingTier))
	isVertex := strings.Contains(strings.ToLower(c.baseURL), "aiplatform.googleapis.com")
	if bt == "unpaid_consumer" && (c.cfg.CommercialMode || c.cfg.RequirePaidBilling || c.cfg.RequireZDR || c.cfg.PrivacyTier == provenance.PrivacyPaidZDR) {
		return fmt.Errorf("google_gemini (%s): %w (billing_tier=unpaid_consumer cannot be used in commercial/paid-required/ZDR mode)", c.cfg.ID, ErrUnpaidAPITierBlocked)
	}
	if c.cfg.RequirePaidBilling && bt != "paid_verified" && !isVertex {
		return fmt.Errorf("google_gemini (%s): %w (set billing_tier: paid_verified after linking an active Cloud Billing account, or use a Vertex AI endpoint)", c.cfg.ID, ErrUnpaidAPITierBlocked)
	}
	if c.cfg.RequireZDR || c.cfg.PrivacyTier == provenance.PrivacyPaidZDR {
		lowBase := strings.ToLower(c.baseURL)
		lowModel := strings.ToLower(strings.TrimSpace(model))
		if strings.Contains(lowBase, "interactions") ||
			strings.Contains(lowBase, "cachedcontents") ||
			strings.Contains(lowModel, "live") ||
			strings.Contains(lowModel, "managed") {
			return fmt.Errorf("google_gemini (%s): %w (Gemini Live / Managed Agents / stateful cache endpoints do not support ZDR)", c.cfg.ID, ErrZDRRequiredUnsupported)
		}
	}
	return nil
}

// CountTurnTokens queries Google Gemini's native 0-generation token-counting
// oracle (POST /v1beta/models/{model}:countTokens).
func (c *GoogleGeminiClient) CountTurnTokens(ctx context.Context, req TurnRequest) (int, error) {
	if !c.cfg.Enabled {
		return 0, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	payload, model, err := c.buildWirePayload(req)
	if err != nil {
		return 0, err
	}
	countBody, err := json.Marshal(struct {
		SystemInstruction *geminiContent    `json:"systemInstruction,omitempty"`
		Contents          []geminiContent   `json:"contents"`
		Tools             []geminiToolGroup `json:"tools,omitempty"`
	}{
		SystemInstruction: payload.SystemInstruction,
		Contents:          payload.Contents,
		Tools:             payload.Tools,
	})
	if err != nil {
		return 0, err
	}

	endpoint := fmt.Sprintf("%s/models/%s:countTokens", c.baseURL, url.PathEscape(cleanGeminiModelID(model)))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(countBody))
	if err != nil {
		return 0, err
	}
	c.applyHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return 0, fmt.Errorf("post %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("google_gemini (%s) countTokens HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 300))
	}
	var out struct {
		TotalTokens int `json:"totalTokens"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return 0, err
	}
	return out.TotalTokens, nil
}

// ListModels queries GET /v1beta/models on Google Gemini's commercial API,
// returning generateContent-capable models with the leading "models/" stripped.
func (c *GoogleGeminiClient) ListModels(ctx context.Context) ([]string, error) {
	if !c.cfg.Enabled {
		return nil, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	c.applyHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("get %s/models: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("google_gemini (%s) models HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 300))
	}

	var wire struct {
		Models []struct {
			Name                       string   `json:"name"`
			SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return nil, err
	}

	var out []string
	seen := make(map[string]struct{}, len(wire.Models))
	for _, m := range wire.Models {
		id := cleanGeminiModelID(m.Name)
		if id == "" || strings.Contains(strings.ToLower(id), "embed") {
			continue
		}
		if len(m.SupportedGenerationMethods) > 0 {
			supportsGen := false
			for _, gm := range m.SupportedGenerationMethods {
				if gm == "generateContent" {
					supportsGen = true
					break
				}
			}
			if !supportsGen {
				continue
			}
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out, nil
}

// DetectModelContext queries GET /v1beta/models/{model} for inputTokenLimit,
// falling back to Gemini's 1,048,576-token standard catalog limit if needed.
func (c *GoogleGeminiClient) DetectModelContext(ctx context.Context, model string) (ModelContextInfo, error) {
	if !c.cfg.Enabled {
		return ModelContextInfo{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	targetModel := cleanGeminiModelID(model)
	if targetModel == "" {
		targetModel = cleanGeminiModelID(c.cfg.DefaultModel)
	}

	probeCtx, cancel := context.WithTimeout(ctx, contextProbeTimeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/models/%s", c.baseURL, url.PathEscape(targetModel))
	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, endpoint, nil)
	if err == nil {
		c.applyHeaders(httpReq)
		if resp, doErr := c.httpClient.Do(httpReq); doErr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				var meta struct {
					Name             string `json:"name"`
					InputTokenLimit  int    `json:"inputTokenLimit"`
					OutputTokenLimit int    `json:"outputTokenLimit"`
				}
				if json.Unmarshal(raw, &meta) == nil && meta.InputTokenLimit > 0 {
					return ModelContextInfo{
						ProviderID:             c.cfg.ID,
						Model:                  targetModel,
						ResolvedModel:          cleanGeminiModelID(meta.Name),
						EffectiveContextTokens: meta.InputTokenLimit,
						NativeContextTokens:    meta.InputTokenLimit,
						Source:                 "gemini:/v1beta/models",
					}, nil
				}
			}
		}
	}

	if strings.Contains(strings.ToLower(targetModel), "gemini") {
		return ModelContextInfo{
			ProviderID:             c.cfg.ID,
			Model:                  targetModel,
			EffectiveContextTokens: 1_048_576,
			NativeContextTokens:    1_048_576,
			Source:                 "gemini:catalog",
		}, nil
	}
	return ModelContextInfo{ProviderID: c.cfg.ID, Model: targetModel},
		fmt.Errorf("google_gemini (%s): context window unknown for %q", c.cfg.ID, targetModel)
}

func (c *GoogleGeminiClient) buildWirePayload(req TurnRequest) (geminiGeneratePayload, string, error) {
	model := cleanGeminiModelID(req.Model)
	if model == "" {
		model = cleanGeminiModelID(c.cfg.DefaultModel)
	}
	if model == "" {
		return geminiGeneratePayload{}, "", fmt.Errorf("google_gemini (%s): model is required", c.cfg.ID)
	}
	if len(req.Messages) == 0 {
		return geminiGeneratePayload{}, "", fmt.Errorf("google_gemini (%s): at least one message is required", c.cfg.ID)
	}

	var sysParts []geminiPart
	var contents []geminiContent
	callNameByID := make(map[string]string)

	appendContentParts := func(role string, parts []geminiPart) {
		if len(parts) == 0 {
			return
		}
		if n := len(contents); n > 0 && contents[n-1].Role == role {
			contents[n-1].Parts = append(contents[n-1].Parts, parts...)
			return
		}
		contents = append(contents, geminiContent{
			Role:  role,
			Parts: parts,
		})
	}

	for _, msg := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		switch role {
		case "system":
			if txt := strings.TrimSpace(msg.PlainText()); txt != "" {
				sysParts = append(sysParts, geminiPart{Text: txt})
			}

		case "assistant":
			var parts []geminiPart
			if txt := strings.TrimSpace(msg.PlainText()); txt != "" {
				parts = append(parts, geminiPart{Text: txt})
			}
			for _, tc := range msg.ToolCalls {
				fnName := strings.TrimSpace(tc.Function.Name)
				if strings.TrimSpace(tc.ID) != "" && fnName != "" {
					callNameByID[strings.TrimSpace(tc.ID)] = fnName
				}
				var argsMap map[string]any
				if rawArgs := strings.TrimSpace(tc.Function.Arguments); rawArgs != "" {
					argDec := json.NewDecoder(strings.NewReader(rawArgs))
					argDec.UseNumber()
					_ = argDec.Decode(&argsMap)
				}
				if argsMap == nil {
					argsMap = map[string]any{}
				}
				parts = append(parts, geminiPart{
					FunctionCall: &geminiFunctionCall{
						ID:   strings.TrimSpace(tc.ID),
						Name: fnName,
						Args: argsMap,
					},
				})
			}
			if len(parts) == 0 {
				parts = append(parts, geminiPart{Text: "(empty)"})
			}
			appendContentParts("model", parts)

		case "tool":
			fnName := strings.TrimSpace(msg.Name)
			if fnName == "" && strings.TrimSpace(msg.ToolCallID) != "" {
				fnName = callNameByID[strings.TrimSpace(msg.ToolCallID)]
			}
			if fnName == "" {
				fnName = "tool_result"
			}
			appendContentParts("user", []geminiPart{{
				FunctionResponse: &geminiFunctionResponse{
					ID:   strings.TrimSpace(msg.ToolCallID),
					Name: fnName,
					Response: map[string]any{
						"result": msg.PlainText(),
					},
				},
			}})

		default: // "user"
			uParts, uErr := toGeminiUserParts(msg)
			if uErr != nil {
				return geminiGeneratePayload{}, "", uErr
			}
			appendContentParts("user", uParts)
		}
	}

	if len(contents) == 0 {
		return geminiGeneratePayload{}, "", fmt.Errorf("google_gemini (%s): request requires at least one non-system message", c.cfg.ID)
	}
	if contents[0].Role != "user" {
		contents = append([]geminiContent{{
			Role:  "user",
			Parts: []geminiPart{{Text: "Continue."}},
		}}, contents...)
	}

	var sysInst *geminiContent
	if len(sysParts) > 0 {
		sysInst = &geminiContent{Parts: sysParts}
	}

	var tools []geminiToolGroup
	var toolCfg *geminiToolConfig
	dropTools := false
	tcMode, tcFuncName := parseNormalizedToolChoice(req.ToolChoice)
	switch tcMode {
	case "none":
		tc := &geminiToolConfig{}
		tc.FunctionCallingConfig.Mode = "NONE"
		toolCfg = tc
		dropTools = true
	case "any":
		tc := &geminiToolConfig{}
		tc.FunctionCallingConfig.Mode = "ANY"
		toolCfg = tc
	case "auto":
		tc := &geminiToolConfig{}
		tc.FunctionCallingConfig.Mode = "AUTO"
		toolCfg = tc
	case "tool":
		if tcFuncName != "" {
			tc := &geminiToolConfig{}
			tc.FunctionCallingConfig.Mode = "ANY"
			tc.FunctionCallingConfig.AllowedFunctionNames = []string{tcFuncName}
			toolCfg = tc
		}
	}
	if !dropTools && len(req.Tools) > 0 {
		decls := make([]geminiFuncDecl, len(req.Tools))
		for i, td := range req.Tools {
			decls[i] = geminiFuncDecl{
				Name:        strings.TrimSpace(td.Function.Name),
				Description: strings.TrimSpace(td.Function.Description),
				Parameters:  sanitizeGeminiJSONSchema(td.Function.Parameters),
			}
		}
		tools = []geminiToolGroup{{FunctionDeclarations: decls}}
	} else if dropTools {
		toolCfg = nil
	}

	var genCfg *geminiGenerationConfig
	if req.Temperature != nil || req.MaxTokens > 0 || req.ResponseFormat != nil {
		genCfg = &geminiGenerationConfig{
			Temperature:     req.Temperature,
			MaxOutputTokens: req.MaxTokens,
		}
		if req.ResponseFormat != nil {
			rfType := strings.ToLower(strings.TrimSpace(req.ResponseFormat.Type))
			if rfType == "json_object" || rfType == "json_schema" {
				genCfg.ResponseMimeType = "application/json"
				if rfType == "json_schema" && req.ResponseFormat.JSONSchema != nil && len(req.ResponseFormat.JSONSchema.Schema) > 0 {
					genCfg.ResponseSchema = sanitizeGeminiJSONSchema(req.ResponseFormat.JSONSchema.Schema)
				}
			}
		}
	}

	return geminiGeneratePayload{
		SystemInstruction: sysInst,
		Contents:          contents,
		Tools:             tools,
		ToolConfig:        toolCfg,
		GenerationConfig:  genCfg,
	}, model, nil
}

func toGeminiUserParts(msg Message) ([]geminiPart, error) {
	if len(msg.Parts) == 0 {
		txt := msg.Content
		if txt == "" {
			txt = " "
		}
		return []geminiPart{{Text: txt}}, nil
	}
	var parts []geminiPart
	for _, p := range msg.Parts {
		switch p.Type {
		case "text":
			if p.Text != "" {
				parts = append(parts, geminiPart{Text: p.Text})
			}
		case "image_url":
			if p.ImageURL == nil || strings.TrimSpace(p.ImageURL.URL) == "" {
				continue
			}
			rawURL := strings.TrimSpace(p.ImageURL.URL)
			mimeType, b64Data, ok := parseDataImageURI(rawURL)
			if !ok {
				return nil, fmt.Errorf(
					"google_gemini: unsupported image_url %q (expected base64 data:image/...;base64,... URI; non-data HTTP image URLs are not supported inline)",
					trimExcerpt(rawURL, 120),
				)
			}
			parts = append(parts, geminiPart{
				InlineData: &geminiInlineData{
					MimeType: mimeType,
					Data:     b64Data,
				},
			})
		}
	}
	if len(parts) == 0 {
		parts = append(parts, geminiPart{Text: " "})
	}
	return parts, nil
}

// sanitizeGeminiJSONSchema removes JSON Schema keywords ($schema, additionalProperties,
// $defs, definitions) that Google Gemini's OpenAPI 3.0 Schema subset rejects on
// functionDeclarations.parameters and responseSchema.
func sanitizeGeminiJSONSchema(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return raw
	}
	cleaned := cleanGeminiSchemaNode(val)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return raw
	}
	return out
}

func cleanGeminiSchemaNode(v any) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, child := range node {
			switch k {
			case "$schema", "additionalProperties", "$defs", "definitions", "strict":
				continue
			case "properties":
				if propMap, ok := child.(map[string]any); ok {
					cleanProps := make(map[string]any, len(propMap))
					for pk, pv := range propMap {
						cleanProps[pk] = cleanGeminiSchemaNode(pv)
					}
					out[k] = cleanProps
				} else {
					out[k] = cleanGeminiSchemaNode(child)
				}
			default:
				out[k] = cleanGeminiSchemaNode(child)
			}
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, item := range node {
			out[i] = cleanGeminiSchemaNode(item)
		}
		return out
	default:
		return v
	}
}

func cleanGeminiModelID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	return strings.TrimPrefix(trimmed, "models/")
}

func normalizeGeminiFinishReason(raw string, hasToolCalls bool) string {
	if hasToolCalls {
		return "tool_calls"
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "STOP":
		return "stop"
	case "MAX_TOKENS":
		return "length"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func (c *GoogleGeminiClient) applyHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if key := ResolveBYOKKey(req.Context(), c.cfg.ID, c.cfg.APIKeyEnv, APIFormatGoogleGemini, c.baseURL, c.cfg.APIKey); key != "" {
		req.Header.Set("x-goog-api-key", key)
	}
}
