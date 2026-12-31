package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/galtops/galt/internal/provenance"
)

const (
	defaultAnthropicBaseURL    = "https://api.anthropic.com/v1"
	defaultAnthropicModel      = "claude-sonnet-4-20250514"
	defaultAnthropicAPIVersion = "2023-06-01"
	defaultAnthropicMaxTokens  = 4096
)

// AnthropicMessagesConfig configures a native commercial Anthropic Messages API
// (/v1/messages) TurnCompleter client.
type AnthropicMessagesConfig struct {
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

// AnthropicMessagesClient implements TurnCompleter, ModelLister, ContextDetector,
// and native POST /v1/messages/count_tokens token counting against Anthropic's
// commercial Messages API with ephemeral prompt caching (`cache_control`).
type AnthropicMessagesClient struct {
	cfg        AnthropicMessagesConfig
	baseURL    string
	httpClient *http.Client
}

// NewAnthropicMessagesClient constructs a stateless commercial Anthropic client.
func NewAnthropicMessagesClient(cfg AnthropicMessagesConfig) (*AnthropicMessagesClient, error) {
	if strings.TrimSpace(cfg.ID) == "" {
		return nil, errors.New("anthropic_messages: provider id is required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultAnthropicBaseURL
	}
	if cfg.Kind == "" {
		cfg.Kind = provenance.KindMeteredAPI
	}
	if cfg.TOSClass == "" {
		cfg.TOSClass = provenance.TOSProprietary
	}
	if strings.TrimSpace(cfg.DefaultModel) == "" {
		cfg.DefaultModel = defaultAnthropicModel
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 180 * time.Second}
	}
	return &AnthropicMessagesClient{
		cfg:        cfg,
		baseURL:    base,
		httpClient: hc,
	}, nil
}

func (c *AnthropicMessagesClient) ID() string                    { return c.cfg.ID }
func (c *AnthropicMessagesClient) Kind() provenance.ProviderKind { return c.cfg.Kind }
func (c *AnthropicMessagesClient) TOSClass() provenance.TOSClass { return c.cfg.TOSClass }
func (c *AnthropicMessagesClient) DefaultModel() string          { return c.cfg.DefaultModel }

type anthropicCacheControl struct {
	Type string `json:"type"`
}

type anthropicSystemBlock struct {
	Type         string                 `json:"type"`
	Text         string                 `json:"text"`
	CacheControl *anthropicCacheControl `json:"cache_control,omitempty"`
}

type anthropicImageSource struct {
	Type      string `json:"type"`
	MediaType string `json:"media_type,omitempty"`
	Data      string `json:"data,omitempty"`
	URL       string `json:"url,omitempty"`
}

type anthropicContentBlock struct {
	Type         string                 `json:"type"`
	Text         string                 `json:"text,omitempty"`
	Source       *anthropicImageSource  `json:"source,omitempty"`
	ID           string                 `json:"id,omitempty"`
	Name         string                 `json:"name,omitempty"`
	Input        json.RawMessage        `json:"input,omitempty"`
	ToolUseID    string                 `json:"tool_use_id,omitempty"`
	Content      string                 `json:"content,omitempty"`
	CacheControl *anthropicCacheControl `json:"cache_control,omitempty"`
}

type anthropicWireMessage struct {
	Role    string                  `json:"role"`
	Content []anthropicContentBlock `json:"content"`
}

type anthropicToolDef struct {
	Name         string                 `json:"name"`
	Description  string                 `json:"description,omitempty"`
	InputSchema  json.RawMessage        `json:"input_schema"`
	CacheControl *anthropicCacheControl `json:"cache_control,omitempty"`
}

type anthropicToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name,omitempty"`
}

type anthropicMessagesPayload struct {
	Model       string                 `json:"model"`
	MaxTokens   int                    `json:"max_tokens,omitempty"`
	System      []anthropicSystemBlock `json:"system,omitempty"`
	Messages    []anthropicWireMessage `json:"messages"`
	Tools       []anthropicToolDef     `json:"tools,omitempty"`
	ToolChoice  *anthropicToolChoice   `json:"tool_choice,omitempty"`
	Temperature *float64               `json:"temperature,omitempty"`
	Stream      bool                   `json:"stream,omitempty"`
}

type anthropicMessagesWireResp struct {
	ID         string `json:"id"`
	Model      string `json:"model"`
	Role       string `json:"role"`
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		Thinking string          `json:"thinking"`
		ID       string          `json:"id"`
		Name     string          `json:"name"`
		Input    json.RawMessage `json:"input"`
	} `json:"content"`
	Usage struct {
		InputTokens              int `json:"input_tokens"`
		OutputTokens             int `json:"output_tokens"`
		CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
		CacheReadInputTokens     int `json:"cache_read_input_tokens"`
		OutputTokensDetails      struct {
			ThinkingTokens int `json:"thinking_tokens"`
		} `json:"output_tokens_details"`
	} `json:"usage"`
}

// CompleteTurn executes one stateless POST /v1/messages turn against Anthropic Claude.
func (c *AnthropicMessagesClient) CompleteTurn(ctx context.Context, req TurnRequest) (TurnResponse, error) {
	if !c.cfg.Enabled {
		return TurnResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if strings.EqualFold(strings.TrimSpace(c.cfg.BillingTier), "unpaid_consumer") &&
		(c.cfg.CommercialMode || c.cfg.RequirePaidBilling || c.cfg.RequireZDR || c.cfg.PrivacyTier == provenance.PrivacyPaidZDR) {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s): %w", c.cfg.ID, ErrUnpaidAPITierBlocked)
	}
	payload, model, err := c.buildWirePayload(req, true)
	if err != nil {
		return TurnResponse{}, err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s) marshal request: %w", c.cfg.ID, err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/messages", bytes.NewReader(bodyBytes))
	if err != nil {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s) build request: %w", c.cfg.ID, err)
	}
	c.applyHeaders(httpReq)

	start := time.Now()
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return TurnResponse{}, fmt.Errorf("post %s/messages: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	latencyMS := time.Since(start).Milliseconds()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s) read response: %w", c.cfg.ID, err)
	}
	if len(respBytes) > maxHTTPResponseBytes {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s): response exceeded %d bytes", c.cfg.ID, maxHTTPResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s) HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 400))
	}

	var wire anthropicMessagesWireResp
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return TurnResponse{}, fmt.Errorf("anthropic_messages (%s) decode json: %w", c.cfg.ID, err)
	}

	var textParts []string
	var thinkingParts []string
	var toolCalls []ToolCall
	for idx, blk := range wire.Content {
		switch blk.Type {
		case "text":
			if blk.Text != "" {
				textParts = append(textParts, blk.Text)
			}
		case "thinking":
			if strings.TrimSpace(blk.Thinking) != "" {
				thinkingParts = append(thinkingParts, strings.TrimSpace(blk.Thinking))
			}
		case "tool_use":
			callID := strings.TrimSpace(blk.ID)
			if callID == "" {
				callID = fmt.Sprintf("toolu_%d", idx+1)
			}
			argsJSON := normalizeJSONObjectString(blk.Input)
			toolCalls = append(toolCalls, ToolCall{
				ID:   callID,
				Type: "function",
				Function: ToolCallFunction{
					Name:      strings.TrimSpace(blk.Name),
					Arguments: argsJSON,
				},
			})
		}
	}

	resolvedModel := strings.TrimSpace(wire.Model)
	if resolvedModel == "" {
		resolvedModel = model
	}

	totalPrompt := wire.Usage.InputTokens + wire.Usage.CacheCreationInputTokens + wire.Usage.CacheReadInputTokens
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
	return TurnResponse{
		Text:               strings.TrimSpace(strings.Join(textParts, "\n")),
		ReasoningContent:   strings.TrimSpace(strings.Join(thinkingParts, "\n\n")),
		ToolCalls:          toolCalls,
		FinishReason:       normalizeAnthropicStopReason(wire.StopReason),
		Model:              resolvedModel,
		RequestedModel:     model,
		ServedModelVersion: resolvedModel,
		OriginClass:        provenance.OriginPaidAPIFirstParty,
		BillingPrivacyTier: effPrivacy,
		Usage: TokenUsage{
			PromptTokens:        totalPrompt,
			OutputTokens:        wire.Usage.OutputTokens,
			CachedTokens:        wire.Usage.CacheReadInputTokens,
			CacheCreationTokens: wire.Usage.CacheCreationInputTokens,
			ReasoningTokens:     wire.Usage.OutputTokensDetails.ThinkingTokens,
		},
		LatencyMS: latencyMS,
	}, nil
}

// CountTurnTokens queries Anthropic's native 0-generation token-counting oracle
// (POST /v1/messages/count_tokens) for exact pre-flight prompt token verification.
func (c *AnthropicMessagesClient) CountTurnTokens(ctx context.Context, req TurnRequest) (int, error) {
	if !c.cfg.Enabled {
		return 0, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	payload, _, err := c.buildWirePayload(req, false)
	if err != nil {
		return 0, err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/messages/count_tokens", bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, err
	}
	c.applyHeaders(httpReq)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return 0, fmt.Errorf("post %s/messages/count_tokens: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("anthropic_messages (%s) count_tokens HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 300))
	}
	var out struct {
		InputTokens int `json:"input_tokens"`
	}
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return 0, err
	}
	return out.InputTokens, nil
}

// ListModels queries GET /v1/models on Anthropic's commercial API.
func (c *AnthropicMessagesClient) ListModels(ctx context.Context) ([]string, error) {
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
		return nil, fmt.Errorf("anthropic_messages (%s) models HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(respBytes), 300))
	}
	var wire struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBytes, &wire); err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]struct{}, len(wire.Data))
	for _, d := range wire.Data {
		id := strings.TrimSpace(d.ID)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out, nil
}

// DetectModelContext queries GET /v1/models for reported context limits, falling
// back to Anthropic's published Claude context window sizes (200k standard, 1M
// when 1M context beta header is active).
func (c *AnthropicMessagesClient) DetectModelContext(ctx context.Context, model string) (ModelContextInfo, error) {
	if !c.cfg.Enabled {
		return ModelContextInfo{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	targetModel := strings.TrimSpace(model)
	if targetModel == "" {
		targetModel = strings.TrimSpace(c.cfg.DefaultModel)
	}

	probeCtx, cancel := context.WithTimeout(ctx, contextProbeTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, c.baseURL+"/models", nil)
	if err == nil {
		c.applyHeaders(httpReq)
		if resp, doErr := c.httpClient.Do(httpReq); doErr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				var wire struct {
					Data []struct {
						ID             string `json:"id"`
						ContextLength  int    `json:"context_length"`
						MaxInputTokens int    `json:"max_input_tokens"`
					} `json:"data"`
				}
				if json.Unmarshal(raw, &wire) == nil {
					for _, d := range wire.Data {
						if strings.EqualFold(strings.TrimSpace(d.ID), targetModel) {
							ctxToks := d.MaxInputTokens
							if ctxToks <= 0 {
								ctxToks = d.ContextLength
							}
							if ctxToks > 0 {
								return ModelContextInfo{
									ProviderID:             c.cfg.ID,
									Model:                  targetModel,
									ResolvedModel:          strings.TrimSpace(d.ID),
									EffectiveContextTokens: ctxToks,
									NativeContextTokens:    ctxToks,
									Source:                 "anthropic:/v1/models",
								}, nil
							}
						}
					}
				}
			}
		}
	}

	if known := knownAnthropicContextWindow(targetModel, c.cfg.Headers); known > 0 {
		return ModelContextInfo{
			ProviderID:             c.cfg.ID,
			Model:                  targetModel,
			EffectiveContextTokens: known,
			NativeContextTokens:    known,
			Source:                 "anthropic:catalog",
		}, nil
	}
	return ModelContextInfo{ProviderID: c.cfg.ID, Model: targetModel},
		fmt.Errorf("anthropic_messages (%s): context window unknown for %q", c.cfg.ID, targetModel)
}

func knownAnthropicContextWindow(model string, headers map[string]string) int {
	lower := strings.ToLower(strings.TrimSpace(model))
	if !strings.Contains(lower, "claude") {
		return 0
	}
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "anthropic-beta") && strings.Contains(strings.ToLower(v), "context-1m") {
			return 1_000_000
		}
	}
	return 200_000
}

func (c *AnthropicMessagesClient) buildWirePayload(req TurnRequest, includeMaxTokens bool) (anthropicMessagesPayload, string, error) {
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(c.cfg.DefaultModel)
	}
	if model == "" {
		return anthropicMessagesPayload{}, "", fmt.Errorf("anthropic_messages (%s): model is required", c.cfg.ID)
	}
	if len(req.Messages) == 0 {
		return anthropicMessagesPayload{}, "", fmt.Errorf("anthropic_messages (%s): at least one message is required", c.cfg.ID)
	}

	var sysParts []string
	var wireMsgs []anthropicWireMessage

	appendWireBlocks := func(role string, blocks []anthropicContentBlock) {
		if len(blocks) == 0 {
			return
		}
		if n := len(wireMsgs); n > 0 && wireMsgs[n-1].Role == role {
			wireMsgs[n-1].Content = append(wireMsgs[n-1].Content, blocks...)
			return
		}
		wireMsgs = append(wireMsgs, anthropicWireMessage{
			Role:    role,
			Content: blocks,
		})
	}

	for _, msg := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		switch role {
		case "system":
			if txt := strings.TrimSpace(msg.PlainText()); txt != "" {
				sysParts = append(sysParts, txt)
			}

		case "tool":
			callID := strings.TrimSpace(msg.ToolCallID)
			if callID == "" {
				callID = "toolu_missing"
			}
			appendWireBlocks("user", []anthropicContentBlock{{
				Type:      "tool_result",
				ToolUseID: callID,
				Content:   msg.PlainText(),
			}})

		case "assistant":
			var blocks []anthropicContentBlock
			if txt := strings.TrimSpace(msg.PlainText()); txt != "" {
				blocks = append(blocks, anthropicContentBlock{
					Type: "text",
					Text: txt,
				})
			}
			for idx, tc := range msg.ToolCalls {
				callID := strings.TrimSpace(tc.ID)
				if callID == "" {
					callID = fmt.Sprintf("toolu_%d", idx+1)
				}
				blocks = append(blocks, anthropicContentBlock{
					Type:  "tool_use",
					ID:    callID,
					Name:  strings.TrimSpace(tc.Function.Name),
					Input: json.RawMessage(normalizeJSONObjectString([]byte(tc.Function.Arguments))),
				})
			}
			if len(blocks) == 0 {
				blocks = append(blocks, anthropicContentBlock{Type: "text", Text: "(empty)"})
			}
			appendWireBlocks("assistant", blocks)

		default: // "user"
			blocks, err := toAnthropicUserBlocks(msg)
			if err != nil {
				return anthropicMessagesPayload{}, "", err
			}
			appendWireBlocks("user", blocks)
		}
	}

	if len(wireMsgs) == 0 {
		return anthropicMessagesPayload{}, "", fmt.Errorf("anthropic_messages (%s): request requires at least one non-system message", c.cfg.ID)
	}
	// Anthropic requires messages[0] to have role=="user".
	if wireMsgs[0].Role != "user" {
		wireMsgs = append([]anthropicWireMessage{{
			Role:    "user",
			Content: []anthropicContentBlock{{Type: "text", Text: "Continue."}},
		}}, wireMsgs...)
	}

	useEphemeralCache := !c.cfg.RequireZDR && c.cfg.PrivacyTier != provenance.PrivacyPaidZDR
	var sysBlocks []anthropicSystemBlock
	if joined := strings.TrimSpace(strings.Join(sysParts, "\n\n")); joined != "" {
		blk := anthropicSystemBlock{
			Type: "text",
			Text: joined,
		}
		if useEphemeralCache {
			blk.CacheControl = &anthropicCacheControl{Type: "ephemeral"}
		}
		sysBlocks = append(sysBlocks, blk)
	}
	if req.ResponseFormat != nil {
		switch strings.ToLower(strings.TrimSpace(req.ResponseFormat.Type)) {
		case "json_object":
			sysBlocks = append(sysBlocks, anthropicSystemBlock{
				Type: "text",
				Text: "Respond strictly with a single valid JSON object and no surrounding markdown fences or prose.",
			})
		case "json_schema":
			schemaNote := "Respond strictly with a single valid JSON object matching the requested JSON Schema and no surrounding markdown fences or prose."
			if req.ResponseFormat.JSONSchema != nil && len(req.ResponseFormat.JSONSchema.Schema) > 0 {
				schemaNote += "\nJSON Schema:\n" + string(req.ResponseFormat.JSONSchema.Schema)
			}
			sysBlocks = append(sysBlocks, anthropicSystemBlock{
				Type: "text",
				Text: schemaNote,
			})
		}
	}

	var tools []anthropicToolDef
	var toolChoice *anthropicToolChoice
	dropTools := false
	tcMode, tcFuncName := parseNormalizedToolChoice(req.ToolChoice)
	switch tcMode {
	case "none":
		dropTools = true
	case "auto":
		toolChoice = &anthropicToolChoice{Type: "auto"}
	case "any":
		toolChoice = &anthropicToolChoice{Type: "any"}
	case "tool":
		if tcFuncName != "" {
			toolChoice = &anthropicToolChoice{Type: "tool", Name: tcFuncName}
		}
	}
	if !dropTools && len(req.Tools) > 0 {
		tools = make([]anthropicToolDef, len(req.Tools))
		for i, td := range req.Tools {
			schemaBytes := td.Function.Parameters
			if len(bytes.TrimSpace(schemaBytes)) == 0 {
				schemaBytes = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			tools[i] = anthropicToolDef{
				Name:        strings.TrimSpace(td.Function.Name),
				Description: strings.TrimSpace(td.Function.Description),
				InputSchema: schemaBytes,
			}
		}
		if useEphemeralCache {
			tools[len(tools)-1].CacheControl = &anthropicCacheControl{Type: "ephemeral"}
		}
	} else {
		toolChoice = nil
	}

	maxToks := 0
	if includeMaxTokens {
		maxToks = req.MaxTokens
		if maxToks <= 0 {
			maxToks = defaultAnthropicMaxTokens
		}
	}

	return anthropicMessagesPayload{
		Model:       model,
		MaxTokens:   maxToks,
		System:      sysBlocks,
		Messages:    wireMsgs,
		Tools:       tools,
		ToolChoice:  toolChoice,
		Temperature: req.Temperature,
	}, model, nil
}

func toAnthropicUserBlocks(msg Message) ([]anthropicContentBlock, error) {
	if len(msg.Parts) == 0 {
		txt := msg.Content
		if txt == "" {
			txt = " "
		}
		return []anthropicContentBlock{{Type: "text", Text: txt}}, nil
	}

	var blocks []anthropicContentBlock
	for _, p := range msg.Parts {
		switch p.Type {
		case "text":
			if p.Text != "" {
				blocks = append(blocks, anthropicContentBlock{Type: "text", Text: p.Text})
			}
		case "image_url":
			if p.ImageURL == nil || strings.TrimSpace(p.ImageURL.URL) == "" {
				continue
			}
			u := strings.TrimSpace(p.ImageURL.URL)
			if mediaType, b64Data, ok := parseDataImageURI(u); ok {
				blocks = append(blocks, anthropicContentBlock{
					Type: "image",
					Source: &anthropicImageSource{
						Type:      "base64",
						MediaType: mediaType,
						Data:      b64Data,
					},
				})
			} else {
				blocks = append(blocks, anthropicContentBlock{
					Type: "image",
					Source: &anthropicImageSource{
						Type: "url",
						URL:  u,
					},
				})
			}
		}
	}
	if len(blocks) == 0 {
		blocks = append(blocks, anthropicContentBlock{Type: "text", Text: " "})
	}
	return blocks, nil
}

func parseDataImageURI(raw string) (mediaType string, b64Data string, ok bool) {
	if !strings.HasPrefix(raw, "data:") {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, "data:")
	meta, data, hasComma := strings.Cut(rest, ",")
	if !hasComma || !strings.HasSuffix(strings.ToLower(meta), ";base64") {
		return "", "", false
	}
	mt := strings.TrimSpace(meta[:len(meta)-len(";base64")])
	if mt == "" {
		mt = "image/png"
	}
	return mt, strings.TrimSpace(data), true
}

func normalizeJSONObjectString(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "{}"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err == nil && obj != nil {
		var trailing any
		if errors.Is(dec.Decode(&trailing), io.EOF) {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if enc.Encode(obj) == nil {
				return strings.TrimSpace(buf.String())
			}
		}
	}
	return "{}"
}

func parseNormalizedToolChoice(tc any) (mode string, funcName string) {
	if tc == nil {
		return "", ""
	}
	if tcStr, ok := tc.(string); ok {
		switch strings.ToLower(strings.TrimSpace(tcStr)) {
		case "none":
			return "none", ""
		case "auto":
			return "auto", ""
		case "required", "any":
			return "any", ""
		default:
			return "", ""
		}
	}

	var rawBytes []byte
	switch v := tc.(type) {
	case json.RawMessage:
		rawBytes = v
	case []byte:
		rawBytes = v
	default:
		var err error
		rawBytes, err = json.Marshal(tc)
		if err != nil {
			return "", ""
		}
	}

	var parsed struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Function *struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if err := json.Unmarshal(rawBytes, &parsed); err != nil {
		return "", ""
	}
	if parsed.Function != nil && strings.TrimSpace(parsed.Function.Name) != "" {
		return "tool", strings.TrimSpace(parsed.Function.Name)
	}
	if strings.TrimSpace(parsed.Name) != "" {
		return "tool", strings.TrimSpace(parsed.Name)
	}
	switch strings.ToLower(strings.TrimSpace(parsed.Type)) {
	case "none":
		return "none", ""
	case "auto":
		return "auto", ""
	case "any", "required":
		return "any", ""
	default:
		return "", ""
	}
}

func normalizeAnthropicStopReason(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "end_turn", "stop_sequence":
		return "stop"
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	default:
		return strings.TrimSpace(raw)
	}
}

func (c *AnthropicMessagesClient) applyHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("anthropic-version", defaultAnthropicAPIVersion)
	for k, v := range c.cfg.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if key := ResolveBYOKKey(req.Context(), c.cfg.ID, c.cfg.APIKeyEnv, APIFormatAnthropicMessages, c.baseURL, c.cfg.APIKey); key != "" {
		req.Header.Set("x-api-key", key)
	}
}
