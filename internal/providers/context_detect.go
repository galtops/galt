package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const contextProbeTimeout = 4 * time.Second

// DetectModelContext probes a live HTTP inference backend to discover the
// effective context window (allocated KV-cache tokens) of model across:
//  1. InsightForge 0-VRAM GET <baseURL>/tokenizer?model=<m>&include_vocab=false
//  2. OpenAI / vLLM / SGLang / LM Studio / OpenRouter GET <baseURL>/models
//  3. llama.cpp llama-server GET <origin>/props
//  4. Native Ollama POST <origin>/api/show
func (c *OpenAICompatClient) DetectModelContext(ctx context.Context, model string) (ModelContextInfo, error) {
	if !c.cfg.Enabled {
		return ModelContextInfo{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	targetModel := strings.TrimSpace(model)
	if targetModel == "" {
		targetModel = strings.TrimSpace(c.cfg.DefaultModel)
	}
	if targetModel == "" {
		return ModelContextInfo{}, fmt.Errorf("openai_compat (%s): model name is required for context detection", c.cfg.ID)
	}

	probeCtx, cancel := context.WithTimeout(ctx, contextProbeTimeout)
	defer cancel()

	// 1. InsightForge white-box 0-VRAM /v1/tokenizer?include_vocab=false probe
	// (only on InsightForge backends or local loopback so commercial endpoints never
	// receive /v1/tokenizer probes).
	if c.hasInsightForgeExtension() || isLoopbackHTTPURL(c.baseURL) {
		if info, ok := c.probeInsightForgeTokenizerContext(probeCtx, targetModel); ok {
			return info, nil
		}
	}

	// 2. OpenAI-compatible GET /v1/models (vLLM max_model_len, OpenRouter/LM Studio context_length).
	if info, ok := c.probeOpenAIModelsContext(probeCtx, targetModel); ok {
		return info, nil
	}

	origin := strings.TrimSuffix(c.baseURL, "/v1")
	origin = strings.TrimRight(origin, "/")
	if origin != "" && !c.hasInsightForgeExtension() && isLocalOrPrivateHTTPURL(c.baseURL) {
		// 3. llama.cpp llama-server GET /props (default_generation_settings.n_ctx).
		if info, ok := c.probeLlamaServerPropsContext(probeCtx, origin, targetModel); ok {
			return info, nil
		}

		// 4. Native Ollama POST /api/show (Modelfile num_ctx parameter or model_info.*.context_length).
		if info, ok := c.probeOllamaShowContext(probeCtx, origin, targetModel); ok {
			return info, nil
		}
	}

	if known := knownCommercialOpenAIContextWindow(targetModel); known > 0 {
		return ModelContextInfo{
			ProviderID:             c.cfg.ID,
			Model:                  targetModel,
			EffectiveContextTokens: known,
			NativeContextTokens:    known,
			Source:                 "openai:catalog",
		}, nil
	}

	return ModelContextInfo{
		ProviderID: c.cfg.ID,
		Model:      targetModel,
	}, fmt.Errorf("openai_compat (%s): backend did not report context window metadata for %q", c.cfg.ID, targetModel)
}

func knownCommercialOpenAIContextWindow(model string) int {
	lower := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(lower, "gpt-4.1"):
		return 1_047_576
	case strings.HasPrefix(lower, "gpt-5"):
		return 400_000
	case strings.HasPrefix(lower, "o3") || strings.HasPrefix(lower, "o4") || strings.HasPrefix(lower, "o1"):
		return 200_000
	case strings.HasPrefix(lower, "gpt-4o") || strings.HasPrefix(lower, "gpt-4-turbo"):
		return 128_000
	case strings.HasPrefix(lower, "grok-4"):
		return 256_000
	case strings.HasPrefix(lower, "grok-3") || strings.HasPrefix(lower, "grok-2"):
		return 131_072
	case strings.HasPrefix(lower, "deepseek-chat") || strings.HasPrefix(lower, "deepseek-reasoner"):
		return 131_072
	default:
		return 0
	}
}

func (c *OpenAICompatClient) probeInsightForgeTokenizerContext(ctx context.Context, model string) (ModelContextInfo, bool) {
	endpoint := c.baseURL + "/tokenizer?model=" + url.QueryEscape(model) + "&include_vocab=false"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ModelContextInfo{}, false
	}
	c.applyHeaders(req, model, false, false)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ModelContextInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ModelContextInfo{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ModelContextInfo{}, false
	}

	var payload struct {
		Model               string `json:"model"`
		ResolvedModel       string `json:"resolved_model"`
		ActiveNumCtx        int    `json:"active_num_ctx"`
		SingleGPUNumCtx     int    `json:"single_gpu_num_ctx"`
		DualGPUNumCtx       int    `json:"dual_gpu_num_ctx"`
		DualGPUOnly         bool   `json:"dual_gpu_only"`
		NumCtx              int    `json:"num_ctx"`
		NativeContextLength int    `json:"native_context_length"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return ModelContextInfo{}, false
	}

	eff := 0
	dualActive := false
	switch {
	case payload.DualGPUOnly && payload.DualGPUNumCtx > 0:
		eff = payload.DualGPUNumCtx
		dualActive = true
	case payload.ActiveNumCtx > 0:
		eff = payload.ActiveNumCtx
		if payload.DualGPUNumCtx > 0 && payload.ActiveNumCtx >= payload.DualGPUNumCtx && payload.ActiveNumCtx > payload.SingleGPUNumCtx {
			dualActive = true
		}
	case payload.SingleGPUNumCtx > 0:
		eff = payload.SingleGPUNumCtx
	case payload.NumCtx > 0:
		eff = payload.NumCtx
	case payload.NativeContextLength > 0:
		eff = payload.NativeContextLength
	}
	if eff <= 0 {
		return ModelContextInfo{}, false
	}

	resolved := strings.TrimSpace(payload.ResolvedModel)
	if resolved == "" {
		resolved = strings.TrimSpace(payload.Model)
	}
	sourcePrefix := "openai_compat"
	switch c.effectiveCompanionFlavor() {
	case BackendGaltForge:
		sourcePrefix = "galtforge"
	case BackendInsightForge:
		sourcePrefix = "insightforge"
	}
	return ModelContextInfo{
		ProviderID:             c.cfg.ID,
		Model:                  model,
		ResolvedModel:          resolved,
		EffectiveContextTokens: eff,
		NativeContextTokens:    payload.NativeContextLength,
		DualGPUContextTokens:   payload.DualGPUNumCtx,
		DualGPUActive:          dualActive,
		Source:                 sourcePrefix + ":/v1/tokenizer",
	}, true
}

func (c *OpenAICompatClient) probeOpenAIModelsContext(ctx context.Context, model string) (ModelContextInfo, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/models", nil)
	if err != nil {
		return ModelContextInfo{}, false
	}
	c.applyHeaders(req, "", false, false)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ModelContextInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ModelContextInfo{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return ModelContextInfo{}, false
	}

	type modelEntry struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ContextLength    int    `json:"context_length"`
		MaxModelLen      int    `json:"max_model_len"`
		MaxContextLength int    `json:"max_context_length"`
		ContextWindow    int    `json:"context_window"`
		NumCtx           int    `json:"num_ctx"`
		NCtx             int    `json:"n_ctx"`
		TopProvider      struct {
			ContextLength int `json:"context_length"`
		} `json:"top_provider"`
	}
	var wire struct {
		Data   []modelEntry `json:"data"`
		Models []modelEntry `json:"models"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return ModelContextInfo{}, false
	}

	all := append([]modelEntry(nil), wire.Data...)
	all = append(all, wire.Models...)
	if len(all) == 0 {
		return ModelContextInfo{}, false
	}

	extractCtx := func(e modelEntry) int {
		for _, v := range []int{
			e.TopProvider.ContextLength,
			e.ContextLength,
			e.MaxModelLen,
			e.MaxContextLength,
			e.ContextWindow,
			e.NumCtx,
			e.NCtx,
		} {
			if v > 0 {
				return v
			}
		}
		return 0
	}

	targetLower := strings.ToLower(strings.TrimSpace(model))
	for _, e := range all {
		id := strings.TrimSpace(e.ID)
		name := strings.TrimSpace(e.Name)
		if strings.ToLower(id) == targetLower || strings.ToLower(name) == targetLower {
			if ctxLen := extractCtx(e); ctxLen > 0 {
				resolved := id
				if resolved == "" {
					resolved = name
				}
				return ModelContextInfo{
					ProviderID:             c.cfg.ID,
					Model:                  model,
					ResolvedModel:          resolved,
					EffectiveContextTokens: ctxLen,
					NativeContextTokens:    e.ContextLength,
					Source:                 "openai:/v1/models",
				}, true
			}
		}
	}

	// Single-model servers (such as a dedicated vLLM or llama-server deployment)
	// sometimes serve one model ID while callers pass a logical alias.
	if len(all) == 1 {
		if ctxLen := extractCtx(all[0]); ctxLen > 0 {
			resolved := strings.TrimSpace(all[0].ID)
			if resolved == "" {
				resolved = strings.TrimSpace(all[0].Name)
			}
			return ModelContextInfo{
				ProviderID:             c.cfg.ID,
				Model:                  model,
				ResolvedModel:          resolved,
				EffectiveContextTokens: ctxLen,
				NativeContextTokens:    all[0].ContextLength,
				Source:                 "openai:/v1/models",
			}, true
		}
	}
	return ModelContextInfo{}, false
}

func (c *OpenAICompatClient) probeLlamaServerPropsContext(ctx context.Context, origin string, model string) (ModelContextInfo, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/props", nil)
	if err != nil {
		return ModelContextInfo{}, false
	}
	c.applyHeaders(req, "", false, false)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ModelContextInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ModelContextInfo{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ModelContextInfo{}, false
	}

	var props struct {
		NCtx                      int `json:"n_ctx"`
		DefaultGenerationSettings struct {
			NCtx int `json:"n_ctx"`
		} `json:"default_generation_settings"`
	}
	if json.Unmarshal(raw, &props) != nil {
		return ModelContextInfo{}, false
	}
	nCtx := props.DefaultGenerationSettings.NCtx
	if nCtx <= 0 {
		nCtx = props.NCtx
	}
	if nCtx <= 0 {
		return ModelContextInfo{}, false
	}
	return ModelContextInfo{
		ProviderID:             c.cfg.ID,
		Model:                  model,
		EffectiveContextTokens: nCtx,
		Source:                 "llama-server:/props",
	}, true
}

func (c *OpenAICompatClient) probeOllamaShowContext(ctx context.Context, origin string, model string) (ModelContextInfo, bool) {
	body, err := json.Marshal(map[string]string{"model": model})
	if err != nil {
		return ModelContextInfo{}, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/show", bytes.NewReader(body))
	if err != nil {
		return ModelContextInfo{}, false
	}
	c.applyHeaders(req, "", false, false)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ModelContextInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ModelContextInfo{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return ModelContextInfo{}, false
	}

	var show struct {
		Parameters string         `json:"parameters"`
		ModelInfo  map[string]any `json:"model_info"`
	}
	if json.Unmarshal(raw, &show) != nil {
		return ModelContextInfo{}, false
	}

	paramNumCtx := parseModelfileNumCtx(show.Parameters)
	nativeCtx := 0
	for k, v := range show.ModelInfo {
		if strings.HasSuffix(strings.ToLower(k), ".context_length") || strings.EqualFold(k, "context_length") {
			switch n := v.(type) {
			case float64:
				if int(n) > nativeCtx {
					nativeCtx = int(n)
				}
			case int:
				if n > nativeCtx {
					nativeCtx = n
				}
			}
		}
	}

	eff := paramNumCtx
	src := "ollama:/api/show(num_ctx)"
	if eff <= 0 && nativeCtx > 0 {
		eff = nativeCtx
		src = "ollama:/api/show(model_info)"
	}
	if eff <= 0 {
		return ModelContextInfo{}, false
	}
	return ModelContextInfo{
		ProviderID:             c.cfg.ID,
		Model:                  model,
		EffectiveContextTokens: eff,
		NativeContextTokens:    nativeCtx,
		Source:                 src,
	}, true
}

func isLocalOrPrivateHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".lan") ||
		strings.HasSuffix(host, ".home.arpa") ||
		!strings.Contains(host, ".") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func parseModelfileNumCtx(params string) int {
	for _, line := range strings.Split(params, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && strings.EqualFold(fields[0], "num_ctx") {
			if n, err := strconv.Atoi(strings.Trim(fields[1], `"'`)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}
