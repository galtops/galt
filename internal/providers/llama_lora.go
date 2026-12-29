package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// LlamaServerAdapterConfig configures a dynamic llama-server /lora-adapters client
// with provider-scoped custom headers and BYOK context credential resolution.
type LlamaServerAdapterConfig struct {
	ProviderID string
	BaseURL    string
	APIKey     string
	APIKeyEnv  string
	Headers    map[string]string
	HTTPClient *http.Client
}

// LlamaServerAdapterClient implements AdapterLoader against llama.cpp's
// llama-server GET/POST /lora-adapters endpoints for dynamic Cartridge LoRA
// scale switching without process restarts.
type LlamaServerAdapterClient struct {
	providerID string
	baseURL    string
	rootURL    string
	apiKey     string
	apiKeyEnv  string
	headers    map[string]string
	httpClient *http.Client
}

// NewLlamaServerAdapterClient constructs a dynamic LoRA controller from either
// a server root URL ("http://127.0.0.1:8081") or an OpenAI "/v1" base URL.
func NewLlamaServerAdapterClient(baseURL, apiKey string, hc *http.Client) (*LlamaServerAdapterClient, error) {
	return NewLlamaServerAdapterClientWithConfig(LlamaServerAdapterConfig{
		BaseURL:    baseURL,
		APIKey:     apiKey,
		HTTPClient: hc,
	})
}

// NewLlamaServerAdapterClientWithConfig constructs a dynamic LoRA controller
// preserving custom headers and ResolveBYOKKey support.
func NewLlamaServerAdapterClientWithConfig(cfg LlamaServerAdapterConfig) (*LlamaServerAdapterClient, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if trimmed == "" {
		return nil, errors.New("llama_lora: server base_url is required")
	}
	root := strings.TrimSuffix(trimmed, "/v1")
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	var hdrCopy map[string]string
	if len(cfg.Headers) > 0 {
		hdrCopy = make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			hdrCopy[k] = v
		}
	}
	return &LlamaServerAdapterClient{
		providerID: strings.TrimSpace(cfg.ProviderID),
		baseURL:    trimmed,
		rootURL:    root,
		apiKey:     strings.TrimSpace(cfg.APIKey),
		apiKeyEnv:  strings.TrimSpace(cfg.APIKeyEnv),
		headers:    hdrCopy,
		httpClient: hc,
	}, nil
}

func (c *LlamaServerAdapterClient) applyHeaders(ctx context.Context, req *http.Request) {
	req.Header.Set("Accept", "application/json")
	for k, v := range c.headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	if key := ResolveBYOKKey(ctx, c.providerID, c.apiKeyEnv, APIFormatOpenAICompat, c.baseURL, c.apiKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
}

// ListAdapters queries GET /lora-adapters for preloaded LoRA slots and active scales.
func (c *LlamaServerAdapterClient) ListAdapters(ctx context.Context) ([]AdapterInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.rootURL+"/lora-adapters", nil)
	if err != nil {
		return nil, fmt.Errorf("build GET /lora-adapters request: %w", err)
	}
	c.applyHeaders(ctx, req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get %s/lora-adapters: %w", c.rootURL, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read /lora-adapters response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return nil, fmt.Errorf("%w (GET /lora-adapters HTTP %d)", ErrAdaptersUnsupported, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("llama-server GET /lora-adapters HTTP %d: %s", resp.StatusCode, trimExcerpt(string(raw), 300))
	}

	var adapters []AdapterInfo
	if err := json.Unmarshal(raw, &adapters); err != nil {
		return nil, fmt.Errorf("decode /lora-adapters json: %w", err)
	}
	sort.Slice(adapters, func(i, j int) bool { return adapters[i].ID < adapters[j].ID })
	return adapters, nil
}

type loraScaleUpdate struct {
	ID    int     `json:"id"`
	Scale float32 `json:"scale"`
}

// SetAdapterScales posts updated scale weights to POST /lora-adapters in
// deterministic ascending adapter ID order.
func (c *LlamaServerAdapterClient) SetAdapterScales(ctx context.Context, scales map[int]float32) error {
	updates := make([]loraScaleUpdate, 0, len(scales))
	for id, scale := range scales {
		if id < 0 {
			return fmt.Errorf("llama_lora: negative adapter id %d", id)
		}
		if scale < 0 {
			return fmt.Errorf("llama_lora: negative scale %f for adapter %d", scale, id)
		}
		updates = append(updates, loraScaleUpdate{ID: id, Scale: scale})
	}
	sort.Slice(updates, func(i, j int) bool { return updates[i].ID < updates[j].ID })

	bodyBytes, err := json.Marshal(updates)
	if err != nil {
		return fmt.Errorf("marshal /lora-adapters payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.rootURL+"/lora-adapters", bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build POST /lora-adapters request: %w", err)
	}
	c.applyHeaders(ctx, req)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post %s/lora-adapters: %w", c.rootURL, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read POST /lora-adapters response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return fmt.Errorf("%w (POST /lora-adapters HTTP %d)", ErrAdaptersUnsupported, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("llama-server POST /lora-adapters HTTP %d: %s", resp.StatusCode, trimExcerpt(string(raw), 300))
	}
	return nil
}
