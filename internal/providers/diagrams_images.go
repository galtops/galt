package providers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/galtops/galt/internal/diagrams"
)

const (
	remoteDiagramTimeout  = 8 * time.Second
	runtimeCapTimeout     = 1500 * time.Millisecond
	transientRetryBackoff = 250 * time.Millisecond
)

// DiagramRenderRequest models POST /v1/diagrams/render on InsightForge and Galt's built-in engine.
type DiagramRenderRequest struct {
	Engine       string  `json:"engine"`
	Source       string  `json:"source"`
	OutputFormat string  `json:"output_format"`
	Theme        string  `json:"theme,omitempty"`
	Layout       string  `json:"layout,omitempty"`
	Title        string  `json:"title,omitempty"`
	Scale        float64 `json:"scale,omitempty"`
	VisionAudit  bool    `json:"vision_audit,omitempty"`
}

// DiagramVisionQC captures optional InsightForge $0 vision legibility feedback.
type DiagramVisionQC struct {
	Legible bool     `json:"legible"`
	Issues  []string `json:"issues,omitempty"`
	Summary string   `json:"summary,omitempty"`
}

// DiagramRenderResponse captures either InsightForge's remote render or Galt's
// built-in zero-CGO fallback render.
type DiagramRenderResponse struct {
	Valid        bool             `json:"valid"`
	Engine       string           `json:"engine"`
	SVG          string           `json:"svg,omitempty"`
	PNGBase64    string           `json:"png_base64,omitempty"`
	PNGBytes     []byte           `json:"-"`
	Width        int              `json:"width,omitempty"`
	Height       int              `json:"height,omitempty"`
	Line         int              `json:"line,omitempty"`
	Error        string           `json:"error,omitempty"`
	Warnings     []string         `json:"warnings,omitempty"`
	RenderMS     int64            `json:"render_ms"`
	VisionQC     *DiagramVisionQC `json:"vision_qc,omitempty"`
	Backend      string           `json:"backend"`
	FallbackUsed bool             `json:"fallback_used,omitempty"`
	FallbackNote string           `json:"fallback_note,omitempty"`
}

// DiagramRenderer compiles declarative diagram DSLs via a remote backend (e.g. InsightForge).
type DiagramRenderer interface {
	RenderDiagram(ctx context.Context, req DiagramRenderRequest) (DiagramRenderResponse, error)
}

// ImageGenerateRequest models OpenAI- & InsightForge-compatible POST /v1/images/generations.
type ImageGenerateRequest struct {
	Model          string `json:"model,omitempty"`
	Prompt         string `json:"prompt"`
	N              int    `json:"n,omitempty"`
	Size           string `json:"size,omitempty"`
	ResponseFormat string `json:"response_format,omitempty"` // defaults to "b64_json"
	Quality        string `json:"quality,omitempty"`
}

// GeneratedImage holds one decoded raster image returned by an ImageGenerator.
type GeneratedImage struct {
	Bytes         []byte `json:"-"`
	B64JSON       string `json:"b64_json,omitempty"`
	URL           string `json:"url,omitempty"`
	RevisedPrompt string `json:"revised_prompt,omitempty"`
	MimeType      string `json:"mime_type,omitempty"`
}

// ImageGenerateResponse captures rendered image artifacts and billing telemetry.
type ImageGenerateResponse struct {
	Images    []GeneratedImage
	Provider  string
	Model     string
	LatencyMS int64
	Usage     TokenUsage
}

// ImageGenerator executes generative raster image synthesis (InsightForge ComfyUI GPU-1 or OpenAI BYOK).
type ImageGenerator interface {
	GenerateImage(ctx context.Context, req ImageGenerateRequest) (ImageGenerateResponse, error)
}

// RuntimeCapacity models InsightForge's 0-VRAM GET /v1/runtime/capacity telemetry
// so Galt's multi-agent scheduler adapts local worker concurrency without VRAM thrashing.
type RuntimeCapacity struct {
	SingleGPUParallelSlots          int    `json:"single_gpu_parallel_slots"`
	DualGPULeaseActive              bool   `json:"dual_gpu_lease_active"`
	DualGPULeasedModel              string `json:"dual_gpu_leased_model"`
	ImageWorkerBusy                 bool   `json:"image_worker_busy"`
	ChatInFlight                    int    `json:"chat_in_flight"`
	ChatQueued                      int    `json:"chat_queued"`
	RecommendedLocalChatConcurrency int    `json:"recommended_local_chat_concurrency"`
	RecommendedImageConcurrency     int    `json:"recommended_image_concurrency"`
}

// RuntimeCapacityProber queries live GPU concurrency slots on backends that expose them.
type RuntimeCapacityProber interface {
	ProbeRuntimeCapacity(ctx context.Context) (RuntimeCapacity, error)
}

// RenderDiagram invokes POST <baseURL>/diagrams/render on an OpenAICompatClient (InsightForge).
func (c *OpenAICompatClient) RenderDiagram(ctx context.Context, req DiagramRenderRequest) (DiagramRenderResponse, error) {
	if !c.cfg.Enabled {
		return DiagramRenderResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if strings.TrimSpace(req.Source) == "" {
		return DiagramRenderResponse{}, errors.New("diagrams/render: source is required")
	}
	if strings.TrimSpace(req.Engine) == "" {
		req.Engine = diagrams.EngineAuto
	}
	if strings.TrimSpace(req.OutputFormat) == "" {
		req.OutputFormat = diagrams.FormatSVG
	}

	bodyBytes, err := json.Marshal(req)
	if err != nil {
		return DiagramRenderResponse{}, err
	}

	tCtx, cancel := context.WithTimeout(ctx, remoteDiagramTimeout)
	defer cancel()

	var resp *http.Response
	var doErr error
	for attempt := 0; attempt < 2; attempt++ {
		httpReq, bErr := http.NewRequestWithContext(tCtx, http.MethodPost, c.baseURL+"/diagrams/render", bytes.NewReader(bodyBytes))
		if bErr != nil {
			return DiagramRenderResponse{}, bErr
		}
		c.applyHeaders(httpReq, "", false, false)
		resp, doErr = c.httpClient.Do(httpReq)
		if doErr == nil && (resp.StatusCode < 502 || resp.StatusCode > 504) {
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if attempt == 0 && tCtx.Err() == nil {
			time.Sleep(transientRetryBackoff)
		}
	}
	if doErr != nil {
		return DiagramRenderResponse{}, fmt.Errorf("post %s/diagrams/render: %w", c.baseURL, doErr)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		return DiagramRenderResponse{}, err
	}
	if len(raw) > maxHTTPResponseBytes {
		return DiagramRenderResponse{}, fmt.Errorf("diagrams/render response exceeded %d bytes", maxHTTPResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return DiagramRenderResponse{}, fmt.Errorf("diagrams/render (%s) HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(raw), 300))
	}

	var parsed DiagramRenderResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return DiagramRenderResponse{}, fmt.Errorf("decode diagrams/render json: %w", err)
	}
	if parsed.PNGBase64 != "" {
		if decoded, dErr := base64.StdEncoding.DecodeString(parsed.PNGBase64); dErr == nil {
			parsed.PNGBytes = decoded
		}
	}
	parsed.Backend = c.cfg.ID + ":/v1/diagrams/render"
	return parsed, nil
}

// RenderDiagramResilient attempts a configured remote DiagramRenderer (e.g.
// InsightForge's studio-sandbox) first, and transparently falls back to Galt's
// built-in zero-CGO deterministic compiler whenever the remote backend is nil,
// returns 404 (not yet deployed), or experiences a transient outage/restart.
// Syntax errors (`Valid: false`) are returned faithfully without masking them.
func RenderDiagramResilient(ctx context.Context, remote DiagramRenderer, req DiagramRenderRequest) (DiagramRenderResponse, error) {
	var fallbackReason string
	if remote != nil {
		remoteRes, err := remote.RenderDiagram(ctx, req)
		if err == nil {
			return remoteRes, nil
		}
		if ctx.Err() != nil {
			return DiagramRenderResponse{}, ctx.Err()
		}
		fallbackReason = err.Error()
	}

	localRes, err := diagrams.Render(diagrams.RenderRequest{
		Engine:       req.Engine,
		Source:       req.Source,
		OutputFormat: req.OutputFormat,
		Theme:        req.Theme,
		Title:        req.Title,
		Scale:        req.Scale,
	})
	if err != nil {
		return DiagramRenderResponse{}, err
	}
	out := DiagramRenderResponse{
		Valid:        localRes.Valid,
		Engine:       localRes.Engine,
		SVG:          localRes.SVG,
		PNGBase64:    localRes.PNGBase64,
		PNGBytes:     localRes.PNGBytes,
		Width:        localRes.Width,
		Height:       localRes.Height,
		Line:         localRes.Line,
		Error:        localRes.Error,
		Warnings:     localRes.Warnings,
		RenderMS:     localRes.RenderMS,
		Backend:      localRes.Backend,
		FallbackUsed: fallbackReason != "",
		FallbackNote: fallbackReason,
	}
	return out, nil
}

// GenerateImage invokes POST <baseURL>/images/generations (InsightForge ComfyUI
// GPU-1 auto-lease or OpenAI/ChatGPT BYOK /v1/images/generations) with bounded
// retry resilience across brief rolling service restarts.
func (c *OpenAICompatClient) GenerateImage(ctx context.Context, req ImageGenerateRequest) (ImageGenerateResponse, error) {
	if !c.cfg.Enabled {
		return ImageGenerateResponse{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return ImageGenerateResponse{}, errors.New("images/generations: prompt is required")
	}
	if req.N <= 0 {
		req.N = 1
	}
	if strings.TrimSpace(req.Size) == "" {
		req.Size = "1024x1024"
	}
	// OpenAI's newer gpt-image-1 returns b64_json by default and rejects response_format;
	// DALL-E and InsightForge accept b64_json cleanly.
	wirePayload := map[string]any{
		"prompt": strings.TrimSpace(req.Prompt),
		"n":      req.N,
		"size":   req.Size,
	}
	if m := strings.TrimSpace(req.Model); m != "" {
		wirePayload["model"] = m
		if !strings.HasPrefix(strings.ToLower(m), "gpt-image") {
			rf := strings.TrimSpace(req.ResponseFormat)
			if rf == "" {
				rf = "b64_json"
			}
			wirePayload["response_format"] = rf
		}
	} else {
		wirePayload["response_format"] = "b64_json"
	}
	if q := strings.TrimSpace(req.Quality); q != "" {
		wirePayload["quality"] = q
	}

	bodyBytes, err := json.Marshal(wirePayload)
	if err != nil {
		return ImageGenerateResponse{}, err
	}

	start := time.Now()
	var resp *http.Response
	var doErr error
	for attempt := 0; attempt < 2; attempt++ {
		httpReq, bErr := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/images/generations", bytes.NewReader(bodyBytes))
		if bErr != nil {
			return ImageGenerateResponse{}, bErr
		}
		c.applyHeaders(httpReq, req.Model, false, c.hasInsightForgeExtension())
		if c.hasInsightForgeExtension() {
			if imgKey := c.resolveInsightForgeImagesKey(ctx); imgKey != "" {
				httpReq.Header.Set("Authorization", "Bearer "+imgKey)
			}
		}
		resp, doErr = c.httpClient.Do(httpReq)
		if doErr == nil && (resp.StatusCode < 502 || resp.StatusCode > 504) {
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if attempt == 0 && ctx.Err() == nil {
			time.Sleep(transientRetryBackoff)
		}
	}
	if doErr != nil {
		return ImageGenerateResponse{}, fmt.Errorf("post %s/images/generations: %w", c.baseURL, doErr)
	}
	defer resp.Body.Close()
	latencyMS := time.Since(start).Milliseconds()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return ImageGenerateResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusForbidden && c.hasInsightForgeExtension() && strings.Contains(string(raw), `"images" scope`) {
			hintEnv := strings.TrimSpace(c.cfg.ImagesAPIKeyEnv)
			if hintEnv == "" {
				hintEnv = "GALTFORGE_IMAGES_API_KEY"
			}
			return ImageGenerateResponse{}, fmt.Errorf(
				"images/generations (%s) HTTP 403: API key lacks \"images\" scope (configure an images-scoped key via %s in ~/.config/galt/.env)",
				c.cfg.ID, hintEnv,
			)
		}
		return ImageGenerateResponse{}, fmt.Errorf("images/generations (%s) HTTP %d: %s", c.cfg.ID, resp.StatusCode, trimExcerpt(string(raw), 400))
	}

	var wire struct {
		Model string `json:"model"`
		Data  []struct {
			B64JSON       string `json:"b64_json"`
			URL           string `json:"url"`
			RevisedPrompt string `json:"revised_prompt"`
			MimeType      string `json:"mime_type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ImageGenerateResponse{}, fmt.Errorf("decode images/generations json: %w", err)
	}
	if len(wire.Data) == 0 {
		return ImageGenerateResponse{}, fmt.Errorf("images/generations (%s): response contained zero images", c.cfg.ID)
	}

	imgs := make([]GeneratedImage, 0, len(wire.Data))
	for _, item := range wire.Data {
		var imgBytes []byte
		if strings.TrimSpace(item.B64JSON) != "" {
			cleanB64 := strings.TrimSpace(item.B64JSON)
			if _, payload, ok := parseDataImageURI(cleanB64); ok {
				cleanB64 = payload
			}
			decoded, dErr := base64.StdEncoding.DecodeString(cleanB64)
			if dErr != nil {
				return ImageGenerateResponse{}, fmt.Errorf("images/generations (%s): decode base64 image: %w", c.cfg.ID, dErr)
			}
			imgBytes = decoded
		}
		mime := strings.TrimSpace(item.MimeType)
		if mime == "" {
			mime = sniffImageMime(imgBytes)
		}
		imgs = append(imgs, GeneratedImage{
			Bytes:         imgBytes,
			B64JSON:       item.B64JSON,
			URL:           item.URL,
			RevisedPrompt: item.RevisedPrompt,
			MimeType:      mime,
		})
	}

	resolvedModel := strings.TrimSpace(wire.Model)
	if resolvedModel == "" {
		resolvedModel = strings.TrimSpace(req.Model)
	}
	if resolvedModel == "" {
		resolvedModel = c.cfg.ID
	}

	return ImageGenerateResponse{
		Images:    imgs,
		Provider:  c.cfg.ID,
		Model:     resolvedModel,
		LatencyMS: latencyMS,
	}, nil
}

func (c *OpenAICompatClient) resolveInsightForgeImagesKey(ctx context.Context) string {
	candidates := make([]string, 0, 3)
	if explicit := strings.TrimSpace(c.cfg.ImagesAPIKeyEnv); explicit != "" {
		candidates = append(candidates, explicit)
	}
	for _, fallback := range []string{"GALTFORGE_IMAGES_API_KEY", "INSIGHTFORGE_IMAGES_API_KEY"} {
		dup := false
		for _, existing := range candidates {
			if existing == fallback {
				dup = true
				break
			}
		}
		if !dup {
			candidates = append(candidates, fallback)
		}
	}
	for _, envName := range candidates {
		if byokVal := ResolveBYOKKey(ctx, "", envName, APIFormatOpenAICompat, c.baseURL, ""); byokVal != "" {
			return byokVal
		}
	}
	staticFallback := ""
	for _, envName := range candidates {
		if v := ResolveEnv(envName, nil); v != "" {
			staticFallback = v
			break
		}
	}
	if staticFallback == "" {
		staticFallback = strings.TrimSpace(c.cfg.ImagesAPIKey)
	}
	return ResolveBYOKKey(ctx, c.cfg.ID, candidates[0], APIFormatOpenAICompat, c.baseURL, staticFallback)
}

// GenerateImage on MeteredOpenAIClient wraps OpenAI/BYOK image generation with
// BYOK credential verification and SQLite monthly_cap_usd accounting.
func (m *MeteredOpenAIClient) GenerateImage(ctx context.Context, req ImageGenerateRequest) (ImageGenerateResponse, error) {
	ig, ok := m.upstream.(ImageGenerator)
	if !ok || ig == nil {
		return ImageGenerateResponse{}, fmt.Errorf("metered_api (%s): provider api_format=%s does not expose /v1/images/generations", m.cfg.ID, m.apiFormat)
	}
	if strings.TrimSpace(req.Model) == "" && strings.Contains(strings.ToLower(m.baseURL), "api.openai.com") {
		req.Model = "gpt-image-1"
	}
	n := max(1, req.N)
	estCostUSD := estimateWorstCaseImageUSD(req.Model, req.Size, req.Quality, n)
	now := m.cfg.NowFunc().UTC()
	reservedMonth := now.Format("2006-01")

	capUSD, preSpent, dbCommitted, uncappedBYOK, err := m.reserveBudgetPreFlight(ctx, now, reservedMonth, estCostUSD)
	if err != nil {
		return ImageGenerateResponse{}, err
	}
	settled := false
	defer func() {
		if !settled && !uncappedBYOK {
			_ = m.reconcileTurnBudget(context.WithoutCancel(ctx), reservedMonth, estCostUSD, 0, dbCommitted)
		}
	}()

	effKey := ResolveBYOKKey(ctx, m.cfg.ID, m.cfg.APIKeyEnv, m.apiFormat, m.baseURL, m.cfg.APIKey)
	if effKey == "" && (!m.isLocal || m.cfg.BYOK) {
		return ImageGenerateResponse{}, fmt.Errorf("%w (%s)", ErrMeteredAPIKeyMissing, m.cfg.ID)
	}

	res, err := ig.GenerateImage(ctx, req)
	if err != nil {
		return ImageGenerateResponse{}, err
	}
	res.Usage = TokenUsage{
		EstCostUSD: estCostUSD,
		Estimated:  true,
	}
	if uncappedBYOK {
		settled = true
		m.mu.Lock()
		if reservedMonth != m.trackedMonth {
			m.trackedMonth = reservedMonth
			m.baselineDBSpent = 0
			m.sessionDeltaUSD = 0
		}
		m.sessionDeltaUSD += estCostUSD
		m.mu.Unlock()
		return res, nil
	}

	settled = true
	if recErr := m.reconcileTurnBudget(context.WithoutCancel(ctx), reservedMonth, estCostUSD, estCostUSD, dbCommitted); recErr != nil {
		return res, recErr
	}
	if dbCommitted {
		res.Usage.SpendCommitted = true
	}
	if preSpent+estCostUSD > capUSD+1e-9 {
		return res, fmt.Errorf("%w: %s image spend exceeded $%.2f cap", ErrBudgetCapReached, m.cfg.ID, capUSD)
	}
	return res, nil
}

func estimateWorstCaseImageUSD(model, size, quality string, n int) float64 {
	if n <= 0 {
		n = 1
	}
	mLower := strings.ToLower(strings.TrimSpace(model))
	qLower := strings.ToLower(strings.TrimSpace(quality))
	szLower := strings.ToLower(strings.TrimSpace(size))
	if szLower == "" {
		szLower = "1024x1024"
	}
	isWide := szLower != "1024x1024" && szLower != "512x512" && szLower != "256x256"

	var perImage float64
	switch {
	case strings.HasPrefix(mLower, "gpt-image"):
		switch qLower {
		case "low":
			if isWide {
				perImage = 0.03
			} else {
				perImage = 0.02
			}
		case "medium":
			if isWide {
				perImage = 0.07
			} else {
				perImage = 0.05
			}
		default: // "high", "hd", "auto", or "" (worst-case when auto selects high quality)
			if isWide {
				perImage = 0.25
			} else {
				perImage = 0.19
			}
		}

	case strings.Contains(mLower, "dall-e-3"):
		if qLower == "hd" || qLower == "high" {
			if isWide {
				perImage = 0.12
			} else {
				perImage = 0.08
			}
		} else if isWide {
			perImage = 0.08
		} else {
			perImage = 0.04
		}

	default:
		if qLower == "hd" || qLower == "high" {
			if isWide {
				perImage = 0.12
			} else {
				perImage = 0.08
			}
		} else if isWide {
			perImage = 0.08
		} else {
			perImage = 0.04
		}
	}
	return perImage * float64(n)
}

// ProbeRuntimeCapacity queries GET <baseURL>/runtime/capacity on InsightForge
// with a short 1.5s timeout so multi-agent schedulers never stall if the local
// server is restarting or runs plain Ollama/vLLM without the endpoint.
func (c *OpenAICompatClient) ProbeRuntimeCapacity(ctx context.Context) (RuntimeCapacity, error) {
	if !c.cfg.Enabled {
		return RuntimeCapacity{}, fmt.Errorf("%w: %s", ErrProviderDisabled, c.cfg.ID)
	}
	pCtx, cancel := context.WithTimeout(ctx, runtimeCapTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(pCtx, http.MethodGet, c.baseURL+"/runtime/capacity", nil)
	if err != nil {
		return RuntimeCapacity{}, err
	}
	c.applyHeaders(httpReq, "", false, false)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return RuntimeCapacity{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return RuntimeCapacity{}, fmt.Errorf("runtime/capacity HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return RuntimeCapacity{}, err
	}
	var capSnap RuntimeCapacity
	if err := json.Unmarshal(raw, &capSnap); err != nil {
		return RuntimeCapacity{}, err
	}
	return capSnap, nil
}

func sniffImageMime(b []byte) string {
	switch {
	case len(b) >= 8 && string(b[:8]) == "\x89PNG\r\n\x1a\n":
		return "image/png"
	case len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF:
		return "image/jpeg"
	case len(b) >= 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "image/webp"
	default:
		return "image/png"
	}
}
