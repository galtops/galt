package tokenizer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/providers"
)

const (
	// maxVocabResponseBytes bounds GET /tokenizer?include_vocab=true payloads.
	// A 248K-token Qwen 3.5/3.8 vocabulary JSON with merge rules is ~12–18 MiB;
	// 64 MiB leaves generous headroom for large multilingual vocabularies while
	// preventing unbounded memory allocation from malformed responses.
	maxVocabResponseBytes = 64 << 20

	// maxTokenizeResponseBytes bounds POST /tokenize responses (token ID arrays
	// and optional per-token breakdown objects).
	maxTokenizeResponseBytes = 16 << 20

	defaultOracleHTTPTimeout = 45 * time.Second
)

// OracleHTTPError represents a non-2xx HTTP status returned by the tokenizer oracle.
type OracleHTTPError struct {
	Op         string
	StatusCode int
	Body       string
}

func (e *OracleHTTPError) Error() string {
	return fmt.Sprintf("tokenizer oracle %s HTTP %d: %s", e.Op, e.StatusCode, e.Body)
}

// BoolPtr returns a pointer to v for optional tri-state fields in
// OracleTokenizeRequest (AllowSpecial, AddBOS, Detail).
func BoolPtr(v bool) *bool {
	return &v
}

// V1TokenizerInfoResponse represents the white-box GGUF metadata and vocabulary
// payload returned by InsightForge's GET /v1/tokenizer?model=...&include_vocab=true.
type V1TokenizerInfoResponse struct {
	Model               string   `json:"model"`
	ResolvedModel       string   `json:"resolved_model"`
	Architecture        string   `json:"architecture,omitempty"`
	Family              string   `json:"family,omitempty"`
	TokenizerModel      string   `json:"tokenizer_model"`
	TokenizerPre        string   `json:"tokenizer_pre"`
	Tokens              []string `json:"tokens,omitempty"`
	Merges              []string `json:"merges,omitempty"`
	TokenTypes          []int    `json:"token_types,omitempty"`
	BOSTokenID          int      `json:"bos_token_id"`
	EOSTokenID          int      `json:"eos_token_id"`
	PadTokenID          int      `json:"pad_token_id"`
	AddBOSToken         *bool    `json:"add_bos_token,omitempty"`
	AddEOSToken         *bool    `json:"add_eos_token,omitempty"`
	VocabSize           int      `json:"vocab_size"`
	MergesCount         int      `json:"merges_count,omitempty"`
	NativeContextLength int      `json:"native_context_length,omitempty"`
	SingleGPUNumCtx     int      `json:"single_gpu_num_ctx"`
	DualGPUNumCtx       int      `json:"dual_gpu_num_ctx"`
	ActiveNumCtx        int      `json:"active_num_ctx,omitempty"`
	DualGPUOnly         bool     `json:"dual_gpu_only"`
}

// VocabMeta summarizes GGUF model, tokenizer family, and GPU plane context
// limits accompanying a fetched Spec.
type VocabMeta struct {
	Model               string `json:"model"`
	ResolvedModel       string `json:"resolved_model"`
	Architecture        string `json:"architecture,omitempty"`
	Family              string `json:"family,omitempty"`
	TokenizerModel      string `json:"tokenizer_model"`
	TokenizerPre        string `json:"tokenizer_pre"`
	VocabSize           int    `json:"vocab_size"`
	MergesCount         int    `json:"merges_count"`
	BOSTokenID          int    `json:"bos_token_id"`
	EOSTokenID          int    `json:"eos_token_id"`
	PadTokenID          int    `json:"pad_token_id"`
	AddBOS              bool   `json:"add_bos"`
	NativeContextLength int    `json:"native_context_length,omitempty"`
	SingleGPUNumCtx     int    `json:"single_gpu_num_ctx"`
	DualGPUNumCtx       int    `json:"dual_gpu_num_ctx"`
	ActiveNumCtx        int    `json:"active_num_ctx,omitempty"`
	DualGPUOnly         bool   `json:"dual_gpu_only"`
	FromDiskCache       bool   `json:"from_disk_cache,omitempty"`
}

// OracleTokenizeRequest is the request payload for InsightForge POST /v1/tokenize.
// Supply either Text (raw prompt/file span) or Messages (ChatML-framed turn array).
type OracleTokenizeRequest struct {
	Model        string              `json:"model"`
	Text         string              `json:"text,omitempty"`
	Messages     []providers.Message `json:"messages,omitempty"`
	AllowSpecial *bool               `json:"allow_special,omitempty"`
	AddBOS       *bool               `json:"add_bos,omitempty"`
	Detail       *bool               `json:"detail,omitempty"`
}

// OracleMessageTokenCount reports per-message payload token counts returned by
// InsightForge when POST /v1/tokenize is invoked with Messages.
type OracleMessageTokenCount struct {
	Index         int    `json:"index"`
	Role          string `json:"role"`
	ContentTokens int    `json:"content_tokens"`
}

// OracleTokenizeResponse captures the ground-truth tokenization output from
// InsightForge POST /v1/tokenize.
type OracleTokenizeResponse struct {
	Model         string                    `json:"model"`
	Count         int                       `json:"count"`
	Tokens        []int                     `json:"tokens"`
	Details       []TokenDetail             `json:"details,omitempty"`
	Messages      []OracleMessageTokenCount `json:"messages,omitempty"`
	NumCtx        int                       `json:"num_ctx"`
	TokenizerPre  string                    `json:"tokenizer_pre"`
	TokenizerType string                    `json:"tokenizer_type"`
}

// OracleConfig configures an OracleClient. Callers may either construct
// OracleClient directly via struct literal or call NewOracleClient.
type OracleConfig struct {
	BaseURL    string
	APIKey     string
	CacheDir   string
	HTTPClient *http.Client
}

// OracleClient talks to InsightForge's 0-VRAM white-box tokenizer endpoints
// (GET /v1/tokenizer?include_vocab=true and POST /v1/tokenize) and persists
// GGUF vocabulary tables locally in CacheDir so offline runs retain exact BPE.
type OracleClient struct {
	BaseURL    string
	APIKey     string
	CacheDir   string
	HTTPClient *http.Client
}

// NewOracleClient constructs an OracleClient from cfg.
func NewOracleClient(cfg OracleConfig) *OracleClient {
	return &OracleClient{
		BaseURL:    strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		APIKey:     strings.TrimSpace(cfg.APIKey),
		CacheDir:   strings.TrimSpace(cfg.CacheDir),
		HTTPClient: cfg.HTTPClient,
	}
}

func (c *OracleClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: defaultOracleHTTPTimeout}
}

// FetchVocabSpec hydrates the BPE/SentencePiece vocabulary and merge rules for
// model. When CacheDir is non-empty, FetchVocabSpec checks the local disk cache
// (<CacheDir>/<safe_slug>-<sha256>.json) before making any network request, and
// atomically persists newly fetched vocabularies with 0600 permissions.
func (c *OracleClient) FetchVocabSpec(ctx context.Context, model string) (Spec, VocabMeta, error) {
	if c == nil {
		return Spec{}, VocabMeta{}, errors.New("tokenizer oracle: client is nil")
	}
	if err := ctx.Err(); err != nil {
		return Spec{}, VocabMeta{}, err
	}
	model = strings.TrimSpace(model)
	if model == "" {
		return Spec{}, VocabMeta{}, errors.New("tokenizer oracle: model name is required")
	}

	cacheDir := strings.TrimSpace(c.CacheDir)
	if cacheDir != "" {
		cachePath := filepath.Join(cacheDir, vocabCacheFilename(model))
		if raw, err := readBoundedFile(cachePath, maxVocabResponseBytes); err == nil {
			if spec, meta, parseErr := parseTokenizerInfoResponse(raw, model); parseErr == nil {
				meta.FromDiskCache = true
				return spec, meta, nil
			}
			// Corrupt or truncated cache file: fall through to refresh over HTTP.
		}
	}

	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return Spec{}, VocabMeta{}, fmt.Errorf("tokenizer oracle: base_url is required to fetch uncached vocab for %q", model)
	}

	endpoint := base + "/tokenizer?model=" + url.QueryEscape(model) + "&include_vocab=true"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Spec{}, VocabMeta{}, fmt.Errorf("build GET /tokenizer request: %w", err)
	}
	httpReq.Header.Set("Accept", "application/json")
	if apiKey := strings.TrimSpace(c.APIKey); apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return Spec{}, VocabMeta{}, fmt.Errorf("get %s/tokenizer (model=%s): %w", base, model, err)
	}
	defer resp.Body.Close()

	// Read through a 64 MiB + 1 byte LimitReader so oversized payloads fail
	// explicitly without exhausting memory.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVocabResponseBytes+1))
	if err != nil {
		return Spec{}, VocabMeta{}, fmt.Errorf("read /tokenizer response (model=%s): %w", model, err)
	}
	if int64(len(raw)) > maxVocabResponseBytes {
		return Spec{}, VocabMeta{}, fmt.Errorf("tokenizer oracle: vocab response for %q exceeded %d MiB limit", model, maxVocabResponseBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Spec{}, VocabMeta{}, &OracleHTTPError{
			Op:         "GET /tokenizer",
			StatusCode: resp.StatusCode,
			Body:       trimBodyExcerpt(string(raw), 400),
		}
	}

	spec, meta, err := parseTokenizerInfoResponse(raw, model)
	if err != nil {
		return Spec{}, VocabMeta{}, err
	}

	if cacheDir != "" {
		primaryPath := filepath.Join(cacheDir, vocabCacheFilename(model))
		if err := writeAtomicCacheFile(cacheDir, primaryPath, raw); err != nil {
			return Spec{}, VocabMeta{}, fmt.Errorf("cache vocab spec for %q: %w", model, err)
		}
		if meta.ResolvedModel != "" && !strings.EqualFold(meta.ResolvedModel, model) {
			resolvedPath := filepath.Join(cacheDir, vocabCacheFilename(meta.ResolvedModel))
			if resolvedPath != primaryPath {
				_ = writeAtomicCacheFile(cacheDir, resolvedPath, raw)
			}
		}
	}

	return spec, meta, nil
}

// Tokenize calls InsightForge's POST /v1/tokenize ground-truth oracle for
// exact token-count and per-token ID verification (0 GPU VRAM).
func (c *OracleClient) Tokenize(ctx context.Context, req OracleTokenizeRequest) (OracleTokenizeResponse, error) {
	if c == nil {
		return OracleTokenizeResponse{}, errors.New("tokenizer oracle: client is nil")
	}
	if err := ctx.Err(); err != nil {
		return OracleTokenizeResponse{}, err
	}
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return OracleTokenizeResponse{}, errors.New("tokenizer oracle: base_url is required")
	}

	// InsightForge's POST /v1/tokenize checks `if req.Text != nil` before
	// falling back to `req.Messages`. Only emit wire "text" when req.Text is
	// non-empty or when Messages is empty so message-array requests are not
	// shadowed by an empty string.
	type wireTokenizeReq struct {
		Model        string              `json:"model"`
		Text         *string             `json:"text,omitempty"`
		Messages     []providers.Message `json:"messages,omitempty"`
		AllowSpecial *bool               `json:"allow_special,omitempty"`
		AddBOS       *bool               `json:"add_bos,omitempty"`
		Detail       *bool               `json:"detail,omitempty"`
	}
	wireReq := wireTokenizeReq{
		Model:        strings.TrimSpace(req.Model),
		Messages:     req.Messages,
		AllowSpecial: req.AllowSpecial,
		AddBOS:       req.AddBOS,
		Detail:       req.Detail,
	}
	if req.Text != "" || len(req.Messages) == 0 {
		textCopy := req.Text
		wireReq.Text = &textCopy
	}

	bodyBytes, err := json.Marshal(wireReq)
	if err != nil {
		return OracleTokenizeResponse{}, fmt.Errorf("marshal /tokenize request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/tokenize", bytes.NewReader(bodyBytes))
	if err != nil {
		return OracleTokenizeResponse{}, fmt.Errorf("build POST /tokenize request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if apiKey := strings.TrimSpace(c.APIKey); apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return OracleTokenizeResponse{}, fmt.Errorf("post %s/tokenize: %w", base, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenizeResponseBytes+1))
	if err != nil {
		return OracleTokenizeResponse{}, fmt.Errorf("read /tokenize response: %w", err)
	}
	if int64(len(raw)) > maxTokenizeResponseBytes {
		return OracleTokenizeResponse{}, fmt.Errorf("tokenizer oracle: /tokenize response exceeded %d MiB limit", maxTokenizeResponseBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OracleTokenizeResponse{}, &OracleHTTPError{
			Op:         "POST /tokenize",
			StatusCode: resp.StatusCode,
			Body:       trimBodyExcerpt(string(raw), 400),
		}
	}

	var out OracleTokenizeResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return OracleTokenizeResponse{}, fmt.Errorf("decode /tokenize response json: %w", err)
	}
	return out, nil
}

func parseTokenizerInfoResponse(raw []byte, requestedModel string) (Spec, VocabMeta, error) {
	// Pre-initialize special token IDs to -1 so omitted or null JSON fields do
	// not masquerade as vocabulary index 0.
	info := V1TokenizerInfoResponse{
		BOSTokenID: -1,
		EOSTokenID: -1,
		PadTokenID: -1,
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return Spec{}, VocabMeta{}, fmt.Errorf("decode /tokenizer response json: %w", err)
	}
	if len(info.Tokens) == 0 {
		return Spec{}, VocabMeta{}, fmt.Errorf("tokenizer oracle: response for %q contained empty tokens vocabulary", requestedModel)
	}

	resolved := strings.TrimSpace(info.ResolvedModel)
	if resolved == "" {
		resolved = strings.TrimSpace(info.Model)
	}
	if resolved == "" {
		resolved = strings.TrimSpace(requestedModel)
	}

	modelName := strings.TrimSpace(info.Model)
	if modelName == "" {
		modelName = strings.TrimSpace(requestedModel)
	}

	addBOS := info.AddBOSToken != nil && *info.AddBOSToken
	vocabSize := info.VocabSize
	if vocabSize <= 0 {
		vocabSize = len(info.Tokens)
	}
	mergesCount := info.MergesCount
	if mergesCount <= 0 {
		mergesCount = len(info.Merges)
	}

	spec := Spec{
		Model:          resolved,
		TokenizerModel: strings.TrimSpace(info.TokenizerModel),
		TokenizerPre:   strings.TrimSpace(info.TokenizerPre),
		Tokens:         info.Tokens,
		Merges:         info.Merges,
		TokenTypes:     info.TokenTypes,
		BOSTokenID:     info.BOSTokenID,
		EOSTokenID:     info.EOSTokenID,
		PadTokenID:     info.PadTokenID,
		AddBOS:         addBOS,
	}
	meta := VocabMeta{
		Model:               modelName,
		ResolvedModel:       resolved,
		Architecture:        strings.TrimSpace(info.Architecture),
		Family:              strings.TrimSpace(info.Family),
		TokenizerModel:      spec.TokenizerModel,
		TokenizerPre:        spec.TokenizerPre,
		VocabSize:           vocabSize,
		MergesCount:         mergesCount,
		BOSTokenID:          info.BOSTokenID,
		EOSTokenID:          info.EOSTokenID,
		PadTokenID:          info.PadTokenID,
		AddBOS:              addBOS,
		NativeContextLength: info.NativeContextLength,
		SingleGPUNumCtx:     info.SingleGPUNumCtx,
		DualGPUNumCtx:       info.DualGPUNumCtx,
		ActiveNumCtx:        info.ActiveNumCtx,
		DualGPUOnly:         info.DualGPUOnly,
	}
	return spec, meta, nil
}

// vocabCacheFilename produces a path-traversal-safe, human-readable filename
// pairing a sanitized model slug with a 64-bit SHA-256 suffix so distinct
// model tags like "org/model:q5" and "org_model_q5" never collide on disk.
func vocabCacheFilename(model string) string {
	norm := strings.ToLower(strings.TrimSpace(model))
	sum := sha256.Sum256([]byte(norm))
	hashHex := hex.EncodeToString(sum[:8])

	var slug strings.Builder
	for _, r := range norm {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			slug.WriteRune(r)
		default:
			slug.WriteByte('_')
		}
		if slug.Len() >= 48 {
			break
		}
	}
	cleanSlug := strings.Trim(slug.String(), "._-")
	if cleanSlug == "" {
		cleanSlug = "vocab"
	}
	return cleanSlug + "-" + hashHex + ".json"
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("cached file %q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

// writeAtomicCacheFile writes data to a 0600 temporary file inside cacheDir and
// renames it into place so concurrent readers never observe partial JSON.
func writeAtomicCacheFile(cacheDir, destPath string, data []byte) error {
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %q: %w", cacheDir, err)
	}
	tmp, err := os.CreateTemp(cacheDir, ".vocab-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", cacheDir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, destPath, err)
	}
	cleanup = false
	return nil
}

func trimBodyExcerpt(s string, maxLen int) string {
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
