package tokenizer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

// Framing and fallback constants for pre-flight context budgeting.
const (
	// ChatMLTokensPerMessage accounts for standard per-message ChatML control
	// delimiters (<|im_start|>, role, '\n', <|im_end|>, '\n').
	ChatMLTokensPerMessage = 4

	// ChatMLAssistantPrimingTokens accounts for the trailing assistant turn
	// header (<|im_start|>assistant\n) appended before generation begins.
	ChatMLAssistantPrimingTokens = 2

	// ImageTileTokenEstimate is a conservative ViT patch/tile token budget per
	// attached image_url ContentPart (~1,100–1,600 tokens on desktop screenshots
	// before Turn-2 vision_digest eviction). Importantly, multimodal images are
	// budgeted as vision tiles rather than running BPE over megabytes of raw
	// base64 data-URI characters.
	ImageTileTokenEstimate = 1280

	// DefaultHeuristicBytesPerToken is Tier 3's conservative UTF-8 bytes/token
	// fallback (3.6 bytes/token slightly over-estimates English/Go/JSON token
	// density ~3.8–4.3 bytes/token so context budgets fail safe before hitting
	// hard server num_ctx walls).
	DefaultHeuristicBytesPerToken = 3.6

	defaultAutoFetchVocabTimeout = 3 * time.Second
	negCacheUnsupportedTTL       = 5 * time.Minute
	negCacheTransientErrorTTL    = 15 * time.Second
	maxNegCacheEntries           = 256
)

// EstimateSource identifies which tier produced a CountEstimate.
type EstimateSource string

const (
	SourceBPE        EstimateSource = "bpe"
	SourceOracle     EstimateSource = "oracle"
	SourceCalibrated EstimateSource = "calibrated"
	SourceHeuristic  EstimateSource = "heuristic"
)

// CountEstimate reports pre-flight token count, measured UTF-8 text payload
// bytes, tier provenance, effective bytes/token ratio, and resolved model name.
type CountEstimate struct {
	Tokens        int            `json:"tokens"`
	Bytes         int            `json:"bytes"`
	Source        EstimateSource `json:"source"`
	BytesPerToken float64        `json:"bytes_per_token"`
	ResolvedModel string         `json:"resolved_model,omitempty"`
}

// CalibrationReader abstracts read access to SQLite's model_token_calibration
// table (implemented directly by *store.SQLite).
type CalibrationReader interface {
	GetTokenCalibration(ctx context.Context, providerID, modelName string) (store.TokenCalibration, bool, error)
}

// Counter computes pre-flight token estimates for raw text spans (used by
// internal/pruner and `galt tokenize`) and full multi-turn chat payloads
// including tool JSON Schemas and multimodal vision attachments (used by
// internal/agent and internal/batcher).
type Counter interface {
	CountText(ctx context.Context, providerID, model, text string) (CountEstimate, error)
	CountMessages(ctx context.Context, providerID, model string, msgs []providers.Message, tools []providers.ToolDef) (CountEstimate, error)
}

var (
	_ CalibrationReader = (*store.SQLite)(nil)
	_ Counter           = (*ThreeTierCounter)(nil)
)

// ThreeTierConfig wires the three fallback tiers of ThreeTierCounter.
type ThreeTierConfig struct {
	// MemCache holds compiled *Tokenizer instances in memory. When nil,
	// NewThreeTierCounter allocates a default 4-model LRU cache.
	MemCache *Cache

	// Oracle optionally fetches and disk-caches GGUF vocabularies from
	// InsightForge when AllowAutoFetchVocab is true.
	Oracle *OracleClient

	// Calibration optionally supplies closed-loop EWMA bytes-per-token ratios
	// learned from prior usage.prompt_tokens executions in SQLite.
	Calibration CalibrationReader

	// AllowAutoFetchVocab permits Tier 1 to hydrate missing vocabularies via
	// Oracle.FetchVocabSpec (disk cache first, then GET /tokenizer).
	AllowAutoFetchVocab bool

	// AutoFetchTimeout bounds opportunistic GET /tokenizer probes in resolveTokenizer
	// so an offline or stalled oracle never blocks pre-flight counting (defaults to 3s).
	AutoFetchTimeout time.Duration

	// NowFunc optionally overrides wall-clock time for deterministic negative-cache tests.
	NowFunc func() time.Time
}

// ThreeTierCounter implements Counter across three progressive tiers:
//  1. Tier 1 (SourceBPE): Exact pure-Go Byte-Level BPE / SentencePiece from
//     MemCache (auto-hydrated via Oracle.FetchVocabSpec when enabled).
//  2. Tier 2 (SourceCalibrated): Closed-loop EWMA bytes-per-token from SQLite's
//     model_token_calibration table for closed frontier APIs/CLIs.
//  3. Tier 3 (SourceHeuristic): Conservative 3.6 bytes/token fallback.
type ThreeTierCounter struct {
	memCache            *Cache
	oracle              *OracleClient
	calibration         CalibrationReader
	allowAutoFetchVocab bool
	autoFetchTimeout    time.Duration
	nowFunc             func() time.Time

	negMu    sync.Mutex
	negCache map[string]time.Time
}

// NewThreeTierCounter constructs a ThreeTierCounter from cfg.
func NewThreeTierCounter(cfg ThreeTierConfig) *ThreeTierCounter {
	mc := cfg.MemCache
	if mc == nil {
		mc = NewCache(4)
	}
	timeout := cfg.AutoFetchTimeout
	if timeout <= 0 {
		timeout = defaultAutoFetchVocabTimeout
	}
	nf := cfg.NowFunc
	if nf == nil {
		nf = time.Now
	}
	return &ThreeTierCounter{
		memCache:            mc,
		oracle:              cfg.Oracle,
		calibration:         cfg.Calibration,
		allowAutoFetchVocab: cfg.AllowAutoFetchVocab,
		autoFetchTimeout:    timeout,
		nowFunc:             nf,
		negCache:            make(map[string]time.Time),
	}
}

// MemCache returns the counter's underlying in-memory LRU tokenizer cache.
func (c *ThreeTierCounter) MemCache() *Cache {
	return c.memCache
}

// CountText estimates tokens for a raw text span (no ChatML framing added).
func (c *ThreeTierCounter) CountText(ctx context.Context, providerID, model, text string) (CountEstimate, error) {
	if err := ctx.Err(); err != nil {
		return CountEstimate{}, err
	}

	totalBytes := len(text)
	cleanModel := strings.TrimSpace(model)

	// Tier 1: Exact pure-Go BPE / SentencePiece.
	if tok, resolved, ok, err := c.resolveTokenizer(ctx, cleanModel); err != nil {
		return CountEstimate{}, err
	} else if ok {
		tokens := tok.Count(text, true)
		var bpt float64
		if tokens > 0 && totalBytes > 0 {
			bpt = float64(totalBytes) / float64(tokens)
		}
		return CountEstimate{
			Tokens:        tokens,
			Bytes:         totalBytes,
			Source:        SourceBPE,
			BytesPerToken: bpt,
			ResolvedModel: resolved,
		}, nil
	}

	// Tier 2: Closed-loop EWMA bytes-per-token calibration.
	if ewma, ok, err := c.lookupCalibration(ctx, providerID, cleanModel); err != nil {
		return CountEstimate{}, err
	} else if ok {
		tokens := 0
		if totalBytes > 0 {
			tokens = int(math.Ceil(float64(totalBytes) / ewma))
		}
		return CountEstimate{
			Tokens:        tokens,
			Bytes:         totalBytes,
			Source:        SourceCalibrated,
			BytesPerToken: ewma,
			ResolvedModel: cleanModel,
		}, nil
	}

	// Tier 3: Conservative 3.6 bytes/token heuristic.
	tokens := 0
	if totalBytes > 0 {
		tokens = int(math.Ceil(float64(totalBytes) / DefaultHeuristicBytesPerToken))
	}
	return CountEstimate{
		Tokens:        tokens,
		Bytes:         totalBytes,
		Source:        SourceHeuristic,
		BytesPerToken: DefaultHeuristicBytesPerToken,
		ResolvedModel: cleanModel,
	}, nil
}

// CountMessages estimates prompt tokens for a stateless /v1/chat/completions
// turn, accounting for message text, tool-call arguments/IDs, canonicalized
// ToolDef JSON schemas, ChatML message framing (+4/msg, +2 assistant priming),
// and multimodal image_url ViT tile budgets (+1280/image).
func (c *ThreeTierCounter) CountMessages(
	ctx context.Context,
	providerID, model string,
	msgs []providers.Message,
	tools []providers.ToolDef,
) (CountEstimate, error) {
	if err := ctx.Err(); err != nil {
		return CountEstimate{}, err
	}
	cleanModel := strings.TrimSpace(model)
	if len(msgs) == 0 && len(tools) == 0 {
		source := SourceHeuristic
		bpt := DefaultHeuristicBytesPerToken
		resolved := cleanModel
		if _, res, ok, err := c.resolveTokenizer(ctx, cleanModel); err != nil {
			return CountEstimate{}, err
		} else if ok {
			source = SourceBPE
			bpt = 0
			resolved = res
		} else if ewma, calOK, err := c.lookupCalibration(ctx, providerID, cleanModel); err != nil {
			return CountEstimate{}, err
		} else if calOK {
			source = SourceCalibrated
			bpt = ewma
		}
		return CountEstimate{
			Tokens:        0,
			Bytes:         0,
			Source:        source,
			BytesPerToken: bpt,
			ResolvedModel: resolved,
		}, nil
	}

	// Collect textual spans and multimodal image counts separately so base64
	// data:image/... URIs never pollute BPE or byte-ratio text accounting.
	var spans []string
	totalBytes := 0
	imageCount := 0

	addSpan := func(s string) {
		if s == "" {
			return
		}
		spans = append(spans, s)
		totalBytes += len(s)
	}

	for _, m := range msgs {
		if len(m.Parts) > 0 {
			for _, p := range m.Parts {
				if p.Type == "image_url" || p.ImageURL != nil {
					imageCount++
					continue
				}
				addSpan(p.Text)
			}
		} else {
			addSpan(m.Content)
		}
		addSpan(m.Name)
		addSpan(m.ToolCallID)
		for _, tc := range m.ToolCalls {
			if tcBytes, err := json.Marshal(tc); err == nil {
				addSpan(string(tcBytes))
			} else {
				addSpan(tc.ID)
				addSpan(tc.Function.Name)
				addSpan(tc.Function.Arguments)
			}
		}
	}

	if len(tools) > 0 {
		toolsJSON, err := CanonicalizeToolsJSON(tools)
		if err != nil {
			return CountEstimate{}, err
		}
		addSpan(string(toolsJSON))
	}

	chatMLFraming := 0
	if len(msgs) > 0 {
		chatMLFraming = len(msgs)*ChatMLTokensPerMessage + ChatMLAssistantPrimingTokens
	}
	framingOverhead := chatMLFraming + imageCount*ImageTileTokenEstimate

	// Tier 1: Exact pure-Go BPE / SentencePiece over all text & schema spans.
	if tok, resolved, ok, err := c.resolveTokenizer(ctx, cleanModel); err != nil {
		return CountEstimate{}, err
	} else if ok {
		spanOpts := EncodeOptions{AllowSpecial: true, AddBOS: false}
		bpeTokens := 0
		for _, s := range spans {
			bpeTokens += tok.CountWithOptions(s, spanOpts)
		}
		if tok.hasValidBOS() {
			bpeTokens++
		}
		totalTokens := bpeTokens + framingOverhead
		var bpt float64
		if totalTokens > 0 && totalBytes > 0 {
			bpt = float64(totalBytes) / float64(totalTokens)
		}
		return CountEstimate{
			Tokens:        totalTokens,
			Bytes:         totalBytes,
			Source:        SourceBPE,
			BytesPerToken: bpt,
			ResolvedModel: resolved,
		}, nil
	}

	// Tier 2: Closed-loop EWMA bytes-per-token calibration + framing overhead.
	if ewma, ok, err := c.lookupCalibration(ctx, providerID, cleanModel); err != nil {
		return CountEstimate{}, err
	} else if ok {
		textTokens := 0
		if totalBytes > 0 {
			textTokens = int(math.Ceil(float64(totalBytes) / ewma))
		}
		return CountEstimate{
			Tokens:        textTokens + framingOverhead,
			Bytes:         totalBytes,
			Source:        SourceCalibrated,
			BytesPerToken: ewma,
			ResolvedModel: cleanModel,
		}, nil
	}

	// Tier 3: Conservative 3.6 bytes/token heuristic + framing overhead.
	textTokens := 0
	if totalBytes > 0 {
		textTokens = int(math.Ceil(float64(totalBytes) / DefaultHeuristicBytesPerToken))
	}
	return CountEstimate{
		Tokens:        textTokens + framingOverhead,
		Bytes:         totalBytes,
		Source:        SourceHeuristic,
		BytesPerToken: DefaultHeuristicBytesPerToken,
		ResolvedModel: cleanModel,
	}, nil
}

func (c *ThreeTierCounter) resolveTokenizer(ctx context.Context, model string) (*Tokenizer, string, bool, error) {
	if model == "" {
		return nil, "", false, nil
	}
	normKey := strings.ToLower(strings.TrimSpace(model))
	if tok, ok := c.memCache.Get(model); ok {
		resolved := tok.Model()
		if resolved == "" {
			resolved = model
		}
		return tok, resolved, true, nil
	}
	if normKey != model {
		if tok, ok := c.memCache.Get(normKey); ok {
			resolved := tok.Model()
			if resolved == "" {
				resolved = model
			}
			return tok, resolved, true, nil
		}
	}
	if c.oracle == nil || !c.allowAutoFetchVocab {
		return nil, "", false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, "", false, err
	}

	now := c.nowFunc()
	c.negMu.Lock()
	if exp, blocked := c.negCache[normKey]; blocked {
		if now.Before(exp) {
			c.negMu.Unlock()
			return nil, "", false, nil
		}
		delete(c.negCache, normKey)
	}
	c.negMu.Unlock()

	fetchCtx, cancel := context.WithTimeout(ctx, c.autoFetchTimeout)
	spec, meta, err := c.oracle.FetchVocabSpec(fetchCtx, model)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", false, ctx.Err()
		}
		// Closed frontier models (404/501) or offline/stalled oracles fall through
		// cleanly to Tier 2 (Calibration) and Tier 3 (Heuristic) while negative-caching
		// the miss so repeated CountText / CountMessages calls do not hammer HTTP.
		ttl := negCacheTransientErrorTTL
		var httpErr *OracleHTTPError
		if errors.As(err, &httpErr) && isUnsupportedVocabHTTPStatus(httpErr.StatusCode) {
			ttl = negCacheUnsupportedTTL
		}
		c.recordNegCache(normKey, c.nowFunc().Add(ttl))
		return nil, "", false, nil
	}

	tok, err := New(spec)
	if err != nil {
		c.recordNegCache(normKey, c.nowFunc().Add(negCacheUnsupportedTTL))
		return nil, "", false, nil
	}

	resolved := strings.TrimSpace(meta.ResolvedModel)
	if resolved == "" {
		resolved = tok.Model()
	}
	if resolved == "" {
		resolved = model
	}

	c.clearNegCache(normKey)
	c.memCache.Put(model, tok)
	if normKey != model {
		c.memCache.Put(normKey, tok)
	}
	if resolved != model && resolved != normKey {
		c.memCache.Put(resolved, tok)
	}
	return tok, resolved, true, nil
}

func isUnsupportedVocabHTTPStatus(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusNotImplemented:
		return true
	default:
		return false
	}
}

func (c *ThreeTierCounter) recordNegCache(normKey string, expiresAt time.Time) {
	if normKey == "" {
		return
	}
	now := c.nowFunc()
	c.negMu.Lock()
	defer c.negMu.Unlock()
	if len(c.negCache) >= maxNegCacheEntries {
		for k, exp := range c.negCache {
			if !now.Before(exp) {
				delete(c.negCache, k)
			}
		}
		if len(c.negCache) >= maxNegCacheEntries {
			for k := range c.negCache {
				delete(c.negCache, k)
				break
			}
		}
	}
	c.negCache[normKey] = expiresAt
}

func (c *ThreeTierCounter) clearNegCache(normKey string) {
	c.negMu.Lock()
	delete(c.negCache, normKey)
	c.negMu.Unlock()
}

func (c *ThreeTierCounter) lookupCalibration(ctx context.Context, providerID, model string) (float64, bool, error) {
	if c.calibration == nil {
		return 0, false, nil
	}
	prov := strings.TrimSpace(providerID)
	mod := strings.TrimSpace(model)
	if prov == "" || mod == "" {
		return 0, false, nil
	}
	cal, found, err := c.calibration.GetTokenCalibration(ctx, prov, mod)
	if err != nil {
		if isContextErr(ctx, err) {
			return 0, false, err
		}
		return 0, false, nil
	}
	if !found || cal.EWMABytesPerToken <= 0 || math.IsNaN(cal.EWMABytesPerToken) || math.IsInf(cal.EWMABytesPerToken, 0) {
		return 0, false, nil
	}
	return cal.EWMABytesPerToken, true, nil
}

func isContextErr(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// CanonicalizeToolsJSON deterministically sorts tool definitions by function
// name and recursively canonicalizes nested JSON Schema map keys (preserving
// exact JSON numeric literals via json.Decoder.UseNumber and normalizing empty
// schemas to {"properties":{},"type":"object"}) so token budgeting matches
// Galt's KV-cache-immutable tool prefix bytes bit-for-bit.
func CanonicalizeToolsJSON(tools []providers.ToolDef) ([]byte, error) {
	if len(tools) == 0 {
		return nil, nil
	}
	canonical := make([]providers.ToolDef, len(tools))
	for i, td := range tools {
		typ := strings.TrimSpace(td.Type)
		if typ == "" {
			typ = "function"
		}
		canonParams, err := canonicalizeSchemaBytesExact(td.Function.Parameters)
		if err != nil {
			return nil, err
		}
		canonical[i] = providers.ToolDef{
			Type: typ,
			Function: providers.ToolFunctionDef{
				Name:        strings.TrimSpace(td.Function.Name),
				Description: strings.TrimSpace(td.Function.Description),
				Parameters:  canonParams,
			},
		}
	}

	sort.Slice(canonical, func(i, j int) bool {
		if canonical[i].Function.Name != canonical[j].Function.Name {
			return canonical[i].Function.Name < canonical[j].Function.Name
		}
		if canonical[i].Type != canonical[j].Type {
			return canonical[i].Type < canonical[j].Type
		}
		return canonical[i].Function.Description < canonical[j].Function.Description
	})

	return json.Marshal(canonical)
}

func canonicalizeSchemaBytesExact(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return json.RawMessage(`{"properties":{},"type":"object"}`), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, parsed); err != nil {
		return nil, err
	}
	return json.RawMessage(buf.Bytes()), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
		return nil
	}
}
