// Package tokenizer implements Galt's pure-Go, zero-CGO tokenization engine,
// InsightForge GGUF vocabulary/oracle HTTP client, and three-tier pre-flight
// token counter.
//
// Architectural context (why client-side tokenization exists in Galt):
//   - Galt never sends integer token IDs to LLM inference APIs because every
//     serving engine (Ollama, llama-server, vLLM, OpenRouter) renders its own
//     chat template and runs its own native server-side tokenizer.
//   - Instead, Galt runs tokenization pre-flight on the CPU (0 GPU VRAM,
//     microsecond latency) to enforce hard context-window budgets in
//     internal/pruner, trigger multi-turn compaction in internal/agent,
//     verify KV-cache tool-schema prefix stability, and route tasks across
//     local ($0), subscription CLI, and metered cloud tiers before spending
//     tokens.
//   - Open-weight model families (Qwen 3.5/3.6/3.8, DeepSeek V3/R1, Llama 3/4,
//     GPT-OSS) share identical Byte-Level BPE vocabularies locally and on
//     cloud providers like OpenRouter, allowing one pure-Go BPE implementation
//     hydrated from InsightForge's GGUF metadata to budget both planes exactly.
//
// How Byte-Level BPE works under the hood:
//  1. Special/control tokens (such as <|im_start|> or <|im_end|>) are matched
//     first via a first-byte-indexed longest-match table so BPE merges never
//     cross structural prompt boundaries.
//  2. Ordinary text spans are split into short pre-token chunks (contractions,
//     words with an optional leading space, 1–3 digit numbers, punctuation
//     runs, and whitespace/newline runs) so merges never cross word-punctuation
//     boundaries.
//  3. Each chunk's raw UTF-8 bytes are mapped through GPT-2's 256-entry
//     bijection (bytesToUnicode) onto printable Unicode runes (e.g. 0x20 -> 'Ġ',
//     0x0A -> 'Ċ'). Remapping the 68 ASCII/Latin-1 control and whitespace bytes
//     to U+0100..U+0143 keeps space-delimited merge tables unambiguous while
//     allowing arbitrary UTF-8 or binary bytes to encode with zero <unk> loss.
//  4. Oversized unbroken chunks (> maxPreTokenBytes = 512) are sliced on UTF-8
//     rune boundaries before merge scanning to prevent adversarial O(n²) merge
//     degradation.
//  5. Adjacent symbol pairs are merged in ascending GGUF merge-rank order until
//     no mergeable pair remains; Decode reverses the byte bijection across
//     accumulated bytes so multi-byte UTF-8 runes split across token boundaries
//     reassemble losslessly.
package tokenizer

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// GGUF tokenizer.ggml.token_type constants.
const (
	TokenTypeNormal      = 1
	TokenTypeUnknown     = 2
	TokenTypeControl     = 3
	TokenTypeUserDefined = 4
	TokenTypeUnused      = 5
	TokenTypeByte        = 6
)

// sentencePieceSpace is U+2581 ("LOWER ONE EIGHTH BLOCK"), used by Llama-2,
// Mistral, and Gemma SentencePiece vocabularies to represent ASCII space (0x20).
const sentencePieceSpace = '\u2581'

// maxPreTokenBytes caps any single pre-token chunk handed to applyMerges.
// Natural-language and source-code pre-tokens are almost always <64 bytes,
// whereas an unbroken 256 KiB minified/base64 blob would otherwise drive BPE
// pair scanning into O(n²) behavior. Slicing >512-byte chunks on UTF-8 rune
// boundaries matches tiktoken / llama.cpp DoS hardening and keeps worst-case
// runtime linear in input length.
const maxPreTokenBytes = 512

var (
	// byteToRune and runeToByte implement the canonical 256-byte GPT-2
	// bytes_to_unicode() bijection over 0x00..0xFF.
	byteToRune [256]rune
	runeToByte map[rune]byte

	// preTokenRE is a Go RE2-compatible counterpart to the GPT-2 / Llama-3 /
	// Qwen pre-tokenization pattern:
	//   - contractions: 's, 't, 're, 've, 'm, 'll, 'd (case-insensitive)
	//   - letter runs with an optional single non-newline, non-alnum prefix
	//   - 1–3 digit numeric chunks
	//   - punctuation/symbol runs with an optional leading space and trailing CR/LF
	//   - newline runs with optional leading whitespace
	//   - remaining horizontal whitespace runs (Python/PCRE \s+(?!\S) negative
	//     lookahead is emulated in preTokenize because Go RE2 guarantees O(n)
	//     matching by omitting backtracking lookaheads)
	preTokenRE = regexp.MustCompile(
		`(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+`,
	)

	contractionRE = regexp.MustCompile(`(?i)^(?:'s|'t|'re|'ve|'m|'ll|'d)$`)
)

func init() {
	// Printable ASCII (0x21..0x7E), Latin-1 (0xA1..0xAC), and Latin-1
	// (0xAE..0xFF) are the 188 byte values that map to their identical rune.
	var mapped [256]bool
	setRange := func(lo, hi int) {
		for b := lo; b <= hi; b++ {
			byteToRune[b] = rune(b)
			mapped[b] = true
		}
	}
	setRange('!', '~')   // 0x21..0x7E (33..126)
	setRange(0xA1, 0xAC) // 161..172
	setRange(0xAE, 0xFF) // 174..255

	// The remaining 68 control/whitespace bytes (0x00..0x20, 0x7F..0xA0, 0xAD)
	// map sequentially onto U+0100..U+0143:
	//   0x0A ('\n') -> U+010A ('Ċ')
	//   0x20 (' ')  -> U+0120 ('Ġ')
	next := rune(0x0100)
	runeToByte = make(map[rune]byte, 256)
	for b := range 256 {
		if !mapped[b] {
			byteToRune[b] = next
			next++
		}
		runeToByte[byteToRune[b]] = byte(b)
	}
}

// bytesToUnicode maps a raw byte slice through the 256-entry GPT-2 bijection,
// producing one printable Unicode rune per input byte.
func bytesToUnicode(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw) * 2)
	for _, c := range raw {
		b.WriteRune(byteToRune[c])
	}
	return b.String()
}

// unicodeToBytes reverses bytesToUnicode for a single rune. Returns ok=false
// when r is outside the 256-rune GPT-2 byte-level image.
func unicodeToBytes(r rune) (byte, bool) {
	b, ok := runeToByte[r]
	return b, ok
}

// Spec defines a GGUF/HF BPE or SentencePiece vocabulary and merge table.
// Pass -1 for BOSTokenID, EOSTokenID, or PadTokenID when absent because 0 is a
// valid vocabulary index.
type Spec struct {
	Model          string   `json:"model"`
	TokenizerModel string   `json:"tokenizer_model"` // e.g. "gpt2" (byte-level BPE) or "llama" (SentencePiece)
	TokenizerPre   string   `json:"tokenizer_pre"`   // e.g. "qwen35", "qwen2", "llama-bpe"
	Tokens         []string `json:"tokens"`
	Merges         []string `json:"merges,omitempty"`
	TokenTypes     []int    `json:"token_types,omitempty"`
	BOSTokenID     int      `json:"bos_token_id"`
	EOSTokenID     int      `json:"eos_token_id"`
	PadTokenID     int      `json:"pad_token_id"`
	AddBOS         bool     `json:"add_bos"`
}

// EncodeOptions controls special-token recognition and leading BOS insertion.
type EncodeOptions struct {
	// AllowSpecial matches control and user-defined tokens verbatim before
	// pre-tokenization so BPE never splits prompt delimiters like <|im_start|>.
	AllowSpecial bool
	// AddBOS prepends Spec.BOSTokenID when >= 0.
	AddBOS bool
}

// TokenDetail captures white-box metadata for a single emitted token.
type TokenDetail struct {
	ID      int    `json:"id"`
	Raw     string `json:"raw"`     // Exact vocabulary symbol (e.g. "Ġworld", "<|im_end|>")
	Piece   string `json:"piece"`   // Decoded human-readable UTF-8 text (e.g. " world", "<|im_end|>")
	Special bool   `json:"special"` // True if matched as a control/user-defined/BOS special token
}

type pair struct {
	a, b string
}

type specialTok struct {
	text string
	id   int
}

// Tokenizer is an immutable, goroutine-safe BPE / SentencePiece tokenizer
// compiled from a Spec.
type Tokenizer struct {
	model            string
	tokenizerModel   string
	tokenizerPre     string
	useSentencePiece bool

	bosTokenID int
	eosTokenID int
	padTokenID int
	unknownID  int
	addBOS     bool

	idToToken   []string
	tokenTypes  []int
	tokenToID   map[string]int
	mergeRanks  map[pair]int
	maxTokenLen int

	specialTokens      []specialTok
	specialByFirstByte [256][]specialTok
	specialIDs         map[int]bool
}

// New validates spec and compiles immutable lookup tables for concurrent
// tokenization. Input slices are defensive-copied so subsequent caller
// mutations cannot corrupt internal state.
func New(spec Spec) (*Tokenizer, error) {
	if len(spec.Tokens) == 0 {
		return nil, errors.New("tokenizer: spec has empty vocabulary")
	}

	t := &Tokenizer{
		model:          strings.TrimSpace(spec.Model),
		tokenizerModel: strings.TrimSpace(spec.TokenizerModel),
		tokenizerPre:   strings.TrimSpace(spec.TokenizerPre),
		bosTokenID:     spec.BOSTokenID,
		eosTokenID:     spec.EOSTokenID,
		padTokenID:     spec.PadTokenID,
		unknownID:      -1,
		addBOS:         spec.AddBOS,
		idToToken:      append([]string(nil), spec.Tokens...),
		tokenToID:      make(map[string]int, len(spec.Tokens)),
		mergeRanks:     make(map[pair]int, len(spec.Merges)),
		specialIDs:     make(map[int]bool),
	}

	if len(spec.TokenTypes) > 0 {
		t.tokenTypes = append([]int(nil), spec.TokenTypes...)
	}

	hasGPT2Space := false
	for id, tok := range t.idToToken {
		if len(tok) > t.maxTokenLen {
			t.maxTokenLen = len(tok)
		}
		if _, exists := t.tokenToID[tok]; !exists {
			t.tokenToID[tok] = id
		}
		if !hasGPT2Space && strings.ContainsRune(tok, 'Ġ') {
			hasGPT2Space = true
		}
		if t.unknownID < 0 && id < len(t.tokenTypes) && t.tokenTypes[id] == TokenTypeUnknown {
			t.unknownID = id
		}
	}

	// Llama-3 GGUF exports sometimes declare tokenizer.ggml.model="llama" while
	// using GPT-2 'Ġ' byte-level BPE tokens. Only enable SentencePiece '▁' mode
	// when no 'Ġ' tokens appear in the vocabulary.
	t.useSentencePiece = strings.EqualFold(t.tokenizerModel, "llama") && !hasGPT2Space

	// Earlier entries in GGUF tokenizer.ggml.merges have higher merge priority
	// (lower integer rank).
	for rank, m := range spec.Merges {
		left, right, ok := strings.Cut(m, " ")
		if !ok || left == "" || right == "" {
			continue
		}
		p := pair{a: left, b: right}
		if _, exists := t.mergeRanks[p]; !exists {
			t.mergeRanks[p] = rank
		}
	}

	// Collect special/control tokens and sort longest-first so longer markers
	// (e.g. "<|im_start_extra|>") always match before shorter prefixes ("<|im_start|>").
	seenSpecial := make(map[string]bool)
	addSpecial := func(id int, tok string) {
		if tok == "" || seenSpecial[tok] {
			return
		}
		seenSpecial[tok] = true
		t.specialTokens = append(t.specialTokens, specialTok{text: tok, id: id})
		t.specialIDs[id] = true
	}

	if len(t.tokenTypes) > 0 {
		for id, tok := range t.idToToken {
			if id >= len(t.tokenTypes) {
				break
			}
			if t.tokenTypes[id] == TokenTypeControl || t.tokenTypes[id] == TokenTypeUserDefined {
				addSpecial(id, tok)
			}
		}
	} else {
		// Fallback when token_type metadata is omitted: treat bracketed markers
		// like "<|im_start|>" or "<s>" as special while excluding GGUF "<0xHH>"
		// raw byte fallback tokens.
		for id, tok := range t.idToToken {
			if len(tok) >= 3 && strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") {
				if _, isByte := parseByteFallback(tok); !isByte {
					addSpecial(id, tok)
				}
			}
		}
	}

	sort.Slice(t.specialTokens, func(i, j int) bool {
		if len(t.specialTokens[i].text) != len(t.specialTokens[j].text) {
			return len(t.specialTokens[i].text) > len(t.specialTokens[j].text)
		}
		return t.specialTokens[i].id < t.specialTokens[j].id
	})

	// Index special tokens by their leading byte so ordinary prose scans in O(N)
	// without testing every special token at every byte offset.
	for _, st := range t.specialTokens {
		fb := st.text[0]
		t.specialByFirstByte[fb] = append(t.specialByFirstByte[fb], st)
	}

	return t, nil
}

// Model returns the model identifier recorded in Spec.
func (t *Tokenizer) Model() string { return t.model }

// TokenizerModel returns the GGUF tokenizer family (e.g. "gpt2" or "llama").
func (t *Tokenizer) TokenizerModel() string { return t.tokenizerModel }

// TokenizerPre returns the GGUF pre-tokenizer identifier (e.g. "qwen35").
func (t *Tokenizer) TokenizerPre() string { return t.tokenizerPre }

// VocabSize returns the total number of tokens in the vocabulary.
func (t *Tokenizer) VocabSize() int { return len(t.idToToken) }

// Count returns the exact token count for text using the tokenizer's configured
// AddBOS default without allocating output ID or piece slices.
func (t *Tokenizer) Count(text string, allowSpecial bool) int {
	return t.CountWithOptions(text, EncodeOptions{
		AllowSpecial: allowSpecial,
		AddBOS:       t.addBOS,
	})
}

// CountWithOptions returns the exact token count for text under explicit
// AllowSpecial and AddBOS options.
func (t *Tokenizer) CountWithOptions(text string, opts EncodeOptions) int {
	return len(t.EncodeDetailed(text, opts))
}

func (t *Tokenizer) hasValidBOS() bool {
	return t.addBOS && t.bosTokenID >= 0 && t.bosTokenID < len(t.idToToken)
}

// Encode tokenizes text using the tokenizer's configured AddBOS default and
// returns parallel slices of integer token IDs and decoded UTF-8 pieces.
func (t *Tokenizer) Encode(text string, allowSpecial bool) (ids []int, pieces []string) {
	return t.EncodeWithOptions(text, EncodeOptions{
		AllowSpecial: allowSpecial,
		AddBOS:       t.addBOS,
	})
}

// EncodeWithOptions tokenizes text with explicit AllowSpecial and AddBOS
// controls and returns parallel slices of token IDs and decoded UTF-8 pieces.
func (t *Tokenizer) EncodeWithOptions(text string, opts EncodeOptions) (ids []int, pieces []string) {
	details := t.EncodeDetailed(text, opts)
	if len(details) == 0 {
		return nil, nil
	}
	ids = make([]int, len(details))
	pieces = make([]string, len(details))
	for i, d := range details {
		ids[i] = d.ID
		pieces[i] = d.Piece
	}
	return ids, pieces
}

// EncodeDetailed tokenizes text and returns per-token ID, raw vocabulary symbol,
// decoded UTF-8 piece, and special-token flag.
func (t *Tokenizer) EncodeDetailed(text string, opts EncodeOptions) []TokenDetail {
	var out []TokenDetail
	if opts.AddBOS && t.bosTokenID >= 0 && t.bosTokenID < len(t.idToToken) {
		raw := t.idToToken[t.bosTokenID]
		out = append(out, TokenDetail{
			ID:      t.bosTokenID,
			Raw:     raw,
			Piece:   raw,
			Special: true,
		})
	}
	if text == "" {
		return out
	}

	if !opts.AllowSpecial || len(t.specialTokens) == 0 {
		return t.encodeNormal(text, out)
	}

	normalStart := 0
	for pos := 0; pos < len(text); {
		candidates := t.specialByFirstByte[text[pos]]
		matched := false
		for _, st := range candidates {
			if strings.HasPrefix(text[pos:], st.text) {
				if pos > normalStart {
					out = t.encodeNormal(text[normalStart:pos], out)
				}
				out = append(out, TokenDetail{
					ID:      st.id,
					Raw:     st.text,
					Piece:   st.text,
					Special: true,
				})
				pos += len(st.text)
				normalStart = pos
				matched = true
				break
			}
		}
		if !matched {
			pos++
		}
	}
	if normalStart < len(text) {
		out = t.encodeNormal(text[normalStart:], out)
	}
	return out
}

func (t *Tokenizer) encodeNormal(span string, out []TokenDetail) []TokenDetail {
	chunks := preTokenize(span)
	for _, chunk := range chunks {
		if len(chunk) <= maxPreTokenBytes {
			if t.useSentencePiece {
				out = t.encodeSentencePieceChunk(chunk, out)
			} else {
				out = t.encodeGPT2Chunk(chunk, out)
			}
			continue
		}
		for _, part := range splitLongChunk(chunk, maxPreTokenBytes) {
			if t.useSentencePiece {
				out = t.encodeSentencePieceChunk(part, out)
			} else {
				out = t.encodeGPT2Chunk(part, out)
			}
		}
	}
	return out
}

// splitLongChunk slices s into UTF-8-aligned substrings of at most maxBytes
// bytes (unless a single rune/byte exceeds maxBytes) so multi-byte characters
// are never cleaved across sub-chunk boundaries.
func splitLongChunk(s string, maxBytes int) []string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return []string{s}
	}
	out := make([]string, 0, (len(s)+maxBytes-1)/maxBytes)
	for len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		if cut == 0 {
			_, size := utf8.DecodeRuneInString(s)
			if size <= 0 {
				size = 1
			}
			cut = size
		}
		out = append(out, s[:cut])
		s = s[cut:]
	}
	if len(s) > 0 {
		out = append(out, s)
	}
	return out
}

// preTokenize splits text with preTokenRE and reproduces PCRE's negative
// lookahead \s+(?!\S) behavior absent from Go's linear-time RE2 engine.
//
// For example, RE2 initially matches "  hello" as ["  ", "hello"], which
// preTokenize adjusts to [" ", " hello"] so the single leading space attaches
// to the following word ("Ġhello"), while "  123" becomes [" ", " ", "123"]
// because numeric chunks do not absorb leading spaces.
func preTokenize(text string) []string {
	raw := preTokenRE.FindAllString(text, -1)
	if len(raw) <= 1 {
		return raw
	}

	out := make([]string, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		chunk := raw[i]
		if i+1 < len(raw) && isHorizontalWhitespace(chunk) {
			lastWS, lastSize := utf8.DecodeLastRuneInString(chunk)
			if len(chunk) > lastSize {
				head := chunk[:len(chunk)-lastSize]
				tail := chunk[len(chunk)-lastSize:]
				next := raw[i+1]
				nextFirst, _ := utf8.DecodeRuneInString(next)
				if unicode.IsLetter(nextFirst) ||
					(lastWS == ' ' && !unicode.IsNumber(nextFirst) && !unicode.IsSpace(nextFirst) && !contractionRE.MatchString(next)) {
					out = append(out, head)
					raw[i+1] = tail + next
					continue
				}
				out = append(out, head, tail)
				continue
			}
		}
		out = append(out, chunk)
	}
	return out
}

func isHorizontalWhitespace(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == '\r' || r == '\n' || !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func (t *Tokenizer) encodeGPT2Chunk(chunk string, out []TokenDetail) []TokenDetail {
	symbols := make([]string, len(chunk))
	for i := range len(chunk) {
		symbols[i] = string(byteToRune[chunk[i]])
	}

	symbols = t.applyMerges(symbols)

	for _, sym := range symbols {
		if id, ok := t.tokenToID[sym]; ok {
			out = append(out, TokenDetail{
				ID:    id,
				Raw:   sym,
				Piece: string(t.tokenBytes(sym)),
			})
			continue
		}
		rawBytes := decodeGPT2SymbolBytes(sym)
		for _, b := range rawBytes {
			out = t.appendByteFallback(b, out)
		}
	}
	return out
}

func (t *Tokenizer) encodeSentencePieceChunk(chunk string, out []TokenDetail) []TokenDetail {
	replaced := strings.ReplaceAll(chunk, " ", string(sentencePieceSpace))
	if len(replaced) == 0 {
		return out
	}

	if len(t.mergeRanks) == 0 {
		return t.encodeLongestPrefixOrBytes(replaced, out)
	}

	var symbols []string
	for _, r := range replaced {
		symbols = append(symbols, string(r))
	}
	symbols = t.applyMerges(symbols)

	for _, sym := range symbols {
		if id, ok := t.tokenToID[sym]; ok {
			out = append(out, TokenDetail{
				ID:    id,
				Raw:   sym,
				Piece: string(t.tokenBytes(sym)),
			})
			continue
		}
		out = t.encodeLongestPrefixOrBytes(sym, out)
	}
	return out
}

func (t *Tokenizer) encodeLongestPrefixOrBytes(s string, out []TokenDetail) []TokenDetail {
	for len(s) > 0 {
		limit := len(s)
		if t.maxTokenLen > 0 && t.maxTokenLen < limit {
			limit = t.maxTokenLen
		}
		bestLen := 0
		bestID := -1
		for end := limit; end > 0; end-- {
			if id, ok := t.tokenToID[s[:end]]; ok {
				bestLen = end
				bestID = id
				break
			}
		}
		if bestLen > 0 {
			raw := s[:bestLen]
			out = append(out, TokenDetail{
				ID:    bestID,
				Raw:   raw,
				Piece: string(t.tokenBytes(raw)),
			})
			s = s[bestLen:]
			continue
		}
		_, size := utf8.DecodeRuneInString(s)
		if size <= 0 {
			size = 1
		}
		for i := range size {
			out = t.appendByteFallback(s[i], out)
		}
		s = s[size:]
	}
	return out
}

// applyMerges iteratively finds the adjacent symbol pair with the lowest rank
// in t.mergeRanks and merges non-overlapping left-to-right occurrences in place.
func (t *Tokenizer) applyMerges(symbols []string) []string {
	if len(symbols) <= 1 || len(t.mergeRanks) == 0 {
		return symbols
	}
	for len(symbols) > 1 {
		bestRank := -1
		var bestPair pair
		for i := range len(symbols) - 1 {
			p := pair{a: symbols[i], b: symbols[i+1]}
			if rank, ok := t.mergeRanks[p]; ok && (bestRank == -1 || rank < bestRank) {
				bestRank = rank
				bestPair = p
			}
		}
		if bestRank == -1 {
			break
		}
		merged := bestPair.a + bestPair.b
		dst := 0
		for i := 0; i < len(symbols); {
			if i < len(symbols)-1 && symbols[i] == bestPair.a && symbols[i+1] == bestPair.b {
				symbols[dst] = merged
				i += 2
			} else {
				symbols[dst] = symbols[i]
				i++
			}
			dst++
		}
		symbols = symbols[:dst]
	}
	return symbols
}

func (t *Tokenizer) appendByteFallback(b byte, out []TokenDetail) []TokenDetail {
	if !t.useSentencePiece {
		sym := string(byteToRune[b])
		if id, ok := t.tokenToID[sym]; ok {
			return append(out, TokenDetail{
				ID:    id,
				Raw:   sym,
				Piece: string([]byte{b}),
			})
		}
	}
	hexTok := fmt.Sprintf("<0x%02X>", b)
	if id, ok := t.tokenToID[hexTok]; ok {
		return append(out, TokenDetail{
			ID:    id,
			Raw:   hexTok,
			Piece: string([]byte{b}),
		})
	}
	if t.unknownID >= 0 {
		return append(out, TokenDetail{
			ID:    t.unknownID,
			Raw:   t.idToToken[t.unknownID],
			Piece: t.idToToken[t.unknownID],
		})
	}
	return out
}

// Decode reassembles token IDs into a UTF-8 string, accumulating raw byte
// spans across adjacent tokens so multi-byte UTF-8 characters (CJK, emojis)
// split across multiple token IDs decode without replacement-character corruption.
//
// When skipSpecial is true, GGUF control tokens (TokenTypeControl == 3, or
// inferred bracketed special tokens when TokenTypes is empty) are omitted.
func (t *Tokenizer) Decode(ids []int, skipSpecial bool) string {
	var out bytes.Buffer
	var rawBuf bytes.Buffer
	flushRaw := func() {
		if rawBuf.Len() == 0 {
			return
		}
		if t.useSentencePiece {
			out.WriteString(strings.ReplaceAll(rawBuf.String(), string(sentencePieceSpace), " "))
		} else {
			out.Write(rawBuf.Bytes())
		}
		rawBuf.Reset()
	}

	for _, id := range ids {
		if id < 0 || id >= len(t.idToToken) {
			continue
		}
		if skipSpecial && t.isControlToken(id) {
			continue
		}
		raw := t.idToToken[id]
		if t.specialIDs[id] {
			flushRaw()
			out.WriteString(raw)
			continue
		}
		rawBuf.Write(t.tokenBytes(raw))
	}
	flushRaw()
	return out.String()
}

func (t *Tokenizer) isControlToken(id int) bool {
	if len(t.tokenTypes) > 0 {
		return id < len(t.tokenTypes) && t.tokenTypes[id] == TokenTypeControl
	}
	return t.specialIDs[id]
}

func (t *Tokenizer) tokenBytes(raw string) []byte {
	if b, ok := parseByteFallback(raw); ok {
		return []byte{b}
	}
	if t.useSentencePiece {
		return []byte(strings.ReplaceAll(raw, string(sentencePieceSpace), " "))
	}
	return decodeGPT2SymbolBytes(raw)
}

func decodeGPT2SymbolBytes(raw string) []byte {
	out := make([]byte, 0, len(raw))
	for _, r := range raw {
		if b, ok := unicodeToBytes(r); ok {
			out = append(out, b)
		} else {
			out = utf8.AppendRune(out, r)
		}
	}
	return out
}

// parseByteFallback recognizes GGUF byte tokens formatted as "<0xHH>".
func parseByteFallback(tok string) (byte, bool) {
	if len(tok) != 6 || tok[0] != '<' || tok[1] != '0' || tok[2] != 'x' || tok[5] != '>' {
		return 0, false
	}
	hi, ok1 := fromHex(tok[3])
	lo, ok2 := fromHex(tok[4])
	if !ok1 || !ok2 {
		return 0, false
	}
	return (hi << 4) | lo, true
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

// Cache is a goroutine-safe bounded LRU cache of compiled *Tokenizer instances
// keyed by model identifier. Compiling a 248K-token Qwen vocabulary takes
// tens of milliseconds and ~30 MiB of lookup maps; caching the immutable
// *Tokenizer keeps active models hot in memory while bounding total RSS.
type Cache struct {
	mu      sync.Mutex
	max     int
	entries map[string]*Tokenizer
	order   []string // oldest (LRU) at index 0, most-recently-used (MRU) at len-1
}

// NewCache creates a bounded LRU tokenizer cache. Defaults to 4 models if maxModels <= 0.
func NewCache(maxModels int) *Cache {
	if maxModels <= 0 {
		maxModels = 4
	}
	return &Cache{
		max:     maxModels,
		entries: make(map[string]*Tokenizer, maxModels),
		order:   make([]string, 0, maxModels),
	}
}

// Get retrieves a cached *Tokenizer for model and promotes it to the
// most-recently-used position.
func (c *Cache) Get(model string) (*Tokenizer, bool) {
	if c == nil {
		return nil, false
	}
	key := strings.TrimSpace(model)
	if key == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	tok, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if len(c.order) > 1 && c.order[len(c.order)-1] != key {
		c.removeFromOrder(key)
		c.order = append(c.order, key)
	}
	return tok, true
}

// Put stores tok under model at the most-recently-used position, evicting the
// least-recently-used model when at capacity.
func (c *Cache) Put(model string, tok *Tokenizer) {
	if c == nil || tok == nil {
		return
	}
	key := strings.TrimSpace(model)
	if key == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; exists {
		c.entries[key] = tok
		c.removeFromOrder(key)
		c.order = append(c.order, key)
		return
	}

	for len(c.entries) >= c.max && len(c.order) > 0 {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.entries[key] = tok
	c.order = append(c.order, key)
}

// Len returns the number of currently cached tokenizers.
func (c *Cache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return n
}

func (c *Cache) removeFromOrder(model string) {
	for i, k := range c.order {
		if k == model {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}
