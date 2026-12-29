package tokenizer

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

func TestBytesToUnicodeBijectionAll256(t *testing.T) {
	seen := make(map[rune]byte, 256)
	for b := range 256 {
		r := byteToRune[b]
		if prev, dup := seen[r]; dup {
			t.Fatalf("collision: byte 0x%02X and 0x%02X both map to %U", prev, b, r)
		}
		seen[r] = byte(b)

		got, ok := unicodeToBytes(r)
		if !ok || got != byte(b) {
			t.Fatalf("unicodeToBytes(%U) = (0x%02X, %v), want (0x%02X, true)", r, got, ok, b)
		}
	}
	if len(seen) != 256 {
		t.Fatalf("bijection size = %d, want 256", len(seen))
	}

	landmarks := []struct {
		b byte
		r rune
	}{
		{0x00, 0x0100},
		{'\n', 'Ċ'}, // 0x0A -> U+010A
		{' ', 'Ġ'},  // 0x20 -> U+0120
		{'!', '!'},
		{'~', '~'},
		{0x7F, 0x0121},
		{0xAD, 0x0143},
	}
	for _, tc := range landmarks {
		if byteToRune[tc.b] != tc.r {
			t.Errorf("byteToRune[0x%02X] = %U, want %U", tc.b, byteToRune[tc.b], tc.r)
		}
	}

	if got := bytesToUnicode([]byte(" \nA")); got != "ĠĊA" {
		t.Fatalf("bytesToUnicode(\" \\nA\") = %q, want %q", got, "ĠĊA")
	}
	if _, ok := unicodeToBytes('語'); ok {
		t.Fatal("expected unicodeToBytes('語') outside 256-rune image to return ok=false")
	}
}

func TestPreTokenizeLookaheadEmulation(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"  hello", []string{" ", " hello"}},
		{"hello   world", []string{"hello", "  ", " world"}},
		{"  12345", []string{" ", " ", "123", "45"}},
		{"don't I've", []string{"don", "'t", " I", "'ve"}},
		{"hello!\n\nworld", []string{"hello", "!\n\n", "world"}},
		{"hello   ", []string{"hello", "   "}},
		{"  !", []string{" ", " !"}},
	}
	for _, tc := range tests {
		got := preTokenize(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("preTokenize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// buildSyntheticQwenSpec builds a complete 256-byte GPT-2/Qwen-style BPE Spec
// with sample subword merges, contractions, and ChatML special/control tokens.
func buildSyntheticQwenSpec() Spec {
	tokens := make([]string, 0, 300)
	types := make([]int, 0, 300)
	add := func(tok string, typ int) int {
		id := len(tokens)
		tokens = append(tokens, tok)
		types = append(types, typ)
		return id
	}

	for b := range 256 {
		add(string(byteToRune[b]), TokenTypeNormal)
	}

	for _, tok := range []string{
		"he", "ll", "hell", "hello",
		"Ġh", "Ġhe", "Ġhell", "Ġhello",
		"Ġw", "Ġwo", "Ġwor", "Ġworl", "Ġworld",
		"'t", "'re", "'ve",
		"12", "123", "45", "456",
		"ĊĊ",
	} {
		add(tok, TokenTypeNormal)
	}

	bosID := add("<|bos|>", TokenTypeControl)
	eosID := add("<|im_end|>", TokenTypeControl)
	add("<|im_start|>", TokenTypeControl)
	add("<|im_start_extra|>", TokenTypeUserDefined)
	add("<|endoftext|>", TokenTypeControl)

	merges := []string{
		"h e",
		"l l",
		"he ll",
		"hell o",
		"Ġ h",
		"Ġh e",
		"Ġhe ll",
		"Ġhell o",
		"Ġ w",
		"Ġw o",
		"Ġwo r",
		"Ġwor l",
		"Ġworl d",
		"' t",
		"' r",
		"'r e",
		"' v",
		"'v e",
		"1 2",
		"12 3",
		"4 5",
		"45 6",
		"Ċ Ċ",
	}

	return Spec{
		Model:          "qwen3.5:4b",
		TokenizerModel: "gpt2",
		TokenizerPre:   "qwen35",
		Tokens:         tokens,
		Merges:         merges,
		TokenTypes:     types,
		BOSTokenID:     bosID,
		EOSTokenID:     eosID,
		PadTokenID:     -1,
		AddBOS:         false,
	}
}

func TestGPT2QwenBPERoundTripSpecialsAndByteFallbacks(t *testing.T) {
	spec := buildSyntheticQwenSpec()
	tok, err := New(spec)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if tok.Model() != "qwen3.5:4b" || tok.VocabSize() != len(spec.Tokens) {
		t.Fatalf("Model=%q VocabSize=%d", tok.Model(), tok.VocabSize())
	}

	// Verify exact merges for spaces ('Ġ') and double newlines ('ĊĊ').
	details := tok.EncodeDetailed("hello world\n\n123456", EncodeOptions{AllowSpecial: true})
	var gotRaw, gotPieces []string
	for _, d := range details {
		gotRaw = append(gotRaw, d.Raw)
		gotPieces = append(gotPieces, d.Piece)
	}
	wantRaw := []string{"hello", "Ġworld", "ĊĊ", "123", "456"}
	wantPieces := []string{"hello", " world", "\n\n", "123", "456"}
	if !reflect.DeepEqual(gotRaw, wantRaw) {
		t.Fatalf("raw tokens = %q, want %q", gotRaw, wantRaw)
	}
	if !reflect.DeepEqual(gotPieces, wantPieces) {
		t.Fatalf("pieces = %q, want %q", gotPieces, wantPieces)
	}

	// Round-trip across spaces, newlines, contractions, emojis, and CJK text.
	samples := []string{
		"hello world",
		"  hello   world\n\n",
		"don't stop — we've & they're ready!",
		"café 🚀🧪👨‍💻\n日本語テスト 中文分词 한국어",
		"package tokenizer\n\nfunc Count() int { return 42 }\n",
	}
	for _, s := range samples {
		ids, _ := tok.Encode(s, false)
		if c := tok.Count(s, false); c != len(ids) {
			t.Errorf("Count(%q) = %d, len(Encode) = %d", s, c, len(ids))
		}
		if got := tok.Decode(ids, false); got != s {
			t.Errorf("round-trip(%q) = %q (ids=%v)", s, got, ids)
		}
	}

	// Special control tokens (<|im_start|>, <|im_end|>) + longest-match priority (<|im_start_extra|>).
	chatML := "<|im_start|>hello<|im_end|><|im_start_extra|> world"
	detSpecial := tok.EncodeDetailed(chatML, EncodeOptions{AllowSpecial: true})
	wantSpecialRaw := []string{"<|im_start|>", "hello", "<|im_end|>", "<|im_start_extra|>", "Ġworld"}
	wantSpecialFlag := []bool{true, false, true, true, false}
	if len(detSpecial) != len(wantSpecialRaw) {
		t.Fatalf("len(detSpecial) = %d, got %+v", len(detSpecial), detSpecial)
	}
	specialIDs := make([]int, len(detSpecial))
	for i, d := range detSpecial {
		specialIDs[i] = d.ID
		if d.Raw != wantSpecialRaw[i] || d.Special != wantSpecialFlag[i] {
			t.Errorf("detSpecial[%d] = %+v, want raw=%q special=%v", i, d, wantSpecialRaw[i], wantSpecialFlag[i])
		}
	}
	if c := tok.Count(chatML, true); c != len(wantSpecialRaw) {
		t.Errorf("Count(chatML, allowSpecial=true) = %d, want %d", c, len(wantSpecialRaw))
	}
	// skipSpecial=true strips TokenTypeControl (3) while keeping TokenTypeUserDefined (4).
	if got := tok.Decode(specialIDs, true); got != "hello<|im_start_extra|> world" {
		t.Errorf("Decode(skipSpecial=true) = %q", got)
	}
	if got := tok.Decode(specialIDs, false); got != chatML {
		t.Errorf("Decode(skipSpecial=false) = %q, want %q", got, chatML)
	}

	// allowSpecial=false tokenizes "<|im_start|>" as ordinary byte/subword symbols.
	plainIDs, _ := tok.Encode("<|im_start|>", false)
	if len(plainIDs) <= 1 {
		t.Fatalf("expected <|im_start|> to split when allowSpecial=false, got %v", plainIDs)
	}
	if got := tok.Decode(plainIDs, true); got != "<|im_start|>" {
		t.Errorf("Decode(plainIDs) = %q, want <|im_start|>", got)
	}

	// Verify <0xHH> byte fallback in GPT-2 mode when high-byte runes are replaced by <0xHH>.
	fbTokens := []string{"Ġ", "a"}
	fbTypes := []int{TokenTypeNormal, TokenTypeNormal}
	for b := range 256 {
		fbTokens = append(fbTokens, fmt.Sprintf("<0x%02X>", b))
		fbTypes = append(fbTypes, TokenTypeByte)
	}
	fbTok, err := New(Spec{
		Model:          "gpt2-hex-fallback",
		TokenizerModel: "gpt2",
		Tokens:         fbTokens,
		TokenTypes:     fbTypes,
		BOSTokenID:     -1,
		EOSTokenID:     -1,
		PadTokenID:     -1,
	})
	if err != nil {
		t.Fatalf("New(gpt2-hex-fallback): %v", err)
	}
	fbInput := "a 🚀 日本\n"
	fbIDs, _ := fbTok.Encode(fbInput, false)
	if got := fbTok.Decode(fbIDs, true); got != fbInput {
		t.Fatalf("GPT-2 <0xHH> fallback round-trip = %q, want %q", got, fbInput)
	}

	// Verify empty TokenTypes fallback treats bracketed control markers as special
	// without misclassifying <0x0A> byte tokens as special.
	noTypeTok, err := New(Spec{
		Model:          "no-types",
		TokenizerModel: "gpt2",
		Tokens:         []string{"<0x0A>", "<|im_start|>", "<|im_end|>", "h", "i", "<", "0", "x", "A", ">"},
		BOSTokenID:     -1,
		EOSTokenID:     2,
		PadTokenID:     -1,
	})
	if err != nil {
		t.Fatalf("New(no-types): %v", err)
	}
	ntDet := noTypeTok.EncodeDetailed("<|im_start|>hi<0x0A><|im_end|>", EncodeOptions{AllowSpecial: true})
	if len(ntDet) == 0 || !ntDet[0].Special || ntDet[0].Raw != "<|im_start|>" {
		t.Fatalf("expected leading <|im_start|> special token, got %+v", ntDet)
	}
	for _, d := range ntDet {
		if d.Raw == "<0x0A>" && d.Special {
			t.Fatalf("<0x0A> byte fallback must not be flagged Special: %+v", d)
		}
	}

	// Spec immutability & validation checks.
	if _, err := New(Spec{}); err == nil {
		t.Fatal("expected error on empty Spec vocabulary")
	}
	spec.Tokens[0] = "CORRUPTED"
	if tok.Decode([]int{0}, false) == "CORRUPTED" {
		t.Fatal("Tokenizer mutated when caller modified Spec.Tokens after New")
	}
}

func TestSentencePieceAndOversizedChunkDoSSlicing(t *testing.T) {
	tokens := []string{"<unk>", "<s>", "hello", "▁world", "▁日本", "語"}
	types := []int{TokenTypeUnknown, TokenTypeControl, TokenTypeNormal, TokenTypeNormal, TokenTypeNormal, TokenTypeNormal}
	for b := range 256 {
		tokens = append(tokens, fmt.Sprintf("<0x%02X>", b))
		types = append(types, TokenTypeByte)
	}

	spTok, err := New(Spec{
		Model:          "llama2-sp",
		TokenizerModel: "llama",
		Tokens:         tokens,
		TokenTypes:     types,
		BOSTokenID:     1,
		EOSTokenID:     -1,
		PadTokenID:     -1,
		AddBOS:         true,
	})
	if err != nil {
		t.Fatalf("New(llama2-sp): %v", err)
	}
	if !spTok.useSentencePiece {
		t.Fatal("expected SentencePiece mode when TokenizerModel=llama and no 'Ġ' exists")
	}

	spSample := "hello world 日本語 🚀"
	spIDs, _ := spTok.Encode(spSample, false)
	if len(spIDs) == 0 || spIDs[0] != 1 {
		t.Fatalf("expected leading BOS token ID 1, got %v", spIDs)
	}
	if got := spTok.Decode(spIDs, true); got != spSample {
		t.Fatalf("SentencePiece round-trip = %q, want %q", got, spSample)
	}

	// Llama-3 GGUF quirk: TokenizerModel="llama" WITH 'Ġ' tokens must stay in GPT-2 mode.
	llama3, err := New(Spec{
		Model:          "llama3-bpe",
		TokenizerModel: "llama",
		Tokens:         []string{"h", "Ġworld"},
		BOSTokenID:     -1,
		EOSTokenID:     -1,
		PadTokenID:     -1,
	})
	if err != nil {
		t.Fatalf("New(llama3-bpe): %v", err)
	}
	if llama3.useSentencePiece {
		t.Fatal("expected GPT-2 mode when 'Ġ' token is present")
	}

	// >512-byte (128 KiB) unbroken run DoS defense: must finish in linear time (<500ms even with -race).
	blob := strings.Repeat("a", 131072)
	gpt2Tok, err := New(buildSyntheticQwenSpec())
	if err != nil {
		t.Fatalf("New(gpt2): %v", err)
	}
	start := time.Now()
	blobCount := gpt2Tok.Count(blob, false)
	elapsed := time.Since(start)
	if blobCount != len(blob) {
		t.Fatalf("blobCount = %d, want %d", blobCount, len(blob))
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("128 KiB unbroken BPE run took %v, want <500ms", elapsed)
	}

	// Multi-byte UTF-8 rune preservation across >512-byte chunk splits (4-byte emoji + 3-byte CJK).
	multiByteRun := strings.Repeat("🚀語", 200) // 1,400 bytes unbroken (> 2 * maxPreTokenBytes)
	parts := splitLongChunk(multiByteRun, maxPreTokenBytes)
	if len(parts) < 3 {
		t.Fatalf("expected >=3 split chunks, got %d", len(parts))
	}
	for i, part := range parts {
		if len(part) > maxPreTokenBytes {
			t.Fatalf("chunk[%d] len=%d exceeds maxPreTokenBytes=%d", i, len(part), maxPreTokenBytes)
		}
	}
	mbIDs, _ := gpt2Tok.Encode(multiByteRun, false)
	if got := gpt2Tok.Decode(mbIDs, false); got != multiByteRun {
		t.Fatal("multi-byte UTF-8 unbroken >512B run corrupted across chunk split")
	}
}

func TestLRUCacheGetPromotionAndConcurrency(t *testing.T) {
	spec := buildSyntheticQwenSpec()
	t1, _ := New(spec)
	t2, _ := New(spec)
	t3, _ := New(spec)

	cache := NewCache(2)
	cache.Put("m1", t1)
	cache.Put("m2", t2)

	// Accessing m1 via Get promotes m1 to MRU so m2 becomes the LRU eviction victim.
	if _, ok := cache.Get("m1"); !ok {
		t.Fatal("expected m1 in cache")
	}
	cache.Put("m3", t3)
	if cache.Len() != 2 {
		t.Fatalf("cache.Len() = %d, want 2", cache.Len())
	}
	if _, ok := cache.Get("m2"); ok {
		t.Fatal("expected LRU entry m2 to be evicted after Get(m1) + Put(m3)")
	}
	if _, ok := cache.Get("m1"); !ok {
		t.Fatal("expected promoted m1 to remain cached")
	}
	if _, ok := cache.Get("m3"); !ok {
		t.Fatal("expected newly inserted m3 to be cached")
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			key := fmt.Sprintf("model-%d", worker%4)
			for range 100 {
				cache.Put(key, t1)
				_, _ = cache.Get(key)
				_ = cache.Len()
			}
		}(g)
	}
	wg.Wait()
}

func TestOracleClientFetchVocabDiskCacheAndTokenizeParity(t *testing.T) {
	ctx := context.Background()
	spec := buildSyntheticQwenSpec()
	serverTok, err := New(spec)
	if err != nil {
		t.Fatalf("New(serverTok): %v", err)
	}

	var vocabHits atomic.Int32
	var tokenizeHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth := r.Header.Get("Authorization"); gotAuth != "Bearer fb_test_secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tokenizer":
			vocabHits.Add(1)
			if r.URL.Query().Get("include_vocab") != "true" {
				http.Error(w, "expected include_vocab=true", http.StatusBadRequest)
				return
			}
			reqModel := r.URL.Query().Get("model")
			addBOS := false
			resp := V1TokenizerInfoResponse{
				Model:           reqModel,
				ResolvedModel:   "qwen3.5:4b",
				Architecture:    "qwen35",
				Family:          "qwen35",
				TokenizerModel:  spec.TokenizerModel,
				TokenizerPre:    spec.TokenizerPre,
				Tokens:          spec.Tokens,
				Merges:          spec.Merges,
				TokenTypes:      spec.TokenTypes,
				BOSTokenID:      spec.BOSTokenID,
				EOSTokenID:      spec.EOSTokenID,
				PadTokenID:      spec.PadTokenID,
				AddBOSToken:     &addBOS,
				VocabSize:       len(spec.Tokens),
				MergesCount:     len(spec.Merges),
				SingleGPUNumCtx: 32768,
				DualGPUNumCtx:   98304,
				DualGPUOnly:     false,
			}
			_ = json.NewEncoder(w).Encode(resp)

		case r.Method == http.MethodPost && r.URL.Path == "/v1/tokenize":
			tokenizeHits.Add(1)
			var req struct {
				Model        string              `json:"model"`
				Text         *string             `json:"text"`
				Messages     []providers.Message `json:"messages"`
				AllowSpecial *bool               `json:"allow_special"`
				AddBOS       *bool               `json:"add_bos"`
				Detail       *bool               `json:"detail"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			allowSpecial := true
			if req.AllowSpecial != nil {
				allowSpecial = *req.AllowSpecial
			}
			addBOS := false
			if req.AddBOS != nil {
				addBOS = *req.AddBOS
			}

			var input string
			if req.Text != nil {
				input = *req.Text
			} else {
				var sb strings.Builder
				for _, m := range req.Messages {
					sb.WriteString("<|im_start|>")
					sb.WriteString(m.Role)
					sb.WriteByte('\n')
					sb.WriteString(m.PlainText())
					sb.WriteString("<|im_end|>\n")
				}
				sb.WriteString("<|im_start|>assistant\n")
				input = sb.String()
			}

			details := serverTok.EncodeDetailed(input, EncodeOptions{
				AllowSpecial: allowSpecial,
				AddBOS:       addBOS,
			})
			ids := make([]int, len(details))
			for i, d := range details {
				ids[i] = d.ID
			}
			out := OracleTokenizeResponse{
				Model:         "qwen3.5:4b",
				Count:         len(ids),
				Tokens:        ids,
				NumCtx:        32768,
				TokenizerPre:  spec.TokenizerPre,
				TokenizerType: spec.TokenizerModel,
			}
			if req.Detail == nil || *req.Detail {
				out.Details = details
			}
			_ = json.NewEncoder(w).Encode(out)

		default:
			http.NotFound(w, r)
		}
	}))

	cacheDir := filepath.Join(t.TempDir(), "vocab-cache")
	oracle := NewOracleClient(OracleConfig{
		BaseURL:  srv.URL + "/v1",
		APIKey:   "fb_test_secret",
		CacheDir: cacheDir,
	})

	// 1. Cold FetchVocabSpec hits /v1/tokenizer?include_vocab=true and writes 0600 cache file.
	fetchedSpec, meta, err := oracle.FetchVocabSpec(ctx, "fast-alias:4b")
	if err != nil {
		t.Fatalf("FetchVocabSpec (cold): %v", err)
	}
	if meta.FromDiskCache {
		t.Fatal("expected cold FetchVocabSpec to report FromDiskCache=false")
	}
	if meta.ResolvedModel != "qwen3.5:4b" || meta.SingleGPUNumCtx != 32768 || meta.DualGPUNumCtx != 98304 {
		t.Fatalf("unexpected VocabMeta: %+v", meta)
	}
	if vocabHits.Load() != 1 {
		t.Fatalf("vocabHits = %d, want 1", vocabHits.Load())
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("ReadDir(cacheDir): len=%d err=%v", len(entries), err)
	}
	for _, ent := range entries {
		fi, err := ent.Info()
		if err != nil {
			t.Fatalf("stat %s: %v", ent.Name(), err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Errorf("cache file %s permissions = %04o, want 0600", ent.Name(), perm)
		}
	}

	// 2. Parity check between local BPE compiled from fetchedSpec and POST /v1/tokenize.
	localTok, err := New(fetchedSpec)
	if err != nil {
		t.Fatalf("New(fetchedSpec): %v", err)
	}
	parityText := "<|im_start|>user\nhello world — don't panic 🚀 日本語\n\n123456<|im_end|>\n"
	oracleResp, err := oracle.Tokenize(ctx, OracleTokenizeRequest{
		Model:        "qwen3.5:4b",
		Text:         parityText,
		AllowSpecial: BoolPtr(true),
		Detail:       BoolPtr(true),
	})
	if err != nil {
		t.Fatalf("Oracle.Tokenize(text): %v", err)
	}
	localIDs, _ := localTok.Encode(parityText, true)
	if oracleResp.Count != len(localIDs) || !reflect.DeepEqual(oracleResp.Tokens, localIDs) {
		t.Fatalf("oracle parity mismatch: oracle=%v (%d) vs local=%v (%d)",
			oracleResp.Tokens, oracleResp.Count, localIDs, len(localIDs))
	}

	// Also verify Messages-mode POST /v1/tokenize omits empty "text" so messages are tokenized.
	msgResp, err := oracle.Tokenize(ctx, OracleTokenizeRequest{
		Model: "qwen3.5:4b",
		Messages: []providers.Message{
			{Role: "user", Content: "hello world"},
		},
	})
	if err != nil {
		t.Fatalf("Oracle.Tokenize(messages): %v", err)
	}
	if msgResp.Count == 0 {
		t.Fatalf("expected non-zero token count for Messages request, got 0")
	}

	// 3. Shut down server completely; second FetchVocabSpec must succeed from disk cache.
	srv.Close()

	offlineOracle := NewOracleClient(OracleConfig{
		BaseURL:  srv.URL + "/v1", // closed listener
		APIKey:   "fb_test_secret",
		CacheDir: cacheDir,
	})
	cachedSpec, cachedMeta, err := offlineOracle.FetchVocabSpec(ctx, "fast-alias:4b")
	if err != nil {
		t.Fatalf("FetchVocabSpec after server shutdown failed: %v", err)
	}
	if !cachedMeta.FromDiskCache {
		t.Fatal("expected FromDiskCache=true on offline load")
	}
	cachedTok, err := New(cachedSpec)
	if err != nil {
		t.Fatalf("New(cachedSpec): %v", err)
	}
	offlineIDs, _ := cachedTok.Encode(parityText, true)
	if !reflect.DeepEqual(offlineIDs, localIDs) {
		t.Fatalf("offline disk-cached tokenizer IDs %v != %v", offlineIDs, localIDs)
	}
}

type mockCalibrationReader struct {
	ratios map[string]float64
}

func (m *mockCalibrationReader) GetTokenCalibration(_ context.Context, providerID, modelName string) (store.TokenCalibration, bool, error) {
	key := providerID + "/" + modelName
	ewma, ok := m.ratios[key]
	if !ok {
		return store.TokenCalibration{}, false, nil
	}
	return store.TokenCalibration{
		ProviderID:        providerID,
		ModelName:         modelName,
		EWMABytesPerToken: ewma,
		SampleCount:       12,
		UpdatedAt:         time.Now().UTC(),
	}, true, nil
}

func TestThreeTierCounterMultimodalToolsCalibrationAndHeuristic(t *testing.T) {
	ctx := context.Background()
	spec := buildSyntheticQwenSpec()

	var vocabFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tokenizer" && r.URL.Query().Get("model") == "qwen3.5:4b" {
			vocabFetches.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(V1TokenizerInfoResponse{
				Model:          "qwen3.5:4b",
				ResolvedModel:  "qwen3.5:4b",
				TokenizerModel: spec.TokenizerModel,
				TokenizerPre:   spec.TokenizerPre,
				Tokens:         spec.Tokens,
				Merges:         spec.Merges,
				TokenTypes:     spec.TokenTypes,
				BOSTokenID:     spec.BOSTokenID,
				EOSTokenID:     spec.EOSTokenID,
				PadTokenID:     spec.PadTokenID,
				VocabSize:      len(spec.Tokens),
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cal := &mockCalibrationReader{
		ratios: map[string]float64{
			"cursor_agent/claude-sonnet": 4.0,
		},
	}

	counter := NewThreeTierCounter(ThreeTierConfig{
		MemCache: NewCache(4),
		Oracle: NewOracleClient(OracleConfig{
			BaseURL:  srv.URL + "/v1",
			CacheDir: t.TempDir(),
		}),
		Calibration:         cal,
		AllowAutoFetchVocab: true,
	})

	// 1. Tier 1 (SourceBPE) via auto-fetched vocab + MemCache reuse on second call.
	estText, err := counter.CountText(ctx, "insightforge_local", "qwen3.5:4b", "hello world\n\n123456")
	if err != nil {
		t.Fatalf("CountText Tier 1: %v", err)
	}
	if estText.Source != SourceBPE || estText.Tokens != 5 || estText.ResolvedModel != "qwen3.5:4b" {
		t.Fatalf("Tier 1 CountText = %+v, want SourceBPE tokens=5", estText)
	}
	_, _ = counter.CountText(ctx, "insightforge_local", "qwen3.5:4b", "hello world")
	if vocabFetches.Load() != 1 {
		t.Fatalf("expected MemCache hit to avoid second HTTP vocab fetch, got %d fetches", vocabFetches.Load())
	}

	// 2. Multimodal image_url accounting (+1280 ViT tile tokens, NOT base64 text bytes!).
	hugeBase64URI := "data:image/png;base64," + strings.Repeat("QUJD", 25000) // ~100 KiB base64 image
	plainMsgs := []providers.Message{
		{Role: "user", Content: "hello world"},
	}
	visionMsgs := []providers.Message{
		{
			Role: "user",
			Parts: []providers.ContentPart{
				{Type: "text", Text: "hello world"},
				{Type: "image_url", ImageURL: &providers.ImageURLPart{URL: hugeBase64URI}},
			},
		},
	}

	baseMsgEst, err := counter.CountMessages(ctx, "insightforge_local", "qwen3.5:4b", plainMsgs, nil)
	if err != nil {
		t.Fatalf("CountMessages plain: %v", err)
	}
	// "hello world" = 2 BPE tokens + 4 (1 msg) + 2 (assistant priming) = 8 tokens.
	if baseMsgEst.Source != SourceBPE || baseMsgEst.Tokens != 8 {
		t.Fatalf("plain CountMessages = %+v, want SourceBPE tokens=8", baseMsgEst)
	}

	visionMsgEst, err := counter.CountMessages(ctx, "insightforge_local", "qwen3.5:4b", visionMsgs, nil)
	if err != nil {
		t.Fatalf("CountMessages vision: %v", err)
	}
	if visionMsgEst.Tokens != baseMsgEst.Tokens+ImageTileTokenEstimate {
		t.Fatalf("vision tokens = %d, want %d (base %d + %d image tiles)",
			visionMsgEst.Tokens, baseMsgEst.Tokens+ImageTileTokenEstimate, baseMsgEst.Tokens, ImageTileTokenEstimate)
	}
	if visionMsgEst.Bytes != len("hello world") {
		t.Fatalf("vision Bytes = %d, want %d (base64 URI must not inflate text byte count)", visionMsgEst.Bytes, len("hello world"))
	}

	// 3. ToolDef schema accounting & canonical ordering determinism.
	toolsOrderA := []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "search_text",
				Description: "Search workspace text",
				Parameters:  json.RawMessage(`{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"limit":{"type":"integer","maximum":100}}}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "read_file",
				Description: "Read file lines",
				Parameters:  json.RawMessage(`{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}`),
			},
		},
	}
	// Permuted tool slice order and permuted nested JSON Schema map key order.
	toolsOrderB := []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "read_file",
				Description: "Read file lines",
				Parameters:  json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "search_text",
				Description: "Search workspace text",
				Parameters:  json.RawMessage(`{"properties":{"limit":{"maximum":100,"type":"integer"},"query":{"type":"string"}},"required":["query"],"type":"object"}`),
			},
		},
	}

	withToolsA, err := counter.CountMessages(ctx, "insightforge_local", "qwen3.5:4b", plainMsgs, toolsOrderA)
	if err != nil {
		t.Fatalf("CountMessages toolsOrderA: %v", err)
	}
	withToolsB, err := counter.CountMessages(ctx, "insightforge_local", "qwen3.5:4b", plainMsgs, toolsOrderB)
	if err != nil {
		t.Fatalf("CountMessages toolsOrderB: %v", err)
	}
	if withToolsA.Tokens <= baseMsgEst.Tokens {
		t.Fatalf("expected ToolDef schemas to add tokens: withTools=%d <= base=%d", withToolsA.Tokens, baseMsgEst.Tokens)
	}
	if withToolsA.Tokens != withToolsB.Tokens || withToolsA.Bytes != withToolsB.Bytes {
		t.Fatalf("canonical ToolDef count mismatch: A=%+v vs B=%+v", withToolsA, withToolsB)
	}

	// 4. Tier 2 (SourceCalibrated): closed model uses EWMA 4.0 bytes/token + framing overhead.
	sample41Bytes := strings.Repeat("x", 41) // ceil(41 / 4.0) = 11 tokens
	calTextEst, err := counter.CountText(ctx, "cursor_agent", "claude-sonnet", sample41Bytes)
	if err != nil {
		t.Fatalf("CountText Tier 2: %v", err)
	}
	if calTextEst.Source != SourceCalibrated || calTextEst.Tokens != 11 || calTextEst.BytesPerToken != 4.0 {
		t.Fatalf("Tier 2 CountText = %+v, want SourceCalibrated tokens=11 bpt=4.0", calTextEst)
	}

	calMsgEst, err := counter.CountMessages(ctx, "cursor_agent", "claude-sonnet", []providers.Message{
		{Role: "system", Content: strings.Repeat("s", 20)},
		{Role: "user", Content: strings.Repeat("u", 21)},
	}, nil)
	if err != nil {
		t.Fatalf("CountMessages Tier 2: %v", err)
	}
	// totalBytes = 41 -> ceil(41 / 4.0) = 11 + framing (2*4 + 2 = 10) = 21 tokens.
	if calMsgEst.Source != SourceCalibrated || calMsgEst.Tokens != 21 {
		t.Fatalf("Tier 2 CountMessages = %+v, want SourceCalibrated tokens=21", calMsgEst)
	}

	// 5. Tier 3 (SourceHeuristic): unknown model without calibration uses 3.6 bytes/token.
	heurTextEst, err := counter.CountText(ctx, "openrouter", "unknown/frontier-model", sample41Bytes)
	if err != nil {
		t.Fatalf("CountText Tier 3: %v", err)
	}
	wantHeurText := int(math.Ceil(41.0 / DefaultHeuristicBytesPerToken)) // ceil(41 / 3.6) = 12
	if heurTextEst.Source != SourceHeuristic || heurTextEst.Tokens != wantHeurText || heurTextEst.BytesPerToken != DefaultHeuristicBytesPerToken {
		t.Fatalf("Tier 3 CountText = %+v, want SourceHeuristic tokens=%d", heurTextEst, wantHeurText)
	}

	heurMsgEst, err := counter.CountMessages(ctx, "openrouter", "unknown/frontier-model", []providers.Message{
		{Role: "user", Content: sample41Bytes},
	}, nil)
	if err != nil {
		t.Fatalf("CountMessages Tier 3: %v", err)
	}
	// 12 text tokens + (1*4 + 2 = 6 framing) = 18 tokens.
	if heurMsgEst.Source != SourceHeuristic || heurMsgEst.Tokens != wantHeurText+6 {
		t.Fatalf("Tier 3 CountMessages = %+v, want SourceHeuristic tokens=%d", heurMsgEst, wantHeurText+6)
	}
}

func TestThreeTierCounterNegativeCachingAndOpportunisticTimeout(t *testing.T) {
	ctx := context.Background()

	var hits404 atomic.Int32
	var hitsStall atomic.Int32
	stallGate := make(chan struct{})
	defer close(stallGate)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := r.URL.Query().Get("model")
		switch m {
		case "gpt-5":
			hits404.Add(1)
			http.Error(w, `{"error":"closed model vocab unavailable"}`, http.StatusNotFound)
		case "stalled-model":
			hitsStall.Add(1)
			select {
			case <-r.Context().Done():
			case <-stallGate:
			}
		default:
			http.Error(w, "not implemented", http.StatusNotImplemented)
		}
	}))
	defer srv.Close()

	nowMu := sync.Mutex{}
	curTime := time.Date(2026, 12, 26, 22, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		nowMu.Lock()
		curTime = curTime.Add(d)
		nowMu.Unlock()
	}

	counter := NewThreeTierCounter(ThreeTierConfig{
		Oracle: NewOracleClient(OracleConfig{
			BaseURL:  srv.URL + "/v1",
			CacheDir: t.TempDir(),
		}),
		AllowAutoFetchVocab: true,
		AutoFetchTimeout:    40 * time.Millisecond,
		NowFunc:             nowFn,
	})

	// 1. Closed model 404 is negative-cached for 5m across repeated CountText / CountMessages calls.
	for i := 0; i < 6; i++ {
		est, err := counter.CountText(ctx, "chatgpt_api", "gpt-5", "hello closed model")
		if err != nil || est.Source != SourceHeuristic {
			t.Fatalf("iter %d CountText(gpt-5): est=%+v err=%v", i, est, err)
		}
		_, err = counter.CountMessages(ctx, "chatgpt_api", "gpt-5", []providers.Message{{Role: "user", Content: "hi"}}, nil)
		if err != nil {
			t.Fatalf("iter %d CountMessages(gpt-5): %v", i, err)
		}
	}
	if hits404.Load() != 1 {
		t.Fatalf("expected 404 miss on gpt-5 to hit HTTP once during 5m TTL, got %d hits", hits404.Load())
	}

	// Advancing 4 minutes keeps 5m negative cache hot; advancing past 5m allows re-probe.
	advanceTime(4 * time.Minute)
	_, _ = counter.CountText(ctx, "chatgpt_api", "gpt-5", "still cached")
	if hits404.Load() != 1 {
		t.Fatalf("expected 5m negative cache still active at +4m, got %d hits", hits404.Load())
	}
	advanceTime(2 * time.Minute)
	_, _ = counter.CountText(ctx, "chatgpt_api", "gpt-5", "expired ttl")
	if hits404.Load() != 2 {
		t.Fatalf("expected re-probe after >5m TTL, got %d hits", hits404.Load())
	}

	// 2. Stalled/offline oracle times out after 40ms without failing CountText and cools down for 15s.
	for i := 0; i < 4; i++ {
		est, err := counter.CountText(ctx, "local", "stalled-model", "bounded fallback")
		if err != nil || est.Source != SourceHeuristic {
			t.Fatalf("stalled iter %d: expected clean Tier 3 fallback without error, got est=%+v err=%v", i, est, err)
		}
	}
	if hitsStall.Load() != 1 {
		t.Fatalf("expected transient stall cooldown (15s) to suppress repeat probes, got %d hits", hitsStall.Load())
	}
	advanceTime(16 * time.Second)
	_, _ = counter.CountText(ctx, "local", "stalled-model", "after 16s cooldown")
	if hitsStall.Load() != 2 {
		t.Fatalf("expected transient stall cooldown to expire after >15s, got %d hits", hitsStall.Load())
	}
}
