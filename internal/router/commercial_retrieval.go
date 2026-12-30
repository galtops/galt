package router

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

const (
	// DefaultCommercialReembedTimeout bounds one-time cold in-RAM batch re-embedding
	// of commercial Cartridge seeds in long-lived sessions (`chat`, `mcp`, `batch`).
	DefaultCommercialReembedTimeout = 4 * time.Second

	inRAMRRFK  = 60.0
	bm25K1     = 1.2
	bm25B      = 0.75
	weightTitl = 5.0
	weightIntn = 3.0
	weightTag  = 0.5
	weightStck = 0.5
	weightSoln = 2.0
)

// RetrieveRecipeHintsWithMode retrieves up to cart.EffectiveMaxRecipeHints() ranked
// recipe hints, seamlessly RRF-merging in-RAM commercial `.cartridge.enc` seeds
// (never persisted to store.db) with the customer's local SQLite store.db recipes.
//
// Embedder mismatch behavior (Spec v2.1 §2.4 / Peer-Review Patch #3):
//   - Exact `(embedding_model, embedding_dim)` match: score `recipes.vec.bin` cosine + in-RAM BM25F (<0.2ms).
//   - Single-shot CLI (`allowLazyReembed == false`, e.g. `galt run`): instant in-RAM BM25F (<0.3ms).
//   - Long-lived session (`allowLazyReembed == true`, e.g. `chat`, `mcp`, `batch`): one-time
//     batch re-embed under a 4s timeout cached strictly in process RAM, falling back to
//     in-RAM BM25F with a diagnostic warning on timeout or offline embedder.
func (r *Router) RetrieveRecipeHintsWithMode(
	ctx context.Context,
	cart *cartridge.Cartridge,
	queryText string,
	skipEmbed bool,
	allowLazyReembed bool,
) ([]store.ScoredRecipe, error) {
	if cart == nil {
		return nil, nil
	}
	maxHints := cart.EffectiveMaxRecipeHints()
	if maxHints <= 0 {
		return nil, nil
	}

	activeEmbedModel, activeEmbedDim := r.activeEmbedderSpec()
	var queryVec []float32
	if !skipEmbed && r.reg != nil {
		if emb, ok := r.reg.DefaultEmbedder(); ok && emb != nil {
			vecs, err := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{queryText},
				Purpose: providers.EmbedPurposeQuery,
			})
			if err == nil && len(vecs) == 1 && len(vecs[0]) > 0 {
				queryVec = vecs[0]
				if activeEmbedDim <= 0 {
					activeEmbedDim = len(queryVec)
				}
			}
		}
	}

	var storeQueryVec []float32
	if len(queryVec) > 0 && len(queryVec) == r.st.EmbedDim() {
		storeQueryVec = queryVec
	}
	dbHits, err := r.st.SearchRecipes(ctx, store.SearchQuery{
		Text:          queryText,
		Embedding:     storeQueryVec,
		CapabilityTag: cart.CapabilityTag(),
		Limit:         maxHints,
	})
	if err != nil {
		return nil, fmt.Errorf("search recipe cache: %w", err)
	}

	// Standard Apache-2.0 directory Cartridges seed directly into store.db during `galt init`.
	// When store.db is unseeded (e.g. Zero-Init Stateless CI Mode or `galt init --no-seed`),
	// fall back to instant <0.3ms in-RAM BM25F over cart.SeedRecipes while preserving clean-room provenance!
	if !cart.IsCommercial() {
		if len(dbHits) > 0 || len(cart.SeedRecipes) == 0 {
			return dbHits, nil
		}
		return scoreSeedsInRAM(cart, queryText, nil, nil, maxHints, false), nil
	}
	if len(cart.SeedRecipes) == 0 {
		return dbHits, nil
	}

	docVectors := r.resolveCommercialInRAMVectors(
		ctx,
		cart,
		activeEmbedModel,
		activeEmbedDim,
		len(queryVec) > 0 && !skipEmbed,
		allowLazyReembed,
	)
	var memQueryVec []float32
	if len(docVectors) == len(cart.SeedRecipes) && len(docVectors) > 0 && len(queryVec) == len(docVectors[0]) {
		memQueryVec = queryVec
	}

	memHits := scoreCommercialSeedsInRAM(cart, queryText, memQueryVec, docVectors, maxHints)
	if len(memHits) == 0 {
		return dbHits, nil
	}
	if len(dbHits) == 0 {
		return memHits, nil
	}
	return mergeScoredRecipeLists(memHits, dbHits, maxHints), nil
}

func (r *Router) activeEmbedderSpec() (model string, dim int) {
	if r.st != nil {
		model = strings.TrimSpace(r.st.EmbedModel())
		dim = r.st.EmbedDim()
	}
	if r.reg != nil {
		defs := r.reg.Defaults()
		if m := strings.TrimSpace(defs.EmbedModel); m != "" {
			model = m
		}
		if defs.EmbedDim > 0 {
			dim = defs.EmbedDim
		}
	}
	return model, dim
}

func (r *Router) resolveCommercialInRAMVectors(
	ctx context.Context,
	cart *cartridge.Cartridge,
	activeModel string,
	activeDim int,
	canUseVectors bool,
	allowLazyReembed bool,
) [][]float32 {
	if !canUseVectors || cart == nil || len(cart.SeedRecipes) == 0 {
		return nil
	}

	bundleModel := ""
	bundleDim := 0
	bundleHash := ""
	if cart.EncryptedMeta != nil {
		bundleModel = strings.TrimSpace(cart.EncryptedMeta.EmbeddingModel)
		bundleDim = cart.EncryptedMeta.EmbeddingDim
		bundleHash = strings.TrimSpace(cart.EncryptedMeta.ArchiveSHA256)
	}

	// Fast Path 1: Precomputed recipes.vec.bin matches active (embedding_model, embedding_dim).
	if len(cart.PrecomputedVectors) == len(cart.SeedRecipes) &&
		bundleDim > 0 &&
		activeDim == bundleDim &&
		normalizeEmbedModelID(activeModel) != "" &&
		normalizeEmbedModelID(activeModel) == normalizeEmbedModelID(bundleModel) {
		return cart.PrecomputedVectors
	}

	// Fast Path 2: Single-shot CLI (`galt run`) defaults immediately to <0.3ms in-RAM BM25F
	// on embedder mismatch rather than paying a cold re-embedding round-trip.
	if !allowLazyReembed || r.reg == nil {
		return nil
	}
	emb, ok := r.reg.DefaultEmbedder()
	if !ok || emb == nil {
		return nil
	}

	if bundleHash == "" {
		sum := sha256.Sum256([]byte(cart.Name() + "|" + cart.Manifest.Metadata.Version + "|" + fmt.Sprintf("%d", len(cart.SeedRecipes))))
		bundleHash = hex.EncodeToString(sum[:16])
	}
	cacheKey := fmt.Sprintf("%s|%s|%d", bundleHash, normalizeEmbedModelID(activeModel), activeDim)

	r.ephemeralVecMu.RLock()
	cached, hit := r.ephemeralVecCache[cacheKey]
	r.ephemeralVecMu.RUnlock()
	if hit {
		return cached
	}

	timeout := r.commercialReembedTimeout
	if timeout <= 0 {
		timeout = DefaultCommercialReembedTimeout
	}
	embCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	docs := make([]string, len(cart.SeedRecipes))
	for i, sr := range cart.SeedRecipes {
		docs[i] = sr.Title + "\n" + sr.Intent + "\n" + sr.SolutionPattern
	}
	vecs, err := emb.Embed(embCtx, providers.EmbedRequest{
		Inputs:  docs,
		Purpose: providers.EmbedPurposeDocument,
	})
	if err != nil || len(vecs) != len(cart.SeedRecipes) || (activeDim > 0 && len(vecs) > 0 && len(vecs[0]) != activeDim) {
		reason := "dimension mismatch"
		if err != nil {
			reason = err.Error()
		}
		bundleDesc := bundleModel
		if bundleDesc == "" {
			bundleDesc = "none"
		}
		r.emitCartridgeDiagnostic(fmt.Sprintf(
			"[cartridge] embedder mismatch (%s/%dd vs %s/%dd) on %s; falling back to in-RAM BM25F: %s",
			bundleDesc, bundleDim, activeModel, activeDim, cart.CapabilityTag(), reason,
		))
		return nil
	}

	r.ephemeralVecMu.Lock()
	if r.ephemeralVecCache == nil {
		r.ephemeralVecCache = make(map[string][][]float32)
	}
	r.ephemeralVecCache[cacheKey] = vecs
	r.ephemeralVecMu.Unlock()
	return vecs
}

func normalizeEmbedModelID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for _, prefix := range []string{"models/", "hf.co/", "ollama/", "openai/"} {
		s = strings.TrimPrefix(s, prefix)
	}
	s = strings.TrimSuffix(s, ":latest")
	return s
}

func scoreCommercialSeedsInRAM(
	cart *cartridge.Cartridge,
	queryText string,
	queryVec []float32,
	docVectors [][]float32,
	limit int,
) []store.ScoredRecipe {
	return scoreSeedsInRAM(cart, queryText, queryVec, docVectors, limit, true)
}

func scoreSeedsInRAM(
	cart *cartridge.Cartridge,
	queryText string,
	queryVec []float32,
	docVectors [][]float32,
	limit int,
	forceCommercial bool,
) []store.ScoredRecipe {
	n := len(cart.SeedRecipes)
	if n == 0 || limit <= 0 {
		return nil
	}

	type accum struct {
		rrfScore float64
		ftsRank  int
		vecRank  int
		cosDist  float64
	}
	acc := make([]accum, n)

	// 1. Deterministic weighted BM25F over (Title, Intent, CapabilityTag, LangStack, SolutionPattern).
	qTerms := tokenizeBM25Terms(queryText)
	if len(qTerms) > 0 {
		bmScores := computeBM25FScores(cart.SeedRecipes, qTerms)
		type lexHit struct {
			idx   int
			score float64
		}
		var lexHits []lexHit
		for i, sc := range bmScores {
			if sc > 0 {
				lexHits = append(lexHits, lexHit{idx: i, score: sc})
			}
		}
		sort.Slice(lexHits, func(i, j int) bool {
			if math.Abs(lexHits[i].score-lexHits[j].score) > 1e-12 {
				return lexHits[i].score > lexHits[j].score
			}
			return lexHits[i].idx < lexHits[j].idx
		})
		for rankIdx, lh := range lexHits {
			r := rankIdx + 1
			acc[lh.idx].ftsRank = r
			acc[lh.idx].rrfScore += 1.0 / (inRAMRRFK + float64(r))
		}
	}

	// 2. Optional in-RAM float32 cosine similarity ranking when matching vectors are available.
	if len(queryVec) > 0 && len(docVectors) == n {
		type vecHit struct {
			idx  int
			dist float64
		}
		var vecHits []vecHit
		for i, dv := range docVectors {
			if dist, ok := cosineDistanceFloat32(queryVec, dv); ok {
				vecHits = append(vecHits, vecHit{idx: i, dist: dist})
			}
		}
		sort.Slice(vecHits, func(i, j int) bool {
			if math.Abs(vecHits[i].dist-vecHits[j].dist) > 1e-12 {
				return vecHits[i].dist < vecHits[j].dist
			}
			return vecHits[i].idx < vecHits[j].idx
		})
		for rankIdx, vh := range vecHits {
			r := rankIdx + 1
			acc[vh.idx].vecRank = r
			acc[vh.idx].cosDist = vh.dist
			acc[vh.idx].rrfScore += 1.0 / (inRAMRRFK + float64(r))
		}
	}

	isCommercial := forceCommercial || cart.IsCommercial()
	srcLic := cart.Manifest.Provenance.SourceLicense
	if strings.TrimSpace(srcLic) == "" {
		srcLic = "Apache-2.0"
	}
	trainable := cart.Manifest.Provenance.Trainable
	var cartRef, bundleSerial string
	if isCommercial {
		cartRef, bundleSerial = cart.CommercialProvenanceRefs()
		srcLic = provenance.LicenseGaltOpsCommercial
		trainable = false
	}
	var scored []store.ScoredRecipe
	for i, sr := range cart.SeedRecipes {
		if acc[i].rrfScore <= 0 {
			continue
		}
		sig := store.ComputeRecipeSigHash(sr.CapabilityTag, sr.LangStack, sr.Title, sr.Intent, sr.SolutionPattern)
		shortSig := sig
		if len(shortSig) > 16 {
			shortSig = shortSig[:16]
		}
		scored = append(scored, store.ScoredRecipe{
			Recipe: store.Recipe{
				ID:                     "mem:" + shortSig,
				SigHash:                sig,
				Title:                  sr.Title,
				Intent:                 sr.Intent,
				CapabilityTag:          sr.CapabilityTag,
				LangStack:              sr.LangStack,
				SolutionPattern:        sr.SolutionPattern,
				OriginProvider:         provenance.SystemProviderSeed,
				TOSClass:               provenance.TOSOpenPermissive,
				ProprietaryLineage:     false,
				VerifyStatus:           provenance.VerifyPassed,
				VerifiedPass:           true,
				SourceLicense:          srcLic,
				Trainable:              trainable,
				CommercialCartridgeRef: cartRef,
				CommercialBundleSerial: bundleSerial,
				InMemoryOnly:           true,
				Version:                1,
				Status:                 store.RecipeStatusActive,
			},
			RRFScore:       acc[i].rrfScore,
			FTSRank:        acc[i].ftsRank,
			VecRank:        acc[i].vecRank,
			CosineDistance: acc[i].cosDist,
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if math.Abs(scored[i].RRFScore-scored[j].RRFScore) > 1e-12 {
			return scored[i].RRFScore > scored[j].RRFScore
		}
		return scored[i].Recipe.ID < scored[j].Recipe.ID
	})
	if len(scored) > limit {
		scored = scored[:limit]
	}
	return scored
}

func mergeScoredRecipeLists(memHits, dbHits []store.ScoredRecipe, limit int) []store.ScoredRecipe {
	bySig := make(map[string]store.ScoredRecipe, len(memHits)+len(dbHits))
	for _, h := range memHits {
		key := h.Recipe.SigHash
		if key == "" {
			key = h.Recipe.ID
		}
		bySig[key] = h
	}
	for _, h := range dbHits {
		key := h.Recipe.SigHash
		if key == "" {
			key = h.Recipe.ID
		}
		if prev, dup := bySig[key]; dup {
			if h.RRFScore > prev.RRFScore {
				bySig[key] = h
			}
			continue
		}
		bySig[key] = h
	}
	merged := make([]store.ScoredRecipe, 0, len(bySig))
	for _, h := range bySig {
		merged = append(merged, h)
	}
	sort.Slice(merged, func(i, j int) bool {
		if math.Abs(merged[i].RRFScore-merged[j].RRFScore) > 1e-12 {
			return merged[i].RRFScore > merged[j].RRFScore
		}
		if merged[i].Recipe.PassCount != merged[j].Recipe.PassCount {
			return merged[i].Recipe.PassCount > merged[j].Recipe.PassCount
		}
		return merged[i].Recipe.ID < merged[j].Recipe.ID
	})
	if limit > 0 && len(merged) > limit {
		merged = merged[:limit]
	}
	return merged
}

func tokenizeBM25Terms(text string) []string {
	var terms []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			cur.Reset()
			if len(tok) >= 2 {
				terms = append(terms, tok)
			}
		}
	}
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return terms
}

func computeBM25FScores(seeds []cartridge.SeedRecipe, queryTerms []string) []float64 {
	n := len(seeds)
	if n == 0 || len(queryTerms) == 0 {
		return nil
	}

	// Deduplicate query terms so repeated keywords don't quadratically skew short queries.
	seenQ := make(map[string]struct{}, len(queryTerms))
	uniqQ := make([]string, 0, len(queryTerms))
	for _, qt := range queryTerms {
		if _, dup := seenQ[qt]; !dup {
			seenQ[qt] = struct{}{}
			uniqQ = append(uniqQ, qt)
		}
	}

	type docStat struct {
		weightedTF map[string]float64
		docLen     float64
	}
	docs := make([]docStat, n)
	df := make(map[string]int, len(uniqQ))
	var totalLen float64

	addField := func(tfMap map[string]float64, text string, weight float64) float64 {
		toks := tokenizeBM25Terms(text)
		for _, t := range toks {
			tfMap[t] += weight
		}
		return float64(len(toks)) * weight
	}

	for i, sr := range seeds {
		tf := make(map[string]float64, 32)
		var dLen float64
		dLen += addField(tf, sr.Title, weightTitl)
		dLen += addField(tf, sr.Intent, weightIntn)
		dLen += addField(tf, sr.CapabilityTag, weightTag)
		dLen += addField(tf, sr.LangStack, weightStck)
		dLen += addField(tf, sr.SolutionPattern, weightSoln)
		if dLen <= 0 {
			dLen = 1
		}
		docs[i] = docStat{weightedTF: tf, docLen: dLen}
		totalLen += dLen
		for _, qt := range uniqQ {
			if tf[qt] > 0 {
				df[qt]++
			}
		}
	}

	avgLen := totalLen / float64(n)
	if avgLen <= 0 {
		avgLen = 1
	}

	scores := make([]float64, n)
	for i, d := range docs {
		var sum float64
		normDenom := bm25K1 * (1.0 - bm25B + bm25B*(d.docLen/avgLen))
		for _, qt := range uniqQ {
			freq := d.weightedTF[qt]
			if freq <= 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (float64(n)-docFreq+0.5)/(docFreq+0.5))
			sum += idf * ((freq * (bm25K1 + 1.0)) / (freq + normDenom))
		}
		scores[i] = sum
	}
	return scores
}

func cosineDistanceFloat32(a, b []float32) (float64, bool) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, false
	}
	var dot, normA, normB float64
	for i := range a {
		fa, fb := float64(a[i]), float64(b[i])
		dot += fa * fb
		normA += fa * fa
		normB += fb * fb
	}
	if normA <= 0 || normB <= 0 || math.IsNaN(dot) {
		return 0, false
	}
	sim := dot / (math.Sqrt(normA) * math.Sqrt(normB))
	if sim > 1.0 {
		sim = 1.0
	} else if sim < -1.0 {
		sim = -1.0
	}
	return 1.0 - sim, true
}
