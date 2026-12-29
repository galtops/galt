package cartridge

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
)

// SeedReport summarizes an idempotent Cartridge recipe seeding run.
type SeedReport struct {
	CartridgeName string
	CapabilityTag string
	TotalSeeds    int
	Upserted      int
	Embedded      int
}

// Seed idempotently imports a Cartridge's static SeedRecipes into the local
// SQLite hybrid cache.
//
// Architectural notes:
//   - Single-Batch Embedding: When a non-nil Embedder is supplied, all seed
//     documents (Title + "\n" + Intent + "\n" + SolutionPattern) are embedded in
//     one batched /v1/embeddings request to minimize HTTP round-trips.
//   - Safe Unverified Provenance: Seeds are inserted under OriginProvider
//     "system:cartridge_seed" with VerifyStatus "not_run". Under ADR-001, they
//     become immediately available for local hybrid FTS5 + vector retrieval
//     while keeping trainable=0 until deterministic verification passes, and
//     store.UpsertRecipe preserves any existing verified_pass=1 state on re-seed.
func Seed(ctx context.Context, cart *Cartridge, st *store.SQLite, emb providers.Embedder) (SeedReport, error) {
	if cart == nil {
		return SeedReport{}, errors.New("cartridge: nil cartridge")
	}
	if st == nil {
		return SeedReport{}, errors.New("cartridge: nil sqlite store")
	}

	report := SeedReport{
		CartridgeName: cart.Manifest.Metadata.Name,
		CapabilityTag: cart.Manifest.Metadata.CapabilityTag,
		TotalSeeds:    len(cart.SeedRecipes),
	}
	// Hard M1/M2 IP Hygiene Invariant: Encrypted / GaltOps-Commercial Cartridge seeds
	// live strictly in process memory and must NEVER be written into SQLite store.db.
	if len(cart.SeedRecipes) == 0 || cart.IsCommercial() {
		return report, nil
	}

	var vectors [][]float32
	if !isNilEmbedder(emb) {
		docTexts := make([]string, len(cart.SeedRecipes))
		for i, sr := range cart.SeedRecipes {
			docTexts[i] = formatSeedEmbeddingDocument(sr)
		}

		var err error
		vectors, err = emb.Embed(ctx, providers.EmbedRequest{
			Inputs:  docTexts,
			Purpose: providers.EmbedPurposeDocument,
		})
		if err != nil {
			return SeedReport{}, fmt.Errorf("embed seed recipes for cartridge %q: %w", cart.Manifest.Metadata.Name, err)
		}
		if len(vectors) != len(cart.SeedRecipes) {
			return SeedReport{}, fmt.Errorf(
				"embed seed recipes for cartridge %q: requested %d vectors, got %d",
				cart.Manifest.Metadata.Name, len(cart.SeedRecipes), len(vectors),
			)
		}
	}

	for i, sr := range cart.SeedRecipes {
		var vec []float32
		if len(vectors) > 0 {
			vec = vectors[i]
		}

		rec := store.Recipe{
			Title:           sr.Title,
			Intent:          sr.Intent,
			CapabilityTag:   sr.CapabilityTag,
			LangStack:       sr.LangStack,
			SolutionPattern: sr.SolutionPattern,
			OriginProvider:  provenance.SystemProviderSeed,
			VerifyStatus:    provenance.VerifyNotRun,
			SourceLicense:   sr.SourceLicense,
			Trainable:       sr.Trainable,
			Version:         1,
			Status:          store.RecipeStatusActive,
		}

		if _, err := st.UpsertRecipe(ctx, rec, vec); err != nil {
			return report, fmt.Errorf("upsert seed recipe %d (%q): %w", i, sr.Title, err)
		}
		report.Upserted++
		if len(vec) > 0 {
			report.Embedded++
		}
	}

	return report, nil
}

func formatSeedEmbeddingDocument(sr SeedRecipe) string {
	return sr.Title + "\n" + sr.Intent + "\n" + sr.SolutionPattern
}

// isNilEmbedder guards against Go's typed-nil interface trap (e.g. a nil
// *providers.OpenAICompatClient assigned to a providers.Embedder variable).
func isNilEmbedder(emb providers.Embedder) bool {
	if emb == nil {
		return true
	}
	rv := reflect.ValueOf(emb)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func:
		return rv.IsNil()
	default:
		return false
	}
}
