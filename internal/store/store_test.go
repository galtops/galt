package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func openTestStore(t *testing.T, dim int) (*store.SQLite, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "galt_test.db")
	st, err := store.Open(context.Background(), store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   dim,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dbPath
}

func seedStandardProviders(t *testing.T, st *store.SQLite) time.Time {
	t.Helper()
	ctx := context.Background()
	claudeExpiry := time.Date(2027, 1, 2, 23, 59, 59, 0, time.UTC)

	providers := []store.ProviderRecord{
		{
			ID:            "insightforge_local",
			Kind:          provenance.KindLocal,
			TOSClass:      provenance.TOSOpenPermissive,
			Enabled:       true,
			ColdStartToks: 0,
		},
		{
			ID:            "google_agy",
			Kind:          provenance.KindSubscriptionCLI,
			TOSClass:      provenance.TOSProprietary,
			Enabled:       true,
			ColdStartToks: 1200,
		},
		{
			ID:            "cursor_agent",
			Kind:          provenance.KindSubscriptionCLI,
			TOSClass:      provenance.TOSProprietary,
			Enabled:       true,
			ColdStartToks: 1500,
		},
		{
			ID:            "claude_cli",
			Kind:          provenance.KindSubscriptionCLI,
			TOSClass:      provenance.TOSProprietary,
			Enabled:       true,
			ExpiresAt:     &claudeExpiry,
			ColdStartToks: 1800,
		},
		{
			ID:            "openrouter",
			Kind:          provenance.KindMeteredAPI,
			TOSClass:      provenance.TOSProprietary,
			Enabled:       false,
			MonthlyCapUSD: 0.0,
			ColdStartToks: 0,
		},
	}
	for _, p := range providers {
		if err := st.UpsertProvider(ctx, p); err != nil {
			t.Fatalf("UpsertProvider(%s): %v", p.ID, err)
		}
	}
	return claudeExpiry
}

func TestOpenWALVecVersionAndMetaMismatch(t *testing.T) {
	ctx := context.Background()

	// Reject in-memory paths because split reader/writer pools require a shared WAL file.
	if _, err := store.Open(ctx, store.Config{Path: ":memory:", EmbedModel: "m", EmbedDim: 4}); err == nil {
		t.Fatal("expected error for :memory: path, got nil")
	}

	st, dbPath := openTestStore(t, 1024)

	mode, err := st.JournalMode(ctx)
	if err != nil {
		t.Fatalf("JournalMode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("JournalMode = %q, want \"wal\"", mode)
	}

	vecVer, err := st.VecVersion(ctx)
	if err != nil {
		t.Fatalf("VecVersion: %v", err)
	}
	if !strings.HasPrefix(vecVer, "v0.") {
		t.Fatalf("unexpected VecVersion %q", vecVer)
	}

	meta, err := st.Meta(ctx)
	if err != nil {
		t.Fatalf("Meta: %v", err)
	}
	if meta.EmbedModel != "qwen3-embedding:0.6b" || meta.EmbedDim != 1024 || meta.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("unexpected Meta: %+v", meta)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-opening with mismatched dimension must fail fast.
	if _, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   768,
	}); !errors.Is(err, store.ErrEmbedMismatch) {
		t.Fatalf("expected ErrEmbedMismatch on dim conflict, got %v", err)
	}

	// Re-opening with mismatched embedding model must fail fast even if dimensions match.
	if _, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "other-embed-1024",
		EmbedDim:   1024,
	}); !errors.Is(err, store.ErrEmbedMismatch) {
		t.Fatalf("expected ErrEmbedMismatch on model conflict, got %v", err)
	}
}

func TestEligibleProvidersExpiryCapAndMonthRollover(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, 4)
	claudeExpiry := seedStandardProviders(t, st)

	idsOf := func(list []store.ProviderRecord) []string {
		out := make([]string, 0, len(list))
		for _, p := range list {
			out = append(out, p.ID)
		}
		return out
	}

	// 1 second before Claude expires: local + 3 subscription CLIs eligible (OpenRouter disabled).
	before := claudeExpiry.Add(-1 * time.Second)
	elig, err := st.EligibleProviders(ctx, before)
	if err != nil {
		t.Fatalf("EligibleProviders(before): %v", err)
	}
	wantBefore := "insightforge_local,google_agy,cursor_agent,claude_cli"
	if got := strings.Join(idsOf(elig), ","); got != wantBefore {
		t.Fatalf("before expiry eligible = %q, want %q", got, wantBefore)
	}

	// Exact expiration instant (expires_at <= now must be filtered out).
	atCutoff, err := st.EligibleProviders(ctx, claudeExpiry)
	if err != nil {
		t.Fatalf("EligibleProviders(atCutoff): %v", err)
	}
	wantAfter := "insightforge_local,google_agy,cursor_agent"
	if got := strings.Join(idsOf(atCutoff), ","); got != wantAfter {
		t.Fatalf("at cutoff eligible = %q, want %q", got, wantAfter)
	}

	// Enable OpenRouter with $0.00 cap -> still blocked because spend (0) is not < cap (0).
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "openrouter",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 0.0,
	}); err != nil {
		t.Fatalf("enable openrouter $0 cap: %v", err)
	}
	withZeroCap, err := st.EligibleProviders(ctx, claudeExpiry)
	if err != nil {
		t.Fatalf("EligibleProviders(zeroCap): %v", err)
	}
	if got := strings.Join(idsOf(withZeroCap), ","); got != wantAfter {
		t.Fatalf("$0 cap openrouter should be blocked; got %q", got)
	}

	// Raise OpenRouter cap to $10.00 -> now eligible in December 2026.
	decTime := time.Date(2026, 12, 23, 19, 0, 0, 0, time.UTC)
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "openrouter",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 10.0,
	}); err != nil {
		t.Fatalf("enable openrouter $10 cap: %v", err)
	}
	eligDec, err := st.EligibleProviders(ctx, decTime)
	if err != nil {
		t.Fatalf("EligibleProviders(dec $10): %v", err)
	}
	if got := strings.Join(idsOf(eligDec), ","); !strings.Contains(got, "openrouter") {
		t.Fatalf("expected openrouter eligible under $10 cap, got %q", got)
	}

	// Record $10.00 of metered execution spend in December 2026 -> hits cap and blocks!
	_, err = st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:   "galt",
		TaskTier:      "architect",
		CapabilityTag: "lang:go",
		ProviderID:    "openrouter",
		ModelName:     "anthropic/claude-sonnet-4",
		PromptTokens:  5000,
		OutputTokens:  1500,
		EstCostUSD:    10.00,
		CreatedAt:     decTime,
	})
	if err != nil {
		t.Fatalf("RecordExecution(openrouter $10): %v", err)
	}

	// Re-upserting config (simulating providers.yaml reload) MUST NOT erase December spend.
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "openrouter",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 10.0,
	}); err != nil {
		t.Fatalf("reload openrouter config: %v", err)
	}

	cappedDec, err := st.EligibleProviders(ctx, decTime.Add(time.Hour))
	if err != nil {
		t.Fatalf("EligibleProviders(cappedDec): %v", err)
	}
	if got := strings.Join(idsOf(cappedDec), ","); strings.Contains(got, "openrouter") {
		t.Fatalf("expected openrouter blocked after hitting $10 cap, got %q", got)
	}

	// Roll over to January 2027 -> OpenRouter spend resets automatically for new UTC month,
	// while Claude expires after 2027-01-02T23:59:59Z!
	janTime := time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)
	eligJan, err := st.EligibleProviders(ctx, janTime)
	if err != nil {
		t.Fatalf("EligibleProviders(janTime): %v", err)
	}
	wantJan := "insightforge_local,google_agy,cursor_agent,openrouter"
	if got := strings.Join(idsOf(eligJan), ","); got != wantJan {
		t.Fatalf("january rollover eligible = %q, want %q", got, wantJan)
	}
}

func TestCleanRoomProvenanceAndAntiLaundering(t *testing.T) {
	ctx := context.Background()
	st, dbPath := openTestStore(t, 4)
	seedStandardProviders(t, st)

	// 1. Direct proprietary execution ignoring caller's Apache-2.0 + Trainable=true override.
	propExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:   "galt",
		TaskTier:      "architect",
		CapabilityTag: "lang:go",
		ProviderID:    "claude_cli",
		ModelName:     "claude-opus",
		VerifyStatus:  provenance.VerifyPassed,
		SourceLicense: provenance.LicenseApache2,
		Trainable:     true,
	})
	if err != nil {
		t.Fatalf("RecordExecution(claude_cli): %v", err)
	}
	if propExec.Trainable || !propExec.ProprietaryLineage || propExec.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("proprietary execution leaked clean-room guard: %+v", propExec)
	}

	// 2. Proprietary recipe cached locally for private reuse MUST force Trainable=false.
	propRecID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Proprietary retry snippet",
		Intent:          "Private local cache pattern from Cursor agent",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "retryWithJitter(ctx)",
		OriginProvider:  "cursor_agent",
		OriginModel:     "cursor-default",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseMIT,
		Trainable:       true,
	}, []float32{1, 0, 0, 0})
	if err != nil {
		t.Fatalf("UpsertRecipe(proprietary): %v", err)
	}
	propRec, err := st.GetRecipe(ctx, propRecID)
	if err != nil {
		t.Fatalf("GetRecipe(propRecID): %v", err)
	}
	if propRec.Trainable || !propRec.ProprietaryLineage || propRec.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("proprietary recipe leaked clean-room guard: %+v", propRec)
	}

	// 3. Clean Apache-2.0 recipe seed starts non-trainable when VerifyNotRun, becomes trainable when VerifyPassed.
	cleanRecID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Wrap errors with context",
		Intent:          "Preserve error chains for errors.Is",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `fmt.Errorf("op: %w", err)`,
		OriginProvider:  provenance.SystemProviderSeed,
		VerifyStatus:    provenance.VerifyNotRun,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, []float32{0, 1, 0, 0})
	if err != nil {
		t.Fatalf("UpsertRecipe(clean unverified): %v", err)
	}
	cleanRec, _ := st.GetRecipe(ctx, cleanRecID)
	if cleanRec.Trainable {
		t.Fatalf("unverified seed recipe must not be trainable before verification: %+v", cleanRec)
	}

	// Re-upserting the same clean seed recipe after deterministic verification passes promotes Trainable=true.
	cleanRec.VerifyStatus = provenance.VerifyPassed
	cleanRec.Trainable = true
	if _, err := st.UpsertRecipe(ctx, cleanRec, []float32{0, 1, 0, 0}); err != nil {
		t.Fatalf("UpsertRecipe(clean verified): %v", err)
	}
	cleanRec, _ = st.GetRecipe(ctx, cleanRecID)
	if !cleanRec.Trainable || !cleanRec.VerifiedPass || cleanRec.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("verified Apache-2.0 seed recipe should become trainable: %+v", cleanRec)
	}

	// 4. Anti-laundering: Local Apache-2.0 model (qwen3.8:27b) injected with [cleanRecID, propRecID]
	// MUST inherit ProprietaryLineage=true and Trainable=false!
	launderAttempt, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:   "galt",
		TaskTier:      "local",
		CapabilityTag: "lang:go",
		ProviderID:    "insightforge_local",
		ModelName:     "qwen3.8:27b",
		RecipeIDs:     []string{cleanRecID, propRecID},
		VerifyStatus:  provenance.VerifyPassed,
		SourceLicense: provenance.LicenseApache2,
		Trainable:     true,
	})
	if err != nil {
		t.Fatalf("RecordExecution(launderAttempt): %v", err)
	}
	if launderAttempt.Trainable || !launderAttempt.ProprietaryLineage || launderAttempt.SourceLicense != provenance.LicenseProprietaryNoTrain {
		t.Fatalf("laundering proprietary recipe through local model was not blocked: %+v", launderAttempt)
	}

	// 5. Anti-laundering via ParentExecutionID (escalated/chained run from proprietary parent).
	childAttempt, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ParentExecutionID: propExec.ID,
		ProjectName:       "galt",
		TaskTier:          "local",
		CapabilityTag:     "lang:go",
		ProviderID:        "insightforge_local",
		ModelName:         "qwen3.6:35b",
		VerifyStatus:      provenance.VerifyPassed,
		Trainable:         true,
	})
	if err != nil {
		t.Fatalf("RecordExecution(childAttempt): %v", err)
	}
	if childAttempt.Trainable || !childAttempt.ProprietaryLineage {
		t.Fatalf("child of proprietary parent execution must be tainted: %+v", childAttempt)
	}

	// 6. Clean local Apache-2.0 model + clean recipe + VerifyPassed -> Trainable=true!
	cleanExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:   "galt",
		TaskTier:      "local",
		CapabilityTag: "lang:go",
		ProviderID:    "insightforge_local",
		ModelName:     "qwen3.6:35b",
		RecipeIDs:     []string{cleanRecID},
		PromptTokens:  400,
		OutputTokens:  120,
		CachedTokens:  250,
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true,
		PromptText:    "Write a context-bounded helper",
		OutputText:    "func run(ctx context.Context) error { return nil }",
	})
	if err != nil {
		t.Fatalf("RecordExecution(cleanExec): %v", err)
	}
	if !cleanExec.Trainable || cleanExec.ProprietaryLineage || cleanExec.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("expected clean verified Apache-2.0 run to be trainable, got %+v", cleanExec)
	}

	// 7. Defense-in-depth raw SQLite trigger & CHECK verification: attempt to bypass Go
	// and flip proprietary row to trainable=1 or clear proprietary_lineage directly in SQL.
	rawDB, err := sql.Open("sqlite3", "file:"+dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatalf("open rawDB: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.Exec(`
		UPDATE executions
		SET proprietary_lineage = 0, trainable = 1, source_license = 'Apache-2.0'
		WHERE id = ?
	`, propExec.ID); err == nil {
		t.Fatal("expected SQLite trigger/CHECK to reject clearing proprietary_lineage on execution")
	}

	if _, err := rawDB.Exec(`
		UPDATE recipes
		SET proprietary_lineage = 0, trainable = 1, source_license = 'MIT'
		WHERE id = ?
	`, propRecID); err == nil {
		t.Fatal("expected SQLite trigger/CHECK to reject clearing proprietary_lineage on recipe")
	}
}

func TestHybridRRFSearchFTSSanitizationAndVacuumSafety(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, 4)
	seedStandardProviders(t, st)

	// Vector validation edge cases: wrong dim, NaN, Inf, zero vector.
	baseRec := store.Recipe{
		Title:           "Bad vector test",
		Intent:          "Check vector guards",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "noop()",
	}
	for name, badVec := range map[string][]float32{
		"wrong_dim": {1, 0, 0},
		"nan":       {float32(math.NaN()), 1, 0, 0},
		"inf":       {float32(math.Inf(1)), 1, 0, 0},
		"all_zero":  {0, 0, 0, 0},
	} {
		if _, err := st.UpsertRecipe(ctx, baseRec, badVec); !errors.Is(err, store.ErrInvalidVector) {
			t.Fatalf("case %s: expected ErrInvalidVector, got %v", name, err)
		}
	}

	// Seed 3 active lang:go recipes and 1 lang:python recipe to verify prefiltered KNN + RRF.
	// Recipe A: strong keyword match ("error wrapping fmt Errorf") + 2nd vector match
	idA, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Context error wrapping pattern",
		Intent:          "Wrap returned errors with fmt.Errorf",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `if failure != nil { return fmt.Errorf("fetch: %w", failure) }`,
	}, []float32{0.80, 0.60, 0, 0})
	if err != nil {
		t.Fatalf("seed A: %v", err)
	}

	// Recipe B: ZERO keyword overlap with query (pure semantic vector hit: VecRank=1, FTSRank=0)
	idB, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Failure chain propagation",
		Intent:          "Preserve sentinel causes across boundaries",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `checkSentinel(cause, deadlineLimit)`,
	}, []float32{0.99, 0.10, 0, 0})
	if err != nil {
		t.Fatalf("seed B: %v", err)
	}

	// Recipe C: partial keyword match ("wrapping") + 3rd vector match
	idC, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "HTTP middleware wrapping",
		Intent:          "Decorate request handlers cleanly",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `func decorate(next Handler) Handler`,
	}, []float32{0.10, 0.99, 0, 0})
	if err != nil {
		t.Fatalf("seed C: %v", err)
	}

	// Recipe Py: exact vector match for query, DIFFERENT capability_tag ("lang:python")
	// to prove vec0 pre-filtering excludes non-matching tags cleanly!
	idPy, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Python exception chaining",
		Intent:          "raise RuntimeError from exc",
		CapabilityTag:   "lang:python",
		LangStack:       "python",
		SolutionPattern: `raise CustomError("wrap") from err`,
	}, []float32{1.0, 0.0, 0, 0})
	if err != nil {
		t.Fatalf("seed Py: %v", err)
	}

	// Delete and recreate a dummy recipe, then run VACUUM to ensure rowid_seq stays immutable!
	tmpID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Temporary recipe",
		Intent:          "Will be deleted before VACUUM",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "temp()",
	}, []float32{0, 0, 1, 0})
	if err != nil {
		t.Fatalf("seed temp: %v", err)
	}
	if err := st.DeleteRecipe(ctx, tmpID); err != nil {
		t.Fatalf("DeleteRecipe(tmpID): %v", err)
	}
	if err := st.Vacuum(ctx); err != nil {
		t.Fatalf("Vacuum: %v", err)
	}

	// Hostile FTS5 punctuation / operator string that would crash raw FTS5 MATCH without sanitization.
	hostileQuery := `pkg:err "error*" wrapping^2 --dry-run (unclosed AND OR NOT NEAR fmt.Errorf("...: %w")`
	hits, err := st.SearchRecipes(ctx, store.SearchQuery{
		Text:          hostileQuery,
		Embedding:     []float32{1.0, 0.05, 0, 0},
		CapabilityTag: "lang:go",
		Limit:         5,
	})
	if err != nil {
		t.Fatalf("SearchRecipes with hostile FTS5 punctuation failed: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("expected 3 lang:go hits (excluding lang:python %s), got %d", idPy, len(hits))
	}

	// Expected rankings:
	// - Recipe A: FTS rank 1 (1/61) + Vec rank 2 (1/62) = 0.03252247...
	// - Recipe C: FTS rank 2 (1/62) + Vec rank 3 (1/63) = 0.03200204...
	// - Recipe B: FTS rank 0        + Vec rank 1 (1/61) = 0.01639344...
	if hits[0].Recipe.ID != idA {
		t.Fatalf("expected top RRF hit %s (A), got %s (%+v)", idA, hits[0].Recipe.ID, hits)
	}
	wantScoreA := (1.0 / 61.0) + (1.0 / 62.0)
	if math.Abs(hits[0].RRFScore-wantScoreA) > 1e-9 {
		t.Fatalf("hit[0] RRFScore = %.9f, want %.9f", hits[0].RRFScore, wantScoreA)
	}
	if hits[1].Recipe.ID != idC || hits[2].Recipe.ID != idB || hits[2].FTSRank != 0 || hits[2].VecRank != 1 {
		t.Fatalf("unexpected RRF ranking order: [0]=%s [1]=%s [2]=%s (fts=%d vec=%d)",
			hits[0].Recipe.ID, hits[1].Recipe.ID, hits[2].Recipe.ID, hits[2].FTSRank, hits[2].VecRank)
	}
}

func TestAutoFlaggingReviewQueueAndVerifyNotRun(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, 4)
	seedStandardProviders(t, st)

	recID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Brittle regex parser",
		Intent:          "Parse CLI log lines",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `regexp.MustCompile(...)`,
	}, []float32{0, 0, 0, 1})
	if err != nil {
		t.Fatalf("UpsertRecipe: %v", err)
	}

	runWithStatus := func(vs provenance.VerifyStatus) {
		t.Helper()
		_, err := st.RecordExecution(ctx, store.ExecutionRecord{
			ProjectName:   "galt",
			TaskTier:      "local",
			CapabilityTag: "lang:go",
			ProviderID:    "insightforge_local",
			ModelName:     "qwen3.5:9b",
			RecipeID:      recID,
			PromptTokens:  200,
			OutputTokens:  100,
			VerifyStatus:  vs,
		})
		if err != nil {
			t.Fatalf("RecordExecution(%s): %v", vs, err)
		}
	}

	// 3 unverified / dry-run executions MUST NOT increment fail_count or enqueue review_queue!
	for range 3 {
		runWithStatus(provenance.VerifyNotRun)
	}
	rec, _ := st.GetRecipe(ctx, recID)
	if rec.UseCount != 3 || rec.FailCount != 0 || rec.PassCount != 0 || rec.Status != store.RecipeStatusActive {
		t.Fatalf("VerifyNotRun corrupted counters: %+v", rec)
	}

	// 1 pass + 1 fail -> fail_count == 1 (< 2), must remain active.
	runWithStatus(provenance.VerifyPassed)
	runWithStatus(provenance.VerifyFailed)
	rec, _ = st.GetRecipe(ctx, recID)
	if rec.Status != store.RecipeStatusActive {
		t.Fatalf("should not flag after 1 failure: %+v", rec)
	}

	// 2nd failure -> 1 pass, 2 fails (pass rate 33.3% < 80%, fail_count 2 >= 2) -> AUTO-FLAGGED!
	runWithStatus(provenance.VerifyFailed)
	rec, _ = st.GetRecipe(ctx, recID)
	if rec.Status != store.RecipeStatusFlagged {
		t.Fatalf("expected status=flagged, got %q", rec.Status)
	}

	// 3rd failure updates existing open review_queue ticket rather than duplicating it.
	runWithStatus(provenance.VerifyFailed)
	queue, err := st.ListReviewQueue(ctx, store.ReviewPending)
	if err != nil {
		t.Fatalf("ListReviewQueue: %v", err)
	}
	if len(queue) != 1 || queue[0].RecipeID != recID {
		t.Fatalf("expected exactly 1 deduplicated pending review item, got %+v", queue)
	}

	// Re-seeding a flagged recipe with default active status (e.g. cartridge reload)
	// MUST NOT silently clear status='flagged' while its review_queue item is open.
	if _, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Brittle regex parser",
		Intent:          "Parse CLI log lines",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: `regexp.MustCompile(...)`,
		Status:          store.RecipeStatusActive,
	}, []float32{0, 0, 0, 1}); err != nil {
		t.Fatalf("re-seed flagged recipe: %v", err)
	}
	recAfterReseed, _ := st.GetRecipe(ctx, recID)
	if recAfterReseed.Status != store.RecipeStatusFlagged {
		t.Fatalf("expected re-seed not to overwrite flagged status, got %q", recAfterReseed.Status)
	}

	// Default SearchRecipes excludes flagged recipes unless IncludeFlagged=true.
	activeHits, err := st.SearchRecipes(ctx, store.SearchQuery{Text: "Brittle regex", Limit: 5})
	if err != nil {
		t.Fatalf("SearchRecipes(active): %v", err)
	}
	if len(activeHits) != 0 {
		t.Fatalf("expected flagged recipe hidden from default search, got %d hits", len(activeHits))
	}
	flaggedHits, err := st.SearchRecipes(ctx, store.SearchQuery{Text: "Brittle regex", IncludeFlagged: true, Limit: 5})
	if err != nil || len(flaggedHits) != 1 {
		t.Fatalf("expected flagged recipe visible with IncludeFlagged=true, got %d (%v)", len(flaggedHits), err)
	}

	// Resolve review -> restores status='active' and snapshots fail_count baseline so
	// 1 new failure does not immediately re-flag until 2 new failures occur.
	if err := st.ResolveReview(ctx, queue[0].ID, store.ReviewResolved, "tightened regex pattern"); err != nil {
		t.Fatalf("ResolveReview: %v", err)
	}
	runWithStatus(provenance.VerifyFailed)
	recAfterOneFail, _ := st.GetRecipe(ctx, recID)
	if recAfterOneFail.Status != store.RecipeStatusActive {
		t.Fatalf("expected baseline reset to tolerate 1 failure before re-flagging, got %+v", recAfterOneFail)
	}
	runWithStatus(provenance.VerifyFailed)
	recAfterTwoFails, _ := st.GetRecipe(ctx, recID)
	if recAfterTwoFails.Status != store.RecipeStatusFlagged {
		t.Fatalf("expected 2 new post-resolution failures to re-flag, got %+v", recAfterTwoFails)
	}
}

func TestConcurrentReadersAndWriters(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestStore(t, 4)
	seedStandardProviders(t, st)

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	// 4 concurrent writers inserting recipes and recording executions
	for w := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 8 {
				recID, err := st.UpsertRecipe(ctx, store.Recipe{
					Title:           fmt.Sprintf("Worker %d recipe %d", worker, i),
					Intent:          "Concurrent WAL stress test",
					CapabilityTag:   "lang:go",
					LangStack:       "go",
					SolutionPattern: fmt.Sprintf("fn_%d_%d()", worker, i),
				}, []float32{float32(worker + 1), float32(i + 1), 0.5, 0.25})
				if err != nil {
					errCh <- fmt.Errorf("upsert w=%d i=%d: %w", worker, i, err)
					return
				}
				if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
					ProjectName:   "galt",
					TaskTier:      "local",
					CapabilityTag: "lang:go",
					ProviderID:    "insightforge_local",
					ModelName:     "qwen3.5:9b",
					RecipeID:      recID,
					PromptTokens:  100,
					OutputTokens:  50,
					VerifyStatus:  provenance.VerifyPassed,
					Trainable:     true,
				}); err != nil {
					errCh <- fmt.Errorf("exec w=%d i=%d: %w", worker, i, err)
					return
				}
			}
		}(w)
	}

	// 4 concurrent readers running hybrid RRF searches and provider eligibility queries
	for r := range 4 {
		wg.Add(1)
		go func(reader int) {
			defer wg.Done()
			for i := range 12 {
				if _, err := st.SearchRecipes(ctx, store.SearchQuery{
					Text:          fmt.Sprintf("Worker %d concurrent", reader),
					Embedding:     []float32{1, 1, 0.5, 0.25},
					CapabilityTag: "lang:go",
					Limit:         5,
				}); err != nil {
					errCh <- fmt.Errorf("search r=%d i=%d: %w", reader, i, err)
					return
				}
				if _, err := st.EligibleProviders(ctx, time.Now().UTC()); err != nil {
					errCh <- fmt.Errorf("eligible r=%d i=%d: %w", reader, i, err)
					return
				}
			}
		}(r)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrency error: %v", err)
	}
}

func TestTokenCalibrationEWMAAndV1ToV2Upgrade(t *testing.T) {
	ctx := context.Background()
	st, dbPath := openTestStore(t, 4)
	seedStandardProviders(t, st)

	// Record two executions with CalibratedPromptBytes + CalibratedPromptTokens and verify EWMA convergence.
	prompt360B := strings.Repeat("abcd", 90) // 360 bytes / 90 tokens = 4.0 bytes/tok
	if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:            "galt",
		TaskTier:               "architect",
		CapabilityTag:          "lang:go",
		ProviderID:             "cursor_agent",
		ModelName:              "grok-4.7",
		PromptTokens:           90,
		OutputTokens:           20,
		CalibratedPromptBytes:  len(prompt360B),
		CalibratedPromptTokens: 90,
		PromptText:             prompt360B,
	}); err != nil {
		t.Fatalf("RecordExecution 1: %v", err)
	}

	cal1, ok, err := st.GetTokenCalibration(ctx, "cursor_agent", "grok-4.7")
	if err != nil || !ok {
		t.Fatalf("GetTokenCalibration 1: ok=%v err=%v", ok, err)
	}
	if cal1.SampleCount != 1 || math.Abs(cal1.EWMABytesPerToken-4.0) > 1e-9 {
		t.Fatalf("unexpected cal1: %+v", cal1)
	}

	// Second observation: 360 bytes / 120 tokens = 3.0 bytes/tok -> EWMA = 0.75*4.0 + 0.25*3.0 = 3.75
	if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:            "galt",
		TaskTier:               "architect",
		CapabilityTag:          "lang:go",
		ProviderID:             "cursor_agent",
		ModelName:              "grok-4.7",
		PromptTokens:           120,
		OutputTokens:           25,
		CalibratedPromptBytes:  len(prompt360B),
		CalibratedPromptTokens: 120,
		PromptText:             prompt360B,
	}); err != nil {
		t.Fatalf("RecordExecution 2: %v", err)
	}
	cal2, ok, err := st.GetTokenCalibration(ctx, "cursor_agent", "grok-4.7")
	if err != nil || !ok || cal2.SampleCount != 2 || math.Abs(cal2.EWMABytesPerToken-3.75) > 1e-9 {
		t.Fatalf("unexpected cal2: ok=%v err=%v cal=%+v", ok, err, cal2)
	}

	// Simulate an existing v1 database (drop v2 & v3 tables and set user_version=1),
	// then re-open via store.Open to prove seamless v1 -> v3 upgrade in place!
	_ = st.Close()
	rawDB, err := sql.Open("sqlite3", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open rawDB: %v", err)
	}
	if _, err := rawDB.Exec(`DROP TABLE IF EXISTS critic_runs; DROP TABLE IF EXISTS eval_runs; DROP TABLE model_token_calibration; UPDATE meta SET schema_version = 1 WHERE id = 1; PRAGMA user_version = 1;`); err != nil {
		_ = rawDB.Close()
		t.Fatalf("downgrade to v1: %v", err)
	}
	_ = rawDB.Close()

	upgraded, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("upgrade v1->v3 store.Open: %v", err)
	}
	defer upgraded.Close()

	meta, err := upgraded.Meta(ctx)
	if err != nil || meta.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("expected SchemaVersion=%d after upgrade, got %+v (%v)", store.CurrentSchemaVersion, meta, err)
	}
	if _, _, err := upgraded.GetTokenCalibration(ctx, "cursor_agent", "grok-4.7"); err != nil {
		t.Fatalf("query upgraded calibration table: %v", err)
	}
	_ = upgraded.Close()

	// Also simulate an existing Phase 2 (user_version=2) database upgrading to v3!
	rawDB2, err := sql.Open("sqlite3", "file:"+dbPath)
	if err != nil {
		t.Fatalf("open rawDB2: %v", err)
	}
	if _, err := rawDB2.Exec(`DROP TABLE IF EXISTS critic_runs; DROP TABLE IF EXISTS eval_runs; UPDATE meta SET schema_version = 2 WHERE id = 1; PRAGMA user_version = 2;`); err != nil {
		_ = rawDB2.Close()
		t.Fatalf("downgrade to v2: %v", err)
	}
	_ = rawDB2.Close()

	upgradedFromV2, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("upgrade v2->v3 store.Open: %v", err)
	}
	defer upgradedFromV2.Close()
	metaV3, err := upgradedFromV2.Meta(ctx)
	if err != nil || metaV3.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("expected SchemaVersion=%d after v2->v%d upgrade, got %+v (%v)", store.CurrentSchemaVersion, store.CurrentSchemaVersion, metaV3, err)
	}
	if _, err := upgradedFromV2.ListEvalRuns(ctx, "", 5); err != nil {
		t.Fatalf("query eval_runs after v2->v3 upgrade: %v", err)
	}
}

func TestPhase3EvalCriticAntiLaunderingAndCleanRoomExports(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "phase3.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "insightforge_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "claude_cli",
		Kind:     provenance.KindSubscriptionCLI,
		TOSClass: provenance.TOSProprietary,
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. EvalRun persistence & query.
	evRec, err := st.RecordEvalRun(ctx, store.EvalRunRecord{
		CartridgeName:     "lang-go",
		CapabilityTag:     "lang:go",
		ModelName:         "qwen3.5:9b",
		SandboxMode:       "docker",
		CompareBaseline:   true,
		TotalCases:        4,
		BaselinePassed:    2,
		CartridgePassed:   4,
		BaselinePassRate:  0.50,
		CartridgePassRate: 1.00,
		BaselineTokens:    2000,
		CartridgeTokens:   1400,
		AvgTokensSavedPct: 30.0,
	})
	if err != nil || evRec.ID == "" {
		t.Fatalf("RecordEvalRun: %+v (%v)", evRec, err)
	}
	evalList, err := st.ListEvalRuns(ctx, "lang:go", 10)
	if err != nil || len(evalList) != 1 || evalList[0].CartridgePassed != 4 {
		t.Fatalf("ListEvalRuns: %+v (%v)", evalList, err)
	}

	// 2. Critic Superseding + Hard Anti-Laundering Guard:
	// Case A: Proprietary recipe flagged after 2 failures, then refined by Apache-2.0 local teacher -> MUST STAY Proprietary-NoTrain / trainable=false!
	propID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Proprietary retry pattern",
		Intent:          "Retry transient HTTP errors",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "// v1 from claude",
		OriginProvider:  "claude_cli",
		OriginModel:     "claude-opus",
		VerifyStatus:    provenance.VerifyPassed,
		Trainable:       true,
	}, []float32{0.5, 0.5, 0.5, 0.5})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			CapabilityTag:  "lang:go",
			RecipeIDs:      []string{propID},
			VerifyStatus:   provenance.VerifyFailed,
			PromptText:     "retry call",
			OutputText:     "broken retry",
			FailureExcerpt: "test failed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	reviews, err := st.ListReviewQueue(ctx, store.ReviewPending)
	if err != nil || len(reviews) != 1 {
		t.Fatalf("expected 1 pending review for propID, got %+v (%v)", reviews, err)
	}
	refinedProp, criticProp, err := st.SupersedeRecipeFromCritic(ctx, store.CriticSupersedeRequest{
		ReviewID:           reviews[0].ID,
		OldRecipeID:        propID,
		TeacherProvider:    "insightforge_local",
		TeacherModel:       "qwen3.6:35b",
		NewSolutionPattern: "// v2 refined by qwen3.6:35b from proprietary v1",
		Embedding:          []float32{0.6, 0.5, 0.4, 0.3},
		VerifyStatus:       provenance.VerifyPassed,
	})
	if err != nil {
		t.Fatalf("SupersedeRecipeFromCritic (proprietary parent): %v", err)
	}
	if refinedProp.Trainable || !refinedProp.ProprietaryLineage || refinedProp.SourceLicense != provenance.LicenseProprietaryNoTrain || criticProp.Trainable {
		t.Fatalf("ANTI-LAUNDERING FAILURE: proprietary recipe refined by Apache-2.0 teacher became trainable: %+v / %+v", refinedProp, criticProp)
	}
	oldPropAfter, _ := st.GetRecipe(ctx, propID)
	if oldPropAfter.Status != store.RecipeStatusSuperseded || oldPropAfter.SupersededBy != refinedProp.ID {
		t.Fatalf("expected old recipe superseded by %s, got %+v", refinedProp.ID, oldPropAfter)
	}

	// Case B: Clean-room Apache-2.0 recipe flagged by clean-room failures, then refined by Apache-2.0 teacher -> trainable=true!
	cleanID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Clean-room clamp pattern",
		Intent:          "Clamp bounded integer",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "// v1 clean",
		OriginProvider:  "insightforge_local",
		OriginModel:     "qwen3.5:9b",
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, []float32{0.1, 0.9, 0.1, 0.1})
	if err != nil {
		t.Fatal(err)
	}
	var failedCleanExec store.ExecutionRecord
	for i := 0; i < 2; i++ {
		failedCleanExec, err = st.RecordExecution(ctx, store.ExecutionRecord{
			ProviderID:     "insightforge_local",
			ModelName:      "qwen3.5:9b",
			CapabilityTag:  "lang:go",
			RecipeIDs:      []string{cleanID},
			VerifyStatus:   provenance.VerifyFailed,
			SourceLicense:  provenance.LicenseApache2,
			PromptText:     "Implement ClampInt",
			OutputText:     "func ClampInt() { /* buggy */ }",
			FailureExcerpt: "min > max unhandled",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	pendingClean, err := st.ListReviewQueue(ctx, store.ReviewPending)
	if err != nil || len(pendingClean) != 1 {
		t.Fatalf("expected 1 pending clean review, got %+v (%v)", pendingClean, err)
	}
	refinedClean, criticClean, err := st.SupersedeRecipeFromCritic(ctx, store.CriticSupersedeRequest{
		ReviewID:           pendingClean[0].ID,
		OldRecipeID:        cleanID,
		TeacherProvider:    "insightforge_local",
		TeacherModel:       "qwen3.6:35b",
		NewSolutionPattern: "// v2 clean verified",
		Embedding:          []float32{0.2, 0.8, 0.2, 0.1},
		VerifyStatus:       provenance.VerifyPassed,
	})
	if err != nil {
		t.Fatalf("SupersedeRecipeFromCritic (clean): %v", err)
	}
	if !refinedClean.Trainable || refinedClean.ProprietaryLineage || refinedClean.Version != 2 || !criticClean.Trainable {
		t.Fatalf("expected refined clean recipe v2 trainable=true, got %+v / %+v", refinedClean, criticClean)
	}

	// Record a clean-room verified follow-up execution linked to failedCleanExec for DPO pairing,
	// plus a direct proprietary verified execution that MUST NEVER appear in SFT or DPO exports!
	goodExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ParentExecutionID: failedCleanExec.ID,
		ProviderID:        "insightforge_local",
		ModelName:         "qwen3.8:27b",
		CapabilityTag:     "lang:go",
		VerifyStatus:      provenance.VerifyPassed,
		SourceLicense:     provenance.LicenseApache2,
		Trainable:         true,
		PromptText:        "Implement ClampInt",
		OutputText:        "func ClampInt(v, lo, hi int) (int, error) { ... }",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.RecordExecution(ctx, store.ExecutionRecord{
		ProviderID:    "claude_cli",
		ModelName:     "claude-opus",
		CapabilityTag: "lang:go",
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true,
		PromptText:    "Implement ClampInt",
		OutputText:    "proprietary solution",
	})
	if err != nil {
		t.Fatal(err)
	}

	sftExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 100)
	if err != nil || len(sftExecs) != 1 || sftExecs[0].ID != goodExec.ID {
		t.Fatalf("ListCleanRoomTrainingExecutions leaked or missed rows: %+v (%v)", sftExecs, err)
	}
	sftRecipes, err := st.ListCleanRoomTrainingRecipes(ctx, "", 100)
	if err != nil || len(sftRecipes) != 1 || sftRecipes[0].ID != refinedClean.ID {
		t.Fatalf("ListCleanRoomTrainingRecipes expected ONLY active clean v2 recipe, got %+v (%v)", sftRecipes, err)
	}
	dpoPairs, err := st.ListCleanRoomDPOPairs(ctx, "", 100)
	if err != nil || len(dpoPairs) != 1 || dpoPairs[0].ChosenExecutionID != goodExec.ID || dpoPairs[0].RejectedExecutionID != failedCleanExec.ID {
		t.Fatalf("ListCleanRoomDPOPairs mismatch: %+v (%v)", dpoPairs, err)
	}

	// 3. Straddling UTC Month-Boundary Metered Spend Reservation & Reconciliation:
	//    Reserve in December (2026-12-31T23:59:50Z), reconcile in January (2027-01-01T00:00:10Z)
	//    with $0.45 actual cost, and call RecordExecution with SpendAlreadyCommitted=true.
	//    January EffectiveSpendUSD MUST preserve $0.45 and block a $0.70 reservation against $1.00 cap!
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "openrouter",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 1.00,
	}); err != nil {
		t.Fatal(err)
	}
	decTS := time.Date(2026, 12, 31, 23, 59, 50, 0, time.UTC)
	janTS := time.Date(2027, 1, 1, 0, 0, 10, 0, time.UTC)

	if _, err := st.ReserveProviderSpend(ctx, "openrouter", decTS, 0.70); err != nil {
		t.Fatalf("ReserveProviderSpend (Dec): %v", err)
	}
	if err := st.ReconcileProviderSpend(ctx, "openrouter", "2026-12", janTS, 0.70, 0.45); err != nil {
		t.Fatalf("ReconcileProviderSpend (Jan): %v", err)
	}
	if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProviderID:            "openrouter",
		ModelName:             "deepseek/deepseek-chat-v3-0324",
		CapabilityTag:         "lang:go",
		EstCostUSD:            0.45,
		SpendAlreadyCommitted: true,
		VerifyStatus:          provenance.VerifyNotRun,
		PromptText:            "straddling turn",
		OutputText:            "completed in january",
		CreatedAt:             janTS,
	}); err != nil {
		t.Fatalf("RecordExecution (Jan, SpendAlreadyCommitted=true): %v", err)
	}

	orJan, err := st.GetProvider(ctx, "openrouter")
	if err != nil {
		t.Fatal(err)
	}
	if orJan.SpendMonth != "2027-01" || math.Abs(orJan.EffectiveSpendUSD(janTS)-0.45) > 1e-9 {
		t.Fatalf("expected spend_month=2027-01 and January spend $0.4500, got month=%q spend=%.4f", orJan.SpendMonth, orJan.EffectiveSpendUSD(janTS))
	}
	if _, err := st.ReserveProviderSpend(ctx, "openrouter", janTS, 0.70); !errors.Is(err, store.ErrProviderBudgetExceeded) {
		t.Fatalf("expected $0.70 January reservation after $0.45 spend on $1.00 cap to fail with ErrProviderBudgetExceeded, got %v", err)
	}

	// 4. Multi-turn executions with CalibratedPromptBytes == 0 must NOT poison model_token_calibration.
	if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProviderID:    "insightforge_local",
		ModelName:     "qwen3.8:27b-loop",
		CapabilityTag: "lang:go",
		PromptTokens:  48000, // cumulative across 15 agent turns
		OutputTokens:  2400,
		PromptText:    "short user prompt",
	}); err != nil {
		t.Fatalf("RecordExecution multi-turn: %v", err)
	}
	if _, found, err := st.GetTokenCalibration(ctx, "insightforge_local", "qwen3.8:27b-loop"); err != nil || found {
		t.Fatalf("multi-turn execution without CalibratedPromptBytes must not write calibration: found=%v err=%v", found, err)
	}

	// 5. FinalizeExecutionVerification transitioning VerifyNotRun -> VerifyFailed twice
	// auto-flags brittle recipes into review_queue without double-counting use_count.
	deferredRecID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:           "Deferred wave recipe",
		Intent:          "Test deferred verification flagging",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "deferredFn()",
	}, []float32{0.3, 0.3, 0.7, 0.5})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		defExec, recErr := st.RecordExecution(ctx, store.ExecutionRecord{
			ProviderID:    "insightforge_local",
			ModelName:     "qwen3.5:9b",
			CapabilityTag: "lang:go",
			RecipeIDs:     []string{deferredRecID},
			VerifyStatus:  provenance.VerifyNotRun,
			PromptText:    "wave task",
		})
		if recErr != nil {
			t.Fatal(recErr)
		}
		if _, fErr := st.FinalizeExecutionVerification(ctx, defExec, provenance.VerifyFailed, "wave check failed", true); fErr != nil {
			t.Fatalf("FinalizeExecutionVerification %d: %v", i, fErr)
		}
	}
	flaggedRec, err := st.GetRecipe(ctx, deferredRecID)
	if err != nil {
		t.Fatal(err)
	}
	if flaggedRec.UseCount != 2 || flaggedRec.FailCount != 2 || flaggedRec.Status != store.RecipeStatusFlagged {
		t.Fatalf("expected UseCount=2 FailCount=2 Status=flagged after deferred failures, got %+v", flaggedRec)
	}
	pendingAfterDeferred, err := st.ListReviewQueue(ctx, store.ReviewPending)
	if err != nil {
		t.Fatal(err)
	}
	foundDeferredInQueue := false
	for _, item := range pendingAfterDeferred {
		if item.RecipeID == deferredRecID {
			foundDeferredInQueue = true
			break
		}
	}
	if !foundDeferredInQueue {
		t.Fatalf("expected deferred-verification brittle recipe %s in review_queue, got %+v", deferredRecID, pendingAfterDeferred)
	}

	// 6. ReserveProviderSpend must reject expired providers with ErrProviderExpiredInStore.
	expCutoff := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "expiring_metered",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		ExpiresAt:     &expCutoff,
		MonthlyCapUSD: 10.00,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReserveProviderSpend(ctx, "expiring_metered", expCutoff, 0.10); !errors.Is(err, store.ErrProviderExpiredInStore) {
		t.Fatalf("expected ErrProviderExpiredInStore at expires_at cutoff, got %v", err)
	}
}
