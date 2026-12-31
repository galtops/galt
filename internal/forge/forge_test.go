package forge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func TestScrubSecrets_AllPatternsAndIdempotency(t *testing.T) {
	t.Parallel()

	rawPEM := strings.Join([]string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB",
		"secretkeymaterialline2==",
		"-----END RSA PRIVATE KEY-----",
	}, "\n")

	input := strings.Join([]string{
		"InsightForge live: fb_live_secrettoken123456789",
		"InsightForge test: fb_test_stagingtoken987654321",
		"OpenAI key: sk-proj-abcdefghijklmnopqrstuv",
		"GitHub classic: ghp_1234567890abcdefghij1234",
		"GitHub fine-grained: github_pat_11ABCDEFG01234567890_abcdef",
		"AWS IAM: AKIAIOSFODNN7EXAMPLE",
		"Galt X25519 priv: galt-x25519-priv:0123456789abcdef0123456789abcdef01234567890=",
		"Galt Ed25519 priv: galt-ed25519-priv:galtops-2026:0123456789abcdef0123456789abcdef01234567890=",
		"Header: authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
		"Header with sk: Authorization: Bearer sk-or-v1-99887766554433221100aabb",
		rawPEM,
		"Safe identifiers: fb_live_short sk-short AKIA123 galt-x25519-pub:SAFE_PUB_KEY_TOKEN normalFunc()",
	}, "\n")

	scrubbed, count := ScrubSecrets(input)
	if count != 11 {
		t.Fatalf("expected 11 redactions, got %d\nscrubbed:\n%s", count, scrubbed)
	}

	mustNotContain := []string{
		"fb_live_secrettoken123456789",
		"fb_test_stagingtoken987654321",
		"sk-proj-abcdefghijklmnopqrstuv",
		"ghp_1234567890abcdefghij1234",
		"github_pat_11ABCDEFG01234567890_abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"galt-x25519-priv:",
		"galt-ed25519-priv:",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"sk-or-v1-99887766554433221100aabb",
		"BEGIN RSA PRIVATE KEY",
		"secretkeymaterialline2",
	}
	for _, secret := range mustNotContain {
		if strings.Contains(scrubbed, secret) {
			t.Errorf("leaked secret %q in scrubbed text:\n%s", secret, scrubbed)
		}
	}

	if !strings.Contains(scrubbed, RedactedSecretPlaceholder) {
		t.Errorf("expected %s in scrubbed output", RedactedSecretPlaceholder)
	}
	if !strings.Contains(scrubbed, "Authorization: Bearer "+RedactedSecretPlaceholder) {
		t.Errorf("expected canonical redacted Bearer header in output:\n%s", scrubbed)
	}
	if !strings.Contains(scrubbed, RedactedPrivateKeyPlaceholder) {
		t.Errorf("expected %s in scrubbed output", RedactedPrivateKeyPlaceholder)
	}
	if !strings.Contains(scrubbed, "Safe identifiers: fb_live_short sk-short AKIA123 galt-x25519-pub:SAFE_PUB_KEY_TOKEN normalFunc()") {
		t.Errorf("safe identifiers were unexpectedly modified:\n%s", scrubbed)
	}

	// Idempotency: a second pass over already-scrubbed output must not double-redact
	// or inflate redactionCount.
	secondPass, secondCount := ScrubSecrets(scrubbed)
	if secondCount != 0 {
		t.Fatalf("expected 0 redactions on second pass, got %d", secondCount)
	}
	if secondPass != scrubbed {
		t.Fatalf("ScrubSecrets is not idempotent:\ngot:  %s\nwant: %s", secondPass, scrubbed)
	}
}

type seededFixture struct {
	store               *store.SQLite
	dbPath              string
	cleanExecWithSecret store.ExecutionRecord
	cleanDPOChosen      store.ExecutionRecord
	cleanDPORejected    store.ExecutionRecord
	cleanRecipeID       string
	propExec            store.ExecutionRecord
	taintedByParentExec store.ExecutionRecord
	taintedByRecipeExec store.ExecutionRecord
	unverifiedLocalExec store.ExecutionRecord
}

func seedCleanRoomTestStore(t *testing.T) seededFixture {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "forge_test.db")

	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "ollama_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("upsert ollama_local: %v", err)
	}
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "claude_cli",
		Kind:     provenance.KindSubscriptionCLI,
		TOSClass: provenance.TOSProprietary,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("upsert claude_cli: %v", err)
	}

	baseTime := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)

	// 1. Clean-room verified Apache-2.0 execution containing accidental secrets in prompt & output.
	cleanSecretExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:            "exec-clean-secret-1",
		CapabilityTag: "lang:go",
		ProviderID:    "ollama_local",
		ModelName:     "qwen3.5:9b",
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true,
		PromptText:    "Configure HTTP client using InsightForge key fb_live_secrettoken123456789 safely.",
		OutputText:    "package client\n// Never hardcode sk-proj-abcdefghijklmnopqrstuv in source;\nfunc New() {}",
		CreatedAt:     baseTime,
	})
	if err != nil {
		t.Fatalf("record clean secret execution: %v", err)
	}

	// 2. Exact duplicate benchmark run (must be deduplicated by SHA-256 content hash).
	if _, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:            "exec-clean-secret-dup",
		CapabilityTag: "lang:go",
		ProviderID:    "ollama_local",
		ModelName:     "qwen3.5:9b",
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true,
		PromptText:    "Configure HTTP client using InsightForge key fb_live_secrettoken123456789 safely.",
		OutputText:    "package client\n// Never hardcode sk-proj-abcdefghijklmnopqrstuv in source;\nfunc New() {}",
		CreatedAt:     baseTime.Add(1 * time.Minute),
	}); err != nil {
		t.Fatalf("record duplicate clean execution: %v", err)
	}

	// 3. Clean-room failed local attempt paired with a clean-room verified local fix (for DPO + SFT).
	dpoPrompt := "Write a race-free atomic counter in Go."
	rejectedExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:             "exec-dpo-rejected",
		CapabilityTag:  "lang:go",
		ProviderID:     "ollama_local",
		ModelName:      "qwen3.5:9b",
		VerifyStatus:   provenance.VerifyFailed,
		Trainable:      false,
		PromptText:     dpoPrompt,
		OutputText:     "package counter\nvar n int\nfunc Inc() { n++ } // data race",
		FailureExcerpt: "WARNING: DATA RACE",
		CreatedAt:      baseTime.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record rejected DPO execution: %v", err)
	}

	chosenExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:                "exec-dpo-chosen",
		ParentExecutionID: rejectedExec.ID,
		CapabilityTag:     "lang:go",
		ProviderID:        "ollama_local",
		ModelName:         "qwen3.6:35b",
		VerifyStatus:      provenance.VerifyPassed,
		Trainable:         true,
		PromptText:        dpoPrompt,
		OutputText:        "package counter\nimport \"sync/atomic\"\nvar n atomic.Int64\nfunc Inc() { n.Add(1) }",
		CreatedAt:         baseTime.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record chosen DPO execution: %v", err)
	}

	// 4. Clean-room verified active recipe + proprietary-tainted recipe.
	cleanRecipeID, err := st.UpsertRecipe(ctx, store.Recipe{
		ID:              "rec-clean-seed-1",
		Title:           "Strict YAML Manifest Decoder",
		Intent:          "Decode YAML manifests with KnownFields(true) and reject trailing documents.",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "dec := yaml.NewDecoder(r)\ndec.KnownFields(true)",
		OriginProvider:  provenance.SystemProviderSeed,
		VerifyStatus:    provenance.VerifyPassed,
		SourceLicense:   provenance.LicenseApache2,
		Trainable:       true,
	}, []float32{0.5, 0.5, 0.5, 0.5})
	if err != nil {
		t.Fatalf("upsert clean recipe: %v", err)
	}

	propRecipeID, err := st.UpsertRecipe(ctx, store.Recipe{
		ID:              "rec-prop-claude-1",
		Title:           "Proprietary Claude Hint",
		Intent:          "Internal helper synthesized by claude_cli",
		CapabilityTag:   "lang:go",
		LangStack:       "go",
		SolutionPattern: "PROPRIETARY_RECIPE_SENTINEL_DO_NOT_EXPORT",
		OriginProvider:  "claude_cli",
		OriginModel:     "claude-sonnet-4",
		VerifyStatus:    provenance.VerifyPassed,
		Trainable:       true, // store forces Trainable=false, ProprietaryLineage=true
	}, []float32{0.1, 0.9, 0.1, 0.1})
	if err != nil {
		t.Fatalf("upsert proprietary recipe: %v", err)
	}

	// 5. Direct proprietary claude_cli execution (VerifyPassed).
	propExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:            "exec-prop-claude",
		CapabilityTag: "lang:go",
		ProviderID:    "claude_cli",
		ModelName:     "claude-sonnet-4",
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true, // overridden to false by store ADR-001 guard
		PromptText:    "Implement proprietary workflow",
		OutputText:    "PROPRIETARY_CLAUDE_EXEC_SENTINEL_DO_NOT_EXPORT",
		CreatedAt:     baseTime.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record proprietary execution: %v", err)
	}

	// 6. Local Apache-2.0 model execution tainted by ParentExecutionID -> claude_cli!
	taintedParentExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:                "exec-tainted-by-parent",
		ParentExecutionID: propExec.ID,
		CapabilityTag:     "lang:go",
		ProviderID:        "ollama_local",
		ModelName:         "qwen3.5:9b",
		VerifyStatus:      provenance.VerifyPassed,
		Trainable:         true, // overridden to false due to parent proprietary lineage
		PromptText:        "Refine parent output locally",
		OutputText:        "TAINTED_PARENT_EXEC_SENTINEL_DO_NOT_EXPORT",
		CreatedAt:         baseTime.Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record parent-tainted execution: %v", err)
	}

	// 7. Local Apache-2.0 model execution tainted by proprietary recipe hint!
	taintedRecipeExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:            "exec-tainted-by-recipe",
		CapabilityTag: "lang:go",
		ProviderID:    "ollama_local",
		ModelName:     "qwen3.5:9b",
		RecipeIDs:     []string{propRecipeID},
		VerifyStatus:  provenance.VerifyPassed,
		Trainable:     true, // overridden to false due to proprietary recipe injection
		PromptText:    "Use cached proprietary hint",
		OutputText:    "TAINTED_RECIPE_EXEC_SENTINEL_DO_NOT_EXPORT",
		CreatedAt:     baseTime.Add(6 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record recipe-tainted execution: %v", err)
	}

	// 8. Unverified (VerifyNotRun) local open-weight execution.
	unverifiedExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:            "exec-unverified-local",
		CapabilityTag: "lang:go",
		ProviderID:    "ollama_local",
		ModelName:     "qwen3.5:9b",
		VerifyStatus:  provenance.VerifyNotRun,
		Trainable:     true,
		PromptText:    "Dry-run unverified generation",
		OutputText:    "UNVERIFIED_EXEC_SENTINEL_DO_NOT_EXPORT",
		CreatedAt:     baseTime.Add(7 * time.Minute),
	})
	if err != nil {
		t.Fatalf("record unverified execution: %v", err)
	}

	return seededFixture{
		store:               st,
		dbPath:              dbPath,
		cleanExecWithSecret: cleanSecretExec,
		cleanDPOChosen:      chosenExec,
		cleanDPORejected:    rejectedExec,
		cleanRecipeID:       cleanRecipeID,
		propExec:            propExec,
		taintedByParentExec: taintedParentExec,
		taintedByRecipeExec: taintedRecipeExec,
		unverifiedLocalExec: unverifiedExec,
	}
}

func TestExportTrainingDataset_ChatMLShareGPTAndDPO(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fx := seedCleanRoomTestStore(t)

	repoCartridgesDir := filepath.Join("..", "..", "cartridges")
	fixedNow := func() time.Time {
		return time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)
	}

	forbiddenSentinels := []string{
		"fb_live_secrettoken123456789",
		"sk-proj-abcdefghijklmnopqrstuv",
		"PROPRIETARY_RECIPE_SENTINEL_DO_NOT_EXPORT",
		"PROPRIETARY_CLAUDE_EXEC_SENTINEL_DO_NOT_EXPORT",
		"TAINTED_PARENT_EXEC_SENTINEL_DO_NOT_EXPORT",
		"TAINTED_RECIPE_EXEC_SENTINEL_DO_NOT_EXPORT",
		"UNVERIFIED_EXEC_SENTINEL_DO_NOT_EXPORT",
		fx.propExec.ID,
		fx.taintedByParentExec.ID,
		fx.taintedByRecipeExec.ID,
		fx.unverifiedLocalExec.ID,
	}

	t.Run("chatml", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "chatml_out")
		opts := DefaultExportOptions()
		opts.Store = fx.store
		opts.OutDir = outDir
		opts.Format = FormatChatML
		opts.CartridgeDirs = []string{repoCartridgesDir}
		opts.NowFunc = fixedNow

		manifest, err := ExportTrainingDataset(ctx, opts)
		if err != nil {
			t.Fatalf("ExportTrainingDataset(chatml): %v", err)
		}

		// Expect exactly 2 unique clean-room executions (duplicate collapsed) + 1 clean-room recipe = 3 records.
		if manifest.ExecutionRecords != 2 || manifest.RecipeRecords != 1 || manifest.RecordCount != 3 || manifest.DPOPairs != 0 {
			t.Fatalf("unexpected counts: %+v", manifest)
		}
		if !manifest.CleanRoomVerified {
			t.Fatalf("expected CleanRoomVerified=true")
		}
		if manifest.SecretsRedacted != 2 {
			t.Fatalf("expected 2 redacted secrets (fb_live + sk-proj), got %d", manifest.SecretsRedacted)
		}
		if manifest.LicenseCounts[provenance.LicenseApache2] != 3 {
			t.Fatalf("expected LicenseCounts[Apache-2.0]=3, got %+v", manifest.LicenseCounts)
		}

		rawDataset := verifyAttestationAndFilePerms(t, outDir, "chatml_train.jsonl", manifest)
		assertNoForbiddenLeaks(t, string(rawDataset), forbiddenSentinels)
		if !strings.Contains(string(rawDataset), RedactedSecretPlaceholder) {
			t.Fatalf("expected %s in chatml dataset:\n%s", RedactedSecretPlaceholder, string(rawDataset))
		}

		lines := parseJSONLLines(t, rawDataset)
		if len(lines) != 3 {
			t.Fatalf("expected 3 JSONL lines, got %d", len(lines))
		}
		for i, line := range lines {
			var rec ChatMLRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("line %d unmarshal ChatMLRecord: %v", i, err)
			}
			if rec.CapabilityTag != "lang:go" || rec.SourceLicense != provenance.LicenseApache2 || rec.OriginModel == "" {
				t.Fatalf("line %d invalid ChatML metadata: %+v", i, rec)
			}
			if len(rec.Messages) != 3 ||
				rec.Messages[0].Role != "system" ||
				rec.Messages[1].Role != "user" ||
				rec.Messages[2].Role != "assistant" {
				t.Fatalf("line %d invalid ChatML message roles: %+v", i, rec.Messages)
			}
			// Verify CartridgeDirs loaded lang-go/system.md rather than the generic fallback.
			if strings.Contains(rec.Messages[0].Content, "verified clean-room domain specialist for capability") {
				t.Errorf("expected lang-go Cartridge system.md prompt, got generic fallback: %q", rec.Messages[0].Content)
			}
		}
	})

	t.Run("sharegpt", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "sharegpt_out")
		opts := DefaultExportOptions()
		opts.Store = fx.store
		opts.OutDir = outDir
		opts.Format = FormatShareGPT
		opts.CartridgeDirs = []string{repoCartridgesDir}
		opts.NowFunc = fixedNow

		manifest, err := ExportTrainingDataset(ctx, opts)
		if err != nil {
			t.Fatalf("ExportTrainingDataset(sharegpt): %v", err)
		}

		if manifest.ExecutionRecords != 2 || manifest.RecipeRecords != 1 || manifest.RecordCount != 3 || manifest.DPOPairs != 0 {
			t.Fatalf("unexpected sharegpt counts: %+v", manifest)
		}
		if manifest.SecretsRedacted != 2 {
			t.Fatalf("expected 2 redacted secrets, got %d", manifest.SecretsRedacted)
		}

		rawDataset := verifyAttestationAndFilePerms(t, outDir, "sharegpt_train.jsonl", manifest)
		assertNoForbiddenLeaks(t, string(rawDataset), forbiddenSentinels)

		lines := parseJSONLLines(t, rawDataset)
		if len(lines) != 3 {
			t.Fatalf("expected 3 ShareGPT lines, got %d", len(lines))
		}
		for i, line := range lines {
			var rec ShareGPTRecord
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("line %d unmarshal ShareGPTRecord: %v", i, err)
			}
			if len(rec.Conversations) != 3 ||
				rec.Conversations[0].From != "system" ||
				rec.Conversations[1].From != "human" ||
				rec.Conversations[2].From != "gpt" {
				t.Fatalf("line %d invalid ShareGPT turns: %+v", i, rec.Conversations)
			}
		}
	})

	t.Run("dpo", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "dpo_out")
		opts := DefaultExportOptions()
		opts.Store = fx.store
		opts.OutDir = outDir
		opts.Format = FormatDPO
		opts.NowFunc = fixedNow

		manifest, err := ExportTrainingDataset(ctx, opts)
		if err != nil {
			t.Fatalf("ExportTrainingDataset(dpo): %v", err)
		}

		if manifest.DPOPairs != 1 || manifest.RecordCount != 1 || manifest.ExecutionRecords != 0 || manifest.RecipeRecords != 0 {
			t.Fatalf("unexpected DPO counts: %+v", manifest)
		}
		if !manifest.CleanRoomVerified {
			t.Fatalf("expected CleanRoomVerified=true")
		}

		rawDataset := verifyAttestationAndFilePerms(t, outDir, "dpo_train.jsonl", manifest)
		assertNoForbiddenLeaks(t, string(rawDataset), forbiddenSentinels)

		lines := parseJSONLLines(t, rawDataset)
		if len(lines) != 1 {
			t.Fatalf("expected 1 DPO line, got %d", len(lines))
		}
		var rec DPORecord
		if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
			t.Fatalf("unmarshal DPORecord: %v", err)
		}
		if rec.CapabilityTag != "lang:go" || rec.SourceLicense != provenance.LicenseApache2 {
			t.Fatalf("unexpected DPO metadata: %+v", rec)
		}
		if !strings.Contains(rec.Chosen, "atomic.Int64") || !strings.Contains(rec.Rejected, "data race") {
			t.Fatalf("unexpected DPO chosen/rejected content: %+v", rec)
		}
	})

	t.Run("filters_limit_and_exclude_recipes", func(t *testing.T) {
		// IncludeRecipes=false omits recipes while keeping clean executions.
		noRecDir := filepath.Join(t.TempDir(), "no_recipes_out")
		mNoRec, err := ExportTrainingDataset(ctx, ExportOptions{
			Store:          fx.store,
			OutDir:         noRecDir,
			Format:         FormatChatML,
			IncludeRecipes: false,
			NowFunc:        fixedNow,
		})
		if err != nil {
			t.Fatalf("ExportTrainingDataset(IncludeRecipes=false): %v", err)
		}
		if mNoRec.ExecutionRecords != 2 || mNoRec.RecipeRecords != 0 || mNoRec.RecordCount != 2 {
			t.Fatalf("expected 2 execution records and 0 recipes, got %+v", mNoRec)
		}

		// Limit=1 truncates emitted records cleanly after clean-room checks.
		limDir := filepath.Join(t.TempDir(), "limit_out")
		mLim, err := ExportTrainingDataset(ctx, ExportOptions{
			Store:          fx.store,
			OutDir:         limDir,
			Format:         FormatChatML,
			IncludeRecipes: true,
			Limit:          1,
			NowFunc:        fixedNow,
		})
		if err != nil {
			t.Fatalf("ExportTrainingDataset(Limit=1): %v", err)
		}
		if mLim.RecordCount != 1 {
			t.Fatalf("expected RecordCount=1 with Limit=1, got %d", mLim.RecordCount)
		}

		// Unmatched CapabilityTag produces a valid empty 0-record attested dataset.
		emptyDir := filepath.Join(t.TempDir(), "empty_tag_out")
		mEmpty, err := ExportTrainingDataset(ctx, ExportOptions{
			Store:          fx.store,
			OutDir:         emptyDir,
			CapabilityTag:  "ops:nonexistent",
			IncludeRecipes: true,
			NowFunc:        fixedNow,
		})
		if err != nil {
			t.Fatalf("ExportTrainingDataset(unmatched tag): %v", err)
		}
		if mEmpty.RecordCount != 0 || mEmpty.DatasetBytes != 0 || !mEmpty.CleanRoomVerified {
			t.Fatalf("unexpected empty export manifest: %+v", mEmpty)
		}
		verifyAttestationAndFilePerms(t, emptyDir, "chatml_train.jsonl", mEmpty)

		// Unsupported format returns ErrInvalidFormat.
		_, err = ExportTrainingDataset(ctx, ExportOptions{
			Store:  fx.store,
			OutDir: filepath.Join(t.TempDir(), "bad_fmt"),
			Format: "parquet",
		})
		if !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("expected ErrInvalidFormat, got %v", err)
		}
	})
}

func TestExportTrainingDataset_SecondLayerDefenseInDepthFailsClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("rejected_dpo_with_restricted_local_model_fails_closed", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)

		// 1. Normal RecordExecution on a restricted model (llama3.3:70b) sets
		// Restricted-Model-NoTrain and is cleanly excluded by ListCleanRoomDPOPairs SQL filter
		// without breaking valid clean-room DPO pairs!
		restrictedRejected, err := fx.store.RecordExecution(ctx, store.ExecutionRecord{
			ID:            "exec-llama-failed",
			CapabilityTag: "lang:go",
			ProviderID:    "ollama_local",
			ModelName:     "llama3.3:70b",
			VerifyStatus:  provenance.VerifyFailed,
			PromptText:    "Implement ring buffer",
			OutputText:    "package ring // restricted model failed attempt",
		})
		if err != nil {
			t.Fatalf("record restricted rejected execution: %v", err)
		}
		if _, err := fx.store.RecordExecution(ctx, store.ExecutionRecord{
			ID:                "exec-qwen-fix-over-llama",
			ParentExecutionID: restrictedRejected.ID,
			CapabilityTag:     "lang:go",
			ProviderID:        "ollama_local",
			ModelName:         "qwen3.6:35b",
			VerifyStatus:      provenance.VerifyPassed,
			Trainable:         true,
			PromptText:        "Implement ring buffer",
			OutputText:        "package ring // clean fix",
		}); err != nil {
			t.Fatalf("record qwen fix over llama: %v", err)
		}

		cleanOutDir := filepath.Join(t.TempDir(), "clean_dpo_ignores_restricted_failure")
		mClean, err := ExportTrainingDataset(ctx, ExportOptions{
			Store:  fx.store,
			OutDir: cleanOutDir,
			Format: FormatDPO,
		})
		if err != nil || mClean.DPOPairs != 1 {
			t.Fatalf("expected SQL filter to ignore normal restricted rejected row and export 1 clean pair: m=%+v err=%v", mClean, err)
		}

		// 2. Now tamper the SQLite rejected row to falsely claim source_license='Apache-2.0'
		// while keeping model_name='llama3.3:70b': forge's second-layer Go ClassifyOpenWeightModel
		// guard MUST catch it and fail closed with ErrCleanRoomViolation!
		rawDB, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(fx.dbPath))
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		defer rawDB.Close()
		if _, err := rawDB.ExecContext(ctx, `UPDATE executions SET source_license = 'Apache-2.0' WHERE id = 'exec-llama-failed'`); err != nil {
			t.Fatalf("tamper rejected row: %v", err)
		}

		outDir := filepath.Join(t.TempDir(), "should_fail_dpo")
		_, err = ExportTrainingDataset(ctx, ExportOptions{
			Store:  fx.store,
			OutDir: outDir,
			Format: FormatDPO,
		})
		if !errors.Is(err, ErrCleanRoomViolation) {
			t.Fatalf("expected ErrCleanRoomViolation on tampered restricted DPO rejected model, got: %v", err)
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 0 {
			t.Fatalf("expected zero artifacts left in %q after fail-closed abort, found %d", outDir, len(entries))
		}
	})

	t.Run("tampered_sqlite_restricted_model_in_sft_fails_closed", func(t *testing.T) {
		fx := seedCleanRoomTestStore(t)

		// Simulate out-of-band SQLite tampering where someone manually inserted a
		// restricted model row claiming source_license='Apache-2.0' and trainable=1.
		// SQLite CHECK constraints allow 'Apache-2.0' on 'open_permissive', so ONLY
		// forge's second-layer provenance.Evaluate check catches the restricted model!
		rawDB, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(fx.dbPath))
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		defer rawDB.Close()

		_, err = rawDB.ExecContext(ctx, `
			INSERT INTO executions (
				id, project_name, task_tier, capability_tag, provider_id, model_name,
				origin_class, billing_privacy_tier,
				tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass,
				source_license, trainable, training_eligible, training_judge_eligible,
				prompt_text, output_text, created_at
			) VALUES (
				'tampered-gemma3-row', 'default', 'local', 'lang:go', 'ollama_local', 'gemma3:27b',
				'local_ollama', 'local',
				'open_permissive', 0, 0, 'passed', 1,
				'Apache-2.0', 1, 1, 1,
				'Write parser', 'package parser', '2026-12-24T19:00:00Z'
			)
		`)
		if err != nil {
			t.Fatalf("insert tampered execution row: %v", err)
		}

		outDir := filepath.Join(t.TempDir(), "should_fail_sft")
		_, err = ExportTrainingDataset(ctx, ExportOptions{
			Store:          fx.store,
			OutDir:         outDir,
			Format:         FormatChatML,
			IncludeRecipes: true,
		})
		if !errors.Is(err, ErrCleanRoomViolation) {
			t.Fatalf("expected ErrCleanRoomViolation on tampered gemma3 row, got: %v", err)
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 0 {
			t.Fatalf("expected zero files left in %q on clean-room abort, found %d", outDir, len(entries))
		}
	})
}

func verifyAttestationAndFilePerms(t *testing.T, outDir, expectedDatasetFile string, returned AttestationManifest) []byte {
	t.Helper()

	datasetPath := filepath.Join(outDir, expectedDatasetFile)
	dsInfo, err := os.Stat(datasetPath)
	if err != nil {
		t.Fatalf("stat %q: %v", datasetPath, err)
	}
	if gotPerm := dsInfo.Mode().Perm(); gotPerm != 0o600 {
		t.Errorf("dataset file permissions = %04o, want 0600", gotPerm)
	}

	rawDataset, err := os.ReadFile(datasetPath)
	if err != nil {
		t.Fatalf("read %q: %v", datasetPath, err)
	}
	actualSum := sha256.Sum256(rawDataset)
	actualHex := hex.EncodeToString(actualSum[:])

	attPath := filepath.Join(outDir, AttestationFileName)
	attInfo, err := os.Stat(attPath)
	if err != nil {
		t.Fatalf("stat %q: %v", attPath, err)
	}
	if gotPerm := attInfo.Mode().Perm(); gotPerm != 0o600 {
		t.Errorf("attestation.json permissions = %04o, want 0600", gotPerm)
	}

	rawAtt, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatalf("read %q: %v", attPath, err)
	}
	var diskManifest AttestationManifest
	if err := json.Unmarshal(rawAtt, &diskManifest); err != nil {
		t.Fatalf("unmarshal attestation.json: %v", err)
	}

	if diskManifest.DatasetFile != expectedDatasetFile {
		t.Errorf("DatasetFile = %q, want %q", diskManifest.DatasetFile, expectedDatasetFile)
	}
	if diskManifest.DatasetSHA256 != actualHex || returned.DatasetSHA256 != actualHex {
		t.Fatalf("SHA-256 mismatch: diskManifest=%s returned=%s actual=%s",
			diskManifest.DatasetSHA256, returned.DatasetSHA256, actualHex)
	}
	if diskManifest.DatasetBytes != int64(len(rawDataset)) || returned.DatasetBytes != int64(len(rawDataset)) {
		t.Fatalf("DatasetBytes mismatch: manifest=%d actual=%d", diskManifest.DatasetBytes, len(rawDataset))
	}
	if !diskManifest.CleanRoomVerified {
		t.Errorf("diskManifest.CleanRoomVerified = false, want true")
	}

	return rawDataset
}

func assertNoForbiddenLeaks(t *testing.T, content string, forbidden []string) {
	t.Helper()
	for _, sentinel := range forbidden {
		if sentinel != "" && strings.Contains(content, sentinel) {
			t.Fatalf("CRITICAL LEAK: forbidden string %q appeared in exported dataset:\n%s", sentinel, content)
		}
	}
}

func parseJSONLLines(t *testing.T, raw []byte) []string {
	t.Helper()
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan JSONL lines: %v", err)
	}
	return lines
}
