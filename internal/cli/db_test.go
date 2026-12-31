package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func seedDBTestFixture(t *testing.T) (dbPath string, localExecID string, paidExecID string, recID string) {
	t.Helper()
	ctx := context.Background()
	dbPath = filepath.Join(t.TempDir(), "standalone-store.db")

	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "ollama_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProvider local: %v", err)
	}
	if err := st.UpsertProvider(ctx, store.ProviderRecord{
		ID:            "anthropic_api",
		Kind:          provenance.KindMeteredAPI,
		TOSClass:      provenance.TOSProprietary,
		Enabled:       true,
		MonthlyCapUSD: 50.0,
	}); err != nil {
		t.Fatalf("UpsertProvider paid: %v", err)
	}

	localExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:                 "aaaa111122223333",
		ProjectName:        "demo-proj",
		TaskTier:           "local",
		CapabilityTag:      "lang:go",
		ProviderID:         "ollama_local",
		ModelName:          "qwen3.8:27b",
		OriginClass:        provenance.OriginLocalOllama,
		BillingPrivacyTier: provenance.PrivacyLocal,
		PromptTokens:       120,
		OutputTokens:       45,
		VerifyStatus:       provenance.VerifyPassed,
		SourceLicense:      provenance.LicenseApache2,
		Trainable:          true,
		PromptText:         "Fix race condition with token sk-ant-api03-supersecretvalue1234567890",
		OutputText:         "package worker\n// fixed mutex",
		CreatedAt:          time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("RecordExecution local: %v", err)
	}

	recID, err = st.UpsertRecipe(ctx, store.Recipe{
		ID:                "cccc999988887777",
		Title:             "Worker mutex fix",
		Intent:            "Prevent concurrent map write",
		CapabilityTag:     "lang:go",
		LangStack:         "go",
		SolutionPattern:   "mu.Lock(); defer mu.Unlock()",
		OriginProvider:    "ollama_local",
		OriginModel:       "qwen3.8:27b",
		OriginExecutionID: localExec.ID,
		VerifyStatus:      provenance.VerifyPassed,
		SourceLicense:     provenance.LicenseApache2,
		Trainable:         true,
		Status:            store.RecipeStatusActive,
	}, []float32{0.5, 0.5, 0.5, 0.5})
	if err != nil {
		t.Fatalf("UpsertRecipe: %v", err)
	}

	paidExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ID:                 "bbbb444455556666",
		ParentExecutionID:  localExec.ID,
		ProjectName:        "demo-proj",
		TaskTier:           "architect",
		CapabilityTag:      "k8s:tanka",
		ProviderID:         "anthropic_api",
		ModelName:          "claude-sonnet-4-20250514",
		OriginClass:        provenance.OriginPaidAPIFirstParty,
		BillingPrivacyTier: provenance.PrivacyPaidStandard,
		PromptTokens:       300,
		OutputTokens:       90,
		EstCostUSD:         0.0045,
		RecipeIDs:          []string{recID},
		VerifyStatus:       provenance.VerifyPassed,
		SourceLicense:      provenance.LicenseProprietaryNoTrain,
		Trainable:          false,
		PromptText:         "Audit Tanka environment",
		OutputText:         "Environment looks sound.",
		CreatedAt:          time.Date(2026, 12, 31, 18, 5, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("RecordExecution paid: %v", err)
	}

	return dbPath, localExec.ID, paidExec.ID, recID
}

func runCLIForDBTest(stdin string, interactive bool, args ...string) (stdout string, stderr string, err error) {
	var outBuf, errBuf bytes.Buffer
	app := &cli.App{
		Stdin:               strings.NewReader(stdin),
		Stdout:              &outBuf,
		Stderr:              &errBuf,
		ForceInteractiveTTY: interactive,
		NowFunc:             func() time.Time { return time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC) },
	}
	err = app.Run(context.Background(), args)
	return outBuf.String(), errBuf.String(), err
}

func TestGaltDBReadOnlyInspectionAndQueryGuards(t *testing.T) {
	dbPath, localExecID, paidExecID, recID := seedDBTestFixture(t)

	// 1. `galt db stats --db <path> --json` works directly on a standalone .db file (no providers.yaml needed).
	statsOut, _, err := runCLIForDBTest("", false, "db", "stats", "--db", dbPath, "--json")
	if err != nil {
		t.Fatalf("db stats --json: %v", err)
	}
	var stats store.DBStatsReport
	if err := json.Unmarshal([]byte(statsOut), &stats); err != nil {
		t.Fatalf("unmarshal db stats: %v", err)
	}
	if stats.SchemaVersion != 6 || stats.TableCounts["executions"] != 2 || stats.TableCounts["recipes"] != 1 {
		t.Fatalf("unexpected db stats: %+v", stats)
	}
	if stats.ExecutionsTrainableCount != 1 || stats.ExecutionsProprietaryCount != 1 {
		t.Fatalf("unexpected trainable/proprietary breakdown: %+v", stats)
	}

	// 2. `galt db executions --trainable` returns only the clean-room local execution.
	execOut, _, err := runCLIForDBTest("", false, "db", "executions", "--db", dbPath, "--trainable", "--json")
	if err != nil {
		t.Fatalf("db executions --trainable: %v", err)
	}
	var execRows []store.ExecutionRecord
	if err := json.Unmarshal([]byte(execOut), &execRows); err != nil {
		t.Fatalf("unmarshal executions: %v", err)
	}
	if len(execRows) != 1 || execRows[0].ID != localExecID {
		t.Fatalf("expected only %s from --trainable filter, got %+v", localExecID, execRows)
	}

	// 3. `galt db recipes` lists the active local recipe.
	recOut, _, err := runCLIForDBTest("", false, "db", "recipes", "--db", dbPath)
	if err != nil {
		t.Fatalf("db recipes: %v", err)
	}
	if !strings.Contains(recOut, "Worker mutex fix") || !strings.Contains(recOut, recID[:12]) {
		t.Fatalf("unexpected db recipes table:\n%s", recOut)
	}

	// 4. `galt db show <short-prefix> --scrub` resolves by prefix, links child executions, and scrubs secrets.
	showOut, _, err := runCLIForDBTest("", false, "db", "show", localExecID[:6], "--db", dbPath, "--scrub")
	if err != nil {
		t.Fatalf("db show prefix: %v", err)
	}
	if !strings.Contains(showOut, paidExecID) {
		t.Fatalf("expected child execution %s in lineage output:\n%s", paidExecID, showOut)
	}
	if strings.Contains(showOut, "supersecretvalue1234567890") {
		t.Fatalf("expected --scrub to redact Anthropic secret in prompt:\n%s", showOut)
	}

	// Recipe prefix lookup also works via `galt db show`.
	showRecOut, _, err := runCLIForDBTest("", false, "db", "show", recID[:6], "--db", dbPath, "--json")
	if err != nil {
		t.Fatalf("db show recipe prefix: %v", err)
	}
	if !strings.Contains(showRecOut, `"kind": "recipe"`) || !strings.Contains(showRecOut, "Worker mutex fix") {
		t.Fatalf("unexpected recipe show JSON:\n%s", showRecOut)
	}

	// 5. `galt db query` works with embedded sqlite-vec (`vec_version()`) AND hard-blocks write statements!
	vecQueryOut, _, err := runCLIForDBTest("", false, "db", "query", "--db", dbPath, "--format", "json",
		"SELECT vec_version() AS vec_ver, COUNT(1) AS vec_rows FROM recipes_vec")
	if err != nil {
		t.Fatalf("db query sqlite-vec: %v", err)
	}
	if !strings.Contains(vecQueryOut, `"vec_rows": 1`) || !strings.Contains(vecQueryOut, "v0.") {
		t.Fatalf("unexpected sqlite-vec query output:\n%s", vecQueryOut)
	}

	if _, _, err := runCLIForDBTest("", false, "db", "query", "--db", dbPath, "DELETE FROM recipes"); err == nil {
		t.Fatal("expected read-only `galt db query` to block DELETE statement")
	}
}

func TestGaltDBWritableOptInAndTriggerEnforcement(t *testing.T) {
	dbPath, _, paidExecID, _ := seedDBTestFixture(t)

	// 1. Fails closed without --writable.
	if _, _, err := runCLIForDBTest("", true, "db", "exec", "--db", dbPath, "UPDATE recipes SET use_count = 9"); err == nil || !strings.Contains(err.Error(), "--writable") {
		t.Fatalf("expected --writable requirement error, got %v", err)
	}

	// 2. Fails closed in non-interactive mode without --yes.
	if _, _, err := runCLIForDBTest("", false, "db", "exec", "--writable", "--db", dbPath, "UPDATE recipes SET use_count = 9"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("expected non-interactive --yes requirement error, got %v", err)
	}

	// 3. Interactive operator 'n' aborts cleanly without mutating DB.
	if _, stderr, err := runCLIForDBTest("n\n", true, "db", "exec", "--writable", "--db", dbPath, "UPDATE recipes SET use_count = 9"); err == nil {
		t.Fatal("expected abort error when operator answers 'n'")
	} else if !strings.Contains(stderr, "at your own risk") {
		t.Fatalf("expected risk warning on stderr, got:\n%s", stderr)
	}

	// 4. Even with `--writable --yes`, SQLite v6 triggers reject laundering a paid_api_first_party execution to training_eligible=1!
	_, _, triggerErr := runCLIForDBTest("", false, "db", "exec", "--writable", "--yes", "--db", dbPath,
		"UPDATE executions SET training_eligible = 1, trainable = 1 WHERE id = '"+paidExecID+"'")
	if triggerErr == nil {
		t.Fatal("expected SQLite v6 clean-room trigger to reject setting training_eligible=1 on paid_api_first_party row")
	}

	// 5. Valid operator housekeeping mutation with `--writable --yes` succeeds and emits risk warning.
	out, stderr, err := runCLIForDBTest("", false, "db", "exec", "--writable", "--yes", "--db", dbPath, "--json",
		"UPDATE recipes SET use_count = 42 WHERE capability_tag = 'lang:go'")
	if err != nil {
		t.Fatalf("db exec --writable --yes failed: %v", err)
	}
	if !strings.Contains(stderr, "at your own risk") || !strings.Contains(out, `"rows_affected": 1`) {
		t.Fatalf("unexpected writable exec output (out=%s, stderr=%s)", out, stderr)
	}

	// 6. Missing DB file returns store.ErrNotFound without creating a 0-byte file on disk.
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.db")
	_, _, missingErr := runCLIForDBTest("", false, "db", "stats", "--db", missingPath)
	if !errors.Is(missingErr, store.ErrNotFound) {
		t.Fatalf("expected store.ErrNotFound on missing DB, got %v", missingErr)
	}
}
