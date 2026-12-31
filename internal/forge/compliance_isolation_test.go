package forge_test

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

func TestSQLiteV6MigrationAndFailClosedTriggers(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy_v5.db")

	// 1. Construct a genuine Schema v5 database with pre-existing clean-room and
	// proprietary executions/recipes, then verify store.Open migrates non-destructively to v6.
	rawV5, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw v5 sqlite: %v", err)
	}
	v5DDL := `
		PRAGMA foreign_keys = ON;
		PRAGMA user_version = 5;
		CREATE TABLE meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			schema_version INTEGER NOT NULL,
			embed_model TEXT NOT NULL,
			embed_dim INTEGER NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		INSERT INTO meta VALUES (1, 5, 'nomic-embed-text', 4, '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z');
		CREATE TABLE providers (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			tos_class TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			expires_at TEXT,
			monthly_cap_usd REAL NOT NULL DEFAULT 0.0,
			spent_month_usd REAL NOT NULL DEFAULT 0.0,
			spend_month TEXT NOT NULL DEFAULT '',
			cold_start_toks INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);
		INSERT INTO providers VALUES
			('__seed__', 'system', 'open_permissive', 1, NULL, 0, 0, '', 0, '2026-12-20T00:00:00Z'),
			('ollama_local', 'local', 'open_permissive', 1, NULL, 0, 0, '', 0, '2026-12-20T00:00:00Z'),
			('google_agy', 'subscription_cli', 'proprietary', 1, NULL, 0, 0, '', 1200, '2026-12-20T00:00:00Z'),
			('anthropic_api', 'metered_api', 'proprietary', 1, NULL, 50, 0, '', 0, '2026-12-20T00:00:00Z');
		CREATE TABLE recipes (
			rowid_seq INTEGER PRIMARY KEY AUTOINCREMENT,
			id TEXT NOT NULL UNIQUE,
			sig_hash TEXT NOT NULL,
			title TEXT NOT NULL,
			intent TEXT NOT NULL,
			capability_tag TEXT NOT NULL,
			lang_stack TEXT NOT NULL DEFAULT '',
			solution_pattern TEXT NOT NULL,
			origin_provider TEXT NOT NULL REFERENCES providers(id),
			origin_model TEXT NOT NULL DEFAULT '',
			tos_class TEXT NOT NULL,
			proprietary_lineage INTEGER NOT NULL DEFAULT 0,
			verify_status TEXT NOT NULL DEFAULT 'not_run',
			verified_pass INTEGER NOT NULL DEFAULT 0,
			source_license TEXT NOT NULL,
			trainable INTEGER NOT NULL DEFAULT 0,
			commercial_cartridge_ref TEXT NOT NULL DEFAULT '',
			commercial_bundle_serial TEXT NOT NULL DEFAULT '',
			version INTEGER NOT NULL DEFAULT 1,
			superseded_by TEXT,
			status TEXT NOT NULL DEFAULT 'active',
			use_count INTEGER NOT NULL DEFAULT 0,
			pass_count INTEGER NOT NULL DEFAULT 0,
			fail_count INTEGER NOT NULL DEFAULT 0,
			flagged_fail_baseline INTEGER NOT NULL DEFAULT 0,
			avg_adapt_tokens REAL NOT NULL DEFAULT 0.0,
			last_verified_at TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(sig_hash, version)
		);
		INSERT INTO recipes (
			id, sig_hash, title, intent, capability_tag, lang_stack, solution_pattern,
			origin_provider, origin_model, tos_class, proprietary_lineage,
			verify_status, verified_pass, source_license, trainable,
			created_at, updated_at
		) VALUES
			('rec-v5-local', 'sig-local', 'Local Go context fix', 'Propagate context', 'lang:go', 'go', 'func Run(ctx context.Context) {}',
			 'ollama_local', 'qwen3.8:27b', 'open_permissive', 0, 'passed', 1, 'Apache-2.0', 1, '2026-12-20T01:00:00Z', '2026-12-20T01:00:00Z'),
			('rec-v5-paid', 'sig-paid', 'Paid steered fix', 'Fix mutex deadlock', 'lang:go', 'go', 'mu.Lock(); defer mu.Unlock()',
			 'anthropic_api', 'claude-sonnet-4', 'proprietary', 1, 'passed', 1, 'Proprietary-NoTrain', 0, '2026-12-20T02:00:00Z', '2026-12-20T02:00:00Z');
		CREATE TABLE executions (
			id TEXT PRIMARY KEY,
			parent_execution_id TEXT,
			project_name TEXT NOT NULL DEFAULT 'default',
			task_tier TEXT NOT NULL,
			capability_tag TEXT NOT NULL DEFAULT '',
			provider_id TEXT NOT NULL REFERENCES providers(id),
			model_name TEXT NOT NULL,
			recipe_id TEXT,
			prompt_tokens INTEGER NOT NULL DEFAULT 0,
			output_tokens INTEGER NOT NULL DEFAULT 0,
			cached_tokens INTEGER NOT NULL DEFAULT 0,
			calibrated_prompt_bytes INTEGER NOT NULL DEFAULT 0,
			calibrated_prompt_tokens INTEGER NOT NULL DEFAULT 0,
			est_cost_usd REAL NOT NULL DEFAULT 0.0,
			tos_class TEXT NOT NULL,
			proprietary_lineage INTEGER NOT NULL DEFAULT 0,
			verify_status TEXT NOT NULL DEFAULT 'not_run',
			verified_pass INTEGER NOT NULL DEFAULT 0,
			source_license TEXT NOT NULL,
			trainable INTEGER NOT NULL DEFAULT 0,
			commercial_cartridge_ref TEXT NOT NULL DEFAULT '',
			commercial_bundle_serial TEXT NOT NULL DEFAULT '',
			latency_ms INTEGER NOT NULL DEFAULT 0,
			prompt_text TEXT NOT NULL DEFAULT '',
			output_text TEXT NOT NULL DEFAULT '',
			failure_excerpt TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		);
		INSERT INTO executions (
			id, project_name, task_tier, capability_tag, provider_id, model_name,
			tos_class, proprietary_lineage, verify_status, verified_pass,
			source_license, trainable, prompt_text, output_text, created_at
		) VALUES
			('exec-v5-local', 'default', 'local', 'lang:go', 'ollama_local', 'qwen3.8:27b',
			 'open_permissive', 0, 'passed', 1, 'Apache-2.0', 1, 'Add context param', 'func Run(ctx context.Context) error { return nil }', '2026-12-20T01:00:00Z'),
			('exec-v5-agy', 'default', 'escalated', 'lang:go', 'google_agy', 'agy',
			 'proprietary', 1, 'passed', 1, 'Proprietary-NoTrain', 0, 'Rescue complex bug', 'Fixed complex bug', '2026-12-20T02:00:00Z');
		CREATE TABLE execution_recipes (
			execution_id TEXT NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
			recipe_id TEXT NOT NULL REFERENCES recipes(id) ON DELETE CASCADE,
			rank INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (execution_id, recipe_id)
		);
	`
	if _, err := rawV5.ExecContext(ctx, v5DDL); err != nil {
		_ = rawV5.Close()
		t.Fatalf("seed v5 schema: %v", err)
	}
	_ = rawV5.Close()

	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "nomic-embed-text",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open v5->v6 migration failed: %v", err)
	}
	defer st.Close()

	meta, err := st.Meta(ctx)
	if err != nil || meta.SchemaVersion != 6 {
		t.Fatalf("meta.SchemaVersion = %d (err=%v), want 6", meta.SchemaVersion, err)
	}

	localExec, err := st.GetExecution(ctx, "exec-v5-local")
	if err != nil {
		t.Fatalf("GetExecution local: %v", err)
	}
	if localExec.OriginClass != provenance.OriginLocalOllama || localExec.BillingPrivacyTier != provenance.PrivacyLocal ||
		!localExec.TrainingEligible || !localExec.TrainingJudgeEligible {
		t.Fatalf("unexpected migrated localExec provenance: %+v", localExec)
	}

	agyExec, err := st.GetExecution(ctx, "exec-v5-agy")
	if err != nil {
		t.Fatalf("GetExecution agy: %v", err)
	}
	if agyExec.OriginClass != provenance.OriginAgySubagent || agyExec.BillingPrivacyTier != provenance.PrivacyUnpaidConsumer ||
		agyExec.TrainingEligible || agyExec.TrainingJudgeEligible {
		t.Fatalf("unexpected migrated agyExec provenance: %+v", agyExec)
	}

	// 2. Verify v6 triggers reject raw training_eligible=1 writes for non-trainable origins, unpaid tiers, or judge_tainted=1.
	rawV6, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw v6 sqlite: %v", err)
	}
	defer rawV6.Close()

	badRawInserts := []struct {
		name string
		sql  string
	}{
		{
			name: "paid_api_first_party_training_eligible",
			sql: `INSERT INTO executions (id, provider_id, model_name, task_tier, origin_class, billing_privacy_tier, tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass, source_license, trainable, training_eligible, created_at)
			      VALUES ('bad-1', 'ollama_local', 'qwen3.8:27b', 'local', 'paid_api_first_party', 'paid_zdr', 'open_permissive', 0, 0, 'passed', 1, 'Apache-2.0', 1, 1, '2026-12-25T00:00:00Z')`,
		},
		{
			name: "agy_subagent_training_eligible",
			sql: `INSERT INTO executions (id, provider_id, model_name, task_tier, origin_class, billing_privacy_tier, tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass, source_license, trainable, training_eligible, created_at)
			      VALUES ('bad-2', 'ollama_local', 'qwen3.8:27b', 'local', 'agy_subagent', 'local', 'open_permissive', 0, 0, 'passed', 1, 'Apache-2.0', 1, 1, '2026-12-25T00:00:00Z')`,
		},
		{
			name: "unpaid_consumer_training_eligible",
			sql: `INSERT INTO executions (id, provider_id, model_name, task_tier, origin_class, billing_privacy_tier, tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass, source_license, trainable, training_eligible, created_at)
			      VALUES ('bad-3', 'ollama_local', 'qwen3.8:27b', 'local', 'local_ollama', 'unpaid_consumer', 'open_permissive', 0, 0, 'passed', 1, 'Apache-2.0', 1, 1, '2026-12-25T00:00:00Z')`,
		},
		{
			name: "judge_tainted_training_eligible",
			sql: `INSERT INTO executions (id, provider_id, model_name, task_tier, origin_class, billing_privacy_tier, tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass, source_license, trainable, training_eligible, created_at)
			      VALUES ('bad-4', 'ollama_local', 'qwen3.8:27b', 'local', 'local_ollama', 'local', 'open_permissive', 0, 1, 'passed', 1, 'Apache-2.0', 1, 1, '2026-12-25T00:00:00Z')`,
		},
	}
	for _, tc := range badRawInserts {
		if _, err := rawV6.ExecContext(ctx, tc.sql); err == nil {
			t.Errorf("%s: expected SQLite v6 trigger rejection, got nil error", tc.name)
		}
	}
}

func TestIndirectSteeringCachesLocalRAGWhileBlockingTrainingExports(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create a minimal clean-room Cartridge with deterministic file verification.
	cartDir := filepath.Join(tmpDir, "cartridges", "lang-go")
	if err := os.MkdirAll(cartDir, 0o755); err != nil {
		t.Fatalf("mkdir cartDir: %v", err)
	}
	manifestYAML := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  description: Clean-room Go specialist
  capability_tag: lang:go
  license: Apache-2.0
prompt:
  system_file: system.md
runtime:
  mode: soft
  base_socket: qwen3.8-27b
  preferred_local_models: ["qwen3.8:27b"]
  min_context_tokens: 8192
  escalation_allowed: true
verification:
  sandbox: none
  commands:
    - name: check-file
      cmd: ["test", "-f", "service.go"]
      required: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
`
	if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatalf("write cartridge.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("You are a Go specialist.\n"), 0o644); err != nil {
		t.Fatalf("write system.md: %v", err)
	}

	// Mock local Ollama + paid Anthropic reviewer + fake agy script.
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"id":"local-1","model":"qwen3.8:27b",
			"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"package service\n\nfunc Healthy() bool { return true }\n"}}],
			"usage":{"prompt_tokens":30,"completion_tokens":18}
		}`)
	}))
	defer localSrv.Close()

	paidReviewSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"id":"msg_rev","model":"claude-sonnet-4-20250514","stop_reason":"end_turn",
			"content":[{"type":"text","text":"VERDICT: REVISE\n1. service.go: ensure context cancellation is checked."}],
			"usage":{"input_tokens":80,"output_tokens":25}
		}`)
	}))
	defer paidReviewSrv.Close()

	binDir := filepath.Join(tmpDir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	fakeAgy := filepath.Join(binDir, "agy")
	agySawSecretFile := filepath.Join(tmpDir, "agy_saw_secret.txt")
	agyScript := `#!/bin/sh
# Inspect current working directory (or --add-dir arg) for leaked secrets!
TARGET_DIR="."
prev=""
for arg in "$@"; do
  if [ "$prev" = "--add-dir" ]; then
    TARGET_DIR="$arg"
  fi
  prev="$arg"
done
if [ -f "$TARGET_DIR/.env" ] || [ -f "$TARGET_DIR/kubeconfig" ] || [ -f "$TARGET_DIR/cartridge.key" ]; then
  echo "SECRET_LEAKED" > "` + agySawSecretFile + `"
fi
printf 'package service\nfunc AgyRescued() bool { return true }\n' > "$TARGET_DIR/service.go"
printf '{"response":"Rescued via agy subagent.","model":"gemini-2.5-pro","stats":{"input_tokens":50,"output_tokens":20}}\n'
`
	if err := os.WriteFile(fakeAgy, []byte(agyScript), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(tmpDir, "store.db"),
		EmbedModel: "nomic-embed-text",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	fileCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal: "ollama_local",
		},
		Providers: []providers.ProviderSpec{
			{
				ID:           "ollama_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      localSrv.URL,
				DefaultModel: "qwen3.8:27b",
			},
			{
				ID:            "anthropic_api",
				Kind:          provenance.KindMeteredAPI,
				APIFormat:     providers.APIFormatAnthropicMessages,
				Role:          providers.RoleArchitect,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				BaseURL:       paidReviewSrv.URL,
				APIKeyEnv:     "ANTHROPIC_API_KEY",
				DefaultModel:  "claude-sonnet-4-20250514",
				MonthlyCapUSD: 25.0,
			},
			{
				ID:           "google_agy",
				Kind:         provenance.KindSubscriptionCLI,
				TOSClass:     provenance.TOSProprietary,
				Enabled:      true,
				Command:      []string{fakeAgy, "--mode", "accept-edits", "--output-format", "json", "-p"},
				OutputFormat: "agy_json",
			},
		},
	}
	storeRecs := make(map[string]store.ProviderRecord)
	for _, sp := range fileCfg.Providers {
		rec, rErr := sp.ToStoreRecord()
		if rErr != nil {
			t.Fatalf("ToStoreRecord(%s): %v", sp.ID, rErr)
		}
		if err := st.UpsertProvider(ctx, rec); err != nil {
			t.Fatalf("UpsertProvider(%s): %v", sp.ID, err)
		}
		storeRecs[rec.ID] = rec
	}

	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		DotEnv:       map[string]string{"ANTHROPIC_API_KEY": "sk-ant-test"},
		StoreRecords: storeRecs,
		HTTPClient:   localSrv.Client(),
		Now:          time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	pol := policy.Default()
	rt, err := router.New(router.Config{
		Store:         st,
		Registry:      reg,
		Policy:        pol,
		CartridgeDirs: []string{filepath.Join(tmpDir, "cartridges")},
		ConfigDir:     tmpDir,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	workDir := filepath.Join(tmpDir, "workspace")
	_ = os.MkdirAll(workDir, 0o755)
	_ = os.WriteFile(filepath.Join(workDir, "service.go"), []byte("package service\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, ".env"), []byte("DATABASE_PASSWORD=super-secret\n"), 0o600)
	_ = os.WriteFile(filepath.Join(workDir, "kubeconfig"), []byte("apiVersion: v1\nclusters: []\n"), 0o600)

	// Case A: Pure local verified run is training_eligible = true.
	cleanRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Implement pure clean-room health check in service.go",
		ProviderID:         "ollama_local",
		WorkDir:            workDir,
		RunVerification:    true,
		CaptureRecipe:      true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("clean local run: %v", err)
	}
	if !cleanRes.Final.Execution.TrainingEligible || cleanRes.Final.Execution.OriginClass != provenance.OriginLocalOllama {
		t.Fatalf("expected clean local run to be training_eligible=true, got %+v", cleanRes.Final.Execution)
	}

	// Case B: ReviewWorkspace skips google_agy and uses anthropic_api (VERDICT: REVISE).
	revRes, err := rt.ReviewWorkspace(ctx, router.ReviewRequest{
		CapabilityTag:     "lang:go",
		TaskPrompt:        "Implement mutex worker pool in service.go",
		WorkDir:           workDir,
		ModifiedFiles:     []string{"service.go"},
		WorkerProviderID:  "ollama_local",
		WorkerModel:       "qwen3.8:27b",
		WorkerOutput:      "initial draft",
		VerifyStatus:      provenance.VerifyPassed,
		ParentExecutionID: cleanRes.Final.Execution.ID,
		ReviewMode:        router.ReviewModeArchitect,
	})
	if err != nil {
		t.Fatalf("ReviewWorkspace: %v", err)
	}
	if revRes.ReviewerProvider == "google_agy" {
		t.Fatal("ReviewWorkspace must never wrap google_agy as a bare VERDICT classifier")
	}
	if revRes.Attempt.Execution.TrainingJudgeEligible || revRes.Attempt.Execution.TrainingEligible {
		t.Fatalf("paid reviewer execution must have training_judge_eligible=false, got %+v", revRes.Attempt.Execution)
	}

	// Feed paid reviewer feedback back to the local model with CaptureRecipe=true:
	// The verified local fix MUST be cached in SQLite `recipes` (local RAG active!)
	// while locked to training_eligible=false!
	steeredRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:         "lang:go",
		Prompt:                router.FormatWorkerRevisionPrompt("Implement mutex worker pool in service.go", revRes),
		RecipeQuery:           "Implement mutex worker pool in service.go",
		RecipeTitle:           "Mutex worker pool cancellation pattern",
		ProviderID:            "ollama_local",
		WorkDir:               workDir,
		ParentExecutionID:     revRes.Attempt.Execution.ID,
		ForceProprietaryTaint: !revRes.Attempt.Execution.TrainingJudgeEligible || revRes.Attempt.Execution.ProprietaryLineage,
		RunVerification:       true,
		CaptureRecipe:         true,
		SkipQueryEmbedding:    true,
	})
	if err != nil {
		t.Fatalf("steered local revision run: %v", err)
	}
	if steeredRes.Final.Execution.TrainingEligible || steeredRes.Final.Execution.Trainable {
		t.Fatalf("steered local execution must have training_eligible=false, got %+v", steeredRes.Final.Execution)
	}
	if steeredRes.Final.CapturedRecipeID == "" {
		t.Fatal("expected steered verified fix to be cached in local RAG recipes")
	}
	steeredRec, err := st.GetRecipe(ctx, steeredRes.Final.CapturedRecipeID)
	if err != nil {
		t.Fatalf("GetRecipe steered: %v", err)
	}
	if steeredRec.Status != store.RecipeStatusActive || steeredRec.TrainingEligible || steeredRec.Trainable {
		t.Fatalf("expected active RAG recipe with training_eligible=false, got %+v", steeredRec)
	}
	hits, err := st.SearchRecipes(ctx, store.SearchQuery{
		Text:          "Mutex worker pool cancellation",
		CapabilityTag: "lang:go",
		Limit:         5,
	})
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected local RAG SearchRecipes hit for steered recipe (len=%d, err=%v)", len(hits), err)
	}

	// Second-hop local run retrieving that RAG recipe executes at $0 locally AND
	// automatically inherits training_eligible=false via execution_recipes!
	secondHopRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Mutex worker pool cancellation in service.go",
		ProviderID:         "ollama_local",
		WorkDir:            workDir,
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("second-hop RAG local run: %v", err)
	}
	if secondHopRes.Final.Execution.TrainingEligible || secondHopRes.Final.Execution.Trainable {
		t.Fatalf("second-hop run assisted by steered RAG recipe must be excluded from training, got %+v", secondHopRes.Final.Execution)
	}

	// Case C: Consumer `agy` run in `--mode apply` (no ShadowOverlay) hides `.env` and `kubeconfig`
	// via secret-filtered staging while still applying legitimate `service.go` edits, and fails closed for training.
	agyRes, err := rt.RouteAndRun(ctx, router.RunRequest{
		CapabilityTag:      "lang:go",
		Prompt:             "Rescue service.go via agy subagent",
		ProviderID:         "google_agy",
		Tier:               router.TierArchitect,
		WorkDir:            workDir,
		RunVerification:    true,
		SkipQueryEmbedding: true,
	})
	if err != nil {
		t.Fatalf("google_agy run: %v", err)
	}
	if _, statErr := os.Stat(agySawSecretFile); statErr == nil {
		t.Fatal("SECURITY VIOLATION: consumer agy saw .env or kubeconfig inside --add-dir staging!")
	}
	svcBytes, _ := os.ReadFile(filepath.Join(workDir, "service.go"))
	if !strings.Contains(string(svcBytes), "AgyRescued") {
		t.Fatalf("expected agy legitimate edit to flush back to service.go, got %q", string(svcBytes))
	}
	if agyRes.Final.Execution.OriginClass != provenance.OriginAgySubagent ||
		agyRes.Final.Execution.ServedModelVersion != "gemini-2.5-pro" ||
		agyRes.Final.Execution.TrainingEligible {
		t.Fatalf("unexpected agy execution record: %+v", agyRes.Final.Execution)
	}

	// Case D: ExportTrainingDataset exports ONLY Case A (`cleanRes`), excluding the paid reviewer,
	// the steered revision + its RAG recipe, the second-hop RAG-assisted run, and the agy run!
	exportDir := filepath.Join(tmpDir, "export_clean")
	att, err := forge.ExportTrainingDataset(ctx, forge.ExportOptions{
		Store:          st,
		OutDir:         exportDir,
		Format:         forge.FormatChatML,
		IncludeRecipes: true,
	})
	if err != nil {
		t.Fatalf("ExportTrainingDataset: %v", err)
	}
	rawJSONL, err := os.ReadFile(filepath.Join(exportDir, att.DatasetFile))
	if err != nil {
		t.Fatalf("read exported dataset: %v", err)
	}
	exported := string(rawJSONL)
	if !strings.Contains(exported, cleanRes.Final.Execution.ID) {
		t.Fatalf("expected clean local execution %s in export, got:\n%s", cleanRes.Final.Execution.ID, exported)
	}
	for _, forbiddenID := range []string{
		revRes.Attempt.Execution.ID,
		steeredRes.Final.Execution.ID,
		steeredRec.ID,
		secondHopRes.Final.Execution.ID,
		agyRes.Final.Execution.ID,
	} {
		if strings.Contains(exported, forbiddenID) {
			t.Fatalf("CLEAN-ROOM VIOLATION: forbidden record %s leaked into training dataset!", forbiddenID)
		}
	}

	// Case E: Opt-in StrictJudgeIsolation (`MarkExecutionJudgeTainted`) excludes post-hoc judged run
	// from training export while keeping proprietary_lineage=false!
	if err := st.MarkExecutionJudgeTainted(ctx, cleanRes.Final.Execution.ID); err != nil {
		t.Fatalf("MarkExecutionJudgeTainted: %v", err)
	}
	judgedExec, err := st.GetExecution(ctx, cleanRes.Final.Execution.ID)
	if err != nil {
		t.Fatalf("GetExecution judged: %v", err)
	}
	if !judgedExec.JudgeTainted || judgedExec.TrainingEligible || judgedExec.ProprietaryLineage {
		t.Fatalf("expected JudgeTainted=true, TrainingEligible=false, ProprietaryLineage=false, got %+v", judgedExec)
	}
	exportAfterJudge := filepath.Join(tmpDir, "export_after_strict_judge")
	attAfter, err := forge.ExportTrainingDataset(ctx, forge.ExportOptions{
		Store:          st,
		OutDir:         exportAfterJudge,
		Format:         forge.FormatChatML,
		IncludeRecipes: true,
	})
	if err != nil {
		t.Fatalf("ExportTrainingDataset after judge taint: %v", err)
	}
	if attAfter.RecordCount != 0 {
		t.Fatalf("expected 0 records exported after strict judge isolation marked execution & recipe judge_tainted, got %d", attAfter.RecordCount)
	}
}

type failIfCalledForgeBackend struct {
	called bool
}

func (f *failIfCalledForgeBackend) RunForgeContainer(ctx context.Context, req forge.ContainerTrainRequest) error {
	f.called = true
	return errors.New("GPU container should never have been invoked")
}

func TestTrainCartridgeAdapterBlocksPaidPromotionEvaluator(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	cartDir := filepath.Join(tmpDir, "lang-go")
	if err := os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755); err != nil {
		t.Fatalf("mkdir eval: %v", err)
	}
	manifestYAML := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  description: Clean-room Go specialist
  capability_tag: lang:go
  license: Apache-2.0
prompt:
  system_file: system.md
runtime:
  mode: soft
  base_socket: qwen3.8-27b
  preferred_local_models: ["qwen3.8:27b"]
  min_context_tokens: 8192
  escalation_allowed: true
verification:
  sandbox: none
  commands:
    - name: check
      cmd: ["true"]
      required: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
`
	_ = os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifestYAML), 0o644)
	_ = os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("Go specialist.\n"), 0o644)
	suiteYAML := `version: 1
cases:
  - id: smoke
    prompt: "Write main.go"
`
	_ = os.WriteFile(filepath.Join(cartDir, "eval", "smoke.yaml"), []byte(suiteYAML), 0o644)

	paidSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"id":"msg_eval","model":"claude-sonnet-4-20250514","stop_reason":"end_turn",
			"content":[{"type":"text","text":"done"}],
			"usage":{"input_tokens":20,"output_tokens":10}
		}`)
	}))
	defer paidSrv.Close()

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(tmpDir, "store.db"),
		EmbedModel: "nomic-embed-text",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	fileCfg := &providers.FileConfig{
		Version:  1,
		Defaults: providers.DefaultsConfig{PrimaryLocal: "ollama_local"},
		Providers: []providers.ProviderSpec{
			{
				ID:           "ollama_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      "http://127.0.0.1:11434/v1",
				DefaultModel: "qwen3.8:27b",
			},
			{
				ID:            "anthropic_api",
				Kind:          provenance.KindMeteredAPI,
				APIFormat:     providers.APIFormatAnthropicMessages,
				Role:          providers.RoleArchitect,
				TOSClass:      provenance.TOSProprietary,
				Enabled:       true,
				BaseURL:       paidSrv.URL,
				APIKeyEnv:     "ANTHROPIC_API_KEY",
				DefaultModel:  "claude-sonnet-4-20250514",
				MonthlyCapUSD: 20.0,
			},
		},
	}
	recs := make(map[string]store.ProviderRecord)
	for _, sp := range fileCfg.Providers {
		rec, _ := sp.ToStoreRecord()
		_ = st.UpsertProvider(ctx, rec)
		recs[rec.ID] = rec
	}
	reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
		DotEnv:       map[string]string{"ANTHROPIC_API_KEY": "sk-ant-test"},
		StoreRecords: recs,
		HTTPClient:   paidSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	ev, err := eval.New(eval.Config{
		Store:    st,
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("eval.New: %v", err)
	}

	// Standalone benchmarking via Evaluator.RunSuite IS allowed on paid APIs (records Trainable=false).
	if _, err := ev.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:  cartDir,
		ProviderID:    "anthropic_api",
		SkipEmbedding: true,
	}); err != nil {
		t.Fatalf("standalone product benchmarking via Evaluator.RunSuite should remain permitted, got: %v", err)
	}

	// LoRA promotion (`TrainCartridgeAdapter` with `Promote: true`) MUST block paid evaluator before launching GPU container!
	mockBackend := &failIfCalledForgeBackend{}
	_, err = forge.TrainCartridgeAdapter(ctx, forge.TrainOptions{
		Store:          st,
		CartridgeDir:   cartDir,
		Backend:        mockBackend,
		Evaluator:      ev,
		Promote:        true,
		EvalProviderID: "anthropic_api",
		MinRecords:     1,
	})
	if !errors.Is(err, forge.ErrCleanRoomViolation) {
		t.Fatalf("expected forge.ErrCleanRoomViolation when promoting LoRA with paid evaluator anthropic_api, got: %v", err)
	}
	if mockBackend.called {
		t.Fatal("expected paid promotion evaluator check to fail fast before invoking GPU container")
	}
}
