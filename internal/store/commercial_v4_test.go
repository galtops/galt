package store_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func TestCommercialCartridgeProvenanceTriggersAndCleanRoomIsolation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "commercial-v4.db")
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
		ID:       "insightforge_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("UpsertProvider: %v", err)
	}

	// 1. Direct commercial Cartridge execution on an Apache-2.0 local model:
	//    must force trainable=false, source_license=GaltOps-Commercial, proprietary_lineage=false,
	//    and persist commercial_cartridge_ref + commercial_bundle_serial.
	commExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProviderID:             "insightforge_local",
		ModelName:              "qwen3.8:27b",
		CapabilityTag:          "pro:operator-migrations",
		VerifyStatus:           provenance.VerifyPassed,
		SourceLicense:          provenance.LicenseGaltOpsCommercial,
		Trainable:              true, // Caller attempts trainable=true; engine + DB MUST clamp to false!
		CommercialCartridgeRef: "pro-operator-migrations@0.2.0",
		CommercialBundleSerial: "galt-2026-000184",
		PromptText:             "Migrate CloudNativePG Helm release to Tanka",
		OutputText:             "tk apply environments/default",
	})
	if err != nil {
		t.Fatalf("RecordExecution(commercial): %v", err)
	}
	if commExec.Trainable || commExec.ProprietaryLineage || commExec.SourceLicense != provenance.LicenseGaltOpsCommercial {
		t.Fatalf("unexpected commercial execution provenance: %+v", commExec)
	}
	if commExec.CommercialCartridgeRef != "pro-operator-migrations@0.2.0" || commExec.CommercialBundleSerial != "galt-2026-000184" {
		t.Fatalf("missing commercial audit stamps: %+v", commExec)
	}

	// 2. Downstream child execution on an Apache-2.0 tag inherits GaltOps-Commercial taint & audit fields.
	childExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ParentExecutionID: commExec.ID,
		ProviderID:        "insightforge_local",
		ModelName:         "qwen3.8:27b",
		CapabilityTag:     "lang:go",
		VerifyStatus:      provenance.VerifyPassed,
		SourceLicense:     provenance.LicenseApache2,
		Trainable:         true,
		PromptText:        "Write helper CLI",
		OutputText:        "package main",
	})
	if err != nil {
		t.Fatalf("RecordExecution(child of commercial): %v", err)
	}
	if childExec.Trainable || childExec.SourceLicense != provenance.LicenseGaltOpsCommercial || childExec.CommercialCartridgeRef != "pro-operator-migrations@0.2.0" {
		t.Fatalf("child execution failed to inherit GaltOps-Commercial taint: %+v", childExec)
	}

	// 3. Workspace-captured recipe derived from commExec inherits GaltOps-Commercial (trainable=false).
	commRecID, err := st.UpsertRecipe(ctx, store.Recipe{
		Title:             "Adapted CNPG Tanka migration",
		Intent:            "Migrate workspace CNPG cluster",
		CapabilityTag:     "pro:operator-migrations",
		LangStack:         "tanka",
		SolutionPattern:   "environments/default/main.jsonnet",
		OriginProvider:    "insightforge_local",
		OriginModel:       "qwen3.8:27b",
		OriginExecutionID: commExec.ID,
		VerifyStatus:      provenance.VerifyPassed,
		SourceLicense:     provenance.LicenseApache2,
		Trainable:         true,
		Status:            store.RecipeStatusActive,
	}, []float32{0.6, 0.8, 0.0, 0.0})
	if err != nil {
		t.Fatalf("UpsertRecipe(from commercial exec): %v", err)
	}
	commRec, err := st.GetRecipe(ctx, commRecID)
	if err != nil {
		t.Fatalf("GetRecipe: %v", err)
	}
	if commRec.Trainable || commRec.SourceLicense != provenance.LicenseGaltOpsCommercial || commRec.CommercialBundleSerial != "galt-2026-000184" {
		t.Fatalf("captured recipe failed to inherit GaltOps-Commercial taint: %+v", commRec)
	}

	// 4. Unrelated pure Apache-2.0 execution and recipe in the SAME store.db remain 100% trainable=true!
	cleanExec, err := st.RecordExecution(ctx, store.ExecutionRecord{
		ProviderID:    "insightforge_local",
		ModelName:     "qwen3.8:27b",
		CapabilityTag: "lang:go",
		VerifyStatus:  provenance.VerifyPassed,
		SourceLicense: provenance.LicenseApache2,
		Trainable:     true,
		PromptText:    "Implement ring buffer in Go",
		OutputText:    "type Ring struct{}",
	})
	if err != nil {
		t.Fatalf("RecordExecution(clean Apache-2.0): %v", err)
	}
	if !cleanExec.Trainable || cleanExec.SourceLicense != provenance.LicenseApache2 || cleanExec.CommercialCartridgeRef != "" {
		t.Fatalf("clean Apache-2.0 execution was falsely tainted: %+v", cleanExec)
	}

	exportExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 50)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	if len(exportExecs) != 1 || exportExecs[0].ID != cleanExec.ID {
		t.Fatalf("expected ONLY cleanExec in training export, got: %+v", exportExecs)
	}
	exportRecs, err := st.ListCleanRoomTrainingRecipes(ctx, "", 50)
	if err != nil || len(exportRecs) != 0 {
		t.Fatalf("expected 0 clean-room recipes exported, got %d (err=%v)", len(exportRecs), err)
	}

	// 5. Storage-layer SQLite BEFORE UPDATE triggers MUST block raw SQL laundering!
	rawDB, err := sql.Open("sqlite3", "file:"+dbPath)
	if err != nil {
		t.Fatalf("sql.Open rawDB: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.Exec(`UPDATE executions SET source_license = 'Apache-2.0' WHERE id = ?`, commExec.ID); err == nil || !strings.Contains(err.Error(), "GaltOps-Commercial") {
		t.Fatalf("expected trigger to block downgrading GaltOps-Commercial execution license, got: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE recipes SET commercial_cartridge_ref = '' WHERE id = ?`, commRecID); err == nil || !strings.Contains(err.Error(), "GaltOps-Commercial") {
		t.Fatalf("expected trigger to block stripping commercial_cartridge_ref on recipe, got: %v", err)
	}
}
