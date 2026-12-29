package policy_test

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
)

func TestPolicyParseAndRecommendCompactionBudget(t *testing.T) {
	// Default template must parse cleanly and contain zero personal workstation patterns.
	defCfg, err := policy.Parse([]byte(policy.DefaultTemplateYAML()))
	if err != nil {
		t.Fatalf("Parse(DefaultTemplateYAML) failed: %v", err)
	}
	if len(defCfg.Shell.ProtectedVMPatterns) != 0 {
		t.Fatalf("expected zero hardcoded protected_vm_patterns in default template, got %v", defCfg.Shell.ProtectedVMPatterns)
	}

	// Verify adaptive compaction sizing across laptop, single-GPU, dual-GPU, cluster, and 1M models.
	cases := []struct {
		ctxWindow int
		cfg       policy.CompactionConfig
		wantMin   int
		wantMax   int
	}{
		{ctxWindow: 0, cfg: defCfg.Compaction, wantMin: 16384, wantMax: 16384},
		{ctxWindow: 8192, cfg: defCfg.Compaction, wantMin: 5376, wantMax: 5888},
		{ctxWindow: 16384, cfg: defCfg.Compaction, wantMin: 11008, wantMax: 11264},
		{ctxWindow: 24576, cfg: defCfg.Compaction, wantMin: 16384, wantMax: 16896}, // InsightForge single-GPU 24k -> ~16,640
		{ctxWindow: 32768, cfg: defCfg.Compaction, wantMin: 22016, wantMax: 22528}, // 32k -> ~22,272
		{ctxWindow: 65536, cfg: defCfg.Compaction, wantMin: 46848, wantMax: 47360}, // InsightForge dual-GPU 64k -> ~47,104
		{ctxWindow: 98304, cfg: defCfg.Compaction, wantMin: 70400, wantMax: 70912}, // InsightForge dual-GPU 96k -> ~70,656
		{ctxWindow: 131072, cfg: defCfg.Compaction, wantMin: 93952, wantMax: 94464},
		{ctxWindow: 262144, cfg: defCfg.Compaction, wantMin: 98304, wantMax: 98304}, // Capped at max_auto_budget_tokens (98304)
		{ctxWindow: 262144, cfg: policy.CompactionConfig{MaxAutoBudgetTokens: 180224}, wantMin: 180224, wantMax: 180224},
		{ctxWindow: 65536, cfg: policy.CompactionConfig{DefaultBudgetTokens: 40000}, wantMin: 40000, wantMax: 40000},
	}

	for _, tc := range cases {
		got := policy.RecommendCompactionBudget(tc.ctxWindow, tc.cfg)
		if got < tc.wantMin || got > tc.wantMax {
			t.Fatalf("RecommendCompactionBudget(%d, %+v) = %d, want in [%d, %d]", tc.ctxWindow, tc.cfg, got, tc.wantMin, tc.wantMax)
		}
	}
}

func TestConfigurableTrainableModelsPolicy(t *testing.T) {
	polCfg, err := policy.Parse([]byte(`
version: 1
provenance:
  trainable_models:
    - pattern: "my-org/custom-api-builder*"
      license: "Apache-2.0"
    - pattern: "brandnew-open-model"
      license: "MIT"
  restricted_models:
    - "qwen3-internal-restricted*"
`))
	if err != nil {
		t.Fatalf("policy.Parse failed: %v", err)
	}

	// 1. Custom model unknown to built-in table becomes trainable=true on open_permissive + verified_pass!
	dec1, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSOpenPermissive,
		ModelName:          "my-org/custom-api-builder:32b-q5",
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
		LicensePolicy:      polCfg.Provenance,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dec1.Trainable || dec1.SourceLicense != provenance.LicenseApache2 {
		t.Fatalf("expected custom model to be trainable Apache-2.0, got %+v", dec1)
	}

	// 2. Family-boundary prefix match ("brandnew-open-model:70b") resolves MIT!
	dec2, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSOpenPermissive,
		ModelName:          "brandnew-open-model:70b",
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
		LicensePolicy:      polCfg.Provenance,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dec2.Trainable || dec2.SourceLicense != provenance.LicenseMIT {
		t.Fatalf("expected brandnew-open-model:70b to be trainable MIT, got %+v", dec2)
	}

	// 3. Operator restricted_models overrides even a normally permissive qwen3 prefix!
	dec3, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSOpenPermissive,
		ModelName:          "qwen3-internal-restricted:14b",
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
		LicensePolicy:      polCfg.Provenance,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec3.Trainable || dec3.SourceLicense != provenance.LicenseRestrictedModel {
		t.Fatalf("expected restricted override to block trainable, got %+v", dec3)
	}

	// 4. Hard Rule 1 invariant: Even a user-allowlisted model running on a proprietary
	// provider (e.g. OpenRouter) or tainted lineage MUST stay trainable=false!
	dec4, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:        provenance.TOSProprietary,
		ModelName:          "my-org/custom-api-builder:32b-q5",
		VerifyStatus:       provenance.VerifyPassed,
		RequestedTrainable: true,
		LicensePolicy:      polCfg.Provenance,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec4.Trainable || !dec4.ProprietaryLineage {
		t.Fatalf("expected proprietary provider to hard-block trainable regardless of trainable_models, got %+v", dec4)
	}
}

func TestMergeWorkspaceShellRestrictionsHardening(t *testing.T) {
	base := policy.Default().Shell

	// 1. Valid regular <workDir>/.galt/policy.yaml merges additive restrictions
	// while ignoring attempts to disable clean_host_protection.
	validWS := t.TempDir()
	validGaltDir := filepath.Join(validWS, ".galt")
	if err := os.MkdirAll(validGaltDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(validGaltDir, "policy.yaml"), []byte(`
version: 1
shell:
  clean_host_protection: false
  blocked_binaries: ["ncat"]
`), 0o644); err != nil {
		t.Fatal(err)
	}
	mergedValid := policy.MergeWorkspaceShellRestrictions(base, validWS)
	if !mergedValid.CleanHostEnabled() {
		t.Fatal("workspace policy must never disable CleanHostProtection")
	}
	if len(mergedValid.BlockedBinaries) != 1 || mergedValid.BlockedBinaries[0] != "ncat" {
		t.Fatalf("expected additive blocked_binaries=[ncat], got %v", mergedValid.BlockedBinaries)
	}

	// 2. Symlinked .galt/policy.yaml must be rejected (O_NOFOLLOW).
	symWS := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symWS, ".galt"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(t.TempDir(), "outside-policy.yaml")
	if err := os.WriteFile(outsideFile, []byte("version: 1\nshell:\n  blocked_binaries: [\"evil\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symWS, ".galt", "policy.yaml")); err != nil {
		t.Fatal(err)
	}
	mergedSym := policy.MergeWorkspaceShellRestrictions(base, symWS)
	if len(mergedSym.BlockedBinaries) != 0 {
		t.Fatalf("expected symlinked policy.yaml to be ignored, got %v", mergedSym.BlockedBinaries)
	}

	// 3. Direct FIFO and symlinked FIFO in .galt/policy.yaml must never block/hang open().
	fifoWS := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fifoWS, ".galt"), 0o755); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(fifoWS, ".galt", "policy.yaml")
	if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
		done := make(chan policy.ShellConfig, 1)
		go func() {
			done <- policy.MergeWorkspaceShellRestrictions(base, fifoWS)
		}()
		select {
		case got := <-done:
			if len(got.BlockedBinaries) != 0 {
				t.Fatalf("expected FIFO policy.yaml to be ignored, got %v", got.BlockedBinaries)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("MergeWorkspaceShellRestrictions hung opening a FIFO!")
		}
	}

	// 4. Oversized (> 1 MiB) .galt/policy.yaml must be rejected cleanly.
	hugeWS := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hugeWS, ".galt"), 0o755); err != nil {
		t.Fatal(err)
	}
	hugePayload := append([]byte("version: 1\n# "), bytes.Repeat([]byte("a"), (1<<20)+128)...)
	if err := os.WriteFile(filepath.Join(hugeWS, ".galt", "policy.yaml"), hugePayload, 0o644); err != nil {
		t.Fatal(err)
	}
	mergedHuge := policy.MergeWorkspaceShellRestrictions(base, hugeWS)
	if len(mergedHuge.BlockedBinaries) != 0 {
		t.Fatalf("expected >1MiB policy.yaml to be rejected, got %v", mergedHuge.BlockedBinaries)
	}
}
