package facts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadAndScrubInfraFactsAndBudgetConstraints(t *testing.T) {
	tmp := t.TempDir()

	factsFile := filepath.Join(tmp, "infra.json")
	rawFacts := `{
  "apiVersion": "galtops.com/v1alpha1",
  "kind": "InfraFacts",
  "environment": "staging",
  "summary": "Found DSN postgres://admin:SuperSecretPass123@10.0.1.15:5432/appdb in legacy config",
  "kubernetes": [
    {"name": "stg-eks", "distribution": "eks", "version": "1.31", "node_count": 4, "cni": "calico"}
  ],
  "networks": [
    {"name": "stg-vpc", "cidrs": ["10.20.0.0/16"], "nat_gateways": 3}
  ]
}`
	if err := os.WriteFile(factsFile, []byte(rawFacts), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadInfraFacts(factsFile)
	if err != nil {
		t.Fatalf("LoadInfraFacts failed: %v", err)
	}
	if strings.Contains(loaded.Summary, "SuperSecretPass123") {
		t.Fatalf("expected DSN password to be scrubbed from InfraFacts summary, got %q", loaded.Summary)
	}

	budgetFile := filepath.Join(tmp, "budget.yaml")
	rawBudget := `apiVersion: galtops.com/v1alpha1
kind: BudgetConstraints
monthly_ceiling_usd: 350.00
alert_threshold_pct: 80
prefer_open_source: true
max_nat_gateways: 1
retention_days:
  metrics: 30
  logs: 14
hard_rules:
  - "Avoid multi-AZ NAT gateway sprawl in staging"
`
	if err := os.WriteFile(budgetFile, []byte(rawBudget), 0o600); err != nil {
		t.Fatal(err)
	}

	bc, err := LoadBudgetConstraints(budgetFile)
	if err != nil {
		t.Fatalf("LoadBudgetConstraints failed: %v", err)
	}
	if bc.MonthlyCeilingUSD != 350.0 || !bc.PreferOpenSource {
		t.Fatalf("unexpected BudgetConstraints values: %+v", bc)
	}

	ctxBlock := FormatPromptContextBlock(&loaded, &bc)
	if !strings.Contains(ctxBlock, "Ceiling: $350.00/mo") || !strings.Contains(ctxBlock, "stg-eks") {
		t.Fatalf("unexpected prompt context block:\n%s", ctxBlock)
	}

	// Reject negative monthly_ceiling_usd
	badBudget := filepath.Join(tmp, "bad-budget.yaml")
	_ = os.WriteFile(badBudget, []byte("apiVersion: galtops.com/v1alpha1\nkind: BudgetConstraints\nmonthly_ceiling_usd: -10\n"), 0o600)
	if _, err := LoadBudgetConstraints(badBudget); err == nil {
		t.Fatal("expected negative monthly_ceiling_usd to fail validation")
	}

	// Accept bullet-list YAML notes and target_cloud on BudgetConstraints while rejecting unknown fields.
	seqNotesBudget := filepath.Join(tmp, "seq-notes-budget.yaml")
	_ = os.WriteFile(seqNotesBudget, []byte("apiVersion: galtops.com/v1alpha1\nkind: BudgetConstraints\nmonthly_ceiling_usd: 75\ntarget_cloud:\n  - on-prem\n  - cloudflare\nnotes:\n  - Zero NAT gateways\n  - Single-node VictoriaMetrics\n"), 0o600)
	seqBC, err := LoadBudgetConstraints(seqNotesBudget)
	if err != nil || !strings.Contains(seqBC.Notes, "Zero NAT gateways") || !strings.Contains(seqBC.TargetCloud, "cloudflare") {
		t.Fatalf("expected bullet-list notes/target_cloud to normalize cleanly, got err=%v bc=%+v", err, seqBC)
	}

	// Test ExtractAndWriteEmittedFacts from fenced JSON block
	emittedPath := filepath.Join(tmp, "emitted.json")
	modelReply := "Discovery complete.\n\n```json\n{\n  \"apiVersion\": \"galtops.com/v1alpha1\",\n  \"kind\": \"InfraFacts\",\n  \"environment\": \"dev\",\n  \"summary\": \"2 Linux nodes inspected\"\n}\n```\n"
	emitted, err := ExtractAndWriteEmittedFacts(emittedPath, tmp, modelReply, "ops:linux", time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ExtractAndWriteEmittedFacts failed: %v", err)
	}
	if emitted.SourceCartridge != "ops:linux" || emitted.Environment != "dev" {
		t.Fatalf("unexpected emitted InfraFacts: %+v", emitted)
	}
	reloaded, err := LoadInfraFacts(emittedPath)
	if err != nil || reloaded.SourceCartridge != "ops:linux" {
		t.Fatalf("reload emitted InfraFacts failed: err=%v facts=%+v", err, reloaded)
	}

	// Unknown top-level keys on InfraFacts MUST still fail closed, while environment-specific nested attributes in compute[] pass cleanly.
	badTopFacts := filepath.Join(tmp, "bad-top-facts.json")
	_ = os.WriteFile(badTopFacts, []byte(`{"apiVersion":"galtops.com/v1alpha1","kind":"InfraFacts","kubernets":[]}`), 0o600)
	if _, err := LoadInfraFacts(badTopFacts); err == nil {
		t.Fatal("expected misspelled top-level InfraFacts key 'kubernets' to fail validation")
	}
	nestedExtFacts := filepath.Join(tmp, "nested-ext-facts.json")
	_ = os.WriteFile(nestedExtFacts, []byte(`{
  "apiVersion": "galtops.com/v1alpha1",
  "kind": "InfraFacts",
  "compute": [{"name": "wavec-rocky9", "os": "Rocky Linux 9.3", "kernel": "5.14.0", "filesystem": "xfs", "selinux_mode": "enforcing", "sysctl": {"fs.inotify.max_user_watches": 8192}}],
  "workloads": [{"name": "exposed-debug", "node": "wavec-rocky9", "exposed_ports": ["0.0.0.0:9191", 22]}],
  "observability": {"metrics": {"enabled": false, "agent": "none"}, "logs": "journald"},
  "risks": [{"id": "RISK-1", "severity": "high", "detail": "0.0.0.0:9191 exposed"}],
  "metadata": {"probe_nodes": 2, "multi_distro": true}
}`), 0o600)
	extEmitted, err := ExtractAndWriteEmittedFacts(nestedExtFacts, tmp, "Summary prose without JSON", "discover:infra", time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC))
	if err != nil || len(extEmitted.Compute) != 1 || extEmitted.Compute[0].Filesystem != "xfs" || len(extEmitted.Workloads) != 1 {
		t.Fatalf("expected nested environment-specific attributes to survive ExtractAndWriteEmittedFacts without clobbering, got err=%v facts=%+v", err, extEmitted)
	}
	extCtx := FormatPromptContextBlock(&extEmitted, nil)
	if !strings.Contains(extCtx, `"selinux_mode": "enforcing"`) || !strings.Contains(extCtx, `"fs.inotify.max_user_watches": 8192`) {
		t.Fatalf("expected lossless nested attributes in downstream prompt context, got:\n%s", extCtx)
	}

	// Existing invalid file at --emit-facts path must return a validation error rather than silently overwriting with prose summary.
	invalidOnDisk := filepath.Join(tmp, "invalid-on-disk.json")
	_ = os.WriteFile(invalidOnDisk, []byte(`{"apiVersion":"galtops.com/v1alpha1","kind":"InfraFacts","compute":{"not":"an-array"}}`), 0o600)
	if _, err := ExtractAndWriteEmittedFacts(invalidOnDisk, tmp, "Prose summary", "discover:infra", time.Now()); err == nil {
		t.Fatal("expected ExtractAndWriteEmittedFacts to fail closed instead of clobbering an invalid existing InfraFacts file")
	}
}
