package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/feedback"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/store"
)

func TestStatelessCIJSONSARIFJUnitDiffOutAndExitCodes(t *testing.T) {
	ctx := context.Background()
	var turnCount atomic.Int32

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"qwen3.5:9b"}]}`))
		case "/v1/chat/completions":
			n := turnCount.Add(1)
			if n == 1 {
				// Agent stages a file edit inside ShadowOverlay!
				_, _ = w.Write([]byte(`{
					"id":"cmpl-ci-1",
					"model":"qwen3.5:9b",
					"choices":[{
						"index":0,
						"message":{
							"role":"assistant",
							"content":"",
							"tool_calls":[{
								"id":"call_1",
								"type":"function",
								"function":{"name":"write_file","arguments":"{\"path\":\"deployment.yaml\",\"content\":\"apiVersion: apps/v1\\nkind: Deployment\\n\"}"}
							}]
						},
						"finish_reason":"tool_calls"
					}],
					"usage":{"prompt_tokens":120,"completion_tokens":35}
				}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"id":"cmpl-ci-2",
				"model":"qwen3.5:9b",
				"choices":[{
					"index":0,
					"message":{"role":"assistant","content":"Detected CRD/deployment drift and staged remediation.\n\n` + "```json\\n{\\\"apiVersion\\\":\\\"galtops.com/v1alpha1\\\",\\\"kind\\\":\\\"InfraFacts\\\",\\\"environment\\\":\\\"ci\\\",\\\"summary\\\":\\\"1 drift item found\\\"}\\n```" + `"},
					"finish_reason":"stop"
				}],
				"usage":{"prompt_tokens":180,"completion_tokens":45}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()

	// Uninitialized config directory -> proves Zero-Init Stateless CI Mode!
	uninitCfgDir := filepath.Join(t.TempDir(), "empty-config")
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "deployment.yaml"), []byte("apiVersion: extensions/v1beta1\nkind: Deployment\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GALT_LOCAL_BASE_URL", mockLLM.URL+"/v1")
	t.Setenv("GALT_LOCAL_MODEL", "qwen3.5:9b")

	repoCarts, err := filepath.Abs("../../cartridges")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Run `--ci --mode shadow --output sarif --report-out ... --diff-out ...`:
	//    - Zero `galt init`
	//    - Zero bytes mutated in workDir
	//    - Pure SARIF 2.1.0 on stdout (progress banners routed strictly to stderr)
	//    - Unified diff written to fix.patch
	//    - Exit code = 3 (ExitDriftOrPolicy)
	sarifReportPath := filepath.Join(t.TempDir(), "audit.sarif")
	diffPatchPath := filepath.Join(t.TempDir(), "fix.patch")

	var stdout, stderr bytes.Buffer
	app := &App{
		Stdin:  strings.NewReader(""), // Must never block or read
		Stdout: &stdout,
		Stderr: &stderr,
	}
	runErr := app.Run(ctx, []string{
		"run",
		"--ci",
		"--config-dir", uninitCfgDir,
		"--cartridges-dir", repoCarts,
		"--tag", "k8s:helm-kustomize",
		"--mode", "shadow",
		"--work-dir", workDir,
		"--output", "sarif",
		"--report-out", sarifReportPath,
		"--diff-out", diffPatchPath,
		"--prompt", "Audit server-side apply CRD drift above 262KiB and stage fix",
	})
	if ResolveExitCode(runErr) != ExitDriftOrPolicy {
		t.Fatalf("expected ExitDriftOrPolicy (%d), got code=%d err=%v\nstderr=%s", ExitDriftOrPolicy, ResolveExitCode(runErr), runErr, stderr.String())
	}

	// Verify stdout is 100% valid SARIF JSON (zero `[prune]` or `[shadow]` text contamination)
	var parsedSARIF sarifLog
	if err := json.Unmarshal(stdout.Bytes(), &parsedSARIF); err != nil {
		t.Fatalf("stdout was not pure SARIF JSON: %v\nstdout:\n%s", err, stdout.String())
	}
	if parsedSARIF.Version != "2.1.0" || len(parsedSARIF.Runs) != 1 || len(parsedSARIF.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF structure: %+v", parsedSARIF)
	}

	// Verify workDir file was NOT modified on disk
	diskBytes, _ := os.ReadFile(filepath.Join(workDir, "deployment.yaml"))
	if !strings.Contains(string(diskBytes), "extensions/v1beta1") {
		t.Fatalf("expected shadow mode to mutate 0 bytes on disk, got %q", string(diskBytes))
	}

	// Verify --diff-out wrote unified git-apply patch
	patchBytes, err := os.ReadFile(diffPatchPath)
	if err != nil || !strings.Contains(string(patchBytes), "--- a/deployment.yaml") || !strings.Contains(string(patchBytes), "+apiVersion: apps/v1") {
		t.Fatalf("expected valid unified diff at %s, got err=%v patch=%q", diffPatchPath, err, string(patchBytes))
	}

	// 2. Test `--output junit` + `--facts` + `--constraints` + `--emit-facts` passing cleanly (ExitOK = 0)
	factsIn := filepath.Join(t.TempDir(), "in-facts.json")
	_ = os.WriteFile(factsIn, []byte(`{"apiVersion":"galtops.com/v1alpha1","kind":"InfraFacts","environment":"staging"}`), 0o600)
	budgetIn := filepath.Join(t.TempDir(), "budget.yaml")
	_ = os.WriteFile(budgetIn, []byte("apiVersion: galtops.com/v1alpha1\nkind: BudgetConstraints\nmonthly_ceiling_usd: 200\n"), 0o600)
	emittedOut := filepath.Join(t.TempDir(), "out-facts.json")

	turnCount.Store(1) // Single-turn completion returning fenced InfraFacts JSON
	stdout.Reset()
	stderr.Reset()
	okErr := app.Run(ctx, []string{
		"run",
		"--ci",
		"--config-dir", uninitCfgDir,
		"--cartridges-dir", repoCarts,
		"--tag", "ops:linux",
		"--facts", factsIn,
		"--constraints", budgetIn,
		"--emit-facts", emittedOut,
		"--output", "junit",
		"--prompt", "Summarize discovered Linux topology",
	})
	if okErr != nil {
		t.Fatalf("expected clean JUnit run (ExitOK), got %v\nstderr=%s", okErr, stderr.String())
	}
	var suites junitTestSuites
	if err := xml.Unmarshal(stdout.Bytes(), &suites); err != nil {
		t.Fatalf("stdout was not pure JUnit XML: %v\nstdout:\n%s", err, stdout.String())
	}
	if len(suites.Suites) != 1 || suites.Suites[0].Failures != 0 {
		t.Fatalf("unexpected JUnit XML suites: %+v", suites)
	}
	if _, err := os.Stat(emittedOut); err != nil {
		t.Fatalf("expected --emit-facts file at %s: %v", emittedOut, err)
	}
}

func TestDoctorFeedbackConsentAndTelemetryOutboxTTL(t *testing.T) {
	ctx := context.Background()
	cfgDir := t.TempDir()
	repoCarts, _ := filepath.Abs("../../cartridges")

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"qwen3.5:9b"}]}`))
		case "/v1/embeddings":
			_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.5,0.5,0.5,0.5]}]}`))
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"id":"c1","model":"qwen3.5:9b","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":50,"completion_tokens":10}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockLLM.Close()

	var receivedFeedback feedback.FeedbackReport
	var receivedBatch feedback.TelemetryBatchRequest
	mockIntake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/feedback":
			_ = json.NewDecoder(r.Body).Decode(&receivedFeedback)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(feedback.FeedbackReceipt{
				Accepted:    true,
				ReportID:    receivedFeedback.ReportID,
				StoragePool: "clean_room_feedback",
				ExpiresAt:   "2027-01-28T17:00:00Z",
			})
		case "/api/v1/telemetry/batch":
			_ = json.NewDecoder(r.Body).Decode(&receivedBatch)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(feedback.TelemetryBatchReceipt{
				Accepted:       true,
				BatchID:        receivedBatch.BatchID,
				EventsIngested: len(receivedBatch.Events),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIntake.Close()

	prevHook := FeedbackTransportHook
	FeedbackTransportHook = &feedback.TransportOptions{AllowTestLoopback: true}
	defer func() { FeedbackTransportHook = prevHook }()

	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	_ = os.WriteFile(provSrc, []byte("version: 1\ndefaults:\n  primary_local: ollama_local\n  embed_provider: ollama_local\n  embed_model: test-emb\n  embed_dim: 4\nproviders:\n  - id: ollama_local\n    kind: local\n    tos_class: open_permissive\n    enabled: true\n    base_url: "+mockLLM.URL+"/v1\n    default_model: qwen3.5:9b\n    embed_model: test-emb\n"), 0o600)

	now := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)
	var out, errBuf bytes.Buffer
	app := &App{
		Stdout:  &out,
		Stderr:  &errBuf,
		NowFunc: func() time.Time { return now },
	}

	// 1. Initialize workspace
	if err := app.Run(ctx, []string{"init", "--config-dir", cfgDir, "--providers", provSrc, "--cartridges-dir", repoCarts, "--no-seed"}); err != nil {
		t.Fatalf("init failed: %v", err)
	}

	// 2. Verify `galt doctor --json` and `galt version --json` report `telemetry_mode: "off"` by default
	out.Reset()
	if err := app.Run(ctx, []string{"doctor", "--json", "--config-dir", cfgDir}); err != nil {
		t.Fatalf("doctor --json failed: %v\n%s", err, out.String())
	}
	var docRep DoctorReport
	if err := json.Unmarshal(out.Bytes(), &docRep); err != nil {
		t.Fatalf("decode DoctorReport: %v", err)
	}
	if !docRep.Healthy || docRep.TelemetryMode != policy.TelemetryModeOff {
		t.Fatalf("expected healthy doctor with telemetry_mode=off, got %+v", docRep)
	}

	// 3. Run a task with telemetry OFF -> 0 events queued in telemetry_outbox!
	out.Reset()
	if err := app.Run(ctx, []string{"run", "--config-dir", cfgDir, "--cartridges-dir", repoCarts, "--tag", "ops:linux", "--no-embed", "--prompt", "Check sysctl with sk-proj-SecretToken1234567890abcdefghijkl"}); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	out.Reset()
	if err := app.Run(ctx, []string{"telemetry", "status", "--json", "--config-dir", cfgDir}); err != nil {
		t.Fatalf("telemetry status failed: %v", err)
	}
	var telStatus TelemetryStatusReport
	_ = json.Unmarshal(out.Bytes(), &telStatus)
	if telStatus.EffectiveMode != "off" || telStatus.QueuedEvents != 0 {
		t.Fatalf("expected 0 queued events when telemetry is off, got %+v", telStatus)
	}

	// 4. Non-interactive `galt feedback submit --last` WITHOUT `--yes`/`--out`/`--dry-run` MUST fail closed (ExitUsage = 2)!
	out.Reset()
	noConsentErr := app.Run(ctx, []string{"feedback", "submit", "--last", "--config-dir", cfgDir, "--url", mockIntake.URL + "/api/v1/feedback"})
	if ResolveExitCode(noConsentErr) != ExitUsage || receivedFeedback.ReportID != "" {
		t.Fatalf("expected headless feedback submit without --yes to fail closed, got err=%v report=%+v", noConsentErr, receivedFeedback)
	}

	// 5. Save offline bundle via `--out`, then upload via `galt feedback send --yes`
	bundleFile := filepath.Join(t.TempDir(), "report.json")
	out.Reset()
	if err := app.Run(ctx, []string{
		"feedback", "submit", "--last",
		"--config-dir", cfgDir,
		"--note", "Token Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD failed",
		"--training-consent",
		"--out", bundleFile,
	}); err != nil {
		t.Fatalf("feedback submit --out failed: %v", err)
	}
	out.Reset()
	if err := app.Run(ctx, []string{"feedback", "send", bundleFile, "--config-dir", cfgDir, "--url", mockIntake.URL + "/api/v1/feedback", "--yes", "--json"}); err != nil {
		t.Fatalf("feedback send failed: %v", err)
	}
	if receivedFeedback.SubmissionChannel != feedback.ChannelCLIJumpboxSend || strings.Contains(receivedFeedback.OperatorNote, "ghp_") {
		t.Fatalf("unexpected received feedback payload: %+v", receivedFeedback)
	}

	// 6. Opt in to `anonymized-metrics`, run a task, verify DO_NOT_TRACK=1 blocks flush, then test TTL expiration & flush!
	out.Reset()
	if err := app.Run(ctx, []string{"telemetry", "enable", "anonymized-metrics", "--retention-days", "7", "--config-dir", cfgDir}); err != nil {
		t.Fatalf("telemetry enable failed: %v", err)
	}
	out.Reset()
	if err := app.Run(ctx, []string{"run", "--config-dir", cfgDir, "--cartridges-dir", repoCarts, "--tag", "ops:containers", "--no-embed", "--prompt", "Inspect Compose healthcheck"}); err != nil {
		t.Fatalf("run with telemetry enabled failed: %v", err)
	}

	// DO_NOT_TRACK=1 must immediately override effective telemetry mode to "off" and refuse network flush!
	t.Setenv("DO_NOT_TRACK", "1")
	dntErr := app.Run(ctx, []string{"telemetry", "flush", "--config-dir", cfgDir, "--url", mockIntake.URL + "/api/v1/telemetry/batch"})
	if ResolveExitCode(dntErr) != ExitDriftOrPolicy || len(receivedBatch.Events) != 0 {
		t.Fatalf("expected DO_NOT_TRACK=1 to block telemetry flush, got err=%v events=%d", dntErr, len(receivedBatch.Events))
	}
	t.Setenv("DO_NOT_TRACK", "")

	// Advance clock by 8 days (> 7-day retention_days) -> `telemetry preview` auto-purges expired events!
	now = now.Add(8 * 24 * time.Hour)
	out.Reset()
	if err := app.Run(ctx, []string{"telemetry", "preview", "--json", "--config-dir", cfgDir}); err != nil {
		t.Fatalf("telemetry preview after TTL expiry failed: %v", err)
	}
	var expiredPreview []feedback.TelemetryEvent
	_ = json.Unmarshal(out.Bytes(), &expiredPreview)
	if len(expiredPreview) != 0 {
		t.Fatalf("expected 8-day-old event to auto-expire under 7d TTL, got %d event(s)", len(expiredPreview))
	}

	// Run one fresh event, flush it, and confirm schema_version=1 receipt + empty outbox after flush!
	if err := app.Run(ctx, []string{"run", "--config-dir", cfgDir, "--cartridges-dir", repoCarts, "--tag", "ops:containers", "--no-embed", "--prompt", "Fresh Compose check"}); err != nil {
		t.Fatalf("fresh run failed: %v", err)
	}
	out.Reset()
	if err := app.Run(ctx, []string{"telemetry", "flush", "--json", "--config-dir", cfgDir, "--url", mockIntake.URL + "/api/v1/telemetry/batch"}); err != nil {
		t.Fatalf("telemetry flush failed: %v", err)
	}
	if receivedBatch.SchemaVersion != 1 || receivedBatch.TelemetryTier != "anonymized-metrics" || len(receivedBatch.Events) != 1 {
		t.Fatalf("unexpected flushed telemetry batch: %+v", receivedBatch)
	}
	if receivedBatch.Events[0].DiagnosticExcerptScrubbed != "" || receivedBatch.PilotOrgTag != "" {
		t.Fatalf("anonymized-metrics privacy invariant violated: %+v", receivedBatch)
	}

	// Confirm store.db migrated cleanly to CurrentSchemaVersion (v5).
	probe := store.ProbeSchemaReadOnly(ctx, filepath.Join(cfgDir, brand.DefaultDBFileName))
	if probe.SchemaVersion == nil || *probe.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("expected store.db schema v%d, got %+v", store.CurrentSchemaVersion, probe)
	}
}
