package feedback

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func TestBuildScrubbedFeedbackReportADR001AndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 29, 17, 0, 0, 0, time.UTC)

	// 1. Clean-room execution: scrubbing strips secrets, default excludes prompt/output/diff, training consent honored.
	cleanExec := store.ExecutionRecord{
		ID:             "exec_clean_1",
		CapabilityTag:  "iac:opentofu",
		ProviderID:     "ollama_local",
		ModelName:      "qwen3.8:27b",
		TOSClass:       provenance.TOSOpenPermissive,
		VerifyStatus:   provenance.VerifyFailed,
		SourceLicense:  "Apache-2.0",
		Trainable:      true,
		PromptText:     "Deploy DB with sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890abcd",
		OutputText:     "Proposed main.tf",
		FailureExcerpt: "Error connecting to postgres://appuser:SuperSecretDBPass99@10.0.0.12:5432/prod",
	}

	rep, err := BuildScrubbedFeedbackReport(BuildFeedbackInput{
		Exec:                     cleanExec,
		OperatorNote:             "Leaked token Bearer ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD in error",
		CleanRoomTrainingConsent: true,
		Now:                      now,
	})
	if err != nil {
		t.Fatalf("BuildScrubbedFeedbackReport failed: %v", err)
	}
	if !rep.Provenance.Trainable || !rep.CleanRoomTrainingConsent {
		t.Fatalf("expected clean-room report to preserve trainable=true & consent=true, got %+v", rep)
	}
	if rep.Diagnostics.PromptScrubbed != "" || rep.Diagnostics.OutputScrubbed != "" || rep.Diagnostics.DiffScrubbed != "" {
		t.Fatalf("expected prompt/output/diff to be empty unless explicitly opted in, got %+v", rep.Diagnostics)
	}
	if strings.Contains(rep.OperatorNote, "ghp_") || strings.Contains(rep.Diagnostics.VerifyExcerptScrubbed, "SuperSecretDBPass99") {
		t.Fatalf("expected secrets to be scrubbed from note & excerpt, got note=%q excerpt=%q", rep.OperatorNote, rep.Diagnostics.VerifyExcerptScrubbed)
	}

	// 2. Commercial or proprietary-tainted execution: training consent MUST be forced false!
	taintedExec := cleanExec
	taintedExec.CommercialCartridgeRef = "cloud-aws-pro@0.2.0"
	taintedRep, err := BuildScrubbedFeedbackReport(BuildFeedbackInput{
		Exec:                     taintedExec,
		CleanRoomTrainingConsent: true,
		Now:                      now,
	})
	if err != nil {
		t.Fatalf("BuildScrubbedFeedbackReport tainted failed: %v", err)
	}
	if taintedRep.Provenance.Trainable || taintedRep.CleanRoomTrainingConsent {
		t.Fatalf("ADR-001 violation: expected commercial-assisted report to force trainable=false & consent=false, got %+v", taintedRep)
	}
}

func TestTelemetryAnonymizedTierStripsExcerptsAndBlocksSSRF(t *testing.T) {
	now := time.Date(2026, 12, 29, 17, 5, 0, 0, time.UTC)
	ev, err := BuildTelemetryEvent(policy.TelemetryModeAnonymizedMetrics, TelemetryEvent{
		CartridgeTag:              "ops:containers",
		CartridgeVersion:          "0.1.0",
		Outcome:                   "verify_failed",
		DiagnosticCode:            "verify_failed",
		DiagnosticExcerptScrubbed: "Exit 1: missing label",
	}, now)
	if err != nil {
		t.Fatalf("BuildTelemetryEvent failed: %v", err)
	}
	if ev.DiagnosticCode != "" || ev.DiagnosticExcerptScrubbed != "" {
		t.Fatalf("expected anonymized-metrics to strip diagnostic_code and diagnostic_excerpt_scrubbed, got %+v", ev)
	}

	// SSRF checks: reject http://, localhost, RFC1918, and IMDS 169.254.169.254
	dummyRep := FeedbackReport{
		SchemaVersion:     WireSchemaVersion,
		ReportID:          "fbk_test_1",
		SubmittedAt:       now.Format(time.RFC3339),
		SubmissionChannel: ChannelCLIDirect,
		OutcomeCategory:   OutcomeVerifyFailed,
	}
	for _, badURL := range []string{
		"http://galtops.com/api/v1/feedback",
		"https://localhost/api/v1/feedback",
		"https://127.0.0.1/api/v1/feedback",
		"https://169.254.169.254/latest/meta-data",
		"https://10.20.30.40/api/v1/feedback",
	} {
		_, sErr := SubmitFeedbackHTTPS(context.Background(), badURL, dummyRep, TransportOptions{})
		if sErr == nil || (!errors.Is(sErr, ErrInsecureScheme) && !errors.Is(sErr, ErrSSRFBlocked)) {
			t.Fatalf("expected SSRF/scheme block on %q, got err=%v", badURL, sErr)
		}
	}

	// DNS rebinding to private IP must also be blocked on direct dials, while corporate HTTPS_PROXY is recognized.
	_, rebindErr := SubmitFeedbackHTTPS(context.Background(), "https://intake.example.com/api/v1/feedback", dummyRep, TransportOptions{
		ProxyFunc: func(*http.Request) (*url.URL, error) { return nil, nil },
		LookupIPFunc: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.50")}, nil
		},
	})
	if !errors.Is(rebindErr, ErrSSRFBlocked) {
		t.Fatalf("expected DNS rebind to RFC1918 to fail with ErrSSRFBlocked, got %v", rebindErr)
	}
}
