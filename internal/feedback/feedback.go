// Package feedback implements Galt's consent-first bad-outcome diagnostic
// reporting (`POST /api/v1/feedback`) and opt-in anonymized / pilot telemetry
// batching (`POST /api/v1/telemetry/batch`) with strict `schema_version: 1`
// wire parity, deterministic secret/path scrubbing, SSRF-safe HTTPS transport,
// and ADR-001 clean-room provenance isolation.
package feedback

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/store"
)

const (
	// WireSchemaVersion is the v1 contract shared with galtops.com intake endpoints.
	WireSchemaVersion = 1

	maxFeedbackPayloadBytes  = 250 << 10 // 250 KiB client ceiling (under 256 KiB server cap)
	maxTelemetryBatchEvents  = 100
	maxIntakeResponseBytes   = 64 << 10
	defaultIntakeHTTPTimeout = 20 * time.Second
	maxIntakeRedirects       = 2
)

// Submission channel constants for `POST /api/v1/feedback`.
const (
	ChannelCLIDirect       = "cli_direct"
	ChannelCLIJumpboxSend  = "cli_jumpbox_send"
	ChannelWebAirgapUpload = "web_airgap_upload"
)

// Outcome category constants for `POST /api/v1/feedback`.
const (
	OutcomeVerifyFailed      = "verify_failed"
	OutcomeShadowRejected    = "shadow_rejected"
	OutcomeMaxTurnsExhausted = "max_turns_exhausted"
	OutcomeBadAnswer         = "bad_answer"
	OutcomeToolError         = "tool_error"
	OutcomeEscalationFailure = "escalation_failure"
	OutcomeOther             = "other"
)

var (
	ErrSSRFBlocked    = errors.New("feedback transport: target host/IP blocked by SSRF security policy")
	ErrInsecureScheme = errors.New("feedback transport: https:// scheme is required")
)

// FeedbackProvenance carries immutable ADR-001 provenance stamps so the backend
// physically partitions `clean_room_feedback` vs `diagnostic_only_feedback`.
type FeedbackProvenance struct {
	TOSClass               string `json:"tos_class"`
	ProprietaryLineage     bool   `json:"proprietary_lineage"`
	SourceLicense          string `json:"source_license"`
	CommercialCartridgeRef string `json:"commercial_cartridge_ref"`
	BundleSerial           string `json:"bundle_serial"`
	Trainable              bool   `json:"trainable"`
}

// FeedbackExecution summarizes the execution metadata for a feedback report.
type FeedbackExecution struct {
	ExecutionID            string `json:"execution_id"`
	CartridgeName          string `json:"cartridge_name"`
	CartridgeTag           string `json:"cartridge_tag"`
	CartridgeVersion       string `json:"cartridge_version"`
	ExecutionMode          string `json:"execution_mode"`
	ProviderKind           string `json:"provider_kind"`
	ProviderBackend        string `json:"provider_backend"`
	ModelName              string `json:"model_name"`
	Escalated              bool   `json:"escalated"`
	TurnCount              int    `json:"turn_count"`
	LatencyMS              int64  `json:"latency_ms"`
	PromptTokens           int    `json:"prompt_tokens"`
	CachedTokens           int    `json:"cached_tokens"`
	OutputTokens           int    `json:"output_tokens"`
	PatternsScrubbedClient int    `json:"patterns_scrubbed_client"`
	SensitiveReadsBlocked  int    `json:"sensitive_reads_blocked"`
}

// FeedbackToolStep records a non-sensitive tool-call status step.
type FeedbackToolStep struct {
	Turn      int    `json:"turn"`
	Tool      string `json:"tool"`
	Status    string `json:"status"`
	ErrorCode string `json:"error_code,omitempty"`
}

// FeedbackDiagnostics carries deterministically scrubbed failure excerpts and
// strictly opt-in prompt/output/diff snippets (empty by default).
type FeedbackDiagnostics struct {
	VerifyStatus          string             `json:"verify_status"`
	VerifyCommand         string             `json:"verify_command"`
	VerifyExitCode        int                `json:"verify_exit_code"`
	VerifyExcerptScrubbed string             `json:"verify_excerpt_scrubbed"`
	ToolTraceSummary      []FeedbackToolStep `json:"tool_trace_summary"`
	PromptScrubbed        string             `json:"prompt_scrubbed"`
	OutputScrubbed        string             `json:"output_scrubbed"`
	DiffScrubbed          string             `json:"diff_scrubbed"`
}

// FeedbackReport is the `schema_version: 1` JSON payload sent to `POST /api/v1/feedback`
// or written locally via `galt feedback submit --out report.json`.
type FeedbackReport struct {
	SchemaVersion            int                 `json:"schema_version"`
	ReportID                 string              `json:"report_id"`
	SubmittedAt              string              `json:"submitted_at"`
	SubmissionChannel        string              `json:"submission_channel"`
	GaltVersion              string              `json:"galt_version"`
	Platform                 string              `json:"platform"`
	OutcomeCategory          string              `json:"outcome_category"`
	OperatorNote             string              `json:"operator_note"`
	CleanRoomTrainingConsent bool                `json:"clean_room_training_consent"`
	Provenance               FeedbackProvenance  `json:"provenance"`
	Execution                FeedbackExecution   `json:"execution"`
	Diagnostics              FeedbackDiagnostics `json:"diagnostics"`
}

// FeedbackReceipt models the `201 Created` / `200 OK` response from `POST /api/v1/feedback`.
type FeedbackReceipt struct {
	Accepted               bool   `json:"accepted"`
	ReportID               string `json:"report_id"`
	Deduplicated           bool   `json:"deduplicated"`
	StoragePool            string `json:"storage_pool"`
	ServerPatternsScrubbed int    `json:"server_patterns_scrubbed"`
	ExpiresAt              string `json:"expires_at,omitempty"`
}

// BuildFeedbackInput supplies execution context and explicit operator opt-in flags.
type BuildFeedbackInput struct {
	Exec                     store.ExecutionRecord
	CartridgeName            string
	CartridgeVersion         string
	ExecutionMode            string
	ProviderKind             string
	ProviderBackend          string
	Escalated                bool
	TurnCount                int
	SensitiveReadsBlocked    int
	VerifyCommand            string
	VerifyExitCode           int
	ToolTrace                []FeedbackToolStep
	OutcomeCategory          string
	OperatorNote             string
	IncludePrompt            bool
	IncludeOutput            bool
	IncludeDiff              bool
	RawDiff                  string
	CleanRoomTrainingConsent bool
	SubmissionChannel        string
	Now                      time.Time
}

// NormalizeOutcomeCategory validates or infers a canonical feedback outcome category.
func NormalizeOutcomeCategory(raw string, verifyStatus provenance.VerifyStatus) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		if verifyStatus == provenance.VerifyFailed {
			return OutcomeVerifyFailed, nil
		}
		return OutcomeBadAnswer, nil
	}
	switch trimmed {
	case OutcomeVerifyFailed, OutcomeShadowRejected, OutcomeMaxTurnsExhausted,
		OutcomeBadAnswer, OutcomeToolError, OutcomeEscalationFailure, OutcomeOther:
		return trimmed, nil
	default:
		return "", fmt.Errorf(
			"unsupported --category %q (expected verify_failed, shadow_rejected, max_turns_exhausted, bad_answer, tool_error, escalation_failure, or other)",
			raw,
		)
	}
}

// BuildScrubbedFeedbackReport constructs a deterministically scrubbed, size-bounded
// `schema_version: 1` FeedbackReport enforcing ADR-001 clean-room eligibility.
func BuildScrubbedFeedbackReport(in BuildFeedbackInput) (FeedbackReport, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cat, err := NormalizeOutcomeCategory(in.OutcomeCategory, in.Exec.VerifyStatus)
	if err != nil {
		return FeedbackReport{}, err
	}
	channel := strings.TrimSpace(in.SubmissionChannel)
	if channel == "" {
		channel = ChannelCLIDirect
	}

	totalScrubbed := 0
	scrubField := func(raw string, maxBytes int) string {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return ""
		}
		clean, n := pruner.SanitizeContextText(trimmed)
		totalScrubbed += n
		clean = scrubLocalHomePaths(clean)
		if maxBytes > 0 && len(clean) > maxBytes {
			clean = clean[:maxBytes] + "\n...[truncated]"
		}
		return clean
	}

	noteClean := scrubField(in.OperatorNote, 4096)
	verifyExcerptClean := scrubField(in.Exec.FailureExcerpt, 16384)
	var promptClean, outputClean, diffClean string
	if in.IncludePrompt {
		promptClean = scrubField(in.Exec.PromptText, 32768)
	}
	if in.IncludeOutput {
		outputClean = scrubField(in.Exec.OutputText, 49152)
	}
	if in.IncludeDiff {
		diffClean = scrubField(in.RawDiff, 65536)
	}

	// Enforce ADR-001 clean-room eligibility before setting clean_room_training_consent.
	isCleanRoomEligible := in.Exec.Trainable &&
		in.Exec.TOSClass == provenance.TOSOpenPermissive &&
		!in.Exec.ProprietaryLineage &&
		strings.TrimSpace(in.Exec.CommercialCartridgeRef) == ""
	consent := in.CleanRoomTrainingConsent && isCleanRoomEligible

	bi := brand.ResolveBuildInfo()
	cartName := strings.TrimSpace(in.CartridgeName)
	if cartName == "" {
		cartName = strings.ReplaceAll(strings.TrimSpace(in.Exec.CapabilityTag), ":", "-")
	}
	cartVer := strings.TrimSpace(in.CartridgeVersion)
	if cartVer == "" {
		cartVer = "0.1.0"
	}
	execMode := strings.TrimSpace(in.ExecutionMode)
	if execMode == "" {
		execMode = "apply"
	}
	provKind := strings.TrimSpace(in.ProviderKind)
	if provKind == "" {
		provKind = "local"
	}
	turns := in.TurnCount
	if turns <= 0 {
		turns = 1
	}
	trace := in.ToolTrace
	if trace == nil {
		trace = []FeedbackToolStep{}
	}
	verStatus := string(in.Exec.VerifyStatus)
	if verStatus == "" {
		verStatus = string(provenance.VerifyNotRun)
	}
	verExitCode := in.VerifyExitCode
	if verExitCode == 0 && in.Exec.VerifyStatus == provenance.VerifyFailed {
		verExitCode = 1
	}

	rep := FeedbackReport{
		SchemaVersion:            WireSchemaVersion,
		ReportID:                 newPrefixedUUID("fbk_"),
		SubmittedAt:              now.Format(time.RFC3339),
		SubmissionChannel:        channel,
		GaltVersion:              bi.Version,
		Platform:                 runtime.GOOS + "/" + runtime.GOARCH,
		OutcomeCategory:          cat,
		OperatorNote:             noteClean,
		CleanRoomTrainingConsent: consent,
		Provenance: FeedbackProvenance{
			TOSClass:               string(in.Exec.TOSClass),
			ProprietaryLineage:     in.Exec.ProprietaryLineage,
			SourceLicense:          in.Exec.SourceLicense,
			CommercialCartridgeRef: in.Exec.CommercialCartridgeRef,
			BundleSerial:           in.Exec.CommercialBundleSerial,
			Trainable:              isCleanRoomEligible,
		},
		Execution: FeedbackExecution{
			ExecutionID:            in.Exec.ID,
			CartridgeName:          cartName,
			CartridgeTag:           in.Exec.CapabilityTag,
			CartridgeVersion:       cartVer,
			ExecutionMode:          execMode,
			ProviderKind:           provKind,
			ProviderBackend:        strings.TrimSpace(in.ProviderBackend),
			ModelName:              in.Exec.ModelName,
			Escalated:              in.Escalated || in.Exec.TaskTier == "escalated",
			TurnCount:              turns,
			LatencyMS:              in.Exec.LatencyMS,
			PromptTokens:           in.Exec.PromptTokens,
			CachedTokens:           in.Exec.CachedTokens,
			OutputTokens:           in.Exec.OutputTokens,
			PatternsScrubbedClient: totalScrubbed,
			SensitiveReadsBlocked:  in.SensitiveReadsBlocked,
		},
		Diagnostics: FeedbackDiagnostics{
			VerifyStatus:          verStatus,
			VerifyCommand:         scrubField(in.VerifyCommand, 512),
			VerifyExitCode:        verExitCode,
			VerifyExcerptScrubbed: verifyExcerptClean,
			ToolTraceSummary:      trace,
			PromptScrubbed:        promptClean,
			OutputScrubbed:        outputClean,
			DiffScrubbed:          diffClean,
		},
	}

	if err := rep.ValidateAndRescrub(); err != nil {
		return FeedbackReport{}, err
	}
	return rep, nil
}

// ValidateAndRescrub validates a FeedbackReport (e.g. loaded via `galt feedback send report.json`),
// runs a defensive second-pass secret scrub, and checks the 250 KiB payload ceiling.
func (r *FeedbackReport) ValidateAndRescrub() error {
	if r == nil {
		return errors.New("feedback: nil report")
	}
	if r.SchemaVersion != WireSchemaVersion {
		return fmt.Errorf("feedback: unsupported schema_version %d (expected %d)", r.SchemaVersion, WireSchemaVersion)
	}
	if strings.TrimSpace(r.ReportID) == "" {
		return errors.New("feedback: report_id is required")
	}
	switch r.SubmissionChannel {
	case ChannelCLIDirect, ChannelCLIJumpboxSend, ChannelWebAirgapUpload:
	default:
		return fmt.Errorf("feedback: invalid submission_channel %q", r.SubmissionChannel)
	}
	if _, err := NormalizeOutcomeCategory(r.OutcomeCategory, provenance.VerifyNotRun); err != nil {
		return err
	}
	if r.Diagnostics.ToolTraceSummary == nil {
		r.Diagnostics.ToolTraceSummary = []FeedbackToolStep{}
	}

	extraScrubbed := 0
	rescrub := func(s string) string {
		if s == "" {
			return ""
		}
		clean, n := pruner.SanitizeContextText(s)
		extraScrubbed += n
		return scrubLocalHomePaths(clean)
	}
	r.OperatorNote = rescrub(r.OperatorNote)
	r.Diagnostics.VerifyCommand = rescrub(r.Diagnostics.VerifyCommand)
	r.Diagnostics.VerifyExcerptScrubbed = rescrub(r.Diagnostics.VerifyExcerptScrubbed)
	r.Diagnostics.PromptScrubbed = rescrub(r.Diagnostics.PromptScrubbed)
	r.Diagnostics.OutputScrubbed = rescrub(r.Diagnostics.OutputScrubbed)
	r.Diagnostics.DiffScrubbed = rescrub(r.Diagnostics.DiffScrubbed)
	r.Execution.PatternsScrubbedClient += extraScrubbed

	// Re-enforce ADR-001 taint rule.
	if !r.Provenance.Trainable ||
		r.Provenance.TOSClass != string(provenance.TOSOpenPermissive) ||
		r.Provenance.ProprietaryLineage ||
		strings.TrimSpace(r.Provenance.CommercialCartridgeRef) != "" {
		r.Provenance.Trainable = false
		r.CleanRoomTrainingConsent = false
	}

	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("feedback: marshal validation failed: %w", err)
	}
	if len(raw) > maxFeedbackPayloadBytes {
		return fmt.Errorf("feedback: serialized report (%d bytes) exceeds %d-byte limit", len(raw), maxFeedbackPayloadBytes)
	}
	return nil
}

// LoadFeedbackReportFile reads and strictly validates a saved `report.json` bundle.
func LoadFeedbackReportFile(path string) (FeedbackReport, error) {
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return FeedbackReport{}, fmt.Errorf("open feedback bundle %q: %w", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxFeedbackPayloadBytes+1024))
	if err != nil {
		return FeedbackReport{}, fmt.Errorf("read feedback bundle %q: %w", path, err)
	}
	if len(raw) > maxFeedbackPayloadBytes {
		return FeedbackReport{}, fmt.Errorf("feedback bundle %q exceeds %d-byte ceiling", path, maxFeedbackPayloadBytes)
	}
	var rep FeedbackReport
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return FeedbackReport{}, fmt.Errorf("parse feedback bundle %q: %w", path, err)
	}
	if err := rep.ValidateAndRescrub(); err != nil {
		return FeedbackReport{}, err
	}
	return rep, nil
}

// TelemetryEvent is one queued item in `POST /api/v1/telemetry/batch` (`events[]`).
type TelemetryEvent struct {
	EventID                   string `json:"event_id"`
	OccurredAt                string `json:"occurred_at"`
	CartridgeTag              string `json:"cartridge_tag"`
	CartridgeVersion          string `json:"cartridge_version"`
	IsCommercialCartridge     bool   `json:"is_commercial_cartridge"`
	ExecutionMode             string `json:"execution_mode"`
	ProviderKind              string `json:"provider_kind"`
	ProviderBackend           string `json:"provider_backend"`
	ModelFamily               string `json:"model_family"`
	Outcome                   string `json:"outcome"`
	VerifyStatus              string `json:"verify_status"`
	Escalated                 bool   `json:"escalated"`
	TurnCount                 int    `json:"turn_count"`
	LatencyMS                 int64  `json:"latency_ms"`
	PromptTokens              int    `json:"prompt_tokens"`
	CachedTokens              int    `json:"cached_tokens"`
	OutputTokens              int    `json:"output_tokens"`
	CacheHitCount             int    `json:"cache_hit_count"`
	TopRRFBucket              string `json:"top_rrf_bucket"`
	SensitiveReadsBlocked     int    `json:"sensitive_reads_blocked"`
	DiagnosticCode            string `json:"diagnostic_code"`
	DiagnosticExcerptScrubbed string `json:"diagnostic_excerpt_scrubbed"`
}

// TelemetryBatchRequest is the `schema_version: 1` JSON payload sent to `POST /api/v1/telemetry/batch`.
type TelemetryBatchRequest struct {
	SchemaVersion   int              `json:"schema_version"`
	BatchID         string           `json:"batch_id"`
	SentAt          string           `json:"sent_at"`
	CohortInstallID string           `json:"cohort_install_id"`
	TelemetryTier   string           `json:"telemetry_tier"`
	PilotOrgTag     string           `json:"pilot_org_tag"`
	GaltVersion     string           `json:"galt_version"`
	Platform        string           `json:"platform"`
	Events          []TelemetryEvent `json:"events"`
}

// TelemetryBatchReceipt models the `202 Accepted` response from `POST /api/v1/telemetry/batch`.
type TelemetryBatchReceipt struct {
	Accepted           bool   `json:"accepted"`
	BatchID            string `json:"batch_id"`
	EventsIngested     int    `json:"events_ingested"`
	EventsDeduplicated int    `json:"events_deduplicated"`
}

// ClassifyTopRRFBucket buckets top hybrid RRF scores without leaking exact corpus geometry.
func ClassifyTopRRFBucket(topRRF float64, hitCount int) string {
	switch {
	case hitCount <= 0 || topRRF <= 0:
		return "none"
	case topRRF >= 0.030:
		return "ge_0.030"
	case topRRF >= 0.016:
		return "0.016_to_0.029"
	default:
		return "lt_0.016"
	}
}

// BuildTelemetryEvent constructs a privacy-enforced TelemetryEvent for the active opt-in tier.
func BuildTelemetryEvent(tier string, ev TelemetryEvent, now time.Time) (TelemetryEvent, error) {
	normTier, err := policy.NormalizeTelemetryMode(tier)
	if err != nil || normTier == policy.TelemetryModeOff {
		return TelemetryEvent{}, errors.New("telemetry is disabled")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if strings.TrimSpace(ev.EventID) == "" {
		ev.EventID = newPrefixedUUID("tev_")
	}
	if strings.TrimSpace(ev.OccurredAt) == "" {
		ev.OccurredAt = now.Format(time.RFC3339)
	}
	if normTier == policy.TelemetryModeAnonymizedMetrics {
		// Tier Privacy Invariant: anonymized-metrics is provably free of diagnostic text excerpts.
		ev.DiagnosticCode = ""
		ev.DiagnosticExcerptScrubbed = ""
	} else {
		cleanExcerpt, _ := pruner.SanitizeContextText(strings.TrimSpace(ev.DiagnosticExcerptScrubbed))
		cleanExcerpt = scrubLocalHomePaths(cleanExcerpt)
		if len(cleanExcerpt) > 512 {
			cleanExcerpt = cleanExcerpt[:512]
		}
		ev.DiagnosticExcerptScrubbed = cleanExcerpt
	}
	return ev, nil
}

// ReadCohortInstallID reads an existing `cohort_install_id` if present without creating one.
func ReadCohortInstallID(configDir string) string {
	if strings.TrimSpace(configDir) == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(configDir, brand.DefaultCohortInstallIDFileName))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// EnsureOrRotateCohortInstallID returns (or generates/rotates) the 0600 random UUID
// stored at `<configDir>/cohort_install_id`. Never derives from hostname, MAC, or machine-id.
func EnsureOrRotateCohortInstallID(configDir string, rotate bool) (string, error) {
	trimmedDir := strings.TrimSpace(configDir)
	if trimmedDir == "" {
		return "", errors.New("telemetry: config directory is required")
	}
	if err := os.MkdirAll(trimmedDir, 0o700); err != nil {
		return "", err
	}
	idPath := filepath.Join(trimmedDir, brand.DefaultCohortInstallIDFileName)
	if !rotate {
		if existing := ReadCohortInstallID(trimmedDir); existing != "" {
			return existing, nil
		}
	}
	newID := newRawUUIDv4()
	if err := os.WriteFile(idPath, []byte(newID+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %q: %w", idPath, err)
	}
	return newID, nil
}

// TransportOptions configures SSRF-safe HTTPS delivery (with unit-test override seams).
type TransportOptions struct {
	BearerToken       string
	TLSClientConfig   *tls.Config
	ProxyFunc         func(*http.Request) (*url.URL, error)
	LookupIPFunc      func(ctx context.Context, host string) ([]netip.Addr, error)
	DialOverride      func(ctx context.Context, network, addr string) (net.Conn, error)
	AllowTestLoopback bool
}

// SubmitFeedbackHTTPS POSTs a validated FeedbackReport to targetURL over SSRF-safe HTTPS.
func SubmitFeedbackHTTPS(ctx context.Context, targetURL string, rep FeedbackReport, opts TransportOptions) (FeedbackReceipt, error) {
	if err := rep.ValidateAndRescrub(); err != nil {
		return FeedbackReceipt{}, err
	}
	if strings.TrimSpace(targetURL) == "" {
		targetURL = brand.DefaultFeedbackURL
	}
	if err := validateTargetURL(targetURL, opts.AllowTestLoopback); err != nil {
		return FeedbackReceipt{}, err
	}
	bodyBytes, err := json.Marshal(rep)
	if err != nil {
		return FeedbackReceipt{}, err
	}

	client := newSafeHTTPSClient(opts)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return FeedbackReceipt{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", rep.ReportID)
	req.Header.Set("User-Agent", brand.AppName+"/"+brand.ResolveBuildInfo().Version)
	if tok := strings.TrimSpace(opts.BearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return FeedbackReceipt{}, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxIntakeResponseBytes))
	if err != nil {
		return FeedbackReceipt{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return FeedbackReceipt{}, fmt.Errorf("feedback endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var receipt FeedbackReceipt
	if err := json.Unmarshal(respBody, &receipt); err != nil {
		return FeedbackReceipt{}, fmt.Errorf("decode feedback receipt: %w", err)
	}
	return receipt, nil
}

// FlushTelemetryBatchHTTPS POSTs up to 100 queued opt-in telemetry events to targetURL.
func FlushTelemetryBatchHTTPS(ctx context.Context, targetURL string, batch TelemetryBatchRequest, opts TransportOptions) (TelemetryBatchReceipt, error) {
	normTier, err := policy.NormalizeTelemetryMode(batch.TelemetryTier)
	if err != nil || normTier == policy.TelemetryModeOff {
		return TelemetryBatchReceipt{}, errors.New("telemetry is disabled")
	}
	if len(batch.Events) == 0 {
		return TelemetryBatchReceipt{Accepted: true}, nil
	}
	if len(batch.Events) > maxTelemetryBatchEvents {
		batch.Events = batch.Events[:maxTelemetryBatchEvents]
	}
	batch.SchemaVersion = WireSchemaVersion
	batch.TelemetryTier = normTier
	if strings.TrimSpace(batch.BatchID) == "" {
		batch.BatchID = newPrefixedUUID("tbatch_")
	}
	if strings.TrimSpace(batch.SentAt) == "" {
		batch.SentAt = time.Now().UTC().Format(time.RFC3339)
	}
	if normTier == policy.TelemetryModeAnonymizedMetrics {
		batch.PilotOrgTag = ""
		for i := range batch.Events {
			batch.Events[i].DiagnosticCode = ""
			batch.Events[i].DiagnosticExcerptScrubbed = ""
		}
	}

	if strings.TrimSpace(targetURL) == "" {
		targetURL = brand.DefaultTelemetryBatchURL
	}
	if err := validateTargetURL(targetURL, opts.AllowTestLoopback); err != nil {
		return TelemetryBatchReceipt{}, err
	}
	bodyBytes, err := json.Marshal(batch)
	if err != nil {
		return TelemetryBatchReceipt{}, err
	}

	client := newSafeHTTPSClient(opts)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return TelemetryBatchReceipt{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", batch.BatchID)
	req.Header.Set("User-Agent", brand.AppName+"/"+brand.ResolveBuildInfo().Version)
	if tok := strings.TrimSpace(opts.BearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := client.Do(req)
	if err != nil {
		return TelemetryBatchReceipt{}, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxIntakeResponseBytes))
	if err != nil {
		return TelemetryBatchReceipt{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TelemetryBatchReceipt{}, fmt.Errorf("telemetry endpoint returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var receipt TelemetryBatchReceipt
	if err := json.Unmarshal(respBody, &receipt); err != nil {
		return TelemetryBatchReceipt{}, fmt.Errorf("decode telemetry receipt: %w", err)
	}
	return receipt, nil
}

func newSafeHTTPSClient(opts TransportOptions) *http.Client {
	proxyFn := opts.ProxyFunc
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	lookupFn := opts.LookupIPFunc
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	baseDial := opts.DialOverride
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 20 * time.Second}
		baseDial = d.DialContext
	}

	tr := &http.Transport{
		Proxy:             proxyFn,
		TLSClientConfig:   opts.TLSClientConfig,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opts.AllowTestLoopback {
				return baseDial(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if isProxyDialTarget(proxyFn, host, port) {
				return baseDial(ctx, network, addr)
			}
			if isBlockedHost(host) {
				return nil, fmt.Errorf("%w: blocked hostname %q", ErrSSRFBlocked, host)
			}
			if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: blocked IP %s", ErrSSRFBlocked, ip)
				}
				return baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			addrs, err := lookupFn(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ip := range addrs {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("%w: %q resolved to restricted IP %s", ErrSSRFBlocked, host, ip)
				}
			}
			return baseDial(ctx, network, net.JoinHostPort(addrs[0].String(), port))
		},
	}

	return &http.Client{
		Transport: tr,
		Timeout:   defaultIntakeHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxIntakeRedirects {
				return fmt.Errorf("stopped after %d redirects", maxIntakeRedirects)
			}
			if err := validateTargetURL(req.URL.String(), opts.AllowTestLoopback); err != nil {
				return err
			}
			if len(via) > 0 && !strings.EqualFold(via[0].URL.Host, req.URL.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

func isProxyDialTarget(proxyFn func(*http.Request) (*url.URL, error), dialHost, dialPort string) bool {
	if proxyFn == nil {
		return false
	}
	probeReq, err := http.NewRequest(http.MethodPost, brand.DefaultFeedbackURL, nil)
	if err != nil {
		return false
	}
	pURL, err := proxyFn(probeReq)
	if err != nil || pURL == nil {
		return false
	}
	pPort := pURL.Port()
	if pPort == "" {
		if strings.EqualFold(pURL.Scheme, "https") {
			pPort = "443"
		} else {
			pPort = "80"
		}
	}
	return strings.EqualFold(pURL.Hostname(), dialHost) && pPort == dialPort
}

func validateTargetURL(rawURL string, allowTestLoopback bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if allowTestLoopback {
		if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
			return fmt.Errorf("%w: got %q", ErrInsecureScheme, u.Scheme)
		}
		return nil
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: got %q", ErrInsecureScheme, u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("invalid URL %q: empty host", rawURL)
	}
	if isBlockedHost(host) {
		return fmt.Errorf("%w: restricted host %q", ErrSSRFBlocked, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil && isBlockedIP(ip) {
		return fmt.Errorf("%w: restricted IP %s", ErrSSRFBlocked, ip)
	}
	return nil
}

func isBlockedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "metadata.google.internal" || h == "metadata" || h == "instance-data"
}

func isBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return true
		}
	}
	return false
}

func scrubLocalHomePaths(s string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" && home != "/" {
		cleanHome := filepath.Clean(home)
		s = strings.ReplaceAll(s, cleanHome, "~")
		if slashHome := filepath.ToSlash(cleanHome); slashHome != cleanHome {
			s = strings.ReplaceAll(s, slashHome, "~")
		}
	}
	return s
}

func newRawUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

func newPrefixedUUID(prefix string) string {
	return prefix + newRawUUIDv4()
}
