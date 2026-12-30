package cli

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/galtops/galt/internal/batcher"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
)

// Supported `--output` rendering formats for `galt run` and `galt batch`.
const (
	OutputFormatText  = "text"
	OutputFormatJSON  = "json"
	OutputFormatSARIF = "sarif"
	OutputFormatJUnit = "junit"

	CIOutputSchemaVersion = 1
)

// NormalizeOutputFormat validates and canonicalizes `--output`.
func NormalizeOutputFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", OutputFormatText, "human", "console":
		return OutputFormatText, nil
	case OutputFormatJSON:
		return OutputFormatJSON, nil
	case OutputFormatSARIF, "sarif-2.1.0":
		return OutputFormatSARIF, nil
	case OutputFormatJUnit, "junit-xml", "xml":
		return OutputFormatJUnit, nil
	default:
		return "", fmt.Errorf("unsupported --output %q (expected text, json, sarif, or junit)", raw)
	}
}

// CIRunReportJSON is the deterministic `output_schema: 1` payload emitted by
// `galt run --output json` and `--report-out`.
type CIRunReportJSON struct {
	OutputSchema     int                    `json:"output_schema"`
	Status           string                 `json:"status"`
	ExitCode         int                    `json:"exit_code"`
	DryRun           bool                   `json:"dry_run"`
	ExecutionID      string                 `json:"execution_id,omitempty"`
	ExecutionMode    string                 `json:"execution_mode"`
	Cartridge        CIRunCartridgeInfo     `json:"cartridge"`
	Routing          CIRunRoutingInfo       `json:"routing"`
	Usage            CIRunUsageInfo         `json:"usage"`
	Telemetry        CIRunTelemetryCounters `json:"telemetry"`
	Provenance       CIRunProvenanceInfo    `json:"provenance"`
	Verification     CIRunVerifyInfo        `json:"verification"`
	ModifiedFiles    []string               `json:"modified_files,omitempty"`
	StagedFiles      []string               `json:"staged_files,omitempty"`
	CheckpointID     string                 `json:"checkpoint_id,omitempty"`
	DiffOutPath      string                 `json:"diff_out_path,omitempty"`
	EmittedFactsPath string                 `json:"emitted_facts_path,omitempty"`
	Response         string                 `json:"response,omitempty"`
	Error            string                 `json:"error,omitempty"`
}

type CIRunCartridgeInfo struct {
	Name       string `json:"name"`
	Tag        string `json:"tag"`
	Version    string `json:"version"`
	Commercial bool   `json:"commercial"`
}

type CIRunRoutingInfo struct {
	ProviderID   string `json:"provider_id"`
	ProviderKind string `json:"provider_kind"`
	Model        string `json:"model"`
	Tier         string `json:"tier"`
	Escalated    bool   `json:"escalated"`
	Attempts     int    `json:"attempts"`
	Turns        int    `json:"turns"`
	LatencyMS    int64  `json:"latency_ms"`
}

type CIRunUsageInfo struct {
	PromptTokens int     `json:"prompt_tokens"`
	CachedTokens int     `json:"cached_tokens"`
	OutputTokens int     `json:"output_tokens"`
	Estimated    bool    `json:"estimated"`
	EstCostUSD   float64 `json:"est_cost_usd"`
}

type CIRunTelemetryCounters struct {
	LocalCalls            int `json:"local_calls"`
	FrontierEscalations   int `json:"frontier_escalations"`
	PatternsScrubbed      int `json:"patterns_scrubbed"`
	SensitiveReadsBlocked int `json:"sensitive_reads_blocked"`
	CacheHitCount         int `json:"cache_hit_count"`
}

type CIRunProvenanceInfo struct {
	TOSClass               string `json:"tos_class"`
	ProprietaryLineage     bool   `json:"proprietary_lineage"`
	SourceLicense          string `json:"source_license"`
	Trainable              bool   `json:"trainable"`
	CommercialCartridgeRef string `json:"commercial_cartridge_ref,omitempty"`
	BundleSerial           string `json:"bundle_serial,omitempty"`
}

type CIRunVerifyInfo struct {
	Status         string `json:"status"`
	VerifiedPass   bool   `json:"verified_pass"`
	FailureExcerpt string `json:"failure_excerpt,omitempty"`
}

func buildCIRunReport(
	res router.RunResult,
	execMode string,
	stagedFiles []string,
	checkpointID string,
	diffOutPath string,
	emittedFactsPath string,
	extraLocal int,
	extraFrontier int,
	exitCode int,
	runErr error,
) CIRunReportJSON {
	rep := CIRunReportJSON{
		OutputSchema:     CIOutputSchemaVersion,
		ExitCode:         exitCode,
		DryRun:           res.DryRun,
		ExecutionMode:    execMode,
		StagedFiles:      append([]string(nil), stagedFiles...),
		CheckpointID:     strings.TrimSpace(checkpointID),
		DiffOutPath:      strings.TrimSpace(diffOutPath),
		EmittedFactsPath: strings.TrimSpace(emittedFactsPath),
	}
	switch {
	case res.DryRun:
		rep.Status = "dry_run"
	case exitCode == ExitOK:
		rep.Status = "passed"
	case exitCode == ExitHumanCheckpoint:
		rep.Status = "paused_checkpoint"
	case exitCode == ExitDriftOrPolicy:
		rep.Status = "drift_detected"
	case exitCode == ExitVerifyFailed:
		rep.Status = "verify_failed"
	default:
		rep.Status = "error"
	}
	if runErr != nil {
		rep.Error = runErr.Error()
	}

	if c := res.Plan.Cartridge; c != nil {
		rep.Cartridge = CIRunCartridgeInfo{
			Name:       c.Name(),
			Tag:        c.CapabilityTag(),
			Version:    c.Manifest.Metadata.Version,
			Commercial: c.IsCommercial(),
		}
	}
	if res.DryRun {
		d := res.Plan.PreviewProvenance
		rep.Routing = CIRunRoutingInfo{
			ProviderID:   res.Plan.SelectedProvider.ID,
			ProviderKind: string(res.Plan.SelectedProvider.Kind),
			Model:        res.Plan.SelectedModel,
		}
		rep.Telemetry.CacheHitCount = len(res.Plan.CacheHits)
		rep.Provenance = CIRunProvenanceInfo{
			TOSClass:           string(d.TOSClass),
			ProprietaryLineage: d.ProprietaryLineage,
			SourceLicense:      d.SourceLicense,
			Trainable:          d.Trainable,
		}
		rep.Verification = CIRunVerifyInfo{
			Status:       string(d.VerifyStatus),
			VerifiedPass: d.VerifiedPass,
		}
		return rep
	}

	f := res.Final
	e := f.Execution
	rep.ExecutionID = e.ID
	rep.Routing = CIRunRoutingInfo{
		ProviderID:   f.ProviderID,
		ProviderKind: string(res.Plan.SelectedProvider.Kind),
		Model:        f.Model,
		Tier:         f.Tier,
		Escalated:    res.Escalated || extraFrontier > 0,
		Attempts:     len(res.Attempts),
		Turns:        maxInt(1, f.AgentTurns),
		LatencyMS:    f.LatencyMS,
	}
	rep.Usage = CIRunUsageInfo{
		PromptTokens: f.Usage.PromptTokens,
		CachedTokens: f.Usage.CachedTokens,
		OutputTokens: f.Usage.OutputTokens,
		Estimated:    f.Usage.Estimated,
		EstCostUSD:   f.Usage.EstCostUSD,
	}
	rep.Telemetry = CIRunTelemetryCounters{
		LocalCalls:            res.LocalCallCount() + extraLocal,
		FrontierEscalations:   res.FrontierEscalationCount() + extraFrontier,
		PatternsScrubbed:      res.TotalPatternsScrubbed(),
		SensitiveReadsBlocked: res.TotalSensitiveReadsBlocked(),
		CacheHitCount:         len(res.Plan.CacheHits),
	}
	rep.Provenance = CIRunProvenanceInfo{
		TOSClass:               string(e.TOSClass),
		ProprietaryLineage:     e.ProprietaryLineage,
		SourceLicense:          e.SourceLicense,
		Trainable:              e.Trainable,
		CommercialCartridgeRef: e.CommercialCartridgeRef,
		BundleSerial:           e.CommercialBundleSerial,
	}
	verStatus := string(e.VerifyStatus)
	if verStatus == "" {
		verStatus = string(f.Verification.Status)
	}
	rep.Verification = CIRunVerifyInfo{
		Status:         verStatus,
		VerifiedPass:   e.VerifiedPass,
		FailureExcerpt: firstNonEmptyStr(e.FailureExcerpt, f.Verification.FailureExcerpt),
	}
	rep.ModifiedFiles = append([]string(nil), f.ModifiedFiles...)
	cleanOut, _ := pruner.SanitizeContextText(strings.TrimSpace(f.OutputText))
	rep.Response = cleanOut
	return rep
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

// SARIF 2.1.0 minimal schema structures for GitHub Code Scanning & GitLab SAST/IaC dashboards.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	SemanticVersion string      `json:"semanticVersion"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name,omitempty"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"` // "error", "warning", "note"
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// RenderCIRunFormatted serializes rep in `json`, `sarif`, or `junit` format.
func RenderCIRunFormatted(format string, rep CIRunReportJSON) ([]byte, error) {
	switch format {
	case OutputFormatJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case OutputFormatSARIF:
		bi := brand.ResolveBuildInfo()
		ruleID := rep.Cartridge.Tag
		if ruleID == "" {
			ruleID = "galt:run"
		}
		log := sarifLog{
			Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
			Version: "2.1.0",
			Runs: []sarifRun{
				{
					Tool: sarifTool{
						Driver: sarifDriver{
							Name:            brand.AppName,
							SemanticVersion: bi.Version,
							InformationURI:  "https://galtops.com",
							Rules: []sarifRule{
								{
									ID:               ruleID,
									Name:             rep.Cartridge.Name,
									ShortDescription: sarifMessage{Text: fmt.Sprintf("Galt %s specialist verification & drift audit", ruleID)},
								},
							},
						},
					},
					Results: []sarifResult{},
				},
			},
		}

		if rep.ExitCode != ExitOK && !rep.DryRun {
			level := "warning"
			if rep.ExitCode == ExitVerifyFailed || rep.ExitCode == ExitGeneric {
				level = "error"
			} else if rep.ExitCode == ExitHumanCheckpoint {
				level = "note"
			}
			msgText := firstNonEmptyStr(rep.Verification.FailureExcerpt, firstNonEmptyStr(rep.Error, rep.Response))
			if msgText == "" {
				msgText = fmt.Sprintf("Galt run finished with status=%s (exit_code=%d)", rep.Status, rep.ExitCode)
			}
			files := rep.StagedFiles
			if len(files) == 0 {
				files = rep.ModifiedFiles
			}
			var locs []sarifLocation
			for _, f := range files {
				locs = append(locs, sarifLocation{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(f)},
					},
				})
			}
			log.Runs[0].Results = append(log.Runs[0].Results, sarifResult{
				RuleID:    ruleID,
				Level:     level,
				Message:   sarifMessage{Text: msgText},
				Locations: locs,
			})
		}

		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(log); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case OutputFormatJUnit:
		suiteName := rep.Cartridge.Tag
		if suiteName == "" {
			suiteName = brand.AppName
		}
		failures := 0
		errorsCount := 0
		skipped := 0
		var tc junitTestCase
		tc.Name = firstNonEmptyStr(rep.Cartridge.Name, suiteName)
		tc.ClassName = suiteName
		tc.Time = fmt.Sprintf("%.3f", float64(rep.Routing.LatencyMS)/1000.0)

		switch {
		case rep.DryRun || rep.ExitCode == ExitHumanCheckpoint:
			skipped = 1
			tc.Skipped = &junitMessage{Message: firstNonEmptyStr(rep.Error, rep.Status)}
		case rep.ExitCode == ExitVerifyFailed || rep.ExitCode == ExitDriftOrPolicy:
			failures = 1
			tc.Failure = &junitMessage{
				Type:    rep.Status,
				Message: firstNonEmptyStr(rep.Verification.FailureExcerpt, rep.Error),
				Body:    rep.Response,
			}
		case rep.ExitCode != ExitOK:
			errorsCount = 1
			tc.Error = &junitMessage{
				Type:    rep.Status,
				Message: firstNonEmptyStr(rep.Error, "execution failed"),
				Body:    rep.Response,
			}
		}

		suites := junitTestSuites{
			Suites: []junitTestSuite{
				{
					Name:     suiteName,
					Tests:    1,
					Failures: failures,
					Errors:   errorsCount,
					Skipped:  skipped,
					Time:     tc.Time,
					Cases:    []junitTestCase{tc},
				},
			},
		}
		rawXML, err := xml.MarshalIndent(suites, "", "  ")
		if err != nil {
			return nil, err
		}
		return append([]byte(xml.Header), append(rawXML, '\n')...), nil

	default:
		return nil, fmt.Errorf("unsupported CI render format %q", format)
	}
}

type junitTestSuites struct {
	XMLName xml.Name         `xml:"testsuites"`
	Suites  []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Errors   int             `xml:"errors,attr"`
	Skipped  int             `xml:"skipped,attr"`
	Time     string          `xml:"time,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
}

type junitMessage struct {
	Type    string `xml:"type,attr,omitempty"`
	Message string `xml:"message,attr,omitempty"`
	Body    string `xml:",chardata"`
}

// CIBatchUnitJSON describes one DAG work unit inside CIBatchReportJSON.
type CIBatchUnitJSON struct {
	Level            int      `json:"level"`
	UnitID           string   `json:"unit_id"`
	CapabilityTag    string   `json:"capability_tag"`
	Tier             string   `json:"tier"`
	BatchID          string   `json:"batch_id,omitempty"`
	ProviderID       string   `json:"provider_id"`
	Model            string   `json:"model"`
	VerifyStatus     string   `json:"verify_status"`
	VerifiedPass     bool     `json:"verified_pass"`
	FailureExcerpt   string   `json:"failure_excerpt,omitempty"`
	SourceLicense    string   `json:"source_license"`
	Trainable        bool     `json:"trainable"`
	CapturedRecipeID string   `json:"captured_recipe_id,omitempty"`
	ModifiedFiles    []string `json:"modified_files,omitempty"`
}

// CIBatchReportJSON is emitted by `galt batch --output json` and `--report-out`.
type CIBatchReportJSON struct {
	OutputSchema         int               `json:"output_schema"`
	Status               string            `json:"status"`
	ExitCode             int               `json:"exit_code"`
	DryRun               bool              `json:"dry_run"`
	Goal                 string            `json:"goal"`
	ArchitectProviderID  string            `json:"architect_provider_id,omitempty"`
	ArchitectModel       string            `json:"architect_model,omitempty"`
	ParallelWaves        int               `json:"parallel_waves"`
	PeakConcurrency      int               `json:"peak_concurrency"`
	FrontierCLICalls     int               `json:"frontier_cli_calls"`
	CoalescedUnits       int               `json:"coalesced_units"`
	ColdStartTokensSaved int               `json:"cold_start_tokens_saved"`
	PromptTokens         int               `json:"prompt_tokens"`
	CachedTokens         int               `json:"cached_tokens"`
	OutputTokens         int               `json:"output_tokens"`
	Units                []CIBatchUnitJSON `json:"units"`
	Error                string            `json:"error,omitempty"`
}

func buildCIBatchReport(res batcher.Result, exitCode int, runErr error) CIBatchReportJSON {
	status := "passed"
	switch {
	case res.DryRun:
		status = "dry_run"
	case exitCode == ExitVerifyFailed:
		status = "verify_failed"
	case exitCode != ExitOK:
		status = "error"
	}
	rep := CIBatchReportJSON{
		OutputSchema:         CIOutputSchemaVersion,
		Status:               status,
		ExitCode:             exitCode,
		DryRun:               res.DryRun,
		Goal:                 res.Plan.Goal,
		ArchitectProviderID:  res.ArchitectProviderID,
		ArchitectModel:       res.ArchitectModel,
		ParallelWaves:        res.ParallelWaves,
		PeakConcurrency:      maxInt(1, res.MaxObservedConcurrency),
		FrontierCLICalls:     res.FrontierSubprocessInvocations,
		CoalescedUnits:       res.CoalescedFrontierUnits,
		ColdStartTokensSaved: res.ColdStartTokensSaved,
		PromptTokens:         res.TotalUsage.PromptTokens,
		CachedTokens:         res.TotalUsage.CachedTokens,
		OutputTokens:         res.TotalUsage.OutputTokens,
		Units:                make([]CIBatchUnitJSON, 0, len(res.UnitResults)),
	}
	if runErr != nil {
		rep.Error = runErr.Error()
	}
	for _, ur := range res.UnitResults {
		rep.Units = append(rep.Units, CIBatchUnitJSON{
			Level:            ur.Level,
			UnitID:           ur.Unit.ID,
			CapabilityTag:    ur.Unit.CapabilityTag,
			Tier:             ur.ExecutedTier,
			BatchID:          ur.BatchID,
			ProviderID:       ur.ProviderID,
			Model:            ur.Model,
			VerifyStatus:     string(ur.Execution.VerifyStatus),
			VerifiedPass:     ur.Execution.VerifyStatus == provenance.VerifyPassed,
			FailureExcerpt:   ur.Execution.FailureExcerpt,
			SourceLicense:    ur.Execution.SourceLicense,
			Trainable:        ur.Execution.Trainable,
			CapturedRecipeID: ur.CapturedRecipeID,
			ModifiedFiles:    append([]string(nil), ur.Unit.TargetFiles...),
		})
	}
	return rep
}

// RenderCIBatchFormatted serializes a batch report in `json`, `sarif`, or `junit` format.
func RenderCIBatchFormatted(format string, rep CIBatchReportJSON) ([]byte, error) {
	switch format {
	case OutputFormatJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case OutputFormatSARIF:
		bi := brand.ResolveBuildInfo()
		log := sarifLog{
			Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
			Version: "2.1.0",
			Runs: []sarifRun{
				{
					Tool: sarifTool{
						Driver: sarifDriver{
							Name:            brand.AppName,
							SemanticVersion: bi.Version,
							InformationURI:  "https://galtops.com",
						},
					},
					Results: []sarifResult{},
				},
			},
		}
		for _, u := range rep.Units {
			if u.VerifyStatus == string(provenance.VerifyFailed) {
				var locs []sarifLocation
				for _, f := range u.ModifiedFiles {
					locs = append(locs, sarifLocation{
						PhysicalLocation: sarifPhysicalLocation{
							ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(f)},
						},
					})
				}
				log.Runs[0].Results = append(log.Runs[0].Results, sarifResult{
					RuleID:    firstNonEmptyStr(u.CapabilityTag, "galt:batch"),
					Level:     "error",
					Message:   sarifMessage{Text: firstNonEmptyStr(u.FailureExcerpt, fmt.Sprintf("unit %s failed verification", u.UnitID))},
					Locations: locs,
				})
			}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(log); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil

	case OutputFormatJUnit:
		failures := 0
		skipped := 0
		cases := make([]junitTestCase, 0, maxInt(1, len(rep.Units)))
		if len(rep.Units) == 0 {
			tc := junitTestCase{Name: "batch-plan", ClassName: "galt.batch", Time: "0.000"}
			if rep.DryRun {
				skipped = 1
				tc.Skipped = &junitMessage{Message: "dry_run"}
			} else if rep.ExitCode != ExitOK {
				failures = 1
				tc.Failure = &junitMessage{Type: rep.Status, Message: rep.Error}
			}
			cases = append(cases, tc)
		} else {
			for _, u := range rep.Units {
				tc := junitTestCase{
					Name:      u.UnitID,
					ClassName: firstNonEmptyStr(u.CapabilityTag, "galt.batch"),
					Time:      "0.000",
				}
				if u.VerifyStatus == string(provenance.VerifyFailed) {
					failures++
					tc.Failure = &junitMessage{
						Type:    "verify_failed",
						Message: firstNonEmptyStr(u.FailureExcerpt, "unit verification failed"),
					}
				}
				cases = append(cases, tc)
			}
		}
		suites := junitTestSuites{
			Suites: []junitTestSuite{
				{
					Name:     "galt.batch",
					Tests:    len(cases),
					Failures: failures,
					Skipped:  skipped,
					Time:     "0.000",
					Cases:    cases,
				},
			},
		}
		rawXML, err := xml.MarshalIndent(suites, "", "  ")
		if err != nil {
			return nil, err
		}
		return append([]byte(xml.Header), append(rawXML, '\n')...), nil

	default:
		return nil, fmt.Errorf("unsupported CI batch format %q", format)
	}
}

// WriteAtomicReportFile writes payload atomically (0644) to outPath, creating parent dirs if needed.
func WriteAtomicReportFile(outPath string, payload []byte) error {
	trimmed := strings.TrimSpace(outPath)
	if trimmed == "" {
		return nil
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".galt-out-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return err
	}
	committed = true
	return nil
}
