// Package eval implements Galt's deterministic Cartridge benchmark and A/B
// ablation runner (`galt eval`).
//
// Architectural & Go mentorship notes:
//
//  1. Why A/B Ablation Against the Unadapted Base Socket Matters:
//     Prompt engineering and retrieval caches often suffer from "vibes-based"
//     evaluation—adding thousands of system-prompt tokens without measuring
//     whether a 9B–35B open-weight model actually solves more verified tasks or
//     simply burns extra prefill tokens. Evaluator.RunSuite isolates the exact
//     contribution of a Cartridge (static system.md KV-cache prefix + seeded
//     hybrid FTS5/sqlite-vec recipe hints) by optionally running an Unadapted
//     Base Socket control arm on the *identical* (TurnCompleter, Model),
//     identical WorkspaceTools schemas, and identical deterministic Verifier,
//     with SystemPrompt="" and zero recipe hints.
//
//  2. Double Ephemeral Workspace Isolation:
//     Each case materializes its fixture Files map into a fresh 0700 temp
//     directory via os.MkdirTemp and tears it down via defer os.RemoveAll as
//     soon as verification completes. When CompareBaseline is enabled, the
//     Cartridge arm and the Baseline arm receive two completely separate temp
//     directories so tool edits, compiled caches, or failed partial writes in
//     one arm can never contaminate the sibling arm.
//
//  3. Vacuous-Pass Rejection (ADR-001 Alignment):
//     A benchmark case is never permitted to pass without running at least one
//     required deterministic verification command that exits with status 0
//     (provenance.VerifyPassed). Both LoadSuite and RunSuite reject cases whose
//     effective verification specification (case override or Cartridge manifest
//     fallback) lacks required commands.
//
//  4. Runaway Loop Accounting vs. Hard Infrastructure Errors:
//     Small unadapted base models occasionally spin in tool loops until hitting
//     agent.ErrMaxTurnsExceeded. Rather than aborting the entire multi-case
//     benchmark run, RunSuite records ErrMaxTurnsExceeded as a deterministic
//     case failure while still charging all prompt and output tokens consumed
//     across those turns—whereas hard transport, sandbox, budget-cap, or
//     context-cancellation errors fail closed immediately.
package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/tokenizer"
	"github.com/galtops/galt/internal/verify"
)

const (
	// SuiteSchemaVersion is the supported declarative eval YAML schema version.
	SuiteSchemaVersion = 1

	// DefaultMaxTurns bounds per-case multi-turn tool-loop iterations when a
	// CaseSpec omits max_turns.
	DefaultMaxTurns = 8

	// DefaultSuiteDir is the default subdirectory inside a Cartridge root
	// scanned for *.yaml / *.yml suite files when eval.suite_dir is empty.
	DefaultSuiteDir = "eval"

	// maxSuiteFileBytes caps individual YAML suite file reads (16 MiB) so
	// malformed or untrusted bundles cannot exhaust host memory during parsing.
	maxSuiteFileBytes = 16 << 20
)

var (
	// ErrEmptySuite is returned when a Cartridge's eval suite directory contains
	// zero benchmark cases across all *.yaml / *.yml files.
	ErrEmptySuite = errors.New("eval: suite contains zero cases")

	// ErrPathEscape is returned when a suite directory, YAML file symlink, or
	// CaseSpec.Files relative path is absolute, contains NUL bytes, or escapes
	// its containment root via ".." or symlinks.
	ErrPathEscape = errors.New("eval: path escapes containment root")

	// ErrVacuousVerification is returned when a CaseSpec (after falling back to
	// the Cartridge's manifest verification section) defines zero required
	// verification commands.
	ErrVacuousVerification = errors.New("eval: case has no required verification commands")

	// ErrNoEligibleCompleter is returned when no enabled, unexpired, uncapped
	// stateless TurnCompleter backend can be resolved for the benchmark run.
	ErrNoEligibleCompleter = errors.New("eval: no eligible TurnCompleter provider available")
)

// SuiteFile models a declarative `<cartridge>/eval/*.yaml` benchmark file.
type SuiteFile struct {
	Version int        `yaml:"version"`
	Cases   []CaseSpec `yaml:"cases"`
}

// CaseSpec defines one reproducible benchmark task, its isolated initial
// workspace fixture files, and optional case-specific verification overrides.
type CaseSpec struct {
	ID           string            `yaml:"id" json:"id"`
	Description  string            `yaml:"description,omitempty" json:"description,omitempty"`
	Prompt       string            `yaml:"prompt" json:"prompt"`
	MaxTurns     int               `yaml:"max_turns,omitempty" json:"max_turns,omitempty"`
	Files        map[string]string `yaml:"files,omitempty" json:"files,omitempty"`
	Verification *verify.Spec      `yaml:"verification,omitempty" json:"verification,omitempty"`
}

// EffectiveMaxTurns returns c.MaxTurns when positive, or DefaultMaxTurns (8).
func (c CaseSpec) EffectiveMaxTurns() int {
	if c.MaxTurns <= 0 {
		return DefaultMaxTurns
	}
	return c.MaxTurns
}

// Config wires dependencies for an Evaluator instance.
type Config struct {
	Store        *store.SQLite
	Registry     *providers.Registry
	Completer    providers.TurnCompleter // Optional direct override (e.g. deterministic unit-test mocks)
	Verifier     verify.Runner
	TokenCounter tokenizer.Counter
	NowFunc      func() time.Time
}

// Evaluator orchestrates Cartridge recipe seeding, isolated workspace fixture
// materialization, multi-turn specialist vs. unadapted baseline execution,
// deterministic verification, SQLite persistence, and manifest metric stamping.
type Evaluator struct {
	st           *store.SQLite
	reg          *providers.Registry
	completer    providers.TurnCompleter
	verifier     verify.Runner
	tokenCounter tokenizer.Counter
	nowFunc      func() time.Time
}

// New validates cfg and constructs an Evaluator.
func New(cfg Config) (*Evaluator, error) {
	if cfg.Store == nil {
		return nil, errors.New("eval: sqlite store is required")
	}
	if cfg.Registry == nil && cfg.Completer == nil {
		return nil, errors.New("eval: provider registry (or explicit TurnCompleter) is required")
	}
	v := cfg.Verifier
	if v == nil {
		v = verify.NewDefaultRunner()
	}
	nf := cfg.NowFunc
	if nf == nil {
		nf = func() time.Time { return time.Now().UTC() }
	}
	return &Evaluator{
		st:           cfg.Store,
		reg:          cfg.Registry,
		completer:    cfg.Completer,
		verifier:     v,
		tokenCounter: cfg.TokenCounter,
		nowFunc:      nf,
	}, nil
}

// RunOptions configures one `Evaluator.RunSuite` benchmark / ablation pass.
type RunOptions struct {
	CartridgeDir       string                  // Path to Cartridge directory (used when Cartridge is nil)
	Cartridge          *cartridge.Cartridge    // Optional pre-loaded Cartridge
	ProviderID         string                  // Optional provider ID (defaults to primary local TurnCompleter)
	Completer          providers.TurnCompleter // Optional per-run TurnCompleter override
	Model              string                  // Optional model override (defaults to Cartridge PreferredLocalModels[0] or provider DefaultModel)
	SandboxOverride    string                  // Optional verification sandbox override: "", "none", "docker", or "podman"
	CompareBaseline    bool                    // Also run unadapted base socket (empty SystemPrompt + zero recipe hints)
	RequireLiveAdapter bool                    // Fail closed if provider lacks live /lora-adapters support (used by forge --promote)
	UpdateManifest     bool                    // Stamp eval.metrics in cartridge.yaml via comment-preserving yaml.Node AST edit
	SkipEmbedding      bool                    // Seed and search recipes via FTS5 only (no /v1/embeddings calls)
	VerifyTimeout      time.Duration           // Optional per-command verification timeout override
}

// CaseOutcome records token telemetry, turn count, and verification status for
// a single benchmark case execution in either Cartridge or Baseline mode.
type CaseOutcome struct {
	CaseID         string                  `json:"case_id"`
	Passed         bool                    `json:"passed"`
	VerifyStatus   provenance.VerifyStatus `json:"verify_status"`
	FailureExcerpt string                  `json:"failure_excerpt,omitempty"`
	PromptTokens   int                     `json:"prompt_tokens"`
	OutputTokens   int                     `json:"output_tokens"`
	TotalTokens    int                     `json:"total_tokens"`
	Turns          int                     `json:"turns"`
	LatencyMS      int64                   `json:"latency_ms"`
}

// SuiteReport bundles the persisted SQLite EvalRunRecord summary alongside
// per-case Cartridge and optional Baseline outcomes.
type SuiteReport struct {
	EvalRun        store.EvalRunRecord `json:"eval_run"`
	CartridgeCases []CaseOutcome       `json:"cartridge_cases"`
	BaselineCases  []CaseOutcome       `json:"baseline_cases,omitempty"`
}

type persistedReportPayload struct {
	ProviderID      string        `json:"provider_id"`
	ModelName       string        `json:"model_name"`
	SandboxMode     string        `json:"sandbox_mode"`
	CompareBaseline bool          `json:"compare_baseline"`
	CartridgeCases  []CaseOutcome `json:"cartridge_cases"`
	BaselineCases   []CaseOutcome `json:"baseline_cases,omitempty"`
}

// ParseSuiteYAML strictly decodes a single YAML benchmark file with
// KnownFields(true) and validates structural invariants on every CaseSpec.
func ParseSuiteYAML(raw []byte) (*SuiteFile, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("eval: suite YAML file is empty")
	}

	var sf SuiteFile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&sf); err != nil {
		return nil, fmt.Errorf("decode eval suite yaml: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode eval suite yaml: multiple YAML documents are not allowed")
		}
		return nil, fmt.Errorf("decode eval suite yaml trailing content: %w", err)
	}

	if sf.Version != SuiteSchemaVersion {
		return nil, fmt.Errorf("eval suite: unsupported version %d (expected %d)", sf.Version, SuiteSchemaVersion)
	}

	for i := range sf.Cases {
		if err := normalizeAndValidateCase(&sf.Cases[i]); err != nil {
			return nil, fmt.Errorf("case[%d]: %w", i, err)
		}
	}
	return &sf, nil
}

// LoadSuite resolves `<cart.Dir>/<suite_dir>` (defaulting to "eval") with
// strict lexical and filepath.EvalSymlinks containment inside cart.Dir, parses
// all `*.yaml` / `*.yml` files in lexicographical filename order, enforces
// unique non-empty case IDs and non-vacuous effective verification commands,
// and fails with ErrEmptySuite if zero cases exist.
func LoadSuite(cart *cartridge.Cartridge) ([]CaseSpec, error) {
	if cart == nil {
		return nil, errors.New("eval: nil cartridge")
	}
	if strings.TrimSpace(cart.Dir) == "" {
		return nil, errors.New("eval: cartridge.Dir is required")
	}

	absCartDir, err := filepath.Abs(strings.TrimSpace(cart.Dir))
	if err != nil {
		return nil, fmt.Errorf("resolve cartridge dir %q: %w", cart.Dir, err)
	}
	realCartDir, err := filepath.EvalSymlinks(absCartDir)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for cartridge dir %q: %w", cart.Dir, err)
	}

	suiteRel := strings.TrimSpace(cart.Manifest.Eval.SuiteDir)
	if suiteRel == "" {
		suiteRel = DefaultSuiteDir
	}
	if strings.ContainsRune(suiteRel, '\x00') || filepath.IsAbs(suiteRel) || strings.HasPrefix(suiteRel, "/") || strings.HasPrefix(suiteRel, "\\") {
		return nil, fmt.Errorf("%w: invalid eval.suite_dir %q", ErrPathEscape, suiteRel)
	}

	lexicalSuiteDir := filepath.Join(absCartDir, suiteRel)
	if !isStrictSubpath(absCartDir, lexicalSuiteDir) {
		return nil, fmt.Errorf("%w: eval.suite_dir %q escapes cartridge directory", ErrPathEscape, suiteRel)
	}
	realSuiteDir, err := filepath.EvalSymlinks(lexicalSuiteDir)
	if err != nil {
		return nil, fmt.Errorf("resolve eval suite dir %q: %w", suiteRel, err)
	}
	if !isStrictSubpath(realCartDir, realSuiteDir) {
		return nil, fmt.Errorf("%w: eval.suite_dir %q symlink escapes cartridge directory", ErrPathEscape, suiteRel)
	}

	dirInfo, err := os.Stat(realSuiteDir)
	if err != nil {
		return nil, fmt.Errorf("stat eval suite dir %q: %w", realSuiteDir, err)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("eval: suite_dir %q is not a directory", suiteRel)
	}

	entries, err := os.ReadDir(realSuiteDir)
	if err != nil {
		return nil, fmt.Errorf("read eval suite dir %q: %w", realSuiteDir, err)
	}

	var yamlNames []string
	for _, entry := range entries {
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if ext == ".yaml" || ext == ".yml" {
			yamlNames = append(yamlNames, name)
		}
	}
	sort.Strings(yamlNames)

	if len(yamlNames) == 0 {
		return nil, fmt.Errorf("%w: no *.yaml or *.yml files in %q", ErrEmptySuite, suiteRel)
	}

	seenIDs := make(map[string]string)
	var allCases []CaseSpec

	for _, fileName := range yamlNames {
		candidatePath := filepath.Join(realSuiteDir, fileName)
		realFilePath, err := filepath.EvalSymlinks(candidatePath)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve suite file %q: %w", ErrPathEscape, fileName, err)
		}
		if !isStrictSubpath(realSuiteDir, realFilePath) {
			return nil, fmt.Errorf("%w: suite file %q resolves outside %q", ErrPathEscape, fileName, suiteRel)
		}
		fi, err := os.Stat(realFilePath)
		if err != nil {
			return nil, fmt.Errorf("stat suite file %q: %w", fileName, err)
		}
		if fi.IsDir() {
			continue
		}
		if fi.Size() > maxSuiteFileBytes {
			return nil, fmt.Errorf("eval: suite file %q (%d bytes) exceeds %d MiB cap", fileName, fi.Size(), maxSuiteFileBytes>>20)
		}

		raw, err := readFileNoFollow(realFilePath, maxSuiteFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read suite file %q: %w", fileName, err)
		}

		sf, err := ParseSuiteYAML(raw)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", fileName, err)
		}

		for _, c := range sf.Cases {
			if prevFile, dup := seenIDs[c.ID]; dup {
				return nil, fmt.Errorf("eval: duplicate case id %q in %q (already defined in %q)", c.ID, fileName, prevFile)
			}
			// Verify effective verification (case override or Cartridge fallback) has
			// at least 1 valid required command before admitting the suite.
			if _, err := resolveEffectiveVerifySpec(cart, c, "", 0); err != nil {
				return nil, fmt.Errorf("%s (case %q): %w", fileName, c.ID, err)
			}
			seenIDs[c.ID] = fileName
			allCases = append(allCases, c)
		}
	}

	if len(allCases) == 0 {
		return nil, fmt.Errorf("%w in %q", ErrEmptySuite, suiteRel)
	}
	return allCases, nil
}

// RunSuite executes a Cartridge's declarative benchmark suite (and optional
// unadapted base-socket A/B control arm), persists the resulting EvalRunRecord
// into SQLite, and optionally stamps eval.metrics into cartridge.yaml.
func (e *Evaluator) RunSuite(ctx context.Context, opts RunOptions) (SuiteReport, error) {
	if e == nil || e.st == nil {
		return SuiteReport{}, errors.New("eval: evaluator is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return SuiteReport{}, err
	}

	sandboxOverride, err := normalizeSandboxOverride(opts.SandboxOverride)
	if err != nil {
		return SuiteReport{}, err
	}

	cart := opts.Cartridge
	if cart == nil {
		if strings.TrimSpace(opts.CartridgeDir) == "" {
			return SuiteReport{}, errors.New("eval: CartridgeDir or Cartridge is required")
		}
		cart, err = cartridge.Load(opts.CartridgeDir)
		if err != nil {
			return SuiteReport{}, fmt.Errorf("load cartridge: %w", err)
		}
	}
	if _, _, err := cart.AdapterGGUFPath(); err != nil {
		return SuiteReport{}, err
	}

	cases, err := LoadSuite(cart)
	if err != nil {
		return SuiteReport{}, err
	}

	comp, providerID, selectedModel, err := e.resolveCompleterAndModel(ctx, cart, opts)
	if err != nil {
		return SuiteReport{}, err
	}

	// Seed static Cartridge recipes into SQLite so Cartridge Specialist runs
	// retrieve domain patterns via hybrid FTS5 + sqlite-vec RRF search.
	if err := e.seedCartridgeRecipes(ctx, cart, opts.SkipEmbedding); err != nil {
		return SuiteReport{}, err
	}

	msgCounter := e.messageCounterFor(providerID, selectedModel)

	cartridgeOutcomes := make([]CaseOutcome, 0, len(cases))
	var baselineOutcomes []CaseOutcome
	if opts.CompareBaseline {
		baselineOutcomes = make([]CaseOutcome, 0, len(cases))
	}

	var cartridgePassed, cartridgeTokens int
	var baselinePassed, baselineTokens int
	resolvedModelName := selectedModel

	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			return SuiteReport{}, err
		}

		vSpec, err := resolveEffectiveVerifySpec(cart, c, sandboxOverride, opts.VerifyTimeout)
		if err != nil {
			return SuiteReport{}, fmt.Errorf("case %q verification spec: %w", c.ID, err)
		}

		// Arm 1: Cartridge Specialist (static system.md prefix + hybrid recipe hints + optional GGUF LoRA scale=1.0).
		if err := router.SyncCartridgeLoRAStrict(ctx, e.reg, providerID, comp.Kind(), cart, true, opts.RequireLiveAdapter); err != nil {
			return SuiteReport{}, fmt.Errorf("case %q activate cartridge LoRA: %w", c.ID, err)
		}
		hints, err := e.retrieveCaseRecipeHints(ctx, cart, c.Prompt, opts.SkipEmbedding)
		if err != nil {
			return SuiteReport{}, fmt.Errorf("case %q retrieve recipe hints: %w", c.ID, err)
		}
		cartUserMsg := router.FormatUserTaskMessage(hints, "", c.Prompt)

		cartOutcome, modelSeen, err := e.runSingleCase(
			ctx,
			"galt-eval-cartridge-*",
			"eval_cartridge",
			cart,
			providerID,
			c,
			comp,
			selectedModel,
			msgCounter,
			cart.SystemPrompt,
			cartUserMsg,
			vSpec,
		)
		if err != nil {
			return SuiteReport{}, fmt.Errorf("case %q (cartridge): %w", c.ID, err)
		}
		if modelSeen != "" && resolvedModelName == selectedModel {
			resolvedModelName = modelSeen
		}
		cartridgeOutcomes = append(cartridgeOutcomes, cartOutcome)
		cartridgeTokens += cartOutcome.TotalTokens
		if cartOutcome.Passed {
			cartridgePassed++
		}

		// Arm 2: Unadapted Base Socket Control (empty SystemPrompt + zero recipe hints + LoRA scale=0.0
		// inside a second completely isolated temp directory on the identical model & tools).
		if opts.CompareBaseline {
			if err := router.SyncCartridgeLoRAStrict(ctx, e.reg, providerID, comp.Kind(), cart, false, opts.RequireLiveAdapter); err != nil {
				return SuiteReport{}, fmt.Errorf("case %q reset baseline LoRA scales: %w", c.ID, err)
			}
			baseOutcome, _, err := e.runSingleCase(
				ctx,
				"galt-eval-baseline-*",
				"eval_baseline",
				cart,
				providerID,
				c,
				comp,
				selectedModel,
				msgCounter,
				"",
				c.Prompt,
				vSpec,
			)
			if err != nil {
				return SuiteReport{}, fmt.Errorf("case %q (baseline): %w", c.ID, err)
			}
			baselineOutcomes = append(baselineOutcomes, baseOutcome)
			baselineTokens += baseOutcome.TotalTokens
			if baseOutcome.Passed {
				baselinePassed++
			}
		}
	}

	totalCases := len(cases)
	cartridgePassRate := float64(cartridgePassed) / float64(totalCases)
	var baselinePassRate float64
	var avgTokensSavedPct float64
	if opts.CompareBaseline {
		baselinePassRate = float64(baselinePassed) / float64(totalCases)
		// Note: AvgTokensSavedPct is intentionally signed rather than clamped at 0.
		// If an overly verbose system prompt consumes more total tokens across the
		// suite than it saves in tool turns, reporting a negative percentage surfaces
		// prompt bloat honestly instead of hiding it.
		if baselineTokens > 0 {
			avgTokensSavedPct = (float64(baselineTokens-cartridgeTokens) / float64(baselineTokens)) * 100.0
		}
	}

	effectiveSandbox := resolveSuiteSandboxLabel(cart, cases, sandboxOverride)
	if strings.TrimSpace(resolvedModelName) == "" {
		resolvedModelName = selectedModel
	}

	payload := persistedReportPayload{
		ProviderID:      providerID,
		ModelName:       resolvedModelName,
		SandboxMode:     effectiveSandbox,
		CompareBaseline: opts.CompareBaseline,
		CartridgeCases:  cartridgeOutcomes,
		BaselineCases:   baselineOutcomes,
	}
	reportBytes, err := json.Marshal(payload)
	if err != nil {
		return SuiteReport{}, fmt.Errorf("marshal suite report json: %w", err)
	}

	evalRec, err := e.st.RecordEvalRun(ctx, store.EvalRunRecord{
		CartridgeName:     cart.Name(),
		CapabilityTag:     cart.CapabilityTag(),
		ModelName:         resolvedModelName,
		SandboxMode:       effectiveSandbox,
		CompareBaseline:   opts.CompareBaseline,
		TotalCases:        totalCases,
		BaselinePassed:    baselinePassed,
		CartridgePassed:   cartridgePassed,
		BaselinePassRate:  baselinePassRate,
		CartridgePassRate: cartridgePassRate,
		BaselineTokens:    baselineTokens,
		CartridgeTokens:   cartridgeTokens,
		AvgTokensSavedPct: avgTokensSavedPct,
		ReportJSON:        string(reportBytes),
		CreatedAt:         e.nowFunc().UTC(),
	})
	if err != nil {
		return SuiteReport{}, fmt.Errorf("persist eval_run: %w", err)
	}

	report := SuiteReport{
		EvalRun:        evalRec,
		CartridgeCases: cartridgeOutcomes,
		BaselineCases:  baselineOutcomes,
	}

	if opts.UpdateManifest {
		manifestPath := strings.TrimSpace(cart.ManifestPath)
		if manifestPath == "" && strings.TrimSpace(cart.Dir) != "" {
			manifestPath = filepath.Join(cart.Dir, cartridge.ManifestFileName)
		}
		if manifestPath == "" {
			return report, errors.New("eval: cannot update manifest: cartridge has no ManifestPath")
		}
		if err := UpdateManifestEvalMetrics(manifestPath, evalRec); err != nil {
			return report, fmt.Errorf("update cartridge manifest metrics: %w", err)
		}
	}

	return report, nil
}

func (e *Evaluator) runSingleCase(
	ctx context.Context,
	tempPrefix string,
	armTier string,
	cart *cartridge.Cartridge,
	providerID string,
	c CaseSpec,
	comp providers.TurnCompleter,
	model string,
	msgCounter agent.MessageTokenCounter,
	systemPrompt string,
	initialUserMsg string,
	vSpec verify.Spec,
) (outcome CaseOutcome, resolvedModel string, err error) {
	caseDir, err := materializeCaseWorkspace(tempPrefix, c.Files)
	if err != nil {
		return CaseOutcome{}, "", err
	}
	defer func() { _ = os.RemoveAll(caseDir) }()

	var diagRenderer providers.DiagramRenderer
	if e.reg != nil {
		diagRenderer = e.reg.DefaultDiagramRenderer()
	}

	var verifyTool agent.VerificationToolFunc
	if e.verifier != nil && len(vSpec.Commands) > 0 {
		verifyTool = func(vCtx context.Context) (bool, string, error) {
			vr, vErr := e.verifier.Verify(vCtx, caseDir, vSpec)
			if vErr != nil {
				return false, "", vErr
			}
			passed := vr.Status == provenance.VerifyPassed
			var sb strings.Builder
			fmt.Fprintf(&sb, "verification_status: %s\n", vr.Status)
			for _, step := range vr.Steps {
				state := "PASS"
				if !step.Passed {
					state = fmt.Sprintf("FAIL (exit %d)", step.ExitCode)
				}
				label := step.Name
				if label == "" {
					label = strings.Join(step.Cmd, " ")
				}
				fmt.Fprintf(&sb, "- %s: %s (%dms)\n", label, state, step.DurationMS)
				if !step.Passed && strings.TrimSpace(step.OutputExcerpt) != "" {
					fmt.Fprintf(&sb, "  output:\n%s\n", strings.TrimSpace(step.OutputExcerpt))
				}
			}
			if !passed && strings.TrimSpace(vr.FailureExcerpt) != "" && len(vr.Steps) == 0 {
				fmt.Fprintf(&sb, "failure: %s\n", strings.TrimSpace(vr.FailureExcerpt))
			}
			return passed, strings.TrimSpace(sb.String()), nil
		}
	}

	start := time.Now()
	loopRes, loopErr := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:         comp,
		TokenCounter:      msgCounter,
		Model:             model,
		SystemPrompt:      systemPrompt,
		InitialUserMsg:    initialUserMsg,
		WorkDir:           caseDir,
		DiagramRenderer:   diagRenderer,
		EnableVisualTools: true,
		VerificationTool:  verifyTool,
		MaxTurns:          c.EffectiveMaxTurns(),
	})

	resolvedModel = strings.TrimSpace(loopRes.ResolvedModel)
	modelForRecord := resolvedModel
	if modelForRecord == "" {
		modelForRecord = strings.TrimSpace(model)
	}
	promptToks := loopRes.TotalUsage.PromptTokens
	outputToks := loopRes.TotalUsage.OutputTokens
	totalToks := promptToks + outputToks
	turns := len(loopRes.Turns)
	latencyMS := loopRes.TotalLatencyMS
	if latencyMS <= 0 {
		latencyMS = time.Since(start).Milliseconds()
	}

	if loopErr != nil {
		// Persist any billed metered spend immediately before returning or recording failure
		// so multi-process metered_api (`openrouter`) runs never lose spent_month_usd in SQLite.
		if loopRes.TotalUsage.EstCostUSD > 0 || errors.Is(loopErr, agent.ErrMaxTurnsExceeded) {
			vStat := provenance.VerifyNotRun
			if errors.Is(loopErr, agent.ErrMaxTurnsExceeded) {
				vStat = provenance.VerifyFailed
			}
			if recErr := e.recordEvalCaseExecution(ctx, cart, providerID, modelForRecord, armTier, c.Prompt, loopRes.FinalText, loopErr.Error(), vStat, loopRes.TotalUsage, latencyMS); recErr != nil && loopRes.TotalUsage.EstCostUSD > 0 {
				return CaseOutcome{}, resolvedModel, recErr
			}
		}
		if ctx.Err() != nil {
			return CaseOutcome{}, resolvedModel, ctx.Err()
		}
		// When an unadapted or struggling model exhausts MaxTurns without reaching
		// a final non-tool answer, record the case as failed with full token and
		// turn telemetry rather than aborting the entire suite.
		if errors.Is(loopErr, agent.ErrMaxTurnsExceeded) {
			return CaseOutcome{
				CaseID:         c.ID,
				Passed:         false,
				VerifyStatus:   provenance.VerifyFailed,
				FailureExcerpt: loopErr.Error(),
				PromptTokens:   promptToks,
				OutputTokens:   outputToks,
				TotalTokens:    totalToks,
				Turns:          turns,
				LatencyMS:      latencyMS,
			}, resolvedModel, nil
		}
		return CaseOutcome{}, resolvedModel, loopErr
	}

	verRes, verErr := e.verifier.Verify(ctx, caseDir, vSpec)
	if verErr != nil {
		if loopRes.TotalUsage.EstCostUSD > 0 {
			_ = e.recordEvalCaseExecution(ctx, cart, providerID, modelForRecord, armTier, c.Prompt, loopRes.FinalText, verErr.Error(), provenance.VerifyNotRun, loopRes.TotalUsage, latencyMS)
		}
		return CaseOutcome{}, resolvedModel, verErr
	}

	totalLatency := latencyMS + verRes.TotalMS
	passed := verRes.Status == provenance.VerifyPassed

	if recErr := e.recordEvalCaseExecution(ctx, cart, providerID, modelForRecord, armTier, c.Prompt, loopRes.FinalText, verRes.FailureExcerpt, verRes.Status, loopRes.TotalUsage, totalLatency); recErr != nil {
		return CaseOutcome{}, resolvedModel, recErr
	}

	return CaseOutcome{
		CaseID:         c.ID,
		Passed:         passed,
		VerifyStatus:   verRes.Status,
		FailureExcerpt: verRes.FailureExcerpt,
		PromptTokens:   promptToks,
		OutputTokens:   outputToks,
		TotalTokens:    totalToks,
		Turns:          turns,
		LatencyMS:      totalLatency,
	}, resolvedModel, nil
}

// recordEvalCaseExecution persists per-case execution telemetry and metered USD
// spend into SQLite when providerID is a registered SQLite provider, while
// explicitly locking Trainable=false so benchmark test suites never contaminate
// exported SFT/DPO training datasets.
func (e *Evaluator) recordEvalCaseExecution(
	ctx context.Context,
	cart *cartridge.Cartridge,
	providerID string,
	modelName string,
	armTier string,
	promptText string,
	outputText string,
	failureExcerpt string,
	verifyStatus provenance.VerifyStatus,
	usage providers.TokenUsage,
	latencyMS int64,
) error {
	pid := strings.TrimSpace(providerID)
	if pid == "" || e.st == nil || cart == nil {
		return nil
	}
	if _, err := e.st.GetProvider(ctx, pid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("check eval provider %q before recording execution: %w", pid, err)
	}
	if strings.TrimSpace(modelName) == "" {
		modelName = pid
	}
	_, err := e.st.RecordExecution(ctx, store.ExecutionRecord{
		ProjectName:           "galt-eval",
		TaskTier:              armTier,
		CapabilityTag:         cart.CapabilityTag(),
		ProviderID:            pid,
		ModelName:             modelName,
		PromptTokens:          usage.PromptTokens,
		OutputTokens:          usage.OutputTokens,
		CachedTokens:          usage.CachedTokens,
		EstCostUSD:            usage.EstCostUSD,
		SpendAlreadyCommitted: usage.SpendCommitted,
		VerifyStatus:          verifyStatus,
		SourceLicense:         cart.Manifest.Provenance.SourceLicense,
		Trainable:             false,
		LatencyMS:             latencyMS,
		PromptText:            promptText,
		OutputText:            outputText,
		FailureExcerpt:        failureExcerpt,
		CreatedAt:             e.nowFunc().UTC(),
	})
	if err != nil {
		return fmt.Errorf("persist eval execution telemetry for %q: %w", pid, err)
	}
	return nil
}

func (e *Evaluator) seedCartridgeRecipes(ctx context.Context, cart *cartridge.Cartridge, skipEmbed bool) error {
	if len(cart.SeedRecipes) == 0 {
		return nil
	}
	var emb providers.Embedder
	if !skipEmbed && e.reg != nil {
		if candidate, ok := e.reg.DefaultEmbedder(); ok {
			emb = candidate
		}
	}
	if emb != nil {
		if _, err := cartridge.Seed(ctx, cart, e.st, emb); err == nil {
			return nil
		} else if ctx.Err() != nil {
			return ctx.Err()
		}
		// Gracefully degrade to FTS5-only seeding if the local /v1/embeddings
		// endpoint is offline during an offline or mocked evaluation run.
	}
	_, err := cartridge.Seed(ctx, cart, e.st, nil)
	return err
}

func (e *Evaluator) retrieveCaseRecipeHints(
	ctx context.Context,
	cart *cartridge.Cartridge,
	queryText string,
	skipEmbed bool,
) ([]providers.RecipeHint, error) {
	maxHints := cart.EffectiveMaxRecipeHints()
	if maxHints <= 0 {
		return nil, nil
	}

	var queryVec []float32
	if !skipEmbed && e.reg != nil {
		if emb, ok := e.reg.DefaultEmbedder(); ok && emb != nil {
			vecs, err := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{queryText},
				Purpose: providers.EmbedPurposeQuery,
			})
			if err == nil && len(vecs) == 1 && len(vecs[0]) == e.st.EmbedDim() {
				queryVec = vecs[0]
			}
		}
	}

	hits, err := e.st.SearchRecipes(ctx, store.SearchQuery{
		Text:          queryText,
		Embedding:     queryVec,
		CapabilityTag: cart.CapabilityTag(),
		Limit:         maxHints,
	})
	if err != nil {
		return nil, err
	}
	hints, _ := router.ToProviderHints(hits)
	return hints, nil
}

// ValidateTrainingPromotionTarget ensures that the provider and model selected
// to grade/gate a LoRA adapter promotion (`galt cartridge train --promote`) are
// strictly training-judge-eligible (local permissive open-weight or an explicitly
// license-cleared OpenRouter open-weight training lane). Paid closed APIs,
// non-cleared OpenRouter routes, and CLI subagents are unconditionally blocked
// at the LoRA promotion gate while remaining available for standalone `galt eval`.
func (e *Evaluator) ValidateTrainingPromotionTarget(
	ctx context.Context,
	cart *cartridge.Cartridge,
	providerID string,
	modelOverride string,
) error {
	if e == nil {
		return errors.New("eval: evaluator is nil")
	}
	comp, resolvedProvID, resolvedModel, err := e.resolveCompleterAndModel(ctx, cart, RunOptions{
		Cartridge:  cart,
		ProviderID: providerID,
		Model:      modelOverride,
	})
	if err != nil {
		return err
	}
	var origin provenance.OriginClass
	var privacy provenance.BillingPrivacyTier
	var tos provenance.TOSClass
	var orTrainingLane bool
	if e.reg != nil {
		if spec, hasSpec := e.reg.Spec(resolvedProvID); hasSpec {
			origin = spec.EffectiveOriginClass()
			privacy = spec.EffectiveBillingPrivacyTier(resolvedModel)
			tos = spec.TOSClass
			orTrainingLane = spec.OpenRouterTrainingLane
		}
	}
	if e.st != nil {
		if rec, gErr := e.st.GetProvider(ctx, resolvedProvID); gErr == nil {
			if tos == "" {
				tos = rec.TOSClass
			}
			if origin == "" {
				if rec.Kind == provenance.KindLocal {
					origin = provenance.OriginLocalOllama
					privacy = provenance.PrivacyLocal
				} else {
					origin = provenance.OriginPaidAPIFirstParty
					privacy = provenance.PrivacyPaidStandard
				}
			}
		}
	}
	if origin == "" {
		if comp != nil && comp.Kind() == provenance.KindLocal {
			origin = provenance.OriginLocalOllama
			privacy = provenance.PrivacyLocal
			if tos == "" {
				tos = provenance.TOSOpenPermissive
			}
		} else {
			origin = provenance.OriginPaidAPIFirstParty
			privacy = provenance.PrivacyPaidStandard
			if tos == "" {
				tos = provenance.TOSProprietary
			}
		}
	}
	var pol provenance.Policy
	if e.st != nil {
		pol = e.st.LicensePolicy()
	}
	if origin == provenance.OriginOpenRouterOpenWeight && !pol.AllowOpenRouterTrainingEnabled() {
		return fmt.Errorf("eval: OpenRouter training/promotion evaluator %q blocked by ALLOW_OPENROUTER_TRAINING=false", resolvedProvID)
	}
	dec, evalErr := provenance.Evaluate(provenance.Input{
		ProviderTOS:                tos,
		OriginClass:                origin,
		BillingPrivacyTier:         privacy,
		ModelName:                  resolvedModel,
		ServedModelVersion:         resolvedModel,
		VerifyStatus:               provenance.VerifyPassed,
		RequestedTrainable:         true,
		OpenRouterTrainingVerified: orTrainingLane && origin == provenance.OriginOpenRouterOpenWeight,
		LicensePolicy:              pol,
	})
	if evalErr != nil {
		return evalErr
	}
	if !dec.TrainingJudgeEligible || dec.ProprietaryLineage || origin.IsUnconditionallyNonTrainable() {
		return fmt.Errorf(
			"eval: provider %q (model=%q origin=%q license=%q) is not eligible to gate LoRA training promotion",
			resolvedProvID, resolvedModel, dec.OriginClass, dec.SourceLicense,
		)
	}
	return nil
}

func (e *Evaluator) resolveCompleterAndModel(
	ctx context.Context,
	cart *cartridge.Cartridge,
	opts RunOptions,
) (comp providers.TurnCompleter, providerID string, model string, err error) {
	reqProvID := strings.TrimSpace(opts.ProviderID)
	isAuto := reqProvID == "" || strings.EqualFold(reqProvID, router.ProviderAuto)

	if opts.Completer != nil {
		id := strings.TrimSpace(opts.Completer.ID())
		if id == "" {
			id = "custom_completer"
		}
		return opts.Completer, id, selectTargetModel(cart, opts.Completer, nil, opts.Model), nil
	}
	if e.completer != nil && (isAuto || reqProvID == e.completer.ID()) {
		id := strings.TrimSpace(e.completer.ID())
		if id == "" {
			id = "custom_completer"
		}
		return e.completer, id, selectTargetModel(cart, e.completer, nil, opts.Model), nil
	}
	if e.reg == nil {
		return nil, "", "", fmt.Errorf("%w: no provider registry configured", ErrNoEligibleCompleter)
	}

	now := e.nowFunc().UTC()
	eligible, err := e.st.EligibleProviders(ctx, now)
	if err != nil {
		return nil, "", "", fmt.Errorf("query eligible providers: %w", err)
	}
	eligByID := make(map[string]store.ProviderRecord, len(eligible))
	for _, p := range eligible {
		eligByID[p.ID] = p
	}

	checkStoreEligibility := func(id string, requireLocal bool) error {
		rec, getErr := e.st.GetProvider(ctx, id)
		if getErr != nil {
			if errors.Is(getErr, store.ErrNotFound) {
				// Provider was not mirrored into SQLite (e.g. lightweight unit test):
				// fall back to static ProviderSpec check from Registry.
				if spec, hasSpec := e.reg.Spec(id); hasSpec {
					if !spec.Enabled {
						return fmt.Errorf("%w: provider %q is disabled", ErrNoEligibleCompleter, id)
					}
					if requireLocal && spec.Kind != provenance.KindLocal {
						return fmt.Errorf("%w: provider %q is %s, expected local", ErrNoEligibleCompleter, id, spec.Kind)
					}
					if spec.Kind != provenance.KindLocal && !cart.EscalationAllowed() {
						return fmt.Errorf("%w: cartridge %q forbids non-local provider %q", ErrNoEligibleCompleter, cart.Name(), id)
					}
				}
				return nil
			}
			return getErr
		}
		if _, ok := eligByID[id]; !ok {
			return fmt.Errorf("%w: provider %q is disabled, expired, or over monthly budget cap", ErrNoEligibleCompleter, id)
		}
		if requireLocal && rec.Kind != provenance.KindLocal {
			return fmt.Errorf("%w: provider %q is %s, expected local", ErrNoEligibleCompleter, id, rec.Kind)
		}
		if rec.Kind != provenance.KindLocal && !cart.EscalationAllowed() {
			return fmt.Errorf("%w: cartridge %q forbids non-local provider %q", ErrNoEligibleCompleter, cart.Name(), id)
		}
		return nil
	}

	if !isAuto {
		c, ok := e.reg.Completer(reqProvID)
		if !ok {
			if _, hasDel := e.reg.Delegator(reqProvID); hasDel {
				return nil, "", "", fmt.Errorf(
					"%w: provider %q is a stateful subscription CLI TaskDelegator; galt eval requires a stateless TurnCompleter to control SystemPrompt and WorkspaceTools across A/B ablations",
					ErrNoEligibleCompleter, reqProvID,
				)
			}
			return nil, "", "", fmt.Errorf("%w: unknown TurnCompleter provider %q", ErrNoEligibleCompleter, reqProvID)
		}
		if err := checkStoreEligibility(reqProvID, false); err != nil {
			return nil, "", "", err
		}
		spec, hasSpec := e.reg.Spec(reqProvID)
		var specPtr *providers.ProviderSpec
		if hasSpec {
			specPtr = &spec
		}
		return c, reqProvID, selectTargetModel(cart, c, specPtr, opts.Model), nil
	}

	// Auto selection: prefer defaults.primary_local first, then any eligible local TurnCompleter.
	if primID := strings.TrimSpace(e.reg.Defaults().PrimaryLocal); primID != "" {
		if c, ok := e.reg.Completer(primID); ok && c.Kind() == provenance.KindLocal {
			if checkStoreEligibility(primID, true) == nil {
				spec, hasSpec := e.reg.Spec(primID)
				var specPtr *providers.ProviderSpec
				if hasSpec {
					specPtr = &spec
				}
				return c, primID, selectTargetModel(cart, c, specPtr, opts.Model), nil
			}
		}
	}

	for _, rec := range eligible {
		if rec.Kind != provenance.KindLocal {
			continue
		}
		if c, ok := e.reg.Completer(rec.ID); ok {
			spec, hasSpec := e.reg.Spec(rec.ID)
			var specPtr *providers.ProviderSpec
			if hasSpec {
				specPtr = &spec
			}
			return c, rec.ID, selectTargetModel(cart, c, specPtr, opts.Model), nil
		}
	}

	return nil, "", "", ErrNoEligibleCompleter
}

// selectTargetModel resolves the benchmark model name:
//   - Explicit opts.Model override always wins.
//   - For local providers, Cartridge runtime.preferred_local_models[0] takes
//     priority over the provider's generic DefaultModel so domain Cartridges are
//     benchmarked on their declared target socket/model by default.
//   - For non-local providers (e.g. explicit --provider openrouter), provider
//     DefaultModel takes priority so local Ollama tags are not sent upstream.
func selectTargetModel(
	cart *cartridge.Cartridge,
	comp providers.TurnCompleter,
	spec *providers.ProviderSpec,
	override string,
) string {
	if m := strings.TrimSpace(override); m != "" {
		return m
	}

	var cartPreferred string
	if cart != nil && len(cart.Manifest.Runtime.PreferredLocalModels) > 0 {
		cartPreferred = strings.TrimSpace(cart.Manifest.Runtime.PreferredLocalModels[0])
	}

	var provDefault string
	if comp != nil {
		provDefault = strings.TrimSpace(comp.DefaultModel())
	}
	if provDefault == "" && spec != nil {
		provDefault = strings.TrimSpace(spec.DefaultModel)
	}

	if comp != nil && comp.Kind() == provenance.KindLocal {
		if cartPreferred != "" {
			return cartPreferred
		}
		if provDefault != "" {
			return provDefault
		}
	} else {
		if provDefault != "" {
			return provDefault
		}
		if cartPreferred != "" {
			return cartPreferred
		}
	}

	if comp != nil && strings.TrimSpace(comp.ID()) != "" {
		return strings.TrimSpace(comp.ID())
	}
	return "default"
}

func (e *Evaluator) messageCounterFor(providerID, model string) agent.MessageTokenCounter {
	if e.tokenCounter == nil {
		return nil
	}
	return agent.MessageCounterFunc(func(ctx context.Context, msgs []providers.Message, tools []providers.ToolDef) (int, error) {
		est, err := e.tokenCounter.CountMessages(ctx, providerID, model, msgs, tools)
		if err != nil {
			return 0, err
		}
		return est.Tokens, nil
	})
}

func normalizeAndValidateCase(c *CaseSpec) error {
	if c == nil {
		return errors.New("eval: nil case spec")
	}
	c.ID = strings.TrimSpace(c.ID)
	c.Description = strings.TrimSpace(c.Description)
	c.Prompt = strings.TrimSpace(c.Prompt)

	if c.ID == "" {
		return errors.New("eval: case id is required")
	}
	if c.Prompt == "" {
		return fmt.Errorf("eval: case %q prompt is required", c.ID)
	}
	if c.MaxTurns < 0 {
		return fmt.Errorf("eval: case %q max_turns (%d) must be >= 0", c.ID, c.MaxTurns)
	}
	if c.MaxTurns == 0 {
		c.MaxTurns = DefaultMaxTurns
	}

	if len(c.Files) > 0 {
		normalized := make(map[string]string, len(c.Files))
		rawKeys := make([]string, 0, len(c.Files))
		for k := range c.Files {
			rawKeys = append(rawKeys, k)
		}
		sort.Strings(rawKeys)

		for _, rawKey := range rawKeys {
			cleanSlash, err := validateRelativeFixturePath(rawKey)
			if err != nil {
				return fmt.Errorf("case %q file %q: %w", c.ID, rawKey, err)
			}
			if _, dup := normalized[cleanSlash]; dup {
				return fmt.Errorf("eval: case %q defines duplicate normalized file path %q", c.ID, cleanSlash)
			}
			normalized[cleanSlash] = c.Files[rawKey]
		}
		if err := checkFileDirectoryCollisions(normalized); err != nil {
			return fmt.Errorf("case %q: %w", c.ID, err)
		}
		c.Files = normalized
	}

	if c.Verification != nil {
		c.Verification.Sandbox = strings.TrimSpace(c.Verification.Sandbox)
		switch c.Verification.Sandbox {
		case "", verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
		default:
			return fmt.Errorf("case %q: %w: %q", c.ID, verify.ErrSandboxUnsupported, c.Verification.Sandbox)
		}
		c.Verification.Image = strings.TrimSpace(c.Verification.Image)
		for i, cmd := range c.Verification.Commands {
			if len(cmd.Cmd) == 0 || strings.TrimSpace(cmd.Cmd[0]) == "" {
				return fmt.Errorf("case %q verification.commands[%d]: %w", c.ID, i, verify.ErrInvalidCommand)
			}
			c.Verification.Commands[i].Name = strings.TrimSpace(cmd.Name)
		}
	}

	return nil
}

func resolveEffectiveVerifySpec(
	cart *cartridge.Cartridge,
	c CaseSpec,
	sandboxOverride string,
	verifyTimeout time.Duration,
) (verify.Spec, error) {
	var spec verify.Spec
	if cart != nil {
		spec = router.ToVerifySpec(cart.Manifest.Verification, verifyTimeout)
	}

	if c.Verification != nil {
		if c.Verification.Sandbox != "" {
			caseSB := strings.ToLower(strings.TrimSpace(c.Verification.Sandbox))
			// Never allow a case-level `sandbox: none` to silently downgrade a Cartridge's
			// container sandbox floor; only an explicit operator SandboxOverride may override downward.
			if !((spec.Sandbox == verify.SandboxDocker || spec.Sandbox == verify.SandboxPodman) && (caseSB == "" || caseSB == verify.SandboxNone)) {
				spec.Sandbox = caseSB
			}
		}
		if c.Verification.Image != "" {
			spec.Image = strings.TrimSpace(c.Verification.Image)
		}
		if len(c.Verification.Commands) > 0 {
			cmds := make([]verify.CommandSpec, len(c.Verification.Commands))
			for i, cmd := range c.Verification.Commands {
				cmds[i] = verify.CommandSpec{
					Name:         strings.TrimSpace(cmd.Name),
					Cmd:          append([]string(nil), cmd.Cmd...),
					Required:     cmd.Required,
					FailOnOutput: cmd.FailOnOutput,
				}
			}
			spec.Commands = cmds
		}
	}

	if sandboxOverride != "" {
		spec.Sandbox = sandboxOverride
	}
	if verifyTimeout > 0 {
		spec.PerCommandTimeout = verifyTimeout
	}

	switch spec.Sandbox {
	case "", verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
	default:
		return verify.Spec{}, fmt.Errorf("%w: %q", verify.ErrSandboxUnsupported, spec.Sandbox)
	}

	hasRequired := false
	for i, cmd := range spec.Commands {
		if len(cmd.Cmd) == 0 || strings.TrimSpace(cmd.Cmd[0]) == "" {
			return verify.Spec{}, fmt.Errorf("%w: command[%d] (%q) has empty argv", verify.ErrInvalidCommand, i, cmd.Name)
		}
		if cmd.IsRequired() {
			hasRequired = true
		}
	}
	if !hasRequired {
		return verify.Spec{}, ErrVacuousVerification
	}
	return spec, nil
}

func resolveSuiteSandboxLabel(cart *cartridge.Cartridge, cases []CaseSpec, sandboxOverride string) string {
	if sandboxOverride != "" {
		return sandboxOverride
	}
	if cart != nil && strings.TrimSpace(cart.Manifest.Verification.Sandbox) != "" {
		base := strings.TrimSpace(cart.Manifest.Verification.Sandbox)
		// If every case explicitly overrides to the same container sandbox, report it.
		if len(cases) > 0 {
			common := ""
			allSame := true
			for i, c := range cases {
				s := base
				if c.Verification != nil && strings.TrimSpace(c.Verification.Sandbox) != "" {
					s = strings.TrimSpace(c.Verification.Sandbox)
				}
				if i == 0 {
					common = s
				} else if s != common {
					allSame = false
					break
				}
			}
			if allSame && common != "" {
				return common
			}
		}
		return base
	}
	return verify.SandboxNone
}

func normalizeSandboxOverride(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
		return s, nil
	default:
		return "", fmt.Errorf("%w: %q", verify.ErrSandboxUnsupported, raw)
	}
}

// validateRelativeFixturePath validates a CaseSpec.Files map key and returns its
// canonical forward-slash relative path, rejecting empty strings, NUL bytes,
// absolute paths, Windows volume prefixes, "." root references, or any ".."
// traversal segments.
func validateRelativeFixturePath(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty file path", ErrPathEscape)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in file path %q", ErrPathEscape, rel)
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: absolute file path %q is not allowed", ErrPathEscape, rel)
	}
	if filepath.VolumeName(trimmed) != "" || (len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", fmt.Errorf("%w: volume-prefixed path %q is not allowed", ErrPathEscape, rel)
	}

	normalizedSlashes := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasSuffix(normalizedSlashes, "/") {
		return "", fmt.Errorf("%w: directory trailing slash in file path %q", ErrPathEscape, rel)
	}
	for _, seg := range strings.Split(normalizedSlashes, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal '..' in file path %q", ErrPathEscape, rel)
		}
	}

	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(normalizedSlashes)))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: file path %q escapes workspace root", ErrPathEscape, rel)
	}
	return cleaned, nil
}

func checkFileDirectoryCollisions(files map[string]string) error {
	dirs := make(map[string]string)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		parts := strings.Split(k, "/")
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if _, isFile := files[anc]; isFile {
				return fmt.Errorf("fixture path %q conflicts with file at ancestor %q", k, anc)
			}
			dirs[anc] = k
		}
		if child, isDir := dirs[k]; isDir {
			return fmt.Errorf("fixture file %q conflicts with directory path required by %q", k, child)
		}
	}
	return nil
}

func materializeCaseWorkspace(tempPrefix string, files map[string]string) (string, error) {
	rawDir, err := os.MkdirTemp("", tempPrefix)
	if err != nil {
		return "", fmt.Errorf("create eval temp workspace: %w", err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(rawDir)
		}
	}()

	if err := os.Chmod(rawDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod eval temp workspace: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		return "", fmt.Errorf("eval symlinks on temp workspace: %w", err)
	}

	if len(files) > 0 {
		keys := make([]string, 0, len(files))
		cleanedMap := make(map[string]string, len(files))
		for rawRel, content := range files {
			cleanSlash, err := validateRelativeFixturePath(rawRel)
			if err != nil {
				return "", err
			}
			if _, dup := cleanedMap[cleanSlash]; dup {
				return "", fmt.Errorf("eval: duplicate normalized fixture path %q", cleanSlash)
			}
			cleanedMap[cleanSlash] = content
			keys = append(keys, cleanSlash)
		}
		if err := checkFileDirectoryCollisions(cleanedMap); err != nil {
			return "", err
		}
		sort.Strings(keys)

		for _, cleanSlash := range keys {
			target := filepath.Join(realRoot, filepath.FromSlash(cleanSlash))
			if !isStrictSubpath(realRoot, target) {
				return "", fmt.Errorf("%w: fixture %q escapes temp workspace", ErrPathEscape, cleanSlash)
			}
			parentDir := filepath.Dir(target)
			if err := os.MkdirAll(parentDir, 0o755); err != nil {
				return "", fmt.Errorf("mkdir fixture parent for %q: %w", cleanSlash, err)
			}
			realParent, err := filepath.EvalSymlinks(parentDir)
			if err != nil || (realParent != realRoot && !isStrictSubpath(realRoot, realParent)) {
				return "", fmt.Errorf("%w: fixture parent of %q escapes temp workspace", ErrPathEscape, cleanSlash)
			}

			perm := os.FileMode(0o644)
			if strings.HasSuffix(cleanSlash, ".sh") {
				perm = 0o755
			}
			safeTarget := filepath.Join(realParent, filepath.Base(target))
			if err := writeFixtureFileNoFollow(safeTarget, []byte(cleanedMap[cleanSlash]), perm); err != nil {
				return "", fmt.Errorf("write fixture %q: %w", cleanSlash, err)
			}
		}
	}

	cleanupOnErr = false
	return realRoot, nil
}

func writeFixtureFileNoFollow(path string, content []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: symlink race detected writing %q", ErrPathEscape, filepath.Base(path))
		}
		return err
	}
	_, writeErr := f.Write(content)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func readFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: symlink rejected reading %q", ErrPathEscape, filepath.Base(path))
		}
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d byte cap", filepath.Base(path), maxBytes)
	}
	return data, nil
}

func isStrictSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}
