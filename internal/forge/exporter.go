package forge

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

const (
	// Supported fine-tuning dataset JSONL formats.
	FormatChatML   = "chatml"
	FormatShareGPT = "sharegpt"
	FormatDPO      = "dpo"

	// AttestationSchemaVersion identifies the attestation.json schema contract.
	AttestationSchemaVersion = 1

	// AttestationFileName is the provenance manifest written beside <format>_train.jsonl.
	AttestationFileName = "attestation.json"

	// maxExpandedFetchLimit caps the SQLite pre-deduplication window when Limit > 0.
	maxExpandedFetchLimit = 50000
)

var (
	// ErrCleanRoomViolation is returned whenever a candidate execution, recipe,
	// or DPO pair returned from storage fails second-layer ADR-001 verification.
	// The exporter always fails closed rather than silently dropping tainted rows.
	ErrCleanRoomViolation = errors.New("forge: clean-room provenance violation")

	// ErrInvalidFormat is returned when ExportOptions.Format is not recognized.
	ErrInvalidFormat = errors.New("forge: unsupported export format")
)

// ExportOptions configures a clean-room dataset export pass.
//
// Go mentorship note on boolean option fields:
// In Go, an omitted struct bool defaults to false. Callers wanting the standard
// SFT behavior (including verified clean-room recipes alongside executions)
// should either construct options from DefaultExportOptions() or bind a CLI flag
// whose default is true (e.g. fs.Bool("include-recipes", true, ...)) rather than
// forcing *bool pointer allocation on every caller. When Format is FormatDPO,
// IncludeRecipes is ignored because single-pattern recipes have no rejected side.
type ExportOptions struct {
	Store          *store.SQLite
	OutDir         string
	Format         string   // "chatml" (default), "sharegpt", or "dpo"
	CapabilityTag  string   // Optional exact capability_tag filter
	CartridgeDirs  []string // Optional Cartridge search roots for domain SystemPrompt lookup
	IncludeRecipes bool     // Include active clean-room recipes in SFT formats ("chatml" / "sharegpt")
	Limit          int      // Maximum emitted JSONL records (0 = unbounded up to store ceiling)
	NowFunc        func() time.Time
}

// DefaultExportOptions returns ExportOptions pre-populated with SFT defaults
// (Format: "chatml", IncludeRecipes: true).
func DefaultExportOptions() ExportOptions {
	return ExportOptions{
		Format:         FormatChatML,
		IncludeRecipes: true,
	}
}

// AttestationManifest records the cryptographic digest, record breakdown,
// license inventory, and ADR-001 verification status of an exported dataset.
type AttestationManifest struct {
	SchemaVersion       int            `json:"schema_version"`
	Format              string         `json:"format"`
	CapabilityTagFilter string         `json:"capability_tag_filter"`
	GeneratedAt         string         `json:"generated_at"`
	DatasetFile         string         `json:"dataset_file"`
	DatasetSHA256       string         `json:"dataset_sha256"`
	DatasetBytes        int64          `json:"dataset_bytes"`
	RecordCount         int            `json:"record_count"`
	ExecutionRecords    int            `json:"execution_records"`
	RecipeRecords       int            `json:"recipe_records"`
	DPOPairs            int            `json:"dpo_pairs"`
	SecretsRedacted     int            `json:"secrets_redacted"`
	LicenseCounts       map[string]int `json:"license_counts"`
	CleanRoomVerified   bool           `json:"clean_room_verified"`
}

// ChatMLMessage models a single OpenAI/Qwen/Unsloth ChatML role-content turn.
type ChatMLMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatMLRecord is one SFT training line in chatml_train.jsonl.
type ChatMLRecord struct {
	ID            string          `json:"id"`
	CapabilityTag string          `json:"capability_tag"`
	SourceLicense string          `json:"source_license"`
	OriginModel   string          `json:"origin_model"`
	Messages      []ChatMLMessage `json:"messages"`
}

// ShareGPTTurn models a single Axolotl/LLaMA-Factory ShareGPT turn.
type ShareGPTTurn struct {
	From  string `json:"from"`
	Value string `json:"value"`
}

// ShareGPTRecord is one SFT training line in sharegpt_train.jsonl.
type ShareGPTRecord struct {
	ID            string         `json:"id"`
	CapabilityTag string         `json:"capability_tag"`
	SourceLicense string         `json:"source_license"`
	Conversations []ShareGPTTurn `json:"conversations"`
}

// DPORecord is one Direct Preference Optimization line in dpo_train.jsonl.
type DPORecord struct {
	ID            string `json:"id"`
	CapabilityTag string `json:"capability_tag"`
	SourceLicense string `json:"source_license"`
	Prompt        string `json:"prompt"`
	Chosen        string `json:"chosen"`
	Rejected      string `json:"rejected"`
}

// countingWriter tracks exact raw byte length written to disk without buffering.
type countingWriter struct {
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	cw.n += int64(len(p))
	return len(p), nil
}

// ExportTrainingDataset queries clean-room training records from SQLite,
// re-verifies every candidate against ADR-001 provenance rules in Go, scrubs
// accidental credentials, deduplicates identical training examples by SHA-256
// content hash, and atomically writes <OutDir>/<format>_train.jsonl alongside
// <OutDir>/attestation.json.
func ExportTrainingDataset(ctx context.Context, opts ExportOptions) (AttestationManifest, error) {
	if err := ctx.Err(); err != nil {
		return AttestationManifest{}, err
	}
	if opts.Store == nil {
		return AttestationManifest{}, errors.New("forge: store is required")
	}
	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" {
		return AttestationManifest{}, errors.New("forge: output directory is required")
	}
	if opts.Limit < 0 {
		return AttestationManifest{}, fmt.Errorf("forge: limit (%d) must be >= 0", opts.Limit)
	}

	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = FormatChatML
	}
	switch format {
	case FormatChatML, FormatShareGPT, FormatDPO:
	default:
		return AttestationManifest{}, fmt.Errorf("%w: %q (expected %q, %q, or %q)",
			ErrInvalidFormat, opts.Format, FormatChatML, FormatShareGPT, FormatDPO)
	}

	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	capFilter := strings.TrimSpace(opts.CapabilityTag)

	// Over-fetch slightly when opts.Limit > 0 so SHA-256 deduplication of repeated
	// benchmark traces does not prematurely starve the requested unique record count.
	queryLimit := 0
	if opts.Limit > 0 {
		queryLimit = opts.Limit * 4
		if queryLimit < 100 {
			queryLimit = 100
		}
		if queryLimit > maxExpandedFetchLimit {
			queryLimit = maxExpandedFetchLimit
		}
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return AttestationManifest{}, fmt.Errorf("create export directory %q: %w", outDir, err)
	}

	datasetBaseName := fmt.Sprintf("%s_train.jsonl", format)
	datasetFinalPath := filepath.Join(outDir, datasetBaseName)

	tmpFile, err := os.CreateTemp(outDir, fmt.Sprintf(".%s.tmp-*", datasetBaseName))
	if err != nil {
		return AttestationManifest{}, fmt.Errorf("create temp dataset file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	// Enforce strict 0600 permissions regardless of process umask before writing
	// any training prompt or workspace trace bytes.
	if err := tmpFile.Chmod(0o600); err != nil {
		return AttestationManifest{}, fmt.Errorf("chmod 0600 temp dataset file: %w", err)
	}

	hasher := sha256.New()
	var byteCount countingWriter
	bufWriter := bufio.NewWriterSize(io.MultiWriter(tmpFile, hasher, &byteCount), 64*1024)

	// SetEscapeHTML(false) preserves literal '<', '>', and '&' operators in Go,
	// Python, shell, and Jsonnet code snippets rather than mangling them into
	// \u003c / \u003e / \u0026 inside raw JSONL lines.
	enc := json.NewEncoder(bufWriter)
	enc.SetEscapeHTML(false)

	manifest := AttestationManifest{
		SchemaVersion:       AttestationSchemaVersion,
		Format:              format,
		CapabilityTagFilter: capFilter,
		GeneratedAt:         nowFn().UTC().Format("2006-01-02T15:04:05Z"),
		DatasetFile:         datasetBaseName,
		LicenseCounts:       make(map[string]int),
		CleanRoomVerified:   true,
	}

	sysPromptResolver := newSystemPromptResolver(opts.CartridgeDirs)

	switch format {
	case FormatChatML, FormatShareGPT:
		if err := exportSFTRecords(ctx, opts, format, queryLimit, sysPromptResolver, enc, &manifest); err != nil {
			return AttestationManifest{}, err
		}
	case FormatDPO:
		if err := exportDPORecords(ctx, opts, queryLimit, enc, &manifest); err != nil {
			return AttestationManifest{}, err
		}
	}

	if err := bufWriter.Flush(); err != nil {
		return AttestationManifest{}, fmt.Errorf("flush dataset buffer: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return AttestationManifest{}, fmt.Errorf("fsync temp dataset file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return AttestationManifest{}, fmt.Errorf("close temp dataset file: %w", err)
	}

	manifest.DatasetSHA256 = hex.EncodeToString(hasher.Sum(nil))
	manifest.DatasetBytes = byteCount.n

	// Publish the dataset file via atomic POSIX rename(2) before writing
	// attestation.json so observers never see an attestation referencing a
	// missing or half-written JSONL file.
	if err := os.Rename(tmpPath, datasetFinalPath); err != nil {
		return AttestationManifest{}, fmt.Errorf("atomic rename dataset to %q: %w", datasetFinalPath, err)
	}
	committed = true

	attestationPath := filepath.Join(outDir, AttestationFileName)
	if err := writeAtomicJSON(outDir, attestationPath, manifest); err != nil {
		_ = os.Remove(datasetFinalPath)
		return AttestationManifest{}, err
	}

	return manifest, nil
}

// sftCandidate normalizes either an ExecutionRecord or a Recipe after clean-room
// validation so both pass through identical secret scrubbing, deduplication, and
// ChatML/ShareGPT serialization.
type sftCandidate struct {
	id            string
	capabilityTag string
	sourceLicense string
	originModel   string
	userPrompt    string
	assistantOut  string
	isRecipe      bool
}

func exportSFTRecords(
	ctx context.Context,
	opts ExportOptions,
	format string,
	queryLimit int,
	sysResolver *systemPromptResolver,
	enc *json.Encoder,
	manifest *AttestationManifest,
) error {
	execs, err := opts.Store.ListCleanRoomTrainingExecutions(ctx, opts.CapabilityTag, queryLimit)
	if err != nil {
		return fmt.Errorf("query clean-room executions: %w", err)
	}

	var recipes []store.Recipe
	if opts.IncludeRecipes {
		recipes, err = opts.Store.ListCleanRoomTrainingRecipes(ctx, opts.CapabilityTag, queryLimit)
		if err != nil {
			return fmt.Errorf("query clean-room recipes: %w", err)
		}
	}

	// Phase 1 (Fail-Closed Defense-in-Depth): Verify EVERY returned row before
	// deduplication or limit truncation so a tainted row in SQLite can never
	// slip past unnoticed behind an earlier duplicate or a small --limit.
	candidates := make([]sftCandidate, 0, len(execs)+len(recipes))

	for _, ex := range execs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifyCleanRoomExecution(ctx, opts.Store, ex); err != nil {
			return err
		}
		prompt := strings.TrimSpace(ex.PromptText)
		output := strings.TrimSpace(ex.OutputText)
		if prompt == "" || output == "" {
			// Telemetry-only execution rows without full prompt/output text cannot
			// form valid supervised turns (training on empty completions induces
			// premature EOS collapse in LoRA adapters).
			continue
		}
		candidates = append(candidates, sftCandidate{
			id:            ex.ID,
			capabilityTag: strings.TrimSpace(ex.CapabilityTag),
			sourceLicense: strings.TrimSpace(ex.SourceLicense),
			originModel:   strings.TrimSpace(ex.ModelName),
			userPrompt:    prompt,
			assistantOut:  output,
			isRecipe:      false,
		})
	}

	for _, rec := range recipes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifyCleanRoomRecipe(rec, opts.Store.LicensePolicy()); err != nil {
			return err
		}
		prompt := formatRecipeUserPrompt(rec)
		output := strings.TrimSpace(rec.SolutionPattern)
		if prompt == "" || output == "" {
			continue
		}
		originModel := strings.TrimSpace(rec.OriginModel)
		if originModel == "" {
			originModel = strings.TrimSpace(rec.OriginProvider)
		}
		candidates = append(candidates, sftCandidate{
			id:            rec.ID,
			capabilityTag: strings.TrimSpace(rec.CapabilityTag),
			sourceLicense: strings.TrimSpace(rec.SourceLicense),
			originModel:   originModel,
			userPrompt:    prompt,
			assistantOut:  output,
			isRecipe:      true,
		})
	}

	// Phase 2: Scrub secrets, deduplicate by SHA-256(capability_tag + prompt + assistant_output),
	// and stream JSONL records up to opts.Limit.
	//
	// Why deduplication happens AFTER ScrubSecrets:
	// Repeated benchmark or CI runs that differ only in an ephemeral bearer token
	// collapse to the same scrubbed canonical text, preventing near-duplicate
	// memorization during small-rank LoRA fine-tuning.
	seenHashes := make(map[[32]byte]struct{}, len(candidates))

	for _, cand := range candidates {
		if opts.Limit > 0 && manifest.RecordCount >= opts.Limit {
			break
		}

		sysPrompt, sysRedactions := sysResolver.Resolve(cand.capabilityTag)
		scrubbedPrompt, promptRedactions := ScrubSecrets(cand.userPrompt)
		scrubbedOutput, outputRedactions := ScrubSecrets(cand.assistantOut)

		contentKey := computeSFTContentHash(cand.capabilityTag, scrubbedPrompt, scrubbedOutput)
		if _, dup := seenHashes[contentKey]; dup {
			continue
		}
		seenHashes[contentKey] = struct{}{}

		switch format {
		case FormatChatML:
			rec := ChatMLRecord{
				ID:            cand.id,
				CapabilityTag: cand.capabilityTag,
				SourceLicense: cand.sourceLicense,
				OriginModel:   cand.originModel,
				Messages: []ChatMLMessage{
					{Role: "system", Content: sysPrompt},
					{Role: "user", Content: scrubbedPrompt},
					{Role: "assistant", Content: scrubbedOutput},
				},
			}
			if err := enc.Encode(rec); err != nil {
				return fmt.Errorf("encode chatml record %q: %w", cand.id, err)
			}
		case FormatShareGPT:
			rec := ShareGPTRecord{
				ID:            cand.id,
				CapabilityTag: cand.capabilityTag,
				SourceLicense: cand.sourceLicense,
				Conversations: []ShareGPTTurn{
					{From: "system", Value: sysPrompt},
					{From: "human", Value: scrubbedPrompt},
					{From: "gpt", Value: scrubbedOutput},
				},
			}
			if err := enc.Encode(rec); err != nil {
				return fmt.Errorf("encode sharegpt record %q: %w", cand.id, err)
			}
		}

		manifest.RecordCount++
		if cand.isRecipe {
			manifest.RecipeRecords++
		} else {
			manifest.ExecutionRecords++
		}
		manifest.SecretsRedacted += sysRedactions + promptRedactions + outputRedactions
		manifest.LicenseCounts[cand.sourceLicense]++
	}

	return nil
}

func exportDPORecords(
	ctx context.Context,
	opts ExportOptions,
	queryLimit int,
	enc *json.Encoder,
	manifest *AttestationManifest,
) error {
	pairs, err := opts.Store.ListCleanRoomDPOPairs(ctx, opts.CapabilityTag, queryLimit)
	if err != nil {
		return fmt.Errorf("query clean-room DPO pairs: %w", err)
	}

	// Phase 1 (Fail-Closed Defense-in-Depth): Hydrate and re-verify BOTH Chosen
	// and Rejected executions in Go. Notice why checking Rejected matters: in DPO
	// training, the negative completion is serialized verbatim into dpo_train.jsonl
	// and contributes directly to the policy gradient log-ratio. A failed run from
	// a proprietary or non-permissive local model (e.g. Gemma 3 / Llama) must
	// never leak through as a rejected sample.
	for _, pair := range pairs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifyCleanRoomDPOPair(ctx, opts.Store, pair); err != nil {
			return err
		}
	}

	seenHashes := make(map[[32]byte]struct{}, len(pairs))

	for _, pair := range pairs {
		if opts.Limit > 0 && manifest.RecordCount >= opts.Limit {
			break
		}

		prompt := strings.TrimSpace(pair.PromptText)
		chosen := strings.TrimSpace(pair.ChosenOutput)
		rejected := strings.TrimSpace(pair.RejectedOutput)
		if prompt == "" || chosen == "" || rejected == "" {
			continue
		}

		scrubbedPrompt, promptRedactions := ScrubSecrets(prompt)
		scrubbedChosen, chosenRedactions := ScrubSecrets(chosen)
		scrubbedRejected, rejectedRedactions := ScrubSecrets(rejected)

		// Guard against degenerate zero-margin DPO pairs if two runs differed only
		// by a scrubbed credential value.
		if scrubbedChosen == scrubbedRejected {
			continue
		}

		capTag := strings.TrimSpace(pair.CapabilityTag)
		lic := strings.TrimSpace(pair.ChosenLicense)

		pairHash := computeDPOContentHash(capTag, scrubbedPrompt, scrubbedChosen, scrubbedRejected)
		if _, dup := seenHashes[pairHash]; dup {
			continue
		}
		seenHashes[pairHash] = struct{}{}

		rec := DPORecord{
			ID:            fmt.Sprintf("%s:%s", pair.ChosenExecutionID, pair.RejectedExecutionID),
			CapabilityTag: capTag,
			SourceLicense: lic,
			Prompt:        scrubbedPrompt,
			Chosen:        scrubbedChosen,
			Rejected:      scrubbedRejected,
		}
		if err := enc.Encode(rec); err != nil {
			return fmt.Errorf("encode dpo record %q: %w", rec.ID, err)
		}

		manifest.RecordCount++
		manifest.DPOPairs++
		manifest.SecretsRedacted += promptRedactions + chosenRedactions + rejectedRedactions
		manifest.LicenseCounts[lic]++
	}

	return nil
}

// verifyCleanRoomExecution performs the second-layer Go clean-room check on an
// ExecutionRecord, re-running provenance.Evaluate and verifying parent/recipe
// taint invariants directly against SQLite.
func verifyCleanRoomExecution(ctx context.Context, st *store.SQLite, ex store.ExecutionRecord) error {
	if ex.ProprietaryLineage ||
		ex.JudgeTainted ||
		ex.TOSClass == provenance.TOSProprietary ||
		ex.OriginClass == "" ||
		ex.OriginClass.IsUnconditionallyNonTrainable() ||
		!ex.BillingPrivacyTier.PermitsTrainingEligibility() ||
		strings.TrimSpace(ex.CommercialCartridgeRef) != "" ||
		strings.TrimSpace(ex.SourceLicense) == provenance.LicenseGaltOpsCommercial ||
		!ex.VerifiedPass ||
		ex.VerifyStatus != provenance.VerifyPassed ||
		!ex.Trainable ||
		!ex.TrainingEligible ||
		!provenance.IsTrainableLicense(ex.TOSClass, ex.SourceLicense) {
		return fmt.Errorf(
			"%w: execution %q failed clean-room invariants (origin=%q privacy=%q tos=%q lineage=%v judge_tainted=%v verified_pass=%v status=%q trainable=%v training_eligible=%v license=%q)",
			ErrCleanRoomViolation, ex.ID, ex.OriginClass, ex.BillingPrivacyTier, ex.TOSClass,
			ex.ProprietaryLineage, ex.JudgeTainted, ex.VerifiedPass, ex.VerifyStatus,
			ex.Trainable, ex.TrainingEligible, ex.SourceLicense,
		)
	}

	if parentID := strings.TrimSpace(ex.ParentExecutionID); parentID != "" {
		tainted, err := st.IsExecutionTainted(ctx, parentID)
		if err != nil {
			return fmt.Errorf("verify parent execution %q for %q: %w", parentID, ex.ID, err)
		}
		if tainted {
			return fmt.Errorf("%w: execution %q inherits proprietary taint from parent %q", ErrCleanRoomViolation, ex.ID, parentID)
		}
		commTainted, commRef, _, cErr := st.IsExecutionCommercialTainted(ctx, parentID)
		if cErr != nil {
			return fmt.Errorf("verify commercial parent execution %q for %q: %w", parentID, ex.ID, cErr)
		}
		if commTainted {
			return fmt.Errorf("%w: execution %q inherits GaltOps-Commercial taint (%s) from parent %q", ErrCleanRoomViolation, ex.ID, commRef, parentID)
		}
	}

	// Always hydrate execution_recipes from SQLite even if primary ex.RecipeID is empty
	// so join-table links to a proprietary recipe can never slip past recipe taint checks.
	hydrated := ex
	if len(hydrated.RecipeIDs) == 0 {
		fullExec, err := st.GetExecution(ctx, ex.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: execution %q missing from storage during recipe provenance check", ErrCleanRoomViolation, ex.ID)
			}
			return fmt.Errorf("hydrate execution %q recipes: %w", ex.ID, err)
		}
		hydrated = fullExec
	}
	if err := verifyExecutionRecipesCleanRoom(ctx, st, hydrated); err != nil {
		return err
	}

	orVerified := ex.OriginClass == provenance.OriginOpenRouterOpenWeight && ex.TrainingEligible
	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                ex.TOSClass,
		OriginClass:                ex.OriginClass,
		BillingPrivacyTier:         ex.BillingPrivacyTier,
		ModelName:                  ex.ModelName,
		ServedModelVersion:         ex.ServedModelVersion,
		DeclaredLicense:            ex.SourceLicense,
		LicenseRef:                 ex.LicenseRef,
		VerifyStatus:               ex.VerifyStatus,
		RequestedTrainable:         ex.Trainable && ex.TrainingEligible,
		ProprietaryTainted:         ex.ProprietaryLineage,
		JudgeTainted:               ex.JudgeTainted,
		OpenRouterTrainingVerified: orVerified,
		IsSeedOrStatic:             ex.OriginClass == provenance.OriginUserAuthored || ex.OriginClass == provenance.OriginCartridgeSeed,
		LicensePolicy:              st.LicensePolicy(),
	})
	if err != nil {
		return fmt.Errorf("%w: evaluate execution %q provenance: %v", ErrCleanRoomViolation, ex.ID, err)
	}
	if dec.ProprietaryLineage || dec.JudgeTainted || !dec.VerifiedPass || !dec.Trainable || !dec.TrainingEligible || !provenance.IsTrainableLicense(dec.TOSClass, dec.SourceLicense) {
		return fmt.Errorf(
			"%w: execution %q rejected by provenance.Evaluate (model=%q origin=%q resolved_license=%q trainable=%v training_eligible=%v)",
			ErrCleanRoomViolation, ex.ID, ex.ModelName, dec.OriginClass, dec.SourceLicense, dec.Trainable, dec.TrainingEligible,
		)
	}
	return nil
}

// verifyCleanRoomRecipe performs the second-layer Go clean-room check on a Recipe.
func verifyCleanRoomRecipe(rec store.Recipe, licPol provenance.Policy) error {
	if rec.Status != store.RecipeStatusActive ||
		rec.ProprietaryLineage ||
		rec.JudgeTainted ||
		rec.TOSClass == provenance.TOSProprietary ||
		rec.OriginClass == "" ||
		rec.OriginClass.IsUnconditionallyNonTrainable() ||
		!rec.BillingPrivacyTier.PermitsTrainingEligibility() ||
		strings.TrimSpace(rec.CommercialCartridgeRef) != "" ||
		strings.TrimSpace(rec.SourceLicense) == provenance.LicenseGaltOpsCommercial ||
		!rec.VerifiedPass ||
		rec.VerifyStatus != provenance.VerifyPassed ||
		!rec.Trainable ||
		!rec.TrainingEligible ||
		!provenance.IsTrainableLicense(rec.TOSClass, rec.SourceLicense) {
		return fmt.Errorf(
			"%w: recipe %q failed clean-room invariants (status=%q origin=%q privacy=%q tos=%q lineage=%v judge_tainted=%v verified_pass=%v trainable=%v training_eligible=%v license=%q)",
			ErrCleanRoomViolation, rec.ID, rec.Status, rec.OriginClass, rec.BillingPrivacyTier, rec.TOSClass,
			rec.ProprietaryLineage, rec.JudgeTainted, rec.VerifiedPass, rec.Trainable, rec.TrainingEligible, rec.SourceLicense,
		)
	}

	isSeed := rec.OriginProvider == provenance.SystemProviderSeed ||
		rec.OriginClass == provenance.OriginCartridgeSeed ||
		rec.OriginClass == provenance.OriginUserAuthored
	orVerified := rec.OriginClass == provenance.OriginOpenRouterOpenWeight && rec.TrainingEligible
	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                rec.TOSClass,
		OriginClass:                rec.OriginClass,
		BillingPrivacyTier:         rec.BillingPrivacyTier,
		ModelName:                  rec.OriginModel,
		ServedModelVersion:         rec.ServedModelVersion,
		DeclaredLicense:            rec.SourceLicense,
		LicenseRef:                 rec.LicenseRef,
		VerifyStatus:               rec.VerifyStatus,
		RequestedTrainable:         rec.Trainable && rec.TrainingEligible,
		ProprietaryTainted:         rec.ProprietaryLineage,
		JudgeTainted:               rec.JudgeTainted,
		OpenRouterTrainingVerified: orVerified,
		IsSeedOrStatic:             isSeed,
		LicensePolicy:              licPol,
	})
	if err != nil {
		return fmt.Errorf("%w: evaluate recipe %q provenance: %v", ErrCleanRoomViolation, rec.ID, err)
	}
	if dec.ProprietaryLineage || dec.JudgeTainted || !dec.VerifiedPass || !dec.Trainable || !dec.TrainingEligible || !provenance.IsTrainableLicense(dec.TOSClass, dec.SourceLicense) {
		return fmt.Errorf(
			"%w: recipe %q rejected by provenance.Evaluate (origin_model=%q origin=%q resolved_license=%q trainable=%v training_eligible=%v)",
			ErrCleanRoomViolation, rec.ID, rec.OriginModel, dec.OriginClass, dec.SourceLicense, dec.Trainable, dec.TrainingEligible,
		)
	}
	return nil
}

// verifyCleanRoomDPOPair re-verifies the Chosen execution via full trainable
// provenance rules AND ensures the Rejected (failed) execution carries zero
// proprietary taint and uses a permissive clean-room model/license.
func verifyCleanRoomDPOPair(ctx context.Context, st *store.SQLite, pair store.CleanRoomDPOPair) error {
	chosenExec, err := st.GetExecution(ctx, pair.ChosenExecutionID)
	if err != nil {
		return fmt.Errorf("load chosen DPO execution %q: %w", pair.ChosenExecutionID, err)
	}
	if err := verifyCleanRoomExecution(ctx, st, chosenExec); err != nil {
		return fmt.Errorf("chosen DPO side: %w", err)
	}
	if err := verifyExecutionRecipesCleanRoom(ctx, st, chosenExec); err != nil {
		return fmt.Errorf("chosen DPO recipes: %w", err)
	}

	rejectedExec, err := st.GetExecution(ctx, pair.RejectedExecutionID)
	if err != nil {
		return fmt.Errorf("load rejected DPO execution %q: %w", pair.RejectedExecutionID, err)
	}
	if rejectedExec.ProprietaryLineage ||
		rejectedExec.JudgeTainted ||
		rejectedExec.TOSClass == provenance.TOSProprietary ||
		rejectedExec.OriginClass == "" ||
		rejectedExec.OriginClass.IsUnconditionallyNonTrainable() ||
		!rejectedExec.BillingPrivacyTier.PermitsTrainingEligibility() ||
		strings.TrimSpace(rejectedExec.CommercialCartridgeRef) != "" ||
		strings.TrimSpace(rejectedExec.SourceLicense) == provenance.LicenseGaltOpsCommercial ||
		!provenance.IsTrainableLicense(rejectedExec.TOSClass, rejectedExec.SourceLicense) {
		return fmt.Errorf(
			"%w: rejected DPO execution %q is not clean-room (origin=%q privacy=%q tos=%q lineage=%v judge_tainted=%v model=%q license=%q)",
			ErrCleanRoomViolation, rejectedExec.ID, rejectedExec.OriginClass, rejectedExec.BillingPrivacyTier,
			rejectedExec.TOSClass, rejectedExec.ProprietaryLineage, rejectedExec.JudgeTainted,
			rejectedExec.ModelName, rejectedExec.SourceLicense,
		)
	}
	if rejectedExec.TOSClass == provenance.TOSOpenPermissive {
		if lic, ok := provenance.ClassifyOpenWeightModelWithPolicy(rejectedExec.ModelName, st.LicensePolicy()); !ok {
			return fmt.Errorf(
				"%w: rejected DPO execution %q uses non-permissive model %q (%s)",
				ErrCleanRoomViolation, rejectedExec.ID, rejectedExec.ModelName, lic,
			)
		}
	}
	if parentID := strings.TrimSpace(rejectedExec.ParentExecutionID); parentID != "" {
		tainted, err := st.IsExecutionTainted(ctx, parentID)
		if err != nil {
			return fmt.Errorf("verify parent execution %q for rejected DPO %q: %w", parentID, rejectedExec.ID, err)
		}
		if tainted {
			return fmt.Errorf(
				"%w: rejected DPO execution %q inherits proprietary taint from parent %q",
				ErrCleanRoomViolation, rejectedExec.ID, parentID,
			)
		}
	}
	if err := verifyExecutionRecipesCleanRoom(ctx, st, rejectedExec); err != nil {
		return fmt.Errorf("rejected DPO recipes: %w", err)
	}

	return nil
}

// verifyExecutionRecipesCleanRoom checks every recipe hint linked to ex so no
// proprietary recipe context can leak through a manually tampered execution row.
func verifyExecutionRecipesCleanRoom(ctx context.Context, st *store.SQLite, ex store.ExecutionRecord) error {
	for _, rid := range ex.RecipeIDs {
		if strings.TrimSpace(rid) == "" {
			continue
		}
		rec, err := st.GetRecipe(ctx, rid)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: execution %q references missing recipe %q (cannot verify provenance)", ErrCleanRoomViolation, ex.ID, rid)
			}
			return fmt.Errorf("verify linked recipe %q on execution %q: %w", rid, ex.ID, err)
		}
		if rec.ProprietaryLineage || rec.TOSClass == provenance.TOSProprietary ||
			rec.OriginClass.IsUnconditionallyNonTrainable() ||
			strings.TrimSpace(rec.CommercialCartridgeRef) != "" ||
			strings.TrimSpace(rec.SourceLicense) == provenance.LicenseGaltOpsCommercial {
			return fmt.Errorf(
				"%w: execution %q linked to non-clean-room recipe %q (license=%q origin=%q)",
				ErrCleanRoomViolation, ex.ID, rid, rec.SourceLicense, rec.OriginClass,
			)
		}
	}
	return nil
}

// formatRecipeUserPrompt synthesizes a deterministic supervised user turn from
// a cached Recipe's Title and Intent.
func formatRecipeUserPrompt(rec store.Recipe) string {
	title := strings.TrimSpace(rec.Title)
	intent := strings.TrimSpace(rec.Intent)
	switch {
	case title == "" && intent == "":
		return ""
	case title == "" || strings.EqualFold(title, intent):
		return intent
	case intent == "":
		return title
	default:
		return title + "\n\n" + intent
	}
}

// computeSFTContentHash computes SHA-256(capability_tag + "\x00" + prompt + "\x00" + assistant_output)
// using NUL separators so boundary shifts between fields can never collide.
func computeSFTContentHash(capabilityTag, prompt, assistantOutput string) [32]byte {
	h := sha256.New()
	_, _ = io.WriteString(h, capabilityTag)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, prompt)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, assistantOutput)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func computeDPOContentHash(capabilityTag, prompt, chosen, rejected string) [32]byte {
	h := sha256.New()
	_, _ = io.WriteString(h, capabilityTag)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, prompt)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, chosen)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, rejected)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// systemPromptResolver memoizes Cartridge SystemPrompt lookups by capability_tag
// and scrubs them once so system framing is fast and secret-free.
type systemPromptResolver struct {
	searchDirs []string
	cache      map[string]resolvedSysPrompt
}

type resolvedSysPrompt struct {
	text       string
	redactions int
}

func newSystemPromptResolver(dirs []string) *systemPromptResolver {
	return &systemPromptResolver{
		searchDirs: append([]string(nil), dirs...),
		cache:      make(map[string]resolvedSysPrompt),
	}
}

func (r *systemPromptResolver) Resolve(capabilityTag string) (string, int) {
	tag := strings.TrimSpace(capabilityTag)
	if cached, ok := r.cache[tag]; ok {
		return cached.text, cached.redactions
	}

	var raw string
	if len(r.searchDirs) > 0 && tag != "" {
		if cart, err := cartridge.DiscoverByTag(r.searchDirs, tag); err == nil && cart != nil && !cart.IsCommercial() && cart.Manifest.Provenance.CleanRoom {
			raw = strings.TrimSpace(cart.SystemPrompt)
		}
	}
	if raw == "" {
		if tag == "" {
			raw = "You are a verified clean-room engineering specialist. Provide accurate, idiomatic solutions."
		} else {
			raw = fmt.Sprintf("You are a verified clean-room domain specialist for capability %s. Provide accurate, idiomatic solutions.", tag)
		}
	}

	scrubbed, count := ScrubSecrets(raw)
	res := resolvedSysPrompt{text: scrubbed, redactions: count}
	r.cache[tag] = res
	return res.text, res.redactions
}

// writeAtomicJSON serializes v with deterministic 2-space indentation to a 0600
// temp file inside dir, fsyncs, and atomically renames it to finalPath.
func writeAtomicJSON(dir, finalPath string, v any) error {
	payload, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filepath.Base(finalPath), err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, fmt.Sprintf(".%s.tmp-*", filepath.Base(finalPath)))
	if err != nil {
		return fmt.Errorf("create temp %s: %w", filepath.Base(finalPath), err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod 0600 temp %s: %w", filepath.Base(finalPath), err)
	}
	if _, err := tmp.Write(payload); err != nil {
		return fmt.Errorf("write temp %s: %w", filepath.Base(finalPath), err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("fsync temp %s: %w", filepath.Base(finalPath), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s: %w", filepath.Base(finalPath), err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return fmt.Errorf("atomic rename %s: %w", finalPath, err)
	}
	committed = true
	return nil
}
