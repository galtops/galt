// Package critic implements Galt's Phase 3 Idle-Time Critic for autonomous,
// deterministically verified refinement of brittle cached recipes.
//
// Architectural & Go Mentorship Notes:
//
//  1. Why Local-Only TurnCompleter Teachers (Never Headless Subscription CLIs):
//     When a cached recipe proves brittle in production (fail_count - baseline >= 2
//     and pass_rate < 80%), SQLite automatically flags it into review_queue.
//     Background Critic passes deliberately restrict teacher selection to eligible
//     KindLocal TurnCompleter backends (e.g. dual-GPU qwen3.6:35b or qwen3.8:27b
//     on InsightForge with AutoLease=true) and NEVER default to proprietary
//     subscription CLIs (cursor, agy, claude) or paid metered APIs:
//     - Cost & Quota Preservation: Background maintenance burns $0 marginal
//     tokens and pays zero CLI cold-start harness overhead.
//     - Structured Output Determinism: Stateless TurnCompleter calls let our Go
//     harness enforce response_format={"type":"json_object"} and keep bytes
//     0..N of messages[0] ("system") completely static across queue items so
//     items 2..K hit the local llama-server / InsightForge KV cache (RawPrefix=true).
//     - Clean-Room Eligibility: Refining a clean-room v1 recipe with an
//     Apache-2.0 local teacher preserves trainable=1 eligibility for future
//     LoRA / DPO export in internal/forge.
//
//  2. Deterministic Verification Gate (No Unverified Cache Mutation):
//     LLMs frequently hallucinate plausible prose fixes that fail edge cases or
//     do not compile. Critic requires the teacher to emit both the refined
//     solution_pattern AND a self-contained repro_files map (including unit
//     tests). Galt materializes repro_files into an isolated 0700 temp directory
//     (always cleaned up via defer os.RemoveAll) and runs the Cartridge's
//     deterministic verification commands (via ExecRunner or air-gapped
//     --network=none ContainerRunner). If verification does not return
//     VerifyPassed, Critic logs an immutable critic_runs row with
//     outcome="rejected_verify" and leaves v1 flagged + review_queue pending.
//
//  3. Strict ADR-001 Anti-Laundering Invariant:
//     Passing a proprietary-tainted recipe—or a clean-room recipe whose failure
//     excerpts came from a proprietary execution—through an Apache-2.0 local
//     teacher upgrades the user's private local cache (v1 -> v2, status="active")
//     so future local specialist runs stop repeating the bug, but NEVER launders
//     proprietary lineage into trainable=1. Both Critic and store.SupersedeRecipeFromCritic
//     enforce ProprietaryLineage=true, SourceLicense="Proprietary-NoTrain", and
//     Trainable=false whenever oldRec, teacherProv, or any failure trace is tainted.
package critic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

const (
	// DefaultRunLimit bounds how many matching pending review_queue items a
	// single Critic.Run invocation processes when RunOptions.Limit <= 0.
	DefaultRunLimit = 5

	// DefaultFailureTraceLimit is the maximum number of recent failed execution
	// excerpts injected into the teacher prompt per flagged recipe.
	DefaultFailureTraceLimit = 5

	// DefaultPreferredTeacherModel is selected automatically when listed in the
	// local provider's DualGPUModels configuration and no explicit override is set.
	DefaultPreferredTeacherModel = "qwen3.6:35b"

	maxCandidateReproFiles = 64
	maxCandidateTotalBytes = 4 << 20 // 4 MiB total repro_files ceiling
)

var (
	// ErrNoLocalTeacher is returned when no enabled KindLocal TurnCompleter
	// provider is eligible for background Critic refinement.
	ErrNoLocalTeacher = errors.New("critic: no eligible local teacher provider available")

	// ErrInvalidTeacherProvider is returned when an explicit ProviderID is
	// unknown, disabled, or not a KindLocal TurnCompleter backend.
	ErrInvalidTeacherProvider = errors.New("critic: requested teacher provider must be an eligible local TurnCompleter")

	// ErrInvalidSandboxOverride is returned when RunOptions.SandboxOverride is
	// outside "", "none", "docker", or "podman".
	ErrInvalidSandboxOverride = errors.New("critic: invalid sandbox override")

	// ErrInvalidCandidate is returned when the teacher model's JSON payload has
	// an empty solution_pattern, empty repro_files, or unsafe file paths.
	ErrInvalidCandidate = errors.New("critic: invalid teacher candidate payload")
)

// Static system prompt kept byte-identical across all Critic turns so
// RawPrefix=true (X-InsightForge-Raw: true) reuses the KV-cache prefix across
// consecutive review_queue items in a single Critic.Run pass.
const criticStaticSystemPrompt = `You are Galt's Idle-Time Critic, an expert software engineering teacher refining a brittle cached recipe that failed deterministic verification in production.

Analyze the flagged recipe, the domain Cartridge guidance, the required verification commands, and the recent failed execution traces. Synthesize a corrected, self-contained recipe pattern AND a minimal, deterministic reproduction workspace (including unit tests) proving the refined pattern compiles, passes linters/formatters, and handles the failure modes.

Rules:
1. Respond ONLY with a single valid JSON object matching this exact structure:
   {
     "title": "concise refined recipe title",
     "intent": "when and why to apply this pattern",
     "solution_pattern": "clear, reusable code/configuration pattern and pitfalls avoided",
     "repro_files": {
       "relative/path.ext": "complete file contents including unit test proving the fix"
     },
     "notes": "concise root-cause diagnosis and summary of what changed"
   }
2. Every key in "repro_files" MUST be a clean relative path (no leading "/", no ".." segments, no absolute paths).
3. "repro_files" will be materialized into a completely empty isolated directory and checked strictly with the Cartridge's Verification Commands—include any required module/manifest files (e.g., go.mod for Go packages) and format code canonically (e.g., standard tabs/gofmt for Go) so formatter, vet, and unit-test commands exit 0 with zero lint warnings.
4. Do not depend on network access; verification runs air-gapped.`

// Config wires the storage, provider registry, verification runner, and
// Cartridge discovery paths required by Critic.
type Config struct {
	Store         *store.SQLite
	Registry      *providers.Registry
	Verifier      verify.Runner
	CartridgeDirs []string
	NowFunc       func() time.Time
}

// Critic processes pending brittle recipes in SQLite's review_queue using a
// local open-weight teacher and deterministic sandbox verification.
type Critic struct {
	st            *store.SQLite
	reg           *providers.Registry
	verifier      verify.Runner
	cartridgeDirs []string
	nowFunc       func() time.Time
}

// New constructs a validated Critic instance, defaulting Verifier to
// verify.NewDefaultRunner() and NowFunc to UTC wall-clock time.
func New(cfg Config) (*Critic, error) {
	if cfg.Store == nil {
		return nil, errors.New("critic: store is required")
	}
	if cfg.Registry == nil {
		return nil, errors.New("critic: provider registry is required")
	}
	v := cfg.Verifier
	if v == nil {
		v = verify.NewDefaultRunner()
	}
	nf := cfg.NowFunc
	if nf == nil {
		nf = func() time.Time { return time.Now().UTC() }
	}
	return &Critic{
		st:            cfg.Store,
		reg:           cfg.Registry,
		verifier:      v,
		cartridgeDirs: append([]string(nil), cfg.CartridgeDirs...),
		nowFunc:       nf,
	}, nil
}

// Store returns the underlying SQLite hybrid store.
func (c *Critic) Store() *store.SQLite { return c.st }

// Registry returns the configured provider registry.
func (c *Critic) Registry() *providers.Registry { return c.reg }

// Verifier returns the deterministic verification runner.
func (c *Critic) Verifier() verify.Runner { return c.verifier }

// CartridgeDirs returns a defensive copy of configured Cartridge search directories.
func (c *Critic) CartridgeDirs() []string { return append([]string(nil), c.cartridgeDirs...) }

// Now returns the Critic's current UTC timestamp.
func (c *Critic) Now() time.Time { return c.nowFunc().UTC() }

// RunOptions controls a batch Critic refinement pass over pending review_queue items.
type RunOptions struct {
	Limit           int           `json:"limit,omitempty"`
	CapabilityTag   string        `json:"capability_tag,omitempty"`
	ProviderID      string        `json:"provider_id,omitempty"`
	TeacherModel    string        `json:"teacher_model,omitempty"`
	SandboxOverride string        `json:"sandbox_override,omitempty"`
	SkipEmbedding   bool          `json:"skip_embedding,omitempty"`
	DryRun          bool          `json:"dry_run,omitempty"`
	VerifyTimeout   time.Duration `json:"verify_timeout,omitempty"`
}

// ItemResult records the outcome, verification steps, and clean-room audit
// trail for a single review_queue item processed by Critic.Run.
type ItemResult struct {
	Review       store.ReviewItem      `json:"review"`
	OldRecipe    store.Recipe          `json:"old_recipe"`
	Outcome      store.CriticOutcome   `json:"outcome"`
	NewRecipe    *store.Recipe         `json:"new_recipe,omitempty"`
	CriticRun    store.CriticRunRecord `json:"critic_run"`
	VerifyResult verify.Result         `json:"verify_result"`
	Error        string                `json:"error,omitempty"`
}

// RunReport summarizes an Idle-Time Critic execution pass.
type RunReport struct {
	TeacherProvider string       `json:"teacher_provider,omitempty"`
	TeacherModel    string       `json:"teacher_model,omitempty"`
	PendingTotal    int          `json:"pending_total"`
	Processed       int          `json:"processed"`
	Promoted        int          `json:"promoted"`
	RejectedVerify  int          `json:"rejected_verify"`
	Errors          int          `json:"errors"`
	DryRun          bool         `json:"dry_run"`
	Items           []ItemResult `json:"items,omitempty"`
}

// PendingReviewItem pairs a pending review_queue entry with its live recipe
// telemetry and clean-room provenance metadata for `galt critic status`.
type PendingReviewItem struct {
	Review             store.ReviewItem    `json:"review"`
	RecipeTitle        string              `json:"recipe_title"`
	CapabilityTag      string              `json:"capability_tag"`
	Version            int                 `json:"version"`
	RecipeStatus       store.RecipeStatus  `json:"recipe_status"`
	UseCount           int                 `json:"use_count"`
	PassCount          int                 `json:"pass_count"`
	FailCount          int                 `json:"fail_count"`
	TOSClass           provenance.TOSClass `json:"tos_class"`
	SourceLicense      string              `json:"source_license"`
	ProprietaryLineage bool                `json:"proprietary_lineage"`
	TaintedByFailures  bool                `json:"tainted_by_failures"`
	Trainable          bool                `json:"trainable"`
}

// StatusReport summarizes review_queue lifecycle counts and enriched pending items.
type StatusReport struct {
	PendingCount   int                 `json:"pending_count"`
	InReviewCount  int                 `json:"in_review_count"`
	ResolvedCount  int                 `json:"resolved_count"`
	DismissedCount int                 `json:"dismissed_count"`
	PendingItems   []PendingReviewItem `json:"pending_items"`
}

// Candidate models the structured JSON fix and reproduction workspace returned
// by the local teacher TurnCompleter.
type Candidate struct {
	Title           string            `json:"title"`
	Intent          string            `json:"intent"`
	SolutionPattern string            `json:"solution_pattern"`
	ReproFiles      map[string]string `json:"repro_files"`
	Notes           string            `json:"notes"`
}

// Status inspects review_queue counts across all states and enriches every
// pending item with its live recipe metadata, pass/fail counts, and lineage.
func (c *Critic) Status(ctx context.Context) (StatusReport, error) {
	all, err := c.st.ListReviewQueue(ctx, "")
	if err != nil {
		return StatusReport{}, fmt.Errorf("list review queue: %w", err)
	}

	report := StatusReport{
		PendingItems: make([]PendingReviewItem, 0),
	}
	for _, it := range all {
		switch it.Status {
		case store.ReviewPending:
			report.PendingCount++
			detail := PendingReviewItem{Review: it}
			rec, recErr := c.st.GetRecipe(ctx, it.RecipeID)
			if recErr != nil {
				if !errors.Is(recErr, store.ErrNotFound) {
					return StatusReport{}, fmt.Errorf("load recipe %q for review %q: %w", it.RecipeID, it.ID, recErr)
				}
			} else {
				detail.RecipeTitle = rec.Title
				detail.CapabilityTag = rec.CapabilityTag
				detail.Version = rec.Version
				detail.RecipeStatus = rec.Status
				detail.UseCount = rec.UseCount
				detail.PassCount = rec.PassCount
				detail.FailCount = rec.FailCount
				detail.TOSClass = rec.TOSClass
				detail.SourceLicense = rec.SourceLicense
				detail.ProprietaryLineage = rec.ProprietaryLineage
				detail.Trainable = rec.Trainable

				fullHistTaint, fErr := c.st.HasProprietaryFailureTrace(ctx, rec.ID)
				if fErr != nil {
					return StatusReport{}, fmt.Errorf("check failure taint history for recipe %q: %w", rec.ID, fErr)
				}
				detail.TaintedByFailures = fullHistTaint
			}
			report.PendingItems = append(report.PendingItems, detail)
		case store.ReviewInReview:
			report.InReviewCount++
		case store.ReviewResolved:
			report.ResolvedCount++
		case store.ReviewDismissed:
			report.DismissedCount++
		}
	}
	return report, nil
}

// Run processes up to opts.Limit pending review_queue items (optionally
// filtered by opts.CapabilityTag) through the local teacher -> isolated sandbox
// verification -> atomic ADR-001 superseding pipeline.
func (c *Critic) Run(ctx context.Context, opts RunOptions) (RunReport, error) {
	sandboxOverride, err := normalizeSandboxOverride(opts.SandboxOverride)
	if err != nil {
		return RunReport{}, err
	}

	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultRunLimit
	}
	tagFilter := strings.TrimSpace(opts.CapabilityTag)

	teacherProv, completer, err := c.selectLocalTeacher(ctx, opts.ProviderID)
	if err != nil {
		return RunReport{}, err
	}
	teacherModel := c.resolveTeacherModel(teacherProv.ID, completer, opts.TeacherModel)

	pending, err := c.st.ListReviewQueue(ctx, store.ReviewPending)
	if err != nil {
		return RunReport{}, fmt.Errorf("list pending review_queue: %w", err)
	}

	report := RunReport{
		TeacherProvider: teacherProv.ID,
		TeacherModel:    teacherModel,
		PendingTotal:    len(pending),
		DryRun:          opts.DryRun,
	}

	for _, item := range pending {
		if report.Processed >= limit {
			break
		}
		if err := ctx.Err(); err != nil {
			return report, err
		}

		// 1. Load flagged recipe and apply optional CapabilityTag filter before
		// incrementing Processed so non-matching tags do not consume Limit slots.
		oldRec, err := c.st.GetRecipe(ctx, item.RecipeID)
		if err != nil {
			report.Processed++
			report.Errors++
			report.Items = append(report.Items, ItemResult{
				Review:       item,
				Outcome:      store.CriticOutcomeError,
				VerifyResult: verify.Result{Status: provenance.VerifyNotRun},
				Error:        fmt.Sprintf("load flagged recipe %q: %v", item.RecipeID, err),
			})
			continue
		}
		if tagFilter != "" && oldRec.CapabilityTag != tagFilter {
			continue
		}

		// Atomically claim the pending review_queue item as in_review (unless DryRun)
		// so concurrent Critic processes never double-refine the same recipe.
		if !opts.DryRun {
			claimed, claimErr := c.st.ClaimPendingReview(ctx, item.ID, c.Now())
			if claimErr != nil {
				return report, claimErr
			}
			if !claimed {
				continue
			}
		}

		report.Processed++
		itemRes, cancelErr := c.processPendingItem(
			ctx,
			item,
			oldRec,
			teacherProv,
			completer,
			teacherModel,
			sandboxOverride,
			opts,
		)
		if !opts.DryRun && (cancelErr != nil || itemRes.Outcome != store.CriticOutcomePromoted) {
			_ = c.st.ReleaseReviewToPending(context.WithoutCancel(ctx), item.ID, c.Now())
		}
		if cancelErr != nil {
			return report, cancelErr
		}

		switch itemRes.Outcome {
		case store.CriticOutcomePromoted:
			report.Promoted++
		case store.CriticOutcomeRejectedVerify:
			report.RejectedVerify++
		case store.CriticOutcomeError:
			report.Errors++
		}
		report.Items = append(report.Items, itemRes)
	}

	return report, nil
}

func (c *Critic) processPendingItem(
	ctx context.Context,
	item store.ReviewItem,
	oldRec store.Recipe,
	teacherProv store.ProviderRecord,
	completer providers.TurnCompleter,
	teacherModel string,
	sandboxOverride string,
	opts RunOptions,
) (ItemResult, error) {
	// Load recent failed execution contexts early so any error audit rows also
	// carry accurate ADR-001 proprietary taint metadata.
	failures, fErr := c.st.ListRecipeFailureContexts(ctx, oldRec.ID, DefaultFailureTraceLimit)
	fullHistTaint, hErr := c.st.HasProprietaryFailureTrace(ctx, oldRec.ID)
	if fErr == nil && hErr != nil {
		fErr = hErr
	}
	taintedByTraces := fullHistTaint || hasProprietaryFailureTrace(failures)
	effectiveProprietary := oldRec.ProprietaryLineage ||
		oldRec.TOSClass == provenance.TOSProprietary ||
		teacherProv.TOSClass == provenance.TOSProprietary ||
		taintedByTraces

	recordErrorAttempt := func(activeModel string, verRes verify.Result, cause error) ItemResult {
		if verRes.Status == "" {
			verRes.Status = provenance.VerifyNotRun
		}
		errMsg := truncateCleanUTF8(strings.TrimSpace(cause.Error()), 800)
		if opts.DryRun {
			return ItemResult{
				Review:       item,
				OldRecipe:    oldRec,
				Outcome:      store.CriticOutcomeError,
				VerifyResult: verRes,
				CriticRun: store.CriticRunRecord{
					ReviewID:           item.ID,
					OldRecipeID:        oldRec.ID,
					TeacherProvider:    teacherProv.ID,
					TeacherModel:       activeModel,
					Outcome:            store.CriticOutcomeError,
					VerifyStatus:       verRes.Status,
					ProprietaryLineage: effectiveProprietary,
					Trainable:          false,
					Notes:              errMsg,
					CreatedAt:          c.Now(),
				},
				Error: errMsg,
			}
		}
		auditRec, recErr := c.st.RecordCriticAttempt(ctx, store.CriticRunRecord{
			ReviewID:           item.ID,
			OldRecipeID:        oldRec.ID,
			TeacherProvider:    teacherProv.ID,
			TeacherModel:       activeModel,
			Outcome:            store.CriticOutcomeError,
			VerifyStatus:       verRes.Status,
			ProprietaryLineage: effectiveProprietary,
			Notes:              errMsg,
			CreatedAt:          c.Now(),
		})
		if recErr != nil {
			errMsg = fmt.Sprintf("%s (audit write error: %v)", errMsg, recErr)
		}
		return ItemResult{
			Review:       item,
			OldRecipe:    oldRec,
			Outcome:      store.CriticOutcomeError,
			CriticRun:    auditRec,
			VerifyResult: verRes,
			Error:        errMsg,
		}
	}

	if fErr != nil {
		return recordErrorAttempt(teacherModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("list failure contexts for recipe %q: %w", oldRec.ID, fErr)), nil
	}

	// 2. Discover matching Cartridge and enforce non-vacuous deterministic verification.
	// Galt deliberately requires at least one required verification command in the
	// Cartridge manifest rather than executing LLM-supplied shell commands, ensuring
	// untrusted teacher output can never weaken or redefine its own test gate.
	cart, err := cartridge.DiscoverByTag(c.cartridgeDirs, oldRec.CapabilityTag)
	if err != nil {
		return recordErrorAttempt(teacherModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("discover cartridge for %q: %w", oldRec.CapabilityTag, err)), nil
	}
	if !hasRequiredVerifyCommands(cart.Manifest.Verification) {
		return recordErrorAttempt(teacherModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("cartridge %q (%s) defines zero required verification commands (vacuous-pass guard)",
				cart.Name(), oldRec.CapabilityTag)), nil
	}

	// Side-effect-free preview mode (`galt critic run --dry-run`): zero LLM
	// HTTP turns, zero subprocess verifications, and zero SQLite writes.
	if opts.DryRun {
		return ItemResult{
			Review:       item,
			OldRecipe:    oldRec,
			VerifyResult: verify.Result{Status: provenance.VerifyNotRun},
			CriticRun: store.CriticRunRecord{
				ReviewID:           item.ID,
				OldRecipeID:        oldRec.ID,
				TeacherProvider:    teacherProv.ID,
				TeacherModel:       teacherModel,
				VerifyStatus:       provenance.VerifyNotRun,
				ProprietaryLineage: effectiveProprietary,
				Trainable:          false,
				Notes:              "dry-run preview (no teacher turn or SQLite mutation)",
				CreatedAt:          c.Now(),
			},
		}, nil
	}

	// 3 & 4. Request structured JSON refinement + repro_files from local teacher.
	userPrompt := buildTeacherUserPrompt(cart, item, oldRec, failures)
	resp, err := completer.CompleteTurn(ctx, providers.TurnRequest{
		Model: teacherModel,
		Messages: []providers.Message{
			{Role: "system", Content: criticStaticSystemPrompt},
			{Role: "user", Content: userPrompt},
		},
		ResponseFormat: &providers.ResponseFormat{Type: "json_object"},
		RawPrefix:      true,
		AutoLease:      true,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return ItemResult{}, ctx.Err()
		}
		return recordErrorAttempt(teacherModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("local teacher %q (%s) turn failed: %w", teacherProv.ID, teacherModel, err)), nil
	}

	resolvedModel := strings.TrimSpace(resp.Model)
	if resolvedModel == "" {
		resolvedModel = teacherModel
	}

	cand, err := ParseCandidateJSON(resp.Text)
	if err != nil {
		return recordErrorAttempt(resolvedModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("parse teacher candidate from %q (%s): %w", teacherProv.ID, resolvedModel, err)), nil
	}

	// 5. Materialize repro_files inside an isolated 0700 temp directory and run
	// deterministic Cartridge verification (host ExecRunner or --network=none container).
	tempDir, err := os.MkdirTemp("", "galt-critic-*")
	if err != nil {
		return recordErrorAttempt(resolvedModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("create isolated critic temp dir: %w", err)), nil
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	if err := os.Chmod(tempDir, 0o700); err != nil {
		return recordErrorAttempt(resolvedModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("chmod isolated critic temp dir: %w", err)), nil
	}
	if err := materializeReproFiles(tempDir, cand.ReproFiles); err != nil {
		return recordErrorAttempt(resolvedModel, verify.Result{Status: provenance.VerifyNotRun},
			fmt.Errorf("materialize repro_files: %w", err)), nil
	}

	vSpec := toVerifySpec(cart.Manifest.Verification, sandboxOverride, opts.VerifyTimeout)
	verRes, verErr := c.verifier.Verify(ctx, tempDir, vSpec)
	if verErr != nil {
		if errors.Is(verErr, context.Canceled) && ctx.Err() != nil {
			return ItemResult{}, ctx.Err()
		}
		return recordErrorAttempt(resolvedModel, verRes,
			fmt.Errorf("run verification suite: %w", verErr)), nil
	}

	// 6. Reject unverified candidates: leave v1 flagged and review_queue pending.
	if verRes.Status != provenance.VerifyPassed {
		rejectNotes := strings.TrimSpace(verRes.FailureExcerpt)
		if rejectNotes == "" {
			rejectNotes = fmt.Sprintf("verification did not pass (status=%s)", verRes.Status)
		}
		auditRec, recErr := c.st.RecordCriticAttempt(ctx, store.CriticRunRecord{
			ReviewID:           item.ID,
			OldRecipeID:        oldRec.ID,
			TeacherProvider:    teacherProv.ID,
			TeacherModel:       resolvedModel,
			Outcome:            store.CriticOutcomeRejectedVerify,
			VerifyStatus:       verRes.Status,
			ProprietaryLineage: effectiveProprietary,
			Notes:              rejectNotes,
			CreatedAt:          c.Now(),
		})
		if recErr != nil {
			return ItemResult{
				Review:       item,
				OldRecipe:    oldRec,
				Outcome:      store.CriticOutcomeError,
				VerifyResult: verRes,
				Error:        fmt.Sprintf("record rejected_verify attempt: %v", recErr),
			}, nil
		}
		return ItemResult{
			Review:       item,
			OldRecipe:    oldRec,
			Outcome:      store.CriticOutcomeRejectedVerify,
			CriticRun:    auditRec,
			VerifyResult: verRes,
		}, nil
	}

	// 7. Verification passed: optionally compute fresh embedding for hybrid
	// FTS5 + sqlite-vec retrieval and atomically supersede v -> v+1 under ADR-001.
	newTitle := cand.Title
	if newTitle == "" {
		newTitle = oldRec.Title
	}
	newIntent := cand.Intent
	if newIntent == "" {
		newIntent = oldRec.Intent
	}

	var vec []float32
	if !opts.SkipEmbedding {
		if emb, ok := c.reg.DefaultEmbedder(); ok && emb != nil {
			embedDoc := fmt.Sprintf("%s\n%s\n%s", newTitle, newIntent, cand.SolutionPattern)
			vecs, embErr := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  []string{embedDoc},
				Purpose: providers.EmbedPurposeDocument,
			})
			// Degrade gracefully to FTS5-only indexing if the local embedding
			// endpoint is unavailable rather than discarding a verified fix.
			if embErr == nil && len(vecs) == 1 && len(vecs[0]) == c.st.EmbedDim() {
				vec = vecs[0]
			}
		}
	}

	newRec, criticRec, supErr := c.st.SupersedeRecipeFromCritic(ctx, store.CriticSupersedeRequest{
		ReviewID:               item.ID,
		OldRecipeID:            oldRec.ID,
		TeacherProvider:        teacherProv.ID,
		TeacherModel:           resolvedModel,
		NewTitle:               newTitle,
		NewIntent:              newIntent,
		NewSolutionPattern:     cand.SolutionPattern,
		Embedding:              vec,
		VerifyStatus:           verRes.Status,
		TaintedByFailureTraces: taintedByTraces,
		Notes:                  cand.Notes,
		CreatedAt:              c.Now(),
	})
	if supErr != nil {
		return recordErrorAttempt(resolvedModel, verRes,
			fmt.Errorf("supersede recipe %q: %w", oldRec.ID, supErr)), nil
	}

	promotedCopy := newRec
	return ItemResult{
		Review:       item,
		OldRecipe:    oldRec,
		Outcome:      store.CriticOutcomePromoted,
		NewRecipe:    &promotedCopy,
		CriticRun:    criticRec,
		VerifyResult: verRes,
	}, nil
}

// selectLocalTeacher resolves an eligible KindLocal TurnCompleter provider.
// It strictly refuses to select KindSubscriptionCLI or KindMeteredAPI backends,
// protecting background maintenance from burning paid API budget or CLI quotas.
func (c *Critic) selectLocalTeacher(ctx context.Context, requestedID string) (store.ProviderRecord, providers.TurnCompleter, error) {
	eligible, err := c.st.EligibleProviders(ctx, c.Now())
	if err != nil {
		return store.ProviderRecord{}, nil, fmt.Errorf("query eligible providers: %w", err)
	}

	eligByID := make(map[string]store.ProviderRecord, len(eligible))
	for _, p := range eligible {
		eligByID[p.ID] = p
	}

	reqTrim := strings.TrimSpace(requestedID)
	reqLower := strings.ToLower(reqTrim)

	// Explicit --provider override: must exist, be eligible, be KindLocal, and have a TurnCompleter.
	if reqLower != "" && reqLower != "auto" {
		spec, exists := c.reg.Spec(reqTrim)
		if !exists {
			return store.ProviderRecord{}, nil, fmt.Errorf("%w: unknown provider %q", ErrInvalidTeacherProvider, reqTrim)
		}
		if spec.Kind != provenance.KindLocal {
			return store.ProviderRecord{}, nil, fmt.Errorf(
				"%w: provider %q has kind=%q (background Critic requires kind=%q)",
				ErrInvalidTeacherProvider, reqTrim, spec.Kind, provenance.KindLocal,
			)
		}
		prov, ok := eligByID[reqTrim]
		if !ok || prov.Kind != provenance.KindLocal {
			return store.ProviderRecord{}, nil, fmt.Errorf("%w: local provider %q is disabled or ineligible", ErrInvalidTeacherProvider, reqTrim)
		}
		comp, ok := c.reg.Completer(prov.ID)
		if !ok || comp == nil {
			return store.ProviderRecord{}, nil, fmt.Errorf("%w: local provider %q has no TurnCompleter", ErrInvalidTeacherProvider, reqTrim)
		}
		return prov, comp, nil
	}

	// Default automatic selection: prefer defaults.primary_local if eligible and KindLocal,
	// otherwise pick the first eligible KindLocal TurnCompleter. Never touch frontier CLIs/APIs.
	primaryID := strings.TrimSpace(c.reg.Defaults().PrimaryLocal)
	if primaryID != "" {
		if prov, ok := eligByID[primaryID]; ok && prov.Kind == provenance.KindLocal {
			if comp, hasComp := c.reg.Completer(prov.ID); hasComp && comp != nil {
				return prov, comp, nil
			}
		}
	}
	for _, prov := range eligible {
		if prov.Kind != provenance.KindLocal {
			continue
		}
		if comp, hasComp := c.reg.Completer(prov.ID); hasComp && comp != nil {
			return prov, comp, nil
		}
	}

	return store.ProviderRecord{}, nil, ErrNoLocalTeacher
}

// resolveTeacherModel applies the Critic's model preference hierarchy:
//  1. Explicit RunOptions.TeacherModel override when non-empty.
//  2. "qwen3.6:35b" when listed in the local provider's DualGPUModels (leased via AutoLease=true).
//  3. The provider's configured DefaultModel.
func (c *Critic) resolveTeacherModel(providerID string, comp providers.TurnCompleter, override string) string {
	if m := strings.TrimSpace(override); m != "" {
		return m
	}
	if spec, ok := c.reg.Spec(providerID); ok {
		for _, dm := range spec.DualGPUModels {
			if strings.EqualFold(strings.TrimSpace(dm), DefaultPreferredTeacherModel) {
				return DefaultPreferredTeacherModel
			}
		}
		if def := strings.TrimSpace(spec.DefaultModel); def != "" {
			return def
		}
	}
	if comp != nil {
		if def := strings.TrimSpace(comp.DefaultModel()); def != "" {
			return def
		}
	}
	return DefaultPreferredTeacherModel
}

// ParseCandidateJSON extracts, parses, and validates a structured teacher
// Candidate JSON payload.
//
// Go parsing subtlety: A refined solution_pattern often contains embedded
// Markdown code blocks (e.g. "```go\n...\n```") inside JSON string literals.
// Naive substring stripping with strings.Index(raw, "```") would match the
// inner code block inside a valid JSON object and truncate the payload!
// We therefore try direct JSON decoding first (after stripping any leading
// <think>...</think> block), and only unwrap outer Markdown fences when a fence
// precedes the opening '{' (matching against the final closing "```").
func ParseCandidateJSON(raw string) (Candidate, error) {
	cleaned := stripLeadingThinkBlock(strings.TrimSpace(raw))
	if cleaned == "" {
		return Candidate{}, fmt.Errorf("%w: empty teacher output", ErrInvalidCandidate)
	}

	var cand Candidate
	if err := decodeCandidateSlice(cleaned, &cand); err != nil {
		unwrapped, ok := extractJSONObjectFromFencedText(cleaned)
		if !ok {
			return Candidate{}, fmt.Errorf("%w: %v", ErrInvalidCandidate, err)
		}
		if err2 := decodeCandidateSlice(unwrapped, &cand); err2 != nil {
			return Candidate{}, fmt.Errorf("%w: %v", ErrInvalidCandidate, err2)
		}
	}

	return validateAndNormalizeCandidate(cand)
}

func decodeCandidateSlice(s string, dst *Candidate) error {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return errors.New("not a direct JSON object")
	}
	return json.Unmarshal([]byte(trimmed), dst)
}

func extractJSONObjectFromFencedText(s string) (string, bool) {
	work := strings.TrimSpace(s)
	firstBrace := strings.IndexByte(work, '{')
	fenceIdx := strings.Index(work, "```")

	// Only strip a Markdown fence if it wraps the JSON object (appears before '{').
	if fenceIdx >= 0 && (firstBrace < 0 || fenceIdx < firstBrace) {
		rest := work[fenceIdx+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		// Use LastIndex so inner ```go ... ``` blocks inside JSON string values
		// are never mistaken for the outer closing fence.
		if endFence := strings.LastIndex(rest, "```"); endFence >= 0 {
			work = strings.TrimSpace(rest[:endFence])
		} else {
			work = strings.TrimSpace(rest)
		}
	}

	startObj := strings.IndexByte(work, '{')
	endObj := strings.LastIndexByte(work, '}')
	if startObj < 0 || endObj <= startObj {
		return "", false
	}
	return work[startObj : endObj+1], true
}

func stripLeadingThinkBlock(s string) string {
	if !strings.HasPrefix(s, "<think>") {
		return s
	}
	if end := strings.Index(s, "</think>"); end >= 0 {
		return strings.TrimSpace(s[end+len("</think>"):])
	}
	return s
}

func validateAndNormalizeCandidate(cand Candidate) (Candidate, error) {
	cand.Title = strings.TrimSpace(cand.Title)
	cand.Intent = strings.TrimSpace(cand.Intent)
	cand.SolutionPattern = strings.TrimSpace(cand.SolutionPattern)
	cand.Notes = strings.TrimSpace(cand.Notes)

	if cand.SolutionPattern == "" {
		return Candidate{}, fmt.Errorf("%w: solution_pattern is required", ErrInvalidCandidate)
	}
	if len(cand.ReproFiles) == 0 {
		return Candidate{}, fmt.Errorf("%w: repro_files must contain at least one file", ErrInvalidCandidate)
	}
	if len(cand.ReproFiles) > maxCandidateReproFiles {
		return Candidate{}, fmt.Errorf("%w: repro_files count %d exceeds limit %d",
			ErrInvalidCandidate, len(cand.ReproFiles), maxCandidateReproFiles)
	}

	normalizedFiles := make(map[string]string, len(cand.ReproFiles))
	var totalBytes int64

	for rawPath, contents := range cand.ReproFiles {
		cleanRel, err := validateRelativeReproPath(rawPath)
		if err != nil {
			return Candidate{}, err
		}
		if _, dup := normalizedFiles[cleanRel]; dup {
			return Candidate{}, fmt.Errorf("%w: duplicate repro_files path %q", ErrInvalidCandidate, cleanRel)
		}
		totalBytes += int64(len(contents))
		if totalBytes > maxCandidateTotalBytes {
			return Candidate{}, fmt.Errorf("%w: repro_files total size exceeds %d MiB cap",
				ErrInvalidCandidate, maxCandidateTotalBytes>>20)
		}
		normalizedFiles[cleanRel] = contents
	}

	// Ensure no file path collides with a parent directory of another file
	// (e.g. "pkg" as a regular file alongside "pkg/fix.go").
	for p := range normalizedFiles {
		for dir := path.Dir(p); dir != "." && dir != "/"; dir = path.Dir(dir) {
			if _, conflict := normalizedFiles[dir]; conflict {
				return Candidate{}, fmt.Errorf(
					"%w: repro_files path %q conflicts with parent file %q",
					ErrInvalidCandidate, p, dir,
				)
			}
		}
	}

	cand.ReproFiles = normalizedFiles
	return cand, nil
}

// validateRelativeReproPath strictly rejects empty paths, NUL/control bytes,
// backslashes, Windows volume prefixes, absolute paths, any ".." traversal
// segment (even intermediate "a/../b"), and ".git" directory writes.
func validateRelativeReproPath(rawPath string) (string, error) {
	if rawPath == "" || strings.TrimSpace(rawPath) == "" {
		return "", fmt.Errorf("%w: repro_files contains an empty path", ErrInvalidCandidate)
	}
	if rawPath != strings.TrimSpace(rawPath) {
		return "", fmt.Errorf("%w: repro_files path %q has leading or trailing whitespace", ErrInvalidCandidate, rawPath)
	}
	if strings.ContainsAny(rawPath, "\x00\r\n") {
		return "", fmt.Errorf("%w: repro_files path contains NUL or control characters", ErrInvalidCandidate)
	}
	if strings.ContainsRune(rawPath, '\\') {
		return "", fmt.Errorf("%w: repro_files path %q must use forward slashes without backslashes", ErrInvalidCandidate, rawPath)
	}
	if filepath.IsAbs(rawPath) || strings.HasPrefix(rawPath, "/") || filepath.VolumeName(rawPath) != "" {
		return "", fmt.Errorf("%w: repro_files path %q must be relative", ErrInvalidCandidate, rawPath)
	}
	if strings.HasSuffix(rawPath, "/") {
		return "", fmt.Errorf("%w: repro_files path %q cannot end with '/'", ErrInvalidCandidate, rawPath)
	}

	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: repro_files path %q must not traverse '..'", ErrInvalidCandidate, rawPath)
		}
		if strings.EqualFold(seg, ".git") {
			return "", fmt.Errorf("%w: repro_files path %q cannot target .git", ErrInvalidCandidate, rawPath)
		}
	}

	cleaned := path.Clean(rawPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: repro_files path %q resolves outside workspace", ErrInvalidCandidate, rawPath)
	}
	return cleaned, nil
}

func materializeReproFiles(tempDir string, files map[string]string) error {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, relSlash := range keys {
		cleanRel, err := validateRelativeReproPath(relSlash)
		if err != nil {
			return err
		}
		destPath := filepath.Join(tempDir, filepath.FromSlash(cleanRel))
		relCheck, err := filepath.Rel(tempDir, destPath)
		if err != nil || relCheck == "." || relCheck == ".." ||
			strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
			return fmt.Errorf("%w: path %q escapes temp workspace", ErrInvalidCandidate, relSlash)
		}

		if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			return fmt.Errorf("create parent dir for %q: %w", cleanRel, err)
		}

		content := files[relSlash]
		perm := os.FileMode(0o644)
		if strings.HasSuffix(cleanRel, ".sh") || strings.HasPrefix(content, "#!") {
			perm = 0o755
		}
		f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL|syscall.O_NOFOLLOW, perm)
		if err != nil {
			return fmt.Errorf("create repro file %q: %w", cleanRel, err)
		}
		_, writeErr := f.WriteString(content)
		closeErr := f.Close()
		if writeErr != nil {
			return fmt.Errorf("write repro file %q: %w", cleanRel, writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close repro file %q: %w", cleanRel, closeErr)
		}
	}
	return nil
}

func buildTeacherUserPrompt(
	cart *cartridge.Cartridge,
	review store.ReviewItem,
	oldRec store.Recipe,
	failures []store.RecipeFailureContext,
) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "### Domain Cartridge (%s — %s)\n", cart.Name(), cart.CapabilityTag())
	sb.WriteString(strings.TrimSpace(cart.SystemPrompt))
	sb.WriteString("\n\n")

	sb.WriteString("### Deterministic Verification Suite (must pass inside repro_files workspace)\n")
	for i, cmd := range cart.Manifest.Verification.Commands {
		reqLabel := "required"
		if !cmd.IsRequired() {
			reqLabel = "optional"
		}
		extra := ""
		if cmd.FailOnOutput {
			extra = ", fail_on_output=true (stdout+stderr must be completely empty)"
		}
		fmt.Fprintf(&sb, "%d. %s [%s%s]: %q\n", i+1, cmd.Name, reqLabel, extra, cmd.Cmd)
	}
	sb.WriteString("\n")

	fmt.Fprintf(&sb, "### Brittle Recipe Under Review (v%d)\n", oldRec.Version)
	fmt.Fprintf(&sb, "- Title: %s\n", oldRec.Title)
	fmt.Fprintf(&sb, "- Capability Tag: %s (lang_stack: %s)\n", oldRec.CapabilityTag, oldRec.LangStack)
	fmt.Fprintf(&sb, "- Intent: %s\n", oldRec.Intent)
	fmt.Fprintf(&sb, "- Telemetry: pass_count=%d, fail_count=%d, use_count=%d\n",
		oldRec.PassCount, oldRec.FailCount, oldRec.UseCount)
	fmt.Fprintf(&sb, "- Flag Reason: %s\n\n", review.Reason)
	sb.WriteString("#### Current Solution Pattern\n")
	sb.WriteString(oldRec.SolutionPattern)
	sb.WriteString("\n\n")

	if len(failures) > 0 {
		sb.WriteString("### Recent Failed Execution Traces\n")
		for i, fc := range failures {
			fmt.Fprintf(&sb, "#### Failure %d\n", i+1)
			if p := strings.TrimSpace(fc.PromptText); p != "" {
				fmt.Fprintf(&sb, "Task Prompt: %s\n", truncateCleanUTF8(p, 600))
			}
			if ex := strings.TrimSpace(fc.FailureExcerpt); ex != "" {
				fmt.Fprintf(&sb, "Verification Failure Excerpt: %s\n", truncateCleanUTF8(ex, 800))
			}
			sb.WriteString("\n")
		}
	}

	sb.WriteString("Produce the refined v+1 recipe JSON object with a complete, passing repro_files test suite.")
	return sb.String()
}

func normalizeSandboxOverride(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", verify.SandboxNone, verify.SandboxDocker, verify.SandboxPodman:
		return norm, nil
	default:
		return "", fmt.Errorf("%w: %q (expected \"\", \"none\", \"docker\", or \"podman\")",
			ErrInvalidSandboxOverride, raw)
	}
}

func toVerifySpec(vs cartridge.VerificationSection, sandboxOverride string, timeout time.Duration) verify.Spec {
	cmds := make([]verify.CommandSpec, len(vs.Commands))
	for i, c := range vs.Commands {
		cmds[i] = verify.CommandSpec{
			Name:         c.Name,
			Cmd:          append([]string(nil), c.Cmd...),
			Required:     c.Required,
			FailOnOutput: c.FailOnOutput,
		}
	}
	sandbox := vs.Sandbox
	if sandboxOverride != "" {
		sandbox = sandboxOverride
	}
	return verify.Spec{
		Sandbox:           sandbox,
		Image:             vs.Image,
		Commands:          cmds,
		PerCommandTimeout: timeout,
	}
}

func hasRequiredVerifyCommands(vs cartridge.VerificationSection) bool {
	for _, cmd := range vs.Commands {
		if cmd.IsRequired() {
			return true
		}
	}
	return false
}

func hasProprietaryFailureTrace(failures []store.RecipeFailureContext) bool {
	for _, fc := range failures {
		if fc.ProprietaryLineage || fc.TOSClass == provenance.TOSProprietary {
			return true
		}
	}
	return false
}

func truncateCleanUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
