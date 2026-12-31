// Package batcher implements Galt's Phase 2 3-tier hierarchical orchestrator
// (Architect -> Pruner/Batcher -> Worker).
//
// Why hierarchical batching exists:
//   - Local 9B–35B specialists excel at bounded 1–2 file tasks ($0 marginal cost,
//     0 CLI cold-start tax, clean-room Apache-2.0/MIT provenance), whereas
//     unbounded multi-file refactors can exhaust small context windows.
//   - Conversely, headless frontier subscription CLIs (agy, Cursor agent, claude)
//     incur ~1,200–12,000+ cold-start harness/system tokens on EVERY subprocess
//     invocation.
//   - Batcher decomposes a multi-file goal into a validated topological DAG of
//     WorkUnits, runs "local" units via Galt's white-box multi-turn agent loop,
//     and coalesces independent "frontier" (or failed-local) units within the
//     same DAG level that touch disjoint target_files into ONE pre-pruned
//     TaskBrief so the CLI cold-start tax is paid once per batch.
package batcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

// Tier hints on WorkUnit.TierHint.
const (
	TierHintLocal    = "local"
	TierHintFrontier = "frontier"

	DefaultArchitectPruneBudget = 6144
	DefaultWorkerPruneBudget    = 6144
	DefaultMaxUnitsPerBatch     = 4
)

var (
	// ErrEmptyPlan is returned when a BatchPlan contains zero WorkUnits.
	ErrEmptyPlan = errors.New("batcher: plan contains zero work units")

	// ErrCycleDetected is returned when WorkUnit.DependsOn contains a dependency cycle.
	ErrCycleDetected = errors.New("batcher: dependency cycle detected in work unit DAG")

	// ErrInvalidWorkUnit is returned when a WorkUnit has missing/duplicate IDs,
	// unknown dependencies, invalid tier_hint, or path-escaping target_files.
	ErrInvalidWorkUnit = errors.New("batcher: invalid work unit specification")
)

// WorkUnit represents one bounded specialist task node inside a BatchPlan DAG.
type WorkUnit struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Prompt        string   `json:"prompt"`
	CapabilityTag string   `json:"capability_tag"`
	TargetFiles   []string `json:"target_files"`
	TierHint      string   `json:"tier_hint"` // "local" (default) or "frontier"
	DependsOn     []string `json:"depends_on,omitempty"`
}

// BatchPlan is the structured DAG produced by the Architect stage (or supplied via JSON).
type BatchPlan struct {
	Goal  string     `json:"goal"`
	Units []WorkUnit `json:"units"`
}

// PlannedFrontierBatch describes a group of file-disjoint units scheduled to
// share a single TaskDelegator subprocess invocation at a specific DAG level.
type PlannedFrontierBatch struct {
	Level       int      `json:"level"`
	UnitIDs     []string `json:"unit_ids"`
	TargetFiles []string `json:"target_files"`
}

// Request configures a hierarchical batch execution.
type Request struct {
	Goal                  string
	WorkDir               string
	Plan                  *BatchPlan // Optional explicit DAG; when nil, Architect decomposes Goal
	ArchitectProvider     string     // "" / "auto" (local-first), "frontier", or explicit provider ID
	ArchitectModel        string
	ArchitectPruneBudget  int
	WorkerPruneBudget     int
	MaxUnitsPerBatch      int
	MaxConcurrency        int // 0 = auto from Router provider/GPU scheduler; 1 = sequential; >1 = parallel cap
	MaxAgentTurns         int
	RunVerification       bool
	SandboxOverride       string
	ParentExecutionID     string
	ForceProprietaryTaint bool
	CaptureRecipe         bool
	SkipQueryEmbedding    bool
	BypassMeteredShield   bool
	DisableEscalation     bool
	DryRun                bool
	VerifyTimeout         time.Duration
	DelegationTimeout     time.Duration
}

// UnitResult records the execution telemetry, verification outcome, and
// clean-room provenance of a single WorkUnit.
type UnitResult struct {
	Unit             WorkUnit
	Level            int
	ExecutedTier     string // "local", "frontier", or "escalated"
	BatchID          string // Non-empty when coalesced into a frontier TaskDelegator batch
	BatchSize        int
	EscalatedFromID  string
	ProviderID       string
	Model            string
	OutputText       string
	Usage            providers.TokenUsage
	LatencyMS        int64
	Verification     verify.Result
	Execution        store.ExecutionRecord
	CapturedRecipeID string
}

// Result summarizes a completed (or dry-run) hierarchical batch execution.
type Result struct {
	Plan                          BatchPlan
	Levels                        [][]WorkUnit
	PlannedFrontierBatches        []PlannedFrontierBatch
	DryRun                        bool
	ArchitectProviderID           string
	ArchitectModel                string
	ArchitectExecutionID          string
	UnitResults                   []UnitResult
	FrontierSubprocessInvocations int
	CoalescedFrontierUnits        int
	ColdStartTokensSaved          int
	ParallelWaves                 int
	MaxObservedConcurrency        int
	TotalUsage                    providers.TokenUsage
}

// Batcher orchestrates multi-unit DAG planning, local agent execution, and
// file-disjoint frontier CLI batch amortization on top of Router.
type Batcher struct {
	rt *router.Router
}

// New constructs a Batcher backed by rt.
func New(rt *router.Router) (*Batcher, error) {
	if rt == nil {
		return nil, errors.New("batcher: router is required")
	}
	return &Batcher{rt: rt}, nil
}

// ValidateAndLevelize normalizes plan, verifies every unit and dependency edge,
// rejects escaping target_files and cycles, and returns deterministic topological
// execution levels via Kahn's algorithm.
func ValidateAndLevelize(plan BatchPlan) (BatchPlan, [][]WorkUnit, error) {
	if len(plan.Units) == 0 {
		return BatchPlan{}, nil, ErrEmptyPlan
	}

	normalized := BatchPlan{
		Goal:  strings.TrimSpace(plan.Goal),
		Units: make([]WorkUnit, len(plan.Units)),
	}

	indexByID := make(map[string]int, len(plan.Units))
	for i, raw := range plan.Units {
		u, err := normalizeWorkUnit(raw)
		if err != nil {
			return BatchPlan{}, nil, fmt.Errorf("unit[%d]: %w", i, err)
		}
		if _, dup := indexByID[u.ID]; dup {
			return BatchPlan{}, nil, fmt.Errorf("%w: duplicate unit id %q", ErrInvalidWorkUnit, u.ID)
		}
		indexByID[u.ID] = i
		normalized.Units[i] = u
	}

	inDegree := make([]int, len(normalized.Units))
	dependents := make([][]int, len(normalized.Units))

	for i, u := range normalized.Units {
		seenDep := make(map[string]struct{}, len(u.DependsOn))
		cleanDeps := make([]string, 0, len(u.DependsOn))
		for _, rawDep := range u.DependsOn {
			dep := strings.TrimSpace(rawDep)
			if dep == "" {
				continue
			}
			if dep == u.ID {
				return BatchPlan{}, nil, fmt.Errorf("%w: unit %q depends on itself", ErrInvalidWorkUnit, u.ID)
			}
			depIdx, ok := indexByID[dep]
			if !ok {
				return BatchPlan{}, nil, fmt.Errorf("%w: unit %q depends on unknown unit %q", ErrInvalidWorkUnit, u.ID, dep)
			}
			if _, dup := seenDep[dep]; dup {
				continue
			}
			seenDep[dep] = struct{}{}
			cleanDeps = append(cleanDeps, dep)
			inDegree[i]++
			dependents[depIdx] = append(dependents[depIdx], i)
		}
		normalized.Units[i].DependsOn = cleanDeps
	}

	var currentQueue []int
	for i, deg := range inDegree {
		if deg == 0 {
			currentQueue = append(currentQueue, i)
		}
	}

	var levels [][]WorkUnit
	scheduledCount := 0
	for len(currentQueue) > 0 {
		level := make([]WorkUnit, 0, len(currentQueue))
		var nextQueue []int
		for _, idx := range currentQueue {
			level = append(level, normalized.Units[idx])
			scheduledCount++
			for _, childIdx := range dependents[idx] {
				inDegree[childIdx]--
				if inDegree[childIdx] == 0 {
					nextQueue = append(nextQueue, childIdx)
				}
			}
		}
		// Keep nextQueue ordered by original declaration index for deterministic execution.
		sort.Ints(nextQueue)
		levels = append(levels, level)
		currentQueue = nextQueue
	}

	if scheduledCount != len(normalized.Units) {
		return BatchPlan{}, nil, ErrCycleDetected
	}
	return normalized, levels, nil
}

// ValidateAndLevelizeInWorkDir canonicalizes workDir via filepath.EvalSymlinks,
// validates the DAG, and enforces strict symlink containment on every
// WorkUnit.TargetFiles entry (normalizing in-workspace symlink aliases to their
// canonical relative paths so PackDisjointBatches catches aliased file overlaps).
func ValidateAndLevelizeInWorkDir(plan BatchPlan, workDir string) (BatchPlan, [][]WorkUnit, string, error) {
	realWorkDir, err := pruner.CanonicalizeWorkDir(workDir)
	if err != nil {
		return BatchPlan{}, nil, "", err
	}
	validated, _, err := ValidateAndLevelize(plan)
	if err != nil {
		return BatchPlan{}, nil, "", err
	}
	for i := range validated.Units {
		u := &validated.Units[i]
		if len(u.TargetFiles) == 0 {
			continue
		}
		seen := make(map[string]struct{}, len(u.TargetFiles))
		canonFiles := make([]string, 0, len(u.TargetFiles))
		for _, tf := range u.TargetFiles {
			relSlash, _, _, tErr := pruner.ValidateContainedTargetPath(realWorkDir, tf)
			if tErr != nil {
				return BatchPlan{}, nil, "", fmt.Errorf("unit %q target_file %q: %w (%v)", u.ID, tf, ErrInvalidWorkUnit, tErr)
			}
			if _, dup := seen[relSlash]; !dup {
				seen[relSlash] = struct{}{}
				canonFiles = append(canonFiles, relSlash)
			}
		}
		sort.Strings(canonFiles)
		u.TargetFiles = canonFiles
	}
	finalPlan, levels, err := ValidateAndLevelize(validated)
	if err != nil {
		return BatchPlan{}, nil, "", err
	}
	return finalPlan, levels, realWorkDir, nil
}

// PackDisjointBatches greedily packs same-level units into batches of up to
// maxUnitsPerBatch where every unit in a multi-unit batch declares non-empty,
// pairwise disjoint target_files. Units with empty target_files cannot be proven
// file-disjoint and are isolated in single-unit batches.
func PackDisjointBatches(units []WorkUnit, maxUnitsPerBatch int) [][]WorkUnit {
	if len(units) == 0 {
		return nil
	}
	if maxUnitsPerBatch <= 0 {
		maxUnitsPerBatch = DefaultMaxUnitsPerBatch
	}

	type openBatch struct {
		units    []WorkUnit
		files    map[string]struct{}
		wildcard bool
	}

	var batches []openBatch
	for _, u := range units {
		if len(u.TargetFiles) == 0 {
			batches = append(batches, openBatch{
				units:    []WorkUnit{u},
				files:    map[string]struct{}{},
				wildcard: true,
			})
			continue
		}

		placed := false
		for bIdx := range batches {
			b := &batches[bIdx]
			if b.wildcard || len(b.units) >= maxUnitsPerBatch {
				continue
			}
			if !hasFileOverlap(b.files, u.TargetFiles) {
				b.units = append(b.units, u)
				for _, f := range u.TargetFiles {
					b.files[f] = struct{}{}
				}
				placed = true
				break
			}
		}
		if !placed {
			fset := make(map[string]struct{}, len(u.TargetFiles))
			for _, f := range u.TargetFiles {
				fset[f] = struct{}{}
			}
			batches = append(batches, openBatch{
				units: []WorkUnit{u},
				files: fset,
			})
		}
	}

	out := make([][]WorkUnit, len(batches))
	for i, b := range batches {
		out[i] = b.units
	}
	return out
}

// Run executes the 3-tier Architect -> Pruner/Batcher -> Worker pipeline.
func (b *Batcher) Run(ctx context.Context, req Request) (Result, error) {
	// Parallel/DAG batch execution is a multi-unit fan-out workload: in commercial_mode,
	// enforce the 1-human-1-seat lock so batch waves route exclusively via Tier-1 Local/OSS
	// and Tier-3 BYOK Enterprise APIs rather than fanning out across a Tier-2 user CLI seat.
	batchSeat, _ := providers.SeatContextFrom(ctx)
	batchSeat.ParallelFanOut = true
	batchSeat.ExplicitOperatorEscalate = false
	batchSeat.TriggerSource = "batch"
	ctx = providers.WithSeatContext(ctx, batchSeat)

	rawWorkDir := strings.TrimSpace(req.WorkDir)
	if rawWorkDir == "" {
		return Result{}, errors.New("batcher: work_dir is required")
	}
	workDir, err := pruner.CanonicalizeWorkDir(rawWorkDir)
	if err != nil {
		return Result{}, fmt.Errorf("batcher work_dir: %w", err)
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" && req.Plan != nil {
		goal = strings.TrimSpace(req.Plan.Goal)
	}
	if goal == "" {
		return Result{}, errors.New("batcher: goal is required")
	}

	maxPerBatch := req.MaxUnitsPerBatch
	if maxPerBatch <= 0 {
		maxPerBatch = DefaultMaxUnitsPerBatch
	}
	workerBudget := req.WorkerPruneBudget
	if workerBudget <= 0 {
		workerBudget = DefaultWorkerPruneBudget
	}

	var res Result
	res.DryRun = req.DryRun

	// Stage 1: Resolve or decompose BatchPlan via Architect.
	var rawPlan BatchPlan
	if req.Plan != nil {
		rawPlan = *req.Plan
		if strings.TrimSpace(rawPlan.Goal) == "" {
			rawPlan.Goal = goal
		}
	} else if req.DryRun {
		preview, err := b.buildDryRunHeuristicPlan(ctx, workDir, goal)
		if err != nil {
			return Result{}, err
		}
		rawPlan = preview
	} else {
		decomposed, archProvID, archModel, archExecID, archUsage, err := b.decomposeWithArchitect(ctx, req, workDir, goal)
		if err != nil {
			return Result{}, err
		}
		rawPlan = decomposed
		res.ArchitectProviderID = archProvID
		res.ArchitectModel = archModel
		res.ArchitectExecutionID = archExecID
		addUsage(&res.TotalUsage, archUsage)
	}

	plan, levels, _, err := ValidateAndLevelizeInWorkDir(rawPlan, workDir)
	if err != nil {
		return Result{}, err
	}

	// Pre-validate every unit's capability_tag against installed Cartridges before
	// executing any work so invalid tags fail fast with zero partial mutations.
	cartByTag := make(map[string]*cartridge.Cartridge)
	for _, u := range plan.Units {
		if _, ok := cartByTag[u.CapabilityTag]; !ok {
			cart, err := b.rt.DiscoverCartridgeByTag(u.CapabilityTag)
			if err != nil {
				return Result{}, fmt.Errorf("unit %q capability_tag %q: %w", u.ID, u.CapabilityTag, err)
			}
			cartByTag[u.CapabilityTag] = cart
		}
		if u.TierHint == TierHintFrontier && !cartByTag[u.CapabilityTag].EscalationAllowed() {
			return Result{}, fmt.Errorf("unit %q (%s): %w", u.ID, u.CapabilityTag, router.ErrEscalationDisallowed)
		}
	}

	res.Plan = plan
	res.Levels = levels
	res.PlannedFrontierBatches = computePlannedFrontierBatches(levels, maxPerBatch)

	if req.DryRun {
		// Preview cold-start savings for explicitly planned frontier batches.
		coldStart := b.previewFrontierColdStart(ctx)
		for _, pb := range res.PlannedFrontierBatches {
			if len(pb.UnitIDs) > 1 {
				res.ColdStartTokensSaved += (len(pb.UnitIDs) - 1) * coldStart
			}
		}
		return res, nil
	}

	unitParentID := strings.TrimSpace(res.ArchitectExecutionID)
	if unitParentID == "" {
		unitParentID = strings.TrimSpace(req.ParentExecutionID)
	}

	// Stage 2 & 3: Execute DAG level-by-level with provider-aware parallel waves
	// for file-disjoint WorkUnits and DAG level-barrier verification.
	var activeWorkers atomic.Int32
	var peakWorkers atomic.Int32

	recordActiveStart := func() func() {
		cur := activeWorkers.Add(1)
		for {
			prev := peakWorkers.Load()
			if cur <= prev || peakWorkers.CompareAndSwap(prev, cur) {
				break
			}
		}
		return func() {
			activeWorkers.Add(-1)
		}
	}

	for levelIdx, levelUnits := range levels {
		if err := ctx.Err(); err != nil {
			res.MaxObservedConcurrency = int(peakWorkers.Load())
			return res, err
		}

		var localUnits []WorkUnit
		var frontierItems []pendingFrontierItem

		for _, u := range levelUnits {
			if u.TierHint == TierHintFrontier {
				frontierItems = append(frontierItems, pendingFrontierItem{
					unit:         u,
					executedTier: TierHintFrontier,
					parentExecID: unitParentID,
				})
			} else {
				localUnits = append(localUnits, u)
			}
		}

		waveCap := req.MaxConcurrency
		if waveCap <= 0 {
			waveCap = 8
		}
		localWaves := PackDisjointBatches(localUnits, waveCap)

		for _, wave := range localWaves {
			isParallelWave := len(wave) > 1 && req.MaxConcurrency != 1
			if isParallelWave {
				res.ParallelWaves++
			}

			type waveSlotOutcome struct {
				unit   WorkUnit
				runRes router.RunResult
				runErr error
			}
			outcomes := make([]waveSlotOutcome, len(wave))

			var capSem chan struct{}
			if req.MaxConcurrency > 0 {
				capSem = make(chan struct{}, req.MaxConcurrency)
			}

			runOneUnit := func(slot int, u WorkUnit) {
				if capSem != nil {
					select {
					case capSem <- struct{}{}:
						defer func() { <-capSem }()
					case <-ctx.Done():
						outcomes[slot] = waveSlotOutcome{unit: u, runErr: ctx.Err()}
						return
					}
				}

				unitReq := router.RunRequest{
					CapabilityTag:         u.CapabilityTag,
					Prompt:                buildLocalUnitPrompt(u),
					ProviderID:            router.ProviderAuto,
					Tier:                  router.TierLocal,
					WorkDir:               workDir,
					TargetFiles:           u.TargetFiles,
					AllowedWriteFiles:     u.TargetFiles,
					SubagentDepth:         1,
					PruneBudgetTokens:     workerBudget,
					UseAgentLoop:          true,
					MaxAgentTurns:         req.MaxAgentTurns,
					BypassMeteredShield:   req.BypassMeteredShield,
					DisableAutoEscalation: true,
					// Defer verification & recipe promotion to the DAG wave barrier whenever
					// multiple sibling units edit files in parallel so package-wide `go test ./...`
					// never races against a sibling worker's half-written file.
					CaptureRecipe:              req.CaptureRecipe && !isParallelWave,
					RecipeTitle:                u.Title,
					ParentExecutionID:          unitParentID,
					ForceProprietaryTaint:      req.ForceProprietaryTaint,
					AllowLazyCommercialReembed: true,
					RunVerification:            req.RunVerification && !isParallelWave,
					SandboxOverride:            req.SandboxOverride,
					SkipQueryEmbedding:         req.SkipQueryEmbedding,
					VerifyTimeout:              req.VerifyTimeout,
				}

				plan, pErr := b.rt.Plan(ctx, unitReq)
				if pErr != nil {
					outcomes[slot] = waveSlotOutcome{unit: u, runErr: pErr}
					return
				}
				releaseSlot, _, sErr := b.rt.AcquireSlot(ctx, plan.SelectedProvider, plan.SelectedModel)
				if sErr != nil {
					outcomes[slot] = waveSlotOutcome{unit: u, runErr: sErr}
					return
				}
				defer releaseSlot()

				doneActive := recordActiveStart()
				rRes, rErr := b.rt.RouteAndRun(ctx, unitReq)
				doneActive()

				outcomes[slot] = waveSlotOutcome{unit: u, runRes: rRes, runErr: rErr}
			}

			if isParallelWave {
				var wg sync.WaitGroup
				for i, u := range wave {
					wg.Add(1)
					go func(idx int, wu WorkUnit) {
						defer wg.Done()
						runOneUnit(idx, wu)
					}(i, u)
				}
				wg.Wait()
			} else {
				for i, u := range wave {
					runOneUnit(i, u)
				}
			}

			// DAG Wave Level-Barrier Verification: when 2+ disjoint units ran in parallel
			// and req.RunVerification is enabled, run verification at the post-write barrier
			// (never concurrently with active file writes!). On VerifyPassed, 1 run covers
			// all units of that tag; on VerifyFailed across multiple units, confirm per
			// additional unit so transient flakes are caught before escalating the wave.
			verByTag := make(map[string]verify.Result)
			if isParallelWave && req.RunVerification {
				tagUnitCounts := make(map[string]int)
				for _, out := range outcomes {
					if out.runErr == nil {
						tagUnitCounts[out.unit.CapabilityTag]++
					}
				}
				seenTag := make(map[string]bool)
				for _, out := range outcomes {
					tag := out.unit.CapabilityTag
					if out.runErr != nil || seenTag[tag] {
						continue
					}
					seenTag[tag] = true
					cart := cartByTag[tag]
					vSpec := router.ToVerifySpec(cart.Manifest.Verification, req.VerifyTimeout)
					if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
						vSpec.Sandbox = sb
					}
					vRes, vErr := b.rt.Verifier().Verify(ctx, workDir, vSpec)
					if vErr != nil {
						res.MaxObservedConcurrency = int(peakWorkers.Load())
						return res, fmt.Errorf("level %d wave verification (%s): %w", levelIdx, tag, vErr)
					}
					for extra := 1; extra < tagUnitCounts[tag] && vRes.Status == provenance.VerifyFailed; extra++ {
						retryRes, rErr := b.rt.Verifier().Verify(ctx, workDir, vSpec)
						if rErr != nil {
							res.MaxObservedConcurrency = int(peakWorkers.Load())
							return res, fmt.Errorf("level %d wave verification (%s): %w", levelIdx, tag, rErr)
						}
						vRes = retryRes
					}
					verByTag[tag] = vRes
				}
			}

			for _, out := range outcomes {
				u := out.unit
				runRes := out.runRes
				runErr := out.runErr
				cart := cartByTag[u.CapabilityTag]
				canEscalate := !req.DisableEscalation && cart.EscalationAllowed() && b.hasEligibleFrontierProvider(ctx, req.BypassMeteredShield)

				if runErr != nil {
					if !canEscalate || errors.Is(runErr, context.Canceled) || errors.Is(runErr, verify.ErrSandboxUnsupported) {
						res.MaxObservedConcurrency = int(peakWorkers.Load())
						return res, fmt.Errorf("level %d unit %q (%s) failed: %w", levelIdx, u.ID, u.CapabilityTag, runErr)
					}
					failedExecID := unitParentID
					if runRes.Plan.SelectedProvider.ID != "" {
						failedRec, recErr := b.rt.Store().RecordExecution(ctx, store.ExecutionRecord{
							ParentExecutionID:  unitParentID,
							ProprietaryLineage: req.ForceProprietaryTaint,
							ProjectName:        b.rt.ProjectName(),
							TaskTier:           router.TierLocal,
							CapabilityTag:      u.CapabilityTag,
							ProviderID:         runRes.Plan.SelectedProvider.ID,
							ModelName:          runRes.Plan.SelectedModel,
							VerifyStatus:       provenance.VerifyNotRun,
							SourceLicense:      cart.Manifest.Provenance.SourceLicense,
							Trainable:          false,
							PromptText:         u.Prompt,
							FailureExcerpt:     truncateExcerpt(runErr.Error(), 400),
							CreatedAt:          b.rt.Now(),
						})
						if recErr == nil {
							failedExecID = failedRec.ID
						}
					}
					frontierItems = append(frontierItems, pendingFrontierItem{
						unit:              u,
						executedTier:      router.TierEscalated,
						parentExecID:      failedExecID,
						priorLocalFailure: fmt.Sprintf("local execution failed: %v", runErr),
					})
					continue
				}

				finalAttempt := runRes.Final
				if isParallelWave && req.RunVerification {
					vRes := verByTag[u.CapabilityTag]
					finalAttempt.Verification = vRes
					updatedExec, uErr := b.rt.Store().FinalizeExecutionVerification(
						ctx, finalAttempt.Execution, vRes.Status, vRes.FailureExcerpt, cart.Manifest.Provenance.Trainable,
					)
					if uErr != nil {
						res.MaxObservedConcurrency = int(peakWorkers.Load())
						return res, uErr
					}
					finalAttempt.Execution = updatedExec
					if req.CaptureRecipe && updatedExec.VerifyStatus == provenance.VerifyPassed {
						cid, capErr := b.rt.CaptureVerifiedRecipe(
							ctx, cart, updatedExec, u.Title, u.Prompt, finalAttempt.OutputText, finalAttempt.ModifiedFiles, req.SkipQueryEmbedding,
						)
						if capErr != nil {
							res.MaxObservedConcurrency = int(peakWorkers.Load())
							return res, capErr
						}
						finalAttempt.CapturedRecipeID = cid
					}
				}

				addUsage(&res.TotalUsage, finalAttempt.Usage)

				if req.RunVerification && finalAttempt.Verification.Status == provenance.VerifyFailed {
					if canEscalate {
						frontierItems = append(frontierItems, pendingFrontierItem{
							unit:              u,
							executedTier:      router.TierEscalated,
							parentExecID:      finalAttempt.Execution.ID,
							priorLocalFailure: finalAttempt.Verification.FailureExcerpt,
						})
						continue
					}
					res.UnitResults = append(res.UnitResults, UnitResult{
						Unit:         u,
						Level:        levelIdx,
						ExecutedTier: TierHintLocal,
						ProviderID:   finalAttempt.ProviderID,
						Model:        finalAttempt.Model,
						OutputText:   finalAttempt.OutputText,
						Usage:        finalAttempt.Usage,
						LatencyMS:    finalAttempt.LatencyMS,
						Verification: finalAttempt.Verification,
						Execution:    finalAttempt.Execution,
					})
					res.MaxObservedConcurrency = int(peakWorkers.Load())
					return res, fmt.Errorf("level %d unit %q failed verification: %s", levelIdx, u.ID, finalAttempt.Verification.FailureExcerpt)
				}

				res.UnitResults = append(res.UnitResults, UnitResult{
					Unit:             u,
					Level:            levelIdx,
					ExecutedTier:     TierHintLocal,
					ProviderID:       finalAttempt.ProviderID,
					Model:            finalAttempt.Model,
					OutputText:       finalAttempt.OutputText,
					Usage:            finalAttempt.Usage,
					LatencyMS:        finalAttempt.LatencyMS,
					Verification:     finalAttempt.Verification,
					Execution:        finalAttempt.Execution,
					CapturedRecipeID: finalAttempt.CapturedRecipeID,
				})
			}
		}

		// Coalesce all pending frontier & escalated units in levelIdx with disjoint
		// target_files into amortized TaskDelegator batches (or concurrent cloud API waves).
		if len(frontierItems) > 0 {
			batchResults, subCalls, savedColdStart, fParallelWaves, batchUsage, fErr := b.executeFrontierLevel(
				ctx, levelIdx, frontierItems, cartByTag, workDir, workerBudget, maxPerBatch, req, recordActiveStart,
			)
			res.UnitResults = append(res.UnitResults, batchResults...)
			res.FrontierSubprocessInvocations += subCalls
			res.CoalescedFrontierUnits += len(frontierItems)
			res.ColdStartTokensSaved += savedColdStart
			res.ParallelWaves += fParallelWaves
			addUsage(&res.TotalUsage, batchUsage)
			if fErr != nil {
				res.MaxObservedConcurrency = int(peakWorkers.Load())
				return res, fErr
			}
		}
	}

	res.MaxObservedConcurrency = int(peakWorkers.Load())
	return res, nil
}

type pendingFrontierItem struct {
	unit              WorkUnit
	executedTier      string
	parentExecID      string
	priorLocalFailure string
}

func (b *Batcher) executeFrontierLevel(
	ctx context.Context,
	levelIdx int,
	items []pendingFrontierItem,
	cartByTag map[string]*cartridge.Cartridge,
	workDir string,
	pruneBudget int,
	maxPerBatch int,
	req Request,
	recordActiveStart func() func(),
) ([]UnitResult, int, int, int, providers.TokenUsage, error) {
	frontierProv, delegator, delErr := b.selectFrontierDelegator(ctx)
	if delErr != nil {
		// Commercial API-only deployments without a TaskDelegator (e.g. Claude API,
		// Gemini API, OpenAI API with `role: architect`) execute frontier & escalated
		// WorkUnits via Galt's local file-tool agent loop + verification on TierArchitect
		// with provider-aware parallel waves (up to CloudAPI=4 concurrent workers!).
		return b.executeFrontierLevelViaCompleter(ctx, levelIdx, items, cartByTag, workDir, workerBudget(pruneBudget), req, recordActiveStart)
	}

	itemByID := make(map[string]pendingFrontierItem, len(items))
	units := make([]WorkUnit, len(items))
	for i, it := range items {
		itemByID[it.unit.ID] = it
		units[i] = it.unit
	}

	packed := PackDisjointBatches(units, maxPerBatch)

	var allResults []UnitResult
	var totalUsage providers.TokenUsage
	subprocessCalls := 0
	coldStartSaved := 0

	for batchIdx, batchUnits := range packed {
		batchID := fmt.Sprintf("L%d-B%d", levelIdx, batchIdx+1)

		// Collect union of target_files, combined search query, Cartridge guidance,
		// and deduplicated hybrid cache recipe hints across the batch.
		var targetUnion []string
		seenTarget := make(map[string]struct{})
		var queryParts []string
		var guidanceParts []string
		seenTag := make(map[string]struct{})
		var orderedTags []string
		var combinedHints []providers.RecipeHint
		var combinedHintIDs []string
		seenHintID := make(map[string]struct{})

		for _, u := range batchUnits {
			queryParts = append(queryParts, u.Title, u.Prompt)
			for _, tf := range u.TargetFiles {
				if _, ok := seenTarget[tf]; !ok {
					seenTarget[tf] = struct{}{}
					targetUnion = append(targetUnion, tf)
				}
			}
			cart := cartByTag[u.CapabilityTag]
			if _, ok := seenTag[u.CapabilityTag]; !ok {
				seenTag[u.CapabilityTag] = struct{}{}
				orderedTags = append(orderedTags, u.CapabilityTag)
				guidanceParts = append(guidanceParts, fmt.Sprintf("## Specialist Guidance (%s)\n%s", u.CapabilityTag, strings.TrimSpace(cart.SystemPrompt)))
			}
			hits, hErr := b.rt.RetrieveRecipeHints(ctx, cart, u.Prompt, req.SkipQueryEmbedding)
			if hErr == nil {
				pHints, hIDs := router.ToProviderHints(hits)
				for i, hid := range hIDs {
					if _, dup := seenHintID[hid]; !dup {
						seenHintID[hid] = struct{}{}
						combinedHints = append(combinedHints, pHints[i])
						combinedHintIDs = append(combinedHintIDs, hid)
					}
				}
			}
		}

		// Pre-prune workspace context ONCE for the entire coalesced batch.
		est := b.rt.EstimatorFor(frontierProv.ID, frontierProv.ID)
		prunedRes, pErr := pruner.Prune(ctx, pruner.Request{
			WorkDir:      workDir,
			Query:        strings.Join(queryParts, "\n"),
			TargetFiles:  targetUnion,
			BudgetTokens: pruneBudget,
			Estimator:    est,
		})
		if pErr != nil {
			return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf("prune frontier batch %s: %w", batchID, pErr)
		}

		briefPrompt := buildAmortizedBatchPrompt(batchID, batchUnits, itemByID, prunedRes.Rendered)

		delRes, dErr := delegator.DelegateTask(ctx, providers.TaskBrief{
			SystemGuidance: strings.Join(guidanceParts, "\n\n"),
			TaskPrompt:     briefPrompt,
			RecipeHints:    combinedHints,
			WorkDir:        workDir,
			Timeout:        req.DelegationTimeout,
		})
		subprocessCalls++
		if dErr != nil {
			addUsage(&totalUsage, delRes.Usage)
			if len(batchUnits) > 0 {
				u0 := batchUnits[0]
				it0 := itemByID[u0.ID]
				cart0 := cartByTag[u0.CapabilityTag]
				failedModel := strings.TrimSpace(delRes.Model)
				if failedModel == "" {
					failedModel = frontierProv.ID
				}
				failedRec, recErr := b.rt.Store().RecordExecution(ctx, store.ExecutionRecord{
					ParentExecutionID:     it0.parentExecID,
					ProprietaryLineage:    true,
					ProjectName:           b.rt.ProjectName(),
					TaskTier:              it0.executedTier,
					CapabilityTag:         u0.CapabilityTag,
					ProviderID:            frontierProv.ID,
					ModelName:             failedModel,
					RecipeIDs:             combinedHintIDs,
					PromptTokens:          delRes.Usage.PromptTokens,
					OutputTokens:          delRes.Usage.OutputTokens,
					CachedTokens:          delRes.Usage.CachedTokens,
					EstCostUSD:            delRes.Usage.EstCostUSD,
					SpendAlreadyCommitted: delRes.Usage.SpendCommitted,
					VerifyStatus:          provenance.VerifyNotRun,
					SourceLicense:         cart0.Manifest.Provenance.SourceLicense,
					Trainable:             false,
					LatencyMS:             delRes.LatencyMS,
					PromptText:            u0.Prompt,
					FailureExcerpt:        truncateExcerpt(dErr.Error(), 400),
					CreatedAt:             b.rt.Now(),
				})
				if recErr == nil {
					allResults = append(allResults, UnitResult{
						Unit:         u0,
						Level:        levelIdx,
						ExecutedTier: it0.executedTier,
						BatchID:      batchID,
						BatchSize:    len(batchUnits),
						ProviderID:   frontierProv.ID,
						Model:        failedModel,
						Usage:        delRes.Usage,
						LatencyMS:    delRes.LatencyMS,
						Execution:    failedRec,
					})
				}
			}
			return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf("delegate frontier batch %s via %q: %w", batchID, frontierProv.ID, dErr)
		}

		if len(batchUnits) > 1 {
			coldStartSaved += (len(batchUnits) - 1) * frontierProv.ColdStartToks
		}
		addUsage(&totalUsage, delRes.Usage)

		resolvedModel := strings.TrimSpace(delRes.Model)
		if resolvedModel == "" {
			resolvedModel = frontierProv.ID
		}

		// Run deterministic verification once per distinct Cartridge in the batch.
		verByTag := make(map[string]verify.Result, len(orderedTags))
		var firstFailedTag string
		var firstFailExcerpt string
		for _, tag := range orderedTags {
			if !req.RunVerification {
				verByTag[tag] = verify.Result{Status: provenance.VerifyNotRun}
				continue
			}
			cart := cartByTag[tag]
			vSpec := router.ToVerifySpec(cart.Manifest.Verification, req.VerifyTimeout)
			if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
				vSpec.Sandbox = sb
			}
			vRes, vErr := b.rt.Verifier().Verify(ctx, workDir, vSpec)
			if vErr != nil {
				return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf("verify frontier batch %s (%s): %w", batchID, tag, vErr)
			}
			verByTag[tag] = vRes
			if vRes.Status == provenance.VerifyFailed && firstFailedTag == "" {
				firstFailedTag = tag
				firstFailExcerpt = vRes.FailureExcerpt
			}
		}

		// Partition usage tokens across the K units without rounding loss or double-counting.
		k := len(batchUnits)
		for idx, u := range batchUnits {
			it := itemByID[u.ID]
			cart := cartByTag[u.CapabilityTag]
			vRes := verByTag[u.CapabilityTag]
			unitUsage := splitBatchUsage(delRes.Usage, k, idx)

			servedVer := strings.TrimSpace(delRes.DownstreamModel)
			if servedVer == "" {
				servedVer = resolvedModel
			}
			execRec, recErr := b.rt.Store().RecordExecution(ctx, store.ExecutionRecord{
				ParentExecutionID:     it.parentExecID,
				ProjectName:           b.rt.ProjectName(),
				TaskTier:              it.executedTier,
				CapabilityTag:         u.CapabilityTag,
				ProviderID:            frontierProv.ID,
				ModelName:             resolvedModel,
				RequestedModel:        resolvedModel,
				ServedModelVersion:    servedVer,
				OriginClass:           delRes.OriginClass,
				BillingPrivacyTier:    delRes.BillingPrivacyTier,
				RecipeIDs:             combinedHintIDs,
				PromptTokens:          unitUsage.PromptTokens,
				OutputTokens:          unitUsage.OutputTokens,
				CachedTokens:          unitUsage.CachedTokens,
				EstCostUSD:            unitUsage.EstCostUSD,
				SpendAlreadyCommitted: delRes.Usage.SpendCommitted,
				VerifyStatus:          vRes.Status,
				SourceLicense:         cart.Manifest.Provenance.SourceLicense,
				Trainable:             cart.Manifest.Provenance.Trainable,
				LatencyMS:             delRes.LatencyMS,
				PromptText:            u.Prompt,
				OutputText:            delRes.Text,
				FailureExcerpt:        vRes.FailureExcerpt,
				CreatedAt:             b.rt.Now(),
			})
			if recErr != nil {
				return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf("record frontier batch execution for unit %q: %w", u.ID, recErr)
			}

			var capturedID string
			if req.CaptureRecipe && execRec.VerifyStatus == provenance.VerifyPassed {
				cid, capErr := b.rt.CaptureVerifiedRecipe(ctx, cart, execRec, u.Title, u.Prompt, delRes.Text, u.TargetFiles, req.SkipQueryEmbedding)
				if capErr != nil {
					return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf("capture frontier recipe for unit %q: %w", u.ID, capErr)
				}
				capturedID = cid
			}

			escalatedFrom := ""
			if it.executedTier == router.TierEscalated {
				escalatedFrom = it.parentExecID
			}
			allResults = append(allResults, UnitResult{
				Unit:             u,
				Level:            levelIdx,
				ExecutedTier:     it.executedTier,
				BatchID:          batchID,
				BatchSize:        k,
				EscalatedFromID:  escalatedFrom,
				ProviderID:       frontierProv.ID,
				Model:            resolvedModel,
				OutputText:       delRes.Text,
				Usage:            unitUsage,
				LatencyMS:        delRes.LatencyMS,
				Verification:     vRes,
				Execution:        execRec,
				CapturedRecipeID: capturedID,
			})
		}

		if firstFailedTag != "" {
			return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, fmt.Errorf(
				"frontier batch %s failed verification (%s): %s", batchID, firstFailedTag, firstFailExcerpt,
			)
		}
	}

	return allResults, subprocessCalls, coldStartSaved, 0, totalUsage, nil
}

func (b *Batcher) decomposeWithArchitect(
	ctx context.Context,
	req Request,
	workDir string,
	goal string,
) (plan BatchPlan, provID string, modelName string, execID string, usage providers.TokenUsage, err error) {
	carts, err := b.rt.DiscoverAllCartridges()
	if err != nil {
		return BatchPlan{}, "", "", "", providers.TokenUsage{}, err
	}
	if len(carts) == 0 {
		return BatchPlan{}, "", "", "", providers.TokenUsage{}, errors.New("batcher: no cartridges available for architect planning")
	}

	var tagLines []string
	primaryTag := carts[0].CapabilityTag()
	for _, c := range carts {
		tagLines = append(tagLines, fmt.Sprintf("- %s: %s", c.CapabilityTag(), c.Manifest.Metadata.Description))
		if c.CapabilityTag() == "lang:go" {
			primaryTag = "lang:go"
		}
	}

	archBudget := req.ArchitectPruneBudget
	if archBudget <= 0 {
		archBudget = DefaultArchitectPruneBudget
	}

	prov, err := b.selectArchitectProvider(ctx, req.ArchitectProvider, req.BypassMeteredShield)
	if err != nil {
		return BatchPlan{}, "", "", "", providers.TokenUsage{}, err
	}
	resolvedModel := b.rt.ResolveModel(nil, prov, req.ArchitectModel)

	prunedRes, err := pruner.Prune(ctx, pruner.Request{
		WorkDir:      workDir,
		Query:        goal,
		BudgetTokens: archBudget,
		Estimator:    b.rt.EstimatorFor(prov.ID, resolvedModel),
	})
	if err != nil {
		return BatchPlan{}, "", "", "", providers.TokenUsage{}, fmt.Errorf("prune workspace for architect: %w", err)
	}

	sysPrompt := `You are Galt's Hierarchical Architect. Decompose the user's software engineering goal into a minimal, deterministic JSON DAG of bounded WorkUnits.
Rules:
1. Respond ONLY with a valid JSON object matching:
   {"goal":"...","units":[{"id":"u1","title":"...","prompt":"...","capability_tag":"...","target_files":["relative/path.ext"],"tier_hint":"local","depends_on":[]}]}
2. Choose capability_tag ONLY from the Available Cartridges list.
3. Prefer tier_hint="local" for focused 1-2 file tasks; use tier_hint="frontier" ONLY for cross-cutting or complex reasoning steps.
4. Use non-overlapping relative target_files across independent same-level units whenever possible so frontier units can batch cleanly.
5. Do NOT modify any workspace files during this planning step.`

	userPrompt := fmt.Sprintf(
		"### Available Cartridges\n%s\n\n### Pruned Workspace Skeleton\n%s\n\n### Goal\n%s",
		strings.Join(tagLines, "\n"),
		strings.TrimSpace(prunedRes.Rendered),
		goal,
	)

	var rawOut string
	var latencyMS int64

	if comp, hasComp := b.rt.Registry().Completer(prov.ID); hasComp {
		resp, cErr := comp.CompleteTurn(ctx, providers.TurnRequest{
			Model: resolvedModel,
			Messages: []providers.Message{
				{Role: "system", Content: sysPrompt},
				{Role: "user", Content: userPrompt},
			},
			ResponseFormat: &providers.ResponseFormat{Type: "json_object"},
			RawPrefix:      true,
		})
		if cErr != nil {
			return BatchPlan{}, "", "", "", providers.TokenUsage{}, fmt.Errorf("architect turn via %q: %w", prov.ID, cErr)
		}
		rawOut = resp.Text
		if strings.TrimSpace(resp.Model) != "" {
			resolvedModel = resp.Model
		}
		usage = resp.Usage
		latencyMS = resp.LatencyMS
	} else if del, hasDel := b.rt.Registry().Delegator(prov.ID); hasDel {
		// Omit WorkDir on local CLI planning delegation so the CLI acts purely as a JSON
		// planner rather than editing files prematurely during Stage 1; pass WorkDir only
		// for remote repository APIs (cursor_cloud_agents) that read .git/config origin.
		planWorkDir := ""
		if prov.Kind == provenance.KindMeteredAPI {
			planWorkDir = workDir
		}
		delRes, dErr := del.DelegateTask(ctx, providers.TaskBrief{
			SystemGuidance: sysPrompt,
			TaskPrompt:     userPrompt,
			WorkDir:        planWorkDir,
			Timeout:        req.DelegationTimeout,
		})
		if dErr != nil {
			return BatchPlan{}, "", "", "", providers.TokenUsage{}, fmt.Errorf("architect delegation via %q: %w", prov.ID, dErr)
		}
		rawOut = delRes.Text
		if strings.TrimSpace(delRes.Model) != "" {
			resolvedModel = delRes.Model
		}
		usage = delRes.Usage
		latencyMS = delRes.LatencyMS
	} else {
		return BatchPlan{}, "", "", "", providers.TokenUsage{}, fmt.Errorf("batcher: architect provider %q has neither TurnCompleter nor TaskDelegator", prov.ID)
	}

	parsed, err := ParseBatchPlanJSON(rawOut)
	if err != nil {
		return BatchPlan{}, "", "", "", usage, fmt.Errorf("parse architect JSON plan from %q: %w", prov.ID, err)
	}
	if strings.TrimSpace(parsed.Goal) == "" {
		parsed.Goal = goal
	}

	execRec, err := b.rt.Store().RecordExecution(ctx, store.ExecutionRecord{
		ParentExecutionID:     strings.TrimSpace(req.ParentExecutionID),
		ProprietaryLineage:    req.ForceProprietaryTaint,
		ProjectName:           b.rt.ProjectName(),
		TaskTier:              router.TierArchitect,
		CapabilityTag:         primaryTag,
		ProviderID:            prov.ID,
		ModelName:             resolvedModel,
		PromptTokens:          usage.PromptTokens,
		OutputTokens:          usage.OutputTokens,
		CachedTokens:          usage.CachedTokens,
		EstCostUSD:            usage.EstCostUSD,
		SpendAlreadyCommitted: usage.SpendCommitted,
		VerifyStatus:          provenance.VerifyNotRun,
		SourceLicense:         provenance.LicenseApache2,
		Trainable:             false,
		LatencyMS:             latencyMS,
		PromptText:            goal,
		OutputText:            rawOut,
		CreatedAt:             b.rt.Now(),
	})
	if err != nil {
		return BatchPlan{}, "", "", "", usage, fmt.Errorf("record architect execution: %w", err)
	}

	return parsed, prov.ID, resolvedModel, execRec.ID, usage, nil
}

// ParseBatchPlanJSON extracts and strictly parses a BatchPlan JSON object,
// stripping any <think>...</think> blocks or unmatched </think> prefixes and
// tolerating optional surrounding Markdown ```json fences emitted by LLMs/CLIs.
func ParseBatchPlanJSON(raw string) (BatchPlan, error) {
	cleaned := strings.TrimSpace(stripBatcherThinkBlocks(raw))
	if idx := strings.Index(cleaned, "```"); idx >= 0 {
		rest := cleaned[idx+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if endFence := strings.Index(rest, "```"); endFence >= 0 {
			cleaned = strings.TrimSpace(rest[:endFence])
		}
	}
	startObj := strings.IndexByte(cleaned, '{')
	endObj := strings.LastIndexByte(cleaned, '}')
	if startObj < 0 || endObj <= startObj {
		return BatchPlan{}, errors.New("no JSON object found in architect output")
	}
	jsonSlice := cleaned[startObj : endObj+1]

	var plan BatchPlan
	if err := json.Unmarshal([]byte(jsonSlice), &plan); err != nil {
		return BatchPlan{}, err
	}
	return plan, nil
}

func stripBatcherThinkBlocks(s string) string {
	cur := s
	for {
		lower := strings.ToLower(cur)
		openIdx := strings.Index(lower, "<think>")
		closeIdx := strings.Index(lower, "</think>")
		if closeIdx >= 0 && (openIdx < 0 || closeIdx < openIdx) {
			cur = cur[closeIdx+len("</think>"):]
			continue
		}
		if openIdx < 0 {
			return cur
		}
		afterOpen := cur[openIdx+len("<think>"):]
		relEnd := strings.Index(strings.ToLower(afterOpen), "</think>")
		if relEnd < 0 {
			return cur[:openIdx]
		}
		cur = cur[:openIdx] + afterOpen[relEnd+len("</think>"):]
	}
}

func (b *Batcher) buildDryRunHeuristicPlan(ctx context.Context, workDir, goal string) (BatchPlan, error) {
	carts, err := b.rt.DiscoverAllCartridges()
	if err != nil || len(carts) == 0 {
		return BatchPlan{}, errors.New("batcher dry-run: no cartridges discovered")
	}
	availableTags := make(map[string]bool, len(carts))
	for _, c := range carts {
		availableTags[c.CapabilityTag()] = true
	}
	fallbackTag := carts[0].CapabilityTag()
	if availableTags["lang:go"] {
		fallbackTag = "lang:go"
	}

	pruned, err := pruner.Prune(ctx, pruner.Request{
		WorkDir:      workDir,
		Query:        goal,
		BudgetTokens: DefaultArchitectPruneBudget,
	})
	if err != nil {
		return BatchPlan{}, err
	}

	var units []WorkUnit
	seenPath := make(map[string]bool)
	for _, sl := range pruned.Slices {
		if sl.Kind == pruner.SliceGitDiff || sl.Path == "" || strings.HasPrefix(sl.Path, "git ") || seenPath[sl.Path] {
			continue
		}
		seenPath[sl.Path] = true
		tag := inferTagForPath(sl.Path, availableTags, fallbackTag)
		id := fmt.Sprintf("u%d", len(units)+1)
		units = append(units, WorkUnit{
			ID:            id,
			Title:         fmt.Sprintf("Update %s", sl.Path),
			Prompt:        fmt.Sprintf("%s (focus on %s)", goal, sl.Path),
			CapabilityTag: tag,
			TargetFiles:   []string{sl.Path},
			TierHint:      TierHintLocal,
		})
		if len(units) >= 4 {
			break
		}
	}

	if len(units) == 0 {
		units = append(units, WorkUnit{
			ID:            "u1",
			Title:         "Execute goal",
			Prompt:        goal,
			CapabilityTag: fallbackTag,
			TierHint:      TierHintLocal,
		})
	}
	return BatchPlan{Goal: goal, Units: units}, nil
}

func (b *Batcher) selectArchitectProvider(ctx context.Context, requested string, bypassMeteredShield bool) (store.ProviderRecord, error) {
	eligible, err := b.rt.EligibleProviders(ctx)
	if err != nil {
		return store.ProviderRecord{}, err
	}
	reqTrim := strings.TrimSpace(requested)
	reqLower := strings.ToLower(reqTrim)
	bypassShield := bypassMeteredShield || router.IsAutoNoShieldAlias(reqTrim)

	if reqLower == "" || reqLower == router.ProviderAuto || reqLower == TierHintLocal || router.IsAutoNoShieldAlias(reqTrim) {
		primaryID := strings.TrimSpace(b.rt.Registry().Defaults().PrimaryLocal)
		var firstLocal *store.ProviderRecord
		for i := range eligible {
			p := eligible[i]
			if p.Kind == provenance.KindLocal {
				if p.ID == primaryID {
					return p, nil
				}
				if firstLocal == nil {
					cp := p
					firstLocal = &cp
				}
			}
		}
		if firstLocal != nil {
			return *firstLocal, nil
		}
		return store.ProviderRecord{}, fmt.Errorf(
			"%w: no eligible local architect provider (pass --architect frontier or explicit provider ID)",
			router.ErrNoEligibleProvider,
		)
	}

	if reqLower == TierHintFrontier || reqLower == router.TierArchitect {
		for _, p := range eligible {
			if sp, ok := b.rt.Registry().Spec(p.ID); ok && sp.IsAgyCLI() {
				continue
			}
			if b.rt.IsArchitectFrontierProvider(p) {
				return p, nil
			}
		}
		if !bypassShield {
			for _, p := range eligible {
				if p.Kind == provenance.KindMeteredAPI {
					return p, nil
				}
			}
		}
		return store.ProviderRecord{}, fmt.Errorf("%w: no eligible frontier architect provider", router.ErrNoEligibleProvider)
	}

	spec, exists := b.rt.Registry().Spec(reqTrim)
	if !exists {
		return store.ProviderRecord{}, fmt.Errorf("%w: unknown architect provider %q", router.ErrProviderIneligible, reqTrim)
	}
	if spec.IsAgyCLI() {
		return store.ProviderRecord{}, fmt.Errorf("%w: agy subagent %q cannot be wrapped as a bare JSON planner", providers.ErrCLIBareCompletionForbidden, reqTrim)
	}
	if b.rt.CommercialMode() && provenance.IsCLIDelegateKind(spec.Kind) {
		if del, ok := b.rt.Registry().CLIDelegate(reqTrim); ok {
			if vErr := del.ValidateCommercialCall(ctx); vErr != nil {
				return store.ProviderRecord{}, vErr
			}
		}
		return store.ProviderRecord{}, fmt.Errorf("%w: %s", providers.ErrCommercialModeBlocksCLI, reqTrim)
	}
	for _, p := range eligible {
		if p.ID == reqTrim {
			return p, nil
		}
	}
	return store.ProviderRecord{}, fmt.Errorf("%w: architect provider %q is disabled, expired, or over cap", router.ErrProviderIneligible, reqTrim)
}

func (b *Batcher) selectFrontierDelegator(ctx context.Context) (store.ProviderRecord, providers.TaskDelegator, error) {
	eligible, err := b.rt.EligibleProviders(ctx)
	if err != nil {
		return store.ProviderRecord{}, nil, err
	}
	for _, p := range eligible {
		if !b.rt.IsArchitectFrontierProvider(p) {
			continue
		}
		if del, ok := b.rt.Registry().Delegator(p.ID); ok {
			return p, del, nil
		}
	}
	return store.ProviderRecord{}, nil, fmt.Errorf("%w: no eligible TaskDelegator for frontier batch", router.ErrNoEligibleProvider)
}

func (b *Batcher) hasEligibleFrontierProvider(ctx context.Context, bypassMeteredShield bool) bool {
	if b.rt.HasEligibleArchitectFrontier(ctx) {
		return true
	}
	return !bypassMeteredShield && b.rt.HasEligibleMeteredShield(ctx)
}

func workerBudget(pruneBudget int) int {
	if pruneBudget <= 0 {
		return DefaultWorkerPruneBudget
	}
	return pruneBudget
}

func (b *Batcher) executeFrontierLevelViaCompleter(
	ctx context.Context,
	levelIdx int,
	items []pendingFrontierItem,
	cartByTag map[string]*cartridge.Cartridge,
	workDir string,
	pruneBudget int,
	req Request,
	recordActiveStart func() func(),
) ([]UnitResult, int, int, int, providers.TokenUsage, error) {
	itemByID := make(map[string]pendingFrontierItem, len(items))
	units := make([]WorkUnit, len(items))
	for i, it := range items {
		itemByID[it.unit.ID] = it
		units[i] = it.unit
	}

	waveCap := req.MaxConcurrency
	if waveCap <= 0 {
		waveCap = 8
	}
	waves := PackDisjointBatches(units, waveCap)

	var allResults []UnitResult
	var totalUsage providers.TokenUsage
	parallelWaves := 0

	for _, wave := range waves {
		isParallel := len(wave) > 1 && req.MaxConcurrency != 1
		if isParallel {
			parallelWaves++
		}
		type fOutcome struct {
			item   pendingFrontierItem
			runRes router.RunResult
			runErr error
		}
		outcomes := make([]fOutcome, len(wave))

		runOne := func(slot int, u WorkUnit) {
			it := itemByID[u.ID]
			prompt := buildLocalUnitPrompt(u)
			if strings.TrimSpace(it.priorLocalFailure) != "" {
				prompt += "\n\nPrevious local attempt failed:\n" + it.priorLocalFailure
			}
			unitReq := router.RunRequest{
				CapabilityTag:              u.CapabilityTag,
				Prompt:                     prompt,
				ProviderID:                 router.ProviderAuto,
				Tier:                       router.TierArchitect,
				WorkDir:                    workDir,
				TargetFiles:                u.TargetFiles,
				AllowedWriteFiles:          u.TargetFiles,
				SubagentDepth:              1,
				PruneBudgetTokens:          pruneBudget,
				UseAgentLoop:               true,
				MaxAgentTurns:              req.MaxAgentTurns,
				BypassMeteredShield:        req.BypassMeteredShield,
				DisableAutoEscalation:      req.DisableEscalation,
				CaptureRecipe:              req.CaptureRecipe && !isParallel,
				RecipeTitle:                u.Title,
				ParentExecutionID:          it.parentExecID,
				ForceProprietaryTaint:      true,
				AllowLazyCommercialReembed: true,
				RunVerification:            req.RunVerification && !isParallel,
				SandboxOverride:            req.SandboxOverride,
				SkipQueryEmbedding:         req.SkipQueryEmbedding,
				VerifyTimeout:              req.VerifyTimeout,
			}
			plan, pErr := b.rt.Plan(ctx, unitReq)
			if pErr != nil {
				outcomes[slot] = fOutcome{item: it, runErr: pErr}
				return
			}
			releaseSlot, _, sErr := b.rt.AcquireSlot(ctx, plan.SelectedProvider, plan.SelectedModel)
			if sErr != nil {
				outcomes[slot] = fOutcome{item: it, runErr: sErr}
				return
			}
			defer releaseSlot()

			doneActive := func() {}
			if recordActiveStart != nil {
				doneActive = recordActiveStart()
			}
			rRes, rErr := b.rt.RouteAndRun(ctx, unitReq)
			doneActive()
			outcomes[slot] = fOutcome{item: it, runRes: rRes, runErr: rErr}
		}

		if isParallel {
			var wg sync.WaitGroup
			for i, u := range wave {
				wg.Add(1)
				go func(idx int, wu WorkUnit) {
					defer wg.Done()
					runOne(idx, wu)
				}(i, u)
			}
			wg.Wait()
		} else {
			for i, u := range wave {
				runOne(i, u)
			}
		}

		verByTag := make(map[string]verify.Result)
		if isParallel && req.RunVerification {
			seenTag := make(map[string]bool)
			for _, out := range outcomes {
				tag := out.item.unit.CapabilityTag
				if out.runErr != nil || seenTag[tag] {
					continue
				}
				seenTag[tag] = true
				cart := cartByTag[tag]
				vSpec := router.ToVerifySpec(cart.Manifest.Verification, req.VerifyTimeout)
				if sb := strings.ToLower(strings.TrimSpace(req.SandboxOverride)); sb != "" {
					vSpec.Sandbox = sb
				}
				vRes, vErr := b.rt.Verifier().Verify(ctx, workDir, vSpec)
				if vErr != nil {
					return allResults, 0, 0, parallelWaves, totalUsage, vErr
				}
				verByTag[tag] = vRes
			}
		}

		for _, out := range outcomes {
			it := out.item
			u := it.unit
			for _, a := range out.runRes.Attempts {
				addUsage(&totalUsage, a.Usage)
			}
			if out.runErr != nil {
				return allResults, 0, 0, parallelWaves, totalUsage, fmt.Errorf("level %d frontier unit %q (%s) failed: %w", levelIdx, u.ID, u.CapabilityTag, out.runErr)
			}
			finalAttempt := out.runRes.Final
			if isParallel && req.RunVerification {
				vRes := verByTag[u.CapabilityTag]
				finalAttempt.Verification = vRes
				cart := cartByTag[u.CapabilityTag]
				updatedExec, uErr := b.rt.Store().FinalizeExecutionVerification(
					ctx, finalAttempt.Execution, vRes.Status, vRes.FailureExcerpt, cart.Manifest.Provenance.Trainable,
				)
				if uErr != nil {
					return allResults, 0, 0, parallelWaves, totalUsage, uErr
				}
				finalAttempt.Execution = updatedExec
				if req.CaptureRecipe && updatedExec.VerifyStatus == provenance.VerifyPassed {
					cid, capErr := b.rt.CaptureVerifiedRecipe(
						ctx, cart, updatedExec, u.Title, u.Prompt, finalAttempt.OutputText, finalAttempt.ModifiedFiles, req.SkipQueryEmbedding,
					)
					if capErr != nil {
						return allResults, 0, 0, parallelWaves, totalUsage, capErr
					}
					finalAttempt.CapturedRecipeID = cid
				}
			}
			if req.RunVerification && finalAttempt.Verification.Status == provenance.VerifyFailed {
				return allResults, 0, 0, parallelWaves, totalUsage, fmt.Errorf("level %d frontier unit %q failed verification: %s", levelIdx, u.ID, finalAttempt.Verification.FailureExcerpt)
			}
			escalatedFrom := ""
			if it.executedTier == router.TierEscalated {
				escalatedFrom = it.parentExecID
			}
			allResults = append(allResults, UnitResult{
				Unit:             u,
				Level:            levelIdx,
				ExecutedTier:     it.executedTier,
				BatchSize:        1,
				EscalatedFromID:  escalatedFrom,
				ProviderID:       finalAttempt.ProviderID,
				Model:            finalAttempt.Model,
				OutputText:       finalAttempt.OutputText,
				Usage:            finalAttempt.Usage,
				LatencyMS:        finalAttempt.LatencyMS,
				Verification:     finalAttempt.Verification,
				Execution:        finalAttempt.Execution,
				CapturedRecipeID: finalAttempt.CapturedRecipeID,
			})
		}
	}
	return allResults, 0, 0, parallelWaves, totalUsage, nil
}

func (b *Batcher) previewFrontierColdStart(ctx context.Context) int {
	prov, _, err := b.selectFrontierDelegator(ctx)
	if err != nil {
		return 0
	}
	return prov.ColdStartToks
}

func normalizeWorkUnit(raw WorkUnit) (WorkUnit, error) {
	u := WorkUnit{
		ID:            strings.TrimSpace(raw.ID),
		Title:         strings.TrimSpace(raw.Title),
		Prompt:        strings.TrimSpace(raw.Prompt),
		CapabilityTag: strings.TrimSpace(raw.CapabilityTag),
		TierHint:      strings.ToLower(strings.TrimSpace(raw.TierHint)),
	}
	if u.ID == "" {
		return WorkUnit{}, fmt.Errorf("%w: work unit id is required", ErrInvalidWorkUnit)
	}
	if u.CapabilityTag == "" {
		return WorkUnit{}, fmt.Errorf("%w: unit %q capability_tag is required", ErrInvalidWorkUnit, u.ID)
	}
	if u.Prompt == "" && u.Title != "" {
		u.Prompt = u.Title
	}
	if u.Title == "" && u.Prompt != "" {
		u.Title = truncateExcerpt(u.Prompt, 72)
	}
	if u.Prompt == "" {
		return WorkUnit{}, fmt.Errorf("%w: unit %q prompt is required", ErrInvalidWorkUnit, u.ID)
	}

	switch u.TierHint {
	case "", TierHintLocal:
		u.TierHint = TierHintLocal
	case TierHintFrontier, router.TierArchitect:
		u.TierHint = TierHintFrontier
	default:
		return WorkUnit{}, fmt.Errorf("%w: unit %q has unsupported tier_hint %q (expected %q or %q)",
			ErrInvalidWorkUnit, u.ID, raw.TierHint, TierHintLocal, TierHintFrontier)
	}

	seenFiles := make(map[string]struct{}, len(raw.TargetFiles))
	for _, tf := range raw.TargetFiles {
		trimmed := strings.TrimSpace(tf)
		if trimmed == "" {
			continue
		}
		if strings.ContainsRune(trimmed, '\x00') || filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
			return WorkUnit{}, fmt.Errorf("%w: unit %q target_file %q must be relative to work_dir", ErrInvalidWorkUnit, u.ID, tf)
		}
		cleaned := filepath.ToSlash(filepath.Clean(trimmed))
		if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return WorkUnit{}, fmt.Errorf("%w: unit %q target_file %q escapes work_dir", ErrInvalidWorkUnit, u.ID, tf)
		}
		if _, dup := seenFiles[cleaned]; !dup {
			seenFiles[cleaned] = struct{}{}
			u.TargetFiles = append(u.TargetFiles, cleaned)
		}
	}
	sort.Strings(u.TargetFiles)
	u.DependsOn = append([]string(nil), raw.DependsOn...)
	return u, nil
}

func computePlannedFrontierBatches(levels [][]WorkUnit, maxPerBatch int) []PlannedFrontierBatch {
	var out []PlannedFrontierBatch
	for lvl, units := range levels {
		var frontierOnly []WorkUnit
		for _, u := range units {
			if u.TierHint == TierHintFrontier {
				frontierOnly = append(frontierOnly, u)
			}
		}
		for _, batch := range PackDisjointBatches(frontierOnly, maxPerBatch) {
			var ids []string
			seenF := make(map[string]struct{})
			var files []string
			for _, u := range batch {
				ids = append(ids, u.ID)
				for _, f := range u.TargetFiles {
					if _, dup := seenF[f]; !dup {
						seenF[f] = struct{}{}
						files = append(files, f)
					}
				}
			}
			sort.Strings(files)
			out = append(out, PlannedFrontierBatch{
				Level:       lvl,
				UnitIDs:     ids,
				TargetFiles: files,
			})
		}
	}
	return out
}

func buildLocalUnitPrompt(u WorkUnit) string {
	if len(u.TargetFiles) == 0 {
		return u.Prompt
	}
	return fmt.Sprintf("Target files: %s\n\n%s", strings.Join(u.TargetFiles, ", "), u.Prompt)
}

func buildAmortizedBatchPrompt(
	batchID string,
	units []WorkUnit,
	items map[string]pendingFrontierItem,
	prunedContext string,
) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "### Coalesced Disjoint Work Batch (%s — %d independent units)\n", batchID, len(units))
	sb.WriteString("Complete every work unit below cleanly within its declared target_files:\n\n")

	for i, u := range units {
		it := items[u.ID]
		targets := "(workspace-scoped)"
		if len(u.TargetFiles) > 0 {
			targets = strings.Join(u.TargetFiles, ", ")
		}
		fmt.Fprintf(&sb, "#### Unit %d: [%s] %s (%s)\n", i+1, u.ID, u.Title, u.CapabilityTag)
		fmt.Fprintf(&sb, "- Target Files: %s\n", targets)
		fmt.Fprintf(&sb, "- Instructions: %s\n", u.Prompt)
		if strings.TrimSpace(it.priorLocalFailure) != "" {
			fmt.Fprintf(&sb, "- Prior Local Failure Context: %s\n", strings.TrimSpace(it.priorLocalFailure))
		}
		sb.WriteString("\n")
	}

	if strings.TrimSpace(prunedContext) != "" {
		sb.WriteString("### Pre-Pruned Workspace Context\n")
		sb.WriteString(strings.TrimSpace(prunedContext))
		sb.WriteString("\n")
	}
	return sb.String()
}

func splitBatchUsage(total providers.TokenUsage, k int, idx int) providers.TokenUsage {
	if k <= 1 {
		return total
	}
	part := func(val int) int {
		base := val / k
		if idx == 0 {
			base += val % k
		}
		return base
	}
	return providers.TokenUsage{
		PromptTokens:    part(total.PromptTokens),
		OutputTokens:    part(total.OutputTokens),
		CachedTokens:    part(total.CachedTokens),
		ReasoningTokens: part(total.ReasoningTokens),
		EstCostUSD:      total.EstCostUSD / float64(k),
		Estimated:       total.Estimated,
	}
}

func addUsage(dst *providers.TokenUsage, add providers.TokenUsage) {
	dst.PromptTokens += add.PromptTokens
	dst.OutputTokens += add.OutputTokens
	dst.CachedTokens += add.CachedTokens
	dst.ReasoningTokens += add.ReasoningTokens
	dst.EstCostUSD += add.EstCostUSD
	if add.Estimated {
		dst.Estimated = true
	}
}

func hasFileOverlap(set map[string]struct{}, candidates []string) bool {
	for _, c := range candidates {
		if _, ok := set[c]; ok {
			return true
		}
	}
	return false
}

func inferTagForPath(relPath string, available map[string]bool, fallback string) string {
	lower := strings.ToLower(relPath)
	base := filepath.Base(lower)
	pick := func(tag string) (string, bool) {
		if available[tag] {
			return tag, true
		}
		return "", false
	}
	switch {
	case strings.HasSuffix(lower, ".go") || base == "go.mod":
		if t, ok := pick("lang:go"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".py"):
		if t, ok := pick("lang:python"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".rs") || base == "cargo.toml":
		if t, ok := pick("lang:rust"); ok {
			return t
		}
	case base == "wrangler.toml":
		if t, ok := pick("cloud:cloudflare"); ok {
			return t
		}
	case base == "jenkinsfile" || base == ".gitlab-ci.yml" || strings.Contains(lower, ".github/workflows/"):
		if t, ok := pick("cicd:pipelines"); ok {
			return t
		}
	case base == "pg_hba.conf" || base == "postgresql.conf" || strings.HasSuffix(lower, ".sql"):
		if t, ok := pick("db:postgres"); ok {
			return t
		}
	case base == "prometheus.yml" || base == "prometheus.yaml" || base == "alertmanager.yml" || base == "alertmanager.yaml" || strings.HasPrefix(base, "otel-collector"):
		if t, ok := pick("obs:stack"); ok {
			return t
		}
	case base == "mise.toml" || strings.HasSuffix(lower, ".mise.toml"):
		if t, ok := pick("ops:mise"); ok {
			return t
		}
	case strings.Contains(base, "dockerfile") || strings.Contains(base, "compose.y"):
		if t, ok := pick("ops:containers"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".tf") || strings.HasSuffix(lower, ".hcl"):
		if t, ok := pick("iac:opentofu"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".jsonnet") || strings.HasSuffix(lower, ".libsonnet"):
		if t, ok := pick("k8s:tanka"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".service"):
		if t, ok := pick("ops:linux"); ok {
			return t
		}
	case strings.HasSuffix(lower, ".mmd") || strings.HasSuffix(lower, ".mermaid") || strings.HasSuffix(lower, ".d2") || strings.HasSuffix(lower, ".dot"):
		if t, ok := pick("arch:diagrams"); ok {
			return t
		}
	}
	return fallback
}

func truncateExcerpt(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 {
		return "..."
	}
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
