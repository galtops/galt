package router

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/store"
)

// Review modes for the Worker <-> Reviewer 3-verdict feedback loop.
const (
	ReviewModeOff       = "off"
	ReviewModeTierUp    = "tier-up"
	ReviewModeLocal     = "local"
	ReviewModeMetered   = "metered"
	ReviewModeArchitect = "architect"
)

// ReviewVerdict represents the Reviewer's triage decision on a Worker's output.
type ReviewVerdict string

const (
	ReviewVerdictPass     ReviewVerdict = "PASS"
	ReviewVerdictRevise   ReviewVerdict = "REVISE"
	ReviewVerdictEscalate ReviewVerdict = "ESCALATE"
	ReviewVerdictHuman    ReviewVerdict = "HUMAN"
)

const (
	maxReviewTotalFileBytes = 96 << 10 // 96 KiB total workspace snapshot ceiling (~22-24k tokens)
	maxReviewPerFileBytes   = 24 << 10 // 24 KiB per individual file
	maxReviewFilesIncluded  = 48
)

// ErrReviewModeUnsupported is returned when an unknown review mode is specified.
var ErrReviewModeUnsupported = errors.New("router: unsupported review mode (expected off, tier-up, local[:model], metered[:model], or architect)")

// ParseReviewTarget parses raw review specifications such as "off", "auto",
// "tier-up", "local", "local:gemma4:26b", "metered", "metered:deepseek/deepseek-r1",
// or "architect" into canonical (mode, modelOverride).
func ParseReviewTarget(raw string) (mode string, modelOverride string, err error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)

	if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
		prefix := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
		rest := strings.TrimSpace(trimmed[idx+1:])
		switch prefix {
		case "local":
			return ReviewModeLocal, rest, nil
		case "metered", "openrouter":
			return ReviewModeMetered, rest, nil
		}
	}

	switch lower {
	case "", ReviewModeOff, "false", "none", "disabled":
		return ReviewModeOff, "", nil
	case ReviewModeTierUp, "tier_up", "tierup", "auto", "on", "true", "next":
		return ReviewModeTierUp, "", nil
	case ReviewModeLocal, "swap":
		return ReviewModeLocal, "", nil
	case ReviewModeMetered, "openrouter", "shield":
		return ReviewModeMetered, "", nil
	case ReviewModeArchitect, "frontier", "subscription", "cli":
		return ReviewModeArchitect, "", nil
	default:
		return "", "", fmt.Errorf("%w: %q", ErrReviewModeUnsupported, raw)
	}
}

// ReviewRequest configures one semantic Peer-Review audit over WorkDir after
// a Worker attempt completes.
type ReviewRequest struct {
	CapabilityTag       string
	TaskPrompt          string
	WorkDir             string
	ModifiedFiles       []string
	WorkerProviderID    string
	WorkerModel         string
	WorkerOutput        string
	VerifyStatus        provenance.VerifyStatus
	VerifyExcerpt       string
	ParentExecutionID   string
	ReviewMode          string // "tier-up" (default), "local", "metered", or "architect"
	ReviewerModel       string // Optional model override (e.g. "gemma4:26b")
	ShellMode           string // Active /shell mode ("off", "sandbox", or "prompt")
	BypassMeteredShield bool   // Respects /shield off (--no-shield) during tier-up selection
	ForceProprietary    bool
	AllowHumanVerdict   bool   // Opt-in 4th verdict (VERDICT: HUMAN) when human_escalation is active for this tag/run
	BriefDir            string // Optional directory for saved text review briefs (defaults to ~/.config/galt/reviews)
}

// ReviewResult captures the saved text Review Brief, Reviewer provider/model
// telemetry, parsed 3-state verdict (PASS | REVISE | ESCALATE), and actionable feedback.
type ReviewResult struct {
	Verdict          ReviewVerdict
	Feedback         string
	RawOutput        string
	BriefPath        string
	ReviewerProvider string
	ReviewerModel    string
	ReviewerKind     provenance.ProviderKind
	SwappedLocalVRAM bool
	FallbackNotes    []string
	Attempt          AttemptSummary
}

type reviewerCandidate struct {
	provider      store.ProviderRecord
	tier          string
	modelOverride string
	swappedLocal  bool
}

// ReviewWorkspace snapshots the target workspace into a saved text Review Brief
// (outside WorkDir so `git status` stays clean), dispatches a single read-only
// critique pass to the configured Reviewer tier, and parses its PASS / REVISE /
// ESCALATE verdict.
func (r *Router) ReviewWorkspace(ctx context.Context, req ReviewRequest) (ReviewResult, error) {
	// Automated peer-review loops must never count as an explicit operator [ESCALATE]
	// handoff in commercial_mode (keeping Tier-2 CLI seats strictly bounded to operator [ESCALATE]).
	revSeat, _ := providers.SeatContextFrom(ctx)
	revSeat.ExplicitOperatorEscalate = false
	revSeat.TriggerSource = "workspace_review"
	ctx = providers.WithSeatContext(ctx, revSeat)

	mode, parsedModel, err := ParseReviewTarget(req.ReviewMode)
	if err != nil {
		return ReviewResult{}, err
	}
	if mode == ReviewModeOff {
		mode = ReviewModeTierUp
	}
	modelOverride := strings.TrimSpace(req.ReviewerModel)
	if modelOverride == "" {
		modelOverride = parsedModel
	}

	cart, err := r.DiscoverCartridgeByTag(strings.TrimSpace(req.CapabilityTag))
	if err != nil {
		return ReviewResult{}, fmt.Errorf("review: load cartridge %q: %w", req.CapabilityTag, err)
	}

	eligible, err := r.EligibleProviders(ctx)
	if err != nil {
		return ReviewResult{}, fmt.Errorf("review: query eligible providers: %w", err)
	}

	candidates, err := r.selectReviewerCandidates(cart, eligible, mode, modelOverride, req.WorkerProviderID, req.WorkerModel, req.BypassMeteredShield)
	if err != nil {
		return ReviewResult{}, err
	}

	briefText := buildReviewBriefMarkdown(cart, req)
	briefPath := r.persistReviewBrief(req.BriefDir, req.ParentExecutionID, briefText)
	reviewPrompt := buildReviewerPromptWithOptions(briefText, r.nowFunc().UTC().Format("2006-01-02"), req.AllowHumanVerdict)

	var fallbackNotes []string
	var lastErr error

	for i, cand := range candidates {
		runReq := RunRequest{
			CapabilityTag:         cart.CapabilityTag(),
			Prompt:                reviewPrompt,
			ProviderID:            cand.provider.ID,
			Model:                 cand.modelOverride,
			Tier:                  cand.tier,
			UseAgentLoop:          false,
			DisableAutoEscalation: true,
			DisableMCP:            true,
			BypassMeteredShield:   req.BypassMeteredShield || provenance.IsCLIDelegateKind(cand.provider.Kind),
			ParentExecutionID:     req.ParentExecutionID,
			ForceProprietaryTaint: req.ForceProprietary || cand.provider.TOSClass == provenance.TOSProprietary,
			SkipQueryEmbedding:    true,
		}

		// Isolate TaskDelegator reviewers (headless CLIs or remote repository agents)
		// inside an empty temporary directory so they operate strictly as read-only
		// text critics over the embedded Review Brief and never mutate req.WorkDir.
		var roScratch string
		if _, isDelegator := r.reg.Delegator(cand.provider.ID); isDelegator {
			tmpDir, mkErr := os.MkdirTemp("", brand.AppName+"-review-ro-*")
			if mkErr != nil {
				return ReviewResult{}, fmt.Errorf("review: create read-only scratch dir: %w", mkErr)
			}
			roScratch = tmpDir
			runReq.WorkDir = roScratch
		}

		res, runErr := r.RouteAndRun(ctx, runReq)
		rawReviewerOut := res.Final.OutputText
		if roScratch != "" {
			if absWD, absErr := filepath.Abs(strings.TrimSpace(req.WorkDir)); absErr == nil && absWD != "" {
				rawReviewerOut = strings.ReplaceAll(rawReviewerOut, roScratch, absWD)
			}
			_ = os.RemoveAll(roScratch)
		}

		if runErr != nil {
			lastErr = runErr
			if i+1 < len(candidates) {
				next := candidates[i+1]
				fallbackNotes = append(
					fallbackNotes,
					fmt.Sprintf("%s unavailable (%v); fell back to %s", cand.provider.ID, runErr, next.provider.ID),
				)
				continue
			}
			return ReviewResult{
				BriefPath:     briefPath,
				FallbackNotes: fallbackNotes,
			}, fmt.Errorf("review via %s failed: %w", cand.provider.ID, runErr)
		}

		verdict, feedback := ParseReviewVerdict(rawReviewerOut)
		return ReviewResult{
			Verdict:          verdict,
			Feedback:         feedback,
			RawOutput:        rawReviewerOut,
			BriefPath:        briefPath,
			ReviewerProvider: res.Final.ProviderID,
			ReviewerModel:    res.Final.Model,
			ReviewerKind:     cand.provider.Kind,
			SwappedLocalVRAM: cand.swappedLocal,
			FallbackNotes:    fallbackNotes,
			Attempt:          res.Final,
		}, nil
	}

	if lastErr != nil {
		return ReviewResult{BriefPath: briefPath, FallbackNotes: fallbackNotes}, lastErr
	}
	return ReviewResult{}, ErrNoEligibleProvider
}

func (r *Router) selectReviewerCandidates(
	cart *cartridge.Cartridge,
	eligible []store.ProviderRecord,
	mode string,
	modelOverride string,
	workerProviderID string,
	workerModel string,
	bypassShield bool,
) ([]reviewerCandidate, error) {
	escalationOK := cart == nil || cart.EscalationAllowed()
	isAgySubagent := func(id string) bool {
		spec, ok := r.reg.Spec(id)
		return ok && spec.IsAgyCLI()
	}

	findByKind := func(k provenance.ProviderKind) []store.ProviderRecord {
		var out []store.ProviderRecord
		for _, p := range eligible {
			if p.Kind == k {
				out = append(out, p)
			}
		}
		return out
	}

	buildLocalCandidate := func() (reviewerCandidate, bool) {
		locals := findByKind(provenance.KindLocal)
		if len(locals) == 0 {
			return reviewerCandidate{}, false
		}
		primaryID := strings.TrimSpace(r.reg.Defaults().PrimaryLocal)
		chosen := locals[0]
		for _, p := range locals {
			if p.ID == primaryID {
				chosen = p
				break
			}
		}
		chosenModel := strings.TrimSpace(modelOverride)
		if chosenModel == "" {
			chosenModel = r.pickSecondaryLocalReviewerModel(chosen, cart, workerModel)
		}
		swapped := strings.TrimSpace(workerModel) != "" &&
			!strings.EqualFold(strings.TrimSpace(chosenModel), strings.TrimSpace(workerModel))
		return reviewerCandidate{
			provider:      chosen,
			tier:          TierLocal,
			modelOverride: chosenModel,
			swappedLocal:  swapped,
		}, true
	}

	switch mode {
	case ReviewModeLocal:
		cand, ok := buildLocalCandidate()
		if !ok {
			return nil, fmt.Errorf("%w: no eligible local provider for /review local", ErrNoEligibleProvider)
		}
		return []reviewerCandidate{cand}, nil

	case ReviewModeMetered:
		if !escalationOK {
			return nil, ErrEscalationDisallowed
		}
		metered := findByKind(provenance.KindMeteredAPI)
		var shieldCands, archCands []reviewerCandidate
		for _, p := range metered {
			if _, hasComp := r.reg.Completer(p.ID); !hasComp {
				continue
			}
			role := providers.RoleShield
			if spec, ok := r.reg.Spec(p.ID); ok {
				role = spec.EffectiveRole()
			}
			c := reviewerCandidate{
				provider:      p,
				tier:          TierMetered,
				modelOverride: modelOverride,
			}
			if role == providers.RoleArchitect {
				archCands = append(archCands, c)
			} else {
				shieldCands = append(shieldCands, c)
			}
		}
		out := append(shieldCands, archCands...)
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: no eligible metered_api TurnCompleter provider", ErrNoEligibleProvider)
		}
		return out, nil

	case ReviewModeArchitect:
		if !escalationOK {
			return nil, ErrEscalationDisallowed
		}
		var out []reviewerCandidate
		for _, p := range eligible {
			if !r.IsArchitectFrontierProvider(p) || isAgySubagent(p.ID) {
				continue
			}
			// Skip cursor_cloud_agents for read-only scratch review since remote VMs require a GitHub repo origin.
			if spec, ok := r.reg.Spec(p.ID); ok && spec.EffectiveAPIFormat() == providers.APIFormatCursorCloudAgents {
				continue
			}
			out = append(out, reviewerCandidate{
				provider:      p,
				tier:          TierArchitect,
				modelOverride: modelOverride,
			})
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: no eligible architect frontier provider for /review architect", ErrNoEligibleProvider)
		}
		return out, nil

	default: // ReviewModeTierUp
		workerRank := r.providerTierRank(workerProviderID)
		var higherRank []reviewerCandidate
		var equalRank []reviewerCandidate
		addTierUp := func(c reviewerCandidate, rank int) {
			if rank > workerRank {
				higherRank = append(higherRank, c)
			} else if rank == workerRank {
				equalRank = append(equalRank, c)
			}
		}
		if escalationOK {
			for _, p := range findByKind(provenance.KindMeteredAPI) {
				if _, hasComp := r.reg.Completer(p.ID); !hasComp {
					continue
				}
				role := providers.RoleShield
				if spec, ok := r.reg.Spec(p.ID); ok {
					role = spec.EffectiveRole()
				}
				if role == providers.RoleShield && bypassShield {
					continue
				}
				tier := TierMetered
				rank := 1
				if role == providers.RoleArchitect {
					tier = TierArchitect
					rank = 2
				}
				addTierUp(reviewerCandidate{
					provider:      p,
					tier:          tier,
					modelOverride: modelOverride,
				}, rank)
			}
			for _, p := range findByKind(provenance.KindSubscriptionCLI) {
				if isAgySubagent(p.ID) {
					continue
				}
				addTierUp(reviewerCandidate{
					provider: p,
					tier:     TierArchitect,
				}, 2)
			}
			for _, p := range findByKind(provenance.KindUserCLIDelegate) {
				if isAgySubagent(p.ID) {
					continue
				}
				if r.IsArchitectFrontierProvider(p) {
					addTierUp(reviewerCandidate{
						provider: p,
						tier:     TierArchitect,
					}, 2)
				}
			}
		}
		if localCand, ok := buildLocalCandidate(); ok {
			addTierUp(localCand, 0)
		}
		out := append(higherRank, equalRank...)
		if len(out) == 0 {
			return nil, ErrNoEligibleProvider
		}
		return out, nil
	}
}

func (r *Router) providerTierRank(providerID string) int {
	id := strings.TrimSpace(providerID)
	if id == "" || r.reg == nil {
		return 0
	}
	spec, ok := r.reg.Spec(id)
	if !ok {
		return 0
	}
	if provenance.IsCLIDelegateKind(spec.Kind) {
		return 2
	}
	if spec.Kind == provenance.KindMeteredAPI {
		if spec.EffectiveRole() == providers.RoleArchitect {
			return 2
		}
		return 1
	}
	return 0
}

// pickSecondaryLocalReviewerModel chooses a clean-room local model distinct from
// workerModel so local-to-local review provides genuine ensemble diversity
// (preferring cross-family models such as gemma4:* first, then dual-GPU models
// like qwen3.6:35b / qwen3.8:27b-q5).
func (r *Router) pickSecondaryLocalReviewerModel(
	prov store.ProviderRecord,
	cart *cartridge.Cartridge,
	workerModel string,
) string {
	workerLower := strings.ToLower(strings.TrimSpace(workerModel))
	workerFamily := modelFamilyPrefix(workerLower)

	var pool []string
	if spec, ok := r.reg.Spec(prov.ID); ok {
		pool = append(pool, spec.DualGPUModels...)
		if spec.DefaultModel != "" {
			pool = append(pool, spec.DefaultModel)
		}
	}
	if cart != nil {
		pool = append(pool, cart.Manifest.Runtime.PreferredLocalModels...)
	}

	// Pass 1: Cross-family local model (e.g. gemma4:26b reviewing qwen3.8:27b).
	for _, m := range pool {
		trimmed := strings.TrimSpace(m)
		lower := strings.ToLower(trimmed)
		if trimmed == "" || lower == workerLower || strings.Contains(lower, "embed") {
			continue
		}
		if workerFamily != "" && modelFamilyPrefix(lower) != workerFamily {
			return trimmed
		}
	}
	// Pass 2: Any distinct model in DualGPUModels / pool (e.g. qwen3.6:35b).
	for _, m := range pool {
		trimmed := strings.TrimSpace(m)
		lower := strings.ToLower(trimmed)
		if trimmed != "" && lower != workerLower && !strings.Contains(lower, "embed") {
			return trimmed
		}
	}
	return r.ResolveModel(cart, prov, "")
}

func modelFamilyPrefix(lowerModel string) string {
	for _, fam := range []string{"qwen", "gemma", "llama", "deepseek", "mistral", "codestral", "phi"} {
		if strings.Contains(lowerModel, fam) {
			return fam
		}
	}
	return ""
}

// ParseReviewVerdict extracts `VERDICT: PASS | REVISE | ESCALATE` and the
// cleaned review body from the Reviewer's raw text response.
func ParseReviewVerdict(raw string) (ReviewVerdict, string) {
	cleaned := strings.TrimSpace(stripLeadingThinkBlock(raw))
	if cleaned == "" {
		return ReviewVerdictRevise, ""
	}

	lines := strings.Split(cleaned, "\n")
	verdict := ReviewVerdict("")
	bodyStartIdx := 0

	for i, line := range lines {
		if i > 12 {
			break
		}
		norm := strings.ToUpper(strings.TrimSpace(line))
		norm = strings.Trim(norm, "*_`#>- ")
		if strings.HasPrefix(norm, "VERDICT:") || strings.HasPrefix(norm, "VERDICT :") {
			idx := strings.IndexByte(norm, ':')
			token := strings.TrimSpace(norm[idx+1:])
			token = strings.Trim(token, "*_`[]() ")
			switch {
			case strings.HasPrefix(token, "PASS") || strings.HasPrefix(token, "APPROVE") || strings.HasPrefix(token, "LGTM"):
				verdict = ReviewVerdictPass
			case strings.HasPrefix(token, "HUMAN") || strings.HasPrefix(token, "NEEDS_HUMAN"):
				verdict = ReviewVerdictHuman
			case strings.HasPrefix(token, "ESCALATE"):
				verdict = ReviewVerdictEscalate
			case strings.HasPrefix(token, "REVISE") || strings.HasPrefix(token, "FIX") || strings.HasPrefix(token, "FAIL"):
				verdict = ReviewVerdictRevise
			}
			if verdict != "" {
				bodyStartIdx = i + 1
				break
			}
		}
	}

	if verdict == "" {
		upper := strings.ToUpper(cleaned)
		switch {
		case strings.Contains(upper, "VERDICT: HUMAN"):
			verdict = ReviewVerdictHuman
		case strings.Contains(upper, "VERDICT: ESCALATE"):
			verdict = ReviewVerdictEscalate
		case strings.Contains(upper, "VERDICT: REVISE"):
			verdict = ReviewVerdictRevise
		case strings.Contains(upper, "VERDICT: PASS"):
			verdict = ReviewVerdictPass
		default:
			verdict = ReviewVerdictRevise
		}
	}

	feedback := strings.TrimSpace(strings.Join(lines[bodyStartIdx:], "\n"))
	if feedback == "" {
		feedback = cleaned
	}
	return verdict, feedback
}

func stripLeadingThinkBlock(s string) string {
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

func buildReviewerPrompt(briefMarkdown string, currentDate string) string {
	return buildReviewerPromptWithOptions(briefMarkdown, currentDate, false)
}

func buildReviewerPromptWithOptions(briefMarkdown string, currentDate string, allowHumanVerdict bool) string {
	verdictBlock := "VERDICT: PASS\nVERDICT: REVISE\nVERDICT: ESCALATE"
	humanRule := ""
	if allowHumanVerdict {
		verdictBlock += "\nVERDICT: HUMAN"
		humanRule = "- Use \"VERDICT: HUMAN\" ONLY when contradictory business requirements, ambiguous product policy, or an irreversible high-blast-radius trade-off cannot be safely decided by any LLM without human operator sign-off. State the exact decision and options concisely.\n"
	}
	return fmt.Sprintf(`You are a Principal Platform & Systems Engineering Code Reviewer auditing a workspace generated by a fast local coding model.
Current system date: %s (UTC).
Do NOT attempt to edit files or run tools. Perform a rigorous static & architectural audit of the Review Brief below against the Original User Specification.

Check specifically for:
1. Completeness against every requirement in the user prompt (missing roles/files, missing OS matrix branches, missing edge cases).
2. Syntax, templating, and domain correctness that static linters often miss (e.g. invalid module parameters or CLI flags, Jinja2/Go-template mix-ups, missing Linux kernel/swap/module prerequisites, port collisions or single points of failure in HA topologies, race conditions, security/containment bugs).

Anti-hallucination & scope discipline (MANDATORY):
- Training-cutoff awareness: Today is %s. NEVER claim that newer OS releases, Kubernetes versions, or language toolchains specified in the prompt or workspace (such as Kubernetes 1.35–1.37, Fedora 42–45, Ubuntu 24.04, Go 1.24+) "do not exist" unless deterministic verification output explicitly failed on them.
- Zero scope creep: Audit strictly against the Original User Specification. Do NOT invent unrequested enterprise features (such as etcd/Vault backup pipelines, kernel module blacklisting, or confusing CSI storage "csidrivers" with CNI pod networking).
- Omitted files awareness: If the Workspace File Snapshot notes that additional files exist on disk beyond the review token budget, NEVER assume or claim those omitted files are missing or lack tasks.
- Harness redaction & truncation awareness: Placeholders like `+"`[REDACTED_SECRET]`"+`, `+"`[REDACTED_TOKEN]`"+`, `+"`[REDACTED_API_KEY]`"+`, `+"`[REDACTED_URI_SECRET]`"+`, `+"`~/`"+` home-path masks, and `+"`... [truncated for review token budget] ...`"+` markers in this Review Brief are injected automatically by the review harness when rendering file previews — NEVER flag `+"`[REDACTED_*]`"+` placeholders or `+"`... [truncated for review token budget] ...`"+` markers as literal broken values or truncated files on disk.

Respond strictly in this format:
Line 1 MUST be exactly one of:
%s

Triage rules:
- Use "VERDICT: PASS" ONLY when the workspace is complete, syntactically sound, and free of material domain/runtime bugs.
- Use "VERDICT: REVISE" when concrete bugs or omissions exist AND a 27B local coding model can fix them reliably when given explicit, file-by-file instructions. List numbered, concrete fixes naming the exact relative file path and exact construct/command/template change required.
- Use "VERDICT: ESCALATE" ONLY when the implementation is fundamentally off-track or architecturally broken in a way that requires a frontier model to take over directly. Explain the core architectural gaps concisely.
%s- Note on Shell Execution Mode: If the user prompt explicitly says not to boot live VMs in this step (or if Shell Execution Mode is "off"), do NOT penalize or ESCALATE solely because live VMs/daemons were not booted—audit all generated files, Vagrantfile, inventories, templates, and tasks rigorously for static and architectural correctness.

---
%s`, currentDate, currentDate, verdictBlock, humanRule, briefMarkdown)
}

func buildReviewBriefMarkdown(cart *cartridge.Cartridge, req ReviewRequest) string {
	var buf bytes.Buffer
	buf.WriteString("# Galt Saved Workspace Review Brief\n\n")
	fmt.Fprintf(&buf, "- **Capability Tag:** `%s`\n", cart.CapabilityTag())
	if req.WorkerProviderID != "" || req.WorkerModel != "" {
		fmt.Fprintf(&buf, "- **Worker Model:** `%s/%s`\n", req.WorkerProviderID, req.WorkerModel)
	}
	vStatus := req.VerifyStatus
	if vStatus == "" {
		vStatus = provenance.VerifyNotRun
	}
	fmt.Fprintf(&buf, "- **Deterministic Verification:** `%s`\n", vStatus)
	shMode := strings.TrimSpace(req.ShellMode)
	if shMode == "" {
		shMode = "off"
	}
	fmt.Fprintf(&buf, "- **Shell Execution Mode:** `%s`\n", shMode)
	if strings.TrimSpace(req.VerifyExcerpt) != "" {
		cleanExcerpt, _ := pruner.SanitizeContextText(strings.TrimSpace(req.VerifyExcerpt))
		fmt.Fprintf(&buf, "- **Verification Excerpt:** `%s`\n", truncateBriefUTF8(cleanExcerpt, 600))
	}

	buf.WriteString("\n## 1. Original User Specification\n\n")
	buf.WriteString(strings.TrimSpace(req.TaskPrompt))
	buf.WriteString("\n")

	if out := strings.TrimSpace(stripLeadingThinkBlock(req.WorkerOutput)); out != "" {
		cleanWorkerOut, _ := pruner.SanitizeContextText(out)
		buf.WriteString("\n## 2. Worker Completion Summary\n\n")
		buf.WriteString(truncateBriefUTF8(cleanWorkerOut, 2048))
		buf.WriteString("\n")
	}

	buf.WriteString("\n## 3. Workspace File Snapshot\n\n")
	filesSection := collectWorkspaceFilesMarkdown(req.WorkDir, req.ModifiedFiles)
	buf.WriteString(filesSection)
	return buf.String()
}

func collectWorkspaceFilesMarkdown(workDir string, modifiedFiles []string) string {
	trimmedWD := strings.TrimSpace(workDir)
	if trimmedWD == "" {
		return "_(no workspace directory attached)_\n"
	}
	absWD, err := filepath.Abs(trimmedWD)
	if err != nil {
		return "_(unable to resolve workspace directory)_\n"
	}

	seen := make(map[string]bool)
	var orderedRel []string
	addCandidate := func(rel string) {
		clean := filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return
		}
		if shouldSkipReviewPath(clean) || seen[clean] {
			return
		}
		seen[clean] = true
		orderedRel = append(orderedRel, clean)
	}

	for _, mf := range modifiedFiles {
		addCandidate(mf)
	}

	var walked []string
	_ = filepath.WalkDir(absWD, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, rErr := filepath.Rel(absWD, path)
		if rErr != nil || rel == "." {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if d.IsDir() {
			if shouldSkipReviewDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && !shouldSkipReviewPath(slashRel) {
			walked = append(walked, slashRel)
		}
		return nil
	})
	sort.Strings(walked)
	for _, w := range walked {
		addCandidate(w)
	}

	if len(orderedRel) == 0 {
		return "_(workspace contains no text files)_\n"
	}

	var buf bytes.Buffer
	totalBytes := 0
	included := 0

	for idx, rel := range orderedRel {
		if included >= maxReviewFilesIncluded || totalBytes >= maxReviewTotalFileBytes {
			omitted := orderedRel[idx:]
			if len(omitted) > 20 {
				omitted = append(append([]string(nil), omitted[:20]...), "...")
			}
			fmt.Fprintf(&buf, "\n_(+%d additional file(s) exist on disk, omitted to stay within review token budget: %s)_\n", len(orderedRel)-included, strings.Join(omitted, ", "))
			break
		}
		full := filepath.Join(absWD, filepath.FromSlash(rel))
		lfi, statErr := os.Lstat(full)
		if statErr != nil || !lfi.Mode().IsRegular() {
			continue
		}
		raw, rErr := os.ReadFile(full)
		if rErr != nil || isLikelyBinary(raw) {
			continue
		}
		sanitized, _ := pruner.SanitizeContextText(string(raw))
		remaining := maxReviewTotalFileBytes - totalBytes
		capBytes := maxReviewPerFileBytes
		if remaining < capBytes {
			capBytes = remaining
		}
		content := truncateBriefUTF8(sanitized, capBytes)
		fmt.Fprintf(&buf, "### `%s`\n```text\n%s\n```\n\n", rel, strings.TrimRight(content, "\n"))
		totalBytes += len(content)
		included++
	}

	if included == 0 {
		return "_(no readable UTF-8 text files found in workspace)_\n"
	}
	return buf.String()
}

func shouldSkipReviewDir(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "."+brand.AppName {
		return true
	}
	switch low {
	case ".git", ".vagrant", ".venv", "venv", "node_modules", "vendor", "bin", "dist", "target", "__pycache__":
		return true
	default:
		return false
	}
}

func shouldSkipReviewPath(slashRel string) bool {
	if pruner.IsSensitiveCredentialPath(slashRel) {
		return true
	}
	parts := strings.Split(slashRel, "/")
	for _, p := range parts {
		if shouldSkipReviewDir(p) {
			return true
		}
	}
	base := strings.ToLower(parts[len(parts)-1])
	for _, ext := range []string{".gguf", ".db", ".db-wal", ".db-shm", ".tar.gz", ".zip", ".png", ".jpg", ".jpeg", ".webp", ".pdf", ".so", ".exe"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func isLikelyBinary(raw []byte) bool {
	sample := raw
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	return bytes.IndexByte(sample, 0) >= 0 || !utf8.Valid(sample)
}

func (r *Router) persistReviewBrief(explicitDir string, parentExecID string, content string) string {
	dir := strings.TrimSpace(explicitDir)
	if dir == "" {
		if cfgDir, err := brand.DefaultConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
			dir = filepath.Join(cfgDir, "reviews")
		}
	}
	if dir == "" || os.MkdirAll(dir, 0o700) != nil {
		dir = filepath.Join(os.TempDir(), brand.AppName+"-reviews")
		if os.MkdirAll(dir, 0o700) != nil {
			return ""
		}
	}

	ts := r.nowFunc().UTC().Format("20060102T150405Z")
	suffix := "turn"
	if trimmedID := strings.TrimSpace(parentExecID); len(trimmedID) >= 8 {
		suffix = trimmedID[:8]
	} else if trimmedID != "" {
		suffix = trimmedID
	}
	filePath := filepath.Join(dir, fmt.Sprintf("review-%s-%s.md", ts, suffix))
	if err := os.WriteFile(filePath, []byte(content), 0o600); err != nil {
		fallbackDir := filepath.Join(os.TempDir(), brand.AppName+"-reviews")
		if os.MkdirAll(fallbackDir, 0o700) == nil {
			fallbackPath := filepath.Join(fallbackDir, fmt.Sprintf("review-%s-%s.md", ts, suffix))
			if os.WriteFile(fallbackPath, []byte(content), 0o600) == nil {
				_ = os.WriteFile(filepath.Join(fallbackDir, "latest.md"), []byte(content), 0o600)
				return fallbackPath
			}
		}
		return ""
	}
	_ = os.WriteFile(filepath.Join(dir, "latest.md"), []byte(content), 0o600)
	return filePath
}

// FormatWorkerRevisionPrompt builds the targeted follow-up prompt fed back into
// the local Worker when the Reviewer returns `VERDICT: REVISE`.
func FormatWorkerRevisionPrompt(originalTask string, rev ReviewResult) string {
	var buf strings.Builder
	buf.WriteString("A senior peer reviewer audited your workspace implementation against the original user specification and returned `VERDICT: REVISE`.\n")
	buf.WriteString("Apply every valid fix below directly in the workspace using `read_file`, `edit_file`, or `write_file` (if any reviewer suggestion conflicts with an explicit version, IP, or constraint in the Original User Specification, the Original User Specification always wins), then invoke `run_verification` to ensure zero syntax, lint, or test errors before finishing.\n")
	buf.WriteString("AUTONOMOUS COMPLETION RULE: You are running in a single headless revision pass with no interactive operator replies. NEVER stop after completing one item to ask 'Would you like me to proceed?' or 'Which item next?' — complete EVERY valid item in the Reviewer Punch-List (including any missing tests, Dockerfiles, or config tasks) before stopping.\n\n")
	fmt.Fprintf(&buf, "### Reviewer Punch-List (%s/%s)\n", rev.ReviewerProvider, rev.ReviewerModel)
	buf.WriteString(strings.TrimSpace(rev.Feedback))
	buf.WriteString("\n\n### Original User Specification (For Reference)\n")
	buf.WriteString(strings.TrimSpace(originalTask))
	buf.WriteString("\n")
	return buf.String()
}

// FormatEscalatedTakeoverPrompt builds the takeover brief dispatched to a
// stronger tier when the Reviewer returns `VERDICT: ESCALATE` (or when the
// local Worker's revision pass fails verification).
func FormatEscalatedTakeoverPrompt(originalTask string, rev ReviewResult) string {
	var buf strings.Builder
	buf.WriteString("A prior local model attempt in this workspace was audited by peer review and flagged for stronger-model takeover (`VERDICT: ESCALATE`).\n")
	buf.WriteString("Inspect the existing files in the workspace, fix all architectural and domain defects identified below, and deliver a complete, verified implementation in a single autonomous pass without stopping partway to ask follow-up questions.\n\n")
	fmt.Fprintf(&buf, "### Peer Review Diagnosis (%s/%s)\n", rev.ReviewerProvider, rev.ReviewerModel)
	buf.WriteString(strings.TrimSpace(rev.Feedback))
	buf.WriteString("\n\n### Original User Specification\n")
	buf.WriteString(strings.TrimSpace(originalTask))
	buf.WriteString("\n")
	return buf.String()
}

func truncateBriefUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if nl := strings.LastIndexByte(s[:cut], '\n'); nl >= cut/2 {
		cut = nl
	}
	return s[:cut] + "\n... [truncated for review token budget] ..."
}

// Used to keep time import referenced cleanly if future review timeouts need defaults.
var _ = time.Second
