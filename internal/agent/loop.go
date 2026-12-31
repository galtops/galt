package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/diagrams"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

const (
	defaultMaxTurns = 24

	// DefaultCompactionBudgetTokens bounds multi-turn prompt accumulation before
	// older intermediate tool outputs are deterministically folded/compacted while
	// keeping KV-cache prefix bytes 0..N (messages[0] + sorted Tools) untouched.
	// Set to 16384 so single-GPU 24576-ctx Ollama/llama-server slots retain 8192
	// tokens of headroom for reasoning + tool generation without sliding-window
	// left-truncation (`n_keep=4`) evicting the `<tools>` prefix.
	DefaultCompactionBudgetTokens = 16384
)

// ErrMaxTurnsExceeded is returned when an agent tool loop reaches MaxTurns
// without emitting a final non-tool-call assistant answer.
var ErrMaxTurnsExceeded = errors.New("agent: maximum tool-loop turns reached")

// ErrModelRefusal is returned immediately when an upstream model terminates a
// turn due to a safety, content-filter, or policy refusal (automatic retries are
// hard-disabled to prevent anti-distillation / abuse-classifier blocks).
var ErrModelRefusal = errors.New("agent: model stopped due to safety or policy refusal (automatic retries disabled)")

// ExternalToolset decouples internal/agent from internal/mcp while allowing
// Cartridge MCP tools to merge seamlessly with built-in workspace primitives.
type ExternalToolset interface {
	ToolDefs() []providers.ToolDef
	HasTool(name string) bool
	CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error)
}

// MessageTokenCounter abstracts pre-turn token budgeting (implemented via
// internal/tokenizer.Counter.CountMessages in Router, with a deterministic
// 3.6-bytes/token + ChatML + 1280-ViT-tile fallback when nil).
type MessageTokenCounter interface {
	CountMessagesTokens(ctx context.Context, msgs []providers.Message, tools []providers.ToolDef) (int, error)
}

// MessageCounterFunc adapts a function to MessageTokenCounter.
type MessageCounterFunc func(ctx context.Context, msgs []providers.Message, tools []providers.ToolDef) (int, error)

// CountMessagesTokens invokes f(ctx, msgs, tools).
func (f MessageCounterFunc) CountMessagesTokens(ctx context.Context, msgs []providers.Message, tools []providers.ToolDef) (int, error) {
	if f == nil {
		return DefaultEstimateMessagesTokens(msgs, tools), nil
	}
	return f(ctx, msgs, tools)
}

// DefaultEstimateMessagesTokens computes a conservative fallback token estimate
// (3.6 UTF-8 bytes/token + 4 ChatML tokens/msg + 2 priming + 1280/image_url)
// when no external MessageTokenCounter is supplied.
func DefaultEstimateMessagesTokens(msgs []providers.Message, tools []providers.ToolDef) int {
	textBytes := 0
	images := 0
	for _, m := range msgs {
		if len(m.Parts) > 0 {
			for _, p := range m.Parts {
				if p.Type == "image_url" || p.ImageURL != nil {
					images++
					continue
				}
				textBytes += len(p.Text)
			}
		} else {
			textBytes += len(m.Content)
		}
		textBytes += len(m.Name) + len(m.ToolCallID)
		for _, tc := range m.ToolCalls {
			if raw, err := json.Marshal(tc); err == nil {
				textBytes += len(raw)
			}
		}
	}
	if len(tools) > 0 {
		if raw, err := json.Marshal(tools); err == nil {
			textBytes += len(raw)
		}
	}
	framing := 0
	if len(msgs) > 0 {
		framing = len(msgs)*4 + 2
	}
	textToks := 0
	if textBytes > 0 {
		textToks = int(math.Ceil(float64(textBytes) / 3.6))
	}
	return textToks + framing + images*1280
}

// ImageAttachment supplies an input image (data URI or base64) for local
// VisionDigester triage and Turn-2 eviction.
type ImageAttachment struct {
	Label        string
	ImageDataURI string
	Mode         string
	RedactPII    bool
}

// TurnTelemetry records KV-cache and tool execution metrics for one turn.
type TurnTelemetry struct {
	TurnIndex              int
	PreTurnEstimatedTokens int
	PromptTokens           int
	OutputTokens           int
	CachedTokens           int
	LatencyMS              int64
	ToolCalls              []string
	RawImageEvicted        bool
	Compacted              bool
}

// LoopRequest configures a multi-turn local specialist execution.
type LoopRequest struct {
	Completer              providers.TurnCompleter
	VisionDigester         providers.VisionDigester // Optional: required when Images is non-empty
	TokenCounter           MessageTokenCounter      // Optional: uses DefaultEstimateMessagesTokens when nil
	Model                  string
	SystemPrompt           string // Bytes 0..N static Cartridge system instructions
	PriorHistory           []providers.Message
	InitialUserMsg         string // Dynamic pruned context + recipe hints + task prompt
	Images                 []ImageAttachment
	WorkDir                string // Enables built-in contained workspace primitives when non-empty
	ReadOnlyTools          bool
	AllowedWriteFiles      []string       // Optional write allowlist for file-disjoint parallel subagents
	ShadowOverlay          *ShadowOverlay // Optional in-memory write overlay for `--mode shadow`
	DiagramRenderer        providers.DiagramRenderer
	ImageGenerator         providers.ImageGenerator
	EnableVisualTools      bool               // Exposes render_diagram (and generate_image when ImageGenerator != nil)
	SubagentRunner         SubagentRunnerFunc // Optional lead-agent `run_subagents` parallel dispatcher (nil inside child subagents)
	ExternalTools          ExternalToolset
	VerificationTool       VerificationToolFunc // Optional: exposes deterministic Cartridge `run_verification` mid-loop
	VerifyBeforeStop       bool                 // When true, auto-runs VerificationTool before accepting a terminal stop with unverified edits
	VerifyOnZeroEdits      bool                 // When true (e.g. escalation rescue turns), also auto-verifies before stop even when 0 files were modified yet
	MaxAutoVerifyRetries   int                  // Max automatic verify-before-stop correction turns (default 3 when <= 0)
	Shell                  ShellConfig          // Optional Two-Tier Hybrid command execution ("off" default, "sandbox", or "prompt")
	HumanEscalator         HumanEscalatorFunc   // Optional opt-in `ask_human` callback (nil by default -> tool omitted from schema)
	MaxHumanPrompts        int                  // Max `ask_human` calls per run when HumanEscalator != nil (default 2)
	OnToolCall             func(turn int, toolName string, targetPath string)
	MaxTurns               int
	MaxTokens              int
	CompactionBudgetTokens int // Defaults to DefaultCompactionBudgetTokens (16384) when <= 0
	AutoLease              bool
}

// LoopResult captures the final response, aggregated token usage, vision policy
// outcomes, and per-turn KV-cache telemetry across a completed loop.
type LoopResult struct {
	FinalText                  string
	ResolvedModel              string
	RequestedModel             string
	ServedModelVersion         string
	OriginClass                provenance.OriginClass
	BillingPrivacyTier         provenance.BillingPrivacyTier
	OpenRouterTrainingVerified bool
	TotalUsage                 providers.TokenUsage
	SubagentUsage              providers.TokenUsage
	TotalLatencyMS             int64
	Compactions                int
	Turns                      []TurnTelemetry
	VisionPolicies             []providers.VisionRoutingPolicy
	ModifiedFiles              []string
	HostShellCommandsRun       int
	SubagentsLaunched          int
	PatternsScrubbed           int
	SensitiveReadsBlocked      int
	LastCleanVerifyPassed      bool
	PausedHistory              []providers.Message
	PendingHumanQuestion       *HumanQuestion
}

// RunLoop executes a KV-cache-deterministic multi-turn tool loop over a
// stateless TurnCompleter backend.
func RunLoop(ctx context.Context, req LoopRequest) (LoopResult, error) {
	if req.Completer == nil {
		return LoopResult{}, errors.New("agent: TurnCompleter is required")
	}
	if strings.TrimSpace(req.InitialUserMsg) == "" {
		return LoopResult{}, errors.New("agent: initial user message is required")
	}
	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = defaultMaxTurns
	}
	compactionBudget := req.CompactionBudgetTokens
	if compactionBudget <= 0 {
		compactionBudget = DefaultCompactionBudgetTokens
	}

	var wsTools *WorkspaceTools
	if strings.TrimSpace(req.WorkDir) != "" {
		var err error
		wsTools, err = NewWorkspaceTools(req.WorkDir, req.ReadOnlyTools)
		if err != nil {
			return LoopResult{}, err
		}
		wsTools.SetShadowOverlay(req.ShadowOverlay)
		wsTools.SetAllowedWriteFiles(req.AllowedWriteFiles)
	}

	extTools := req.ExternalTools
	if req.EnableVisualTools && wsTools != nil && !req.ReadOnlyTools {
		vis := NewVisualToolset(VisualToolsetOptions{
			Workspace:       wsTools,
			DiagramRenderer: req.DiagramRenderer,
			ImageGenerator:  req.ImageGenerator,
		})
		extTools = MergeExternalToolsets(extTools, vis)
	}
	var subTools *SubagentToolset
	if req.SubagentRunner != nil && wsTools != nil {
		subTools = NewSubagentToolset(req.WorkDir, req.ReadOnlyTools, req.AllowedWriteFiles, req.SubagentRunner)
		extTools = MergeExternalToolsets(extTools, subTools)
	}
	if req.HumanEscalator != nil {
		humanTools := NewHumanToolset(req.HumanEscalator, req.MaxHumanPrompts)
		extTools = MergeExternalToolsets(extTools, humanTools)
	}

	shellCfg := req.Shell
	if strings.TrimSpace(shellCfg.WorkDir) == "" {
		shellCfg.WorkDir = req.WorkDir
	}
	if req.ReadOnlyTools || req.ShadowOverlay != nil {
		shellCfg.Mode = ShellModeOff
	}
	shellExec, err := newShellExecutor(shellCfg)
	if err != nil {
		return LoopResult{}, err
	}
	hasVerifyTool := req.VerificationTool != nil && strings.TrimSpace(req.WorkDir) != ""

	mergedTools, err := mergeAndCanonicalizeTools(wsTools, extTools, hasVerifyTool, shellExec)
	if err != nil {
		return LoopResult{}, err
	}

	// Build initial message history with pure static system prefix at messages[0]
	// followed by any prior multi-turn conversational history (preserving KV-cache prefix!).
	var messages []providers.Message
	if sys := strings.TrimSpace(req.SystemPrompt); sys != "" {
		messages = append(messages, providers.Message{
			Role:    "system",
			Content: sys,
		})
	}
	for _, pm := range req.PriorHistory {
		role := strings.TrimSpace(pm.Role)
		if (role == "user" || role == "assistant") && strings.TrimSpace(pm.Content) != "" {
			messages = append(messages, providers.Message{
				Role:    role,
				Content: stripResidualThinkBlocks(pm.Content),
			})
		}
	}

	userMsg, evictBlocks, visionPolicies, err := prepareInitialUserMessage(ctx, req.InitialUserMsg, req.Images, req.VisionDigester)
	if err != nil {
		return LoopResult{}, err
	}
	userMsgIdx := len(messages)
	messages = append(messages, userMsg)

	var res LoopResult
	res.VisionPolicies = visionPolicies
	modifiedSet := make(map[string]struct{})
	consecutiveReads := make(map[string]int)
	lastTurnHadToolError := false
	prematureQuestionRetries := 0
	evictedTurn1Images := false
	sawUncommittedBilledTurn := false
	sawORTrainingVerified := false
	sawNonVerifiedOR := false
	recordRespProvenance := func(resp providers.TurnResponse) {
		if strings.TrimSpace(resp.RequestedModel) != "" {
			res.RequestedModel = strings.TrimSpace(resp.RequestedModel)
		} else if res.RequestedModel == "" {
			res.RequestedModel = strings.TrimSpace(req.Model)
		}
		if strings.TrimSpace(resp.ServedModelVersion) != "" {
			res.ServedModelVersion = strings.TrimSpace(resp.ServedModelVersion)
		} else if strings.TrimSpace(resp.Model) != "" {
			res.ServedModelVersion = strings.TrimSpace(resp.Model)
		}
		if resp.OriginClass != "" {
			res.OriginClass = resp.OriginClass
		}
		if resp.BillingPrivacyTier != "" {
			res.BillingPrivacyTier = resp.BillingPrivacyTier
		}
		if resp.OriginClass == provenance.OriginOpenRouterOpenWeight {
			if resp.OpenRouterTrainingVerified {
				sawORTrainingVerified = true
			} else {
				sawNonVerifiedOR = true
			}
		} else if resp.OriginClass != "" && resp.OriginClass != provenance.OriginLocalOllama {
			sawNonVerifiedOR = true
		}
		res.OpenRouterTrainingVerified = sawORTrainingVerified && !sawNonVerifiedOR
	}
	lastActualTotalContext := 0
	autoVerifyRetries := 0
	maxAutoVerify := req.MaxAutoVerifyRetries
	if maxAutoVerify <= 0 {
		maxAutoVerify = 3
	}

	for turn := 1; turn <= maxTurns; turn++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}

		estTokens := countLoopTokens(ctx, req.TokenCounter, messages, mergedTools)
		// Closed-loop ground-truth calibration: if the previous turn's server-reported
		// prompt_tokens + completion_tokens already exceeded our byte-heuristic
		// estimate (common on symbol-dense YAML/JSON), honor the higher ground truth.
		if lastActualTotalContext > estTokens {
			estTokens = lastActualTotalContext
		}
		compactedThisTurn := false
		if turn > 1 && estTokens > compactionBudget {
			var didCompact bool
			messages, estTokens, didCompact = compactMessageHistory(ctx, req.TokenCounter, messages, mergedTools, compactionBudget, userMsgIdx+1)
			if didCompact {
				compactedThisTurn = true
				res.Compactions++
				lastActualTotalContext = 0
			}
		}

		turnStart := time.Now()
		resp, err := req.Completer.CompleteTurn(ctx, providers.TurnRequest{
			Model:     req.Model,
			Messages:  messages,
			Tools:     mergedTools,
			MaxTokens: req.MaxTokens,
			RawPrefix: true,
			AutoLease: req.AutoLease,
		})
		if err != nil {
			recordRespProvenance(resp)
			// Preserve any billed token/USD usage reported before or during the failing turn
			// (e.g. post-turn metered cap breach after Turn 1..K) so callers persist exact spend.
			if resp.Usage.PromptTokens > 0 || resp.Usage.OutputTokens > 0 || resp.Usage.EstCostUSD > 0 {
				res.TotalUsage.PromptTokens += resp.Usage.PromptTokens
				res.TotalUsage.OutputTokens += resp.Usage.OutputTokens
				res.TotalUsage.CachedTokens += resp.Usage.CachedTokens
				res.TotalUsage.ReasoningTokens += resp.Usage.ReasoningTokens
				res.TotalUsage.EstCostUSD += resp.Usage.EstCostUSD
				if resp.Usage.EstCostUSD > 0 && !resp.Usage.SpendCommitted {
					sawUncommittedBilledTurn = true
				}
				res.TotalUsage.SpendCommitted = res.TotalUsage.EstCostUSD > 0 && !sawUncommittedBilledTurn
				if resp.Usage.PromptTokens > 0 {
					lastActualTotalContext = resp.Usage.PromptTokens + resp.Usage.OutputTokens
				}
				res.TotalUsage.Estimated = res.TotalUsage.Estimated || resp.Usage.Estimated
				if strings.TrimSpace(resp.Model) != "" {
					res.ResolvedModel = resp.Model
				}
			}
			return res, fmt.Errorf("agent turn %d: %w", turn, err)
		}

		recordRespProvenance(resp)
		latency := resp.LatencyMS
		if latency <= 0 {
			latency = time.Since(turnStart).Milliseconds()
		}
		res.ResolvedModel = resp.Model
		res.TotalLatencyMS += latency
		res.TotalUsage.PromptTokens += resp.Usage.PromptTokens
		res.TotalUsage.OutputTokens += resp.Usage.OutputTokens
		res.TotalUsage.CachedTokens += resp.Usage.CachedTokens
		res.TotalUsage.ReasoningTokens += resp.Usage.ReasoningTokens
		res.TotalUsage.EstCostUSD += resp.Usage.EstCostUSD
		if resp.Usage.EstCostUSD > 0 && !resp.Usage.SpendCommitted {
			sawUncommittedBilledTurn = true
		}
		res.TotalUsage.SpendCommitted = res.TotalUsage.EstCostUSD > 0 && !sawUncommittedBilledTurn
		if resp.Usage.PromptTokens > 0 {
			lastActualTotalContext = resp.Usage.PromptTokens + resp.Usage.OutputTokens
		}

		tMetric := TurnTelemetry{
			TurnIndex:              turn,
			PreTurnEstimatedTokens: estTokens,
			PromptTokens:           resp.Usage.PromptTokens,
			OutputTokens:           resp.Usage.OutputTokens,
			CachedTokens:           resp.Usage.CachedTokens,
			LatencyMS:              latency,
			Compacted:              compactedThisTurn,
		}

		// Turn-2 Vision Eviction ("View Raw Once, Evict to Local Digest on Turn N+1"):
		// Immediately after Turn 1 finishes, replace any raw base64 image_url blocks
		// with their pre-computed local vision_digest context_block so Turns 2..K do
		// not re-bill ~1,500 ViT patch tokens on every tool iteration.
		if turn == 1 && len(evictBlocks) > 0 && !evictedTurn1Images {
			messages[userMsgIdx] = evictImagesToDigestMessage(req.InitialUserMsg, evictBlocks)
			evictedTurn1Images = true
			tMetric.RawImageEvicted = true
		}

		cleanAssistantText := stripResidualThinkBlocks(resp.Text)

		// Terminal turn: assistant answered with zero tool calls.
		if len(resp.ToolCalls) == 0 {
			if isSafetyOrPolicyRefusal(resp.FinishReason) {
				res.Turns = append(res.Turns, tMetric)
				res.FinalText = cleanAssistantText
				res.ModifiedFiles = sortedKeys(modifiedSet)
				if wsTools != nil {
					res.PatternsScrubbed = wsTools.PatternsScrubbed()
					res.SensitiveReadsBlocked = wsTools.SensitiveReadsBlocked()
				}
				if shellExec != nil {
					res.HostShellCommandsRun = shellExec.hostRuns
				}
				return res, fmt.Errorf("%w (finish_reason=%q)", ErrModelRefusal, resp.FinishReason)
			}
			if !req.ReadOnlyTools && req.ShadowOverlay == nil && prematureQuestionRetries < 2 && turn < maxTurns &&
				(lastTurnHadToolError || len(modifiedSet) == 0) && isPrematureProceedQuestion(cleanAssistantText) {
				prematureQuestionRetries++
				res.Turns = append(res.Turns, tMetric)
				messages = append(
					messages,
					providers.Message{Role: "assistant", Content: cleanAssistantText},
					providers.Message{
						Role:    "user",
						Content: "[autonomous loop gate] You are running in a headless autonomous pass with no interactive operator replies. Do not stop partway or after a tool error to ask whether to proceed — fix any errors and complete all requested tasks before finishing.",
					},
				)
				continue
			}
			if req.VerifyBeforeStop && hasVerifyTool && (len(modifiedSet) > 0 || req.VerifyOnZeroEdits) &&
				!res.LastCleanVerifyPassed && autoVerifyRetries < maxAutoVerify && turn < maxTurns {
				autoVerifyRetries++
				if req.OnToolCall != nil {
					req.OnToolCall(turn, "run_verification", "(auto-gate)")
				}
				tMetric.ToolCalls = append(tMetric.ToolCalls, "run_verification")
				passed, vSummary, vErr := req.VerificationTool(ctx)
				if vErr == nil && passed {
					res.LastCleanVerifyPassed = true
				} else {
					res.LastCleanVerifyPassed = false
					diag := strings.TrimSpace(vSummary)
					if vErr != nil {
						diag = vErr.Error()
					}
					if diag == "" {
						diag = "verification failed"
					}
					assistantMsg := cleanAssistantText
					if strings.TrimSpace(assistantMsg) == "" {
						assistantMsg = "(completed edits awaiting verification)"
					}
					res.Turns = append(res.Turns, tMetric)
					messages = append(
						messages,
						providers.Message{Role: "assistant", Content: assistantMsg},
						providers.Message{
							Role:    "user",
							Content: "[auto-verify gate] Deterministic verification failed on your workspace edits. Fix every error below using edit_file or write_file and call run_verification before finishing:\n\n" + diag,
						},
					)
					continue
				}
			}

			res.Turns = append(res.Turns, tMetric)
			res.FinalText = cleanAssistantText
			res.ModifiedFiles = sortedKeys(modifiedSet)
			if wsTools != nil {
				res.PatternsScrubbed = wsTools.PatternsScrubbed()
				res.SensitiveReadsBlocked = wsTools.SensitiveReadsBlocked()
			}
			if shellExec != nil {
				res.HostShellCommandsRun = shellExec.hostRuns
			}
			return res, nil
		}

		// Append assistant turn WITHOUT ReasoningContent and with any residual
		// inline <think>...</think> blocks stripped so subsequent turns retain
		// clean KV-cache history regardless of TurnCompleter implementation.
		messages = append(messages, providers.Message{
			Role:      "assistant",
			Content:   cleanAssistantText,
			ToolCalls: resp.ToolCalls,
		})

		turnHadErr := false
		for _, tc := range resp.ToolCalls {
			fnName := strings.TrimSpace(tc.Function.Name)
			tMetric.ToolCalls = append(tMetric.ToolCalls, fnName)

			toolOut, editedPaths, targetLabel, cleanVerifyPass, haltErr := dispatchToolCall(
				ctx, fnName, tc.Function.Arguments, wsTools, extTools, req.VerificationTool, hasVerifyTool, shellExec,
			)
			if haltErr != nil {
				if req.OnToolCall != nil {
					req.OnToolCall(turn, fnName, targetLabel)
				}
				res.Turns = append(res.Turns, tMetric)
				res.ModifiedFiles = sortedKeys(modifiedSet)
				if wsTools != nil {
					res.PatternsScrubbed = wsTools.PatternsScrubbed()
					res.SensitiveReadsBlocked = wsTools.SensitiveReadsBlocked()
				}
				if shellExec != nil {
					res.HostShellCommandsRun = shellExec.hostRuns
				}
				var chkErr *HumanCheckpointError
				if errors.As(haltErr, &chkErr) {
					qCopy := chkErr.Question
					res.PendingHumanQuestion = &qCopy
					res.PausedHistory = buildPausedHumanHistory(req.PriorHistory, req.InitialUserMsg, turn, res.ModifiedFiles, qCopy)
				}
				return res, haltErr
			}
			if strings.HasPrefix(strings.TrimSpace(toolOut), "ERROR") {
				turnHadErr = true
			}
			if len(editedPaths) > 0 {
				for _, ep := range editedPaths {
					modifiedSet[ep] = struct{}{}
				}
				res.LastCleanVerifyPassed = false
				clear(consecutiveReads)
			} else if fnName == "run_command" {
				res.LastCleanVerifyPassed = false
				clear(consecutiveReads)
			} else if fnName == "run_verification" {
				res.LastCleanVerifyPassed = cleanVerifyPass
				clear(consecutiveReads)
			} else if fnName == "run_subagents" || fnName == "render_diagram" {
				clear(consecutiveReads)
			} else if fnName == "read_file" && !strings.HasPrefix(strings.TrimSpace(toolOut), "ERROR") {
				readKey := targetLabel
				if readKey == "" {
					readKey = strings.TrimSpace(tc.Function.Arguments)
				}
				consecutiveReads[readKey]++
				if consecutiveReads[readKey] >= 3 {
					toolOut += "\n\n[system anti-thrash notice: you have already read this unmodified file 3+ times without making edits or running commands (earlier turns were compacted to fit context); stop re-reading in a loop and proceed to edit_file, write_file, or run_command now.]"
				}
			}
			if subTools != nil {
				subUsage, subCount := subTools.DrainUsage()
				if subCount > 0 {
					res.SubagentsLaunched += subCount
					// Subagent executions persist their own ExecutionRecord rows and commit
					// their own spend in SQLite; keep SubagentUsage separate so parent
					// ExecutionRecord spend reservation never double-counts EstCostUSD or
					// prematurely marks uncommitted parent turns as SpendCommitted.
					res.SubagentUsage.PromptTokens += subUsage.PromptTokens
					res.SubagentUsage.OutputTokens += subUsage.OutputTokens
					res.SubagentUsage.CachedTokens += subUsage.CachedTokens
					res.SubagentUsage.ReasoningTokens += subUsage.ReasoningTokens
					res.SubagentUsage.EstCostUSD += subUsage.EstCostUSD
					if subUsage.Estimated {
						res.SubagentUsage.Estimated = true
					}
				}
			}
			if req.OnToolCall != nil {
				req.OnToolCall(turn, fnName, targetLabel)
			}
			messages = append(messages, providers.Message{
				Role:       "tool",
				Name:       fnName,
				ToolCallID: tc.ID,
				Content:    toolOut,
			})
		}

		if maxTurns >= 4 && turn == maxTurns-1 && len(messages) > 0 && messages[len(messages)-1].Role == "tool" {
			messages[len(messages)-1].Content += fmt.Sprintf(
				"\n\n[system notice: next turn is your final turn (%d/%d); if verification has passed, stop calling tools and emit your final summary response.]",
				maxTurns, maxTurns,
			)
		}

		lastTurnHadToolError = turnHadErr
		res.Turns = append(res.Turns, tMetric)
	}

	res.ModifiedFiles = sortedKeys(modifiedSet)
	if wsTools != nil {
		res.PatternsScrubbed = wsTools.PatternsScrubbed()
		res.SensitiveReadsBlocked = wsTools.SensitiveReadsBlocked()
	}
	if shellExec != nil {
		res.HostShellCommandsRun = shellExec.hostRuns
	}
	if !res.LastCleanVerifyPassed && len(res.ModifiedFiles) > 0 && req.VerifyBeforeStop && req.VerificationTool != nil {
		if passed, _, vErr := req.VerificationTool(ctx); vErr == nil && passed {
			res.LastCleanVerifyPassed = true
		}
	}
	if res.LastCleanVerifyPassed && len(res.ModifiedFiles) > 0 {
		if strings.TrimSpace(res.FinalText) == "" {
			res.FinalText = "Completed and verified workspace edits across: " + strings.Join(res.ModifiedFiles, ", ")
		}
		return res, nil
	}
	return res, fmt.Errorf("%w (%d turns)", ErrMaxTurnsExceeded, maxTurns)
}

func isPrematureProceedQuestion(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	for _, phrase := range []string{
		"would you like me to proceed",
		"would you like to proceed",
		"shall i proceed",
		"should i proceed",
		"which would you like to tackle next",
		"let me know if you'd like me to proceed",
		"let me know if you would like me to proceed",
	} {
		if strings.Contains(lower, phrase) {
			return true
		}
	}
	return false
}

func buildPausedHumanHistory(
	prior []providers.Message,
	initialUserMsg string,
	turn int,
	modifiedFiles []string,
	q HumanQuestion,
) []providers.Message {
	out := make([]providers.Message, 0, len(prior)+2)
	for _, pm := range prior {
		role := strings.TrimSpace(pm.Role)
		if (role == "user" || role == "assistant") && strings.TrimSpace(pm.Content) != "" {
			out = append(out, providers.Message{Role: role, Content: pm.Content})
		}
	}
	out = append(out, providers.Message{
		Role:    "user",
		Content: initialUserMsg,
	})
	var summary strings.Builder
	fmt.Fprintf(&summary, "Paused on turn %d awaiting operator decision (%s): %s", turn, q.Reason, q.Question)
	if len(modifiedFiles) > 0 {
		fmt.Fprintf(&summary, "\nFiles modified so far: %s", strings.Join(modifiedFiles, ", "))
	}
	if strings.TrimSpace(q.ContextSummary) != "" {
		fmt.Fprintf(&summary, "\nContext: %s", strings.TrimSpace(q.ContextSummary))
	}
	out = append(out, providers.Message{
		Role:    "assistant",
		Content: summary.String(),
	})
	return out
}

func dispatchToolCall(
	ctx context.Context,
	name string,
	rawArgs string,
	ws *WorkspaceTools,
	ext ExternalToolset,
	verifyFn VerificationToolFunc,
	hasVerifyTool bool,
	shellExec *shellExecutor,
) (output string, modifiedFiles []string, traceLabel string, verifyPassed bool, haltErr error) {
	if name == "run_verification" && hasVerifyTool && verifyFn != nil {
		passed, summary, err := verifyFn(ctx)
		if err != nil {
			return fmt.Sprintf("ERROR (run_verification): %v", err), nil, "", false, nil
		}
		if passed {
			return "VERIFICATION PASSED\n" + summary, nil, "passed", true, nil
		}
		return "VERIFICATION FAILED\n" + summary, nil, "failed", false, nil
	}

	if name == "run_command" && shellExec != nil {
		out, summary, err := shellExec.Execute(ctx, rawArgs)
		if err != nil {
			return fmt.Sprintf("ERROR (run_command): %v", err), nil, summary, false, nil
		}
		return out, nil, summary, false, nil
	}

	if ws != nil && ws.HasTool(name) {
		traceDetail := ws.DescribeCall(name, rawArgs)
		out, err := ws.Call(ctx, name, rawArgs)
		if err != nil {
			// Return tool errors as structured text to the model rather than aborting
			// the loop so the specialist can inspect and self-correct its arguments.
			return fmt.Sprintf("ERROR (%s): %v", name, err), nil, fmt.Sprintf("%s [FAILED: %v]", traceDetail, err), false, nil
		}
		if name == "edit_file" || name == "write_file" {
			var parsed struct {
				Path string `json:"path"`
			}
			if json.Unmarshal([]byte(rawArgs), &parsed) == nil && strings.TrimSpace(parsed.Path) != "" {
				modifiedFiles = []string{filepath.ToSlash(strings.TrimSpace(parsed.Path))}
			}
		}
		return out, modifiedFiles, traceDetail, false, nil
	}

	if ext != nil && ext.HasTool(name) {
		var traceDetail string
		if fm, ok := ext.(FileModifyingToolset); ok {
			traceDetail = fm.DescribeCall(name, rawArgs)
		}
		out, err := ext.CallTool(ctx, name, rawArgs)
		if err != nil {
			if IsHumanLoopInterrupt(err) {
				return "", nil, traceDetail, false, err
			}
			return fmt.Sprintf("ERROR (%s): %v", name, err), nil, traceDetail, false, nil
		}
		if fm, ok := ext.(FileModifyingToolset); ok {
			modifiedFiles = fm.DrainModifiedFiles()
		}
		return out, modifiedFiles, traceDetail, false, nil
	}

	return fmt.Sprintf("ERROR: unknown or disallowed tool %q", name), nil, "", false, nil
}

func prepareInitialUserMessage(
	ctx context.Context,
	baseText string,
	images []ImageAttachment,
	digester providers.VisionDigester,
) (msg providers.Message, evictDigests []string, policies []providers.VisionRoutingPolicy, err error) {
	if len(images) == 0 {
		return providers.Message{Role: "user", Content: baseText}, nil, nil, nil
	}
	if digester == nil {
		return providers.Message{}, nil, nil, errors.New("agent: VisionDigester is required when ImageAttachments are supplied")
	}

	var inlineDigests []string
	var rawTurn1Images []string

	for i, img := range images {
		digestResp, dErr := digester.DigestImage(ctx, providers.VisionDigestRequest{
			ImageDataURI: img.ImageDataURI,
			Mode:         img.Mode,
			Question:     baseText,
			RedactPII:    img.RedactPII,
		})
		if dErr != nil {
			return providers.Message{}, nil, nil, fmt.Errorf("triage image %d (%q): %w", i+1, img.Label, dErr)
		}
		pol := providers.EnforceVisionRoutingPolicy(digestResp, img.RedactPII)
		policies = append(policies, pol)

		block := fmt.Sprintf("[Image %d (%s) — %s]\n%s", i+1, firstLabel(img.Label, digestResp.Category), pol.Policy, strings.TrimSpace(digestResp.ContextBlock))
		if pol.PassRawImage {
			rawTurn1Images = append(rawTurn1Images, img.ImageDataURI)
			evictDigests = append(evictDigests, block)
		} else {
			inlineDigests = append(inlineDigests, block)
		}
	}

	composedText := baseText
	if len(inlineDigests) > 0 {
		composedText = strings.Join(inlineDigests, "\n\n") + "\n\n" + baseText
	}

	// If every image was contained/distilled locally (PII or terminal/logs),
	// send a pure text message from Turn 1 with zero raw pixel tokens!
	if len(rawTurn1Images) == 0 {
		return providers.Message{Role: "user", Content: composedText}, nil, policies, nil
	}

	parts := make([]providers.ContentPart, 0, 1+len(rawTurn1Images))
	parts = append(parts, providers.ContentPart{Type: "text", Text: composedText})
	for _, uri := range rawTurn1Images {
		parts = append(parts, providers.ContentPart{
			Type:     "image_url",
			ImageURL: &providers.ImageURLPart{URL: uri},
		})
	}
	// If some images were inline-distilled and others were raw on Turn 1, include
	// both in evictDigests so Turn 2+ retains the complete text context.
	allPostTurn1Digests := append([]string(nil), inlineDigests...)
	allPostTurn1Digests = append(allPostTurn1Digests, evictDigests...)
	return providers.Message{Role: "user", Parts: parts}, allPostTurn1Digests, policies, nil
}

func evictImagesToDigestMessage(baseText string, digestBlocks []string) providers.Message {
	combined := strings.Join(digestBlocks, "\n\n") + "\n\n" + baseText
	return providers.Message{
		Role:    "user",
		Content: combined,
	}
}

// CanonicalToolsOptions configures optional built-in verification, visual,
// subagent, and shell tool schemas when pre-computing KV-cache warmup prefixes.
type CanonicalToolsOptions struct {
	WorkDir           string
	ReadOnly          bool
	ExternalTools     ExternalToolset
	IncludeVerify     bool
	EnableVisualTools bool
	HasImageGenerator bool
	EnableSubagents   bool
	ShellMode         string
}

// CanonicalTools constructs and deterministically sorts the merged JSON tool
// schemas for workDir's contained workspace primitives and optional ExternalToolset
// so pre-flight KV-cache warmup requests send byte-identical tool prefixes to RunLoop.
func CanonicalTools(workDir string, readOnly bool, ext ExternalToolset) ([]providers.ToolDef, error) {
	return CanonicalToolsWithOptions(CanonicalToolsOptions{
		WorkDir:       workDir,
		ReadOnly:      readOnly,
		ExternalTools: ext,
	})
}

// CanonicalToolsWithOptions behaves like CanonicalTools while also including
// `run_verification`, `render_diagram`/`generate_image`, `run_subagents`, and/or
// `run_command` when enabled for the session.
func CanonicalToolsWithOptions(opts CanonicalToolsOptions) ([]providers.ToolDef, error) {
	var wsTools *WorkspaceTools
	if strings.TrimSpace(opts.WorkDir) != "" {
		var err error
		wsTools, err = NewWorkspaceTools(opts.WorkDir, opts.ReadOnly)
		if err != nil {
			return nil, err
		}
	}
	ext := opts.ExternalTools
	if opts.EnableVisualTools && wsTools != nil && !opts.ReadOnly {
		var dummyImg providers.ImageGenerator
		if opts.HasImageGenerator {
			dummyImg = noopImageGenerator{}
		}
		vis := NewVisualToolset(VisualToolsetOptions{
			Workspace:      wsTools,
			ImageGenerator: dummyImg,
		})
		ext = MergeExternalToolsets(ext, vis)
	}
	if opts.EnableSubagents && wsTools != nil {
		sub := NewSubagentToolset(opts.WorkDir, opts.ReadOnly, nil, func(context.Context, SubagentTask) SubagentOutcome {
			return SubagentOutcome{}
		})
		ext = MergeExternalToolsets(ext, sub)
	}
	var shellExec *shellExecutor
	if !opts.ReadOnly {
		mode, err := NormalizeShellMode(opts.ShellMode)
		if err != nil {
			return nil, err
		}
		if mode != ShellModeOff && strings.TrimSpace(opts.WorkDir) != "" {
			shellExec = &shellExecutor{mode: mode}
		}
	}
	hasVerify := opts.IncludeVerify && strings.TrimSpace(opts.WorkDir) != ""
	return mergeAndCanonicalizeTools(wsTools, ext, hasVerify, shellExec)
}

type noopImageGenerator struct{}

func (noopImageGenerator) GenerateImage(context.Context, providers.ImageGenerateRequest) (providers.ImageGenerateResponse, error) {
	return providers.ImageGenerateResponse{}, nil
}

func mergeAndCanonicalizeTools(ws *WorkspaceTools, ext ExternalToolset, hasVerifyTool bool, shellExec *shellExecutor) ([]providers.ToolDef, error) {
	byName := make(map[string]providers.ToolDef)
	if ext != nil {
		for _, td := range ext.ToolDefs() {
			name := strings.TrimSpace(td.Function.Name)
			if name != "" {
				byName[name] = td
			}
		}
	}
	// Built-in workspace & verification primitives take precedence on name collisions
	// so an external MCP server can never shadow contained guards.
	if ws != nil {
		for _, td := range ws.ToolDefs() {
			byName[td.Function.Name] = td
		}
	}
	if hasVerifyTool {
		vd := runVerificationToolDef()
		byName[vd.Function.Name] = vd
	}
	if shellExec != nil {
		sd := runCommandToolDef(shellExec.mode)
		byName[sd.Function.Name] = sd
	}
	if len(byName) == 0 {
		return nil, nil
	}

	out := make([]providers.ToolDef, 0, len(byName))
	for _, td := range byName {
		canonParams, err := canonicalizeSchemaBytes(td.Function.Parameters)
		if err != nil {
			return nil, fmt.Errorf("canonicalize tool %q schema: %w", td.Function.Name, err)
		}
		out = append(out, providers.ToolDef{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        strings.TrimSpace(td.Function.Name),
				Description: strings.TrimSpace(td.Function.Description),
				Parameters:  canonParams,
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Function.Name < out[j].Function.Name })
	return out, nil
}

func canonicalizeSchemaBytes(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return json.RawMessage(`{"properties":{},"type":"object"}`), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, val); err != nil {
		return nil, err
	}
	return json.RawMessage(buf.Bytes()), nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
		return nil
	}
}

func firstLabel(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func countLoopTokens(ctx context.Context, counter MessageTokenCounter, msgs []providers.Message, tools []providers.ToolDef) int {
	if counter != nil {
		if n, err := counter.CountMessagesTokens(ctx, msgs, tools); err == nil && n > 0 {
			return n
		}
	}
	return DefaultEstimateMessagesTokens(msgs, tools)
}

// compactMessageHistory bounds multi-turn tool accumulation below budget while
// strictly preserving:
//   - messages[0..preserveUntil) (static system prompt + initial task user message)
//   - the most recent assistant tool_calls + tool response group
//   - valid assistant(tool_calls) <-> tool(tool_call_id) protocol pairing
func compactMessageHistory(
	ctx context.Context,
	counter MessageTokenCounter,
	msgs []providers.Message,
	tools []providers.ToolDef,
	budget int,
	preserveUntil int,
) ([]providers.Message, int, bool) {
	if len(msgs) <= preserveUntil {
		return msgs, countLoopTokens(ctx, counter, msgs, tools), false
	}

	// Locate the start index of the most recent assistant turn so we never prune
	// the tool results the model just requested on the immediately preceding turn.
	lastAssistantIdx := -1
	for i := len(msgs) - 1; i >= preserveUntil; i-- {
		if msgs[i].Role == "assistant" {
			lastAssistantIdx = i
			break
		}
	}
	if lastAssistantIdx <= preserveUntil {
		return msgs, countLoopTokens(ctx, counter, msgs, tools), false
	}

	out := append([]providers.Message(nil), msgs...)
	compacted := false

	// Pass 1a: Fold verbose older tool outputs prior to lastAssistantIdx into short
	// UTF-8-safe summaries while keeping every tool_call_id paired cleanly.
	for i := preserveUntil; i < lastAssistantIdx; i++ {
		if out[i].Role == "tool" && len(out[i].Content) > 200 && !strings.HasPrefix(out[i].Content, "[compacted tool output") {
			origBytes := len(out[i].Content)
			preview := truncateUTF8CleanLoop(strings.ReplaceAll(strings.TrimSpace(out[i].Content), "\n", " "), 120)
			out[i].Content = fmt.Sprintf("[compacted tool output (%s, %d bytes): %s]", out[i].Name, origBytes, preview)
			compacted = true
			if cur := countLoopTokens(ctx, counter, out, tools); cur <= budget {
				return out, cur, true
			}
		}
	}

	// Pass 1b: Shrink large `write_file` / `edit_file` JSON argument bodies in
	// older assistant tool calls (~20x token reduction while preserving the exact
	// record of which file paths were already written so the model never suffers
	// "compaction amnesia").
	for i := preserveUntil; i < lastAssistantIdx; i++ {
		if out[i].Role != "assistant" || len(out[i].ToolCalls) == 0 {
			continue
		}
		clonedCalls := make([]providers.ToolCall, len(out[i].ToolCalls))
		copy(clonedCalls, out[i].ToolCalls)
		mutatedTurn := false
		for cIdx := range clonedCalls {
			tc := &clonedCalls[cIdx]
			if len(tc.Function.Arguments) <= 240 {
				continue
			}
			if shrunk, ok := compactWriteOrEditArgs(tc.Function.Name, tc.Function.Arguments); ok {
				tc.Function.Arguments = shrunk
				mutatedTurn = true
			}
		}
		if mutatedTurn {
			msgCopy := out[i]
			msgCopy.ToolCalls = clonedCalls
			out[i] = msgCopy
			compacted = true
			if cur := countLoopTokens(ctx, counter, out, tools); cur <= budget {
				return out, cur, true
			}
		}
	}

	// Pass 2: If still above budget, drop oldest (assistant + matching tool
	// responses) turn groups while preserving a compact Workspace Ledger pair at
	// `preserveUntil` so the model always knows which files already exist on disk.
	var droppedWrittenFiles []string
	seenDroppedFile := make(map[string]bool)
	addDroppedFile := func(p string) {
		norm := normalizeRelSlash(p)
		if norm != "" && norm != "." && !seenDroppedFile[norm] {
			seenDroppedFile[norm] = true
			droppedWrittenFiles = append(droppedWrittenFiles, norm)
		}
	}
	recordDroppedGroup := func(group []providers.Message) {
		toolOutputs := make(map[string]string)
		for _, m := range group {
			if m.Role == "tool" && m.ToolCallID != "" {
				toolOutputs[m.ToolCallID] = m.Content
			}
		}
		for _, m := range group {
			if m.Role == "assistant" && strings.Contains(m.Content, "[Compacted workspace ledger — files already created/updated on disk: ") {
				for _, prev := range extractLedgerFiles(m.Content) {
					addDroppedFile(prev)
				}
			}
			for _, tc := range m.ToolCalls {
				for _, p := range extractWrittenFilesFromToolCall(tc, toolOutputs[tc.ID]) {
					addDroppedFile(p)
				}
			}
		}
	}

	for lastAssistantIdx > preserveUntil {
		if cur := countLoopTokens(ctx, counter, out, tools); cur <= budget {
			break
		}
		groupStart := preserveUntil
		if groupStart+1 < lastAssistantIdx &&
			out[groupStart].Role == "assistant" &&
			len(out[groupStart].ToolCalls) == 0 &&
			strings.Contains(out[groupStart].Content, "[Compacted workspace ledger") &&
			out[groupStart+1].Role == "user" {
			// Advance past the existing synthetic ledger pair so we also consume
			// the next oldest real turn group.
			groupStart += 2
		}
		if groupStart >= lastAssistantIdx {
			// Only the synthetic ledger pair remains before lastAssistantIdx.
			break
		}
		endGroup := groupStart + 1
		if len(out[groupStart].ToolCalls) == 0 {
			for endGroup < lastAssistantIdx && out[endGroup].Role == "user" {
				endGroup++
			}
		} else {
			for endGroup < lastAssistantIdx && out[endGroup].Role == "tool" {
				endGroup++
			}
		}
		droppedCount := endGroup - preserveUntil
		if droppedCount <= 0 {
			break
		}
		recordDroppedGroup(out[preserveUntil:endGroup])
		next := make([]providers.Message, 0, len(out)-droppedCount+2)
		next = append(next, out[:preserveUntil]...)
		if len(droppedWrittenFiles) > 0 {
			ledgerList := strings.Join(droppedWrittenFiles, ", ")
			next = append(next,
				providers.Message{
					Role:    "assistant",
					Content: "[Compacted workspace ledger — files already created/updated on disk: " + ledgerList + ". Do NOT rewrite completed files unless fixing an error.]",
				},
				providers.Message{
					Role:    "user",
					Content: "[Earlier tool turns compacted to fit context budget]",
				},
			)
		}
		next = append(next, out[endGroup:]...)
		delta := len(out) - len(next)
		out = next
		lastAssistantIdx -= delta
		compacted = true
	}

	return out, countLoopTokens(ctx, counter, out, tools), compacted
}

// stripResidualThinkBlocks strips any inline <think>...</think> blocks from s
// so scratchpad reasoning never leaks into multi-turn assistant history even
// when a custom TurnCompleter does not pre-split ReasoningContent.
func isSafetyOrPolicyRefusal(finishReason string) bool {
	switch strings.ToLower(strings.TrimSpace(finishReason)) {
	case "refusal", "safety", "prohibited_content", "recitation", "blocklist", "spii", "content_filter", "image_safety":
		return true
	default:
		return false
	}
}

func stripResidualThinkBlocks(s string) string {
	cur := s
	for {
		start := strings.Index(cur, "<think>")
		if start < 0 {
			return strings.TrimSpace(cur)
		}
		end := strings.Index(cur[start:], "</think>")
		if end < 0 {
			return strings.TrimSpace(cur[:start])
		}
		cur = cur[:start] + cur[start+end+len("</think>"):]
	}
}

func truncateUTF8CleanLoop(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func extractToolPathArg(rawArgs string) string {
	var parsed struct {
		Path string `json:"path"`
	}
	if json.Unmarshal([]byte(rawArgs), &parsed) == nil {
		return filepath.ToSlash(strings.TrimSpace(parsed.Path))
	}
	return ""
}

func extractWrittenFilesFromToolCall(tc providers.ToolCall, toolOutput string) []string {
	trimmedOut := strings.TrimSpace(toolOutput)
	if strings.HasPrefix(trimmedOut, "ERROR ") || strings.HasPrefix(trimmedOut, "DIAGRAM SYNTAX ERROR") ||
		strings.Contains(trimmedOut, "): ERROR ") || strings.Contains(trimmedOut, "): DIAGRAM SYNTAX ERROR") {
		return nil
	}

	fn := strings.TrimSpace(tc.Function.Name)
	rawArgs := tc.Function.Arguments

	switch fn {
	case "write_file", "edit_file":
		if p := extractToolPathArg(rawArgs); p != "" {
			return []string{p}
		}
		return nil

	case "generate_image":
		var a struct {
			OutputPath string `json:"output_path"`
		}
		if json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a) == nil && strings.TrimSpace(a.OutputPath) != "" {
			return []string{normalizeRelSlash(a.OutputPath)}
		}
		return nil

	case "render_diagram":
		if !strings.HasPrefix(trimmedOut, "[compacted tool output") {
			if arrowIdx := strings.Index(trimmedOut, " -> "); arrowIdx >= 0 {
				var files []string
				for _, part := range strings.Split(trimmedOut[arrowIdx+4:], ",") {
					if norm := normalizeRelSlash(part); norm != "" {
						files = append(files, norm)
					}
				}
				if len(files) > 0 {
					return files
				}
			}
		}
		var a struct {
			OutputPath   string    `json:"output_path"`
			OutputFormat string    `json:"output_format"`
			Engine       string    `json:"engine"`
			Source       string    `json:"source"`
			SaveSource   *flexBool `json:"save_source"`
		}
		if json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a) != nil || strings.TrimSpace(a.OutputPath) == "" {
			return nil
		}
		outPath := strings.TrimSpace(a.OutputPath)
		ext := strings.ToLower(filepath.Ext(outPath))
		outFmt := strings.ToLower(strings.TrimSpace(a.OutputFormat))
		if outFmt == "" {
			if ext == ".png" {
				outFmt = diagrams.FormatPNG
			} else {
				outFmt = diagrams.FormatSVG
			}
		}
		baseNoExt := strings.TrimSuffix(outPath, filepath.Ext(outPath))
		var files []string
		if outFmt == diagrams.FormatSVG || outFmt == diagrams.FormatBoth {
			svgRel := outPath
			if ext != ".svg" {
				svgRel = baseNoExt + ".svg"
			}
			files = append(files, normalizeRelSlash(svgRel))
		}
		if outFmt == diagrams.FormatPNG || outFmt == diagrams.FormatBoth {
			pngRel := outPath
			if ext != ".png" {
				pngRel = baseNoExt + ".png"
			}
			files = append(files, normalizeRelSlash(pngRel))
		}
		saveSrc := true
		if a.SaveSource != nil {
			saveSrc = bool(*a.SaveSource)
		}
		eng := diagrams.DetectEngine(a.Engine, a.Source)
		if saveSrc && eng != diagrams.EngineSVG {
			srcRel := baseNoExt + diagrams.SourceExtension(eng)
			if normalizeRelSlash(srcRel) != normalizeRelSlash(outPath) {
				files = append(files, normalizeRelSlash(srcRel))
			}
		}
		return files

	case "run_subagents":
		var files []string
		if !strings.HasPrefix(trimmedOut, "[compacted tool output") {
			for _, line := range strings.Split(trimmedOut, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "Modified Files:") {
					for _, part := range strings.Split(strings.TrimPrefix(line, "Modified Files:"), ",") {
						if norm := normalizeRelSlash(part); norm != "" {
							files = append(files, norm)
						}
					}
				}
			}
			if len(files) > 0 {
				return files
			}
		}
		var a struct {
			Tasks []SubagentTask `json:"tasks"`
		}
		if json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a) == nil {
			for _, t := range a.Tasks {
				if strings.EqualFold(strings.TrimSpace(t.Mode), SubagentModeExecute) {
					for _, tf := range t.TargetFiles {
						if norm := normalizeRelSlash(tf); norm != "" {
							files = append(files, norm)
						}
					}
				}
			}
		}
		return files

	default:
		return nil
	}
}

func compactWriteOrEditArgs(fnName string, rawArgs string) (string, bool) {
	switch strings.TrimSpace(fnName) {
	case "write_file":
		var a struct {
			Path          string `json:"path"`
			Content       string `json:"content"`
			CompactedNote int    `json:"_compacted_bytes_on_disk"`
		}
		if json.Unmarshal([]byte(rawArgs), &a) != nil || strings.TrimSpace(a.Path) == "" || a.CompactedNote > 0 || strings.HasPrefix(a.Content, "[compacted ") {
			return "", false
		}
		stub, err := json.Marshal(map[string]any{
			"path":                     a.Path,
			"_compacted_bytes_on_disk": len(a.Content),
		})
		if err != nil || len(stub) >= len(rawArgs) {
			return "", false
		}
		return string(stub), true

	case "edit_file":
		var a struct {
			Path          string `json:"path"`
			OldText       string `json:"old_text"`
			NewText       string `json:"new_text"`
			CompactedNote int    `json:"_compacted_bytes_on_disk"`
		}
		if json.Unmarshal([]byte(rawArgs), &a) != nil || strings.TrimSpace(a.Path) == "" || a.CompactedNote > 0 || strings.HasPrefix(a.NewText, "[compacted ") {
			return "", false
		}
		stub, err := json.Marshal(map[string]any{
			"path":                     a.Path,
			"_compacted_bytes_on_disk": len(a.NewText),
		})
		if err != nil || len(stub) >= len(rawArgs) {
			return "", false
		}
		return string(stub), true
	default:
		return "", false
	}
}

func extractLedgerFiles(content string) []string {
	const prefix = "[Compacted workspace ledger — files already created/updated on disk: "
	idx := strings.Index(content, prefix)
	if idx < 0 {
		return nil
	}
	rest := content[idx+len(prefix):]
	if dot := strings.Index(rest, ". Do NOT rewrite"); dot >= 0 {
		rest = rest[:dot]
	}
	var out []string
	for _, p := range strings.Split(rest, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
