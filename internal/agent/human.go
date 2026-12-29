package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/galtops/galt/internal/providers"
)

// HumanDecisionAction classifies how an operator (or headless policy) responded
// to a Human-in-the-Loop (Tier 4) escalation prompt.
type HumanDecisionAction string

const (
	HumanActionReply      HumanDecisionAction = "reply"
	HumanActionEscalate   HumanDecisionAction = "escalate_frontier"
	HumanActionCheckpoint HumanDecisionAction = "checkpoint"
	HumanActionAbort      HumanDecisionAction = "abort"
)

var (
	// ErrHumanEscalateToFrontier interrupts the local agent loop when the human
	// operator chooses to hand off the task to a stronger cloud/frontier tier.
	ErrHumanEscalateToFrontier = errors.New("human escalation: operator requested frontier tier handoff")

	// ErrHumanAborted interrupts the agent loop when the human operator (or
	// headless fail_closed policy) aborts execution.
	ErrHumanAborted = errors.New("human escalation: aborted by operator or fail_closed policy")
)

// HumanQuestion captures a structured decision request emitted by `ask_human`
// or synthesized by a router escalation gate.
type HumanQuestion struct {
	Reason         string   `json:"reason"` // clarification | architectural_fork | high_risk_action | blocked | before_frontier_escalation | tier_exhaustion | review_human
	Question       string   `json:"question"`
	Options        []string `json:"options,omitempty"`
	Recommended    string   `json:"recommended,omitempty"`
	ContextSummary string   `json:"context_summary,omitempty"`
}

// HumanResponse represents the operator's answer or escalation directive.
type HumanResponse struct {
	Action HumanDecisionAction `json:"action"`
	Reply  string              `json:"reply,omitempty"`
}

// HumanEscalatorFunc handles an inline TTY prompt or headless policy resolution.
type HumanEscalatorFunc func(ctx context.Context, q HumanQuestion) (HumanResponse, error)

// HumanCheckpointError interrupts RunLoop cleanly so Router/CLI can persist a
// resumable JSON checkpoint under ~/.config/galt/escalations/<id>.json.
type HumanCheckpointError struct {
	Question HumanQuestion
}

func (e *HumanCheckpointError) Error() string {
	if e == nil {
		return "human escalation: checkpoint requested"
	}
	return fmt.Sprintf("human escalation checkpoint requested (%s): %s", e.Question.Reason, e.Question.Question)
}

// IsHumanLoopInterrupt reports whether err is an intentional Human-in-the-Loop
// interrupt (checkpoint pause, frontier handoff, or abort) that must exit RunLoop
// rather than being fed back to the model as a recoverable tool error string.
func IsHumanLoopInterrupt(err error) bool {
	if err == nil {
		return false
	}
	var chk *HumanCheckpointError
	return errors.As(err, &chk) || errors.Is(err, ErrHumanEscalateToFrontier) || errors.Is(err, ErrHumanAborted)
}

// ParseHumanDecisionInput parses a single line of interactive operator input at
// a `[human escalation]` prompt against q.Options and q.Recommended:
//   - empty / "r" / "rec": selects q.Recommended when non-empty (or first option, or aborts if none)
//   - "1".."N": selects q.Options[idx-1]
//   - "c" / "checkpoint" / "pause": pauses and writes a resumable checkpoint
//   - "e" / "escalate": hands off to the next stronger LLM tier (when allowFrontierEscalate is true)
//   - "a" / "abort" / "q" / "quit": aborts cleanly
//   - any other text: treated directly as User-Authored free-text operator guidance!
func ParseHumanDecisionInput(raw string, q HumanQuestion, allowFrontierEscalate bool) HumanResponse {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)

	switch lower {
	case "c", "checkpoint", "pause", "later":
		return HumanResponse{Action: HumanActionCheckpoint}
	case "a", "abort", "q", "quit", "cancel":
		return HumanResponse{Action: HumanActionAbort}
	case "e", "escalate", "frontier":
		if allowFrontierEscalate {
			return HumanResponse{Action: HumanActionEscalate}
		}
	case "", "r", "rec", "recommended":
		if rec := strings.TrimSpace(q.Recommended); rec != "" {
			return HumanResponse{Action: HumanActionReply, Reply: rec}
		}
		if len(q.Options) > 0 && strings.TrimSpace(q.Options[0]) != "" {
			return HumanResponse{Action: HumanActionReply, Reply: strings.TrimSpace(q.Options[0])}
		}
		return HumanResponse{Action: HumanActionCheckpoint}
	}

	if idx, err := strconv.Atoi(trimmed); err == nil && idx >= 1 && idx <= len(q.Options) {
		return HumanResponse{
			Action: HumanActionReply,
			Reply:  strings.TrimSpace(q.Options[idx-1]),
		}
	}

	return HumanResponse{
		Action: HumanActionReply,
		Reply:  trimmed,
	}
}

// HumanToolset exposes the opt-in `ask_human` tool ONLY on tags/runs where
// Human-in-the-Loop escalation is explicitly enabled, keeping default runs free
// of extra tool schema tokens.
type HumanToolset struct {
	escalator  HumanEscalatorFunc
	maxPrompts int

	mu    sync.Mutex
	calls int
}

// NewHumanToolset constructs a bounded `ask_human` toolset.
func NewHumanToolset(escalator HumanEscalatorFunc, maxPrompts int) *HumanToolset {
	if maxPrompts <= 0 {
		maxPrompts = 2
	}
	return &HumanToolset{
		escalator:  escalator,
		maxPrompts: maxPrompts,
	}
}

func (h *HumanToolset) ToolDefs() []providers.ToolDef {
	if h == nil || h.escalator == nil {
		return nil
	}
	return []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "ask_human",
				Description: "Escalate a genuine architectural fork, ambiguous requirement, or high-blast-radius decision to the human operator. Do NOT use for routine coding or syntax decisions that you can resolve by inspecting files or running verification.",
				Parameters: json.RawMessage(`{
  "additionalProperties": false,
  "properties": {
    "context_summary": {
      "description": "Brief 1-2 sentence summary of what you inspected and why human input is needed.",
      "type": "string"
    },
    "options": {
      "description": "2-4 concrete options for the operator to choose from.",
      "items": { "type": "string" },
      "type": "array"
    },
    "question": {
      "description": "Concise, specific question or approval request for the human operator.",
      "type": "string"
    },
    "reason": {
      "description": "Category of human escalation.",
      "enum": ["clarification", "architectural_fork", "high_risk_action", "blocked"],
      "type": "string"
    },
    "recommended": {
      "description": "Your recommended option and 1-clause rationale (used if operator accepts default).",
      "type": "string"
    }
  },
  "required": ["reason", "question"],
  "type": "object"
}`),
			},
		},
	}
}

func (h *HumanToolset) HasTool(name string) bool {
	return h != nil && h.escalator != nil && strings.TrimSpace(name) == "ask_human"
}

func (h *HumanToolset) DescribeCall(name string, rawArgsJSON string) string {
	if name != "ask_human" {
		return ""
	}
	var q HumanQuestion
	if err := json.Unmarshal([]byte(rawArgsJSON), &q); err != nil {
		return ""
	}
	if strings.TrimSpace(q.Reason) != "" {
		return fmt.Sprintf("(%s) %s", strings.TrimSpace(q.Reason), strings.TrimSpace(q.Question))
	}
	return strings.TrimSpace(q.Question)
}

func (h *HumanToolset) DrainModifiedFiles() []string { return nil }

func (h *HumanToolset) CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error) {
	if !h.HasTool(name) {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	var q HumanQuestion
	if err := json.Unmarshal([]byte(rawArgsJSON), &q); err != nil {
		return "", fmt.Errorf("invalid ask_human arguments: %w", err)
	}
	q.Question = strings.TrimSpace(q.Question)
	q.Reason = strings.TrimSpace(q.Reason)
	q.Recommended = strings.TrimSpace(q.Recommended)
	q.ContextSummary = strings.TrimSpace(q.ContextSummary)
	if q.Question == "" {
		return "", errors.New("ask_human: question is required")
	}
	if q.Reason == "" {
		q.Reason = "clarification"
	}

	h.mu.Lock()
	if h.calls >= h.maxPrompts {
		maxP := h.maxPrompts
		h.mu.Unlock()
		return fmt.Sprintf(
			"NOTICE: ask_human budget (%d per run) reached — proceed autonomously using your recommended engineering default and validate with run_verification.",
			maxP,
		), nil
	}
	h.calls++
	h.mu.Unlock()

	resp, err := h.escalator(ctx, q)
	if err != nil {
		return "", err
	}
	switch resp.Action {
	case HumanActionCheckpoint:
		return "", &HumanCheckpointError{Question: q}
	case HumanActionEscalate:
		return "", ErrHumanEscalateToFrontier
	case HumanActionAbort:
		return "", ErrHumanAborted
	default:
		reply := strings.TrimSpace(resp.Reply)
		if reply == "" && q.Recommended != "" {
			reply = q.Recommended
		}
		return fmt.Sprintf("OPERATOR DECISION (User-Authored): %s", reply), nil
	}
}
