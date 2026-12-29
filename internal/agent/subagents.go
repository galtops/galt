package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
)

const (
	SubagentModeExplore = "explore"
	SubagentModeExecute = "execute"

	maxSubagentsPerCall = 8
)

// SubagentTask describes one bounded child task inside a `run_subagents` call.
type SubagentTask struct {
	ID            string   `json:"id"`
	Mode          string   `json:"mode"`
	CapabilityTag string   `json:"capability_tag,omitempty"`
	Prompt        string   `json:"prompt"`
	TargetFiles   []string `json:"target_files,omitempty"`
}

// SubagentOutcome captures the result of one child subagent execution.
type SubagentOutcome struct {
	ID            string
	Mode          string
	CapabilityTag string
	ProviderID    string
	Model         string
	OutputText    string
	ModifiedFiles []string
	Usage         providers.TokenUsage
	LatencyMS     int64
	Err           error
}

// SubagentRunnerFunc executes one validated SubagentTask under Router's
// provider-aware concurrency scheduler (with child SubagentDepth incremented
// so nested recursive subagent fan-outs are structurally disabled).
type SubagentRunnerFunc func(ctx context.Context, task SubagentTask) SubagentOutcome

// SubagentToolset exposes the `run_subagents` parallel multi-agent tool to a
// lead specialist agent.
type SubagentToolset struct {
	workDir           string
	readOnly          bool
	parentAllowedSet  map[string]bool
	runner            SubagentRunnerFunc
	mu                sync.Mutex
	modified          []string
	accumulatedUsage  providers.TokenUsage
	subagentsLaunched int
}

// NewSubagentToolset constructs a SubagentToolset bound to workDir and runner.
func NewSubagentToolset(workDir string, readOnly bool, parentAllowedFiles []string, runner SubagentRunnerFunc) *SubagentToolset {
	if strings.TrimSpace(workDir) == "" || runner == nil {
		return nil
	}
	var allow map[string]bool
	if len(parentAllowedFiles) > 0 {
		allow = make(map[string]bool, len(parentAllowedFiles))
		for _, f := range parentAllowedFiles {
			if norm := normalizeRelSlash(f); norm != "" {
				allow[norm] = true
			}
		}
	}
	return &SubagentToolset{
		workDir:          workDir,
		readOnly:         readOnly,
		parentAllowedSet: allow,
		runner:           runner,
	}
}

func runSubagentsToolDef() providers.ToolDef {
	return providers.ToolDef{
		Type: "function",
		Function: providers.ToolFunctionDef{
			Name:        "run_subagents",
			Description: "Dispatch 1 to 8 bounded parallel subagents to explore subsystems concurrently (`mode: \"explore\"`, read-only) or implement file-disjoint workspace edits concurrently (`mode: \"execute\"`, requires non-overlapping `target_files` across all sibling execute tasks). Automatically throttled by hardware/provider concurrency limits.",
			Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"tasks":{"description":"Parallel subagent tasks (1..8). Execute tasks must specify pairwise-disjoint target_files.","items":{"additionalProperties":false,"properties":{"capability_tag":{"description":"Optional Cartridge capability_tag override (e.g. lang:go, arch:diagrams, k8s:tanka)","type":"string"},"id":{"description":"Short unique task identifier (e.g. s1, auth-audit)","type":"string"},"mode":{"description":"Subagent mode: explore (read-only parallel research) or execute (file-disjoint parallel edits)","type":"string"},"prompt":{"description":"Self-contained task instructions for this subagent","type":"string"},"target_files":{"description":"Relative target files inside work_dir (required and pairwise-disjoint when mode=execute)","items":{"type":"string"},"type":"array"}},"required":["prompt"],"type":"object"},"type":"array"}},"required":["tasks"],"type":"object"}`),
		},
	}
}

func (s *SubagentToolset) ToolDefs() []providers.ToolDef {
	if s == nil {
		return nil
	}
	return []providers.ToolDef{runSubagentsToolDef()}
}

func (s *SubagentToolset) HasTool(name string) bool {
	return s != nil && name == "run_subagents"
}

func (s *SubagentToolset) DescribeCall(name string, rawArgsJSON string) string {
	var parsed struct {
		Tasks []SubagentTask `json:"tasks"`
	}
	_ = json.Unmarshal([]byte(defaultJSONObject(rawArgsJSON)), &parsed)
	if len(parsed.Tasks) == 0 {
		return "0 tasks"
	}
	labels := make([]string, 0, len(parsed.Tasks))
	for i, t := range parsed.Tasks {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			id = fmt.Sprintf("sub-%d", i+1)
		}
		m := strings.ToLower(strings.TrimSpace(t.Mode))
		if m == "" {
			m = SubagentModeExplore
		}
		labels = append(labels, fmt.Sprintf("%s(%s)", id, m))
	}
	return fmt.Sprintf("%d parallel subagent(s): %s", len(parsed.Tasks), strings.Join(labels, ", "))
}

func (s *SubagentToolset) DrainModifiedFiles() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.modified...)
	s.modified = nil
	return out
}

// DrainUsage returns and clears accumulated token/cost usage and launched subagent count.
func (s *SubagentToolset) DrainUsage() (providers.TokenUsage, int) {
	if s == nil {
		return providers.TokenUsage{}, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.accumulatedUsage
	n := s.subagentsLaunched
	s.accumulatedUsage = providers.TokenUsage{}
	s.subagentsLaunched = 0
	return u, n
}

func (s *SubagentToolset) CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error) {
	if name != "run_subagents" {
		return "", fmt.Errorf("unknown subagent tool %q", name)
	}
	var args struct {
		Tasks []SubagentTask `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgsJSON)), &args); err != nil {
		return "", fmt.Errorf("decode run_subagents args: %w", err)
	}
	if len(args.Tasks) == 0 {
		return "", errors.New("run_subagents: tasks array must contain at least 1 task")
	}
	if len(args.Tasks) > maxSubagentsPerCall {
		return "", fmt.Errorf("run_subagents: maximum %d tasks per call (got %d)", maxSubagentsPerCall, len(args.Tasks))
	}

	realRoot, err := pruner.CanonicalizeWorkDir(s.workDir)
	if err != nil {
		return "", err
	}

	validated := make([]SubagentTask, len(args.Tasks))
	claimedExecFiles := make(map[string]string)
	seenIDs := make(map[string]bool, len(args.Tasks))

	for i, rawTask := range args.Tasks {
		id := strings.TrimSpace(rawTask.ID)
		if id == "" {
			id = fmt.Sprintf("sub-%d", i+1)
		}
		if seenIDs[id] {
			return "", fmt.Errorf("run_subagents: duplicate task id %q", id)
		}
		seenIDs[id] = true

		prompt := strings.TrimSpace(rawTask.Prompt)
		if prompt == "" {
			return "", fmt.Errorf("run_subagents: task %q prompt is required", id)
		}

		mode := strings.ToLower(strings.TrimSpace(rawTask.Mode))
		switch mode {
		case "", SubagentModeExplore:
			mode = SubagentModeExplore
		case SubagentModeExecute:
			if s.readOnly {
				return "", fmt.Errorf("run_subagents: task %q cannot use mode=%q inside a read-only session", id, SubagentModeExecute)
			}
		default:
			return "", fmt.Errorf("run_subagents: task %q unsupported mode %q (expected %q or %q)", id, rawTask.Mode, SubagentModeExplore, SubagentModeExecute)
		}

		var canonTargets []string
		seenTarget := make(map[string]bool)
		for _, tf := range rawTask.TargetFiles {
			trimmedTF := strings.TrimSpace(tf)
			if trimmedTF == "" {
				continue
			}
			if mode == SubagentModeExecute && (trimmedTF == "." || strings.HasSuffix(trimmedTF, "/") || strings.HasSuffix(trimmedTF, "\\")) {
				return "", fmt.Errorf("run_subagents: execute task %q target_file %q is a directory path; list explicit relative file paths instead of directories", id, tf)
			}
			relSlash, realTarget, exists, tErr := pruner.ValidateContainedTargetPath(realRoot, tf)
			if tErr != nil {
				return "", fmt.Errorf("run_subagents: task %q target_file %q escapes work_dir: %w", id, tf, tErr)
			}
			if mode == SubagentModeExecute && exists {
				if fi, sErr := os.Stat(realTarget); sErr == nil && fi.IsDir() {
					return "", fmt.Errorf("run_subagents: execute task %q target_file %q is a directory; list explicit relative file paths inside %q instead of directories", id, tf, relSlash)
				}
			}
			if !seenTarget[relSlash] {
				seenTarget[relSlash] = true
				canonTargets = append(canonTargets, relSlash)
			}
		}
		sort.Strings(canonTargets)

		if mode == SubagentModeExecute {
			if len(canonTargets) == 0 {
				return "", fmt.Errorf("run_subagents: execute task %q must specify non-empty target_files for file-disjoint concurrency", id)
			}
			for _, f := range canonTargets {
				if len(s.parentAllowedSet) > 0 && !s.parentAllowedSet[f] {
					return "", fmt.Errorf("run_subagents: execute task %q target_file %q is outside parent allowed_write_files", id, f)
				}
				if owner, conflict := claimedExecFiles[f]; conflict {
					return "", fmt.Errorf("run_subagents: file conflict on %q between sibling execute tasks %q and %q (parallel execute subagents must declare disjoint target_files)", f, owner, id)
				}
				claimedExecFiles[f] = id
			}
		}

		validated[i] = SubagentTask{
			ID:            id,
			Mode:          mode,
			CapabilityTag: strings.TrimSpace(rawTask.CapabilityTag),
			Prompt:        prompt,
			TargetFiles:   canonTargets,
		}
	}

	outcomes := make([]SubagentOutcome, len(validated))
	var wg sync.WaitGroup
	for idx, task := range validated {
		wg.Add(1)
		go func(slot int, t SubagentTask) {
			defer wg.Done()
			outcomes[slot] = s.runner(ctx, t)
		}(idx, task)
	}
	wg.Wait()

	var report strings.Builder
	fmt.Fprintf(&report, "Completed %d parallel subagent(s):\n", len(outcomes))

	s.mu.Lock()
	for _, out := range outcomes {
		s.subagentsLaunched++
		s.accumulatedUsage.PromptTokens += out.Usage.PromptTokens
		s.accumulatedUsage.OutputTokens += out.Usage.OutputTokens
		s.accumulatedUsage.CachedTokens += out.Usage.CachedTokens
		s.accumulatedUsage.ReasoningTokens += out.Usage.ReasoningTokens
		s.accumulatedUsage.EstCostUSD += out.Usage.EstCostUSD
		if out.Usage.Estimated {
			s.accumulatedUsage.Estimated = true
		}
		for _, mf := range out.ModifiedFiles {
			if norm := normalizeRelSlash(mf); norm != "" {
				s.modified = append(s.modified, norm)
			}
		}

		fmt.Fprintf(&report, "\n### Subagent [%s] (mode=%s, tag=%s, via=%s/%s, %dms)\n",
			out.ID, out.Mode, firstLabel(out.CapabilityTag, "inherited"), out.ProviderID, out.Model, out.LatencyMS,
		)
		if out.Err != nil {
			fmt.Fprintf(&report, "STATUS: ERROR: %v\n", out.Err)
			continue
		}
		if len(out.ModifiedFiles) > 0 {
			fmt.Fprintf(&report, "Modified Files: %s\n", strings.Join(out.ModifiedFiles, ", "))
		}
		body := strings.TrimSpace(out.OutputText)
		if body == "" {
			body = "(completed with no text summary)"
		}
		report.WriteString(body)
		report.WriteByte('\n')
	}
	s.mu.Unlock()

	return strings.TrimSpace(report.String()), nil
}
