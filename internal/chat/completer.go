package chat

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/router"
)

// CompletionItem represents one selectable row in the interactive `/` and
// `/command <arg>` autocomplete menu.
type CompletionItem struct {
	InsertText  string // Full replacement line (e.g. "/model " or "/model qwen3.6:35b")
	Display     string // Left column token shown in the dropdown
	Description string // Right column summary
	HasArgMenu  bool   // True when selecting this command opens a second-stage argument menu
}

type slashCommandSpec struct {
	name        string
	usage       string
	description string
	hasArgMenu  bool
}

var orderedSlashCommands = []slashCommandSpec{
	{name: "/model", usage: "/model <tag|default>", description: "Select or clear model override (live local/cloud models)", hasArgMenu: true},
	{name: "/provider", usage: "/provider <mode|id>", description: "Switch routing tier or provider (auto, local, metered, architect)", hasArgMenu: true},
	{name: "/tag", usage: "/tag <capability_tag>", description: "Switch domain Cartridge (lang:go, config:ansible, k8s:tanka, ...)", hasArgMenu: true},
	{name: "/status", usage: "/status", description: "Show active Cartridge, routing, shield, queue, and session $USD", hasArgMenu: false},
	{name: "/version", usage: "/version", description: "Show Galt build version, Cartridge API, MCP protocol, and SQLite schema", hasArgMenu: false},
	{name: "/key", usage: "/key [status|set|clear]", description: "Manage in-memory session BYOK keys (ChatGPT/OpenAI, Claude, Gemini, Cursor, Grok)", hasArgMenu: true},
	{name: "/escalate", usage: "/escalate [feedback]", description: "Re-run undesirable turn on Frontier Architect (even if tests passed)", hasArgMenu: true},
	{name: "/shield", usage: "/shield [on|off|status]", description: "Toggle per-session OpenRouter quota-shield (off = Local -> Frontier)", hasArgMenu: true},
	{name: "/verify", usage: "/verify [on|off|sandbox]", description: "Toggle verification & sandbox (on, off, none, docker, podman)", hasArgMenu: true},
	{name: "/shell", usage: "/shell [off|readonly|sandbox|prompt|auto|reset|status]", description: "Set Two-Tier command mode (off = verify-only, readonly = non-mutating live inspection, sandbox = container, prompt/auto = guardrailed host)", hasArgMenu: true},
	{name: "/mode", usage: "/mode [shadow|apply|status]", description: "Toggle read-only Shadow Mode ([APPROVE / REJECT / ESCALATE]) vs direct apply", hasArgMenu: true},
	{name: "/undo", usage: "/undo [--list|<id>]", description: "Revert the last approved filesystem-only Shadow checkpoint (workspace files only, not cluster/DB)", hasArgMenu: true},
	{name: "/review", usage: "/review [tier-up|local|auto|off]", description: "Peer review (PASS | local REVISE | stronger-tier ESCALATE | opt-in HUMAN)", hasArgMenu: true},
	{name: "/human", usage: "/human [off|auto|interactive|checkpoint|policy|status]", description: "Opt-in Human-in-the-Loop (Tier 4) decision & checkpoint/resume mode", hasArgMenu: true},
	{name: "/diagram", usage: "/diagram <out.svg|.png> <DSL|@file>", description: "Compile Mermaid, D2, Graphviz DOT, or SVG engineering diagram", hasArgMenu: false},
	{name: "/image", usage: "/image <out.png> <prompt>", description: "Generate raster illustration via /v1/images/generations (local ComfyUI / GaltForge / OpenAI BYOK)", hasArgMenu: false},
	{name: "/new", usage: "/new <dir> <tag> <prompt>", description: "Create directory, switch workspace+tag, and run verified scaffold", hasArgMenu: false},
	{name: "/batch", usage: "/batch <goal>", description: "Decompose & run multi-file DAG via 3-tier Batcher", hasArgMenu: false},
	{name: "/search", usage: "/search <query>", description: "Search hybrid FTS5 + sqlite-vec clean-room recipe cache", hasArgMenu: false},
	{name: "/prune", usage: "/prune [off|<budget>|<q>]", description: "Preview AST/diff pruner or set per-turn token budget", hasArgMenu: true},
	{name: "/capture", usage: "/capture [title]", description: "Promote last verified turn into hybrid recipe cache", hasArgMenu: false},
	{name: "/feedback", usage: "/feedback [note | --out <report.json>]", description: "Preview or save a scrubbed diagnostic bundle for the last turn (zero auto-upload)", hasArgMenu: false},
	{name: "/queue", usage: "/queue", description: "List queued follow-up prompts waiting to run next", hasArgMenu: false},
	{name: "/drop", usage: "/drop [all|<index>]", description: "Clear queued follow-up prompts", hasArgMenu: true},
	{name: "/interrupt", usage: "/interrupt [new prompt]", description: "Cancel active turn immediately (and optionally start new prompt)", hasArgMenu: false},
	{name: "/stop", usage: "/stop", description: "Cancel the currently running turn immediately", hasArgMenu: false},
	{name: "/compact", usage: "/compact [status|detect|budget <tokens|auto>]", description: "Condense older history, detect live model context window, or set budget", hasArgMenu: true},
	{name: "/clear", usage: "/clear", description: "Clear conversation history and reset proprietary session taint", hasArgMenu: false},
	{name: "/help", usage: "/help", description: "Show full interactive slash-command reference", hasArgMenu: false},
	{name: "/exit", usage: "/exit", description: "Print session summary and exit REPL (also: exit, quit, :q, Ctrl-D)", hasArgMenu: false},
}

// IsExactSlashCommand reports whether tok (e.g. "/status" or "/model") is an
// exact known slash command name.
func IsExactSlashCommand(tok string) bool {
	lower := strings.ToLower(strings.TrimSpace(tok))
	switch lower {
	case "/?", "/quit", "/q":
		return true
	}
	for _, sc := range orderedSlashCommands {
		if sc.name == lower {
			return true
		}
	}
	return false
}

// CompleteInput computes ranked slash-command or command-argument completions
// for the current input line. Prefix matches always rank ahead of substring
// matches so narrowing as the user types feels instant and predictable.
func (s *Session) CompleteInput(ctx context.Context, line string) []CompletionItem {
	if s != nil {
		ctx = s.withBYOK(ctx)
	}
	if !strings.HasPrefix(line, "/") || strings.ContainsAny(line, "\r\n") {
		return nil
	}

	spaceIdx := strings.IndexAny(line, " \t")
	if spaceIdx < 0 {
		// Do not pop up slash menus for Unix filesystem paths like `/etc/fstab`.
		if len(line) > 1 && strings.Contains(line[1:], "/") {
			return nil
		}
		return completeCommandNames(line)
	}

	cmdTok := strings.ToLower(strings.TrimSpace(line[:spaceIdx]))
	if len(cmdTok) <= 1 || strings.Contains(cmdTok[1:], "/") {
		return nil
	}
	argTail := strings.TrimLeft(line[spaceIdx:], " \t")
	return s.completeCommandArgs(ctx, cmdTok, argTail)
}

func completeCommandNames(typed string) []CompletionItem {
	query := strings.ToLower(strings.TrimSpace(typed))
	var prefixHits []CompletionItem
	var substrHits []CompletionItem

	for _, sc := range orderedSlashCommands {
		insert := sc.name
		if sc.hasArgMenu {
			insert = sc.name + " "
		}
		item := CompletionItem{
			InsertText:  insert,
			Display:     sc.name,
			Description: sc.description,
			HasArgMenu:  sc.hasArgMenu,
		}
		if query == "/" || strings.HasPrefix(sc.name, query) {
			prefixHits = append(prefixHits, item)
		} else if len(query) > 1 && (strings.Contains(sc.name, query[1:]) || strings.Contains(strings.ToLower(sc.description), query[1:])) {
			substrHits = append(substrHits, item)
		}
	}
	return append(prefixHits, substrHits...)
}

func (s *Session) completeCommandArgs(ctx context.Context, cmdTok string, argTail string) []CompletionItem {
	switch cmdTok {
	case "/model":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/model ", argTail, s.buildModelChoices(ctx))

	case "/provider":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/provider ", argTail, s.buildProviderChoices(ctx))

	case "/tag":
		if idx := strings.IndexAny(argTail, " \t"); idx >= 0 {
			firstArg := strings.TrimSpace(argTail[:idx])
			secondArg := strings.TrimSpace(argTail[idx:])
			if firstArg == "" || strings.ContainsAny(secondArg, " \t") {
				return nil
			}
			return filterArgChoices("/tag "+firstArg+" ", secondArg, []CompletionItem{{
				Display:     "--clear",
				Description: "Switch Cartridge and clear prior conversation history & taint",
			}})
		}
		return filterArgChoices("/tag ", argTail, s.buildTagChoices())

	case "/verify":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/verify ", argTail, []CompletionItem{
			{Display: "on", Description: fmt.Sprintf("Enable post-turn verification (currently %s)", onOffLabel(s.runVerification))},
			{Display: "off", Description: "Disable post-turn verification"},
			{Display: "none", Description: "Verify on host with clean environment (.venv / mise shims)"},
			{Display: "docker", Description: "Verify in air-gapped --network=none Docker staging container"},
			{Display: "podman", Description: "Verify in rootless --userns=keep-id air-gapped Podman container"},
			{Display: "default", Description: "Use active Cartridge's manifest verification sandbox"},
		})

	case "/shell":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/shell ", argTail, []CompletionItem{
			{Display: "off", Description: fmt.Sprintf("Default baseline: mid-loop Cartridge run_verification only, no arbitrary shell (active: %s)", s.shellMode)},
			{Display: "readonly", Description: "Enable strictly non-mutating live discovery/audit commands (mutations & secret dumps blocked)"},
			{Display: "sandbox", Description: "Enable run_command inside air-gapped --network=none --cap-drop=ALL container"},
			{Display: "prompt", Description: "Enable guardrailed host run_command with interactive [y/n/p/b + feedback] confirmation"},
			{Display: "auto", Description: "Enable autonomous guardrailed host run_command (enforces all Go workstation safety rules without prompts)"},
			{Display: "reset", Description: "Clear session-approved/blocked command prefixes for /shell prompt"},
			{Display: "status", Description: fmt.Sprintf("Show current Two-Tier /shell mode (currently %s)", s.shellMode)},
		})

	case "/review":
		var dualModelChoices []CompletionItem
		for _, spec := range s.rt.Registry().Specs() {
			if !spec.Enabled || spec.Kind != provenance.KindLocal {
				continue
			}
			for _, dm := range spec.DualGPUModels {
				dm = strings.TrimSpace(dm)
				if dm != "" {
					dualModelChoices = append(dualModelChoices, CompletionItem{
						Display:     "local:" + dm,
						Description: fmt.Sprintf("Clean-room $0 VRAM swap review using %s", dm),
					})
				}
			}
		}
		if idx := strings.IndexAny(argTail, " \t"); idx >= 0 {
			firstArg := strings.TrimSpace(argTail[:idx])
			secondArg := strings.TrimSpace(argTail[idx:])
			if (strings.EqualFold(firstArg, "auto") || strings.EqualFold(firstArg, "on")) && !strings.ContainsAny(secondArg, " \t") {
				targetChoices := []CompletionItem{
					{Display: "tier-up", Description: "Auto-review each file-modifying turn with next tier up (OpenRouter -> Frontier CLI)"},
					{Display: "local", Description: "Auto-review each file-modifying turn with $0 local model swap (trainable=true)"},
					{Display: "metered", Description: "Auto-review each file-modifying turn via metered OpenRouter MoE"},
					{Display: "architect", Description: "Auto-review each file-modifying turn via Frontier Architect"},
				}
				targetChoices = append(targetChoices, dualModelChoices...)
				return filterArgChoices("/review "+firstArg+" ", secondArg, targetChoices)
			}
			return nil
		}
		choices := []CompletionItem{
			{Display: "tier-up", Description: "Review last turn with next tier up (OpenRouter ~$0.002 -> Frontier CLI fallback; Worker stays in VRAM)"},
			{Display: "local", Description: "Clean-room $0 VRAM swap review with secondary local model (preserves trainable=true)"},
			{Display: "auto", Description: "Enable automatic 1-round post-turn review on file-modifying turns (also: /review auto <target>)"},
			{Display: "off", Description: fmt.Sprintf("Disable automatic post-turn review (currently %s)", s.reviewMode)},
			{Display: "metered", Description: "Explicitly review via metered OpenRouter MoE"},
			{Display: "architect", Description: "Explicitly review via Frontier Subscription CLI (read-only critique)"},
			{Display: "status", Description: "Show current review mode and last saved Review Brief path"},
		}
		choices = append(choices, dualModelChoices...)
		return filterArgChoices("/review ", argTail, choices)

	case "/human":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		effMode, _, _, _ := s.effectiveHumanSettings()
		return filterArgChoices("/human ", argTail, []CompletionItem{
			{Display: "off", Description: fmt.Sprintf("Disable mid-loop ask_human & human gates (default; currently %s)", effMode)},
			{Display: "auto", Description: "Prompt inline on interactive TTY; save resumable checkpoint when headless"},
			{Display: "interactive", Description: "Always prompt inline when stdin is attached"},
			{Display: "checkpoint", Description: "Always save resumable checkpoint for `" + brand.AppName + " resume <id> --reply ...`"},
			{Display: "policy", Description: "Reset session override back to policy.yaml human_escalation rules"},
			{Display: "status", Description: "Show effective human_escalation settings for active Cartridge"},
		})

	case "/shield":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		cur := "on"
		if s.bypassMeteredShield {
			cur = "off/bypassed"
		}
		return filterArgChoices("/shield ", argTail, []CompletionItem{
			{Display: "off", Description: "Bypass OpenRouter for this session ($0 Local -> Frontier CLI)"},
			{Display: "on", Description: "Enable OpenRouter ~$0.002 Quota-Shield before Frontier CLI"},
			{Display: "status", Description: fmt.Sprintf("Show current Quota-Shield state (currently %s)", cur)},
		})

	case "/escalate":
		return filterArgChoices("/escalate ", argTail, []CompletionItem{
			{Display: "--streak 1", Description: "Auto-escalate to Frontier on first pushback or failure"},
			{Display: "--streak 2", Description: "Auto-escalate after 2 consecutive unsatisfactory turns (default)"},
			{Display: "--streak 3", Description: "Auto-escalate after 3 consecutive unsatisfactory turns"},
			{Display: "--streak off", Description: "Disable automatic dissatisfaction escalation for this session"},
			{Display: "--streak status", Description: "Show current auto-escalation streak threshold"},
		})

	case "/prune":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/prune ", argTail, []CompletionItem{
			{Display: "4096", Description: "Set per-turn AST/diff pruning budget to 4,096 tokens"},
			{Display: "8192", Description: "Set per-turn AST/diff pruning budget to 8,192 tokens"},
			{Display: "2048", Description: "Set per-turn AST/diff pruning budget to 2,048 tokens"},
			{Display: "off", Description: "Disable automatic per-turn workspace pruning"},
		})

	case "/drop":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/drop ", argTail, []CompletionItem{
			{Display: "all", Description: fmt.Sprintf("Clear all queued follow-up items (%d queued)", s.PendingQueueLen())},
			{Display: "1", Description: "Remove the first queued item (#1)"},
		})

	case "/compact":
		return filterArgChoices("/compact ", argTail, []CompletionItem{
			{Display: "status", Description: "Detect active model context window and show compaction ceiling"},
			{Display: "detect", Description: "Re-probe live backend context window and refresh auto-compaction ceiling"},
			{Display: "budget auto", Description: "Auto-scale compaction ceiling from live model context window"},
			{Display: "budget 16640", Description: "Pin compaction ceiling for 24k context window"},
			{Display: "budget 32768", Description: "Pin compaction ceiling to 32,768 tokens"},
			{Display: "budget 65536", Description: "Pin compaction ceiling to 65,536 tokens (large VRAM)"},
			{Display: "budget 98304", Description: "Pin compaction ceiling to 98,304 tokens (multi-GPU / 128k+)"},
		})

	case "/key":
		lowerKeyTail := strings.ToLower(argTail)
		if strings.HasPrefix(lowerKeyTail, "set ") || strings.HasPrefix(lowerKeyTail, "set\t") {
			afterSet := strings.TrimLeft(argTail[3:], " \t")
			if strings.ContainsAny(afterSet, " \t") {
				return nil
			}
		} else if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/key ", argTail, []CompletionItem{
			{Display: "status", Description: "Show masked BYOK credential status across configured providers"},
			{Display: "set chatgpt ", Description: "Set in-memory session ChatGPT / OpenAI BYOK API key"},
			{Display: "set anthropic ", Description: "Set in-memory session Anthropic Claude BYOK API key"},
			{Display: "set gemini ", Description: "Set in-memory session Google Gemini BYOK API key"},
			{Display: "set cursor ", Description: "Set in-memory session Cursor Cloud Agents BYOK API key"},
			{Display: "set grok ", Description: "Set in-memory session xAI Grok BYOK API key"},
			{Display: "set openrouter ", Description: "Set in-memory session OpenRouter BYOK API key"},
			{Display: "clear", Description: "Clear all in-memory session BYOK keys"},
		})

	case "/mode":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		return filterArgChoices("/mode ", argTail, []CompletionItem{
			{Display: "shadow", Description: "Stage proposed edits in memory behind [APPROVE / REJECT / ESCALATE] (0 disk writes before approval)"},
			{Display: "apply", Description: "Apply verified workspace edits directly to disk"},
			{Display: "status", Description: fmt.Sprintf("Show active execution mode (currently %s)", s.executionMode)},
		})

	case "/undo":
		if strings.ContainsAny(argTail, " \t") {
			return nil
		}
		undoChoices := []CompletionItem{
			{Display: "--list", Description: "List saved post-APPROVE rollback checkpoints"},
			{Display: "--force", Description: "Revert latest checkpoint even if files were manually edited after approval"},
		}
		if s != nil && strings.TrimSpace(s.checkpointDir) != "" {
			if cps, err := agent.ListCheckpoints(s.checkpointDir); err == nil {
				added := 0
				for _, cp := range cps {
					if strings.TrimSpace(cp.ID) == "" {
						continue
					}
					status := "ACTIVE"
					if cp.RevertedAt != nil {
						status = "REVERTED"
					}
					tagLabel := strings.TrimSpace(cp.CapabilityTag)
					if tagLabel == "" {
						tagLabel = "-"
					}
					undoChoices = append(undoChoices, CompletionItem{
						Display:     cp.ID,
						Description: fmt.Sprintf("[%s] tag=%s (%d file(s))", status, tagLabel, len(cp.Files)),
					})
					added++
					if added >= 10 {
						break
					}
				}
			}
		}
		return filterArgChoices("/undo ", argTail, undoChoices)
	}
	return nil
}

func filterArgChoices(prefix string, typedArg string, choices []CompletionItem) []CompletionItem {
	q := strings.ToLower(strings.TrimSpace(typedArg))
	var prefixHits []CompletionItem
	var substrHits []CompletionItem

	for _, c := range choices {
		c.InsertText = prefix + c.Display
		dispLower := strings.ToLower(c.Display)
		descLower := strings.ToLower(c.Description)
		if q == "" || strings.HasPrefix(dispLower, q) {
			prefixHits = append(prefixHits, c)
		} else if strings.Contains(dispLower, q) || strings.Contains(descLower, q) {
			substrHits = append(substrHits, c)
		}
	}
	return append(prefixHits, substrHits...)
}

func (s *Session) buildModelChoices(ctx context.Context) []CompletionItem {
	activeLabel := "(default)"
	if s.model != "" {
		activeLabel = s.model
	}
	out := []CompletionItem{
		{
			Display:     "default",
			Description: fmt.Sprintf("Reset model override (active: %s)", activeLabel),
		},
	}

	seen := map[string]bool{"default": true}
	addModel := func(tag, desc string) {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[tag] || strings.Contains(strings.ToLower(tag), "embed") {
			return
		}
		seen[tag] = true
		if s.model == tag {
			desc = desc + " [active override]"
		}
		out = append(out, CompletionItem{
			Display:     tag,
			Description: desc,
		})
	}

	// 1. Live models discovered from enabled KindLocal backends (e.g. InsightForge /v1/models).
	for _, entry := range s.discoverLiveLocalModels(ctx) {
		addModel(entry.model, entry.desc)
	}

	// 2. Active Cartridge preferred local models.
	if s.activeCart != nil {
		for _, m := range s.activeCart.Manifest.Runtime.PreferredLocalModels {
			addModel(m, fmt.Sprintf("Preferred by %s Cartridge", s.activeCart.CapabilityTag()))
		}
	}

	// 3. Configured provider default & dual-GPU models from providers.yaml.
	for _, spec := range s.rt.Registry().Specs() {
		if !spec.Enabled {
			continue
		}
		if spec.DefaultModel != "" {
			addModel(spec.DefaultModel, fmt.Sprintf("%s default (%s)", spec.ID, spec.Kind))
		}
		for _, dm := range spec.DualGPUModels {
			addModel(dm, fmt.Sprintf("%s dual-GPU auto-lease", spec.ID))
		}
	}

	// 4. Clean-room base socket local tags from forge.DefaultSocketsConfig().
	for _, sock := range forge.DefaultSocketsConfig().Sockets {
		if sock.LocalModelTag != "" {
			addModel(sock.LocalModelTag, fmt.Sprintf("Clean-room socket (%s, %s)", sock.ID, sock.License))
		}
	}

	// 5. Common OpenRouter MoE / coder models when metered provider exists.
	if spec, ok := s.rt.Registry().Spec("openrouter"); ok {
		if spec.DefaultModel != "" {
			addModel(spec.DefaultModel, "OpenRouter Quota-Shield MoE")
		}
		addModel("deepseek/deepseek-chat", "OpenRouter DeepSeek-V3 MoE")
		addModel("qwen/qwen3-coder", "OpenRouter Qwen3-Coder")
	}

	return out
}

type discoveredModelEntry struct {
	model string
	desc  string
}

func (s *Session) discoverLiveLocalModels(ctx context.Context) []discoveredModelEntry {
	s.modelsMu.Lock()
	if s.modelsCached && time.Since(s.modelsCachedAt) < 60*time.Second {
		cached := make([]discoveredModelEntry, len(s.cachedModels))
		copy(cached, s.cachedModels)
		s.modelsMu.Unlock()
		return cached
	}
	s.modelsMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	var discovered []discoveredModelEntry
	for _, spec := range s.rt.Registry().Specs() {
		if !spec.Enabled || spec.Kind != provenance.KindLocal {
			continue
		}
		ml, ok := s.rt.Registry().ModelLister(spec.ID)
		if !ok || ml == nil {
			continue
		}
		models, err := ml.ListModels(qCtx)
		if err != nil {
			continue
		}
		dualSet := make(map[string]bool, len(spec.DualGPUModels))
		for _, dm := range spec.DualGPUModels {
			dualSet[strings.ToLower(strings.TrimSpace(dm))] = true
		}
		for _, m := range models {
			label := fmt.Sprintf("Live on %s ($0 local)", spec.ID)
			if m == spec.DefaultModel {
				label = fmt.Sprintf("Live on %s ($0 local default)", spec.ID)
			} else if dualSet[strings.ToLower(m)] {
				label = fmt.Sprintf("Live on %s ($0 dual-GPU auto-lease)", spec.ID)
			}
			discovered = append(discovered, discoveredModelEntry{model: m, desc: label})
		}
	}

	s.modelsMu.Lock()
	s.cachedModels = discovered
	s.modelsCached = true
	s.modelsCachedAt = time.Now()
	s.modelsMu.Unlock()
	return discovered
}

func (s *Session) buildProviderChoices(ctx context.Context) []CompletionItem {
	out := []CompletionItem{
		{Display: router.ProviderAuto, Description: "$0 Local OSS (/v1) -> ~$0.002 OpenRouter Shield -> Frontier"},
		{Display: router.ProviderAutoNoShield, Description: "$0 Local OSS (/v1) -> Frontier (bypass OpenRouter)"},
		{Display: router.TierLocal, Description: "$0 Local GPU tier"},
		{Display: router.TierMetered, Description: "Hard-capped OpenRouter MoE Quota-Shield tier"},
		{Display: router.TierArchitect, Description: "Frontier Subscription CLI / Architect API tier"},
	}

	eligSet := make(map[string]bool)
	if eligible, err := s.rt.EligibleProviders(ctx); err == nil {
		for _, p := range eligible {
			eligSet[p.ID] = true
		}
	}

	for _, alias := range []struct {
		name  string
		label string
	}{
		{name: "chatgpt", label: "ChatGPT / OpenAI vendor alias"},
		{name: "claude", label: "Anthropic Claude vendor alias"},
		{name: "gemini", label: "Google Gemini vendor alias"},
		{name: "cursor", label: "Cursor vendor alias"},
		{name: "grok", label: "xAI Grok vendor alias"},
	} {
		desc := alias.label
		if resolvedID, _, ok := s.resolveVendorProviderAlias(ctx, alias.name); ok {
			status := "disabled/awaiting key"
			if eligSet[resolvedID] {
				status = "eligible"
			}
			desc = fmt.Sprintf("%s -> %s (%s)", alias.label, resolvedID, status)
		}
		out = append(out, CompletionItem{
			Display:     alias.name,
			Description: desc,
		})
	}

	for _, spec := range s.rt.Registry().Specs() {
		status := "disabled/capped"
		if eligSet[spec.ID] {
			status = "eligible"
		}
		desc := fmt.Sprintf("Explicit %s provider (%s)", spec.Kind, status)
		if spec.DefaultModel != "" {
			desc = fmt.Sprintf("Explicit %s provider — %s (%s)", spec.Kind, spec.DefaultModel, status)
		}
		out = append(out, CompletionItem{
			Display:     spec.ID,
			Description: desc,
		})
	}
	return out
}

func (s *Session) buildTagChoices() []CompletionItem {
	carts, err := s.rt.DiscoverAllCartridges()
	if err != nil {
		return nil
	}
	out := make([]CompletionItem, 0, len(carts))
	for _, c := range carts {
		desc := strings.TrimSpace(c.Manifest.Metadata.Description)
		if c.CapabilityTag() == s.tag {
			desc = "[active] " + desc
		}
		out = append(out, CompletionItem{
			Display:     c.CapabilityTag(),
			Description: desc,
		})
	}
	return out
}

// InferTagFromPrompt inspects a Turn-1 user prompt in an empty/unclassified
// workspace and returns a matching installed Cartridge capability_tag when the
// prompt unambiguously targets a domain specialist (e.g. Ansible playbooks,
// OpenTofu/Terraform, Tanka/Jsonnet, Rust, Python, Docker/Compose, or Mise).
func InferTagFromPrompt(prompt string, cartridgeDirs []string) string {
	norm := " " + strings.ToLower(strings.TrimSpace(prompt)) + " "
	if len(norm) <= 2 {
		return ""
	}

	carts, err := cartridge.DiscoverAll(cartridgeDirs)
	if err != nil || len(carts) == 0 {
		return ""
	}
	installed := make(map[string]bool, len(carts))
	for _, c := range carts {
		installed[c.CapabilityTag()] = true
	}

	type domainRule struct {
		tag      string
		keywords []string
	}
	rules := []domainRule{
		{
			tag: "arch:diagrams",
			keywords: []string{
				"mermaid", "sequencediagram", "sequence diagram", "erdiagram", "er diagram",
				"statediagram", "state diagram", "topology diagram", "flowchart",
				"d2 diagram", "graphviz", "architecture diagram", "network diagram",
				"api diagram", "vpc diagram", ".mmd", ".d2",
			},
		},
		{
			tag:      "sec:vault",
			keywords: []string{"openbao", "hashicorp vault", "vault server", "kv-v2", "kv v2", "/v1/sys/health", "/v1/secret/data", "x-vault-token", "bao server"},
		},
		{
			tag:      "triage:alerts",
			keywords: []string{"oomkilled", "exitcode 137", "alertmanager webhook", "pagerduty", "nagios ", "datadog alert", "incident rca", "crashloopbackoff alert"},
		},
		{
			tag:      "obs:stack",
			keywords: []string{"prometheus", "victoriametrics", "alertmanager", "opentelemetry", "otelcol", "loki", "grafana dashboard", "promql", "burn-rate slo"},
		},
		{
			tag:      "finops:budget",
			keywords: []string{"finops", "budgetconstraints", "monthly_ceiling_usd", "bill of materials", "cost reduction", "nat gateway cost", "egress cost"},
		},
		{
			tag:      "discover:network",
			keywords: []string{"cidr overlap", "subnet plan", "docker-user", "split-horizon dns", "network topology audit", "exposed ports"},
		},
		{
			tag:      "discover:infra",
			keywords: []string{"infrafacts", "infrastructure discovery", "inventory discovery", "risk register", "--emit-facts"},
		},
		{
			tag:      "cloud:cloudflare",
			keywords: []string{"cloudflare", "wrangler.toml", "cloudflared", "r2 bucket", "cloudflare_ruleset", "cfargotunnel"},
		},
		{
			tag:      "cloud:digitalocean",
			keywords: []string{"digitalocean", "droplet", "doks", "digitalocean_firewall", "digitalocean_vpc", "spaces bucket"},
		},
		{
			tag:      "cloud:aws",
			keywords: []string{"aws_vpc", "aws_s3_bucket", "aws_iam", "irsa", "eks pod identity", "secretsmanager", "imdsv2", "aws_sqs"},
		},
		{
			tag:      "cloud:gcp",
			keywords: []string{"workload identity federation", "google_compute", "google_sql", "gke ", "cloud run", "google_storage_bucket"},
		},
		{
			tag:      "cloud:azure",
			keywords: []string{"azurerm_", "aks ", "entra id", "key vault", "private endpoint", "flexible server"},
		},
		{
			tag:      "db:postgres",
			keywords: []string{"postgresql.conf", "pg_hba.conf", "pgbouncer", "patroni", "create index concurrently", "autovacuum", "scram-sha-256", "barman", "pgbackrest"},
		},
		{
			tag:      "cicd:pipelines",
			keywords: []string{"github actions", ".github/workflows", ".gitlab-ci.yml", "jenkinsfile", "pull_request_target", "runnerscaleset"},
		},
		{
			tag:      "config:ansible",
			keywords: []string{"ansible", "playbook", "ansible-playbook", "roles/", "group_vars", "inventory.ini"},
		},
		{
			tag:      "k8s:helm-kustomize",
			keywords: []string{"helm ", "helm upgrade", "chart.yaml", "kustomize", "kustomization.yaml", "storedversions", "last-applied-configuration", "crd drift"},
		},
		{
			tag:      "k8s:tanka",
			keywords: []string{"tanka", "jsonnet", "libsonnet", "jsonnetfile", "kubernetes", "k8s", "cloudnativepg", "cnpg", "poddisruptionbudget"},
		},
		{
			tag:      "iac:opentofu",
			keywords: []string{"opentofu", "terragrunt", "terraform", ".tfvars", "hcl", " tofu ", "tofu plan", "tofu apply"},
		},
		{
			tag:      "ops:mise",
			keywords: []string{"mise.toml", ".mise.toml", "mise task"},
		},
		{
			tag:      "ops:containers",
			keywords: []string{"dockerfile", "containerfile", "docker-compose", "docker compose", "podman-compose"},
		},
		{
			tag:      "lang:rust",
			keywords: []string{" rust ", "cargo.toml", "cargo ", "crate "},
		},
		{
			tag:      "lang:python",
			keywords: []string{" python ", "pyproject.toml", "pytest", "fastapi", "uv "},
		},
		{
			tag:      "ops:linux",
			keywords: []string{"systemd", ".service", "bash script", "shell script", "udev", "nftables"},
		},
		{
			tag:      "lang:go",
			keywords: []string{" golang ", "go.mod", "go cli", "go package", "in go "},
		},
	}

	for _, rule := range rules {
		if !installed[rule.tag] {
			continue
		}
		for _, kw := range rule.keywords {
			if strings.Contains(norm, kw) {
				return rule.tag
			}
		}
	}
	return ""
}
