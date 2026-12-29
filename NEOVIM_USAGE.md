# Galt Neovim, `galt chat` & OpenCode Usage and Training Manual

This dedicated manual is your hands-on driver's guide for operating **Galt** directly inside **Neovim (`Kickstart.nvim`)**, the native **`galt chat`** REPL, and **OpenCode** (wired over MCP to local **InsightForge** GPUs and the **OpenRouter** Quota-Shield).

---

## Table of Contents
1. [Kickstart.nvim Setup & Configuration](#1-kickstartnvim-setup--configuration)
2. [Automatic Filetype -> Cartridge Tag Inference](#2-automatic-filetype---cartridge-tag-inference)
3. [Quick-Reference Cheat Sheet: `<leader>a` Keymaps & `:Galt*` Commands](#3-quick-reference-cheat-sheet-leadera-keymaps--galt-commands)
4. [`galt chat` Interactive REPL Slash-Command Cheat Sheet](#4-galt-chat-interactive-repl-slash-command-cheat-sheet)
5. [4-Tier Routing & Quota-Shield Guide (`<leader>ap`)](#5-4-tier-routing--quota-shield-guide-leaderap)
6. [5 Progressive Hands-On Training Exercises](#6-5-progressive-hands-on-training-exercises)
   - [Exercise 1: Visual-Selection Function Refactor + Live `gitsigns` Diff Review](#exercise-1-visual-selection-function-refactor--live-gitsigns-diff-review)
   - [Exercise 2: Creating a Brand-New Standalone Go CLI From Scratch (`<leader>an`)](#exercise-2-creating-a-brand-new-standalone-go-cli-from-scratch-leaderan)
   - [Exercise 3: Multi-File Project Build With the 3-Tier DAG Batcher (`<leader>ab`)](#exercise-3-multi-file-project-build-with-the-3-tier-dag-batcher-leaderab)
   - [Exercise 4: Split-Pane Pairing With `galt chat` (`<leader>ac`) & OpenCode (`<leader>ao`)](#exercise-4-split-pane-pairing-with-galt-chat-leaderac--opencode-leaderao)
   - [Exercise 5: Training & Promoting Your First Custom QLoRA Cartridge](#exercise-5-training--promoting-your-first-custom-qlora-cartridge)
7. [Portability: 3 Commands to Mirror onto `workstation-b`](#7-portability-3-commands-to-mirror-onto-workstation-b)

---

## 1. Kickstart.nvim Setup & Configuration

Galt's Neovim plugin (`contrib/nvim/`) is **100% pure Lua with zero external plugin dependencies** (built on Neovim 0.10+/0.13's native `vim.system`, `vim.fs.root`, `vim.ui.input`, `vim.ui.select`, and `nvim_open_win`). When `which-key.nvim` v3 and `gitsigns.nvim` are present (standard in Kickstart.nvim), Galt automatically registers the `<leader>a` (`[G]alt`) menu group and refreshes live gutter diff hunks as soon as async edits land on disk.

### `~/.config/nvim/lua/custom/plugins/galt.lua`

```lua
return {
  dir = '/home/operator/repos/galt/contrib/nvim',
  name = 'galt.nvim',
  lazy = false,
  config = function()
    require('galt').setup({
      -- Auto-resolves `galt` on $PATH -> ~/.local/bin/galt -> repo ./bin/galt
      -- and reads ~/.config/galt/{providers.yaml,.env,store.db,cartridges/} by default!
      bin = nil,
      cartridges_dir = nil,
      env_file = nil,

      -- Routing mode: 'auto' | 'auto_no_shield' | 'insightforge_local' | 'metered' | 'architect' | '<provider_id>'
      provider = 'auto',
      no_shield = false,            -- Per-session toggle: skip OpenRouter (Local $0 -> Frontier CLI)
      auto_escalate_repeats = true, -- Auto-escalate reverted or repeated unsatisfactory edits to Frontier
      auto_escalate_streak = 2,     -- Consecutive dissatisfaction edit prompts before Frontier escalation
      model = '',                   -- Optional model override (e.g. 'qwen3.6:35b' for dual-GPU auto-lease)

      -- Verification, Two-Tier command execution & context pruning defaults
      verify = true,
      sandbox = 'none',    -- 'none' | 'docker' | 'podman'
      shell = 'off',       -- 'off' (mid-loop Cartridge run_verification only) | 'sandbox' | 'prompt' | 'auto'
      review = 'off',      -- 'off' (on-demand /review) | 'tier-up' | 'local' | 'local:gemma4:26b' | 'metered' | 'architect'
      capture_recipe = false,
      prune_budget = 4096,

      -- Right-hand vertical terminal split width (38% of editor columns)
      split_width = 0.38,
      register_keymaps = true,
    })
  end,
}
```

Ensure uncommented `import = 'custom.plugins'` is active inside `~/.config/nvim/init.lua` (Kickstart's standard custom plugins hook).

---

## 2. Automatic Filetype -> Cartridge Tag Inference

Whenever you run `<leader>ae`, `<leader>ac`, `<leader>as`, or `<leader>av`, `require('galt').detect_tag(bufnr)` inspects the active buffer's filename, path, and `filetype` to pick the matching domain Cartridge automatically:

| Buffer Filename / Path / Filetype | Inferred `capability_tag` | Default Verification Gate (`--verify`) |
| :--- | :--- | :--- |
| `mise.toml`, `.mise.toml`, `mise.*.toml` | `ops:mise` | `mise tasks ls` |
| `Dockerfile*`, `Containerfile*`, `docker-compose*.yml`, `compose*.yaml` | `ops:containers` | `docker compose config -q` |
| `*.go`, `go.mod`, `go.sum` (`ft=go`, `gomod`) | `lang:go` | `go vet ./...` + `go test -race ./...` |
| `*.py`, `pyproject.toml` (`ft=python`) | `lang:python` | `python3 -m compileall -q .` + `unittest` |
| `*.rs`, `Cargo.toml` (`ft=rust`) | `lang:rust` | `cargo check` + `cargo clippy` + `cargo test` |
| `*.jsonnet`, `*.libsonnet`, `jsonnetfile.json` | `k8s:tanka` | `jsonnetfmt --test` / `tk eval` |
| `*.tf`, `*.tfvars`, `*.hcl` (`ft=terraform`, `hcl`) | `iac:opentofu` | `tofu fmt -check -recursive` + `tofu validate` |
| `ft=yaml.ansible`, `site.yml`, `ansible.cfg`, `inventory.*`, `playbooks/*`, `roles/*`, `group_vars/*`, `host_vars/*` | `config:ansible` | `ansible-playbook --syntax-check` + host match check |
| `*.sh`, `*.bash`, `*.zsh`, `*.service`, `*.timer` | `ops:linux` | `bash -n` syntax check |
| `*.mmd`, `*.mermaid`, `*.d2`, `*.dot`, `*.gv` | `arch:diagrams` | Line-accurate `render_diagram` DSL + XML/PNG validation |
| *(Any other buffer)* | `lang:go` *(fallback)* | `go vet ./...` + `go test -race ./...` |

Workspace root detection (`require('galt').detect_root(bufnr)`) walks upward from the current buffer looking for `.git`, `go.mod`, `mise.toml`, `pyproject.toml`, `Cargo.toml`, or `jsonnetfile.json`, falling back to `getcwd()`.

---

## 3. Quick-Reference Cheat Sheet: `<leader>a` Keymaps & `:Galt*` Commands

*(In Kickstart.nvim, `<leader>` is `<Space>`. Press `<Space>a` and wait 300ms to see the interactive `which-key` popup.)*

| Keymap | Mode(s) | Ex Command | What It Does |
| :--- | :---: | :--- | :--- |
| `<leader>ae` | `n`, `x` | `:GaltEdit [prompt]` | **Edit file or visual selection** asynchronously. In Visual mode (`v` / `V`), captures exact selected lines + relative file path and prepends them to your prompt. Auto-reloads edited buffers, refreshes `gitsigns`, and auto-escalates to Frontier if you reverted the prior non-frontier edit or hit repeated unsatisfactory attempts. |
| `<leader>aE` | `n`, `x` | `:GaltEscalate [feedback]` | **Escalate undesirable result to Frontier Architect** (`--provider auto --tier architect --no-shield`) — even when unit tests passed! Re-runs your last `:GaltEdit` / `:GaltVerify!` task on Frontier with optional feedback (or runs a Visual selection directly on Frontier). |
| `<leader>an` | `n` | `:GaltNew [dir tag prompt]` | **3-step new project wizard** (`1. Target dir`, `2. Cartridge tag`, `3. Program spec`). Creates directory, scaffolds & verifies code in background, runs `:tcd <dir>`, and opens generated source files in buffers. |
| `<leader>ab` | `n` | `:GaltBatch [goal]` | **3-Tier Hierarchical DAG Batcher.** Decomposes a multi-file goal into topological levels, running `$0` local units and coalescing disjoint frontier units to save CLI cold-start tokens. |
| `<leader>ac` | `n` | `:GaltChat[!]` | **Toggle right-hand `galt chat` REPL split** (38% width) rooted at workspace with detected Cartridge tag. Hiding with `<leader>ac` preserves live session state; `:GaltChat!` restarts fresh. |
| `<leader>ao` | `n` | `:GaltOpenCode[!]` | **Toggle right-hand OpenCode split** via `contrib/opencode/run-opencode.sh` (uses native `opencode` or clean-host Docker fallback automatically), wired to InsightForge, OpenRouter, and Galt MCP. |
| `<leader>ap` | `n` | `:GaltProvider [mode]` | **Switch routing & Quota-Shield mode** on the fly (`auto`, `auto_no_shield`, `insightforge_local`, `metered`, `architect`). |
| *(Ex cmd)* | `n` | `:GaltShield [on\|off\|toggle\|status]` | **Toggle per-session OpenRouter Quota-Shield bypass** without editing `~/.config/galt/providers.yaml` (`off` = `$0` Local -> Frontier CLI, skipping OpenRouter). |
| `<leader>aS` | `n` | `:GaltSandbox [mode]` | **Switch verification sandbox** (`none`, `docker`, or `podman` air-gapped `--network=none` staging containers). |
| `<leader>ax` | `n` | `:GaltShell [mode]` | **Switch Two-Tier command execution mode** (`off` = deterministic mid-loop `run_verification` only; `sandbox` = air-gapped `--network=none` container `run_command`; `prompt` = guardrailed host `run_command` with `[y/n/p/b]` + inline steering feedback in `:GaltChat`; `auto` = autonomous guardrailed host `run_command`). |
| `<leader>ar` | `n` | `:GaltReview [mode]` | **Configure 3-verdict post-turn peer review** (`off`, `tier-up`, `local`, `local:gemma4:26b`, `metered`, `architect`). Reviewer audits a saved text Review Brief and returns `PASS`, `REVISE` (1 local Worker fix pass), or `ESCALATE` (stronger model takes over). |
| `<leader>as` | `n` | `:GaltSearch [query]` | **Search hybrid `FTS5` + `sqlite-vec` recipe cache** (defaults to word under cursor `<cword>` filtered by detected Cartridge tag). |
| `<leader>av` | `n` | `:GaltVerify[!]` | **Verify Cartridge routing & provenance** (dry-run preview by default; run `:GaltVerify!` or `:GaltVerify <prompt>` to have the Cartridge specialist run & fix failing checks). |
| `<leader>aP` | `n` | `:GaltPrune [query]` | **Preview AST & git-diff context skeletonizer** within `prune_budget` tokens for the active file and workspace. |
| `<leader>ai` | `n` | `:GaltProviders` (`:GaltStatus`) | **Inspect live provider status**, subscription CLI expiry dates, and monthly OpenRouter spend/cap headroom. |
| *(Ex cmd)* | `n` | `:GaltVersion` | **Inspect `galt.nvim` plugin version + `galt version --json` CLI metadata**, flagging any SemVer floor mismatch or `store.db` schema skew. |
| `<leader>al` | `n` | `:GaltLast` | **Reopen the last floating Markdown report** (`q` or `<Esc>` closes any Galt floating window). |

---

## 4. `galt chat` Interactive REPL Slash-Command Cheat Sheet

You can run `galt chat` standalone in any terminal (`galt chat --work-dir . --tag lang:go`) or inside Neovim's right-hand split via `<leader>ac`. On interactive terminals, `galt chat` automatically pre-loads your local GPU model into VRAM and pre-warms the Cartridge system+tools KV-cache prefix **before** showing the `galt [...]>` prompt (pass `--no-warmup` to skip, or press `Ctrl-C` during warmup), pops up a **live interactive `/` slash-command & argument picker** (type `/` to filter commands, or hit `<Space>` after `/model `, `/provider `, `/tag `, `/verify `, `/shield ` to browse and filter choices with `↑`/`↓` + `Tab`/`Enter`), and lets you **type follow-up prompts while a turn is running** to queue them automatically (or `/stop` / `/interrupt <new prompt>` to redirect mid-turn). Multi-turn conversation state, workspace tool calls (`read_file`, `write_file`, `edit_file`, `list_dir`, `search_text`), and KV-cache prefixes persist across turns.

| Slash Command | Purpose & Example |
| :--- | :--- |
| `/help` | List all interactive REPL slash commands and current session bindings. |
| `/version` | Print Galt build version, Cartridge `apiVersion`, MCP protocol version, and active SQLite schema version. |
| `/status` | Print active workspace directory, Cartridge tag, provider/tier, model, verification sandbox, turn count, and estimated context token usage. |
| `/tag <capability_tag>` | Switch active domain Cartridge mid-session (e.g. `/tag k8s:tanka`, `/tag ops:mise`, `/tag lang:go`). |
| `/provider <mode\|id>` | Switch routing target on the fly: `/provider auto`, `/provider auto_no_shield` (bypass OpenRouter), `/provider local`, `/provider metered` (`openrouter`), `/provider architect`, vendor aliases (`/provider chatgpt`, `/provider claude`, `/provider gemini`, `/provider cursor`), or an explicit ID (`/provider chatgpt_cli`, `/provider chatgpt_api`). |
| `/key [status\|set <vendor> <key>\|clear]` | Inspect or inject **ephemeral in-memory BYOK API keys** for the current session (`chatgpt`, `anthropic`, `gemini`, `cursor`, `grok`, `openrouter`) with zero disk persistence and masked status output. |
| `/shield [on\|off\|status]` | Toggle the OpenRouter Quota-Shield per session (`/shield off` skips OpenRouter and escalates `$0` Local directly to Frontier CLI when you have plenty of subscription quota). |
| `/escalate [feedback \| --streak <n\|off>]` | Immediately re-run the last undesirable non-frontier turn on **Frontier Architect** (even if `verify=passed`!), replacing the rejected reply in history while enforcing ADR-001 `Proprietary-NoTrain` lineage taint. Use `/escalate --streak <n\|off>` to tune automatic dissatisfaction escalation (default `2`). |
| `/model <tag\|default>` | Override or reset the active `TurnCompleter` model (e.g. `/model qwen3.6:35b` to trigger InsightForge dual-GPU auto-lease, or `/model default`). |
| `/verify [on\|off\|none\|docker\|podman]` | Toggle post-turn deterministic Cartridge verification or switch container isolation (e.g. `/verify docker`, `/verify off`). |
| `/shell [off\|sandbox\|prompt\|auto\|reset\|status]` | Switch Two-Tier command execution mode per session: `off` *(default — model still gets mid-loop Cartridge `run_verification`, zero arbitrary shell, `trainable=true`)*, `sandbox` *(adds `run_command` inside an air-gapped `--network=none --cap-drop=ALL` container)*, `prompt` *(adds guardrailed host `run_command` with `[y]es / [n]o [feedback] / [p]refix allow / [b]lock [feedback]` — or type bare free-text feedback at the prompt to deny & steer the model)*, `auto` *(enforces 100% of Clean-Host/VM/Docker/path guardrails autonomously without stdin prompts)*, or `reset` *(clears approved/blocked session prefixes)*. |
| `/mode [shadow\|apply\|status]` | Toggle **read-only Shadow Mode** (`shadow` stages all proposed edits in memory with `0` disk writes, applies deterministic pre-flight & tool-layer pattern scrubbing + credential-file read blocking, previews a unified diff, pauses at `Decision [APPROVE / REJECT / ESCALATE]:`, and snapshots a pre-image rollback checkpoint before writing) vs direct workspace writes (`apply`). |
| `/undo [--list\|<checkpoint_id>\|--force]` | Revert the most recent approved Shadow Mode checkpoint in the active workspace (verifies post-approval SHA-256 against manual drift before restoring pre-image bytes or removing newly created files). |
| `/diagram <out.svg\|.png> <DSL \| @file>` | Deterministically compile an engineering diagram (Mermaid `sequenceDiagram`/`flowchart`/`erDiagram`/`stateDiagram`, Terrastruct `D2`, Graphviz `DOT`, or sanitized `SVG`) via InsightForge `/v1/diagrams/render` with zero-CGO built-in fallback. |
| `/image <out.png> <visual prompt>` | Generate a raster illustration or UI visual mockup via InsightForge ComfyUI GPU-1 or OpenAI/ChatGPT BYOK `/v1/images/generations`. |
| `/review [tier-up\|local[:model]\|auto\|off\|status]` | Run 3-verdict peer review over a saved text Review Brief (`~/.config/galt/reviews/`): `tier-up` *(OpenRouter ~$0.002 -> Frontier CLI fallback; Worker stays hot in VRAM)*, `local` / `local:gemma4:26b` *(`$0` VRAM swap, `trainable=true`)*, `auto [target]` *(enable automatic 1-round post-turn review on file-modifying turns)*, or `off`. Reviewer returns `PASS`, `REVISE` *(Worker applies punch-list + verifies)*, or `ESCALATE` *(stronger tier takes over automatically)*. |
| `/prune [query]` | Run deterministic AST + `git diff HEAD` context pruning on `--work-dir` and inspect packed slices & token budget usage. |
| `/search <query>` | Query the hybrid `FTS5` + `sqlite-vec` clean-room recipe cache for the active Cartridge tag (e.g. `/search exponential backoff`). |
| `/new <dir> <tag> <prompt>` | Scaffold and verify a brand-new project directory directly from the REPL (e.g. `/new ~/Projects/cidrcheck lang:go Build CIDR overlap CLI + tests`). |
| `/batch <goal>` | Trigger the 3-Tier Hierarchical DAG Batcher on `--work-dir` for cross-file engineering goals. |
| `/capture [title]` | Promote the last verified clean-room turn into your hybrid recipe cache (with optional custom recipe title). |
| `/queue` | List follow-up prompts/commands you typed while the current turn was running. |
| `/drop [all\|<index>]` | Remove a specific queued follow-up item or clear the entire follow-up queue. |
| `/interrupt [new prompt]` | Immediately cancel the currently running turn (and optionally pivot straight into `[new prompt]`). |
| `/stop` | Immediately cancel the currently running turn and return to the prompt (`Ctrl-C` also cancels the active turn). |
| `/compact [status\|detect\|budget <tokens\|auto>]` | Condense older history while preserving bytes `0..N` of the KV-cache system prefix, inspect the active model's live detected context window (`status` / `detect`), or pin/reset the session compaction token ceiling (`budget 49152` / `budget auto`). |
| `/clear` | Clear multi-turn conversation history and start a fresh KV-cache session without leaving the REPL. |
| `/exit` (or `/quit`) | Cleanly close the `galt chat` session (also `<Ctrl-D>` on an empty prompt). |

---

## 5. 4-Tier Routing & Quota-Shield Guide (`<leader>ap`)

Pressing `<leader>ap` (`:GaltProvider`) lets you choose exactly how Galt balances **$0 local GPUs**, **pennies-per-task MoE cloud burst**, **frontier subscription quotas**, and **ADR-001 clean-room training eligibility**:

```
  [Tier 1: Local $0]           InsightForge RTX 5070 Ti + 4070 Ti Super (qwen3.8:27b / qwen3.6:35b)
         │                     -> Apache-2.0 clean-room, trainable = true, $0 marginal cost
         ▼ (only if local fails verification & auto-escalation enabled)
  [Tier 2: Metered ~$0.002]    OpenRouter Quota-Shield (deepseek/deepseek-chat MoE, hard monthly_cap_usd)
         │                     -> Preserves multi-turn agent loop + verification; protects 5-hr CLI windows!
         ▼ (only if metered disabled/capped or verification still fails)
  [Tier 3: Escalated CLI]      Frontier Subscription CLI (claude_cli / cursor_agent / google_agy)
                               -> Amortized TaskDelegator fallback for hardest architectural edge cases
```

### When to Pick Each Mode in `<leader>ap`

| `<leader>ap` Mode | CLI Flags Passed | Cost | `trainable` (ADR-001) | Best Used When... |
| :--- | :--- | :---: | :---: | :--- |
| **`1. auto`** *(Default)* | `--provider auto --tier local` | `$0` (90%+ of tasks), `~$0.002` burst | `true` when local passes; `false` if escalated | **Daily driver.** Local `qwen3.8:27b` executes & verifies first; OpenRouter DeepSeek-V3 catches tricky edge cases for ~$0.002 before touching frontier CLI quotas. |
| **`2. auto_no_shield`** | `--provider auto --tier local --no-shield` | `$0` local -> subscription CLI | `true` when local passes; `false` if escalated | **Plenty of Frontier CLI quota left.** Runs `$0` local InsightForge first and skips OpenRouter completely on escalation (`Local $0 -> Claude / Cursor / agy`). Also toggleable via `:GaltShield off`, `/shield off`, or `--no-shield`. |
| **`3. insightforge_local`** | `--provider insightforge_local` | **Strictly `$0`** | **Always `true`** (on verified pass) | **Dataset harvesting & air-gapped privacy.** Guarantees zero data leaves your LAN and 100% of verified runs qualify for `galt cartridge train` QLoRA fine-tuning. |
| **`4. metered`** | `--provider auto --tier metered` | `~$0.002` / task (hard-capped) | `false` (`Proprietary-NoTrain`) | **Heavy codegen without burning Claude/Cursor limits.** Routes directly to `deepseek/deepseek-chat` with Galt's full local file loop + verification gates. |
| **`5. architect`** | `--provider auto --tier architect` | Amortized subscription | `false` (`Proprietary-NoTrain`) | **Ambiguous cross-cutting architecture** or gnarly multi-package concurrency audits where you want frontier reasoning immediately. |

### Semantic / Undesirable-Result Escalation (Even When Tests Pass!)

Unit tests passing (`verify=passed`) does not always mean a local or OpenRouter model solved your problem the right way. Galt provides **both automatic and 1-action Frontier rescue** without changing your default session routing mode for subsequent tasks:

1. **In Neovim (`<leader>aE` & Automatic Revert / Pushback Detection):**
   - **1-Keystroke Rescue (`<leader>aE` / `:GaltEscalate [feedback]`):** If a local or OpenRouter `:GaltEdit` passes verification (`PASS`) yet looks wrong, optionally undo/revert the hunk (`u` + `:w` or `<leader>hr`) and press **`<Space>aE`**. Enter optional feedback on what it missed (or press `<Enter>` to re-run as-is) — Galt dispatches the task straight to Frontier (`--provider auto --tier architect --no-shield`).
   - **Automatic Buffer-Revert & Dissatisfaction Detection on `<leader>ae`:** `galt.nvim` hashes the target buffer (SHA-256) before and after every non-frontier `:GaltEdit`. If you **revert/undo** the file back to its pre-edit bytes and run `<Space>ae` again on that file — or if you submit consecutive dissatisfaction prompts (`"Still wrong..."`, `"Doesn't work as expected..."`, `"Passes tests but..."`) — `galt.nvim` automatically escalates that edit to Frontier Architect with a `[Galt] Auto-escalating ... to Frontier Architect` notice!
2. **In `galt chat` (`/escalate` & Automatic Dissatisfaction-Streak Escalation):**
   - **1-Command Rescue (`/escalate [optional feedback]`):** Immediately re-executes the previous non-frontier turn on Frontier Architect, folds the rejected output + your feedback into the Frontier `TaskBrief`, replaces the rejected assistant reply in session history, and preserves your default `/provider` for future prompts.
   - **Automatic Consecutive Dissatisfaction Detector (`--auto-escalate-streak 2`):** When a local or OpenRouter model keeps returning bad results across `2` consecutive turns (whether via verification failures **or** user pushback on turns where `verify=passed`), `galt chat` prints `[auto-escalate] ... escalating this turn to frontier architect` and routes that turn directly to Frontier. Tune or disable anytime per session via `/escalate --streak <n|off>`.
   - **ADR-001 Clean-Room Integrity:** Any turn escalated to Frontier records `ParentExecutionID` + `Proprietary-NoTrain` lineage taint on the session so subsequent local refinements cannot launder frontier-assisted code into `trainable=true` QLoRA datasets until `/clear` (or `/tag <tag> --clear`).

> **Enabling the OpenRouter Quota-Shield:** Place your key in `~/.openRouterApi` (`0600`, e.g. `export OPENROUTER_API_KEY="sk-or-v1-..."`) or Galt's `.env`, then set `enabled: true` and `monthly_cap_usd: 5.00` under `id: openrouter` in `~/.config/galt/providers.yaml`. Check live headroom anytime in Neovim with `<leader>ai`.

### Workstation Policy, Custom `trainable` Models & Live Auto-Compaction (`~/.config/galt/policy.yaml`)

`galt init` creates `~/.config/galt/policy.yaml` (see [configs/policy.example.yaml](configs/policy.example.yaml)) so workstation guardrails, context compaction ceilings, and open-weight model license rules are 100% configurable without modifying Go code:

1. **Externalized Shell Guardrails (`shell` + optional repo `<work_dir>/.galt/policy.yaml`):**
   - Built-in defaults remain completely generic (`clean_host_protection: true`, privilege-escalation & destructive `docker system prune -a` / `--volumes` blocks, and `protected_infra_targets: ["prod", "production"]`).
   - Add workstation-specific VM or cluster names under `shell.protected_vm_patterns` (supports `*`, `?`, `[a-f]` globs) and `shell.protected_infra_targets`. Any repository can also check in `.galt/policy.yaml` to add **stricter** shell rules (never weaken `clean_host_protection` or inject `trainable_models`).
2. **Configurable `trainable` Open-Weight Models (`provenance.trainable_models` / `restricted_models`):**
   - Authorize newly released open-weight models or your own custom fine-tunes (`Apache-2.0`, `MIT`, or `CC0-1.0`) across all 3 ADR-001 layers (`router.Plan`, SQLite `RecordExecution` / `UpsertRecipe`, and `forge` SFT/DPO attestation) using exact tags, family prefixes, or `*` globs — while proprietary providers (`openrouter`, `subscription_cli`) and proprietary-tainted lineages remain permanently `trainable=false`.
3. **Live Context-Window Detection & Auto-Scaling Compaction (`compaction` + `galt providers detect-context`):**
   - When `compaction.default_budget_tokens: 0` (the default), both `galt chat` and `galt run --agent` probe your active HTTP backend (`InsightForge /v1/tokenizer`, `OpenAI/vLLM/SGLang/LM Studio/OpenRouter /v1/models`, `llama-server /props`, `Ollama /api/show`), honor dual-GPU `auto_lease` context windows automatically, and set the compaction ceiling to `~68–72%` of effective `num_ctx` (clamped by `min_auto_budget_tokens` / `max_auto_budget_tokens`).
   - Switching `/model` or `/provider` inside `galt chat` re-scales the session compaction ceiling dynamically (unless pinned via `--compaction-budget` or `/compact budget <tokens>`).
   - Inspect live context windows and optionally persist `model_context_windows` into `providers.yaml` (preserving YAML comments) anytime:
     ```bash
     galt providers detect-context --all-models
     galt providers detect-context --all-models --write
     ```
4. **Dual-Mode Personal Subscription CLIs vs. Commercial BYOK ("Bring Your Own Key") Mode:**
   - **Personal / Pilot / PoC Default (`commercial_mode: false`):** Keeps all local subscription CLIs active (`google_agy`, `cursor_agent`, `claude_cli`, and **`chatgpt_cli`** via OpenAI's `codex exec --full-auto --ephemeral --json` authenticated with your ChatGPT Plus/Pro/Team login).
   - **Commercial BYOK Product Mode (`commercial_mode: true` + `byok: true`, [configs/providers.commercial.example.yaml](configs/providers.commercial.example.yaml)):** Hard-blocks all consumer `subscription_cli` subprocesses and shifts cloud tiers strictly to **user-supplied BYOK keys** (zero resold subscriptions through you; `monthly_cap_usd: 0.0` bills the user's own vendor account directly, with optional personal spend caps when `monthly_cap_usd > 0`):
     - **ChatGPT / OpenAI Platform (`chatgpt_api`, `api_format: openai_compat`)** — `OPENAI_API_KEY` or `CHATGPT_API_KEY` (`gpt-5`, `gpt-4.1`, `gpt-4o`, `o3`/`o4-mini` `max_completion_tokens` aware).
     - **Anthropic Claude (`anthropic_api`, `api_format: anthropic_messages`)** — `ANTHROPIC_API_KEY` (`/v1/messages` with `cache_control` ephemeral prompt caching & `/v1/messages/count_tokens`).
     - **Google Gemini (`google_gemini_api`, `api_format: google_gemini`)** — `GEMINI_API_KEY` (`/v1beta/models/{m}:generateContent` & `:countTokens`).
     - **xAI Grok / DeepSeek / OpenRouter (`api_format: openai_compat`)** — `XAI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`.
     - **Cursor Cloud Agents (`cursor_cloud_api`, `api_format: cursor_cloud_agents`)** — `CURSOR_API_KEY` (`api.cursor.com/v0/agents` remote-VM `TaskDelegator`).
   - **Managing BYOK Keys:**
     ```bash
     # Persist user's own BYOK key locally in ~/.config/galt/.env (0600, masked output, no shell-history leak):
     printf '%s\n' "$OPENAI_API_KEY" | galt auth set chatgpt --stdin
     galt auth status
     galt auth unset chatgpt
     ```
     *(Or inject per-request/per-session in memory with zero disk persistence via `/key set chatgpt <key>` in `galt chat` or `providers.WithBYOKKeys(ctx, keys)` in Go.)*

---

## 6. 5 Progressive Hands-On Training Exercises

Work through these five exercises in order (~25 minutes total) to build muscle memory across every Galt workflow.

---

### Exercise 1: Visual-Selection Function Refactor + Live `gitsigns` Diff Review

**Goal:** Highlight a single function in Neovim, ask your `$0` local Go Cartridge specialist to refactor it and add edge-case handling, and review/accept/revert individual hunks with `gitsigns` — without freezing your editor for a single millisecond.

1. Open any scratch or project Go file in Neovim:
   ```bash
   mkdir -p /tmp/galt-ex1 && cd /tmp/galt-ex1
   go mod init example.com/ex1
   cat > parse.go << 'EOF'
   package ex1

   import "strconv"

   func ParsePort(raw string) int {
   	p, _ := strconv.Atoi(raw)
   	return p
   }
   EOF
   git init -q && git add . && git commit -q -m "seed ParsePort"
   nvim parse.go
   ```
2. Move your cursor onto `func ParsePort`, press **`V`** (linewise Visual mode), and highlight the 4 lines of `ParsePort`.
3. Press **`<Space>ae`** (`<leader>ae`). Notice the prompt automatically shows `[Galt lang:go | parse.go:5-8] Edit prompt: `.
4. Type:
   ```text
   Return (uint16, error) rejecting empty strings, non-numeric input, and ports outside 1..65535 with wrapped sentinel errors, and create parse_test.go with table-driven tests.
   ```
   and press `<Enter>`.
5. **Keep moving your cursor or browsing other files!** `vim.system` runs `galt run --tag lang:go --agent --verify` asynchronously in the background.
6. When the `[Galt] GaltEdit ... finished: PASS` floating report pops up:
   - Inspect the routing decision (`insightforge_local` / `qwen3.8:27b`), verification status (`verified_pass=true`), and provenance (`license=Apache-2.0 trainable=true`).
   - Press **`q`** to dismiss the float (you can press **`<Space>al`** anytime to bring it back!).
7. Notice `parse.go` has already reloaded cleanly with `gitsigns` markers in the sign column:
   - Press **`]c`** / **`[c`** to jump between changed hunks.
   - Press **`<Space>hp`** to preview the inline git diff hunk, **`<Space>hr`** to revert an unwanted hunk, or `:e parse_test.go` to inspect the generated table-driven test file!

---

### Exercise 2: Creating a Brand-New Standalone Go CLI From Scratch (`<leader>an`)

**Goal:** Build and verify a brand-new standalone tool in a fresh directory without leaving your current Neovim session.

1. From anywhere inside Neovim, press **`<Space>an`** (`:GaltNew`).
2. Step through the 3 interactive prompts:
   - **`[GaltNew 1/3] Target directory:`** `~/Projects/galt-cidrprobe`
   - **`[GaltNew 2/3] Cartridge tag:`** `lang:go` *(pre-filled — just press `<Enter>`)*
   - **`[GaltNew 3/3] Program specification:`**
     ```text
     Initialize go.mod (module github.com/example/galt-cidrprobe) and create a zero-dependency Go CLI (cmd/cidrprobe/main.go + internal/cidr/cidr.go + cidr_test.go) that parses an IPv4 CIDR block, prints usable host count, first/last usable IP, and checks whether a candidate IP belongs to the subnet, with table-driven unit tests.
     ```
3. Wait for the async notification & floating verification report (`go vet ./...` + `go test -race ./...` executed automatically inside `~/Projects/galt-cidrprobe`), then press **`q`** to close the float.
4. Notice what Galt's Neovim callback already did for you:
   - Switched your active tab's working directory (`:pwd` now shows `/home/operator/Projects/galt-cidrprobe`).
   - Opened the primary generated `.go` source file in your current window and added all sibling `.go` files to your buffer list (`:ls` or `<Space><Space>` in Kickstart Telescope buffers!).

*(Tip: You can also invoke `:GaltNew` in one line without prompts: `:GaltNew ~/Projects/cidrprobe lang:go Create a CIDR subnet calculator package with tests`.)*

---

### Exercise 3: Multi-File Project Build With the 3-Tier DAG Batcher (`<leader>ab`)

**Goal:** Decompose a cross-file feature into a dependency DAG (`Architect -> Pruner/Batcher -> Worker`) so independent files build on `$0` local GPUs and any frontier units coalesce into file-disjoint batches.

1. Inside `~/Projects/galt-cidrprobe` (from Exercise 2), press **`<Space>ab`** (`:GaltBatch`).
2. At `[GaltBatch | galt-cidrprobe] Multi-file engineering goal:`, enter:
   ```text
   Add JSON output formatting (--json flag) in internal/format/json.go with unit tests, add a mise.toml with build and test tasks, and wire --json into cmd/cidrprobe/main.go.
   ```
3. When the floating **Hierarchical Batch Plan** report opens, read the three sections:
   - **DAG Levels:** Level 0 (`internal/format/json.go` + `mise.toml` — file-disjoint, independent) runs before Level 1 (`cmd/cidrprobe/main.go`, which depends on `internal/format`).
   - **Execution & Amortization Summary:** Shows total prompt/cached/output tokens and exact frontier CLI cold-start tokens saved by coalescing disjoint work units.
   - **Per-Unit Provenance Table:** Lists `LEVEL`, `UNIT`, `TAG` (`lang:go`, `ops:mise`), `PROVIDER`, `VERIFY`, `LICENSE`, and `TRAINABLE` for every work unit.
4. Press **`q`** to close the report and `<Space><Space>` (or `:bnext`) to inspect the newly created and updated files.

---

### Exercise 4: Split-Pane Pairing With `galt chat` (`<leader>ac`) & OpenCode (`<leader>ao`)

**Goal:** Pair interactively in a 38% right-hand split while watching your left-hand code buffers update live on every turn.

#### Part A: Native Zero-CGO `galt chat` Split (`<leader>ac`)
1. Open `internal/cidr/cidr.go` in your main left-hand buffer.
2. Press **`<Space>ac`**. A 38% right-hand vertical terminal split opens running `galt chat --work-dir ... --tag lang:go` directly in Terminal-Insert mode.
3. Inside `galt chat`, try:
   ```text
   /status
   /search error wrapping
   Add an Overlaps(cidrA, cidrB string) (bool, error) function to internal/cidr/cidr.go and add overlap test cases to internal/cidr/cidr_test.go.
   ```
4. Press **`<Ctrl-w>h`** from inside the chat split! Look at the built-in terminal mapping: `<C-w>h` automatically exits Terminal-Insert mode, runs `:checktime`, jumps your cursor back to `internal/cidr/cidr.go` on the left, and highlights the brand-new `Overlaps` function with `gitsigns` green diff bars!
5. Press **`<Space>ac`** in Normal mode to **hide** the chat split while you code full-screen, then press **`<Space>ac`** again to pop the **exact same live chat session** right back open with full multi-turn KV-cache history intact!

#### Part B: OpenCode + Galt MCP Split (`<leader>ao`)
1. Press **`<Space>ao`** (`:GaltOpenCode`).
   - `contrib/opencode/run-opencode.sh` loads `~/.openRouterApi` and `.env` silently, launching native `opencode` (if installed) or transparently spinning up the clean-host `galt-opencode-e2e:local` container attached to an ephemeral Bearer-authenticated loopback `galt mcp serve --transport http` daemon.
2. Inside OpenCode, ask it to use Galt's four MCP tools (`galt_providers_status`, `galt_cache_search`, `galt_prune_context`, `galt_run_specialist`) to inspect your workspace and delegate bounded sub-tasks to local `$0` Cartridges while you keep editing on the left!

---

### Exercise 5: Training & Promoting Your First Custom QLoRA Cartridge

**Goal:** Turn your accumulated verified clean-room runs into a domain-specialized `.gguf` QLoRA adapter on a local CUDA workstation — gated by deterministic A/B evaluation (`Evaluator.RunSuite`) so an adapter is **never** promoted unless it beats or matches the baseline with zero regressions.

1. **Scaffold & Load a Custom Clean-Room Cartridge:**
   ```bash
   cd /home/operator/repos/galt
   ./bin/galt cartridge init ./cartridges/net-audit --tag net:audit --socket qwen3.5-9b-apache2
   # Customize ./cartridges/net-audit/system.md, verification commands, and eval/cases.yaml
   ./bin/galt cartridge load ./cartridges/net-audit
   ```
2. **Accumulate Verified Clean-Room Training Runs (`trainable = true`):**
   - In Neovim, switch strictly to `$0` local GPUs via **`<Space>ap`** -> **`2. insightforge_local`**, and enable recipe capture (`:lua require('galt').config.capture_recipe = true`, or pass `--capture-recipe` on the CLI):
   ```bash
   ./bin/galt run \
     --tag net:audit \
     --provider insightforge_local \
     --agent \
     --work-dir ~/Projects/galt-cidrprobe \
     --verify \
     --capture-recipe \
     --prompt "Add RFC1918 / RFC6598 private range classification helper and unit tests"
   ```
   *(Every run that passes required deterministic verification on `insightforge_local` is stored in SQLite with `tos_class='open_permissive'`, `proprietary_lineage=0`, `verified_pass=1`, `trainable=1`.)*
3. **Preview & Run the Clean-Host Dockerized QLoRA Forge + Promotion Gate:**
   ```bash
   # Dry-run first: exports attested ChatML shard, verifies SHA-256 attestation.json,
   # and prints the hardened --gpus all --cap-drop=ALL Docker training command:
   ./bin/galt cartridge train ./cartridges/net-audit --dry-run

   # Live QLoRA fine-tune -> GGUF conversion -> binary GGUF magic/version check ->
   # deterministic Evaluator.RunSuite (--compare-baseline) -> automatic promotion:
   ./bin/galt cartridge train ./cartridges/net-audit --promote
   ```
   - Only if the `.gguf` adapter passes binary GGUF v2/v3 validation (`O_NOFOLLOW`) **and** achieves zero regressions in `Evaluator.RunSuite` does Galt surgically update `cartridge.yaml` (`runtime.mode: adapter` + `runtime.adapter_gguf: adapters/net-audit.gguf`) while preserving every YAML comment!
4. **Pack & Install a Portable Reproducible Cartridge Bundle:**
   ```bash
   ./bin/galt cartridge pack ./cartridges/net-audit -o ./dist/net-audit.cartridge.tar.gz
   ./bin/galt cartridge install ./dist/net-audit.cartridge.tar.gz --dest ~/.config/galt/cartridges
   ```

---

## 7. Portability: 3 Commands to Mirror onto `workstation-b`

Because `galt` compiles to a **100% static `CGO_ENABLED=0` Linux binary** (embedding WASM SQLite + `FTS5` + `sqlite-vec`) and `contrib/nvim` is pure zero-dependency Lua, mirroring your entire workstation setup onto **`workstation-b`** takes **3 commands**:

```bash
# 1. Clone/pull Galt, build static zero-CGO binary, and symlink onto ~/.local/bin
cd ~/repos/galt && mise run build && mkdir -p ~/.local/bin && ln -sf "$PWD/bin/galt" ~/.local/bin/galt

# 2. Initialize ~/.config/galt (reads ./.env, ~/.config/galt/.env, or ~/.openRouterApi) and register all 10 base Cartridges
ENV_FLAG=() && [[ -f "$PWD/.env" ]] && ENV_FLAG=(--env-file "$PWD/.env")
galt init "${ENV_FLAG[@]}" && for c in "$PWD"/cartridges/*; do galt cartridge load "$c" "${ENV_FLAG[@]}"; done

# 3. Wire Kickstart.nvim on workstation-b to Galt's in-repo pure-Lua plugin
mkdir -p ~/.config/nvim/lua/custom/plugins && cat > ~/.config/nvim/lua/custom/plugins/galt.lua << 'EOF'
return {
  dir = vim.fn.expand('~/repos/galt/contrib/nvim'),
  name = 'galt.nvim',
  lazy = false,
  config = function() require('galt').setup() end,
}
EOF
```
