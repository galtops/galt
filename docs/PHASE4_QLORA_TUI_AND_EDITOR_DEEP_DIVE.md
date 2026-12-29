# Galt (GaltOps) Phase 4 Deep Dive: 4-Tier Quota-Shield Economics, QLoRA & GGUF Internals, Interactive Go REPL Streams & Neovim LuaJIT Async Architecture

This guide is the Phase 4 continuation of [GO_AND_LLM_HARNESS_DEEP_DIVE.md](./GO_AND_LLM_HARNESS_DEEP_DIVE.md) and [PHASE3_SANDBOX_EVAL_AND_CRITIC_DEEP_DIVE.md](./PHASE3_SANDBOX_EVAL_AND_CRITIC_DEEP_DIVE.md). Where Phases 1–3 established Galt's zero-CGO execution core, hybrid clean-room recipe store, air-gapped container verifier, and attested dataset exporter, **Phase 4** closes the full self-improving loop:

1. **4-Tier Quota-Shield Routing (`Local $0 -> Metered MoE ~$0.002 -> Subscription CLI`)** protecting frontier rolling rate limits while keeping multi-turn tool verification intact.
2. **Clean-Room Dockerized QLoRA Fine-Tuning, GGUF Binary Validation & Dynamic `llama-server` LoRA Hot-Swapping** turning verified clean-room runs into purpose-specific micro-model adapters on dual local GPUs.
3. **Injectable Stream REPL Architecture (`galt chat`)** preserving byte-exact KV-cache prefixes across interactive turns with deterministic token-budgeted compaction.
4. **Neovim LuaJIT + `libuv` Async Editor Integration (`contrib/nvim`)** driving Galt without ever blocking Neovim's single-threaded UI event loop.

---

## Table of Contents
1. [4-Tier Quota-Shield Escalation State Machine & Multi-Tier Economics (`internal/router`)](#1-4-tier-quota-shield-escalation-state-machine--multi-tier-economics-internalrouter)
2. [QLoRA Mathematics, GGUF Binary Layout & Zero-Reload `llama-server` Hot-Swapping](#2-qlora-mathematics-gguf-binary-layout--zero-reload-llama-server-hot-swapping)
3. [Interactive REPL Stream Architecture & Multi-Turn KV-Cache Physics (`internal/chat`, `internal/agent`)](#3-interactive-repl-stream-architecture--multi-turn-kv-cache-physics-internalchat-internalagent)
4. [Neovim LuaJIT `libuv` Event Loop, Fast-Event Safety & Buffer Synchronization (`contrib/nvim`)](#4-neovim-luajit-libuv-event-loop-fast-event-safety--buffer-synchronization-contribnvim)

---

## 1. 4-Tier Quota-Shield Escalation State Machine & Multi-Tier Economics (`internal/router`)

### Why a 2-Tier (`Local -> Frontier CLI`) Jump Leaves Money & Quota on the Table

In Phases 1–2, when a local 9B or 27B specialist failed a deterministic `go test -race` or `tofu validate` check, `Router.RouteAndRun` escalated directly from `KindLocal` (`TierLocal`) to `KindSubscriptionCLI` (`claude_cli`, `cursor_agent`, or `google_agy`). In day-to-day infrastructure engineering, that direct jump has two hidden costs:

1. **The Subprocess Cold-Start Tax (~1,200–12,000 Tokens):** Invoking a headless frontier CLI spins up a fresh Node/Go process that re-injects its entire monolithic built-in tool catalog and system instructions on turn 1 — even when fixing a single 30-line subtle race condition.
2. **5-Hour Rolling Subscription Window Depletion:** Frontier subscriptions enforce tight rolling message/token windows. Burning frontier CLI invocations on "medium-hard" coding tasks starves your quota right when you actually need an Architect for an ambiguous 15-file distributed systems design.

### The Phase 4 Quota-Shield Ladder (`router.go`)

Look at the tier constants in [router.go](../internal/router/router.go#L31-L37) (`TierLocal`, `TierMetered`, `TierArchitect`, `TierEscalated`):

```mermaid
stateDiagram-v2
    [*] --> TierLocal: "--provider auto --tier local"
    [*] --> TierMetered: "--tier metered"
    [*] --> TierArchitect: "--tier architect"

    TierLocal --> VerifiedCleanRoom: "Local GPU ($0) + Verification PASS\n(trainable = true, Apache-2.0)"
    TierLocal --> TierMetered: "Local failed & OpenRouter eligible\n(spent + worstCase <= monthly_cap_usd)"
    TierLocal --> TierEscalated: "Local failed & no metered provider enabled"

    TierMetered --> VerifiedShield: "DeepSeek-V3 MoE (~$0.002) + Verification PASS\n(Proprietary-NoTrain, CLI quota untouched!)"
    TierMetered --> TierEscalated: "Metered failed/capped & Subscription CLI eligible"

    TierArchitect --> FrontierDelegated: "TaskDelegator CLI + Verification\n(Proprietary-NoTrain)"
    TierEscalated --> FrontierDelegated: "TaskDelegator CLI + Verification\n(ParentExecutionID linked)"
```

### Architectural Subtlety: `TurnCompleter` Preservation vs. `TaskDelegator` Handoff

Notice *how* `TierMetered` (`openrouter` -> `deepseek/deepseek-chat`, a 671B total / 37B active-parameter MoE) executes compared to `TierEscalated`:
* **`TierMetered` is a white-box `TurnCompleter` (`MeteredOpenAIClient`):** When `Router` escalates from `insightforge_local` to `openrouter`, Galt **keeps full control of the multi-turn `agent.RunLoop`**! The metered MoE specialist receives the exact same Cartridge `system.md` prefix, hybrid `FTS5` + `sqlite-vec` clean-room recipes, contained workspace primitives (`read_file`, `edit_file`, `list_dir`, `search_text`), allowlisted Cartridge MCP tools, and post-loop `verify.Runner` container sandbox — while `ReserveProviderSpend` / `ReconcileProviderSpend` guarantees atomic fail-closed enforcement of `monthly_cap_usd`.
* **Cost Math per Task:** At `$0.55 / 1M` input tokens and `$2.19 / 1M` output tokens, a 3-turn AST-pruned repair (`~3,000` input tokens + `~500` output tokens) costs:
  $$\text{Cost}_{\text{shield}} = \frac{3000}{10^6}(0.55) + \frac{500}{10^6}(2.19) \approx \$0.0027$$
  A `$5.00/month` hard cap absorbs **~1,800 escalated failures** before ever touching a frontier subscription CLI!
* **Unbreakable ADR-001 Lineage Lock:** Even though `TierMetered` uses Galt's white-box `agent.RunLoop` and passes deterministic verification, `openrouter` carries `tos_class: proprietary`. Every `TierMetered` execution links `ParentExecutionID` back to the failed local attempt and is permanently locked to `proprietary_lineage = 1`, `source_license = 'Proprietary-NoTrain'`, and `trainable = 0` at both the Go provenance evaluator and SQLite `CHECK` constraint layers.

---

## 2. QLoRA Mathematics, GGUF Binary Layout & Zero-Reload `llama-server` Hot-Swapping

Soft Cartridges (`runtime.mode: soft` — static `system.md` + dynamically retrieved `recipes.jsonl`) solve ~80% of domain adaptation with zero GPU training. Phase 4's QLoRA Forge (`internal/forge`, `hack/galt-qlora/`) unlocks the next tier (`runtime.mode: adapter`): baking domain syntax idioms (Tanka Jsonnet mixins, OpenTofu HCL blocks, Go zero-CGO concurrency patterns) directly into compact low-rank delta weights without modifying the shared base checkpoint.

### 2.1 4-Bit NormalFloat (`NF4`) & Double Quantization on Dual Workstation GPUs

Full 16-bit (`BF16`) AdamW fine-tuning of a 27B–32B parameter model requires:
* $27\text{B} \times 2\text{ bytes} = 54\text{ GB}$ just for weights, plus
* $54\text{ GB}$ for gradients + $108\text{ GB}$ for FP32 Adam first/second moments ($m_t, v_t$) $\implies > 216\text{ GB}$ VRAM (impossible on a desktop workstation).

**QLoRA** (Dettmers et al.) shrinks that footprint by >10x so fine-tuning fits comfortably inside your dual-card **RTX 5070 Ti (16 GB Blackwell) + RTX 4070 Ti Super (16 GB Ada)** setup:
1. **Frozen 4-Bit `NF4` Base Weights ($W_0$):** Pretrained Transformer weight matrices empirically follow a zero-centered normal distribution $\mathcal{N}(0, \sigma^2)$. Unlike uniform `INT4` (which wastes quantization bins on the sparse tails), **NormalFloat-4 (`NF4`)** places its $2^4 = 16$ quantization levels at equal-probability quantiles of $\mathcal{N}(0, 1)$ after normalizing each 64-weight block by its absolute maximum (`absmax`).
2. **Double Quantization:** Storing one FP32 (32-bit) `absmax` scale per 64 weights adds $32 / 64 = 0.5$ bits/parameter overhead. Quantizing the block scales *themselves* into 8-bit floats (`FP8` per 256 blocks) drops scale overhead from `0.5` bits/param to `0.127` bits/param!
3. **BF16 Compute Dequantization:** During forward and backward passes, `NF4` blocks stream from VRAM into GPU tensor-core registers and dequantize on the fly to `BF16`, while **zero** gradients or Adam states are allocated for $W_0$.

### 2.2 Low-Rank Decomposition ($\Delta W = \frac{\alpha}{r} B A$) & Dense vs. MoE Target Modules

For each targeted linear projection $W_0 \in \mathbb{R}^{d_{\text{out}} \times d_{\text{in}}}$ listed in [sockets.yaml](../configs/sockets.yaml), LoRA freezes $W_0$ and injects two tiny trainable `BF16` matrices $A \in \mathbb{R}^{r \times d_{\text{in}}}$ and $B \in \mathbb{R}^{d_{\text{out}} \times r}$ with rank $r \ll \min(d_{\text{in}}, d_{\text{out}})$ (`default_lora_rank: 16`):

$$h = W_0 x + \Delta W x = W_0 x + \frac{\alpha}{r} B (A x)$$

Three critical mathematical details explain the defaults in [sockets.go](../internal/forge/sockets.go):
1. **Zero-Perturbation Initialization ($A \sim \mathcal{N}(0, \sigma^2), \; B = 0$):** At step $t = 0$, setting $B = 0$ guarantees $\Delta W = \frac{\alpha}{r} (0) A = 0$, so training begins from the **exact** behavior of the pretrained Apache-2.0 base socket without sudden logit shock (whereas initializing both $A = 0$ and $B = 0$ would create a saddle point with zero gradients $\nabla_A = B^\top \nabla_h = 0$!).
2. **Why Scale by $\frac{\alpha}{r}$ (`default_lora_rank: 16`, `default_lora_alpha: 32` $\implies \frac{\alpha}{r} = 2.0$):** As rank $r$ increases, the inner dot product $\sum_{j=1}^{r} B_{i,j} (Ax)_j$ sums $r$ independent terms whose magnitude grows proportionally to $r$. Dividing by $r$ stabilizes activation variance so you can sweep $r \in \{8, 16, 32\}$ without re-tuning the AdamW learning rate from scratch.
3. **Dense vs. MoE Hybrid Gated DeltaNet `target_modules` in `configs/sockets.yaml`:**
   - **Dense Hybrid Sockets (`qwen3.5-4b/9b`, `qwen3.8-27b` — `Qwen/Qwen3.5-4B`, `Qwen/Qwen3.5-9B`, `Qwen/Qwen3.8-27B`):** Qwen 3.5+ interleaves standard full-attention layers (`q_proj`, `k_proj`, `v_proj`, `o_proj`) with Gated DeltaNet linear-attention layers (`in_proj_qkv`, `in_proj_z`, `in_proj_a`, `in_proj_b`, `out_proj`) and dense SwiGLU MLP projections (`gate_proj`, `up_proj`, `down_proj`). Adapting all three layer families trains `< 0.6%` of total parameters (~65–140 MB `.gguf` adapter!).
   - **MoE Hybrid Socket (`qwen3.6-35b-apache2` / `Qwen/Qwen3.6-35B-A3B`):** Because a sparse Mixture-of-Experts layer fans out across routed experts (activating only top-$k$ per token), attaching separate LoRA matrices to every routed expert's `gate/up/down` explodes adapter file size and suffers uneven token routing on small domain datasets. Targeting the shared full-attention + Gated DeltaNet projections (`["q_proj", "k_proj", "v_proj", "o_proj", "in_proj_qkv", "in_proj_z", "in_proj_a", "in_proj_b", "out_proj"]`) adapts every token uniformly while keeping the resulting `.gguf` compact and hot-swappable.

### 2.3 Assistant-Turn Loss Masking (`label = -100`)

In `galt export training --format chatml`, each training example is a 3-turn ChatML sequence:
```text
<|im_start|>system
{static system.md}<|im_end|>
<|im_start|>user
{task prompt}<|im_end|>
<|im_start|>assistant
{verified clean-room solution}<|im_end|>
```
During autoregressive causal LM training, standard cross-entropy loss averages over every token position $t$:
$$\mathcal{L}_{\text{SFT}}(\theta) = -\frac{1}{|T_{\text{asst}}|} \sum_{t \in T_{\text{asst}}} \log P_\theta(y_t \mid y_{<t})$$
By setting target labels for all `system` and `user` tokens to PyTorch's ignore index (`-100`), `CrossEntropyLoss` computes **zero gradient** on the static `system.md` prefix and user prompt — dedicating 100% of rank-$r$ adapter capacity to generating verified `assistant` code conditioned on the Cartridge prompt.

### 2.4 Binary GGUF Header Validation (`internal/cartridge/gguf.go`)

Before Galt allows any Cartridge to load or promote an `adapter_gguf`, [gguf.go](../internal/cartridge/gguf.go) validates both **filesystem containment** (`resolveContainedPath` + `os.O_RDONLY | syscall.O_NOFOLLOW` rejecting `syscall.ELOOP` symlink escapes) and the **24-byte little-endian GGUF v2/v3 binary header**:

```
Offset (Bytes)   Width     Endianness      Field               Validation Rule in ValidateGGUFFile
────────────────────────────────────────────────────────────────────────────────────────────────────
0x00 .. 0x03     4 bytes   ASCII           magic               Must equal "GGUF" (0x47 0x47 0x55 0x46)
0x04 .. 0x07     uint32    Little-Endian   version             Must be 2 or 3
0x08 .. 0x0F     uint64    Little-Endian   tensor_count        Must satisfy 1 <= tensor_count <= 2^20
0x10 .. 0x17     uint64    Little-Endian   metadata_kv_count   Must satisfy metadata_kv_count <= 2^20
```

This prevents truncated downloads, HTML error pages saved as `.gguf`, symlink exfiltration attempts, or corrupted conversion outputs from ever reaching `llama-server` or being packaged into `.cartridge.tar.gz` bundles.

### 2.5 Sub-Millisecond LoRA Hot-Swapping Without VRAM Reload (`internal/providers/llama_lora.go`)

If switching from `lang:go` to `k8s:tanka` required unloading a 20 GB quantized 27B checkpoint and loading a merged 20 GB fine-tune over PCIe, every Cartridge switch would stall for 4–8 seconds.

Instead, `llama.cpp`'s `llama-server` keeps **one frozen base socket permanently resident in GPU VRAM** alongside multiple preloaded unmerged `.gguf` LoRA slots, exposing `GET /lora-adapters` and `POST /lora-adapters`. Look at [llama_lora.go](../internal/providers/llama_lora.go):

1. `ListAdapters` (`GET /lora-adapters`) inspects preloaded slot IDs, filesystem paths, and active scales.
2. `SetAdapterScales` (`POST /lora-adapters`) sends deterministic ID-sorted JSON scale updates:
   ```json
   [
     { "id": 0, "scale": 1.0 },
     { "id": 1, "scale": 0.0 }
   ]
   ```
3. Inside `llama-server`'s CUDA graph, setting `scale: 0.0` short-circuits the $s_i \cdot B_i (A_i x)$ branch completely, while `scale: 1.0` activates the Cartridge's rank-$r$ delta tensors in **< 1 millisecond** with **zero VRAM reallocation**.
4. **Pure A/B Isolation in `Evaluator.RunSuite`:** When `galt cartridge train --promote` (or `galt eval run --compare-baseline`) benchmarks an `adapter`-mode Cartridge against the raw Base Socket, the baseline arm sets **all** LoRA slot scales to `0.0` and clears `SystemPrompt`, then activates `scale = 1.0` + `system.md` for the Cartridge arm — measuring the true combined gain on the exact same live server process, and updating `cartridge.yaml` via `yaml.Node` AST editing *only* if `Evaluator.RunSuite` passes with zero regressions.

---

## 3. Interactive REPL Stream Architecture & Multi-Turn KV-Cache Physics (`internal/chat`, `internal/agent`)

### 3.1 Pure-Stdlib Stream Injection (`io.Reader` / `io.Writer`) & `bufio.Reader` vs. `bufio.Scanner`

Many CLI chat tools tightly couple their loop to global `os.Stdin`, raw TTY `ioctl` calls, and third-party ncurses/CGO readline libraries. That causes two engineering headaches:
1. Pulls in platform-fragile terminal state or CGO dependencies (breaking `CGO_ENABLED=0`).
2. Forces tests to spawn brittle pseudo-terminals (`pty`) with `sleep`-based timing hacks.

Look at `chat.Session` in [chat.go](../internal/chat/chat.go#L72-L138):
* **Separated `Stdout` vs. `Stderr` Streams:** `Session` reads from an injected `io.Reader` (`Stdin`), writes clean Markdown assistant answers and command tables to `Stdout`, and keeps interactive REPL chrome (prompts, live `[turn N] tool:` trace lines, and token/cost footers) on `Stderr`. In production, `os.Stdin`/`os.Stdout`/`os.Stderr` attach directly to your terminal or Neovim's `jobstart(..., { term = true })` PTY; in `go test -race`, a `strings.NewReader("/status\nExplain clamp.go\n/compact\n/exit\n")` + `bytes.Buffer` exercises the entire multi-turn REPL deterministically in milliseconds — and Unix pipes (`echo "prompt" | galt chat`) capture unpolluted Markdown on `Stdout`!
* **Go Language Spotlight — Why `bufio.Reader` Beats `bufio.Scanner` for Interactive Prompts:** Go's `bufio.Scanner` enforces a hard default `MaxScanTokenSize = 64 KiB` per line, returning `bufio.ErrTooLong` whenever an engineer pastes a large stack trace, JSON payload, or git diff. Wrapping `Stdin` in `bufio.Reader` (`maxInteractiveInputBytes = 4 MiB`) lets `Session` handle arbitrarily long pasted lines, explicit multi-line fenced code blocks (` ``` ... ``` `), trailing `\` continuations, and clean `io.EOF` (`Ctrl-D`) exits without token-buffer panics.

### 3.2 Multi-Turn KV-Cache Prefix Physics Across REPL Turns

Understanding how Transformer KV-caching works inside `llama-server` / vLLM / InsightForge explains *why* `galt chat` and [loop.go](../internal/agent/loop.go) treat message ordering as an immutable byte-stream invariant:

```
Turn 1 Prompt Bytes:
┌───────────────────────────────┬──────────────────────┬──────────────────────────────┐
│ Bytes 0 .. N                  │ Bytes N+1 .. M       │ Bytes M+1 .. K               │
│ messages[0] (static system.md)│ User Turn 1 +        │ Assistant Reply 1            │
│ + canonical sorted ToolDefs   │ Tool Call/Result 1   │                              │
└───────────────────────────────┴──────────────────────┴──────────────────────────────┘
  ▲ Cached in GPU KV-blocks        ▲ Cached after Turn 1

Turn 2 Prompt Bytes (seeded via PriorHistory):
┌───────────────────────────────┬──────────────────────┬──────────────────────────────┬────────────────┐
│ IDENTICAL Bytes 0 .. N        │ IDENTICAL N+1 .. M   │ IDENTICAL Bytes M+1 .. K     │ User Turn 2    │
└───────────────────────────────┴──────────────────────┴──────────────────────────────┴────────────────┘
  ◄─────────────────────────── 100% GPU KV-Cache Hit (~0ms prefill!) ─────────────────► ▲ Only delta
                                                                                          computed!
```

Because causal self-attention keys and values ($K_t, V_t$) at token index $t$ depend **exclusively** on tokens $0 \dots t$, mutating *even a single timestamp character* inside `messages[0]` or shuffling `ToolDef` JSON map keys invalidates the entire KV cache from byte 0 onward — forcing the GPU to recompute thousands of prefill tokens on every chat message!
* Galt keeps `messages[0]` (`system.md`) static, canonicalizes MCP tool JSON Schemas deterministically (`UseNumber()` + sorted keys), and appends per-turn hybrid recipe hints and `PriorHistory` strictly **after** the immutable prefix.
* When you explicitly run `/tag k8s:tanka` mid-session, `galt chat` intentionally swaps the active Cartridge prefix to `k8s-tanka/system.md` so domain specialization cleanly takes effect on the next turn.

### 3.3 Token-Budgeted Multi-Turn Compaction (`/compact` & `DefaultCompactionBudgetTokens`)

In long interactive debugging sessions, intermediate `read_file` and `search_text` tool results accumulate rapidly. If naive FIFO truncation deleted `messages[0]`, the specialist would suffer "persona amnesia" and trash its base KV prefix.

Instead, `MessageTokenCounter` (backed by Galt's pure-Go Byte-Level BPE `ThreeTierCounter`, [loop.go](../internal/agent/loop.go#L41-L55)) monitors cumulative prompt + tool tokens before each turn. Whenever history approaches the compaction ceiling (`DefaultCompactionBudgetTokens = 16384`) — or when the operator runs `/compact` — older exchanges in the transcript are folded into compact deterministic `[user, assistant]` summaries while preserving:
1. `messages[0]` (the static Cartridge system prefix at bytes `0..N`), and
2. The most recent user/assistant/tool exchange turns needed for local continuity.

---

## 4. Neovim LuaJIT `libuv` Event Loop, Fast-Event Safety & Buffer Synchronization (`contrib/nvim`)

### 4.1 Why Synchronous `vim.fn.system()` Freezes Neovim — and How `vim.system` + `vim.schedule_wrap` Solves It

Neovim embeds **LuaJIT 2.1** alongside **`libuv`** (`vim.uv`), using a single-threaded cooperative event loop (very similar in spirit to Node.js or Redis, unlike Go's preemptive $M:N$ goroutine scheduler).
* Calling `vim.fn.system('galt run ...')` blocks the main C editor loop synchronously until the child process exits — freezing cursor movement, syntax highlighting, LSP hover, and keystrokes for 5–30 seconds.
* In [init.lua](../contrib/nvim/lua/galt/init.lua), `M.run_async` instead calls Neovim 0.10+'s non-blocking `vim.system(argv, { cwd = cwd, text = true }, on_exit)`:

```mermaid
sequenceDiagram
    participant UI as "Neovim Main Editor Loop\n(Buffers, Windows, Keymaps)"
    participant UV as "libuv Event Loop\n(uv_spawn + Async Pipes)"
    participant GALT as "galt Static Binary\n(Go Goroutines + Verification)"

    UI->>UV: "vim.system(argv, { cwd = root, text = true }, vim.schedule_wrap(cb))"
    UV->>GALT: "fork/execve (non-blocking, no shell injection)"
    Note over UI: "Editor stays 100% responsive!\nKeep navigating & editing buffers."
    GALT-->>UV: "stdout / stderr pipe EOF + exit status"
    Note over UV: "Fast-event callback context!\n(vim.in_fast_event() == true — NO nvim_buf/win calls allowed)"
    UV->>UI: "vim.schedule queues callback onto Main Loop queue"
    UI->>UI: "silent! checktime + gitsigns.refresh() + M.open_float(report)"
```

#### The Classic Neovim `E5560` Fast-Event Pitfall
When `libuv` reaps a finished child process (`SIGCHLD` + pipe EOF), it invokes the `on_exit` Lua closure directly inside a **`libuv` I/O poll callback** (`vim.in_fast_event() == true`), where Neovim's internal C buffer, window, and Vimscript data structures are **not** safe to mutate. Calling `vim.cmd('checktime')`, `vim.api.nvim_create_buf`, or `vim.api.nvim_open_win` directly inside an unwrapped `vim.system` callback immediately crashes with:
```text
E5560: nvim_create_buf must not be called in a lua loop callback
```
Wrapping the completion handler with `vim.schedule_wrap(function(res) ... end)` enqueues the closure onto Neovim's main-thread event queue, where it runs cleanly on the very next UI tick with full access to every `vim.api`, `vim.bo`, `vim.wo`, and `vim.cmd` primitive.

### 4.2 Visual-Selection Mark Subtlety: Active `'x'` Mode vs. Ex Command Range (`:'<,'>GaltEdit`)

A notorious bug in many Neovim AI plugins is reading `vim.api.nvim_buf_get_mark(0, '<')` and `'>'` inside a Visual-mode Lua keymap (`vim.keymap.set('x', '<leader>ae', fn)`):
* **Why `'<` and `'>` lie during active Visual mode:** Neovim only updates the `'<` and `'>` marks **after** you exit Visual mode! While Visual mode (`v`, `V`, or blockwise `CTRL-V` / `'\22'`) is still active inside a Lua mapping callback, `'<` and `'>` point to your *previous* visual selection (or line `0` on a fresh buffer).
* **How `capture_selection_context` in [init.lua](../contrib/nvim/lua/galt/init.lua) handles both entrypoints cleanly:**
  1. **Ex Range Entrypoint (`:'<,'>GaltEdit refactor this`):** Pressing `:` from Visual mode has *already* exited Visual mode and populated `cmd_opts.range > 0`, `cmd_opts.line1`, and `cmd_opts.line2`.
  2. **Direct Keymap Entrypoint (`<leader>ae` in `'x'` mode):** `vim.fn.mode()` is still `'v'`, `'V'`, or `'\22'`. The plugin reads the live visual anchor via `vim.fn.getpos('v')[2]` and the live cursor line via `vim.fn.getpos('.')[2]`, sorts them with `math.min` / `math.max`, extracts the exact buffer slice via `nvim_buf_get_lines`, and sends `<Esc>` via `nvim_feedkeys(..., 'nx', false)` before opening `vim.ui.input`!

### 4.3 Newline-Safe Floating Scratch Buffers & External Filesystem Synchronization

Two final engineering details keep the editor experience rock-solid across both one-shot async tasks (`:GaltEdit`, `:GaltBatch`) and interactive terminal splits (`:GaltChat`, `:GaltOpenCode`):

1. **Sanitizing Multiline Strings Before `nvim_buf_set_lines`:** Neovim's C API `nvim_buf_set_lines(buf, 0, -1, false, lines)` enforces a strict invariant that **no element of `lines` may contain `\n`** (throwing `E5108: Error executing lua: replacement string cannot contain newlines` if an unsplit multiline string sneaks in). Normalizing `\r\n` -> `\n` and passing every string through `vim.split(str, '\n', { plain = true })` inside `M.open_float` guarantees crash-free Markdown report floats regardless of subprocess output formatting, while `buftype = 'nofile'` + `bufhidden = 'wipe'` + `modifiable = false` ensures closing with `q` or `<Esc>` leaves zero orphaned buffers in `:ls`.
2. **Zero-Conflict Disk -> Buffer Synchronization (`autoread` + `checktime` + `gitsigns`):**
   - Before `:GaltEdit` dispatches `galt run`, any unsaved changes on the current named file buffer are flushed with `silent! write` so Galt's Go `read_file` / `edit_file` tools operate on your exact latest bytes rather than stale disk contents.
   - Setting `vim.o.autoread = true` and triggering `silent! checktime` + `require('gitsigns').refresh()` both inside `vim.system`'s completion callback *and* on `FocusGained` / `BufEnter` / `TermLeave` / `TermClose` autocmds (plus `<C-w>h` from inside `:GaltChat` / `:GaltOpenCode` splits) reloads externally edited buffers instantaneously and paints live green/red diff markers right in your sign gutter.
