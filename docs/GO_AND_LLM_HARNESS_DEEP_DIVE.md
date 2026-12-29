# Galt (GaltOps) White-Box Architecture & Go Systems Engineering Deep Dive

This guide is a technical companion to the Galt codebase. It is written both as an **architectural reference** for the LLM orchestration runtime and as a **practical Go systems engineering textbook**, using real production code inside this repository to explain *how* and *why* each subsystem is built the way it is.

---

## Table of Contents
1. [System Architecture & Package DAG (Why Go Forbids Import Cycles)](#1-system-architecture--package-dag-why-go-forbids-import-cycles)
2. [Go Language Concepts & Idioms in Galt (Code Tour)](#2-go-language-concepts--idioms-in-galt-code-tour)
3. [Zero-CGO SQLite via WebAssembly, WAL Pools & Hybrid RRF Search](#3-zero-cgo-sqlite-via-webassembly-wal-pools--hybrid-rrf-search)
4. [Byte-Level BPE Tokenization Internals & 3-Tier Calibration](#4-byte-level-bpe-tokenization-internals--3-tier-calibration)
5. [KV-Cache Prefix Physics, `TurnCompleter` vs. `TaskDelegator` & Vision Eviction](#5-kv-cache-prefix-physics-turncompleter-vs-taskdelegator--vision-eviction)
6. [Deterministic AST Context Pruning & 3-Tier Hierarchical Batching](#6-deterministic-ast-context-pruning--3-tier-hierarchical-batching)
7. [Defense-in-Depth Clean-Room Provenance (ADR-001)](#7-defense-in-depth-clean-room-provenance-adr-001)
8. [Suggested Reading Order Through the Codebase](#8-suggested-reading-order-through-the-codebase)

---

## 1. System Architecture & Package DAG (Why Go Forbids Import Cycles)

Unlike Python (where late runtime imports or `TYPE_CHECKING` blocks can mask circular dependencies), the Go compiler **strictly rejects any import cycle at compile time**. That constraint forces clean layered architecture and makes compilation fast.

```mermaid
flowchart TD
    CMD["cmd/galt (main.go)"] --> CLI["internal/cli"]
    CLI --> BATCH["internal/batcher"]
    CLI --> ROUTER["internal/router"]
    CLI --> MCP["internal/mcp"]
    CLI --> PRUNER["internal/pruner"]
    CLI --> TOK["internal/tokenizer"]
    CLI --> CART["internal/cartridge"]

    BATCH --> ROUTER
    BATCH --> PRUNER
    BATCH --> CART

    ROUTER --> AGENT["internal/agent"]
    ROUTER --> MCP
    ROUTER --> PRUNER
    ROUTER --> TOK
    ROUTER --> VERIFY["internal/verify"]
    ROUTER --> CART
    ROUTER --> PROV_PKG["internal/providers"]
    ROUTER --> STORE["internal/store"]

    AGENT --> PROV_PKG
    MCP --> PROV_PKG
    TOK --> PROV_PKG
    TOK --> STORE
    CART --> STORE
    PROV_PKG --> STORE

    STORE --> PROVENANCE["internal/provenance"]
    PROV_PKG --> PROVENANCE
    CART --> PROVENANCE
    VERIFY --> PROVENANCE
    CART --> BRAND["internal/brand"]
    MCP --> BRAND
```

### Key Go Pattern: `internal/` Visibility & Consumer-Defined Interfaces
1. **The `internal/` directory is enforced by the Go toolchain:** Any package under `internal/` can only be imported by code rooted inside `github.com/galtops/galt`. If we later publish a public Go SDK (`pkg/sdk`), external callers cannot couple themselves to internal SQLite or router internals.
2. **Define interfaces where they are *consumed*, not where they are implemented:**
   - In Java or C#, `mcp.Toolset` would explicitly write `class Toolset implements AgentExternalToolset`, forcing `internal/mcp` to import `internal/agent`.
   - In Go, interface satisfaction is **implicit (structural typing)**. Look at:
     - `agent.ExternalToolset` in `internal/agent/loop.go`: `internal/agent` defines the 3 methods it needs (`ToolDefs`, `HasTool`, `CallTool`). `internal/mcp.Toolset` implements those exact 3 methods *without importing `internal/agent`*.
     - `pruner.TokenEstimator` in `internal/pruner/pruner.go`: `internal/pruner` has zero dependency on `internal/tokenizer`, yet `Router.EstimatorFor` adapts `ThreeTierCounter` into a `pruner.TokenEstimator` in 8 lines via `pruner.EstimatorFunc`.
     - `mcp.ServerHandlers` in `internal/mcp/server.go`: `internal/mcp` exposes `galt mcp serve` using injected function callbacks so `internal/mcp` never imports `internal/router` or `internal/cli`.

---

## 2. Go Language Concepts & Idioms in Galt (Code Tour)

If you are coming from Python, Bash, or HCL/Jsonnet infrastructure code, these eight Go idioms explain almost every design choice in the codebase:

### 2.1 Compile-Time Interface Guards
In `internal/tokenizer/counter.go` and `internal/verify/verify.go`, you will see lines like:
```go
var (
    _ CalibrationReader = (*store.SQLite)(nil)
    _ Counter           = (*ThreeTierCounter)(nil)
)
```
* **What it does:** Allocates zero memory at runtime (`_` discards the typed `nil` pointer), but forces the Go compiler to verify immediately that `*store.SQLite` satisfies `CalibrationReader`. If a method signature ever drifts, compilation fails right at the definition site.

### 2.2 Value Receivers vs. Pointer Receivers
Compare `func (p ProviderRecord) EffectiveSpendUSD(now time.Time) float64` (`internal/store/models.go`) with `func (c *Cache) Get(model string) (*Tokenizer, bool)` (`internal/tokenizer/bpe.go`):
* **Value receiver `(p ProviderRecord)`:** Operates on a stack copy. Ideal for small, pure data records where calling a method must never mutate the caller's struct.
* **Pointer receiver `(c *Cache)`:** Required whenever a method mutates fields, holds a `sync.Mutex` / `sync.RWMutex` (**never copy a Go struct containing a mutex by value!** `go vet` catches accidental mutex copies), or avoids copying a large struct.

### 2.3 Slice Headers (`ptr, len, cap`) & Defensive Copying
A Go slice (`[]string`) is a tiny 24-byte header: `{Data *T, Len int, Cap int}`. Passing a slice to a function copies the 24-byte header, **not** the underlying array.
* If a caller passes `spec.Tokens` into `tokenizer.New(spec)` and later mutates `spec.Tokens[0]`, an uncopied slice inside `Tokenizer` would silently corrupt!
* Worse, if `len < cap` and two goroutines `append` to sub-slices sharing spare capacity, they race on the same backing memory (`go test -race` will flag a data race).
* **The idiom:** `append([]string(nil), src...)` or `slices.Clone(src)` allocates a fresh backing array of exact length. You will see this throughout `internal/tokenizer/bpe.go`, `internal/mcp/client.go`, and `internal/router/router.go`.

### 2.4 Zero Values vs. Optional Tri-State Fields (`*bool`, `*int`)
In Go, every type has a deterministic zero value (`""`, `0`, `false`, `nil`). That creates a classic serialization trap when parsing YAML or JSON:
* If `verification.commands[i].required` is `bool`, omitting `required:` in `cartridge.yaml` unmarshals as `false` — accidentally making every verification check optional!
* By modeling `Required *bool` (`internal/cartridge/cartridge.go`), `nil` means *"omitted in YAML -> default safe (`true`)"*, whereas `&false` means *"explicitly set `required: false`"*.
* Similarly, in `internal/tokenizer/oracle.go` (`parseTokenizerInfoResponse`), GGUF vocabularies use token ID `0` as a real token (`"!"` or `"<unk>"`). Pre-initializing `BOSTokenID: -1, EOSTokenID: -1, PadTokenID: -1` *before* calling `json.Unmarshal` ensures omitted JSON fields remain `-1` ("no BOS token") rather than `0` ("prepend token 0 to every prompt!").

### 2.5 The `encoding/json` `float64` Precision Trap (`dec.UseNumber()`)
When Go's `json.Unmarshal` decodes arbitrary JSON into `any` (`interface{}`), **every JSON number becomes an IEEE-754 `float64`**.
* Why that matters for LLM tool schemas: Large 64-bit integer bounds (> $2^{53}$) lose precision, and formatting quirks across JSON Schema validators can alter bytes.
* Look at `internal/mcp/canonical.go` (`CanonicalizeJSONSchema`):
  ```go
  dec := json.NewDecoder(bytes.NewReader(trimmed))
  dec.UseNumber()
  ```
  `UseNumber()` decodes numbers as `json.Number` (the exact raw ASCII digits from the wire, e.g. `"1"` or `"9007199254740993"`), so re-serializing canonical tool schemas preserves numeric literals bit-for-bit.

### 2.6 Error Wrapping (`%w`), Sentinel Errors (`errors.Is`) & Multi-Errors (`errors.Join`)
Go replaces try/catch exceptions with explicit `error` values:
* Sentinel package errors (`var ErrCycleDetected = errors.New(...)` in `internal/batcher/batcher.go`) are wrapped with context up the call stack using `fmt.Errorf("unit[%d]: %w", i, err)`.
* Callers test `errors.Is(err, batcher.ErrCycleDetected)` — which unwraps the chain — rather than brittle `strings.Contains(err.Error(), ...)` checks.
* When closing multiple MCP sessions in `Toolset.Close()` (`internal/mcp/client.go`), `errors.Join(errs...)` aggregates all cleanup errors without aborting after the first failed session close.

### 2.7 Concurrency: `sync.RWMutex`, `sync.Once` & `-race`
* **`sync.RWMutex` (`internal/tokenizer/bpe.go`):** Compiling a 248,000-token Qwen 3.5 vocabulary takes ~30–50ms once, after which `Tokenizer` is 100% immutable. Multiple concurrent goroutines can hold `RLock()` simultaneously; `Lock()` is acquired when updating LRU recency order.
* **`sync.Once` (`internal/mcp/client.go` & `server.go`):** Guarantees `Toolset.Close()` and `Server.HTTPHandler()` execute their initialization/teardown logic **at most once**, even if invoked concurrently by multiple goroutines.
* **`CGO_ENABLED=1 go test -race ./...`:** Instruments every memory access with LLVM ThreadSanitizer. Because our production binary builds with `CGO_ENABLED=0` while our test gate runs *both* `CGO_ENABLED=0` and `CGO_ENABLED=1 -race`, we get static binary portability *and* mathematically proven race detection.

### 2.8 Subprocess Safety (`Setpgid`, Process-Group Kill & `WaitDelay`)
Running external linters (`go test`, `cargo check`) or subscription CLIs (`claude`, `agent`, `agy`) via `os/exec` has a notorious Unix pitfall:
* Default `exec.CommandContext` sends `SIGKILL` **only to the direct child PID**. If that child spawned grandchild worker processes holding `stdout`/`stderr` file descriptors open, `cmd.Wait()` **hangs forever** even after the context times out!
* Look at `internal/verify/verify.go` and `internal/providers/cli_runner.go`:
  1. `cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}` puts the child and all its descendants into a dedicated Unix process group.
  2. `cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }` kills the **entire process group** (`-pgid`) on timeout.
  3. `cmd.WaitDelay = 3 * time.Second` forces Go's runtime to close lingering I/O pipes if an unkillable grandchild still holds a pipe open.

---

## 3. Zero-CGO SQLite via WebAssembly, WAL Pools & Hybrid RRF Search

### How `CGO_ENABLED=0` Runs C Libraries (`SQLite` + `sqlite-vec`)
Traditionally, using SQLite + vector extensions in Go required `CGO_ENABLED=1` (`mattn/go-sqlite3`), dynamically linking host `glibc` and `libsqlite3.so` — breaking cross-distro portability (e.g., building on Fedora 45 and running inside a minimal musl-libc Alpine container).

Galt uses `github.com/ncruces/go-sqlite3 v0.20.3` + `github.com/asg017/sqlite-vec-go-bindings v0.1.6`:
* Both SQLite `3.47.0` (with `FTS5`) and `sqlite-vec` are pre-compiled into a **WebAssembly (`.wasm`) binary** embedded inside our Go binary and executed by **Wazero** (a pure-Go WebAssembly runtime with JIT/AOT compilation on `amd64`/`arm64`).
* Result: `./bin/galt` is a single `statically linked` Linux ELF executable that runs identically on Fedora 45, Arch Linux, Debian Bookworm, and 8 MB `alpine:latest` containers!

> **Maintenance Pin Note:** `sqlite-vec-go-bindings v0.1.6` embeds a `sqlite3.wasm` compiled against the exact host-import ABI of `ncruces/go-sqlite3 v0.20.3` (including Wazero atomic thread features). Keep those two module versions paired in `go.mod`.

### Why `internal/store/store.go` Splits `writer` (1 Conn) and `reader` (4 Conns)
In Go, `database/sql.DB` is a **connection pool**, not a single connection.
* If two goroutines open `DEFERRED` transactions on the same pool, both acquire a shared `READ` lock and then both try to upgrade to a `RESERVED` write lock — causing an immediate deadlock where SQLite returns `SQLITE_BUSY` without even waiting for `busy_timeout`!
* Look at `store.Open` (`internal/store/store.go`):
  1. **`writer` pool (`SetMaxOpenConns(1)`, `_txlock=immediate`):** Serializes all writes in Go's connection queue and acquires `BEGIN IMMEDIATE` upfront. Zero write deadlocks.
  2. **`reader` pool (`SetMaxOpenConns(4)`, `query_only=1`):** In `WAL` (`Write-Ahead Logging`) mode, 4 concurrent readers run completely lock-free alongside an active writer!

### Hybrid Retrieval with Reciprocal Rank Fusion (RRF)
Why combine **BM25 (`FTS5`)** and **Dense Vectors (`sqlite-vec` cosine distance)**?
* Pure vector embeddings capture semantic intent (*"exponential backoff HTTP client"* matches *"retry transient 503 errors"*), **but** lose exact identifier precision (`ErrSandboxUnsupported`, `X870E`, `PerSourcePenalties`).
* Pure BM25 nails exact identifiers and error codes, **but** misses paraphrases with zero shared words.
* Raw BM25 scores (`[-18.4, -0.7]`) and cosine distances (`[0.0, 2.0]`) live on incompatible mathematical scales. **Reciprocal Rank Fusion** (`internal/store/store.go`, `SearchRecipes`) fuses only their *ordinal ranks* ($k = 60$):
  $$\text{RRF}(d) = \frac{1}{60 + \text{rank}_{\text{fts}}(d)} + \frac{1}{60 + \text{rank}_{\text{vec}}(d)}$$
  Any recipe ranking `#1` in *both* FTS5 and vector KNN scores `0.032787`, automatically outranking one-sided hits without fragile weight tuning.

---

## 4. Byte-Level BPE Tokenization Internals & 3-Tier Calibration

### How GPT-2 / Qwen / Llama-3 Byte-Level BPE Actually Works (`internal/tokenizer/bpe.go`)
1. **Special Token Isolation:** Control tokens (`<|im_start|>`, `<|im_end|>`) are matched longest-first (bucketed by leading byte for O(N) scanning) so BPE merges never cross structural turn boundaries.
2. **Pre-Tokenization (`preTokenize`):** Text is split into words (including a leading space: `" world"`), contractions (`"'t"`), 1–3 digit numbers, punctuation runs, and newline/whitespace runs. Go's stdlib `regexp` uses the **RE2** finite-automaton engine, which guarantees linear $O(N)$ execution time (immune to catastrophic backtracking ReDoS) by forbidding `(?!)` lookaheads. Look at `adjustWhitespaceMatch` in `bpe.go` to see how we emulate GPT-2's `\s+(?!\S)` rule (leaving the final space attached to the next word, `" world"`, so `" world"` encodes as 1 token instead of 2!).
3. **The 256-Byte Printable Unicode Bijection (`bytesToUnicode`):**
   - Raw byte `0x20` (space) or `0x0A` (newline) cannot appear literally inside space- and newline-delimited BPE merge rule files (`"Ġ t"` = merge `' '` + `'t'`).
   - GPT-2/Qwen map the 68 control/whitespace bytes onto printable Latin-Extended runes `U+0100..U+0143` (`0x20 -> 'Ġ'`, `0x0A -> 'Ċ'`). Every possible byte `0x00..0xFF` has a unique base token in the vocabulary, so arbitrary UTF-8, emojis, CJK, or binary hex sequences encode with **zero `<unk>` information loss**.
4. **Quadratic Merge DoS Guard (`maxPreTokenBytes = 512`):** Repeatedly scanning and merging pairs in a pathological 128 KiB unbroken `"aaaa..."` token would degrade to $O(n^2)$ (~10+ seconds). `splitLongChunk` slices oversized pre-tokens on valid UTF-8 rune boundaries (`utf8.RuneStart`) at 512 bytes, keeping worst-case 128 KiB tokenization under `25ms`.

### Why Galt Uses a 3-Tier `ThreeTierCounter` (`internal/tokenizer/counter.go`)
A common harness mistake is assuming `tiktoken` (`cl100k_base`) accurately counts tokens for Qwen, Gemma, Claude, and Gemini — it can be off by **15–35%** on code, JSON schemas, and non-ASCII text!
* **Tier 1 (`SourceBPE`):** Hydrates the exact GGUF vocabulary + merge table from InsightForge `GET /v1/tokenizer?model=<tag>&include_vocab=true`, caches it atomically (`0600` temp file + `os.Rename`) in `~/.config/galt/vocab-cache/`, and achieves **0-token delta** against InsightForge's `/v1/tokenize` oracle.
* **Tier 2 (`SourceCalibrated`):** Closed subscription CLIs (`claude`, `agent`, `agy`) do not publish GGUF vocabularies, *but* return ground-truth `usage.prompt_tokens` after every call. Whenever `store.RecordExecution` logs an execution, SQLite updates `model_token_calibration` using an **Exponentially Weighted Moving Average** ($\text{EWMA}_{t} = 0.75 \cdot \text{EWMA}_{t-1} + 0.25 \cdot \text{obs}$).
* **Tier 3 (`SourceHeuristic`):** Conservative `3.6` UTF-8 bytes/token ceiling + ChatML framing (`+4` tokens/msg) + `+1280` ViT patch tokens per attached `image_url` (never running BPE over megabytes of base64 strings!).

---

## 5. KV-Cache Prefix Physics, `TurnCompleter` vs. `TaskDelegator` & Vision Eviction

```mermaid
sequenceDiagram
    participant R as Router / Agent Loop
    participant IF as InsightForge (/v1 + /vision/digest)
    participant CLI as Subscription CLI (agy / agent / claude)

    Note over R,IF: Stateless TurnCompleter Path (White-Box KV Cache)
    R->>IF: POST /v1/vision/digest (optional image attachment)
    IF-->>R: Category + PII flag + Markdown/Mermaid context_block
    R->>IF: Turn 1: [system.md] + [sorted canonical tools] + [hints + task + Turn-1 image]
    IF-->>R: tool_call: edit_file(...) + <think>...</think>
    Note over R: Strip <think>, evict raw base64 image -> swap in cached context_block
    R->>IF: Turn 2: [IDENTICAL bytes 0..N prefix] + [evicted digest user msg] + [clean assistant] + [tool output]
    IF-->>R: Final answer (KV-cache prefix reused!)

    Note over R,CLI: Stateful TaskDelegator Path (No Double Tool-Looping)
    R->>CLI: Single amortized TaskBrief (disjoint target_files + AST-pruned context)
    CLI-->>R: Completed multi-file edits + JSON token usage
```

### Why Tool Map Ordering Destroys Local GPU Latency
In `llama.cpp` / Ollama / vLLM, the **KV Cache** stores key/value attention tensors sequentially by token position `0, 1, 2, ..., K`.
* If Turn 1 sends `[system.md (600 toks)] + [tools JSON: read_file, edit_file (900 toks)]` and Turn 2 iterates a randomized Go `map[string]any` producing `[tools JSON: edit_file, read_file]`, **the token mismatch at position 605 invalidates every cached KV tensor from 605 onward**, forcing the GPU to recompute prefill on every single turn!
* Galt enforces three strict rules across `internal/mcp/canonical.go` and `internal/agent/loop.go`:
  1. `messages[0]` contains *only* static `system.md` (dynamic recipe hints and pruned repo context go into `messages[1]`!).
  2. Every MCP and workspace tool schema is recursively key-sorted (`CanonicalizeJSONSchema`) and sorted by `Function.Name`, with `X-InsightForge-Raw: true` set so upstream middleware never prepends timestamps.
  3. Prior `<think>` / `ReasoningContent` traces are stripped before appending assistant history on Turn `N+1` (matching Qwen 3 / DeepSeek-R1 chat templates and saving thousands of transient scratchpad tokens).

### Why `TurnCompleter` and `TaskDelegator` Must Never Share One Interface
Headless subscription CLIs (`claude -p`, Cursor `agent -p`, `agy -p`) already run their own internal system prompt (~12,000 cold-start tokens!) and internal file/bash loop.
* If Galt stuffed OpenAI tool JSON schemas into `claude -p` and tried to parse tool calls out of text, you would run **a tool loop inside a tool loop** (2x token burn + tool format collisions).
* Instead:
  - `TurnCompleter` (`internal/providers/openai_compat.go`) runs Galt's own contained `internal/agent` loop (`read_file`, `edit_file`, `list_dir`, `search_text` + Cartridge-allowlisted MCP tools — **deliberately omitting a free-form `bash` tool** so shell execution stays deterministic inside `internal/verify`).
  - `TaskDelegator` (`internal/providers/cli_runner.go`) receives one bounded, pre-pruned `TaskBrief` and lets the CLI execute natively inside `WorkDir`.

### The 3-Rule Local Vision Policy (`internal/providers/vision.go`)
A single 1080p screenshot costs ~1,500 ViT patch tokens; left in message history across a 30-turn coding loop, that one screenshot bills **~45,000 tokens**. Galt triages images locally via InsightForge `POST /v1/vision/digest` ($0 local vision) under three deterministic rules:
1. **`pii_local_containment` (`contains_pii || redact_pii`):** Raw pixels are **never** forwarded to the chat model; only the redacted local `context_block` is injected.
2. **`text_in_pixels_distill_locally` (terminal logs, metrics, forms, clean Mermaid diagrams):** Distilled once locally into structured Markdown/OCR/Mermaid from Turn 1 (`0` raw image tokens in chat).
3. **`visual_fidelity_turn1_then_evict` (UI layout / CSS / photos):** Raw image pixels are sent on **Turn 1**, then immediately swapped in-place (`evictImagesToDigestMessage` in `internal/agent/loop.go`) for the cached `context_block` before Turn 2!

---

## 6. Deterministic AST Context Pruning & 3-Tier Hierarchical Batching

### Byte-Offset AST Splicing (`internal/pruner/go_skel.go`)
When pruning a Go repository to fit a 4k–8k local context budget, naive line truncation cuts files mid-struct, while mutating an `*ast.File` and calling `go/printer` often misplaces floating comments.
* Look at `SkeletonizeGo` (`internal/pruner/go_skel.go`): we parse with `go/parser` (`parser.ParseComments`), locate the exact `token.FileSet` byte offsets of `*ast.FuncDecl.Body` (`{ ... }`), keep full bodies for functions matching the task query identifiers, and splice `{ /* ... */ }` over unreferenced function bodies directly in the original byte slice.
* Result: **65–70% token reduction** (verified dogfooding `pruner.go` itself: `8,576 -> 2,577` tokens) while keeping 100% of package docs, imports, structs, interfaces, and function signatures intact!
* **Anti-Starvation Guard (`packWithinBudget`):** When a workspace has a huge uncommitted `git diff HEAD`, `SliceGitDiff` is capped at **40% of `BudgetTokens`** so at least **60%** of the budget remains guaranteed for query-matched symbol definitions and skeletons.

### Kahn's Topological DAG & Disjoint-File Cold-Start Amortization (`internal/batcher/batcher.go`)
1. `ValidateAndLevelize` runs **Kahn's in-degree algorithm** to partition `WorkUnit`s into parallelizable dependency levels (`Level 0`, `Level 1`, ...) while rejecting cycles (`ErrCycleDetected`) and path-escaping `target_files`.
2. Within each level:
   - `local` units execute first on `$0` local GPUs via `internal/agent`.
   - Any explicit `frontier` units — **plus any failed `local` units at that level** — are fed into `PackDisjointBatches`, which greedily packs units whose `target_files` sets have **zero overlap** into a single pre-pruned `TaskBrief`.
   - If 3 independent units need frontier escalation, coalescing them into 1 `TaskDelegator` call eliminates 2 redundant CLI startups (~24,000 cold-start harness tokens saved!).

---

## 7. Defense-in-Depth Clean-Room Provenance (ADR-001)

Because Galt harvests both Apache-2.0/MIT open-weight models *and* proprietary frontier subscriptions (`claude`, Cursor `agent`, `agy`), clean-room separation is enforced at **three independent layers**:

1. **Pure Policy Evaluator (`internal/provenance/provenance.go`):**
   - `ClassifyOpenWeightModel` maps concrete resolved model tags (e.g. `qwen3.8:27b`, `qwen3.5:9b`, `gpt-oss:20b`, `gemma4:26b` -> `Apache-2.0`; `deepseek-r1`, `phi-4` -> `MIT`) while explicitly rejecting restricted-terms weights (`gemma3`, `llama` -> `Restricted-Model-NoTrain`).
   - `Evaluate` enforces `trainable = true` **if and only if**: `!ProprietaryTainted && ProviderTOS != "proprietary" && VerifyStatus == "passed" && IsTrainableLicense(...)`.
2. **Transitive Lineage Propagation (`internal/store/store.go`):**
   - `RecordExecution` inspects both `ParentExecutionID` (e.g., if a proprietary CLI acted as the Stage 1 Batch Architect or failed-local parent!) *and* every injected recipe hint in `execution_recipes`. Any upstream proprietary taint permanently locks the child execution — and any `--capture-recipe` promoted via `OriginExecutionID` — to `proprietary_lineage = 1`, `source_license = 'Proprietary-NoTrain'`, `trainable = 0`.
3. **SQLite Storage Constraints (`internal/store/migrations/001_init.sql`):**
   - Hard SQL `CHECK` constraints and `BEFORE INSERT` / `BEFORE UPDATE` triggers reject any row attempting `trainable = 1` when `tos_class = 'proprietary'`, `proprietary_lineage = 1`, `verified_pass = 0`, or `source_license` is non-permissive — even if someone writes raw SQL against `store.db`!

---

## 8. Suggested Reading Order Through the Codebase

To study the codebase systematically from leaf types up to full orchestration:
1. `internal/brand/brand.go` & `internal/provenance/provenance.go` — zero-dependency domain types & clean-room policy math.
2. `internal/store/migrations/001_init.sql`, `002_phase2_calibration.sql`, & `internal/store/store.go` — zero-CGO WASM SQLite, WAL 1-writer/4-reader split, FTS5 + `sqlite-vec` RRF, and EWMA calibration.
3. `internal/tokenizer/bpe.go`, `oracle.go`, & `counter.go` — 256-byte BPE bijection, RE2 pre-tokenizer, InsightForge vocab hydration, and 3-tier token accounting.
4. `internal/pruner/go_skel.go`, `lang_skel.go`, & `pruner.go` — Go `go/ast` byte-offset skeletonizer, Python/Rust scanners, and token-budget knapsack packer.
5. `internal/cartridge/cartridge.go` & `init.go` — strict YAML/JSONL decoders and symlink containment (`filepath.EvalSymlinks`).
6. `internal/providers/types.go`, `openai_compat.go`, `vision.go`, `llama_lora.go`, & `cli_runner.go` — `TurnCompleter` vs `TaskDelegator` and 3-rule vision policy.
7. `internal/mcp/canonical.go`, `client.go`, & `server.go` — recursive JSON Schema canonicalizer and official `modelcontextprotocol/go-sdk` client/server adapters.
8. `internal/agent/tools.go` & `loop.go` — contained file primitives and KV-cache-immutable multi-turn specialist loop.
9. `internal/verify/verify.go` — `mise`/`.venv`-aware deterministic verification runner with Unix process-group timeouts.
10. `internal/router/router.go`, `internal/batcher/batcher.go`, & `internal/cli/cli.go` — end-to-end routing, DAG batch amortization, and stdlib CLI dispatch.
