# Galt (GaltOps)

**Galt** (`galt`, by **GaltOps**) is an open, zero-CGO (`CGO_ENABLED=0`) local-first ops orchestration harness, clean-room hybrid recipe cache (`FTS5` + `sqlite-vec` RRF), and domain **Cartridge** runtime written in Go.

## Mission & Local-First Ops Architecture
- **Shadow-Mode-First Ops Operator & Earned Autonomy (`--mode shadow` -> `--auto-approve-verified`):** Pulls workspace logs/configs, deterministically skeletonizes AST/diff noise, applies **deterministic pre-flight and tool-layer credential pattern redaction** (`[REDACTED_*]`) plus **sensitive credential-file read blocking** (`.env`, SSH/TLS private keys, `kubeconfig`, `cartridge.key`, `.aws/credentials`), pre-verifies edits inside an isolated `ShadowOverlay` snapshot (`0` bytes modified on disk), pauses at **`Decision [APPROVE / REJECT / ESCALATE]:`** (or auto-approves strictly on high-confidence verified recipe hits via `--auto-approve-verified`), and snapshots an atomic filesystem-only rollback checkpoint before flushing (`galt undo`).
- **24 Base Cartridges (Apache-2.0) + Unlimited Local Recipe Compounding:** `galt init` ships with 24 **Base Cartridges** across core systems/IaC (**`ops:containers`**, **`ops:linux`**, **`iac:opentofu`**, **`config:ansible`**, **`k8s:tanka`**, **`k8s:helm-kustomize`**, **`sec:vault`**, **`ops:mise`**, **`arch:diagrams`**, **`lang:go`**, **`lang:python`**, **`lang:rust`**) and full-lifecycle infrastructure discovery, FinOps, multi-cloud, observability, alert triage, database, and CI/CD domains (**`discover:infra`**, **`discover:network`**, **`finops:budget`**, **`cloud:aws`**, **`cloud:gcp`**, **`cloud:azure`**, **`cloud:cloudflare`**, **`cloud:digitalocean`**, **`obs:stack`**, **`triage:alerts`**, **`db:postgres`**, **`cicd:pipelines`**) — providing Day-1 domain routing, deterministic verification & drift guards, **90+ clean-room starter recipes** for routine fixes (`Cached recipe -> <cartridge>/<slug>`), typed cross-Cartridge discovery/budget chaining (`--emit-facts`, `--facts`, `--constraints`), and **unlimited local compounding** of your team's own verified fixes (`clean_room: true`, `trainable: true`). Complex stateful workflows—such as **Zero-Deletion Operator Migration Packs** (CloudNativePG, GitHub ARC, cert-manager, Prometheus, OpenBao) and **HA Quorum / Split-Brain Failover / CIS Hardening Packs**—ship separately as **Pro Production & Migration Cartridges** (Commercial `.cartridge.enc`, Early Access / Design-Partner Preview).
- **Vendor-Agnostic Open-Source Inference + 3-Tier Commercial Policy (`commercial_mode`):**
  - **External / Team / Commercial Posture (`galt init --commercial` -> `commercial_mode: true` / `$GALT_COMMERCIAL_MODE=1`):**
    1. **Tier 1 — Local / OSS Inference (Default):** Standardized `/v1/*` self-hosted runtimes (**Ollama**, **vLLM**, **llama.cpp `llama-server`**, **SGLang**, **LM Studio**, **LocalAI**, **LiteLLM**), with **GaltForge** recommended as our ensured full-feature companion runtime (`GALTFORGE_BASE_URL` / `GALTFORGE_API_KEY` — 0-VRAM `/v1/tokenizer` oracle, deterministic KV-cache prefixing, dual-GPU auto-leasing, local vision PII containment, ComfyUI images, and `/mcp` ops tools) without ever enforcing vendor lock-in.
    2. **Tier 2 — Per-User Official CLI Delegation (`user_cli_delegate`, Opt-In Interactive Only, `allow_user_cli_delegate: false` by default):** Lets an individual engineer on an interactive TTY workstation delegate explicit **`[ESCALATE]`** / **`/escalate`** handoffs to unmodified, locally installed official provider CLIs authenticated directly by that user (`claude`, `agy`, `codex`, `cursor agent`) — enforcing a fail-closed **1-human-1-seat lock** (hard-blocked on non-TTY, `CI=true`, `mcp serve`, `batch`, and `run_subagents`), hard `concurrency = 1` clamping, zero vendor OAuth/cookie credential-file access, per-vendor compliance caveats (`galt providers capabilities --json`), and [ADR-001](docs/architecture/ADR-001-clean-room-provenance.md) `trainable = false`.
    3. **Tier 3 — BYOK Enterprise APIs (Required for Automation & Scale):** Zero-resale BYOK cloud APIs (**Anthropic Messages**, **Google Gemini**, **OpenAI / ChatGPT**, **xAI Grok**, **OpenRouter**, **Cursor Cloud Agents**) mandatory for headless, CI/CD, daemon/MCP, `galt batch`, and parallel subagent fan-out workloads.
  - **Local Dev / Dogfooding Posture (`commercial_mode: false`, personal workstation default):** Keeps all OSS, BYOK, and personal CLI adapters active without commercial seat locks for local individual dogfooding.
- **Provider-Aware Parallel Multi-Agent Engine & Zero-CGO Engineering Diagrams:** Schedules concurrent file-disjoint DAG `WorkUnit` waves (`galt batch --concurrency`) and in-loop `run_subagents` (`explore` read-only + `execute` file-disjoint write locks) with post-wave DAG level-barrier verification, alongside a built-in zero-CGO Mermaid/D2/Graphviz/SVG -> `.svg` & `.png` diagram compiler (`galt diagram render`).
- **Defense-in-Depth Clean-Room & Commercial Provenance ([ADR-001](docs/architecture/ADR-001-clean-room-provenance.md)):** Third-party proprietary outputs (`Proprietary-NoTrain`) and commercial Pro Cartridge runs (`GaltOps-Commercial`, sticky across `galt chat` sessions until `/clear`) are locked to `trainable = 0` across Go policy evaluation, transitive parent/recipe lineage tracking, SQLite v4 `CHECK` constraints + immutable triggers, and pre-flight QLoRA SHA-256 attestation gates—while pure Apache-2.0 Base Cartridge runs and customer-authored clean-room recipes remain 100% exportable and trainable.

---

## Quickstart

```bash
# 1. Build static zero-CGO Linux binary (./bin/galt), inspect 4-track version metadata, and run zero-CGO + -race test suite
mise run build
./bin/galt --version
./bin/galt version --json
mise run verify

# 2. Initialize ~/.config/galt (auto-seeds all 24 Base Cartridges & 90+ clean-room starter recipes!)
#    External/team/commercial users: pass `--commercial` to enforce BYOK + OSS inference only.
./bin/galt init
./bin/galt doctor
./bin/galt providers list
./bin/galt providers capabilities
./bin/galt cartridge list

# 3. Search pre-seeded Core Ops recipes immediately on Run #1 (zero cold-start empty cache)
./bin/galt cache search "OOMKilled memory limit healthcheck" --tag ops:containers
./bin/galt cache search "haproxy backup rollback" --tag config:ansible

# 4. Exact pure-Go BPE tokenization & deterministic pre-flight context pruning + pattern scrubbing
./bin/galt tokenize --model qwen3.5:9b --file internal/batcher/batcher.go
./bin/galt prune --work-dir . --prompt "ValidateAndLevelize PackDisjointBatches" --budget 4096

# 5. Shadow-Mode Ops diagnosis + diff preview + [APPROVE / REJECT / ESCALATE] + post-APPROVE rollback
./bin/galt run --mode shadow --tag ops:containers --prompt "Harden compose service and add healthcheck" --work-dir /path/to/stack --verify --capture-recipe
./bin/galt undo --list
./bin/galt undo --work-dir /path/to/stack

# 6. Read-only discovery -> FinOps budget -> Solution chaining & stateless CI/CD SARIF/JUnit gates
./bin/galt run --tag discover:infra --shell readonly --work-dir /path/to/stack --emit-facts ./infra-facts.json --prompt "Audit hosts, workloads, and risks"
./bin/galt run --ci --timeout 5m --tag cloud:aws --facts ./infra-facts.json --constraints ./budget.yaml --mode shadow --work-dir /path/to/iac --output sarif --report-out ./galt.sarif.json --diff-out ./galt.patch --prompt "Audit IAM, SG ingress, and S3 lifecycle drift"

# 7. Consent-first diagnostic feedback (always dry-run inspectable, zero auto-upload) & opt-in anonymized telemetry (`off` by default)
./bin/galt feedback submit --last --dry-run
./bin/galt telemetry status

# 7. Deterministic engineering diagrams (Mermaid/D2/Graphviz/SVG -> SVG & PNG) & generative images
./bin/galt diagram render --file docs/api.mmd -o docs/api.svg --format both
./bin/galt image generate --prompt "Isometric dark-mode Kubernetes cluster hero graphic" -o docs/hero.png

# 8. Provider-aware parallel 3-tier DAG batcher & MCP server for external open-source agents
./bin/galt batch --goal "Refactor config loader and add tests" --work-dir /path/to/repo --concurrency 0 --verify
./bin/galt mcp serve --transport stdio

# 8. Phase 3: Air-gapped container eval, Idle-Time Critic, clean-room SFT/DPO export & reproducible bundles
./bin/galt eval run ./cartridges/lang-go --compare-baseline --sandbox docker
./bin/galt critic status
./bin/galt critic run --limit 5
./bin/galt export training --out ./exports/chatml --format chatml
./bin/galt cartridge pack ./cartridges/lang-go -o ./dist/lang-go.cartridge.tar.gz

# 9. Phase 4 & Commercial Cartridges: Native interactive CLI (`galt chat`), QLoRA training & `.cartridge.enc` v2 keyring
./bin/galt chat --work-dir . --verify
./bin/galt cartridge sockets
./bin/galt cartridge train ./cartridges/lang-go --dry-run
./bin/galt cartridge install ./dist/lang-go.cartridge.tar.gz --dest ./cartridges --force
./bin/galt cartridge keygen
./bin/galt cartridge verify ./dist/pro-operator-migrations.cartridge.enc
```

---

## Deep-Dive Documentation
- **[Neovim, Interactive `galt chat` & OpenCode Usage Guide](NEOVIM_USAGE.md)** — Hands-on daily workflow tutorial covering Kickstart.nvim `<leader>a` keymaps, `:GaltEdit` / `:GaltNew` / `:GaltBatch` / `:GaltChat` / `:GaltOpenCode` commands, slash commands in `galt chat`, 4-tier routing switches, and training your own clean-room QLoRA GGUF Cartridges.
- **[White-Box Architecture & Go Systems Engineering Deep Dive](docs/GO_AND_LLM_HARNESS_DEEP_DIVE.md)** — Detailed code tour explaining Go idioms (implicit interfaces, slice aliasing, pointer tri-states, `UseNumber()`, `RWMutex`/`Once`, Unix process-group `Setpgid` + `WaitDelay`), WASM SQLite WAL pools, Byte-Level BPE bijections, KV-cache prefix physics, Turn-2 vision eviction, `go/ast` byte-offset skeletonization, and Kahn's DAG batcher.
- **[Phase 3 Deep Dive: Container Sandboxes, Benchmark Ablations, Critic & SFT/DPO Exports](docs/PHASE3_SANDBOX_EVAL_AND_CRITIC_DEEP_DIVE.md)** — Linux OCI namespace/capability isolation (`--network=none`, `--cap-drop=ALL`, staging copy isolation), `yaml.Node` comment-preserving AST surgery, transitive anti-laundering state machines, SFT vs. DPO math, streaming `io.MultiWriter` hashing, and reproducible `.tar.gz` bomb/zip-slip defenses.
- **[Phase 4 Deep Dive: Clean-Room QLoRA, GGUF LoRA Internals, REPL Design & Neovim Lua](docs/PHASE4_QLORA_TUI_AND_EDITOR_DEEP_DIVE.md)** — 4-bit NF4 QLoRA math & `bfloat16` Blackwell/Ada scaling, completion-only `-100` loss masking, binary GGUF v2/v3 header & `llama-server` `/lora-adapters` hot-swapping, 4-tier Quota-Shield economics, `bufio.Reader` REPL stream separation, and non-blocking Neovim `vim.system` + `vim.schedule` event-loop architecture.
- **[Operator, Cartridge Authoring & External Agent Integration Guide](docs/OPERATOR_AND_INTEGRATION_GUIDE.md)** — Practical CLI reference, OpenCode / Goose / Hermes / Claude / Cursor MCP integration configs, clean-host Dockerized OSS agent E2E testing (`mise run e2e-oss`), custom Cartridge authoring & packaging, and hard-capped OpenRouter setup.
- **[ADR-001: Clean-Room Provenance](docs/architecture/ADR-001-clean-room-provenance.md)** — Three-layer IP & license enforcement specification.
- **[Project Roadmap](ROADMAP.md)** & **[Open-Core Governance](GOVERNANCE.md)** — Release milestones, Cartridge tier boundaries, and contribution model.
