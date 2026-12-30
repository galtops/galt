# Galt (GaltOps) Operator, Cartridge Authoring & External Agent Integration Guide

This manual covers day-to-day operation of `galt`: running local specialists against any OpenAI-compatible open-source `/v1` inference server (**Ollama**, **vLLM**, **llama.cpp `llama-server`**, **SGLang**, **LM Studio**, **LocalAI**, **LiteLLM**, or optional companion **GaltForge**), driving Galt from **open-source coding agents** (OpenCode, Goose, Hermes, Neovim) via MCP, orchestrating multi-file DAG batches, and authoring or syncing domain **Cartridges**.

---

## 1. Quickstart & Workspace Initialization

Build the static zero-CGO binary (`mise` Go 1.27) and inspect the 4-track version & schema diagnostics:
```bash
mise run build
# Produces statically linked ./bin/galt (zero CGO / libc dependencies)
./bin/galt --version        # 100% filesystem-free single-line SemVer 2.0.0 (-v is reserved for verbose logging)
./bin/galt version --json   # Zero-side-effect SQLite header probe, schema v5, envelope & signing key capabilities
./bin/galt doctor           # End-to-end provider, CA trust, Cartridge signature, and SQLite health check
```

Out of the box, `galt init` configures standardized local **Ollama** (`http://localhost:11434/v1`) with zero external service dependency. If you also run a companion **GaltForge** instance (or any authenticated `/v1` gateway), configure its URL and key in `~/.config/galt/.env` (`0600`) or `~/.config/galt/providers.yaml`:
```dotenv
GALTFORGE_BASE_URL=https://galtforge.example.com/v1
GALTFORGE_API_KEY=gf_live_...
GALTFORGE_EMBED_MODEL=qwen3-embedding:0.6b
GALTFORGE_EMBED_DIM=1024
# Optional private-VPC internal CA trust (populated automatically by `pair-client.sh --include-ca-cert`,
# or set GALT_CA_CERT_FILE / `ca_cert_file:` in providers.yaml for any self-hosted internal-CA gateway):
# GALTFORGE_CA_CERT_FILE=/home/operator/.config/galt/galtforge-ca.crt
# GALTFORGE_CA_CERT_SHA256=<64-hex-der-sha256>
# GALTFORGE_CA_CERT_B64=<base64-pem>
```

Initialize your Galt state directory (`~/.config/galt` or `--config-dir <dir>` / `$GALT_HOME`), which auto-discovers and seeds all **24 Base Cartridges (Apache-2.0)** and **92 clean-room starter recipes** into the hybrid `FTS5` + `sqlite-vec` cache:
```bash
./bin/galt init
# External/team/commercial workstations: pass `--commercial` to enforce 3-tier commercial_mode: true

./bin/galt cartridge list
./bin/galt providers list
./bin/galt providers capabilities
```

### The 24 Base Cartridges (Apache-2.0)

Every Base Cartridge ships with Day-1 domain routing, deterministic verification & drift guards, 3–5 clean-room starter recipes for routine fixes, and unlimited local compounding of your team's own verified fixes (`clean_room: true`, `trainable: true`):

| Capability Tag | Directory | Verification Gates (`--verify`) | Optional MCP / Triggers |
| :--- | :--- | :--- | :--- |
| `ops:containers` | `cartridges/ops-containers` | `docker compose config -q` | `config_convert` |
| `ops:linux` | `cartridges/ops-linux` | `bash -n` syntax validation | `net_cidr` |
| `iac:opentofu` | `cartridges/iac-opentofu` | `tofu fmt -check -recursive`, `tofu validate` | — |
| `config:ansible` | `cartridges/config-ansible` | `ansible-playbook --syntax-check` | `config_convert` |
| `k8s:tanka` | `cartridges/k8s-tanka` | `jsonnetfmt --test` / `tk eval` | — |
| `k8s:helm-kustomize` | `cartridges/k8s-helm-kustomize` | Helm chart/Kustomize governance, `>262 KiB` SSA & `status.storedVersions` drift checks | — |
| `sec:vault` | `cartridges/sec-vault` | OpenBao / Vault HCL & KV-v2 declarative validation | — |
| `ops:mise` | `cartridges/ops-mise` | `mise tasks ls` | — |
| `arch:diagrams` | `cartridges/arch-diagrams` | Zero-CGO Mermaid / D2 / Graphviz / SVG diagram validation | — |
| `lang:go` | `cartridges/lang-go` | `go vet ./...`, `go test -race ./...` | `code_validate` |
| `lang:python` | `cartridges/lang-python` | `python3 -m compileall -q .`, `python3 -m unittest discover -q` | `code_validate` |
| `lang:rust` | `cartridges/lang-rust` | `cargo check`, `cargo clippy -- -D warnings`, `cargo test` | — |
| `discover:infra` | `cartridges/discover-infra` | `galtops.com/v1alpha1` `InfraFacts` schema, severity & zero-secret audit | — |
| `discover:network` | `cartridges/discover-network` | RFC1918/IPv6 CIDR overlap, wildcard exposure & egress SPOF verification | — |
| `finops:budget` | `cartridges/finops-budget` | `BudgetConstraints` schema & exact BOM `line_items` sum `<= monthly_ceiling_usd` | — |
| `cloud:aws` | `cartridges/cloud-aws` | Least-privilege IAM, leaf-block SG `22`/`3389` `0.0.0.0/0` block, `tofu fmt` | — |
| `cloud:gcp` | `cartridges/cloud-gcp` | Custom SA + no `roles/owner`/`roles/editor`, firewall leaf-block `22`/`3389`, `tofu fmt` | — |
| `cloud:azure` | `cartridges/cloud-azure` | Managed Identity + NSG `22`/`3389` wildcard block + Storage HTTPS/public-blob guards, `tofu fmt` | — |
| `cloud:cloudflare` | `cartridges/cloud-cloudflare` | Zero hardcoded tokens/keys, SSL `full`/`strict` (never `off`/`flexible`), R2 lifecycle | — |
| `cloud:digitalocean` | `cartridges/cloud-digitalocean` | VPC-scoped DB/Droplet firewall leaf-block `22`/`5432`/`6379` guards, `tofu fmt` | — |
| `obs:stack` | `cartridges/obs-stack` | OTel Collector `memory_limiter` + `batch` + `service.pipelines`, non-empty PromQL `expr` | `alertmanager` |
| `triage:alerts` | `cartridges/triage-alerts` | Zero-secret incident ticket/runbook structure & multi-vendor `--event-file` triage | `alertmanager`, `grafana`, `datadog`, `nagios`, `slack` |
| `db:postgres` | `cartridges/db-postgres` | `pg_hba.conf` `trust`/`password` block, `lock_timeout` + outside-tx `CONCURRENTLY` SQL checks | — |
| `cicd:pipelines` | `cartridges/cicd-pipelines` | Unpinned action/image `:latest` block, GitHub `${{ }}` `run:` injection guard, explicit `permissions:` | — |

> **Clean-Host Resolution (`internal/verify`):** Verification commands automatically inspect `<work-dir>/.venv/bin` and `~/.local/share/mise/shims` before `/usr/bin`, so project-local virtualenvs and `mise`-managed toolchains (`go`, `tofu`, `tk`, `jsonnetfmt`, `cargo`) resolve cleanly without global host installs.

---

## 2. Core CLI Workflows

### 2.1 White-Box Tokenization & Oracle Parity (`galt tokenize`)
Hydrate and disk-cache a model's GGUF BPE vocabulary from a companion **GaltForge** instance (`0` GPU VRAM) and verify exact token parity (`delta=+0`) against `POST /v1/tokenize` (standard `/v1` engines fall back automatically to pure-Go BPE + SQLite EWMA calibration):
```bash
./bin/galt tokenize --model qwen3.5:9b --verify-oracle --file internal/batcher/batcher.go
```
Once cached under `~/.config/galt/vocab-cache/`, `galt tokenize` and `galt prune` retain exact Tier-1 BPE token counting completely offline.

### 2.2 Deterministic AST Context Pruning (`galt prune`)
Skeletonize a Go/Python/Rust workspace (preserving imports, types, doc comments, and query-matched function bodies + capped `git diff HEAD`) inside a strict token ceiling:
```bash
./bin/galt prune \
  --work-dir /path/to/repo \
  --prompt "ValidateAndLevelize PackDisjointBatches" \
  --budget 4096 \
  --model qwen3.5:9b
```
Add `--json` when piping structured slice metadata into scripts.

### 2.3 Single-Specialist Routing & Multi-Turn Local Agent Loop (`galt run`)
* **Side-effect-free dry-run** (previews Cartridge selection, hybrid cache hits, and clean-room provenance with zero LLM calls or SQLite writes):
  ```bash
  ./bin/galt run --tag k8s:tanka --prompt "Create a non-root Deployment Jsonnet mixin" --dry-run
  ```
* **Multi-turn local specialist edit + deterministic verification + clean-room recipe promotion:**
  ```bash
  ./bin/galt run \
    --tag lang:go \
    --model qwen3.8:27b \
    --prompt "Create retry.go with exponential jitter backoff and retry_test.go" \
    --agent \
    --prune-budget 4096 \
    --work-dir /path/to/project \
    --verify \
    --capture-recipe
  ```
  *Note:* When paired with **GaltForge**, passing a dual-GPU model (`--model qwen3.6:35b`, `qwen3.8:27b-q5`, or `gemma4:26b`) automatically sends `X-GaltForge-Auto-Lease: true` so GaltForge leases GPU 1 on demand (this header is omitted automatically on standard OSS `/v1` endpoints).
* **Explicit frontier CLI execution (`claude_cli`, `cursor_agent`, `google_agy`):**
  ```bash
  ./bin/galt run \
    --tag lang:go \
    --provider claude_cli \
    --work-dir /path/to/project \
    --verify \
    --prompt "Audit concurrency edge cases and add regression tests"
  ```
  *(Executions via proprietary CLIs are automatically recorded with `tos_class=proprietary`, `proprietary_lineage=true`, `license=Proprietary-NoTrain`, `trainable=false`.)*

### 2.4 3-Tier Hierarchical DAG Batcher (`galt batch`)
Decompose a multi-file goal into a topological DAG of `WorkUnit`s, executing `local` units on `$0` local GPUs and coalescing same-level `frontier` (or failed-local) units with disjoint `target_files` into a single pre-pruned `TaskBrief`:
```bash
# Preview heuristic DAG & batch schedule with zero LLM/DB side effects:
./bin/galt batch --goal "Add metrics middleware and unit tests" --work-dir /path/to/repo --dry-run

# Execute full Architect -> Pruner/Batcher -> Worker pipeline:
./bin/galt batch \
  --goal "Implement metrics.go and healthz.go with table-driven tests" \
  --work-dir /path/to/repo \
  --architect auto \
  --verify \
  --capture-recipe
```
You can also supply a hand-authored or CI-generated `BatchPlan` JSON file via `--plan-file plan.json`, or force frontier planning via `--architect frontier` / `--architect cursor_agent`.

---

## 3. Integrating External Open-Source Agents via MCP (`galt mcp serve`)

External agents (OpenCode, Block Goose, Hermes Agent, Claude Code, Cursor, Neovim MCP plugins) should **never** treat Galt as a fake `/v1/chat/completions` proxy over subscription CLIs (which causes double tool-looping). Instead, connect your agent directly to your preferred primary LLM (e.g. Ollama/vLLM `/v1`, companion **GaltForge** `/v1`, or a frontier subscription) and attach **Galt as an MCP server**.

Galt exposes four high-leverage MCP tools:
1. `galt_cache_search` — Hybrid `FTS5` + `sqlite-vec` RRF lookup over your verified cross-project recipes.
2. `galt_prune_context` — Deterministic `go/ast` + Python/Rust skeletonizer & diff packer within a hard token budget.
3. `galt_run_specialist` — Offloads bounded coding/infra tasks to a local Cartridge specialist + verification suite (`$0` local GPU, escalating only if needed).
4. `galt_providers_status` — Reports live active/expired/budget status across local, CLI, and metered backends.

### Option A: OpenCode (`opencode.json` — Local `stdio` or Loopback HTTP)
Drop `opencode.json` into your project root (or `~/.config/opencode/opencode.json`) to run **100% open-source OpenCode + local `/v1` inference (Ollama, vLLM, or GaltForge) + Galt MCP**:
```json
{
  "provider": {
    "local_openai": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Local Open-Source Inference",
      "options": {
        "baseURL": "http://localhost:11434/v1",
        "apiKey": "ollama"
      },
      "models": {
        "qwen3.8:27b": { "name": "Qwen 3.8 27B" },
        "qwen3.5:9b": { "name": "Qwen 3.5 9B" }
      }
    }
  },
  "mcp": {
    "servers": {
      "galt": {
        "type": "local",
        "command": [
          "~/.local/bin/galt",
          "mcp", "serve",
          "--transport", "stdio",
          "--env-file", "<path-to-galt-repo>/.env",
          "--cartridges-dir", "<path-to-galt-repo>/cartridges"
        ]
      }
    }
  }
}
```
Or run Galt as a persistent loopback Streamable HTTP daemon (refuses non-loopback `0.0.0.0` binds by default, and supports `--auth-token-env` to require `Authorization: Bearer` from local clients on multi-process hosts):
```bash
./bin/galt mcp serve --transport http --listen 127.0.0.1:9091 --auth-token-env GALT_MCP_TOKEN
```
And point any Streamable-HTTP MCP client (OpenCode, Hermes Agent, Goose) at `http://127.0.0.1:9091/mcp`.

### Option B: Clean-Host Dockerized OpenCode E2E Suite (`mise run e2e-oss`)
To test the entire external open-source agent stack end-to-end without installing Node/OpenCode on your Fedora or Arch host:
```bash
mise run e2e-oss
# Runs ./hack/oss-agent-e2e/run_e2e.sh inside an ephemeral non-root Docker container (--rm)
```

### Option C: Claude Code / Cursor MCP Client
Add Galt as a local `stdio` MCP tool server so Claude or Cursor can search your local hybrid recipe cache (`galt_cache_search`), pre-prune large Go/Rust/Python packages locally (`galt_prune_context`), and offload routine boilerplate + test runs to `$0` local `qwen3.8:27b` (`galt_run_specialist`):
```bash
claude mcp add galt -- ~/.local/bin/galt mcp serve \
  --transport stdio \
  --env-file <path-to-galt-repo>/.env \
  --cartridges-dir <path-to-galt-repo>/cartridges
```

---

## 4. Authoring & Extending Custom Cartridges

Anyone can create and share new domain Cartridges without modifying or recompiling Galt's Go source.

### Step 1: Scaffold a Clean-Room `v1alpha1` Cartridge
```bash
./bin/galt cartridge init ./cartridges/db-postgres --tag db:postgres --with-mcp
```
This creates four contained files:
- `cartridge.yaml` — strict `galtops.com/v1alpha1` manifest (`metadata`, `runtime`, `provenance`, `prompt`, `recipes`, `tools`, `verification`).
- `system.md` — static specialist instructions placed at bytes `0..N` of the KV-cache prefix (never put timestamps or per-task variables in `system.md`!).
- `recipes.jsonl` — newline-delimited seed recipes indexed into `FTS5` + `sqlite-vec` on `galt cartridge load`.
- `tools.mcp.json` *(when `--with-mcp` is set)* — explicit `allowed_tools` list bounding which upstream MCP tools this specialist may call.

### Step 2: Add Deterministic Verification Commands
Edit `verification.commands` in `cartridge.yaml` using explicit `argv` arrays (no `sh -c` injection):
```yaml
verification:
  sandbox: none
  commands:
    - name: sql-lint
      cmd: ["python3", "-m", "unittest", "discover", "-q"]
      required: true
```
> **ADR-001 Reminder:** An execution only earns `verified_pass = true` (and `trainable = true`) when **at least one `required: true` verification command** runs and exits `0`.

### Step 3: Load, Benchmark & Package
```bash
./bin/galt cartridge load ./cartridges/db-postgres
./bin/galt run --tag db:postgres --prompt "Design an idempotent Patroni healthcheck query" --dry-run

# Pack a bit-for-bit reproducible .cartridge.tar.gz bundle with embedded SHA256SUMS:
./bin/galt cartridge pack ./cartridges/db-postgres -o ./dist/db-postgres.cartridge.tar.gz

# Cryptographically verify & inspect an archive (defends against zip-slip, symlinks & tampered files):
./bin/galt cartridge verify ./dist/db-postgres.cartridge.tar.gz
```

### Step 4: Installing & Verifying Pro Production & Migration Cartridges (`.cartridge.enc` v2)
Complex stateful production packs (such as **Zero-Deletion Operator Migration Packs** for CloudNativePG, GitHub ARC, cert-manager, Prometheus, and OpenBao, plus **HA Quorum / Split-Brain Failover / CIS Hardening Packs**) ship as per-customer encrypted `.cartridge.enc` v2 bundles (`galtcart.enc/v2`):
```bash
# 1. Generate (or rotate) your 0600 customer X25519 keyring (~/.config/galt/cartridge.key)
#    and share ONLY the printed `galt-x25519-pub:...` public token with GaltOps:
./bin/galt cartridge keygen

# 2. Keyless Security / CISO Audit: verify the outer raw-frame Ed25519 signature and inspect
#    every plaintext verification.commands entry WITHOUT needing cartridge.key:
./bin/galt cartridge verify ./pro-operator-migrations.cartridge.enc

# 3. Install the encrypted bundle (copies only the 0600 .cartridge.enc file; 0 directories
#    extracted to disk and 0 proprietary seed recipes written to store.db):
./bin/galt cartridge install ./pro-operator-migrations.cartridge.enc
```
At runtime, `.cartridge.enc` playbooks and recipes decrypt strictly in memory (`RLIMIT_CORE=0` best-effort), fall back automatically across embedder mismatches (`<0.3ms` in-RAM BM25F on `galt run`; `4s` lazy in-RAM batch re-embedding cached per session on `chat`/`mcp`/`batch`), and stamp derived traces as `GaltOps-Commercial` (`trainable = 0`, excluded from `galt export training`) while leaving all pure `Apache-2.0` Base Cartridge runs and customer-authored clean-room recipes unaffected.

---

## 5. Phase 3 Self-Improvement, Sandboxed Eval & Clean-Room Training Exports

### 5.1 Air-Gapped Container Verification (`--sandbox docker|podman`)
Any Cartridge or CLI run can execute its verification suite inside an air-gapped (`--network=none`), capability-dropped (`--cap-drop=ALL`), non-root OCI container mounted over an ephemeral staging copy of `--work-dir` (so untrusted test code can never touch the network or mutate your real Git working tree):
```bash
./bin/galt run \
  --tag lang:go \
  --prompt "Add bounded jitter helper and table-driven tests" \
  --agent \
  --work-dir /path/to/repo \
  --verify \
  --sandbox docker
```
Allowed images default to `golang:1.27-bookworm`, `golang:1.27`, `python:3.12-slim`, `rust:1-slim`, `alpine:latest`, `node:26-alpine`, `galt-sandbox:local`, and `galtforge-sandbox:local` (extendable via `GALT_VERIFY_ALLOWED_IMAGES="my-image:local"`).

### 5.2 Deterministic Benchmark & A/B Ablation Runner (`galt eval`)
Measure objective `pass@1` and adaptation token savings of a Cartridge against the unadapted raw Base Socket:
```bash
# Run Cartridge eval suite and compare against raw unadapted Base Socket:
./bin/galt eval run ./cartridges/lang-go \
  --model qwen3.5:9b \
  --compare-baseline \
  --sandbox docker \
  --update-manifest

# View persisted historical benchmark runs from SQLite:
./bin/galt eval list --tag lang:go
```
Passing `--update-manifest` surgically updates `eval.metrics` inside `cartridge.yaml` via `yaml.Node` AST editing without disturbing comments.

### 5.3 Idle-Time Critic (`galt critic`)
Whenever a cached recipe accumulates `>= 2` verification failures since baseline with `< 80%` pass rate, Galt flags it into SQLite's `review_queue`. Run the Idle-Time Critic manually, via `mise`, or on a nocturnal `systemd --user` timer to refine brittle recipes on your `$0` local dual-GPU teachers (`qwen3.6:35b` / `qwen3.8:27b`):
```bash
# Inspect pending & resolved review_queue items:
./bin/galt critic status

# Refine pending brittle recipes, verify in isolated sandboxes, and supersede v -> v+1:
./bin/galt critic run --limit 5 --model qwen3.6:35b
```
> **Anti-Laundering Guarantee:** If a flagged recipe (or any failure trace fed into the Critic) carried `Proprietary-NoTrain` lineage, the refined `v+1` recipe upgrades your private local cache while staying strictly locked to `trainable=false`.

### 5.4 Clean-Room SFT & DPO Dataset Exporter (`galt export training`)
Export verified, secret-scrubbed, deduplicated clean-room training shards (`WHERE trainable = 1 AND verified_pass = 1 AND proprietary_lineage = 0`) + a cryptographic `attestation.json` SHA-256 provenance manifest for Phase 4 QLoRA fine-tuning:
```bash
# Supervised Fine-Tuning (ChatML or ShareGPT):
./bin/galt export training --out ./exports/sft-chatml --format chatml

# Direct Preference Optimization (clean-room chosen vs clean-room failed rejected pairs):
./bin/galt export training --out ./exports/dpo --format dpo
```

### 5.5 Enabling Hard-Capped OpenRouter (`metered_api`) When Ready
OpenRouter ships `enabled: false` and `monthly_cap_usd: 0.0` by default. Once you create an OpenRouter account and set a per-key credit cap on OpenRouter's dashboard:
1. Export `OPENROUTER_API_KEY` or `OPEN_ROUTER_API_KEY` (e.g. `source ~/.openRouterApi`) or add it to your gitignored `.env` (`0600`). Galt resolves both `OPENROUTER_API_KEY` and `OPEN_ROUTER_API_KEY` automatically for `id: openrouter`.
2. Edit `~/.config/galt/providers.yaml` under `id: openrouter`:
   ```yaml
   - id: openrouter
     kind: metered_api
     tos_class: proprietary
     enabled: true
     base_url: https://openrouter.ai/api/v1
     api_key_env: OPENROUTER_API_KEY
     default_model: deepseek/deepseek-chat
     monthly_cap_usd: 5.00
     input_cost_per_1m_usd: 0.55
     output_cost_per_1m_usd: 2.19
   ```
Galt checks both live SQLite monthly spend and in-flight multi-turn spend before every HTTP turn, failing closed with `ErrBudgetCapReached` before any request can exceed `monthly_cap_usd` (and automatically rolling over to `$0.00` on a new UTC `YYYY-MM` calendar month).
