# Galt (GaltOps) Roadmap (Reference Only — Do Not Implement in Phase 1)

This document captures the full multi-phase vision for **Galt** (`galt`, by **GaltOps**, `galtops.com`).

**Scope rule for coding agents:** Implement **Phase 1 only** per `PHASE1_PROMPT.md`. Preserve the architectural seams below (`capability_tag`, `trainable` provenance flags, `AdapterLoader` hooks, and `cartridge.v1alpha1` fields) so later phases slot in without rewrites.

---

## Target Split (The 60/40 Symbiosis Model)
- **~60% Routine Execution:** Local micro-models (soft cartridges first, LoRA adapters later) + verified SQLite recipe cache + deterministic checks.
- **~40% Complex Reasoning:** Frontier subscriptions (`agy`, Cursor `agent`, `claude` until expiration) for architecture, ambiguous debugging, and grading rubrics.
- **Clean-Room Rule:** Proprietary outputs (`tos_class = 'proprietary'`) are hard-locked to `trainable = 0` in Go and SQLite. They can help your private local cache, never shared training sets or published weights.

---

## Phase 1: Core Harness & Clean-Room Store *(Current Build)*
- Zero-CGO Go binary (`ncruces/go-sqlite3` + `sqlite-vec-go-bindings/ncruces`) with WAL, FTS5, and `vec0` RRF search.
- Provider registry with `enabled`, `expires_at` (e.g., Claude expiring `2027-01-02`), `monthly_cap_usd`, and OpenRouter disabled stub.
- Soft Cartridge loader (`cartridge.yaml` `v1alpha1`, `system.md`, `recipes.jsonl`).
- Basic CLI (`init`, `providers list`, `cartridge load`, `cache search`, `run --dry-run`) and provenance unit tests.

## Phase 2: Context Pruner, Batcher & MCP
- Deterministic local context pruning (`ripgrep`, `git diff`, AST/symbol extraction) + token budget estimation before cloud calls.
- Tier 1 (Architect) → Tier 2 (Pruner/Batcher) → Tier 3 (Worker) batching to amortize CLI cold-start tax.
- `llama-server` dynamic LoRA hot-swap client (`AdapterLoader` seam) alongside Ollama `/v1`.
- Standard MCP tool bindings (`modelcontextprotocol/go-sdk`) and post-run verification gates (`go test`, `terraform validate`, `ansible-playbook --check`).

## Phase 3: Idle-Time Critic & Community Packaging
- Background `review_queue` worker on local GPUs to refine brittle/high-use recipes and re-verify deterministically.
- `galt eval` runner comparing raw Base Sockets against Cartridges.
- Sandboxed verification (rootless Podman/Docker with `--network=none`) for untrusted community Cartridges.
- Clean-room JSONL exporter strictly filtered to `trainable = 1 AND verified_pass = 1` and permissive licenses.

## Phase 4: The Micro-Model Forge & Registry
- Pinned Apache-2.0 / MIT **Base Sockets** across VRAM tiers (Edge/Laptop, Workstation, Dual-GPU/SMB).
- Containerized QLoRA training pipeline (e.g., Unsloth + `llama.cpp` GGUF conversion) using permissive open-weight teachers and deterministic rejection sampling.
- Automated benchmark gating before publishing `mode: adapter` Cartridges (`adapter.gguf`) to a public registry.
