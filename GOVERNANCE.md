# Governance, Open-Core Covenant & Clean-Room IP Charter

**Galt** (`galt`, by **GaltOps**) exists to give platform, DevOps, and SRE teams deterministic, local-first ops automation **without crippling the open-source CLI and without extracting value from or infringing upon third-party intellectual property or vendor terms of service**.

---

## 1. Four Non-Negotiable Principles

1. **Right-Sized Intelligence (Local-First Execution + Bounded Escalation):**
   Never burn frontier cloud tokens on routine triage, configuration hygiene, or boilerplate that a verified local specialist and deterministic AST/schema verifier can solve reliably at `$0` marginal cost. Escalate upward only when complexity or ambiguity demands it.
2. **Ecosystem Symbiosis & Vendor ToS Enforcement in Code:**
   Frontier providers are partners in the operator workflow—never free training datasets to scrape or OAuth tokens to proxy. In `commercial_mode: true`, Galt enforces a strict 3-tier execution policy in code:
   - **Tier 1:** Standardized self-hosted `/v1` open-source inference (**Ollama**, **vLLM**, **`llama-server`**, **SGLang**, **LiteLLM**, or turnkey **GaltForge**).
   - **Tier 2:** Opt-in, interactive **1-human-1-seat** delegation (`user_cli_delegate`) strictly to unmodified official provider CLIs authenticated by that user (failing closed on non-TTY, `CI=true`, daemons, and parallel fan-out).
   - **Tier 3:** Zero-resale BYOK enterprise APIs for headless CI/CD, webhook automation, and parallel DAG batching.
3. **Strict Clean-Room & Commercial Provenance ([ADR-001](docs/architecture/ADR-001-clean-room-provenance.md)):**
   - Outputs from proprietary models (`Proprietary-NoTrain`) and runs assisted by commercial Pro Cartridges (`GaltOps-Commercial`) are **hard-locked** to `trainable = 0` across Go policy checks, transitive recipe lineage tracking, SQLite `CHECK` constraints/triggers, and QLoRA export attestation gates.
   - Only `open_permissive` (`Apache-2.0`, `MIT`, `CC0-1.0`) and customer-authored clean-room executions that pass deterministic verification (`verified_pass = 1`) are eligible for `galt export training` and `galt cartridge train`.
4. **Verification Over Vibes & Consent-First Data Hygiene:**
   - Every Cartridge change is gated by deterministic tools (compilers, AST/schema validators, dry-run planners, sandboxes) and `ShadowOverlay` staging (`0` bytes mutated on disk before approval, plus `galt undo` filesystem checkpoints).
   - Galt never phones home silently: anonymized telemetry defaults to `off` (`DO_NOT_TRACK=1` honored), and `galt feedback submit` always supports `--dry-run` inspection before explicit operator submission.

---

## 2. Open-Core (`Apache-2.0`) vs. Commercial (`GaltOps`) Boundary

To ensure Galt is 100% usable standalone without a paid subscription—while sustaining ongoing engineering of deep production playbooks and enterprise appliances—we maintain a strict, transparent product boundary:

### Always Open-Core (`Apache-2.0` — Free Forever, Zero Crippleware)
- **100% of the `galt` CLI & Execution Runtime:** `galt run`, `galt chat`, `galt batch`, `galt mcp serve`, `galt.nvim`, `galt diagram render`, `galt eval`, `galt critic`, `galt export training`, `galt undo`, and `galt doctor`.
- **100% of Security, Safety & CI/CD Primitives:** `ShadowOverlay` staging, deterministic credential redaction, sensitive credential-file read blocking (`.env`, `kubeconfig`, private keys), `--shell readonly`, untrusted `--event-file` nonce fencing, and zero-init `--ci` (`json` / `sarif` / `junit` reports). Security is never paywalled.
- **Full Cartridge SDK & Unlimited Local Compounding:** Anyone can scaffold, verify, pack, install, and QLoRA-train custom Cartridges (`galt cartridge init/pack/verify/install/train`) and compound unlimited team-authored verified recipes in their local hybrid `FTS5` + `sqlite-vec` cache.
- **Day-1 Base Cartridges (`cartridges/*`):** Foundational domain routing, deterministic syntax/drift/security verifiers, cross-Cartridge `InfraFacts` & `BudgetConstraints` chaining, and **3–6 clean-room starter recipes** per domain for routine Day-1 fixes.

### Commercial Offerings (`GaltOps`)
1. **Pro Production & Migration Cartridges (`.cartridge.enc` v2 Subscription):**
   Maintained in a separate private GaltOps repository and delivered via `galt cartridge sync` (`galt_seat_...`, `galt_ci_...`, and `galt_ami_...` offline-verifiable `EntitlementManifest` leases). Pro Cartridges cover high-blast-radius, multi-phase stateful production workflows—including **Zero-Deletion Kubernetes Operator Migration Packs** (CloudNativePG, GitHub ARC, cert-manager, kube-prometheus-stack, OpenBao/Vault), **HA Quorum / Split-Brain Recovery Packs** (Patroni, Raft, OpenSearch), **CIS / SOC2 / HIPAA Cloud Remediation Packs**, and **Multi-Signal SRE Auto-Remediation Runbooks**.
   - *CISO Auditability Guarantee:* Even in encrypted `.cartridge.enc` bundles, `verification.commands` remain **plaintext and Ed25519-signed** (`galt cartridge verify` inspects every command without a decryption key); only the proprietary heuristics (`system.md`) and deep recipe corpora (`recipes.jsonl`) are encrypted at rest.
2. **GaltForge Turnkey Private-VPC Appliance & Cloud Marketplace AMI:**
   Zero-egress companion GPU runtime providing dual-GPU auto-leasing, 0-VRAM `/v1/tokenizer` BPE hydration, internal CA + IP-SAN DER-pinned client pairing, local vision PII containment, and an air-gapped verification/diagram sandbox.
3. **GaltOps Team & Fleet Control Plane (`galtops.com`):**
   Multi-engineer shared clean-room recipe sync, centralized webhook -> Slack/PagerDuty RBAC change-approval gateways, and fleet seat/CI/AMI entitlement management.

---

## 3. Pre-Implementation Tier Classification Gate

To prevent scope blur and rework, **every new Cartridge or major capability must be classified before implementation begins**:
1. **Tier Assignment Up Front:** Specify explicitly whether the work belongs in **Open-Core Base (`Apache-2.0` `galtops/galt`)**, **Commercial Pro (`GaltOps-Commercial` private Pro Cartridge repo -> `.cartridge.enc`)**, or **GaltForge / Control Plane**.
2. **Base vs. Pro Scope Check:** Base Cartridges provide Day-1 adoption, deterministic safety/syntax verification, and 3–6 routine starter recipes; multi-phase stateful migrations, HA split-brain failover, compliance frameworks (CIS/SOC2/HIPAA), and deep production runbook corpora belong strictly in Pro Cartridges.

---

## 4. Contributor Guidelines
- Every contributed Base Cartridge must declare `apiVersion: galtops.com/v1alpha1`, `license: Apache-2.0` (or `MIT` / `CC0-1.0`), `base_socket`, and `provenance.clean_room: true`.
- Never commit API keys, `.env` files, personal workstation paths, proprietary transcripts, or unverified recipes (`./scripts/export-public.sh --dry-run` must pass cleanly).
- Untrusted verification commands must run inside an isolated container sandbox (`--sandbox docker|podman` with `--network=none` and `--cap-drop=ALL`).
