# Galt (`galtops.com`) Product & Engineering Roadmap

This roadmap tracks the open-core **Galt** CLI runtime (`Apache-2.0`) alongside its commercial **Pro Production & Migration Cartridges** (`.cartridge.enc` v2), **GaltForge** private-VPC companion appliance, and **GaltOps** control plane.

See [GOVERNANCE.md](GOVERNANCE.md) for the exact Open-Core vs. Commercial boundary charter and [ADR-001](docs/architecture/ADR-001-clean-room-provenance.md) for clean-room training provenance rules.

---

## Completed Foundation (`v0.1` – `v0.3` on `main`)

### Core Zero-CGO Runtime, Hybrid Store & 3-Tier Policy
- **Static Zero-CGO Binary (`CGO_ENABLED=0`):** Embedded WASM SQLite 3.47 (`schema v5`, WAL mode) with hybrid `FTS5` BM25 + `sqlite-vec` (`vec0`) Reciprocal Rank Fusion (RRF) recipe search and zero-side-effect `galt version --json` / `galt doctor` probes.
- **Vendor-Agnostic Inference & 3-Tier Commercial Policy:** Standardized `/v1` local/OSS inference (Ollama, vLLM, `llama-server`, SGLang, LiteLLM, or turnkey GaltForge), fail-closed 1-human-1-seat official CLI escalation (`user_cli_delegate`), and budget-capped BYOK cloud APIs.
- **Shadow-Mode Safety & Earned Autonomy:** Copy-on-write `ShadowOverlay` (`0` bytes mutated before approval), deterministic pre-flight and mid-loop credential redaction, sensitive credential-file read/search blocking, `--auto-approve-verified` confidence floors, and atomic filesystem rollback (`galt undo`).

### Multi-Agent DAG Batcher, Diagrams, Sandboxed Eval & QLoRA Forge
- **Parallel Multi-Agent Execution:** Kahn topological DAG batcher (`galt batch --concurrency`) and in-loop `run_subagents` (`explore` read-only + `execute` file-disjoint write locks), plus Streamable-HTTP & `stdio` MCP server (`galt mcp serve`) and Neovim integration (`galt.nvim`).
- **Zero-CGO Engineering Diagrams:** Native Mermaid, D2, Graphviz DOT, and SVG rendering (`galt diagram render` -> `.svg` & `.png`).
- **Self-Improvement & Clean-Room QLoRA Pipeline:** Air-gapped rootless container verification (`--sandbox docker|podman`), `galt eval` A/B Socket-vs-Cartridge benchmarks, `galt critic` recipe refinement, SHA-256-attested SFT/DPO dataset export (`galt export training`), and containerized QLoRA GGUF training (`galt cartridge train`).

### Enterprise CI/CD, Multi-Vendor Event Triage, Consent-First Feedback & `.cartridge.enc` v2 Runtime
- **Stateless Zero-Init CI/CD:** `--ci`, `--timeout`, deterministic CI exit codes (`0/2/3/4/10/20`), `--shell readonly`, and structured `json`, `sarif` (2.1.0), and `junit` outputs (`--report-out`, `--diff-out`).
- **Cross-Cartridge Discovery & FinOps Chaining:** Typed `galtops.com/v1alpha1` `InfraFacts` (`--emit-facts`, `--facts`) and `BudgetConstraints` (`--constraints`) contracts.
- **Hardened Event Triage & Checkpoints:** Declarative `triggers:` + `--event-file` (64 KiB cap, random untrusted nonce tags, field allowlists) across Alertmanager, Grafana, Datadog, Nagios, and Slack with drift-checked single-use `galt resume <checkpoint_id>`.
- **Consent-First Feedback & Opt-In Telemetry:** Dry-run inspectable `galt feedback submit` and strictly opt-in anonymized `galt telemetry` (`off` by default, `DO_NOT_TRACK=1` honored).
- **Commercial Cartridge Runtime (`M1` / `M2` / `M3a`):** Verify-before-parse raw-frame Ed25519 signature checks, per-customer X25519 HKDF-SHA256 `.cartridge.enc` v2 in-RAM decryption, plaintext auditable `verification.commands`, embedder-mismatch BM25F/lazy-re-embed fallback, sticky `GaltOps-Commercial` ADR-001 taint isolation, and offline-verifiable `EntitlementManifest` lease sync (`galt cartridge sync` + `--from-file` air-gap support).
- **24 Day-1 Apache-2.0 Base Cartridges (`92` Clean-Room Starter Recipes):** Core Linux/containers/OpenTofu/Ansible/Tanka/Helm-Kustomize/Vault/mise/diagrams/Go/Python/Rust plus Wave 1 infrastructure/network discovery, FinOps budget guardrails, AWS/GCP/Azure/Cloudflare/DigitalOcean foundations, observability, alert triage, PostgreSQL, and CI/CD pipelines.

---

## Next Milestone — `v0.4`: Commercial Pro Cartridge Catalog & Entitlement Backend

*All new Cartridge work follows the [GOVERNANCE.md](GOVERNANCE.md) Pre-Implementation Tier Classification Gate (Open-Core Base vs. Private Commercial Pro agreed and specced before coding).*

- **Private Pro Cartridge Repository & Build Pipeline (`galtops/galt-pro-cartridges`):**
  - Separate closed-source source repository and automated `.cartridge.enc` v2 fulfillment/watermarking pipeline (`bundle_serial` ledger + per-customer/fleet X25519 wrapping).
  - **Initial Pro Cartridge Packs (Early Access / Design-Partner Preview):**
    1. `pro:k8s-operator-migrations` — Zero-deletion Helm/Kustomize -> Tanka live migration packs for CloudNativePG, GitHub ARC Scale Sets, cert-manager, kube-prometheus-stack, and OpenBao/Vault.
    2. `pro:db-patroni-ha` & `pro:vault-raft-dr` — Patroni + Consul/etcd split-brain recovery, zero-downtime major Postgres logical-replication upgrades, and Raft quorum recovery.
    3. `pro:cloud-cis-soc2` & `pro:aws-eks-landing-zone` — CIS/SOC2/HIPAA multi-cloud remediation packs and production EKS + OIDC/IRSA + Calico blueprints.
    4. `pro:triage-sre-runbooks` & `pro:finops-cur-remediation` — Deep multi-signal SRE incident correlation runbooks and AWS CUR / GCP BigQuery egress & NAT cost-elimination packs.
- **`galtops.com` Entitlement, Seat/CI/AMI Metering (`M3b`) & R2 TTL Feedback Intake:**
  - Scoped token issuance & revocation (`galt_seat_...`, `galt_ci_...`, `galt_ami_...`) backed by Stripe seat/CI bands.
  - Zero-egress object-storage intake for opt-in `galt feedback` (`30d` hard lifecycle TTL + immediate delete-on-resolution) and anonymized pilot telemetry (`14d` hard lifecycle TTL).

---

## Future Milestones — `v0.5+`: Team Control Plane & Closed-Loop Incident Gateways

- **Shared Team Clean-Room Recipe Registry:** Sync verified, ADR-001-attested internal recipes across an engineering organization's workstations and CI runners without leaking proprietary lineage.
- **Centralized Slack / PagerDuty / Alertmanager Approval Gateway:** Self-hosted VPC or SaaS webhook intake that executes headless `--mode shadow` triage, posts scrubbed unified diffs to chat/incident channels, enforces RBAC / two-person `APPROVE` policies on `prod` targets, and records immutable SOC2 change-approval audit logs.
- **Zero-Data-Retention Crown-Jewel Retrieval API *(Optional Enterprise Tier)*:** Hosted retrieval option for ultra-sensitive runbook corpora where pre-scrubbed problem embeddings return top-3 hints without storing customer prompts or distributing the full corpus to endpoints.
