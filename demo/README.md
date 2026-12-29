# GaltOps Live Demo Kit: Helm Governance -> Tanka Migration & Earned Autonomy

Self-contained prompts, isolated Helm-to-Tanka CRD migration fixtures, non-destructive chaos fault injectors, and `mise` tasks for recording both the **90–120s Launch Cut** and the **6–8m Full Technical Walkthrough**.

> [!IMPORTANT]
> **Filesystem Checkpoints vs. Live Cluster State (`undo` Scope):**
> `<cli> undo` rolls back **workspace filesystem changes only** (pre-image snapshots captured prior to flushing `ShadowOverlay` edits to disk). Because filesystem undo does not roll back external Kubernetes or PostgreSQL state, all demo flows run **deterministic local checks (`go test -race`, `tk eval`, `tk fmt --test`, schema validation) first**—auto-reverting workspace files if local verification fails *before* any `tk apply`, `kubectl`, or `psql` convergence runs.

---

## 1. Environment & Sanitization Rules

Zero personal directory paths or host-specific VM names are hardcoded in this kit:

```bash
export DEMO_DIR="/path/to/your/demo-k8s-workspace"
# Optional: comma-separated VM prefixes that chaos scripts must never touch (also read from ~/.config/<cli>/policy.yaml)
export PROTECTED_VM_PREFIXES="prod-,corp-"
# Optional: ephemeral scratch path for the isolated Helm -> Tanka migration fixture (persists until demo:mig-reset)
export DEMO_MIG_DIR="/tmp/galtops-helm-mig-demo"
```

---

## 2. Two Execution Postures: Human-Gated Shadow Mode vs. Earned Autonomy

| Posture | CLI Flag | When It Runs | Safety & Rollback Mechanics |
|---|---|---|---|
| **1. Human-Gated Shadow Mode** *(Default for novel / uncached changes)* | `--mode shadow` | Interactive TTY operator runs & novel outages (`recover:app-db-shadow`, `demo:mig-audit`, `demo:mig-handoff`) | `0` bytes written to disk and `run_command` clamped `off` during generation; sensitive files (`./kubeconfig`, `.env`, `cartridge.key`) blocked mid-loop; operator reviews unified diff at `Decision [APPROVE / REJECT / ESCALATE]:`; creates filesystem `undo` checkpoint on `APPROVE`. |
| **2. Earned Autonomy** *(Opt-in for verified recipe classes)* | `--auto-approve-verified` (`--auto-approve-min-rrf 0.030`) | Repeated, proven operational classes (`recover:vault-earned`) | Auto-approves `ShadowOverlay` edits **only** when a cached recipe matches the **exact Cartridge tag**, has **`verify_status = passed`**, and meets the **hybrid RRF (`>= 0.030`) + cosine (`<= 0.35`) confidence floor** (failing closed to interactive `[APPROVE / REJECT / ESCALATE]` otherwise). Snapshots a filesystem `undo` checkpoint *before* writing disk, runs deterministic local verification immediately, and **auto-reverts disk** if local verification fails. |

---

## 3. Recording Track A — Short Demo (~90–120s Launch Cut)

```bash
# Off-camera prep (~20s): sets up >262KiB Helm CRD drift in isolated `demo-helm-mig` + breaks OpenBao & Go API/Postgres
mise run demo:short-prep

# ON CAMERA — Stage 1 (Human-Gated Shadow Mode, ~50s):
# Shows >262KiB CRD drift flag + live outage -> blocks direct `./kubeconfig` read (`Sensitive reads blocked: 1`) ->
# displays ShadowOverlay unified diff -> operator enters `APPROVE` -> local `-race` & `tk eval` pass -> converges with 0 Postgres rows lost
mise run demo:short-stage1

# ON CAMERA — Stage 2 (Earned Autonomy + Unit-Economics Reveal, ~40s):
# High-confidence verified `sec:vault` recipe hit auto-approves with pre-apply filesystem checkpoint ->
# local `tk eval` passes -> OpenBao recovers -> prints SQLite local $0 GPU token share & Frontier API list-price savings
mise run demo:short-stage2
```

---

## 4. Recording Track B — Long Demo (~6–8m Technical Walkthrough)

1. **Act 1 — Day-1 Helm + Kustomize Governance (`mise run demo:long-act1`):**
   - Deploys Chart `0.1.0` + live `RunnerScaleSet/ci-linux-x64` CR in isolated namespace `demo-helm-mig` (`runnerscalesets.migdemo.galtops.com`), then runs `helm upgrade` to Chart `0.2.0` containing a **`~285 KiB` (`> 262,144`-byte)** `v1beta1` CRD that drops `v1alpha1`.
   - `k8s:helm-kustomize` runs in `--mode shadow`, staging `CRD_DRIFT_AUDIT.md` quantifying skipped `v1beta1` fields, the `> 262,144`-byte Server-Side Apply requirement, the `status.storedVersions` (`["v1alpha1"]`) removal conflict, and the `overlays/prod` JSON6902 `/env/1` collision.
2. **Act 2 — Zero-Deletion Helm -> Tanka Migration (`mise run demo:long-act2`):**
   - Generates pure Tanka/Jsonnet in `$DEMO_MIG_DIR` behind `--mode shadow` (`APPROVE`), passes local `tk eval` + `tk fmt --test`, then enforces all **4 migration gates**:
     1. `status.storedVersions` retention check + live proof that client-side `kubectl apply` fails at `262,144` bytes.
     2. `kubectl apply --server-side --force-conflicts` on the `~285 KiB` CRD.
     3. `kubectl wait --for=condition=Established` two-phase ordering before workload apply.
     4. Non-destructive detachment of `sh.helm.release.v1.*` Secrets & Helm labels (zero `helm uninstall`), proving `RunnerScaleSet/ci-linux-x64` retains its **exact `metadata.uid` and `creationTimestamp`** while `$DEMO_MIG_DIR` stays persisted on disk for `tk diff`.
3. **Act 3 — Multi-Layer Chaos & Human-Gated Database/API Recovery (`mise run demo:long-act3`):**
   - Breaks K8s HAProxy LB + CoreDNS, OpenBao, Go API + `containerd` image cache, Tanka `jdbc-uri`/`targetPort`, and CloudNativePG `tasks` privileges.
   - Recovers K8s VIP/DNS, then runs human-gated `--mode shadow` recovery on Go API + Tanka + Postgres preserving **100% of baseline PostgreSQL rows**.
4. **Act 4 — Earned Autonomy Recovery (`mise run demo:long-act4`):**
   - Recovers OpenBao automatically via `--auto-approve-verified` backed by a verified `sec:vault` recipe hit and filesystem checkpoint protection.
5. **Act 5 — Shift Closure & Scorecard (`mise run demo:long-act5`, repeatable reset via `mise run demo:mig-reset`):**
   - Emits `jq`-validated `incident_tickets.json` + `INCIDENT_TICKETS.txt`, runs `verify:recovered`, and prints the SQLite token/cost/list-price scorecard.

---

## 5. Bonus Track — Pro Production & Migration Cartridges (`.cartridge.enc` v2)

Demonstrate how **Base Cartridges (Apache-2.0)** pair with **Pro Production & Migration Cartridges (Commercial `.cartridge.enc` v2)** without extracting proprietary playbooks to disk or `store.db`—while keeping `verification.commands` 100% plaintext and Ed25519-auditable for security teams:

```bash
mise run demo:pro-cartridge
```

Runs a self-contained ephemeral walkthrough (`demo/scripts/demo_pro_cartridge.sh`):
1. Generates a `0600` customer X25519 keyring + rotates a second key (`galt cartridge keygen`).
2. Packs `pro-operator-migrations.cartridge.enc` (`GaltOps-Commercial`) encrypted to key #1 with forensic watermarking and raw-frame Ed25519 signing.
3. Executes a **keyless CISO audit** (`galt cartridge verify` with no `cartridge.key`), printing the signed plaintext `verification.commands`.
4. Installs the `.cartridge.enc` bundle (`0` extracted directories, `0` rows written to `store.db`) and previews in-RAM BM25F recipe retrieval (`trainable=false`, `license=GaltOps-Commercial`).
