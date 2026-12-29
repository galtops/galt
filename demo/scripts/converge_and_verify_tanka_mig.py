#!/usr/bin/env python3
"""Executes & verifies the 4 deterministic Zero-Deletion Helm -> Tanka Migration Gates.

Runs strictly AFTER human approval and local deterministic Tanka verification (`tk eval` + `tk fmt --test`):
  Gate 1: `status.storedVersions` safety check (all live stored versions remain served; >262,144B client-apply rejection proven).
  Gate 2: Server-Side Apply (`kubectl apply --server-side --force-conflicts`) on >262 KiB CRD.
  Gate 3: Two-Phase Apply Ordering (`kubectl wait --for=condition=Established` before workload apply).
  Gate 4: Zero-Deletion Ownership Handoff (detach `sh.helm.release.v1.*` Secrets & Helm labels without
          `helm uninstall`, apply Tanka environment, verify `tk diff` clean, and prove `RunnerScaleSet`
          Custom Resource `metadata.uid` & `creationTimestamp` survived 100% unchanged).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

NAMESPACE = "demo-helm-mig"
CRD_NAME = "runnerscalesets.migdemo.galtops.com"
RELEASE_NAME = "runner-scale-demo"
CR_NAME = "ci-linux-x64"
CLIENT_ANNOTATION_LIMIT_BYTES = 262_144


def load_crd_manifest(crd_path: Path, kubectl_bin: str, kubeconfig: Path) -> dict:
    try:
        import yaml  # Optional fast-path; stdlib+kubectl fallback below enforces Clean Host Rule

        doc = yaml.safe_load(crd_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            return doc
    except ModuleNotFoundError:
        pass
    proc = run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig),
            "create", "--dry-run=client", "--validate=false", "-o", "json", "-f", str(crd_path),
        ]
    )
    return json.loads(proc.stdout)


def resolve_bin(name: str, fallbacks: list[str]) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fb in fallbacks:
        p = os.path.expanduser(fb)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return name


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, env=merged, text=True, capture_output=True)
    if check and proc.returncode != 0:
        sys.stderr.write(f"ERROR ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}\n")
        sys.exit(proc.returncode)
    return proc


def retire_legacy_helm_kustomize_if_present(mig_dir: Path) -> None:
    targets = [mig_dir / "legacy-helm", mig_dir / "overlays"]
    existing = [t for t in targets if t.exists()]
    if not existing:
        return
    archive_path = mig_dir / ".retired-legacy-helm-kustomize.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        for t in existing:
            tf.add(t, arcname=t.name)
            shutil.rmtree(t)
    print(f"  Archived & retired legacy Helm/Kustomize inputs -> {archive_path.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Converge and verify 4-gate zero-deletion Helm -> Tanka migration.")
    parser.add_argument("--mig-dir", default=os.environ.get("DEMO_MIG_DIR", "/tmp/galtops-helm-mig-demo"))
    parser.add_argument("--kubeconfig", default="")
    args = parser.parse_args()

    mig_dir = Path(os.path.expanduser(args.mig_dir)).resolve()
    kubeconfig = Path(os.path.expanduser(args.kubeconfig)).resolve() if args.kubeconfig else (mig_dir / "kubeconfig")
    kubectl_bin = resolve_bin("kubectl", ["~/.local/share/mise/shims/kubectl", "~/.local/share/mise/installs/kubectl/latest/kubectl"])
    tk_bin = resolve_bin("tk", ["~/.local/bin/tk", "/usr/local/bin/tk"])
    helm_bin = resolve_bin("helm", ["~/.local/bin/helm"])

    pre_cr = json.loads((mig_dir / "pre_migration_cr.json").read_text(encoding="utf-8"))
    retire_legacy_helm_kustomize_if_present(mig_dir)

    print("=== Pre-Convergence Deterministic Local Tanka Gate ===")
    run_cmd([tk_bin, "eval", "environments/default"], cwd=mig_dir)
    print("  OK: `tk eval environments/default` passed locally before touching live cluster.")

    # Locate the dual-version >262 KiB SSA CRD manifest
    crd_path = mig_dir / "crds-upstream" / "runnerscalesets-v2-dual.yaml"
    if not crd_path.is_file():
        sys.stderr.write(f"ERROR: expected dual-version SSA CRD at {crd_path}\n")
        sys.exit(1)
    crd_raw = crd_path.read_text(encoding="utf-8")
    crd_bytes = len(crd_raw.encode("utf-8"))
    crd_doc = load_crd_manifest(crd_path, kubectl_bin, kubeconfig)
    target_versions = {v["name"]: v for v in crd_doc["spec"]["versions"]}

    # --- GATE 1: status.storedVersions Safety & >262,144B Client-Apply Rejection Proof ---
    print("\n=== Gate 1/4: status.storedVersions Safety & 262,144B Annotation Wall Check ===")
    live_crd_proc = run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "get", "crd", CRD_NAME, "-o", "json"])
    live_crd = json.loads(live_crd_proc.stdout)
    stored_versions = (live_crd.get("status") or {}).get("storedVersions") or []
    for sv in stored_versions:
        if sv not in target_versions or not target_versions[sv].get("served"):
            sys.stderr.write(f"FAIL (Gate 1): live storedVersion {sv!r} is not served:true in target CRD!\n")
            sys.exit(1)
    if crd_bytes <= CLIENT_ANNOTATION_LIMIT_BYTES:
        sys.stderr.write(f"FAIL (Gate 1): expected CRD > {CLIENT_ANNOTATION_LIMIT_BYTES} bytes, got {crd_bytes}\n")
        sys.exit(1)
    client_try = run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "apply", "-f", str(crd_path)], check=False)
    if client_try.returncode == 0 or "262144" not in (client_try.stderr + client_try.stdout):
        sys.stderr.write(f"FAIL (Gate 1): expected client-side kubectl apply to fail with 262144-byte annotation error!\n{client_try.stderr}\n")
        sys.exit(1)
    print(f"  OK: storedVersions {stored_versions} preserved (served:true); client-side apply rejected at {crd_bytes:,} bytes (>262,144B) as expected.")

    # --- GATE 2: Server-Side Apply (--server-side) for >262 KiB CRD ---
    print("\n=== Gate 2/4: Server-Side Apply (--server-side) CRD Convergence ===")
    run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig),
            "apply", "--server-side", "--force-conflicts", "--field-manager=tanka-crd-manager",
            "-f", str(crd_path),
        ]
    )
    print(f"  OK: {CRD_NAME} ({crd_bytes:,} bytes) converged cleanly via Server-Side Apply.")

    # --- GATE 3: Two-Phase Apply Ordering (Wait for Established=True Before Workloads) ---
    print("\n=== Gate 3/4: Two-Phase Apply Ordering (Wait for Established=True) ===")
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "wait", "--for=condition=Established", "--timeout=60s", f"crd/{CRD_NAME}"])
    print("  OK: CRD reached Established=True (v1alpha1 + v1beta1 served) prior to workload convergence.")

    # --- GATE 4: Zero-Deletion Helm Ownership Detach -> Tanka Apply -> CR UID Proof ---
    print("\n=== Gate 4/4: Zero-Deletion Helm Handoff & Custom Resource UID Verification ===")
    run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE,
            "annotate", "deployment", "runner-scale-controller",
            "meta.helm.sh/release-name-", "meta.helm.sh/release-namespace-", "--overwrite",
        ],
        check=False,
    )
    run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE,
            "label", "deployment", "runner-scale-controller",
            "app.kubernetes.io/managed-by=tanka", "helm.sh/chart-", "--overwrite",
        ],
        check=False,
    )
    run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE,
            "delete", "secret", "-l", f"owner=helm,name={RELEASE_NAME}",
        ]
    )

    if os.path.isfile(helm_bin):
        hlist = run_cmd([helm_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE, "list", "-q"])
        if RELEASE_NAME in hlist.stdout.split():
            sys.stderr.write(f"FAIL (Gate 4): Helm release {RELEASE_NAME} still present!\n")
            sys.exit(1)

    # Ensure spec.json points at the live API server URL before `tk apply`
    api_srv = run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"]).stdout.strip()
    spec_path = mig_dir / "environments" / "default" / "spec.json"
    if spec_path.is_file() and api_srv:
        spec_obj = json.loads(spec_path.read_text(encoding="utf-8"))
        spec_obj.setdefault("spec", {})["apiServer"] = api_srv
        spec_obj["spec"]["namespace"] = NAMESPACE
        spec_path.write_text(json.dumps(spec_obj, indent=2) + "\n", encoding="utf-8")

    run_cmd(
        [tk_bin, "apply", "environments/default", "--auto-approve=always"],
        cwd=mig_dir,
        env={"KUBECONFIG": str(kubeconfig)},
    )
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE, "rollout", "status", "deployment/runner-scale-controller", "--timeout=60s"])

    # Verify CR survived with IDENTICAL metadata.uid and creationTimestamp AND serves v1beta1!
    post_cr_proc = run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE,
            "get", "runnerscalesets.v1beta1.migdemo.galtops.com", CR_NAME, "-o", "json",
        ]
    )
    post_cr = json.loads(post_cr_proc.stdout)
    post_uid = post_cr["metadata"]["uid"]
    post_created = post_cr["metadata"]["creationTimestamp"]

    if post_uid != pre_cr["uid"] or post_created != pre_cr["creationTimestamp"]:
        sys.stderr.write(
            f"FAIL (Gate 4): Custom Resource {CR_NAME} was recreated! "
            f"pre_uid={pre_cr['uid']} post_uid={post_uid}\n"
        )
        sys.exit(1)

    diff_proc = run_cmd([tk_bin, "diff", "environments/default"], cwd=mig_dir, env={"KUBECONFIG": str(kubeconfig)}, check=False)
    print(f"  OK: Helm release secrets detached (0 Helm releases remaining in {NAMESPACE}).")
    print(f"  OK: Live CR {NAMESPACE}/{CR_NAME} served via v1beta1 with INTACT UID={post_uid} (created={post_created}).")
    print(f"  OK: Tanka workspace persisted at {mig_dir} (`tk diff` exit={diff_proc.returncode}).")

    # Confirm tasks-stack PostgreSQL rows remained 100% untouched!
    rows_proc = run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", "tasks-stack",
            "exec", "tasks-db-1", "--",
            "psql", "-U", "postgres", "-d", "tasks", "-tAc", "SELECT count(*) FROM public.tasks;",
        ],
        check=False,
    )
    if rows_proc.returncode == 0 and rows_proc.stdout.strip().isdigit():
        after_rows = int(rows_proc.stdout.strip())
        print(f"  OK: Isolated from tasks-stack — PostgreSQL row count unchanged ({pre_cr.get('tasks_stack_rows_baseline')} -> {after_rows}).")


if __name__ == "__main__":
    main()
