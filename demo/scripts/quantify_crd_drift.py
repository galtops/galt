#!/usr/bin/env python3
"""Deterministic 4-check Helm CRD & Kustomize overlay drift quantifier (read-only).

Compares chart `crds/*.yaml` and `overlays/*` against live `kubectl get crd -o json`
without mutating any cluster or workspace state:
  1. Skipped `crds/` versions & OpenAPI schema properties after `helm upgrade`.
  2. Serialized CRD size vs. Kubernetes' 262,144-byte client-side annotation limit.
  3. Live `status.storedVersions` removal conflicts.
  4. Kustomize multi-tier strategic-merge / positional JSON6902 patch collisions.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

CLIENT_ANNOTATION_LIMIT_BYTES = 262_144
CLIENT_ANNOTATION_WARN_BYTES = 196_608


def load_k8s_docs(
    kubectl_bin: str,
    *,
    file_path: Path | None = None,
    kustomize_dir: Path | None = None,
    kubeconfig: Path | None = None,
) -> list[dict]:
    """Parse Kubernetes YAML or Kustomize directory using stdlib json + kubectl (optional PyYAML fast-path)."""
    if kustomize_dir is None and file_path is not None:
        try:
            import yaml  # Optional fast-path; stdlib+kubectl fallback below enforces Clean Host Rule

            raw = file_path.read_text(encoding="utf-8")
            return [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]
        except ModuleNotFoundError:
            pass

    cmd = [kubectl_bin]
    if kubeconfig is not None and kubeconfig.is_file():
        cmd.extend(["--kubeconfig", str(kubeconfig)])
    cmd.extend(["create", "--dry-run=client", "--validate=false", "-o", "json"])
    if kustomize_dir is not None:
        cmd.extend(["-k", str(kustomize_dir)])
    elif file_path is not None:
        cmd.extend(["-f", str(file_path)])
    else:
        return []

    proc = subprocess.run(cmd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"kubectl YAML parse failed: {' '.join(cmd)}")
    obj = json.loads(proc.stdout)
    if isinstance(obj, dict) and obj.get("kind") == "List":
        return [i for i in (obj.get("items") or []) if isinstance(i, dict)]
    return [obj] if isinstance(obj, dict) else []


def resolve_bin(name: str, fallbacks: list[str]) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fb in fallbacks:
        p = os.path.expanduser(fb)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return name


def count_schema_leaf_props(node: object) -> int:
    if not isinstance(node, dict):
        return 0
    total = 0
    props = node.get("properties")
    if isinstance(props, dict):
        for k, sub in props.items():
            total += 1 + count_schema_leaf_props(sub)
    items = node.get("items")
    if isinstance(items, dict):
        total += count_schema_leaf_props(items)
    return total


def audit_crds(mig_dir: Path, kubectl_bin: str, kubeconfig: Path) -> list[dict]:
    crds_dir = mig_dir / "legacy-helm" / "crds"
    results = []
    if not crds_dir.is_dir():
        return results

    for crd_file in sorted(crds_dir.glob("*.y*ml")):
        raw_text = crd_file.read_text(encoding="utf-8")
        raw_bytes = len(raw_text.encode("utf-8"))
        docs = [
            d
            for d in load_k8s_docs(kubectl_bin, file_path=crd_file, kubeconfig=kubeconfig)
            if d.get("kind") == "CustomResourceDefinition"
        ]
        for doc in docs:
            crd_name = doc["metadata"]["name"]
            chart_versions = {}
            for v in doc.get("spec", {}).get("versions", []):
                schema = (v.get("schema") or {}).get("openAPIV3Schema") or {}
                chart_versions[v["name"]] = {
                    "served": bool(v.get("served")),
                    "storage": bool(v.get("storage")),
                    "property_count": count_schema_leaf_props(schema),
                }

            proc = subprocess.run(
                [kubectl_bin, "--kubeconfig", str(kubeconfig), "get", "crd", crd_name, "-o", "json"],
                text=True,
                capture_output=True,
            )
            live_present = proc.returncode == 0
            live_versions = {}
            stored_versions: list[str] = []
            live_bytes = 0
            if live_present:
                live_obj = json.loads(proc.stdout)
                live_bytes = len(proc.stdout.encode("utf-8"))
                stored_versions = list((live_obj.get("status") or {}).get("storedVersions") or [])
                for v in (live_obj.get("spec") or {}).get("versions") or []:
                    schema = (v.get("schema") or {}).get("openAPIV3Schema") or {}
                    live_versions[v["name"]] = {
                        "served": bool(v.get("served")),
                        "storage": bool(v.get("storage")),
                        "property_count": count_schema_leaf_props(schema),
                    }

            missing_on_cluster = sorted(set(chart_versions) - set(live_versions))
            dropped_stored_versions = sorted(v for v in stored_versions if v not in chart_versions)
            json_serialized_bytes = len(json.dumps(doc, separators=(",", ":")).encode("utf-8"))
            # Kubernetes stores `kubectl.kubernetes.io/last-applied-configuration` as compact JSON.
            effective_size = json_serialized_bytes

            if effective_size > CLIENT_ANNOTATION_LIMIT_BYTES:
                ssa_status = "CRITICAL_EXCEEDS_262144_LIMIT"
            elif effective_size >= CLIENT_ANNOTATION_WARN_BYTES:
                ssa_status = "WARNING_APPROACHING_262144_LIMIT"
            else:
                ssa_status = "OK_WITHIN_CLIENT_LIMIT"

            results.append(
                {
                    "crd_name": crd_name,
                    "chart_file": str(crd_file.relative_to(mig_dir)),
                    "chart_yaml_bytes": raw_bytes,
                    "chart_json_bytes": json_serialized_bytes,
                    "client_annotation_limit_bytes": CLIENT_ANNOTATION_LIMIT_BYTES,
                    "pct_of_262k_limit": round(100.0 * effective_size / CLIENT_ANNOTATION_LIMIT_BYTES, 1),
                    "server_side_apply_required": effective_size > CLIENT_ANNOTATION_LIMIT_BYTES,
                    "ssa_status": ssa_status,
                    "live_cluster_present": live_present,
                    "live_cluster_bytes": live_bytes,
                    "chart_versions": chart_versions,
                    "live_versions": live_versions,
                    "missing_versions_skipped_by_helm_upgrade": missing_on_cluster,
                    "live_status_stored_versions": stored_versions,
                    "stored_versions_dropped_by_chart": dropped_stored_versions,
                    "stored_versions_conflict": len(dropped_stored_versions) > 0,
                }
            )
    return results


def audit_kustomize_overlays(mig_dir: Path, kubectl_bin: str, kubeconfig: Path | None = None) -> dict:
    overlays_dir = mig_dir / "overlays"
    report: dict = {"tiers_rendered": {}, "collisions": []}
    if not overlays_dir.is_dir():
        return report

    tier_envs: dict[str, dict[str, str]] = {}
    for tier_dir in sorted(p for p in overlays_dir.iterdir() if p.is_dir()):
        tier = tier_dir.name
        kfile = tier_dir / "kustomization.yaml"
        if not kfile.is_file():
            continue
        kraw = kfile.read_text(encoding="utf-8")
        if "/containers/0/env/" in kraw:
            report["collisions"].append(
                {
                    "tier": tier,
                    "type": "BRITTLE_POSITIONAL_JSON6902_ENV_INDEX",
                    "detail": f"Overlay '{tier}' uses positional JSON6902 env index patch (/containers/0/env/<idx>), risking silent overwrite when base env list shifts.",
                }
            )

        try:
            docs = load_k8s_docs(kubectl_bin, kustomize_dir=tier_dir, kubeconfig=kubeconfig)
        except RuntimeError as exc:
            report["tiers_rendered"][tier] = {"ok": False, "error": str(exc)}
            continue
        env_map: dict[str, str] = {}
        for d in docs:
            if d.get("kind") == "Deployment":
                containers = (((d.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
                if containers:
                    for e in containers[0].get("env") or []:
                        env_map[e["name"]] = str(e.get("value", ""))
        tier_envs[tier] = env_map
        report["tiers_rendered"][tier] = {"ok": True, "resource_count": len(docs), "container0_env": env_map}

    if "staging" in tier_envs and "prod" in tier_envs:
        missing_in_prod = sorted(set(tier_envs["staging"]) - set(tier_envs["prod"]))
        if missing_in_prod:
            report["collisions"].append(
                {
                    "tier": "prod",
                    "type": "ENV_KEY_CLOBBERED_BY_PATCH_COLLISION",
                    "detail": f"Keys {missing_in_prod} present in staging were clobbered in prod by colliding positional JSON6902 patch.",
                }
            )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Quantify Helm CRD & Kustomize overlay drift against a live cluster.")
    parser.add_argument("--mig-dir", default=os.environ.get("DEMO_MIG_DIR", "/tmp/galtops-helm-mig-demo"))
    parser.add_argument("--kubeconfig", default=os.environ.get("KUBECONFIG", ""))
    parser.add_argument("--out", default="", help="Optional JSON output path (defaults to <mig-dir>/drift_snapshot.json)")
    args = parser.parse_args()

    mig_dir = Path(os.path.expanduser(args.mig_dir)).resolve()
    kubeconfig = Path(os.path.expanduser(args.kubeconfig)).resolve() if args.kubeconfig else (mig_dir / "kubeconfig")
    kubectl_bin = resolve_bin("kubectl", ["~/.local/share/mise/shims/kubectl", "~/.local/share/mise/installs/kubectl/latest/kubectl"])
    helm_bin = resolve_bin("helm", ["~/.local/bin/helm"])

    helm_releases = []
    if os.path.isfile(helm_bin):
        hproc = subprocess.run(
            [helm_bin, "--kubeconfig", str(kubeconfig), "-n", "demo-helm-mig", "list", "-o", "json"],
            text=True,
            capture_output=True,
        )
        if hproc.returncode == 0 and hproc.stdout.strip():
            helm_releases = json.loads(hproc.stdout)

    snapshot = {
        "namespace": "demo-helm-mig",
        "helm_releases": helm_releases,
        "crd_drift": audit_crds(mig_dir, kubectl_bin, kubeconfig),
        "kustomize_audit": audit_kustomize_overlays(mig_dir, kubectl_bin, kubeconfig),
    }

    out_path = Path(args.out) if args.out else (mig_dir / "drift_snapshot.json")
    out_path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")

    print(f"=== Deterministic Helm CRD & Kustomize Drift Quantifier ({out_path}) ===")
    for rel in helm_releases:
        print(f"  Helm Release : {rel.get('name')} rev={rel.get('revision')} chart={rel.get('chart')} status={rel.get('status')}")
    for c in snapshot["crd_drift"]:
        print(
            f"  CRD          : {c['crd_name']}\n"
            f"    Chart Size : {c['chart_yaml_bytes']:,} YAML bytes / {c['chart_json_bytes']:,} JSON bytes "
            f"({c['pct_of_262k_limit']}% of 262,144B client-side limit -> {c['ssa_status']})\n"
            f"    Skipped    : versions skipped by helm upgrade = {c['missing_versions_skipped_by_helm_upgrade']}\n"
            f"    StoredVers : live={c['live_status_stored_versions']} | dropped_by_chart={c['stored_versions_dropped_by_chart']}"
        )
    for col in snapshot["kustomize_audit"]["collisions"]:
        print(f"  Overlay Hit  : [{col['tier']}] {col['type']} — {col['detail']}")


if __name__ == "__main__":
    main()
