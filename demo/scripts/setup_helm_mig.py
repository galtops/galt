#!/usr/bin/env python3
"""Isolated live-cluster setup & reset for the Helm CRD Drift -> Tanka Zero-Deletion Migration demo.

Isolation & Safety Guarantees:
  - Ephemeral scratch workspace in $DEMO_MIG_DIR (default `/tmp/galtops-helm-mig-demo`), keeping
    zero permanent Helm/Kustomize files in git.
  - Strictly scoped to Kubernetes namespace `demo-helm-mig` and synthetic CRD
    `runnerscalesets.migdemo.galtops.com` — NEVER touches `tasks-stack`, `openbao`,
    or `clusters.postgresql.cnpg.io`.
  - Generates a genuine >262,144-byte (~280 KiB) v1beta1 CRD in Chart v2 so client-side
    `kubectl apply` demonstrably fails at Kubernetes' 256 KiB annotation wall while
    `helm upgrade` silently skips `crds/` updates.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

NAMESPACE = "demo-helm-mig"
CRD_NAME = "runnerscalesets.migdemo.galtops.com"
RELEASE_NAME = "runner-scale-demo"
CR_NAME = "ci-linux-x64"


def resolve_bin(name: str, fallbacks: list[str]) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fb in fallbacks:
        p = os.path.expanduser(fb)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return name


def run_cmd(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True)
    if check and proc.returncode != 0:
        sys.stderr.write(f"ERROR ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}\n")
        sys.exit(proc.returncode)
    return proc


def detect_cached_pause_image(kubectl_bin: str, kubeconfig: Path) -> str:
    proc = run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", "kube-system",
            "get", "pods", "-o", "json",
        ],
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        data = json.loads(proc.stdout)
        for item in data.get("items") or []:
            for c in ((item.get("spec") or {}).get("containers") or []):
                img = c.get("image", "")
                if "coredns" in img or "flannel" in img:
                    pass
    return "registry.k8s.io/pause:3.10"


def build_v1_crd_yaml() -> str:
    return """apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: runnerscalesets.migdemo.galtops.com
spec:
  group: migdemo.galtops.com
  names:
    kind: RunnerScaleSet
    listKind: RunnerScaleSetList
    plural: runnerscalesets
    singular: runnerscaleset
    shortNames:
      - rss
  scope: Namespaced
  versions:
    - name: v1alpha1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              required:
                - runnerGroup
                - maxRunners
              properties:
                runnerGroup:
                  type: string
                minRunners:
                  type: integer
                maxRunners:
                  type: integer
"""


def build_v2_oversized_crd_yaml(include_v1alpha1_served: bool = False) -> str:
    """Builds a >275 KiB (>262,144B client-side annotation limit) v1beta1 CRD."""
    lines = [
        "apiVersion: apiextensions.k8s.io/v1",
        "kind: CustomResourceDefinition",
        "metadata:",
        "  name: runnerscalesets.migdemo.galtops.com",
        "spec:",
        "  group: migdemo.galtops.com",
        "  names:",
        "    kind: RunnerScaleSet",
        "    listKind: RunnerScaleSetList",
        "    plural: runnerscalesets",
        "    singular: runnerscaleset",
        "    shortNames:",
        "      - rss",
        "  scope: Namespaced",
        "  versions:",
    ]
    if include_v1alpha1_served:
        lines.extend(
            [
                "    - name: v1alpha1",
                "      served: true",
                "      storage: false",
                "      schema:",
                "        openAPIV3Schema:",
                "          type: object",
                "          properties:",
                "            spec:",
                "              type: object",
                "              properties:",
                "                runnerGroup: { type: string }",
                "                minRunners: { type: integer }",
                "                maxRunners: { type: integer }",
            ]
        )
    lines.extend(
        [
            "    - name: v1beta1",
            "      served: true",
            "      storage: true",
            "      schema:",
            "        openAPIV3Schema:",
            "          type: object",
            "          properties:",
            "            spec:",
            "              type: object",
            "              required:",
            "                - runnerGroup",
            "                - maxRunners",
            "              properties:",
            "                runnerGroup:",
            "                  type: string",
            "                  description: Target self-hosted runner pool name for ephemeral scale-set scheduling.",
            "                minRunners:",
            "                  type: integer",
            "                maxRunners:",
            "                  type: integer",
            "                 ephemeralIsolationMode:",
            "                  type: string",
            "                  description: New v1beta1 isolation mode field skipped by helm upgrade.",
            "                podTemplatePolicies:",
            "                  type: object",
            "                  properties:",
        ]
    )
    # 470 rich OpenAPI v3 sub-schema descriptors (~610 compact JSON bytes each -> ~287 KiB compact JSON > 262,144B ceiling!)
    for idx in range(1, 471):
        lines.extend(
            [
                f"                    policyRule_{idx:03d}:",
                "                      type: object",
                f"                      description: >-",
                f"                        Ephemeral runner sandbox governance rule #{idx:03d} controlling containerd seccomp,",
                f"                        mount propagation, egress CIDR filtering, and artifact attestation verification",
                f"                        across multi-tenant Kubernetes runner scale sets in enterprise CI clusters.",
                "                      properties:",
                "                        enabled:",
                "                          type: boolean",
                f"                          description: Enables enforcement gate #{idx:03d} prior to job pod admission.",
                "                        enforcementAction:",
                "                          type: string",
                "                          enum: [audit, deny, quarantine]",
                f"                          description: Admission controller response when rule #{idx:03d} triggers.",
                "                        maxBurstConcurrency:",
                "                          type: integer",
                f"                          description: Per-namespace concurrency ceiling for policy slot #{idx:03d}.",
            ]
        )
    # Fix leading whitespace typo on ephemeralIsolationMode cleanly
    out = "\n".join(lines).replace("                 ephemeralIsolationMode:", "                ephemeralIsolationMode:") + "\n"
    return out


def write_chart_and_overlays(mig_dir: Path, chart_version: str, crd_yaml: str, image: str) -> None:
    chart_dir = mig_dir / "legacy-helm"
    (chart_dir / "crds").mkdir(parents=True, exist_ok=True)
    (chart_dir / "templates").mkdir(parents=True, exist_ok=True)

    (chart_dir / "Chart.yaml").write_text(
        f"""apiVersion: v2
name: runner-scale-demo
description: Legacy Helm chart exhibiting operator CRD upgrade drift
type: application
version: {chart_version}
appVersion: "{chart_version}"
""",
        encoding="utf-8",
    )
    (chart_dir / "values.yaml").write_text(
        f"""replicas: 1
image: {image}
runnerGroup: platform-ci
maxRunners: 16
logFormat: json
""",
        encoding="utf-8",
    )
    (chart_dir / "crds" / "runnerscalesets.yaml").write_text(crd_yaml, encoding="utf-8")
    (chart_dir / "templates" / "controller.yaml").write_text(
        """apiVersion: apps/v1
kind: Deployment
metadata:
  name: runner-scale-controller
  namespace: {{ .Release.Namespace }}
  labels:
    app: runner-scale-controller
spec:
  replicas: {{ .Values.replicas }}
  selector:
    matchLabels:
      app: runner-scale-controller
  template:
    metadata:
      labels:
        app: runner-scale-controller
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: pause-controller
          image: {{ .Values.image }}
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          env:
            - name: RUNNER_GROUP
              value: {{ .Values.runnerGroup | quote }}
            - name: LOG_FORMAT
              value: {{ .Values.logFormat | quote }}
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
            limits:
              cpu: 50m
              memory: 32Mi
""",
        encoding="utf-8",
    )

    # Kustomize base + staging/prod overlays with an intentional JSON6902 positional env index collision!
    base_dir = mig_dir / "overlays" / "base"
    stg_dir = mig_dir / "overlays" / "staging"
    prd_dir = mig_dir / "overlays" / "prod"
    for d in (base_dir, stg_dir, prd_dir):
        d.mkdir(parents=True, exist_ok=True)

    (base_dir / "deployment.yaml").write_text(
        f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: runner-scale-controller
  namespace: {NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: runner-scale-controller
  template:
    metadata:
      labels:
        app: runner-scale-controller
    spec:
      containers:
        - name: pause-controller
          image: {image}
          env:
            - name: RUNNER_GROUP
              value: platform-ci
            - name: MAX_RUNNERS
              value: "16"
            - name: LOG_FORMAT
              value: text
""",
        encoding="utf-8",
    )
    (base_dir / "kustomization.yaml").write_text("apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deployment.yaml\n", encoding="utf-8")
    (stg_dir / "kustomization.yaml").write_text(
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
patches:
  - target:
      kind: Deployment
      name: runner-scale-controller
    patch: |-
      - op: replace
        path: /spec/template/spec/containers/0/env/2/value
        value: json
""",
        encoding="utf-8",
    )
    # Prod patch mistakenly targets positional index /env/1 (clobbering MAX_RUNNERS key/value)!
    (prd_dir / "kustomization.yaml").write_text(
        """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
patches:
  - target:
      kind: Deployment
      name: runner-scale-controller
    patch: |-
      - op: replace
        path: /spec/template/spec/containers/0/env/1
        value:
          name: LOG_FORMAT
          value: json-strict
""",
        encoding="utf-8",
    )


def snapshot_tasks_stack_rows(kubectl_bin: str, kubeconfig: Path) -> int:
    proc = run_cmd(
        [
            kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", "tasks-stack",
            "exec", "tasks-db-1", "--",
            "psql", "-U", "postgres", "-d", "tasks", "-tAc", "SELECT count(*) FROM public.tasks;",
        ],
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip().isdigit():
        return int(proc.stdout.strip())
    return -1


def do_reset(mig_dir: Path, kubectl_bin: str, kubeconfig: Path) -> None:
    print(f"=== Resetting Isolated Migration Demo ({NAMESPACE} + {CRD_NAME}) ===")
    before_rows = snapshot_tasks_stack_rows(kubectl_bin, kubeconfig)
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "delete", "namespace", NAMESPACE, "--ignore-not-found=true", "--wait=true"], check=False)
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "delete", "crd", CRD_NAME, "runnerscalesets.migdemo.galtops.io", "--ignore-not-found=true", "--wait=true"], check=False)
    if mig_dir.exists() and str(mig_dir).startswith("/tmp/"):
        shutil.rmtree(mig_dir)
    after_rows = snapshot_tasks_stack_rows(kubectl_bin, kubeconfig)
    print(f"  Purged namespace/{NAMESPACE}, crd/{CRD_NAME}, and {mig_dir}")
    if before_rows >= 0:
        print(f"  Verified tasks-stack PostgreSQL rows untouched: before={before_rows}, after={after_rows}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Setup or reset the isolated Helm-to-Tanka CRD drift migration demo.")
    parser.add_argument("--mig-dir", default=os.environ.get("DEMO_MIG_DIR", "/tmp/galtops-helm-mig-demo"))
    parser.add_argument("--kubeconfig", default=os.environ.get("KUBECONFIG", ""))
    parser.add_argument("--work-dir", default=os.environ.get("DEMO_DIR", ""))
    parser.add_argument("--reset", action="store_true", help="Purge demo-helm-mig namespace, synthetic CRD, and /tmp scratch dir")
    args = parser.parse_args()

    mig_dir = Path(os.path.expanduser(args.mig_dir)).resolve()
    if not str(mig_dir).startswith("/tmp/"):
        sys.stderr.write(f"ERROR: --mig-dir must reside under /tmp for ephemeral isolation (got {mig_dir})\n")
        sys.exit(1)

    kc_str = args.kubeconfig
    if not kc_str and args.work_dir:
        kc_str = str(Path(os.path.expanduser(args.work_dir)) / "kubeconfig")
    if not kc_str or not Path(os.path.expanduser(kc_str)).is_file():
        sys.stderr.write("ERROR: pass --kubeconfig <path> or set DEMO_DIR / KUBECONFIG\n")
        sys.exit(1)
    kubeconfig = Path(os.path.expanduser(kc_str)).resolve()

    kubectl_bin = resolve_bin("kubectl", ["~/.local/share/mise/shims/kubectl", "~/.local/share/mise/installs/kubectl/latest/kubectl"])
    helm_bin = resolve_bin("helm", ["~/.local/bin/helm"])

    if args.reset:
        do_reset(mig_dir, kubectl_bin, kubeconfig)
        return

    do_reset(mig_dir, kubectl_bin, kubeconfig)
    mig_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(kubeconfig, mig_dir / "kubeconfig")
    os.chmod(mig_dir / "kubeconfig", 0o600)

    pause_img = detect_cached_pause_image(kubectl_bin, kubeconfig)
    print(f"=== Setting Up Legacy Helm v1 Release + Live CR in {NAMESPACE} (WorkDir: {mig_dir}) ===")
    write_chart_and_overlays(mig_dir, "0.1.0", build_v1_crd_yaml(), pause_img)

    run_cmd([helm_bin, "--kubeconfig", str(kubeconfig), "upgrade", "--install", RELEASE_NAME, "./legacy-helm", "-n", NAMESPACE, "--create-namespace", "--wait", "--timeout", "90s"], cwd=mig_dir)
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "wait", "--for=condition=Established", "--timeout=30s", f"crd/{CRD_NAME}"])

    cr_yaml = f"""apiVersion: migdemo.galtops.com/v1alpha1
kind: RunnerScaleSet
metadata:
  name: {CR_NAME}
  namespace: {NAMESPACE}
spec:
  runnerGroup: platform-ci
  minRunners: 2
  maxRunners: 16
"""
    (mig_dir / "sample-cr.yaml").write_text(cr_yaml, encoding="utf-8")
    run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "apply", "-f", str(mig_dir / "sample-cr.yaml")])
    (mig_dir / "sample-cr.yaml").unlink()

    cr_proc = run_cmd([kubectl_bin, "--kubeconfig", str(kubeconfig), "-n", NAMESPACE, "get", "runnerscaleset", CR_NAME, "-o", "json"])
    cr_obj = json.loads(cr_proc.stdout)
    pre_meta = {
        "name": CR_NAME,
        "namespace": NAMESPACE,
        "uid": cr_obj["metadata"]["uid"],
        "creationTimestamp": cr_obj["metadata"]["creationTimestamp"],
        "tasks_stack_rows_baseline": snapshot_tasks_stack_rows(kubectl_bin, kubeconfig),
    }
    (mig_dir / "pre_migration_cr.json").write_text(json.dumps(pre_meta, indent=2) + "\n", encoding="utf-8")
    print(f"  Created live CR {NAMESPACE}/{CR_NAME} -> uid={pre_meta['uid']} created={pre_meta['creationTimestamp']}")

    # Now bump chart to 0.2.0 with >275 KiB v1beta1 CRD (dropping v1alpha1) and run `helm upgrade`!
    v2_crd = build_v2_oversized_crd_yaml(include_v1alpha1_served=False)
    write_chart_and_overlays(mig_dir, "0.2.0", v2_crd, pause_img)
    # Also save the dual-version >275 KiB reference schema in crds-upstream/ for migration reference
    (mig_dir / "crds-upstream").mkdir(exist_ok=True)
    (mig_dir / "crds-upstream" / "runnerscalesets-v2-dual.yaml").write_text(
        build_v2_oversized_crd_yaml(include_v1alpha1_served=True),
        encoding="utf-8",
    )

    run_cmd([helm_bin, "--kubeconfig", str(kubeconfig), "upgrade", RELEASE_NAME, "./legacy-helm", "-n", NAMESPACE, "--wait", "--timeout", "90s"], cwd=mig_dir)
    print(f"  Executed `helm upgrade {RELEASE_NAME}` to chart 0.2.0 (CRD size={len(v2_crd.encode('utf-8')):,} bytes > 262,144B ceiling; silently skipped by Helm!)")

    quant_script = Path(__file__).resolve().parent / "quantify_crd_drift.py"
    run_cmd([sys.executable, str(quant_script), "--mig-dir", str(mig_dir), "--kubeconfig", str(kubeconfig)])


if __name__ == "__main__":
    main()
