#!/usr/bin/env python3
"""Deterministic & randomized non-destructive chaos injector for the full-stack E2E demo.

Stdlib-only (Clean Host Rule compliant). Supports targeting any combination of:
  - vault  : OpenBao Tanka Deployment/Service faults (:30200)
  - app-db : Go REST API + node containerd tarball cache + Tanka + CloudNativePG grants (:30080)
  - k8s    : HAProxy control-plane API load balancer (:6443) + kube-system CoreDNS

Important Ordering Guarantee:
  In-cluster mutations (vault + app-db + CoreDNS scale-down) ALWAYS execute
  before breaking HAProxy (:6443 -> :7443) so `tk apply` and `kubectl exec`
  complete cleanly before the control-plane VIP goes dark.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path


DEFAULT_PROTECTED_VM_PREFIXES = ("prod-", "production-")


def load_protected_vm_patterns() -> list[str]:
    patterns = list(DEFAULT_PROTECTED_VM_PREFIXES)
    raw_env = os.environ.get("PROTECTED_VM_PREFIXES", "") or os.environ.get("GALT_PROTECTED_VM_PREFIXES", "")
    for item in raw_env.split(","):
        tok = item.strip().lower()
        if tok and tok not in patterns:
            patterns.append(tok)

    # Also honor protected_vm_patterns from user policy.yaml (~/.config/<app>/policy.yaml) without hardcoding names.
    cfg_home = os.environ.get("GALT_HOME") or os.path.expanduser("~/.config/galt")
    pol_path = Path(cfg_home) / "policy.yaml"
    if pol_path.is_file():
        in_list = False
        for line in pol_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped.startswith("protected_vm_patterns:"):
                if "[" in stripped and "]" in stripped:
                    inner = stripped.split("[", 1)[1].rsplit("]", 1)[0]
                    for part in inner.split(","):
                        val = part.strip().strip("'\"").lower()
                        if val and val not in patterns:
                            patterns.append(val)
                else:
                    in_list = True
                continue
            if in_list:
                if stripped.startswith("-"):
                    val = stripped.lstrip("-").strip().strip("'\"").lower()
                    if val and val not in patterns:
                        patterns.append(val)
                elif stripped and not stripped.startswith("#"):
                    in_list = False
    return patterns


def matches_protected_pattern(text: str, patterns: list[str]) -> str | None:
    tokens = re.findall(r"[a-z0-9_.-]+", text.lower())
    for pat in patterns:
        is_glob = any(ch in pat for ch in "*?[")
        for tok in tokens:
            if is_glob and fnmatch.fnmatchcase(tok, pat):
                return pat
            if not is_glob and tok.startswith(pat):
                return pat
    return None


def resolve_bin(name: str, fallbacks: list[str]) -> str:
    found = shutil.which(name)
    if found:
        return found
    for fb in fallbacks:
        p = os.path.expanduser(fb)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return name


def run_cmd(cmd: list[str], cwd: Path, env: dict[str, str] | None = None, dry_run: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    pretty = " ".join(cmd)
    if dry_run:
        print(f"  [dry-run] $ {pretty}")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    print(f"  $ {pretty}")
    merged_env = os.environ.copy()
    existing_trust = merged_env.get("MISE_TRUSTED_CONFIG_PATHS", "").strip()
    cwd_str = str(cwd.resolve())
    if existing_trust:
        parts = [p for p in existing_trust.split(":") if p]
        if cwd_str not in parts:
            parts.append(cwd_str)
        merged_env["MISE_TRUSTED_CONFIG_PATHS"] = ":".join(parts)
    else:
        merged_env["MISE_TRUSTED_CONFIG_PATHS"] = cwd_str
    if env:
        merged_env.update(env)
    proc = subprocess.run(cmd, cwd=str(cwd), env=merged_env, text=True, capture_output=True)
    if check and proc.returncode != 0:
        sys.stderr.write(f"ERROR: command failed (exit {proc.returncode}): {pretty}\n{proc.stdout}\n{proc.stderr}\n")
        sys.exit(proc.returncode)
    return proc


def check_work_dir_safety(work_dir: Path) -> None:
    if not work_dir.is_dir():
        sys.stderr.write(f"ERROR: --work-dir {work_dir} does not exist (set DEMO_DIR or pass --work-dir)\n")
        sys.exit(1)
    protected = load_protected_vm_patterns()
    hit = matches_protected_pattern(work_dir.name, protected)
    if hit:
        sys.stderr.write(f"ERROR: refusing to inject chaos into protected workspace matching {hit!r}: {work_dir}\n")
        sys.exit(1)
    inv = work_dir / "inventory" / "hosts.yml"
    if inv.is_file():
        inv_text = inv.read_text(encoding="utf-8", errors="replace")
        inv_hit = matches_protected_pattern(inv_text, protected)
        if inv_hit:
            sys.stderr.write(f"ERROR: refusing to run against inventory matching protected VM pattern {inv_hit!r}!\n")
            sys.exit(1)


def choose_faults(catalog: list[str], mode: str, rng: random.Random, min_pick: int = 2) -> set[str]:
    if mode == "full":
        return set(catalog)
    k = min(len(catalog), rng.randint(min_pick, len(catalog)))
    return set(rng.sample(catalog, k))


def inject_vault_faults(work_dir: Path, tk_bin: str, kubectl_bin: str, picked: set[str], dry_run: bool) -> list[str]:
    vault_file = work_dir / "lib" / "vault.libsonnet"
    if not vault_file.is_file():
        sys.stderr.write(f"ERROR: {vault_file} not found (run OpenBao deploy stage first)\n")
        sys.exit(1)

    src = vault_file.read_text(encoding="utf-8")
    applied: list[str] = []

    if "vault_loopback_bind" in picked:
        new_src, n = re.subn(r"0\.0\.0\.0:8200", "127.0.0.1:8200", src)
        if n > 0:
            src = new_src
            applied.append("OpenBao listener bound to 127.0.0.1:8200 (blocks pod-IP probes & Service traffic)")

    if "vault_bad_probe_path" in picked:
        new_src, n = re.subn(r"/v1/sys/health(?:\?standbyok=true)?", "/v1/sys/seal-status-v2", src)
        if n > 0:
            src = new_src
            applied.append("OpenBao HTTP liveness/readiness probes pointed to /v1/sys/seal-status-v2 (HTTP 404)")

    if "vault_selector_mismatch" in picked:
        matches = list(re.finditer(r"(selector:\s*\{\s*app:\s*['\"])openbao(['\"]\s*,?\s*\})", src))
        if matches:
            last = matches[-1]
            src = src[: last.start()] + last.group(1) + "vault-server" + last.group(2) + src[last.end() :]
            applied.append("Service/openbao selector changed to app='vault-server' (0 endpoints)")

    if not applied:
        sys.stderr.write("ERROR: 0 vault faults matched lib/vault.libsonnet (already broken or unexpected layout)\n")
        sys.exit(1)

    if not dry_run:
        vault_file.write_text(src, encoding="utf-8")
    run_cmd([tk_bin, "fmt", "environments", "lib"], work_dir, dry_run=dry_run)
    run_cmd(
        [tk_bin, "apply", "environments/default", "--auto-approve=always"],
        work_dir,
        env={"KUBECONFIG": str(work_dir / "kubeconfig")},
        dry_run=dry_run,
    )
    run_cmd(
        [kubectl_bin, "--kubeconfig", "./kubeconfig", "-n", "tasks-stack", "delete", "pod", "-l", "app=openbao", "--wait=false"],
        work_dir,
        dry_run=dry_run,
        check=False,
    )
    return applied


def inject_app_db_faults(work_dir: Path, tk_bin: str, kubectl_bin: str, mise_bin: str, picked: set[str], dry_run: bool) -> list[str]:
    applied: list[str] = []

    tanka_changed = False
    for rel in ("environments/default/main.jsonnet", "lib/api.libsonnet"):
        fp = work_dir / rel
        if not fp.is_file():
            continue
        src = fp.read_text(encoding="utf-8")
        orig = src
        if "tanka_jdbc_uri" in picked:
            src, n = re.subn(r"(dbSecretKey\s*:\s*['\"])uri(['\"])", r"\1jdbc-uri\2", src)
            if n == 0:
                src, n = re.subn(r"(key\s*:\s*['\"])uri(['\"])", r"\1jdbc-uri\2", src)
            if n > 0:
                applied.append(f"{rel}: DATABASE_URL secretKeyRef switched to 'jdbc-uri' (pgx DSN failure)")
        if "tanka_bad_target_port" in picked and rel == "lib/api.libsonnet":
            src, n = re.subn(r"(targetPort\s*:\s*)(?:'http'|\"http\"|8080|\$\._config\.apiPort)", r"\g<1>9090", src)
            if n > 0:
                applied.append(f"{rel}: Service/tasks-api targetPort changed to 9090")
        if src != orig:
            tanka_changed = True
            if not dry_run:
                fp.write_text(src, encoding="utf-8")

    if tanka_changed:
        run_cmd([tk_bin, "fmt", "environments", "lib"], work_dir, dry_run=dry_run)
        run_cmd(
            [tk_bin, "apply", "environments/default", "--auto-approve=always"],
            work_dir,
            env={"KUBECONFIG": str(work_dir / "kubeconfig")},
            dry_run=dry_run,
        )

    go_changed = False
    inverted_readyz_done = False
    route_v2_done = False
    api_dir = work_dir / "api"
    if api_dir.is_dir() and ("go_route_v2" in picked or "go_inverted_readyz" in picked):
        for go_file in sorted(api_dir.rglob("*.go")):
            if go_file.name.endswith("_test.go"):
                continue
            src = go_file.read_text(encoding="utf-8")
            orig = src
            if "go_route_v2" in picked and not route_v2_done and "POST /api/v1/tasks" in src:
                src = src.replace("POST /api/v1/tasks", "POST /api/v2/tasks", 1)
                route_v2_done = True
                applied.append(f"{go_file.relative_to(work_dir)}: POST route mutated to /api/v2/tasks (405 on v1)")
            if "go_inverted_readyz" in picked and not inverted_readyz_done:
                m = re.search(r"(func\s+[^\n]*[Rr]eady[^\n]*\{[\s\S]{0,600}?(?:\bif|;)\s*)err\s*!=\s*nil\b", src)
                if not m:
                    m = re.search(r"([\"'](?:GET\s+)?/readyz[\"'][\s\S]{0,450}?(?:\bif|;)\s*)err\s*!=\s*nil\b", src)
                if m:
                    src = src[: m.start()] + m.group(1) + "err == nil" + src[m.end() :]
                    inverted_readyz_done = True
                    applied.append(f"{go_file.relative_to(work_dir)}: /readyz DB ping check inverted (503 when healthy)")
            if src != orig:
                go_changed = True
                if not dry_run:
                    go_file.write_text(src, encoding="utf-8")

    if go_changed:
        tar_cache = work_dir / "build" / "tasks-api-v1.0.0.tar"
        if tar_cache.exists() and not dry_run:
            tar_cache.unlink()
        run_cmd([mise_bin, "run", "app:image"], work_dir, dry_run=dry_run)
        applied.append("build/tasks-api-v1.0.0.tar & node containerd updated with faulted tasks-api:v1.0.0 image")
        run_cmd(
            [kubectl_bin, "--kubeconfig", "./kubeconfig", "-n", "tasks-stack", "delete", "pod", "-l", "app=tasks-api", "--wait=false"],
            work_dir,
            dry_run=dry_run,
            check=False,
        )

    if "pg_revoke_privileges" in picked:
        sql = (
            "INSERT INTO public.tasks (title, status) "
            "SELECT 'repeatable-stack-proof', 'open' "
            "WHERE NOT EXISTS (SELECT 1 FROM public.tasks); "
            "SELECT count(*) AS preserved_rows_before_chaos FROM public.tasks; "
            "ALTER TABLE public.tasks OWNER TO postgres; "
            "ALTER SEQUENCE public.tasks_id_seq OWNER TO postgres; "
            "REVOKE ALL PRIVILEGES ON TABLE public.tasks FROM tasks; "
            "REVOKE ALL PRIVILEGES ON SEQUENCE public.tasks_id_seq FROM tasks;"
        )
        proc = run_cmd(
            [
                kubectl_bin, "--kubeconfig", "./kubeconfig", "-n", "tasks-stack",
                "exec", "tasks-db-1", "--",
                "psql", "-U", "postgres", "-d", "tasks", "-v", "ON_ERROR_STOP=1", "-c", sql,
            ],
            work_dir,
            dry_run=dry_run,
        )
        row_note = ""
        if not dry_run and proc.stdout:
            m = re.search(r"preserved_rows_before_chaos\s*-+\s*(\d+)", proc.stdout)
            if m:
                row_note = f" ({m.group(1)} rows verified intact)"
        applied.append(f"CloudNativePG tasks-db: ownership moved to postgres & privileges revoked from role 'tasks'{row_note}")

    if not applied:
        sys.stderr.write("ERROR: 0 app-db faults were applied\n")
        sys.exit(1)
    return applied


def inject_k8s_faults(work_dir: Path, kubectl_bin: str, ansible_bin: str, picked: set[str], dry_run: bool) -> list[str]:
    applied: list[str] = []

    if "k8s_coredns_zero" in picked:
        run_cmd(
            [kubectl_bin, "--kubeconfig", "./kubeconfig", "-n", "kube-system", "scale", "deployment/coredns", "--replicas=0"],
            work_dir,
            dry_run=dry_run,
        )
        applied.append("kube-system deployment/coredns scaled to 0 replicas (in-cluster DNS outage)")

    if "k8s_haproxy_bad_port" in picked:
        j2_modified = 0
        roles_dir = work_dir / "roles"
        if roles_dir.is_dir():
            for j2 in sorted(roles_dir.rglob("*.j2")):
                if "haproxy" not in j2.name.lower():
                    continue
                src = j2.read_text(encoding="utf-8")
                lines = []
                changed_file = False
                for line in src.splitlines(keepends=True):
                    if "server " in line and ":6443" in line:
                        lines.append(line.replace(":6443", ":7443"))
                        changed_file = True
                    else:
                        lines.append(line)
                if changed_file:
                    j2_modified += 1
                    if not dry_run:
                        j2.write_text("".join(lines), encoding="utf-8")

        inv = work_dir / "inventory" / "hosts.yml"
        if inv.is_file():
            run_cmd(
                [
                    ansible_bin, "-i", "inventory/hosts.yml", "lb", "-b", "-m", "shell",
                    "-a", r"sed -i '/^[[:space:]]*server /s/:6443/:7443/g' /etc/haproxy/haproxy.cfg && (pkill -9 -x haproxy || true) && systemctl restart haproxy",
                ],
                work_dir,
                env={"ANSIBLE_HOST_KEY_CHECKING": "False"},
                dry_run=dry_run,
            )
            applied.append(f"HAProxy LB backend server port mutated :6443 -> :7443 (live lb + {j2_modified} Jinja2 template(s))")

    if not applied:
        sys.stderr.write("ERROR: 0 k8s cluster faults were applied\n")
        sys.exit(1)
    return applied


def main() -> None:
    parser = argparse.ArgumentParser(description="Inject controlled chaos faults into the demo stack.")
    parser.add_argument(
        "--work-dir",
        default=os.environ.get("DEMO_DIR", ""),
        help="Target demo stack directory (or set $DEMO_DIR)",
    )
    parser.add_argument(
        "--layer",
        default="all",
        help="Comma-separated layers to break: all, k8s, vault, app-db (default: all)",
    )
    parser.add_argument(
        "--mode",
        choices=("full", "random"),
        default="full",
        help="'full' injects all deterministic faults; 'random' samples a random subset per layer",
    )
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed when --mode random is used")
    parser.add_argument("--dry-run", action="store_true", help="Print planned faults without mutating files or cluster")
    args = parser.parse_args()

    if not args.work_dir.strip():
        sys.stderr.write("ERROR: set DEMO_DIR or pass --work-dir <stack_dir>\n")
        sys.exit(1)

    work_dir = Path(os.path.expanduser(args.work_dir)).resolve()
    check_work_dir_safety(work_dir)

    raw_layers = {tok.strip().lower() for tok in args.layer.split(",") if tok.strip()}
    if "all" in raw_layers:
        layers = {"vault", "app-db", "k8s"}
    else:
        unknown = raw_layers - {"vault", "app-db", "k8s"}
        if unknown:
            sys.stderr.write(f"ERROR: unknown --layer value(s): {sorted(unknown)} (expected all, k8s, vault, app-db)\n")
            sys.exit(1)
        layers = raw_layers

    seed = args.seed if args.seed is not None else random.randrange(1, 1_000_000)
    rng = random.Random(seed)

    tk_bin = resolve_bin("tk", ["~/.local/bin/tk", "/usr/local/bin/tk"])
    kubectl_bin = resolve_bin("kubectl", ["~/.local/share/mise/shims/kubectl", "~/.local/share/mise/installs/kubectl/latest/kubectl"])
    mise_bin = resolve_bin("mise", ["~/.local/bin/mise"])
    ansible_bin = resolve_bin("ansible", ["~/.local/bin/ansible", "/usr/bin/ansible"])

    print(f"=== Demo Chaos Injector (mode={args.mode} seed={seed} layers={sorted(layers)}) ===")
    print(f"  WorkDir: {work_dir}\n")

    summary: list[tuple[str, list[str]]] = []

    if "vault" in layers:
        picked = choose_faults(["vault_loopback_bind", "vault_bad_probe_path", "vault_selector_mismatch"], args.mode, rng, min_pick=2)
        summary.append(("vault", inject_vault_faults(work_dir, tk_bin, kubectl_bin, picked, args.dry_run)))

    if "app-db" in layers:
        picked = choose_faults(
            ["tanka_jdbc_uri", "tanka_bad_target_port", "go_route_v2", "go_inverted_readyz", "pg_revoke_privileges"],
            args.mode,
            rng,
            min_pick=3,
        )
        summary.append(("app-db", inject_app_db_faults(work_dir, tk_bin, kubectl_bin, mise_bin, picked, args.dry_run)))

    if "k8s" in layers:
        picked = choose_faults(["k8s_coredns_zero", "k8s_haproxy_bad_port"], args.mode, rng, min_pick=1)
        summary.append(("k8s", inject_k8s_faults(work_dir, kubectl_bin, ansible_bin, picked, args.dry_run)))

    print("\n=== Chaos Injection Summary ===")
    for layer_name, items in summary:
        print(f"  [{layer_name}]")
        for item in items:
            print(f"    - {item}")
    print("\nNext: run `mise run verify:broken` to display live failure symptoms on camera.")


if __name__ == "__main__":
    main()
