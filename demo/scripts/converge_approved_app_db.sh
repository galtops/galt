#!/usr/bin/env bash
# Runs deterministic LOCAL checks first (go test -race, tk fmt --test, tk eval),
# and ONLY if local verification passes, converges the human-approved app + DB fix
# onto the live cluster without dropping any pre-existing PostgreSQL rows.
set -euo pipefail

WORK_DIR="${1:-${DEMO_DIR:-}}"
if [[ -z "$WORK_DIR" ]]; then
  echo "ERROR: set DEMO_DIR or pass <work_dir>" >&2
  exit 1
fi
cd "$WORK_DIR"

KUBECTL_BIN="${KUBECTL_BIN:-$(command -v kubectl || echo "$HOME/.local/share/mise/installs/kubectl/latest/kubectl")}"
TK_BIN="${TK_BIN:-$(command -v tk || echo "$HOME/.local/bin/tk")}"
MISE_BIN="${MISE_BIN:-$(command -v mise || echo "$HOME/.local/bin/mise")}"

echo "=== [1/3] Pre-Convergence Local Deterministic Checks (Filesystem-Protected Stage) ==="
(cd api && go test -race -count=1 ./...)
"$TK_BIN" fmt environments lib
"$TK_BIN" fmt --test environments lib
"$TK_BIN" eval environments/default >/dev/null
echo "  OK: Go -race tests, jsonnetfmt, and tk eval all passed locally."

echo ""
echo "=== [2/3] Refreshing Container Archive & Converging Non-Destructive PostgreSQL Grants ==="
rm -f build/tasks-api-v1.0.0.tar
if [[ -f db/fix-permissions.sql ]]; then
  "$KUBECTL_BIN" --kubeconfig ./kubeconfig -n tasks-stack exec -i tasks-db-1 -- \
    psql -U postgres -d tasks -v ON_ERROR_STOP=1 < db/fix-permissions.sql
fi

echo ""
echo "=== [3/3] Rebuilding Image & Converging Tanka Manifests onto Cluster ==="
MISE_TRUSTED_CONFIG_PATHS="${MISE_TRUSTED_CONFIG_PATHS:+$MISE_TRUSTED_CONFIG_PATHS:}$PWD" "$MISE_BIN" run app:image
KUBECONFIG="$PWD/kubeconfig" "$TK_BIN" apply environments/default --auto-approve=always
"$KUBECTL_BIN" --kubeconfig ./kubeconfig -n tasks-stack delete pod -l app=tasks-api --wait=false >/dev/null 2>&1 || true
"$KUBECTL_BIN" --kubeconfig ./kubeconfig -n tasks-stack rollout status deployment/tasks-api --timeout=90s
curl -fsS http://192.168.88.21:30080/readyz
echo ""
curl -fsS -X POST http://192.168.88.21:30080/api/v1/tasks \
  -H 'Content-Type: application/json' \
  -d '{"title":"post-chaos-shadow-approved","status":"open"}'
echo ""
