#!/usr/bin/env bash
# Runs deterministic local Tanka checks first, then converges the auto-approved
# OpenBao remediation onto the live cluster and verifies :30200 health + KV-v2.
set -euo pipefail

WORK_DIR="${1:-${DEMO_DIR:-}}"
if [[ -z "$WORK_DIR" ]]; then
  echo "ERROR: set DEMO_DIR or pass <work_dir>" >&2
  exit 1
fi
cd "$WORK_DIR"

KUBECTL_BIN="${KUBECTL_BIN:-$(command -v kubectl || echo "$HOME/.local/share/mise/installs/kubectl/latest/kubectl")}"
TK_BIN="${TK_BIN:-$(command -v tk || echo "$HOME/.local/bin/tk")}"
NODE_IP="${NODE_IP:-192.168.88.21}"
if [[ -z "${VAULT_TOKEN:-}" && -f "lib/vault.libsonnet" ]]; then
  VAULT_TOKEN="$(sed -n "s/.*devRootTokenId:[[:space:]]*['\"]\\([^'\"]*\\)['\"].*/\\1/p" "lib/vault.libsonnet" | head -n1)"
fi
VAULT_TOKEN="${VAULT_TOKEN:-galt-dev-vault-token}"

echo "=== [1/2] Pre-Convergence Local Tanka Gate ==="
"$TK_BIN" fmt environments lib
"$TK_BIN" fmt --test environments lib
"$TK_BIN" eval environments/default >/dev/null
echo "  OK: jsonnetfmt and tk eval passed locally."

echo ""
echo "=== [2/2] Converging OpenBao via Tanka & Verifying KV-v2 (:30200) ==="
KUBECONFIG="$PWD/kubeconfig" "$TK_BIN" apply environments/default --auto-approve=always
# If the outage lasted >10m (progressDeadlineSeconds), give controller-manager 2s to clear ProgressDeadlineExceeded on the new generation.
if ! "$KUBECTL_BIN" --kubeconfig ./kubeconfig -n tasks-stack rollout status deployment/openbao --timeout=60s; then
  sleep 3
  "$KUBECTL_BIN" --kubeconfig ./kubeconfig -n tasks-stack rollout status deployment/openbao --timeout=60s
fi
curl -fsS "http://$NODE_IP:30200/v1/sys/health"
echo ""
curl -fsS -X POST -H "X-Vault-Token: $VAULT_TOKEN" -H "Content-Type: application/json" \
  -d '{"data":{"service":"tasks-api","db_cluster":"tasks-db","env":"e2e-verified"}}' \
  "http://$NODE_IP:30200/v1/secret/data/tasks-api" >/dev/null
echo "  OK: OpenBao healthy & KV-v2 secret/data/tasks-api verified."
