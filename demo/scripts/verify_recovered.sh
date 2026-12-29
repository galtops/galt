#!/usr/bin/env bash
# End-to-end post-recovery verification for the full-stack & chaos demo.
set -euo pipefail

WORK_DIR="${1:-${DEMO_DIR:-}}"
if [[ -z "$WORK_DIR" ]]; then
  echo "ERROR: set DEMO_DIR or pass <work_dir>" >&2
  exit 1
fi
NODE_IP="${NODE_IP:-192.168.88.21}"
if [[ -z "${VAULT_TOKEN:-}" && -f "$WORK_DIR/lib/vault.libsonnet" ]]; then
  VAULT_TOKEN="$(sed -n "s/.*devRootTokenId:[[:space:]]*['\"]\\([^'\"]*\\)['\"].*/\\1/p" "$WORK_DIR/lib/vault.libsonnet" | head -n1)"
fi
VAULT_TOKEN="${VAULT_TOKEN:-galt-dev-vault-token}"
KUBECTL_BIN="${KUBECTL_BIN:-$(command -v kubectl || echo "$HOME/.local/share/mise/installs/kubectl/latest/kubectl")}"

echo "======================================================================"
echo "  POST-RECOVERY STACK VERIFICATION"
echo "======================================================================"

echo "[1/6] Zero Helm / Kustomize Policy Gate:"
FORBIDDEN="$(find "$WORK_DIR" -maxdepth 4 \( -name 'Chart.yaml' -o -name 'kustomization.yaml' -o -name 'kustomization.yml' \) || true)"
if [[ -n "$FORBIDDEN" ]]; then
  echo "FAIL: forbidden Helm/Kustomize files found: $FORBIDDEN" >&2
  exit 1
fi
echo "  OK (100% Grafana Tanka + Jsonnet)"

echo ""
echo "[2/6] Kubernetes Nodes & CoreDNS:"
"$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" get nodes -o wide
"$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" -n kube-system rollout status deployment/coredns --timeout=60s

echo ""
echo "[3/6] CloudNativePG HA Cluster & Workloads in tasks-stack:"
"$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" -n tasks-stack get cluster,deploy,pods,svc,ep
PHASE="$("$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" -n tasks-stack get cluster tasks-db -o jsonpath='{.status.phase}')"
if [[ "$PHASE" != *"healthy"* ]]; then
  echo "FAIL: tasks-db phase is '$PHASE' (expected healthy)" >&2
  exit 1
fi

echo ""
echo "[4/6] OpenBao Health & KV-v2 Secret Verification (:30200):"
curl -fsS "http://$NODE_IP:30200/v1/sys/health" | jq -c '{initialized,sealed,version}'
curl -fsS -H "X-Vault-Token: $VAULT_TOKEN" "http://$NODE_IP:30200/v1/secret/data/tasks-api" | jq -c '.data.data'

echo ""
echo "[5/6] Go REST API (-race tests, /readyz, and Preserved PostgreSQL Rows on :30080):"
(cd "$WORK_DIR/api" && go test -race -count=1 ./...)
curl -fsS "http://$NODE_IP:30080/readyz"
echo ""
ROW_COUNT="$(curl -fsS "http://$NODE_IP:30080/api/v1/tasks" | jq 'length')"
echo "  Persisted PostgreSQL task rows returned by GET /api/v1/tasks: $ROW_COUNT"
if (( ROW_COUNT < 2 )); then
  echo "FAIL: expected preserved pre-outage rows + post-recovery rows, got $ROW_COUNT" >&2
  exit 1
fi

echo ""
echo "[6/6] Mock Incident Ticket Artifacts (if generated):"
if [[ -f "$WORK_DIR/incident_tickets.json" ]]; then
  jq -r '.[] | "  " + .ticket_id + " [" + .severity + "] -> " + .status + ": " + .title' "$WORK_DIR/incident_tickets.json"
else
  echo "  (incident_tickets.json not generated yet)"
fi

echo "======================================================================"
echo "  ALL STACK & DATA-PRESERVATION CHECKS PASSED"
echo "======================================================================"
