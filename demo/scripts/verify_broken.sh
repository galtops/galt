#!/usr/bin/env bash
# Displays live broken-stack symptoms on camera right after inject_chaos.py.
set -uo pipefail

WORK_DIR="${1:-${DEMO_DIR:-}}"
if [[ -z "$WORK_DIR" ]]; then
  echo "ERROR: set DEMO_DIR or pass <work_dir>" >&2
  exit 1
fi
NODE_IP="${NODE_IP:-192.168.88.21}"
KUBECTL_BIN="${KUBECTL_BIN:-$(command -v kubectl || echo "$HOME/.local/share/mise/installs/kubectl/latest/kubectl")}"

echo "======================================================================"
echo "  LIVE OUTAGE SYMPTOM CHECK"
echo "======================================================================"

echo ""
echo "[1/4] Kubernetes Control-Plane VIP (kubectl get nodes):"
if "$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" --request-timeout=3s get nodes 2>&1; then
  echo "  -> K8s VIP reachable (checking CoreDNS & tasks-stack pods):"
  "$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" -n kube-system get deploy coredns 2>&1 || true
  "$KUBECTL_BIN" --kubeconfig "$WORK_DIR/kubeconfig" -n tasks-stack get pods,ep 2>&1 || true
else
  echo "  -> [EXPECTED OUTAGE] Kubernetes API VIP (:6443) is UNREACHABLE!"
fi

echo ""
echo "[2/4] OpenBao Secrets Server (http://$NODE_IP:30200/v1/sys/health):"
if curl -fsS --max-time 2 "http://$NODE_IP:30200/v1/sys/health"; then
  echo "  -> OpenBao returned 200"
else
  echo "  -> [EXPECTED OUTAGE] OpenBao (:30200) is DOWN!"
fi

echo ""
echo "[3/4] Go REST API Readiness & Tasks (http://$NODE_IP:30080/readyz):"
if curl -fsS --max-time 2 "http://$NODE_IP:30080/readyz"; then
  echo "  -> /readyz returned 200; checking GET /api/v1/tasks:"
  curl -fsS --max-time 2 "http://$NODE_IP:30080/api/v1/tasks" || echo "  -> [EXPECTED OUTAGE] GET /api/v1/tasks FAILED!"
else
  echo "  -> [EXPECTED OUTAGE] tasks-api (:30080) is DOWN!"
fi

echo ""
echo "[4/4] Go REST API Test Suite (cd api && go test ./...) :"
if (cd "$WORK_DIR/api" && go test -count=1 ./... >/dev/null 2>&1); then
  echo "  -> Go unit tests passing"
else
  echo "  -> [EXPECTED OUTAGE] Go unit tests FAILING!"
fi
echo "======================================================================"
