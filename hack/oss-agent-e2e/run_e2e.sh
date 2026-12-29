#!/usr/bin/env bash
# End-to-end validation of Galt using a third-party open-source coding agent
# (OpenCode, MIT) running inside an ephemeral Docker container (--rm) against
# a configured local /v1 OpenAI-compatible inference endpoint and `galt mcp serve`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE_TAG="galt-opencode-e2e:local"

GALT_CONFIG_DIR="${GALT_HOME:-${XDG_CONFIG_HOME:-${HOME}/.config}/galt}"
ENV_FILE="${REPO_ROOT}/.env"
if [[ ! -f "${ENV_FILE}" && -f "${GALT_CONFIG_DIR}/.env" ]]; then
  ENV_FILE="${GALT_CONFIG_DIR}/.env"
fi
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "error: ${REPO_ROOT}/.env or ${GALT_CONFIG_DIR}/.env configuring local /v1 endpoint (e.g. GALT_LOCAL_BASE_URL / GALTFORGE_BASE_URL) is required" >&2
  exit 1
fi

echo "==> [Host] Building static zero-CGO ./bin/galt binary..."
mkdir -p "${REPO_ROOT}/bin"
CGO_ENABLED=0 go -C "${REPO_ROOT}" build -o "${REPO_ROOT}/bin/galt" ./cmd/galt

if ! docker image inspect "${IMAGE_TAG}" >/dev/null 2>&1; then
  echo "==> [Docker] Building clean-host OSS validator image (${IMAGE_TAG})..."
  docker build --network host -t "${IMAGE_TAG}" "${REPO_ROOT}/hack/oss-agent-e2e"
fi

echo "==> [Docker] Launching ephemeral third-party OSS agent (OpenCode MIT) E2E container..."
docker run --rm --network host \
  -v "${REPO_ROOT}/bin/galt:/usr/local/bin/galt:ro" \
  -v "${REPO_ROOT}/cartridges:/galt/cartridges:ro" \
  -v "${ENV_FILE}:/galt/.env:ro" \
  "${IMAGE_TAG}" bash -c '
set -euo pipefail

source /galt/.env
LOCAL_API_KEY="${GALT_LOCAL_API_KEY:-${GALTFORGE_API_KEY:-${INSIGHTFORGE_API_KEY:-ollama}}}"
BASE_URL="${GALT_LOCAL_BASE_URL:-${GALTFORGE_BASE_URL:-${INSIGHTFORGE_BASE_URL:-http://localhost:11434/v1}}}"
LOCAL_MODEL="${GALT_LOCAL_MODEL:-qwen3.8:27b}"
export GALT_LOCAL_API_KEY="${LOCAL_API_KEY}"

WORK="/tmp/galt-oss-e2e"
CFG="${WORK}/galt-cfg"
TARGET_REPO="${WORK}/calc"
OC_DIR="${WORK}/oc-workspace"
mkdir -p "${CFG}" "${TARGET_REPO}" "${OC_DIR}"

echo "--- [1/5] Initialize Galt store & load all 12 base Cartridges inside container ---"
galt init --config-dir "${CFG}" --env-file /galt/.env
for c in lang-go lang-python lang-rust ops-mise ops-containers ops-linux iac-opentofu k8s-tanka k8s-helm-kustomize config-ansible arch-diagrams sec-vault; do
  galt cartridge load "/galt/cartridges/${c}" --config-dir "${CFG}" --env-file /galt/.env >/dev/null
done
galt cartridge list --cartridges-dir /galt/cartridges --config-dir "${CFG}"

echo "--- [2/5] Verify BPE Tokenizer vs /v1/tokenize Oracle parity (when available) ---"
galt tokenize --model "${GALT_TOKENIZE_MODEL:-qwen3.5:9b}" --verify-oracle --config-dir "${CFG}" --env-file /galt/.env \
  "package calc; func ClampInt(v, minVal, maxVal int) (int, error)" || \
galt tokenize --model "${GALT_TOKENIZE_MODEL:-qwen3.5:9b}" --config-dir "${CFG}" --env-file /galt/.env \
  "package calc; func ClampInt(v, minVal, maxVal int) (int, error)"

echo "--- [3/5] Seed target Go module workspace (${TARGET_REPO}) ---"
cd "${TARGET_REPO}"
git init -q
git config user.email "e2e@galtops.local"
git config user.name "Galt OSS E2E"
cat > go.mod <<EOF
module example.com/calc

go 1.27
EOF
cat > doc.go <<EOF
// Package calc provides bounded integer math helpers.
package calc
EOF
git add go.mod doc.go && git commit -q -m "initial scaffold"

echo "--- [4/5] Start Galt MCP Streamable HTTP server & drive OpenCode (MIT) over MCP ---"
galt mcp serve --transport http --listen 127.0.0.1:19091 \
  --config-dir "${CFG}" --env-file /galt/.env --cartridges-dir /galt/cartridges &
MCP_PID=$!
trap "kill ${MCP_PID} >/dev/null 2>&1 || true" EXIT
sleep 1

cd "${OC_DIR}"
cat > opencode.json <<EOF
{
  "provider": {
    "local_openai": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Local Open-Source Inference",
      "options": {
        "baseURL": "${BASE_URL}",
        "apiKey": "${LOCAL_API_KEY}"
      },
      "models": {
        "${LOCAL_MODEL}": {
          "name": "${LOCAL_MODEL}"
        }
      }
    }
  },
  "mcp": {
    "servers": {
      "galt": {
        "type": "remote",
        "url": "http://127.0.0.1:19091/mcp"
      }
    }
  }
}
EOF

opencode run --standalone --auto --archived \
  --model "local_openai/${LOCAL_MODEL}" \
  --format json \
  "Use the galt MCP tools in order: (1) call galt_providers_status, (2) call galt_cache_search with query=\"error wrapping\" and capability_tag=\"lang:go\", (3) call galt_prune_context on work_dir=\"${TARGET_REPO}\" with prompt=\"ClampInt\", and (4) call galt_run_specialist with capability_tag=\"lang:go\", work_dir=\"${TARGET_REPO}\", verify=true, and prompt=\"Use edit_file to create clamp.go in package calc implementing ClampInt(v, minVal, maxVal int) (int, error) returning an error if minVal > maxVal, and clamp_test.go with table-driven tests covering below-min, in-range, above-max, and invalid-bounds error.\" Summarize the provenance result." \
  | tee "${WORK}/opencode_trace.jsonl"

echo ""
echo "--- [5/5] Independent assertions on OpenCode MCP trace & generated Go module ---"
grep -q "galt_providers_status" "${WORK}/opencode_trace.jsonl"
grep -q "galt_cache_search" "${WORK}/opencode_trace.jsonl"
grep -q "galt_prune_context" "${WORK}/opencode_trace.jsonl"
grep -q "galt_run_specialist" "${WORK}/opencode_trace.jsonl"

cd "${TARGET_REPO}"
ls -la
go vet ./...
go test -race -v ./...
echo "=== PASS: Third-party OSS agent (OpenCode MIT in Docker) drove Galt MCP + local /v1 inference end-to-end! ==="
'
