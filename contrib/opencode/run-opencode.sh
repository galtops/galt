#!/usr/bin/env bash
# ==============================================================================
# Galt Clean-Host OpenCode Launcher (contrib/opencode/run-opencode.sh)
#
# Launches OpenCode pre-wired to:
#   1. Local /v1 Open-Source Inference ($0 clean-room GPUs: Ollama, vLLM, llama.cpp, or GaltForge)
#   2. OpenRouter Quota Shield (deepseek/deepseek-chat, openrouter/free)
#   3. Galt MCP Server (galt_cache_search, galt_prune_context,
#      galt_run_specialist, galt_providers_status)
#
# Clean-Host Rule Compliance:
#   * Prefers native `opencode` if present on $PATH (using stdio Galt MCP).
#   * Otherwise transparently runs the Dockerized `galt-opencode-e2e:local`
#     container against an ephemeral Bearer-authenticated loopback HTTP
#     `galt mcp serve --transport http` daemon — zero global npm/node installs!
#   * Sources ~/.openRouterApi and Galt's .env silently without printing secrets.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GALT_REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
WORK_DIR="${PWD}"
DOCKER_IMAGE="${GALT_OPENCODE_IMAGE:-galt-opencode-e2e:local}"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'EOF'
Usage: run-opencode.sh [opencode args...]

Launches OpenCode wired to your configured local /v1 provider, OpenRouter, and
Galt MCP in the current working directory. Uses native `opencode` when on $PATH,
or falls back transparently to the clean-host `galt-opencode-e2e:local` Docker
container backed by a temporary loopback `galt mcp serve --transport http` daemon.
EOF
  exit 0
fi

# 1. Silently load ~/.openRouterApi and Galt .env without ever echoing secrets.
load_openrouter_key_file() {
  local key_file="${HOME}/.openRouterApi"
  [[ -r "${key_file}" ]] || return 0

  if grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=' "${key_file}"; then
    set -a
    # shellcheck disable=SC1090
    source "${key_file}" >/dev/null 2>&1
    set +a
  else
    local raw_key
    raw_key="$(tr -d '[:space:]' < "${key_file}")"
    if [[ -n "${raw_key}" ]]; then
      export OPENROUTER_API_KEY="${raw_key}"
    fi
  fi
}

load_dotenv_file() {
  local env_file="$1"
  [[ -r "${env_file}" ]] || return 0
  set -a
  # shellcheck disable=SC1090
  source "${env_file}" >/dev/null 2>&1
  set +a
}

GALT_CONFIG_DIR="${GALT_HOME:-${XDG_CONFIG_HOME:-${HOME}/.config}/galt}"

load_openrouter_key_file
load_dotenv_file "${GALT_REPO_ROOT}/.env"
load_dotenv_file "${GALT_CONFIG_DIR}/.env"

if [[ -z "${OPENROUTER_API_KEY:-}" && -n "${OPEN_ROUTER_API_KEY:-}" ]]; then
  export OPENROUTER_API_KEY="${OPEN_ROUTER_API_KEY}"
fi
export GALT_LOCAL_BASE_URL="${GALT_LOCAL_BASE_URL:-${GALTFORGE_BASE_URL:-${INSIGHTFORGE_BASE_URL:-http://localhost:11434/v1}}}"
export GALT_LOCAL_API_KEY="${GALT_LOCAL_API_KEY:-${GALTFORGE_API_KEY:-${INSIGHTFORGE_API_KEY:-ollama}}}"
export GALT_LOCAL_MODEL="${GALT_LOCAL_MODEL:-qwen3.8:27b}"

# 2. Resolve the static zero-CGO `galt` binary.
resolve_galt_bin() {
  if command -v galt >/dev/null 2>&1; then
    command -v galt
    return 0
  fi
  local candidate
  for candidate in "${HOME}/.local/bin/galt" "${GALT_REPO_ROOT}/bin/galt"; do
    if [[ -x "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

if ! GALT_BIN="$(resolve_galt_bin)"; then
  echo "==> [Galt] Building static zero-CGO binary (${GALT_REPO_ROOT}/bin/galt)..." >&2
  mkdir -p "${GALT_REPO_ROOT}/bin"
  CGO_ENABLED=0 go -C "${GALT_REPO_ROOT}" build -o "${GALT_REPO_ROOT}/bin/galt" ./cmd/galt
  GALT_BIN="${GALT_REPO_ROOT}/bin/galt"
fi

export PATH="$(dirname "${GALT_BIN}"):${PATH}"

# 3. Fast path: Native `opencode` binary on $PATH (stdio Galt MCP).
if command -v opencode >/dev/null 2>&1; then
  XDG_OC_CFG="${XDG_CONFIG_HOME:-${HOME}/.config}/opencode/opencode.json"
  if [[ -z "${OPENCODE_CONFIG:-}" && ! -f "${WORK_DIR}/opencode.json" && ! -f "${WORK_DIR}/opencode.jsonc" && ! -f "${XDG_OC_CFG}" ]]; then
    export OPENCODE_CONFIG="${SCRIPT_DIR}/opencode.json.example"
  fi
  exec opencode "$@"
fi

# 4. Clean-host fallback: Dockerized `galt-opencode-e2e:local` + loopback HTTP Galt MCP.
if ! command -v docker >/dev/null 2>&1; then
  echo "error: neither native 'opencode' nor 'docker' is available on \$PATH." >&2
  exit 1
fi

if ! docker image inspect "${DOCKER_IMAGE}" >/dev/null 2>&1; then
  echo "==> [Galt] Building clean-host OpenCode container (${DOCKER_IMAGE})..." >&2
  docker build --network host -t "${DOCKER_IMAGE}" "${GALT_REPO_ROOT}/hack/oss-agent-e2e"
fi

RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/galt-opencode.XXXXXXXX")"
chmod 0700 "${RUNTIME_DIR}"
MCP_PID=""

cleanup() {
  if [[ -n "${MCP_PID}" ]] && kill -0 "${MCP_PID}" >/dev/null 2>&1; then
    kill "${MCP_PID}" >/dev/null 2>&1 || true
    wait "${MCP_PID}" >/dev/null 2>&1 || true
  fi
  rm -rf "${RUNTIME_DIR}"
}
trap cleanup EXIT INT TERM

# Pick an ephemeral unused loopback port via Python stdlib (clean host rule: stdlib only).
pick_loopback_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
  else
    printf '19091\n'
  fi
}

MCP_PORT="$(pick_loopback_port)"
GALT_MCP_SESSION_TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export GALT_MCP_SESSION_TOKEN

MCP_ARGS=(
  mcp serve
  --transport http
  --listen "127.0.0.1:${MCP_PORT}"
  --auth-token-env GALT_MCP_SESSION_TOKEN
)

"${GALT_BIN}" "${MCP_ARGS[@]}" >"${RUNTIME_DIR}/mcp.log" 2>&1 &
MCP_PID=$!

# Wait briefly for the loopback MCP listener to come up.
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if ! kill -0 "${MCP_PID}" >/dev/null 2>&1; then
    echo "error: galt mcp serve exited unexpectedly:" >&2
    cat "${RUNTIME_DIR}/mcp.log" >&2 || true
    exit 1
  fi
  if command -v python3 >/dev/null 2>&1; then
    if python3 -c "import socket; s = socket.create_connection(('127.0.0.1', ${MCP_PORT}), 0.2); s.close()" >/dev/null 2>&1; then
      break
    fi
  else
    sleep 0.3
    break
  fi
  sleep 0.1
done

OC_RUNTIME_CFG="${RUNTIME_DIR}/opencode.json"
umask 077
cat > "${OC_RUNTIME_CFG}" <<EOF
{
  "\$schema": "https://opencode.ai/config.json",
  "model": "local_openai/${GALT_LOCAL_MODEL}",
  "provider": {
    "local_openai": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Local Open-Source Inference (\$0 Clean-Room)",
      "options": {
        "baseURL": "${GALT_LOCAL_BASE_URL}",
        "apiKey": "{env:GALT_LOCAL_API_KEY}"
      },
      "models": {
        "qwen3.8:27b": { "name": "Qwen 3.8 27B (Primary Local Specialist)" },
        "qwen3.6:35b": { "name": "Qwen 3.6 35B MoE (Dual-GPU)" },
        "qwen3.5:9b": { "name": "Qwen 3.5 9B (Fast Single-GPU)" }
      }
    },
    "openrouter": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "OpenRouter Quota Shield",
      "options": {
        "baseURL": "https://openrouter.ai/api/v1",
        "apiKey": "{env:OPENROUTER_API_KEY}"
      },
      "models": {
        "deepseek/deepseek-chat": { "name": "DeepSeek-V3 Chat (~\$0.002/task MoE Shield)" },
        "openrouter/free": { "name": "OpenRouter Free Router (\$0 Fallback)" }
      }
    }
  },
  "mcp": {
    "servers": {
      "galt": {
        "type": "remote",
        "url": "http://127.0.0.1:${MCP_PORT}/mcp",
        "headers": {
          "Authorization": "Bearer ${GALT_MCP_SESSION_TOKEN}"
        }
      }
    }
  }
}
EOF

CONTAINER_HOME="${RUNTIME_DIR}/home"
mkdir -p "${CONTAINER_HOME}"

DOCKER_TTY_FLAGS=(-i)
if [[ -t 0 && -t 1 ]]; then
  DOCKER_TTY_FLAGS=(-it)
fi

# Note: pass `-e VAR_NAME` without `=secret` so API keys are inherited via the
# Docker API socket and never appear in host `/proc/<pid>/cmdline` (`ps aux`).
docker run --rm "${DOCKER_TTY_FLAGS[@]}" \
  --network host \
  --user "$(id -u):$(id -g)" \
  -e HOME="${CONTAINER_HOME}" \
  -e OPENCODE_CONFIG="${OC_RUNTIME_CFG}" \
  -e GALT_LOCAL_API_KEY \
  -e GALTFORGE_API_KEY \
  -e INSIGHTFORGE_API_KEY \
  -e OPENROUTER_API_KEY \
  -v "${RUNTIME_DIR}:${RUNTIME_DIR}" \
  -v "${WORK_DIR}:${WORK_DIR}" \
  -w "${WORK_DIR}" \
  "${DOCKER_IMAGE}" \
  opencode "$@"
