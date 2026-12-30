#!/usr/bin/env bash
# Export a clean, squashed Apache-2.0 open-source repository from git HEAD.
#
# Uses `git archive HEAD` so internal git commit history, reflogs, untracked
# files, `.env`, `*.db`, and `*.key` cannot carry over. Strips internal planning
# & proprietary design files and runs a mandatory pre-export security, brand,
# and personal-data hygiene audit before committing the exported repo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEST=""
BRANCH="main"
TAG=""
DRY_RUN=0

# Internal planning / prompt / proprietary spec files kept in the private dev
# repo that must NEVER ship in the public open-source export.
EXCLUDED_INTERNAL_PATHS=(
  "BUSINESS_PLAN_PROMPT.md"
  "PHASE1_PROMPT.md"
  "PHASE2_PROMPT.md"
  "PHASE3_PROMPT.md"
  "PHASE4_PROMPT.md"
  "PLAN_STATUS.md"
  "docs/PROPRIETARY_CARTRIDGE_PROTECTION.md"
)

usage() {
  cat <<'EOF'
Usage: scripts/export-public.sh --dest /path/to/public-export [--branch main] [--tag v0.2.0]
       scripts/export-public.sh --dry-run

Options:
  --dest DIR      Destination directory for the squashed Apache-2.0 git repo
                  (must not exist or must be empty unless --dry-run is set)
  --branch NAME   Initial branch name for the exported repo (default: main)
  --tag TAG       Optional git tag (e.g. v0.2.0) to create on the exported commit
  --dry-run       Archive HEAD into a temporary directory, strip internal docs,
                  run the security/brand/hygiene audit, print summary, and exit
  -h, --help      Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      [[ $# -ge 2 ]] || { echo "export-public: --dest requires a directory" >&2; exit 2; }
      DEST="$2"
      shift 2
      ;;
    --dest=*)
      DEST="${1#*=}"
      shift
      ;;
    --branch)
      [[ $# -ge 2 ]] || { echo "export-public: --branch requires a branch name" >&2; exit 2; }
      BRANCH="$2"
      shift 2
      ;;
    --branch=*)
      BRANCH="${1#*=}"
      shift
      ;;
    --tag)
      [[ $# -ge 2 ]] || { echo "export-public: --tag requires a tag name" >&2; exit 2; }
      TAG="$2"
      shift 2
      ;;
    --tag=*)
      TAG="${1#*=}"
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "export-public: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$DRY_RUN" -eq 0 && -z "$DEST" ]]; then
  echo "export-public: --dest is required unless --dry-run is set" >&2
  usage >&2
  exit 2
fi

if ! git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "export-public: $ROOT is not a valid git repository with HEAD" >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 && -e "$DEST" ]]; then
  if [[ ! -d "$DEST" ]]; then
    echo "export-public: destination exists and is not a directory: $DEST" >&2
    exit 1
  fi
  if [[ -n "$(ls -A "$DEST")" ]]; then
    echo "export-public: destination directory is not empty: $DEST" >&2
    exit 1
  fi
fi

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/galt-export.XXXXXX")"
cleanup() {
  if [[ -n "${STAGE_DIR:-}" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

# Export strictly tracked files at HEAD (zero git history, zero untracked files).
git -C "$ROOT" archive --format=tar HEAD | tar -xf - -C "$STAGE_DIR"

# Remove internal-only planning & proprietary spec documents.
for rel in "${EXCLUDED_INTERNAL_PATHS[@]}"; do
  rm -rf "${STAGE_DIR:?}/${rel}"
done

FILE_COUNT="$(find "$STAGE_DIR" -type f | wc -l | tr -d '[:space:]')"
SRC_SHA="$(git -C "$ROOT" rev-parse --short HEAD)"
echo "export-public: staged $FILE_COUNT tracked public files from HEAD ($SRC_SHA)"

# 1. Verify root Apache-2.0 LICENSE is present and non-proprietary.
if [[ ! -s "$STAGE_DIR/LICENSE" ]] || ! grep -q "Apache License" "$STAGE_DIR/LICENSE"; then
  echo "export-public: AUDIT FAILED — root Apache-2.0 LICENSE missing or invalid" >&2
  exit 1
fi
if grep -qiE 'all rights reserved|proprietary' "$STAGE_DIR/LICENSE"; then
  echo "export-public: AUDIT FAILED — LICENSE contains proprietary terms" >&2
  exit 1
fi

# 2. Forbidden file patterns check.
FORBIDDEN_FILES="$(find "$STAGE_DIR" -type f \( \
  -name '*.env' -o \
  -name '*.key' -o \
  -name '*.pem' -o \
  -name '*.crt' -o \
  -name '*.enc' -o \
  -name '*.db' -o \
  -name '*.sqlite' -o \
  -name '*.sqlite3' -o \
  -name '*.un~' \
\) | sort || true)"

if [[ -n "$FORBIDDEN_FILES" ]]; then
  echo "export-public: AUDIT FAILED — forbidden file(s) present in export:" >&2
  printf '%s\n' "$FORBIDDEN_FILES" >&2
  exit 1
fi

# 3a. Forbidden personal or legacy-brand content check (enforced across ALL files, including *_test.go).
# Character classes prevent this script's own regex literal from self-matching.
PERSONAL_BRAND_PATTERN='[e]milio|[e]rod507|[n]s73|172\.16\.28|[f]urybot|[a]rchworkbeast|[v]agrantWork|\b[a]nvil\b'
BRAND_MATCHES="$({
  grep -rn -iE "$PERSONAL_BRAND_PATTERN" "$STAGE_DIR" || true
  grep -rn --exclude='export-public.sh' -iE 'PHASE[0-9]+_PROMPT\.md|BUSINESS_PLAN_PROMPT\.md|Reference Only — Do Not Implement' "$STAGE_DIR" || true
})"

if [[ -n "$BRAND_MATCHES" ]]; then
  echo "export-public: AUDIT FAILED — personal or legacy-brand pattern(s) detected:" >&2
  printf '%s\n' "$BRAND_MATCHES" | head -n 60 >&2
  exit 1
fi

# 3b. Live secret / token leak check:
#   - Non-test files: reject any token-shaped string >= 24 chars.
#   - *_test.go files (which carry synthetic 24-38 char secret-scrubber test vectors):
#     reject real full-length production API keys (>= 42 chars after prefix).
SECRET_NONTEST_PATTERN='sk-(proj-|ant-|or-v1-)?[A-Za-z0-9_-]{24,}|gf_live_[A-Za-z0-9_-]{24,}|fb_live_[A-Za-z0-9_-]{24,}|ghp_[A-Za-z0-9]{30,}'
SECRET_TEST_PATTERN='sk-(proj-|ant-api03-|or-v1-)[A-Za-z0-9_-]{48,}|gf_live_[A-Za-z0-9_-]{42,}|fb_live_[A-Za-z0-9_-]{42,}'

SECRET_MATCHES="$({
  grep -rn --exclude='*_test.go' -E "$SECRET_NONTEST_PATTERN" "$STAGE_DIR" || true
  grep -rn --include='*_test.go' -E "$SECRET_TEST_PATTERN" "$STAGE_DIR" || true
})"

if [[ -n "$SECRET_MATCHES" ]]; then
  echo "export-public: AUDIT FAILED — credential/secret pattern(s) detected:" >&2
  printf '%s\n' "$SECRET_MATCHES" | head -n 60 >&2
  exit 1
fi

echo "export-public: hygiene & security audit PASSED (0 forbidden files, 0 personal/legacy/secret leaks)"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "export-public: dry-run complete ($FILE_COUNT public files verified)"
  exit 0
fi

mkdir -p "$DEST"
cp -a "${STAGE_DIR}/." "$DEST/"
chmod +x "$DEST/scripts/export-public.sh" 2>/dev/null || true

git -C "$DEST" init -q -b "$BRANCH"
git -C "$DEST" config user.name "GaltOps"
git -C "$DEST" config user.email "oss@galtops.com"
git -C "$DEST" add -A
git -C "$DEST" commit -q -m "feat: initial open-core release of Galt (Apache-2.0)"
if [[ -n "$TAG" ]]; then
  git -C "$DEST" tag -a "$TAG" -m "Galt ${TAG}"
fi

OUT_SHA="$(git -C "$DEST" rev-parse --short HEAD)"
echo "export-public: initialized clean public repository at $DEST (branch=$BRANCH, commit=$OUT_SHA${TAG:+, tag=$TAG})"
