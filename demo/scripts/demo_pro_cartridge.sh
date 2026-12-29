#!/usr/bin/env bash
# End-to-End Demo: Pro Production & Migration Cartridge (.cartridge.enc v2)
# Demonstrates:
#   1. Customer X25519 key generation + non-destructive key rotation (`galt cartridge keygen`)
#   2. Per-customer encrypted + forensically watermarked packing (`galt cartridge pack --encrypt-for`)
#   3. Keyless CISO / SRE security audit (`galt cartridge verify` — inspects plaintext Ed25519-signed verification.commands with NO decryption key)
#   4. Zero-extraction installation (`0` proprietary seed rows written to store.db) & in-RAM retrieval (`GaltOps-Commercial`, trainable=false)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
GALT_BIN="${GALT_BIN:-$REPO_ROOT/bin/galt}"

if [[ ! -x "$GALT_BIN" ]]; then
  echo "[preflight] building static zero-CGO galt binary ..."
  (cd "$REPO_ROOT" && CGO_ENABLED=0 go build -trimpath -o ./bin/galt ./cmd/galt)
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/galt-pro-cartridge-demo.XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT

CUST_CFG="$WORK_TMP/customer-config"
CISO_HOME="$WORK_TMP/ciso-keyless-home"
VENDOR_DIR="$WORK_TMP/galtops-fulfillment"
PRO_SRC="$VENDOR_DIR/pro-operator-migrations"
BUNDLE_OUT="$WORK_TMP/pro-operator-migrations.cartridge.enc"
mkdir -p "$CUST_CFG" "$CISO_HOME" "$PRO_SRC"

echo "=== 1. Initialize Customer Workspace & Generate X25519 Keypair ==="
"$GALT_BIN" init --config-dir "$CUST_CFG" --commercial --no-seed >/dev/null
KEY1_JSON="$("$GALT_BIN" cartridge keygen --config-dir "$CUST_CFG" --json)"
CUST_PUB1="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["public_key"])' <<<"$KEY1_JSON")"
CUST_KID1="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["key_id"])' <<<"$KEY1_JSON")"
echo "  Generated customer key #1: id=$CUST_KID1"
echo "  Shareable public token:    $CUST_PUB1"

# Rotate a second key into cartridge.key to prove key rotation preserves decryption of bundles encrypted to key #1!
KEY2_JSON="$("$GALT_BIN" cartridge keygen --config-dir "$CUST_CFG" --json)"
CUST_KID2="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["key_id"])' <<<"$KEY2_JSON")"
echo "  Rotated customer key #2:   id=$CUST_KID2 (prior key $CUST_KID1 preserved in 0600 keyring)"
echo

echo "=== 2. GaltOps Fulfillment Packs Per-Customer .cartridge.enc v2 Bundle ==="
SIG_KEY="$VENDOR_DIR/partner-release.signing.key"
SIG_JSON="$("$GALT_BIN" cartridge keygen --signing --key-id galtops-demo-2026 -o "$SIG_KEY" --json)"
SIG_PUB="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["public_key"])' <<<"$SIG_JSON")"

cat >"$PRO_SRC/cartridge.yaml" <<'EOF'
apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: pro-operator-migrations
  version: 1.0.0
  capability_tag: pro:operator-migrations
  description: Pro Zero-Deletion Operator Migration Pack (CloudNativePG, GitHub ARC, OpenBao)
  license: GaltOps-Commercial
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  min_galt_version: "0.2.0"
provenance:
  clean_room: false
  source_license: GaltOps-Commercial
  trainable: false
prompt:
  system_file: system.md
recipes:
  seed_file: recipes.jsonl
verification:
  sandbox: none
  commands:
    - name: tanka-eval-gate
      cmd: ["tk", "eval", "environments/default"]
      required: true
    - name: crd-server-side-dryrun
      cmd: ["kubectl", "apply", "--server-side", "--dry-run=server", "-f", "crds/"]
      required: false
EOF

cat >"$PRO_SRC/system.md" <<'EOF'
# Pro Zero-Deletion Operator Migration Playbook

- Never invoke `helm uninstall` on stateful operator releases (CloudNativePG, ARC, OpenBao).
- Annotate live Custom Resources with `helm.sh/resource-policy: keep` before detaching `sh.helm.release.v1.*` Secrets.
- Enforce `kubectl apply --server-side` for CRDs exceeding the 262,144-byte client-side annotation limit.
- Verify `status.storedVersions` retains no deprecated storage versions before removing old CRD schema versions.
EOF

cat >"$PRO_SRC/recipes.jsonl" <<'EOF'
{"title":"CloudNativePG Zero-Deletion Helm-to-Tanka Ownership Handoff","intent":"Migrate live CloudNativePG Cluster CRs from Helm to Tanka without pod restarts or PVC deletion","capability_tag":"pro:operator-migrations","lang_stack":"kubernetes","solution_pattern":"Apply helm.sh/resource-policy=keep, remove sh.helm.release.v1 secrets, converge CRDs with --server-side, then adopt workloads via tk apply.","source_license":"GaltOps-Commercial","trainable":false}
{"title":"GitHub ARC >262KiB RunnerScaleSet Server-Side Apply Upgrade","intent":"Upgrade oversized RunnerScaleSet CRDs skipped by helm upgrade without dropping active runner pods","capability_tag":"pro:operator-migrations","lang_stack":"kubernetes","solution_pattern":"Bridge v1alpha1+v1beta1 in spec.versions, converge via kubectl apply --server-side --force-conflicts, wait for Established=True, and verify live RunnerScaleSet metadata.uid is unchanged.","source_license":"GaltOps-Commercial","trainable":false}
EOF

"$GALT_BIN" cartridge pack "$PRO_SRC" \
  --encrypt-for "$CUST_PUB1" \
  --signing-key-file "$SIG_KEY" \
  --licensee "design-partner-demo" \
  --serial "galt-demo-0001" \
  --allow-prerelease-floor \
  -o "$BUNDLE_OUT"
rm -rf "$VENDOR_DIR"
echo

echo "=== 3. Keyless CISO / Security Review (NO cartridge.key Present!) ==="
HOME="$CISO_HOME" "$GALT_BIN" cartridge verify "$BUNDLE_OUT" \
  --signing-pubkey "$SIG_PUB" \
  --allow-prerelease-floor
echo

echo "=== 4. Zero-Extraction Install & In-RAM Retrieval Dry-Run ==="
export GALT_CARTRIDGE_SIGNING_PUBKEYS="$SIG_PUB"
"$GALT_BIN" cartridge install "$BUNDLE_OUT" \
  --config-dir "$CUST_CFG" \
  --no-embed \
  --allow-prerelease-floor

SQLITE_RECIPES="$(python3 -c '
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
cnt = conn.execute("SELECT COUNT(*) FROM recipes").fetchone()[0]
print(cnt)
' "$CUST_CFG/store.db")"
echo "  Verified SQLite store.db proprietary seed recipe count: $SQLITE_RECIPES (expected 0)"
echo

"$GALT_BIN" run \
  --config-dir "$CUST_CFG" \
  --cartridges-dir "$CUST_CFG/cartridges" \
  --tag pro:operator-migrations \
  --prompt "Migrate live CloudNativePG Cluster CRs from Helm to Tanka without pod restarts" \
  --no-embed \
  --allow-prerelease-floor \
  --dry-run
