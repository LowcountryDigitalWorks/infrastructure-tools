#!/usr/bin/env bash
# Turnkey 1-command deploy for LDW Chat Relay Cloudflare Worker signal relay ($0 free tier).
# - Checks node/npx availability
# - Verifies Cloudflare authentication (fails fast if unauthenticated)
# - Creates SIGNAL_KV namespace (or reuses existing ID) and writes wrangler.toml locally
# - Generates a CSPRNG SIGNAL_WRITE_TOKEN stored ONLY in ~/.config/ldw-relay/cf-signal.env (0600)
#   and never printed to stdout
# - Uploads SIGNAL_WRITE_TOKEN via `wrangler secret put`
# - Deploys worker.js and runs `cf_signal_client.py health --format table`
#
# Usage:
#   bash chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELAY_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CONFIG_DIR="${HOME}/.config/ldw-relay"
ENV_FILE="${CONFIG_DIR}/cf-signal.env"
WRANGLER_TOML="${SCRIPT_DIR}/wrangler.toml"

if ! command -v node >/dev/null 2>&1 || ! command -v npx >/dev/null 2>&1; then
  echo "[ERR] node and npx are required. Install Node.js 18+ and re-run." >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 is required." >&2
  exit 2
fi

mkdir -p "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"

echo "[1/5] Checking Cloudflare login..."
if ! npx --yes wrangler whoami >/dev/null 2>&1; then
  echo "[ERR] Not authenticated with Cloudflare Wrangler. Run 'npx wrangler login' (or set CLOUDFLARE_API_TOKEN) and re-run." >&2
  exit 1
fi

echo "[2/5] Preparing KV namespace SIGNAL_KV..."
cd "${SCRIPT_DIR}"
KV_ID=""
if [[ -f "${WRANGLER_TOML}" ]]; then
  KV_ID="$(grep -E '^[[:space:]]*id[[:space:]]*=' "${WRANGLER_TOML}" | head -n1 | sed -E 's/.*"([^"]+)".*/\1/' || true)"
fi
if [[ -z "${KV_ID}" || "${KV_ID}" == "REPLACE_WITH_KV_NAMESPACE_ID" ]]; then
  KV_JSON="$(npx --yes wrangler kv namespace create SIGNAL_KV 2>&1)"
  KV_ID="$(printf '%s\n' "${KV_JSON}" | grep -oE '[0-9a-f]{32}' | head -n1 || true)"
  if [[ -z "${KV_ID}" ]]; then
    echo "[ERR] Could not extract KV namespace ID from wrangler output:" >&2
    echo "${KV_JSON}" >&2
    exit 1
  fi
fi

python3 - "${SCRIPT_DIR}/wrangler.toml.example" "${WRANGLER_TOML}" "${KV_ID}" <<'PY'
import sys
from pathlib import Path
src, dst, kv_id = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
content = src.read_text(encoding="utf-8").replace("REPLACE_WITH_KV_NAMESPACE_ID", kv_id)
dst.write_text(content, encoding="utf-8")
PY
chmod 600 "${WRANGLER_TOML}"

echo "[3/5] Generating/reusing SIGNAL_WRITE_TOKEN in ${ENV_FILE} (never printed)..."
SIGNAL_WRITE_TOKEN=""
if [[ -f "${ENV_FILE}" ]]; then
  SIGNAL_WRITE_TOKEN="$(grep -E '^[[:space:]]*(export[[:space:]]+)?LDW_SIGNAL_WRITE_TOKEN=' "${ENV_FILE}" | head -n1 | cut -d= -f2- || true)"
  SIGNAL_WRITE_TOKEN="${SIGNAL_WRITE_TOKEN#\"}"
  SIGNAL_WRITE_TOKEN="${SIGNAL_WRITE_TOKEN%\"}"
  SIGNAL_WRITE_TOKEN="${SIGNAL_WRITE_TOKEN#\'}"
  SIGNAL_WRITE_TOKEN="${SIGNAL_WRITE_TOKEN%\'}"
fi
if [[ -z "${SIGNAL_WRITE_TOKEN}" ]]; then
  if command -v openssl >/dev/null 2>&1; then
    SIGNAL_WRITE_TOKEN="$(openssl rand -hex 32)"
  else
    SIGNAL_WRITE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  fi
fi

printf '%s' "${SIGNAL_WRITE_TOKEN}" | npx --yes wrangler secret put SIGNAL_WRITE_TOKEN >/dev/null

echo "[4/5] Deploying ldw-relay-signal worker..."
DEPLOY_OUT="$(npx --yes wrangler deploy 2>&1)"
echo "${DEPLOY_OUT}"
WORKER_URL="$(printf '%s\n' "${DEPLOY_OUT}" | grep -oE 'https://[A-Za-z0-9.-]+\.workers\.dev' | head -n1 || true)"

if [[ -z "${WORKER_URL}" ]]; then
  echo "[WARN] Could not auto-detect workers.dev URL from deploy output. Check wrangler output above." >&2
  exit 1
fi

umask 077
cat > "${ENV_FILE}" <<EOF
LDW_SIGNAL_WORKER_URL=${WORKER_URL}
LDW_SIGNAL_WRITE_TOKEN=${SIGNAL_WRITE_TOKEN}
EOF
chmod 600 "${ENV_FILE}"

echo "[5/5] Verifying live worker health..."
PYTHONPATH="${RELAY_DIR}" LDW_SIGNAL_WORKER_URL="${WORKER_URL}" \
  python3 "${RELAY_DIR}/cf_signal_client.py" health --format table

echo ""
echo "[OK] Cloudflare signal worker deployed!"
echo "     Worker URL: ${WORKER_URL}"
echo "     Env file:   ${ENV_FILE} (mode 0600; token not printed)"
