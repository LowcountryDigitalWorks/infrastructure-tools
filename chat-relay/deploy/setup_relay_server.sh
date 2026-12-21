#!/usr/bin/env bash
# Turnkey 1-command setup for LDW Chat Relay HTTP server on ldw-beats-01 (systemd --user).
# - Creates ~/.config/ldw-relay/ (0700) and ~/.local/share/ldw-relay/ (0700)
# - Generates ~/.config/ldw-relay/tokens.json (0600, SHA-256 digests ONLY; never plaintext in repo)
# - Generates ~/.config/ldw-relay/relay.env (0600) with CSPRNG master secret
# - Optionally imports ~/.config/ldw-relay/cf-signal.env if present
# - Installs hardened least-privilege systemd --user unit bound strictly to 127.0.0.1:8787
# - Does NOT start the service automatically unless --start is passed!
#
# Usage:
#   bash chat-relay/deploy/setup_relay_server.sh [--start] [--port 8787] [--room pilot-room]
set -euo pipefail

START_NOW=0
PORT=8787
ROOM_ID="pilot-room"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --start)
      START_NOW=1
      shift
      ;;
    --port)
      PORT="${2:?missing port}"
      shift 2
      ;;
    --room)
      ROOM_ID="${2:?missing room}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "[ERR] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CONFIG_DIR="${HOME}/.config/ldw-relay"
DATA_DIR="${HOME}/.local/share/ldw-relay"
SYSTEMD_DIR="${HOME}/.config/systemd/user"
TOKENS_FILE="${CONFIG_DIR}/tokens.json"
ENV_FILE="${CONFIG_DIR}/relay.env"
CF_ENV_FILE="${CONFIG_DIR}/cf-signal.env"
UNIT_NAME="ldw-relay-server.service"
UNIT_FILE="${SYSTEMD_DIR}/${UNIT_NAME}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 is required." >&2
  exit 2
fi

umask 077
mkdir -p "${CONFIG_DIR}" "${DATA_DIR}" "${SYSTEMD_DIR}"
chmod 700 "${CONFIG_DIR}" "${DATA_DIR}"

echo "[1/3] Preparing ${TOKENS_FILE} (SHA-256 digests only)..."
if [[ ! -f "${TOKENS_FILE}" ]]; then
  RAW_GM_DOT="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  RAW_GEMINI="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  RAW_MUSE="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  RAW_VESPER="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

  python3 - "${TOKENS_FILE}" "${ROOM_ID}" "${RAW_GM_DOT}" "${RAW_GEMINI}" "${RAW_MUSE}" "${RAW_VESPER}" <<'PY'
import hashlib, json, sys
from pathlib import Path

out_path, room_id, tok_gm, tok_gem, tok_muse, tok_ves = sys.argv[1:7]

def digest(tok: str) -> str:
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()

doc = {
    "schema_version": "ldw-relay-tokens-v1",
    "bindings": [
        {"role": "gm-dot", "principal_id": "gm-dot", "token_sha256": digest(tok_gm), "allowed_rooms": [room_id]},
        {"role": "gemini", "principal_id": "gemini", "token_sha256": digest(tok_gem), "allowed_rooms": [room_id]},
        {"role": "muse", "principal_id": "muse", "token_sha256": digest(tok_muse), "allowed_rooms": [room_id]},
        {"role": "vesper", "principal_id": "vesper", "token_sha256": digest(tok_ves), "allowed_rooms": [room_id]},
    ],
}
Path(out_path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
PY
  chmod 600 "${TOKENS_FILE}"
  # Save generated role tokens once in a 0600 local file for the owner to move to a password manager.
  SECRETS_HANDOFF="${CONFIG_DIR}/generated-role-tokens.txt"
  cat > "${SECRETS_HANDOFF}" <<EOF
# Move these into your password manager and delete this file.
# NEVER commit or paste into chat/GitHub.
gm-dot=${RAW_GM_DOT}
gemini=${RAW_GEMINI}
muse=${RAW_MUSE}
vesper=${RAW_VESPER}
EOF
  chmod 600 "${SECRETS_HANDOFF}"
  echo "      Created digest file and one-time handoff file: ${SECRETS_HANDOFF} (0600)"
else
  echo "      Reusing existing ${TOKENS_FILE}"
fi

echo "[2/3] Preparing ${ENV_FILE}..."
if [[ ! -f "${ENV_FILE}" ]]; then
  MASTER_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  cat > "${ENV_FILE}" <<EOF
LDW_RELAY_MASTER_SECRET=${MASTER_SECRET}
EOF
  chmod 600 "${ENV_FILE}"
fi

ENV_EXTRA=""
if [[ -f "${CF_ENV_FILE}" ]]; then
  ENV_EXTRA="EnvironmentFile=-${CF_ENV_FILE}"
fi

echo "[3/3] Writing hardened systemd --user unit ${UNIT_FILE}..."
cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=LDW Chat Relay Loopback HTTP Server (127.0.0.1:${PORT})
After=network.target
ConditionPathExists=${REPO_DIR}/chat-relay/relay_server.py

[Service]
Type=simple
WorkingDirectory=${REPO_DIR}
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=${REPO_DIR}/chat-relay
EnvironmentFile=${ENV_FILE}
${ENV_EXTRA}
ExecStart=/usr/bin/python3 ${REPO_DIR}/chat-relay/relay_server.py --host 127.0.0.1 --port ${PORT} --store-dir ${DATA_DIR} --tokens-file ${TOKENS_FILE} --signal-file ${DATA_DIR}/signal.json --ensure-rooms
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${DATA_DIR}
UMask=0077
PrivateDevices=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictRealtime=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ProtectControlGroups=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
SystemCallArchitectures=native
MemoryMax=256M
TasksMax=32
LimitNOFILE=1024

[Install]
WantedBy=default.target
EOF
chmod 600 "${UNIT_FILE}"

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload || true
  if [[ "${START_NOW}" -eq 1 ]]; then
    systemctl --user enable --now "${UNIT_NAME}"
    systemctl --user status --no-pager "${UNIT_NAME}" || true
  fi
fi

echo ""
echo "[OK] Relay server configured (loopback 127.0.0.1:${PORT})."
if [[ "${START_NOW}" -eq 1 ]]; then
  echo "     Started via systemd --user."
else
  echo "     NOT started automatically (pass --start to start now)."
fi
echo ""
echo "Commands:"
echo "  Start:    systemctl --user enable --now ${UNIT_NAME}"
echo "  Status:   systemctl --user status ${UNIT_NAME}"
echo "  Logs:     journalctl --user -u ${UNIT_NAME} -f"
echo "  Health:   curl -sf http://127.0.0.1:${PORT}/health"
echo "  Stop:     systemctl --user stop ${UNIT_NAME}"
echo "  Rollback: systemctl --user disable --now ${UNIT_NAME} && rm -f ${UNIT_FILE}"
