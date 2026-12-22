#!/usr/bin/env bash
# Idempotently wire Cloudflare Signal Worker env vars into ldw-relay-server.service
# on ldw-beats-01, restart the user service, verify health + cf_signal_enabled log,
# send one payload-free monotonic poke (current_seq + 1), and verify via CLI.
#
# Never prints or commits secret token values.
#
# Usage:
#   bash chat-relay/deploy/wire_cf_signal.sh [--dry-run] [--url https://ldw-relay-signal.locodw.workers.dev] [--room pilot-room]
set -euo pipefail

DRY_RUN=0
WORKER_URL="https://ldw-relay-signal.locodw.workers.dev"
ROOM_ID="pilot-room"
HEALTH_URL="http://127.0.0.1:8788/health"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --url)
      WORKER_URL="${2:?missing --url value}"
      shift 2
      ;;
    --room)
      ROOM_ID="${2:?missing --room value}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *)
      echo "[ERR] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

WORKER_URL="${WORKER_URL%/}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CF_ENV_FILE="${HOME}/.config/ldw-relay/cf-signal.env"
UNIT_NAME="ldw-relay-server.service"
UNIT_FILE="${HOME}/.config/systemd/user/${UNIT_NAME}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 is required." >&2
  exit 2
fi

if [[ ! -f "${CF_ENV_FILE}" ]]; then
  echo "[ERR] Missing ${CF_ENV_FILE}. Create it (chmod 600) with LDW_SIGNAL_WRITE_TOKEN=... before running." >&2
  exit 2
fi

# Validate env key names ONLY — never print or log secret values.
HAS_NEW_KEY=0
HAS_LEGACY_KEY=0
if grep -Eq '^[[:space:]]*(export[[:space:]]+)?LDW_SIGNAL_WRITE_TOKEN=[^[:space:]"'\''].*|^[[:space:]]*(export[[:space:]]+)?LDW_SIGNAL_WRITE_TOKEN="[^"]+"|^[[:space:]]*(export[[:space:]]+)?LDW_SIGNAL_WRITE_TOKEN='\''[^'\'']+'\''' "${CF_ENV_FILE}"; then
  HAS_NEW_KEY=1
fi
if grep -Eq '^[[:space:]]*(export[[:space:]]+)?SIGNAL_WRITE_TOKEN=' "${CF_ENV_FILE}"; then
  HAS_LEGACY_KEY=1
fi

if [[ "${HAS_NEW_KEY}" -ne 1 ]]; then
  if [[ "${HAS_LEGACY_KEY}" -eq 1 ]]; then
    echo "[ERR] Found legacy SIGNAL_WRITE_TOKEN in ${CF_ENV_FILE}, but CfSignalClient expects LDW_SIGNAL_WRITE_TOKEN." >&2
    echo "      Rename the key (keep the same value, do not commit) in ${CF_ENV_FILE} and re-run." >&2
  else
    echo "[ERR] LDW_SIGNAL_WRITE_TOKEN is missing or empty in ${CF_ENV_FILE}." >&2
  fi
  exit 2
fi
echo "[1/5] Verified LDW_SIGNAL_WRITE_TOKEN key present in ${CF_ENV_FILE} (value not printed)."

if [[ ! -f "${UNIT_FILE}" ]]; then
  echo "[ERR] Missing systemd user unit ${UNIT_FILE}." >&2
  exit 2
fi

umask 077
UNIT_STATUS="$(python3 - "${UNIT_FILE}" "${CF_ENV_FILE}" "${WORKER_URL}" "${DRY_RUN}" <<'PY'
from pathlib import Path
import os
import sys

unit_path = Path(sys.argv[1])
cf_env_path = sys.argv[2]
worker_url = sys.argv[3]
dry_run = sys.argv[4] == "1"

env_file_line = f"EnvironmentFile=-{cf_env_path}"
env_url_line = f"Environment=LDW_SIGNAL_WORKER_URL={worker_url}"

original = unit_path.read_text(encoding="utf-8")
lines = original.splitlines()

out: list[str] = []
in_service = False
inserted = False
for line in lines:
    stripped = line.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        if in_service and not inserted:
            out.append(env_file_line)
            out.append(env_url_line)
            inserted = True
        in_service = (stripped == "[Service]")
        out.append(line)
        continue
    if in_service:
        if stripped == env_file_line or stripped.startswith(f"EnvironmentFile={cf_env_path}"):
            continue
        if stripped.startswith("Environment=LDW_SIGNAL_WORKER_URL="):
            continue
        if stripped.startswith("ExecStart=") and not inserted:
            out.append(env_file_line)
            out.append(env_url_line)
            inserted = True
    out.append(line)

if in_service and not inserted:
    out.append(env_file_line)
    out.append(env_url_line)
    inserted = True

updated = "\n".join(out) + ("\n" if original.endswith("\n") else "")
if updated == original:
    print("UNCHANGED")
elif dry_run:
    print("WOULD_UPDATE")
else:
    unit_path.write_text(updated, encoding="utf-8")
    os.chmod(unit_path, 0o600)
    print("UPDATED")
PY
)"

echo "[2/5] Unit ${UNIT_FILE}: ${UNIT_STATUS} (ExecStart untouched)."

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DRY-RUN] Would run: systemctl --user daemon-reload && systemctl --user restart ${UNIT_NAME}"
  echo "[DRY-RUN] Would verify ${HEALTH_URL} returns READY_READ_ONLY"
  echo "[DRY-RUN] Would check journalctl --user -u ${UNIT_NAME} for \"cf_signal_enabled\":true"
  echo "[DRY-RUN] Would send monotonic poke (current_seq + 1) to ${ROOM_ID} at ${WORKER_URL}"
  echo "[DRY-RUN] Would run: cf_signal_client.py --format table --url ${WORKER_URL} get ${ROOM_ID}"
  exit 0
fi

echo "[3/5] Reloading and restarting ${UNIT_NAME}..."
systemctl --user daemon-reload
systemctl --user restart "${UNIT_NAME}"

HEALTH_OK=0
for _ in $(seq 1 10); do
  if HEALTH_BODY="$(curl -sf "${HEALTH_URL}" 2>/dev/null)" && printf '%s' "${HEALTH_BODY}" | grep -q 'READY_READ_ONLY'; then
    HEALTH_OK=1
    break
  fi
  sleep 0.5
done
if [[ "${HEALTH_OK}" -ne 1 ]]; then
  echo "[ERR] ${HEALTH_URL} did not report READY_READ_ONLY after restart." >&2
  exit 1
fi
echo "      Health OK: READY_READ_ONLY (${HEALTH_URL})."

LOG_OK=0
for _ in $(seq 1 6); do
  if journalctl --user -u "${UNIT_NAME}" -n 50 --no-pager | grep -Eq '"cf_signal_enabled"[[:space:]]*:[[:space:]]*true'; then
    LOG_OK=1
    break
  fi
  sleep 0.5
done
if [[ "${LOG_OK}" -ne 1 ]]; then
  echo "[ERR] Did not find \"cf_signal_enabled\":true in recent ${UNIT_NAME} logs." >&2
  exit 1
fi
echo "      Journal OK: found \"cf_signal_enabled\":true."

echo "[4/5] Sending one payload-free monotonic poke (current_seq + 1) to ${ROOM_ID}..."
PYTHONPATH="${REPO_DIR}/chat-relay" python3 - "${CF_ENV_FILE}" "${WORKER_URL}" "${ROOM_ID}" <<'PY'
from datetime import datetime, timezone
from pathlib import Path
import json
import sys

from cf_signal_client import CfSignalClient

cf_env_path = Path(sys.argv[1])
worker_url = sys.argv[2]
room_id = sys.argv[3]

token = ""
for raw_line in cf_env_path.read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("export "):
        line = line[len("export "):].strip()
    if "=" not in line:
        continue
    key, val = line.split("=", 1)
    if key.strip() == "LDW_SIGNAL_WRITE_TOKEN":
        token = val.strip().strip('"').strip("'")
        break

if not token:
    print("[ERR] LDW_SIGNAL_WRITE_TOKEN could not be read from env file.", file=sys.stderr)
    raise SystemExit(2)

client = CfSignalClient(worker_url, write_token=token)
current = client.get_signal(room_id)
current_seq = 0
if current.ok and isinstance(current.data, dict):
    signal_obj = current.data.get("signal") if isinstance(current.data.get("signal"), dict) else current.data
    raw_seq = signal_obj.get("seq", 0)
    if isinstance(raw_seq, int) and raw_seq >= 0:
        current_seq = raw_seq

next_seq = current_seq + 1
changed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
res = client.post_poke(room_id, seq=next_seq, changed_at=changed_at, event_type="message_persisted")
print(json.dumps({
    "room_id": room_id,
    "previous_seq": current_seq,
    "seq": next_seq,
    "ok": res.ok,
    "status_code": res.status_code,
    "decision": res.decision,
    "etag": res.etag,
    "error_code": res.error_code,
}, sort_keys=True))
if not res.ok:
    raise SystemExit(1)
PY

echo "[5/5] Verifying with cf_signal_client.py..."
PYTHONPATH="${REPO_DIR}/chat-relay" python3 "${REPO_DIR}/chat-relay/cf_signal_client.py" \
  --format table \
  --url "${WORKER_URL}" \
  get "${ROOM_ID}"

echo "[OK] CF Signal Worker wired and verified for ${UNIT_NAME}."
