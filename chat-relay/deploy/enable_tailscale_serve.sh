#!/usr/bin/env bash
# Idempotent helper to expose the loopback LDW Chat Relay server over private
# Tailscale HTTPS ONLY (`tailscale serve`).
#
# Security invariants:
# - Private tailnet HTTPS only via `tailscale serve --bg <port>`.
# - NEVER runs `tailscale funnel` (no public internet exposure).
# - Never prints or touches secrets/tokens.
#
# Usage:
#   bash chat-relay/deploy/enable_tailscale_serve.sh [--port 8788] [--dry-run] [--off]
set -euo pipefail

PORT=8788
DRY_RUN=0
TURN_OFF=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port)
      PORT="${2:?missing port}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --off)
      TURN_OFF=1
      shift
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

if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "[ERR] --port must be an integer between 1 and 65535 (got '${PORT}')." >&2
  exit 2
fi

if [[ "${TURN_OFF}" -eq 1 ]]; then
  CMD=(tailscale serve --https=443 off)
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] Would disable Tailscale Serve HTTPS proxy:"
    echo "          ${CMD[*]}"
    echo "[DRY-RUN] Note: loopback relay server on 127.0.0.1:${PORT} is untouched."
    exit 0
  fi
  if ! command -v tailscale >/dev/null 2>&1; then
    echo "[ERR] tailscale CLI not found in PATH." >&2
    exit 2
  fi
  if ! tailscale status >/dev/null 2>&1; then
    echo "[ERR] tailscale is not connected or not logged in. Run 'tailscale up' first." >&2
    exit 1
  fi
  echo "[INFO] Disabling Tailscale Serve HTTPS proxy (--https=443 off)..."
  "${CMD[@]}"
  echo "[OK] Tailscale Serve disabled. Local loopback relay (127.0.0.1:${PORT}) remains untouched."
  exit 0
fi

CMD=(tailscale serve --bg "${PORT}")
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DRY-RUN] Would verify tailscale status and run:"
  echo "          ${CMD[*]}"
  echo "[DRY-RUN] Scope: private tailnet HTTPS only (never public Funnel)."
  if command -v tailscale >/dev/null 2>&1; then
    echo "[DRY-RUN] Current tailscale status check: available"
  else
    echo "[DRY-RUN] Note: tailscale CLI not found in PATH on this host."
  fi
  exit 0
fi

if ! command -v tailscale >/dev/null 2>&1; then
  echo "[ERR] tailscale CLI not found in PATH. Install Tailscale first: https://tailscale.com/download" >&2
  exit 2
fi

if ! tailscale status >/dev/null 2>&1; then
  echo "[ERR] tailscale is not connected or not logged in. Run 'tailscale up' first." >&2
  exit 1
fi

SERVE_STATUS="$(tailscale serve status 2>/dev/null || true)"
if printf '%s\n' "${SERVE_STATUS}" | grep -Eq "127\.0\.0\.1:${PORT}\b|localhost:${PORT}\b"; then
  echo "[OK] Tailscale Serve is already configured for local port ${PORT} (private tailnet HTTPS)."
  printf '%s\n' "${SERVE_STATUS}"
  exit 0
fi

echo "[INFO] Enabling private tailnet HTTPS via: ${CMD[*]}"
"${CMD[@]}"
echo ""
echo "[OK] Tailscale Serve enabled for local port ${PORT} (private tailnet HTTPS only; no Funnel)."
echo "     To inspect: tailscale serve status"
echo "     To disable: bash chat-relay/deploy/enable_tailscale_serve.sh --off"
