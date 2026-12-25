#!/bin/sh
set -eu

PILOT_HOST="${DESKPILOT_PILOT_HOST:-0.0.0.0}"
PILOT_PORT="${DESKPILOT_PILOT_PORT:-8080}"
HUB_CONFIG_DIR="${DESKPILOT_HUB_CONFIG_DIR:-/data/hub}"
HUB_ISSUER="${DESKPILOT_HUB_ISSUER:-https://deskpilot.example.test}"

if [ "${DESKPILOT_START_HUB:-0}" = "1" ]; then
  mkdir -p "$HUB_CONFIG_DIR"
  chmod 700 "$HUB_CONFIG_DIR"
  if [ ! -f "$HUB_CONFIG_DIR/owner.json" ]; then
    deskpilot-hub init-owner \
      --config-dir "$HUB_CONFIG_DIR" \
      --issuer "$HUB_ISSUER" \
      --passphrase-out "$HUB_CONFIG_DIR/owner.passphrase" >/dev/null
  fi
  deskpilot-hub serve --config-dir "$HUB_CONFIG_DIR" --host 127.0.0.1 --port 8787 &
fi

exec deskpilot serve-pilot --host "$PILOT_HOST" --port "$PILOT_PORT"
