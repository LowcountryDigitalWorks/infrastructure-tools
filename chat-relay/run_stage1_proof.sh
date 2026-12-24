#!/usr/bin/env bash
# Non-secret Stage 1 isolated verification script for LDW Relay (PR #307).
# Intended for ldw-beats-01 (headless Ubuntu Linux) or any isolated Python 3.11+ host.
# No credentials, no network calls, no persistent listeners, synthetic/public data only.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== LDW Relay Stage 1 Proof ==="
echo "Host: $(hostname)"
echo "UTC:  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "HEAD: $(git rev-parse HEAD 2>/dev/null || echo 'unknown')"
python3 --version

echo ""
echo "--- Running chat-relay unittest discovery ---"
python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -v

echo ""
echo "--- Checking Stage 1 explicit proof test ---"
PYTHONPATH="$REPO_ROOT/chat-relay${PYTHONPATH:+:$PYTHONPATH}" \
python3 -W error::ResourceWarning -m unittest -v \
  chat-relay/test_durable_mailbox.py \
  -k test_stage1_offline_unread_dm_capture_reply_isolation_replay

echo ""
echo "--- Verifying clean working tree (no leftover synthetic DBs) ---"
find chat-relay -maxdepth 2 \( -name '*.sqlite*' -o -name '*-journal' -o -name '*-wal' -o -name '*-shm' \) -print | tee /tmp/ldw_relay_leftovers.txt
if [[ -s /tmp/ldw_relay_leftovers.txt ]]; then
  echo "ERROR: leftover SQLite files detected" >&2
  rm -f /tmp/ldw_relay_leftovers.txt
  exit 1
fi
rm -f /tmp/ldw_relay_leftovers.txt

echo ""
echo "RESULT: STAGE1_LOCAL_UNITTEST_PASS (cursor recovery: NOT PROVEN on DurableMailbox)"
echo "STATUS: IN_MAILBOX / MANUAL_OR_TOOL_POLL_REQUIRED (no auto-wake, no IR_PASS)"
