# LDW Chat Relay — Operator Runbook & Pre-Admission Checklist

**Status:** Internal development baseline (**Releases A–AB**, zero external deps, `$0` spend, **no standing listener**).  
**Owner action checklist:** See [`OWNER_STEPS.md`](OWNER_STEPS.md) for copy-paste steps requiring your credentials or decisions.

Use this runbook when verifying `chat-relay/` locally, on `ldw-beats-01`, or before admitting a Stage 3 pilot surface.

## 1. Local & CI Preflight Verification

Run from repo root without setting real credentials or enabling any listener:

```bash
# 1. Full zero-dependency stdlib unit + soak + multiprocess + Worker/client suite
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q

# 2. Read-only runtime, config, module (27/27), and SQLite quick_check diagnostics
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict

# 3. Synthetic end-to-end pilot & hardening smoke (9/9 surfaces + Stage 4/5 + Hardening)
PYTHONPATH=chat-relay python3 chat-relay/pilot_check.py --surface all --format table

# 4. Inspect effective validated LDW_RELAY_* config (secret-free table or JSON)
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py config-show --format table

# 5. Single redacted health snapshot & isolated hot-path latency benchmark
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table
PYTHONPATH=chat-relay python3 chat-relay/bench_hot_paths.py --iterations 25 --format table
```

All operator CLIs support uniform `--format json|table` (with backward-compatible defaults and `--json` aliases), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, and explicit exit codes (`0` OK, `1` degraded/failed, `2` usage/config error).

## 2. Release Manifest & Drift Verification

Generate a deterministic SHA-256 baseline before staging, then verify exact directory closure (catches missing, modified, unexpected, and symlinked entries):

```bash
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py generate --root chat-relay --out /tmp/chat-relay-manifest.json
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py verify --root chat-relay --manifest /tmp/chat-relay-manifest.json --format table
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --strict --manifest /tmp/chat-relay-manifest.json --format table
```

## 3. SQLite Compaction, Backup & Isolated Restore Drill

Only applicable if opting into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`):

```bash
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py compact --db /path/to/unified.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py backup --db /path/to/unified.sqlite --dest /path/to/backup.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py verify-restore --backup /path/to/backup.sqlite --format table
```

## 4. Hybrid Edge Signal Relay (Optional, NOT Deployed)

Recommended `$0` split: keep the durable SQLite store, mailbox, audit bundles, and private state on **`ldw-beats-01`**, and optionally deploy **`chat-relay/deploy/cf-signal-worker/`** strictly as a payload-free monotonic poke relay (`room_id`, `seq`, `changed_at`, `event_type`, `etag` — zero message bodies, zero secrets).

- **Local syntax check (zero network):** `node --check chat-relay/deploy/cf-signal-worker/worker.js`
- **Client CLI (once deployed, requires `LDW_SIGNAL_WORKER_URL`):**
  ```bash
  PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py health --format table
  PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py get pilot-room --format table
  ```
- **Owner copy-paste setup:** See [`OWNER_STEPS.md`](OWNER_STEPS.md) and [`deploy/cf-signal-worker/README.md`](deploy/cf-signal-worker/README.md).

## 5. Pre-Admission Checklist (Owner-Gated)

1. **Author-excluded review:** Record independent approving review on release PRs (**Q–AB**, `#379`–`#391` + Release AB).
2. **Grokbot webhook variant:** Confirm `whsec_` HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` (both ready offline in `webhook_verify.py`).
3. **Cloudflare Worker deploy (optional):** `deploy/cf-signal-worker/` is ready-to-deploy source only — NOT deployed live.
4. **Muse-Vesper (`BO#458` hold):** Keep strictly `poll_only` at **5-min** floor (`300s`).
5. **No standing listener by default:** `LDW_RELAY_STANDING_LISTENER_ENABLED=true` is hard-blocked; `deploy/ldw-relay-beats01.service.template` stays disabled.

## 6. Reconciliation & Rollback Rules

- **Unknown outcome (`HOLD`):** Never blind-resend on timeout, partial commit, or witness mismatch (`cf_signal_client.py` returns `HOLD_UNKNOWN_TIMEOUT` with zero retries). Reconcile exact `message_id` / `event_id` / `seq` first.
- **DLQ triage:** Inspect FIFO entries with `DeadLetterQueue.list_items()` and `quarantine_summary()`.
- **Deferred items:** Rerun & Tailscale ACL remain deferred until separately scheduled.
