# LDW Chat Relay — Operator Runbook & Pre-Admission Checklist

**Status:** Internal development baseline (**Releases A–Y**, zero external deps, `$0` spend, **no standing listener**).

Use this runbook when verifying `chat-relay/` locally, on `ldw-beats-01`, or before admitting a Stage 3 pilot surface.

## 1. Local & CI Preflight Verification

Run from repo root without setting real credentials or enabling any listener:

```bash
# 1. Full zero-dependency stdlib unit + soak + multiprocess + Worker contract suite
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q

# 2. Read-only runtime, config, module (26/26), and SQLite quick_check diagnostics
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict

# 3. Synthetic end-to-end pilot & hardening smoke (9/9 surfaces + Stage 4/5 + Hardening)
PYTHONPATH=chat-relay python3 chat-relay/pilot_check.py --surface all --format table

# 4. Inspect effective validated LDW_RELAY_* config (secret-free table or JSON)
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py config-show --format table

# 5. Single redacted health snapshot & isolated hot-path latency benchmark
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table
PYTHONPATH=chat-relay python3 chat-relay/bench_hot_paths.py --iterations 25 --json
```

All operator CLIs support uniform `--format json|table` (with backward-compatible defaults and `--json` aliases), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, and explicit exit codes (`0` OK, `1` degraded/failed, `2` usage/config error).

## 2. Release Manifest & Drift Verification

Generate a deterministic SHA-256 baseline before staging, then verify exact directory closure (catches missing, modified, unexpected, and symlinked entries):

```bash
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py generate --root chat-relay --out /tmp/chat-relay-manifest.json
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py verify --root chat-relay --manifest /tmp/chat-relay-manifest.json --format table
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --strict --manifest /tmp/chat-relay-manifest.json --format table
```

Use `--allow-extra` only when inspecting a working directory that intentionally holds scratch outputs outside `__pycache__` / `*.pyc` / `*.lock`.

## 3. SQLite Compaction, Backup & Isolated Restore Drill

Only applicable if opting into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`):

```bash
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py compact --db /path/to/unified.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py backup --db /path/to/unified.sqlite --dest /path/to/backup.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py verify-restore --backup /path/to/backup.sqlite --format table
```

`verify-restore` restores into an isolated `0700` temp directory, runs read-only `PRAGMA integrity_check;`, checks HMAC seals & sidecars, and confirms the original backup SHA-256 is unchanged.

## 4. Hybrid Edge Signal Relay (Optional, NOT Deployed)

Recommended `$0` split: keep the durable SQLite store, mailbox, audit bundles, and private state on **`ldw-beats-01`**, and optionally deploy **`chat-relay/deploy/cf-signal-worker/`** strictly as a payload-free monotonic poke relay (`room_id`, `seq`, `changed_at`, `event_type`, `etag` — zero message bodies, zero secrets) so remote hooks (e.g., Muse-Vesper `>=5s` hook) remain reachable without opening inbound ports on `ldw-beats-01`.

Syntax check locally (zero network, no deploy):

```bash
node --check chat-relay/deploy/cf-signal-worker/worker.js
```

See `chat-relay/deploy/cf-signal-worker/README.md` for copy-paste `wrangler` deploy commands and free-tier quota math (1 room @ 5s = ~17,280 req/day, ~17% of the 100k/day Worker free tier).

## 5. Pre-Admission Checklist (Owner-Gated)

Before lifting any `poll_only` / `wake_authority="NONE"` guardrail or admitting a live surface:

1. **Author-excluded review:** Record independent approving review on the release PRs (`#379`–`#387`) — CI host proofs on `ldw-beats-01` do not replace approving review.
2. **Grokbot webhook variant (Eddie decision):** Confirm whether Grokbot sends:
   - **Standard Webhooks v1** (`whsec_` base64 HMAC-SHA256 + `webhook-id` / `webhook-timestamp` / `webhook-signature`, `+/- 300s` skew), OR
   - **Cursor-hosted Bearer** (`Authorization: Bearer` verified via SHA-256 constant-time digest compare + `body_sha256` + `dedupe_check`).
   - Both verifiers are ready offline in `webhook_verify.py` (no port bound, no real secret stored).
3. **Cloudflare Worker deploy (owner-executed, optional):** `deploy/cf-signal-worker/` is ready-to-deploy source only — NOT deployed live. Never store message bodies, credentials, or dispatch authority in `SIGNAL_KV`.
4. **Muse-Vesper (`BO#458` hold):** Keep strictly `poll_only` at **5-min** floor (`300s`). Separate `BO#458` admission hold governs any change.
5. **No standing listener by default:** `LDW_RELAY_STANDING_LISTENER_ENABLED=true` is hard-blocked by `relay_config.py`, and `deploy/ldw-relay-beats01.service.template` stays disabled unless separately approved.

## 6. Reconciliation & Rollback Rules

- **Unknown outcome (`HOLD`):** Never blind-resend on timeout, partial commit, or witness mismatch. Reconcile exact `message_id` / `event_id` / `correlation_id` first.
- **DLQ triage:** Inspect FIFO entries with `DeadLetterQueue.list_items()` and `quarantine_summary()`. `prune_resolved()` refuses to drop `RETRY_WAIT`, `DEAD_LETTERED`, or `REPLAY_APPROVED` entries.
- **Deferred items:** Rerun & Tailscale ACL remain deferred until separately scheduled.
