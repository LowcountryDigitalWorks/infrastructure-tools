# CrewStew (formerly CrewSwitchboard / LDW Relay) — Operator Runbook & Pre-Admission Checklist

**Status:** Internal development baseline (**Releases A–AF + PRs `#398`–`#440` + TR-fix PR**, zero external deps, `$0` spend, **live `ldw-beats-01` at `8ef0276` (`GROKBOT_WEBHOOK_ENABLED=true`, `active`, `ok: true`, `29/29` modules, `READY_READ_ONLY`, verified 2026-12-26 00:20 ET) & CF Signal Worker**).  
**Owner action checklist:** See [`OWNER_STEPS.md`](OWNER_STEPS.md) for the two 1-command setup scripts.

Use this runbook when verifying `chat-relay/` locally, on `ldw-beats-01`, or before admitting a Stage 3 pilot surface.

## 1. Local & CI Preflight Verification

Run from repo root without setting real credentials or enabling any listener:

```bash
# 1. Full zero-dependency stdlib unit + soak + multiprocess + Worker/client + server suite
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q

# 2. Syntax-check turnkey deploy scripts
bash -n chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh chat-relay/deploy/setup_relay_server.sh chat-relay/deploy/enable_tailscale_serve.sh chat-relay/deploy/wire_cf_signal.sh

# 3. Read-only runtime, config, module (29/29), and SQLite quick_check diagnostics
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict

# 4. Synthetic end-to-end pilot & hardening smoke (8/8 surfaces + Stage 4/5 + Hardening)
PYTHONPATH=chat-relay python3 chat-relay/pilot_check.py --surface all --format table

# 5. Inspect effective validated LDW_RELAY_* config (secret-free table or JSON)
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py config-show --format table

# 6. Single redacted health snapshot & isolated hot-path latency benchmark
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table
PYTHONPATH=chat-relay python3 chat-relay/bench_hot_paths.py --iterations 50 --format table
```

All non-server operator CLIs support uniform `--format json|table` (with backward-compatible defaults and `--json` aliases), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, and explicit exit codes (`0` OK, `1` degraded/failed, `2` usage/config error).

## 2. Turnkey Deployment (Owner-Executed)

- **Cloudflare Signal Worker (`$0/mo`):** `bash chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh` (note: `chmod +x` if executing directly).
- **`ldw-beats-01` Relay HTTP Server (`127.0.0.1:8788`, `systemd --user`):** `bash chat-relay/deploy/setup_relay_server.sh` (pass `--start` only when ready to start).
- **Private Tailscale HTTPS (optional, never Funnel):** `bash chat-relay/deploy/enable_tailscale_serve.sh --port 8788` (idempotent; supports `--dry-run` and `--off`). Exposes loopback port only to your private tailnet via `tailscale serve --bg`.
- **Verified Cloudflare Signal `GET /signal/<room_id>` poller contract:** Unauthenticated (`200 OK` → `304 Not Modified` via `If-None-Match`/`ETag`). Pollers **must** send a non-default `User-Agent` header (e.g., `CrewStewPoller/0.1` or `cf_signal_client.py`'s `ldw-relay-cf-signal-client/v0`) because Cloudflare blocks Python's default `Python-urllib/3.11` with `403 Forbidden`. Room sequence is nested at `rooms[room_id]["seq"]` (use `cf_signal_client.extract_room_seq()` or `CfSignalClient.poll_room_once()`).
- **`relay_server.py` endpoints:** `GET /`, `GET /inbox` (zero-JS HTML inbox with `?q=` search; Bearer auth enables CSRF-protected `POST /inbox/rooms/<room_id>/messages` & `POST /inbox/messages` with PRG `303` redirect and `form-action 'self'`; `--local-readonly-inbox` stays strictly read-only with `form-action 'none'`), `GET /health` (`ETag`/`304`), `GET /status` (zero-JS HTML, strict CSP), `GET /api/rooms`, `GET /api/rooms/<room_id>/messages`, `POST /api/rooms/<room_id>/messages` (digest-only bearer auth, `8 KiB` body / `16 KiB` JSON cap, capture-before-ACK). Never binds `0.0.0.0` / `::`.

## 2b. `ldw-beats-01` Fast-Forward Pull (`51160a96`+) & Backup Timer Verification

Run on `ldw-beats-01` to pick up merged PRs (`#413`–`#416`) without modifying `.env`, secrets, or unit enablement:

```bash
cd ~/infrastructure-tools && git status -s && git pull --ff-only origin main
git rev-parse --short HEAD

# Restart only if code pulled affects the live listener, then verify loopback health
systemctl --user status ldw-relay-server.service --no-pager
curl -sf http://127.0.0.1:8788/health | head -c 300; echo

# Verify backup timer template remains disabled-by-default unless explicitly enabled
systemctl --user list-unit-files 'ldw-relay-backup*' --no-pager || true
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table --strict
```

## 3. Release Manifest & Drift Verification

```bash
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py generate --root chat-relay --out /tmp/chat-relay-manifest.json
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py verify --root chat-relay --manifest /tmp/chat-relay-manifest.json --format table
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --strict --manifest /tmp/chat-relay-manifest.json --format table
```

## 3b. Zero-Secret Token Rotation & Revocation (`relay_tokens.py`)

```bash
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py list --tokens-file ~/.config/ldw-relay/tokens.json --format table
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py rotate --tokens-file ~/.config/ldw-relay/tokens.json --role <role> --grace-seconds 3600 --out-secret-file /tmp/<role>-rotated.txt
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py revoke --tokens-file ~/.config/ldw-relay/tokens.json --role <role>
```

## 4. SQLite Compaction, Backup & Isolated Restore Drill

Only applicable if opting into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`):

```bash
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py compact --db /path/to/unified.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py backup --db /path/to/unified.sqlite --dest /path/to/backup.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py verify-restore --backup /path/to/backup.sqlite --format table
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py --opt-in LDW_UNIFIED_STORE_OPT_IN_V1 --unified-dir /path/to/unified export-audit --dest /path/to/audit.json --bundle-id audit-01 --repo-commit <sha> --include-manifest --format table
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --check-backup-dir /path/to/backups --format table
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --check-backup-dir /path/to/backups --format table
```

### Backup & Restore Verification Checklist

- **Use SQLite's Online Backup API or `VACUUM INTO` (never `cp`/`rsync` on a live DB):** File-level copies race active writers and can miss uncommitted WAL state or produce torn pages.
- **Stage to a temp file and verify before rotating:** Confirm `PRAGMA integrity_check` / `quick_check == ok` *and* at least one logical check (row count, snapshot MAC, or `verify-audit`) before promoting or pruning older copies.
- **Restore into an isolated directory:** Never overwrite the live store in place during a drill; run `verify-restore` in a clean temp path and verify both structural integrity and expected committed rows.
- **Retain multiple dated snapshots:** Keep a rolling window (e.g., `backup-rotate --keep 7`) and verify directory health/age read-only with `relay_doctor.py --check-backup-dir <dir>`.
- **Scheduled templates stay disabled by default:** `chat-relay/deploy/ldw-relay-backup.service.template` and `chat-relay/deploy/ldw-relay-backup.timer.template` use user-safe hardening only (`NoNewPrivileges=true`, `UMask=0077`, zero secrets in unit files) and are never auto-enabled.

## 5. Pre-Admission Checklist (Owner-Gated)

1. **Author-excluded review:** Record independent approving review on release PRs (**Q–AF**, `#379`–`#397` + `#398`–`#416`).
2. **Grokbot webhook variant:** Confirm `whsec_` HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` (both ready offline in `webhook_verify.py`).
3. **Cloudflare Worker deploy:** Live on `ldw-relay-signal` (Version `e278224f-0cba-4447-a318-38ab2ae0c3bc`).
4. **Muse-Vesper (`BO#458` hold):** Keep strictly `poll_only` at **5-min** floor (`300s`).
5. **Loopback default:** `relay_server.py` defaults strictly to `127.0.0.1:8788`; never auto-started by tests or CI.

## 6. Reconciliation & Rollback Rules

- **Unknown outcome (`HOLD`):** Never blind-resend on timeout, partial commit, or witness mismatch (`cf_signal_client.py` returns `HOLD_UNKNOWN_TIMEOUT` with zero retries). Reconcile exact `message_id` / `event_id` / `seq` first.
- **Redirects refused:** Both `cf_signal_client.py` and `grokbot_webhook.py` use `_NoRedirectHandler` and fail closed with `REDIRECT_REFUSED` on `301`/`302`/`303`/`307`/`308` without retrying or forwarding `Authorization: Bearer` headers.
- **Monotonic checkpoint:** `CfSignalClient.poll_room_once()` retains the highest observed `(seq, etag)` on stale-cache reads and returns structured `ERROR` on malformed/missing room payloads without lowering `last_seq`.
- **Single-path cutover & Agent Relay retirement:** Do **not** retire Agent Relay `get_event` silently. Retirement requires a verified receiver-side CrewStew webhook/API path (authorized receiver readback, `eventId`/`messageId` idempotency, replay suppression across restart, and fresh author-excluded IR). Keep only one live wake trigger path active; roll back to `poll_only` (`wake_authority="NONE"`) and prior transport on failure.
- **DLQ triage:** Inspect FIFO entries with `DeadLetterQueue.list_items()` and `quarantine_summary()`.
- **Deferred items:** Rerun & Tailscale ACL remain deferred until separately scheduled.
