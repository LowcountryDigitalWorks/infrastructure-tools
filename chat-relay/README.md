# CrewStew (formerly CrewSwitchboard / LDW Relay) — standalone local transport proof (`chat-relay/`)

Status: SOURCE-ONLY / SYNTHETIC PROOF. Not deployed, not connected to ChatGPT.

This delivers a bidirectional, role-authenticated, owner-controlled local message transport without ChatGPT Work, GitHub runtime, an OpenAI API key, or Desktop Commander. It does not claim a native API for posting directly into an existing ChatGPT chat.

## V0 contract

- Python 3.11+ standard library only; loopback-only listener.
- Fixed startup-time allowlist of 2–16 named roles, each with per-role HMAC token derived from protected 32+ byte master secret. HTTP callers cannot create roles or change the list.
- POST /v1/send: exact message_id UUID, sender, recipient, body, optional reply_to UUID. Status IN_MAILBOX means transport acceptance only.
- GET /v1/receive?limit=20: only the authenticated recipient's unacknowledged messages (legacy count-only response).
- GET /v1/receive?page=1&limit=20: optional byte-bounded direct-message page, with `has_more`. Limit is 1–20 (default 20); pages retain order by expiry then message UUID, fit within 32 KiB of compact UTF-8 JSON and may contain fewer than the requested count. This is a fresh poll, not a cursor or snapshot. Reading never acknowledges a message; process the full message, explicitly ACK it, then poll again.
- POST /v1/ack: only the authenticated recipient can acknowledge its message.
- GET /health: non-sensitive local status.
- 15-minute TTL using a process-monotonic expiration clock (wall-clock only for display metadata), high-water expiration guard against backward timer movement, max 128 retained messages globally and 16 per sender (including acknowledged tombstones until expiry), max 8 KiB UTF-8 body. Direct and group-enabled mailboxes enforce the same sender limit; group-enabled mailboxes count both modes together. No persistence or cross-restart replay guarantee. Valid replies must reference an existing message addressed to the current sender by the proposed reply recipient.
- Direct-message admission also requires the compact UTF-8 JSON singleton page to fit within 32 KiB (`MESSAGE_EXEDS_PAGE_BUDGET` otherwise). HTTP request bodies must fit within 16 KiB (`REQUEST_TOO_LARGE`); escaping and envelope overhead count, so 8 KiB of raw text is not a guarantee of admission. Refusals do not insert a new message. A pre-existing oversized head refuses bounded retrieval rather than skipping it; do not ACK unread content. Group-specific routes are outside this direct-message paging contract.
- Maximum 8 concurrently admitted HTTP client workers, 2-second socket idle timeout and 4-second absolute socket connection deadline (including incomplete unauthenticated headers/bodies). The local server refuses excess connections instead of spawning unbounded threads.
- UUID replay is idempotent even after acknowledgement until expiry; changed content with the same UUID fails 409.
- In-memory only by default: no disk queues, external traffic, bearer/body logging, general shell, credentials or customer data. The default `Mailbox` is unchanged.
- Only synthetic/public non-sensitive messages are within this proof scope.

## Optional restart journal (not the default)

`durable_mailbox.py` is a separate opt-in adapter. It is not used by `relay.py`, the loopback listener, Site, or MCP. A trusted caller must pass `opt_in="local-sqlite-synthetic-public"` and a private directory. The journal can replay synthetic public messages across a process restart, including acknowledgement and reply-to, until the persisted wall-clock TTL. It does not store the master secret or role tokens, does not open a socket, and does not mean `CHAT_STARTED` or `IR_PASS`. See `DURABLE_MAILBOX.md`. Deployment remains unauthorized.

## Run the synthetic tests

From the repository root:

    env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q

The test suite covers two-role delivery and provenance-checked replies, role spoofing/unknown-role refusal, changed-UUID conflict, retry after acknowledgement, expiry, size and schema rejection, global and per-sender mailbox capacity, ACK tombstone quota, unrelated sender admission, loopback-only binding, invalid bearer, partial-header connection admission, non-sensitive health, and Cloudflare Worker signal contract parity.

## Run the local proof service

Provision a random master secret of at least 32 bytes from a protected owner-local secret store into the process environment as LDW_CHAT_RELAY_SECRET. Also set LDW_CHAT_RELAY_ROLES from trusted local configuration, for example a JSON list of synthetic role names `["gm17","ir02"]`. The role list cannot be supplied through HTTP or by untrusted chat content. Never commit or paste the actual secret, put it in a command-line argument, or expose it in logs. Start:

    python3 chat-relay/relay.py

Default binding is 127.0.0.1:8767. No standing service/autostart is created. Role tokens are provisioned locally by the trusted owner integration using Mailbox.token_for_role(); there is deliberately no HTTP endpoint that reveals them.

## Required integration gates before claiming owner outcome

Gate A: synthetic local transport (this PR); transport ACK != ChatGPT turn START.

Gate B: build reviewed plugin/connector tools in two *normal ChatGPT Chat* conversations: send_message, receive_messages, ack_message. They must authenticate to an owner-private HTTPS gateway carrying the same typed message contract. Existing infrastructure-tools #43 owner-private Operations Bridge is the preferred transport; never expose this loopback HTTP listener publicly. Chat recipient identities and the gateway must be independently reviewed.

**In-repo synthetic Gate B (SOURCE-ONLY):** `site_https_adapter.py` + `SITE_GATE_B.md` implement the fixed Site tool schema and HTTPS gateway shim tests. This is transport/auth contract proof only — not plugin installation or auto-wake.

**message_board_ui_v0 (SOURCE-ONLY):** `message_board_ui_v0.py` + `MESSAGE_BOARD_UI_V0.md` project truthful per-role inbox rows (`IN_MAILBOX` / `MANUAL_OR_TOOL_POLL_REQUIRED`) over Gate B receive validation only — not a second queue or deployed plugin panel.

Gate C: verify whether supported Chat-mode mechanisms can wake a named receiving conversation automatically. Current published APIs do not document arbitrary ChatGPT-thread message injection or wake. Do not claim unattended Chat-to-Chat PASS from a mailbox receipt. If a native mechanism is unavailable, state the limitation. No ChatGPT UI scraping, session-cookie extraction, usage-cap circumvention or unreviewed browser-side automation.

Gate D: non-GitHub IR candidates may carry a separately verifiable immutable artifact fingerprint and review provenance. GitHub may remain a governed source-control system, but it is not the runtime message bus. An independent review needs genuinely separate model judgment, exact candidate, known start, terminal finding, and no author self-review.

Related authority: infrastructure-tools #207, #43, #52; business-operations #470, #720. Source merge would not authorize deployment, plugin installation, remote message exposure, new privileged authority or spending. Target incremental cash: $0.

## Module & Operator CLI Map (`#398`–`#404` + Pass 5)

All modules are Python 3.11+ standard-library only (`$0` incremental spend, zero external dependencies, synthetic/public data only, zero secrets committed, no standing listener started).

- **Core Transport & Rooms:** `relay.py`, `relay_common.py`, `group_relay.py`, `durable_mailbox.py`, `stage2_messenger.py`
- **Unified Store & Integrity:** `unified_store.py` (opt-in `LDW_UNIFIED_STORE_OPT_IN_V1`, `journal_mode=DELETE`, `synchronous=EXTRA`, composite `(updated_at, record_id)` indexes, `compact_and_verify()`, `backup_to()`, `verify_backup_restore_drill()`, `explain_query_plans()`), `snapshot_witness.py`, `posix_open_safe.py` (`O_NOFOLLOW`, `fsync_directory`, `atomic_write_bytes`, `advisory_file_lock`)
- **Stage 3/4/5 Coordination:** `stage3_adapters.py`, `stage4_triggers.py` (bounded TTL/LRU persisted digest-only dedupe), `stage5_continuity.py`, `dead_letter.py` (CSPRNG jitter backoff, quarantine summary/prune), `event_signal.py` (payload-free monotonic poke + lock-serialized atomic snapshot)
- **Adapters & Verifiers (Offline / Source-Only):** `mcp_local.py`, `site_https_adapter.py`, `frontdoor_bearer.py`, `webhook_verify.py` (Standard Webhooks v1 `whsec_` HMAC-SHA256 + Cursor-hosted `Authorization: Bearer` SHA-256 constant-time verifier), `webhook_dedupe.py` (persistent digest-only `ldw-webhook-dedupe-v1` replay store), `webhook_pipeline.py`, `message_board_ui_v0.py`, `web_inbox_v0.py` (WCAG 2.2 AA zero-JS UI, zinc/slate + indigo accent, room switcher bar, XSS/entity-safe `<mark>` search highlighting, `<details>` diagnostics, unread/empty labels, 320/390px reflow, clean print CSS hiding compose/nav/filters, `/status` version + backup/manifest summary, RFC 9110 `ETag`/`304`), `audit_export.py`, `relay_observability.py`, `relay_config.py`, `bench_hot_paths.py`, `health_report.py`
- **Runnable HTTP Server & Turnkey Setup (live on `ldw-beats-01`):** `relay_server.py` (`ThreadingHTTPServer`, default port `8788`, `RELAY_MASTER_SECRET`, strict loopback default, digest-only bearer auth + grace-window `previous_tokens`, `GET /`/`/inbox` zero-JS HTML inbox with `?q=` search, `Stage2Messenger` capture-before-ACK, `/health` ETag `304`, `/status` zero-JS HTML, async `EventSignaler.emit(...)` + optional `cf_signal_client.py poke`), `relay_tokens.py` (`0600` digest-only `issue`/`rotate`/`revoke`/`list` CLI with `advisory_file_lock` + `atomic_write_bytes`) + `test_relay_server.py` + `deploy/setup_relay_server.sh` (`systemd --user`, `0600` digest-only `tokens.json`) + `deploy/wire_cf_signal.sh` + `deploy/cf-signal-worker/setup_cf_worker.sh` (`wrangler` 1-command deploy).
- **Hybrid Edge Signal Package & Client (Live on CF Workers `$0` Free Tier):** `deploy/cf-signal-worker/` (`worker.js`, `package.json`, `wrangler.toml.example`, `README.md`) + `cf_signal_client.py` (stdlib HTTPS/loopback client, non-default `User-Agent`, `If-None-Match` `304`, `poll_room_once()`, zero-retry `HOLD_UNKNOWN_TIMEOUT`) + `test_cf_signal_worker_contract.py` + `test_cf_signal_client.py` · **Owner checklist:** [`OWNER_STEPS.md`](OWNER_STEPS.md) — keeps durable SQLite/state on `ldw-beats-01` while relaying payload-free monotonic pokes at the Cloudflare edge under `$0` free-tier limits. Verified live: `GET /signal/<room_id>` is unauthenticated (`200 OK` → `304 Not Modified` with `ETag`), requires a non-default `User-Agent` (Cloudflare blocks `Python-urllib/*` with `403 Forbidden`), and nests `seq` under `rooms[room_id]["seq"]`.

### Operator CLIs

All CLIs support uniform `--format json|table` (with backward-compatible defaults and `--json` aliases), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, and exit codes `0`/`1`/`2`.

```bash
# Diagnostics (29/29 core modules, config check, POSIX safety, SQLite quick_check, Stage 3 guardrails)
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --check-backup-dir ~/.local/share/ldw-relay/backups --format table

# Synthetic end-to-end pilot & hardening smoke (zero network)
PYTHONPATH=chat-relay python3 chat-relay/pilot_check.py --surface all --format table

# Single redacted health snapshot & hot-path benchmark
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table
PYTHONPATH=chat-relay python3 chat-relay/bench_hot_paths.py --iterations 25 --format table

# Release manifest generation & verification (PEP 706 safe tar)
PYTHONPATH=chat-relay python3 chat-relay/release_manifest.py verify --root chat-relay --manifest /tmp/chat-relay-manifest.json --format table

# Optional Cloudflare Worker signal client (requires LDW_SIGNAL_WORKER_URL)
PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py health --format table
PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py poke --room pilot-room --seq 1 --format table

# Zero-secret token digest management & rotation CLI (issue, rotate, revoke, list)
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py list --tokens-file ~/.config/ldw-relay/tokens.json --format table

# Opt-in unified store CLI (status, verify-parity, verify-integrity, compact, backup, verify-restore)
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py --help
```

### Live Deployment & Active Governance Holds

- **Verified live host deployment (`ldw-beats-01`, 2026-12-26 00:20 ET):** `8ef0276` (`#440`), `GROKBOT_WEBHOOK_ENABLED=true`, service `active`, `ok: true`, `29/29` modules, `8` bindings, `READY_READ_ONLY` (local loopback `127.0.0.1:8788`).
- **Transport & checkpoint hardening (TR HOLD `LDW-CREWSTEW-8EF0276F-TR-DEC26-ONE` fix PR):** `cf_signal_client.py` enforces monotonic high-water `(last_seq, last_etag)` retention (stale-cache reads never lower `seq`/`etag` or re-emit `ADVANCE`) and strict `parse_room_seq()` validation; both `cf_signal_client.py` and `grokbot_webhook.py` disable HTTP redirects (`_NoRedirectHandler`, failing closed with `REDIRECT_REFUSED` on `301`/`302`/`303`/`307`/`308` so `Authorization: Bearer` headers are never forwarded).
- **Acceptance & retirement path:** Retirement of Agent Relay `get_event` depends on the verified receiver-side CrewStew webhook/API path (with fresh author-excluded IR and receiver proof) rather than being assumed silently. Synthetic offline correlation & replay suppression is covered by `test_wake_correlation_e2e.py` (no real network, zero secrets).
- `BO#458` admission hold remains active (`muse`/`vesper` verified at 5-min `poll_only`, `wake_authority="NONE"`).
- `deploy/cf-signal-worker/` is live on Cloudflare Workers free tier (`$0/mo`), wired via `deploy/wire_cf_signal.sh`.
- Rerun and Tailscale ACL tightening remain deferred.
