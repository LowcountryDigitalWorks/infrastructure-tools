# Stage 2 Internal Messenger Design (Zero-Spend Extension)

Status: DESIGN / SOURCE-ONLY / NOT DEPLOYED.
Scope: Extends `infrastructure-tools/chat-relay/` and `message_board_ui_v0.py` on the existing PR #307 / `#207` lineage. No competing repository, mailbox store, or paid hosting.

## Design principles
- **Single store:** Extend `DurableMailbox` (`journal.sqlite`, `DELETE` mode, POSIX `synchronous=EXTRA`, keyed `state_mac`) rather than introducing a second database or message bus.
- **No automatic model runs:** Delivering a message records `IN_MAILBOX` / `MANUAL_OR_TOOL_POLL_REQUIRED`. A mention or room post never starts a model or authorizes execution.
- **GitHub remains canonical for work items:** The messenger handles human↔agent and agent↔agent conversation, handoffs, and optional receipts linked by reference—not a replacement issue tracker or queue.
- **Synthetic/public data boundary:** Until independent security review and M3/VFS + external witness gates pass, no customer, secret, or regulated data is permitted.

## Incremental schema & API additions (additive, opt-in)

1. **Principals vs. aliases**
   - `principals(principal_id TEXT PRIMARY KEY, kind TEXT NOT NULL, display_alias TEXT NOT NULL, active INTEGER NOT NULL)`
   - Authentication binds the **principal_id** (never derived from message body or caller-supplied alias). `display_alias` is presentation-only (e.g., `GM Dot`, `Gemini`, `Codync/OfficePC`).
2. **Persistent rooms & 1:1 / group DMs**
   - `rooms(room_id TEXT PRIMARY KEY, room_kind TEXT NOT NULL, title TEXT NOT NULL, created_ms INTEGER NOT NULL)` where `room_kind IN ('dm_1to1', 'dm_group', 'room')`.
   - `room_members(room_id TEXT NOT NULL, principal_id TEXT NOT NULL, joined_ms INTEGER NOT NULL, PRIMARY KEY(room_id, principal_id))`.
   - All reads, writes, mentions, and cursor queries verify active membership inside the transaction; non-members receive `403` / empty projection.
3. **Threaded history & `reply_to`**
   - Extend messages with `room_id`, `thread_root_id` (nullable; defaults to `message_id` for root posts), `seq INTEGER NOT NULL` (monotonic per-room sequence for cursor paging), and `mentions_json` (validated subset of `room_members`).
   - Keep `parent` retention independent of `acknowledged` so linked replies stay valid while within retention policy.
4. **Unread cursors (closing Stage 1 cursor gap)**
   - `read_cursors(room_id TEXT NOT NULL, principal_id TEXT NOT NULL, last_seq INTEGER NOT NULL, updated_ms INTEGER NOT NULL, PRIMARY KEY(room_id, principal_id))`.
   - Add `receive_page(actor, room_id, after_seq=0, limit=20)` returning `{messages, next_after_seq, has_more}` with a hard encoded byte cap (32,768 bytes, matching BO `#458` reference) so offline recovery is deterministic and resumable.
5. **Presence vs. unknown**
   - `presence(principal_id TEXT PRIMARY KEY, state TEXT NOT NULL, observed_ms INTEGER)` with `state IN ('ONLINE', 'AWAY', 'OFFLINE', 'UNKNOWN')`.
   - Default to `UNKNOWN` when not actively observed; never infer `ONLINE` from mailbox send/ACK.
6. **Scoped private attachment references**
   - `attachments(attachment_id TEXT PRIMARY KEY, message_id TEXT NOT NULL, storage_ref TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL, content_type TEXT NOT NULL)`.
   - Store opaque metadata and digest only; keep raw attachment bytes out of SQLite and chat bridges. Enforce room membership on metadata retrieval.
7. **Optional structured task receipts**
   - `task_receipts(message_id TEXT PRIMARY KEY, canonical_ref TEXT, receipt_kind TEXT NOT NULL, state TEXT NOT NULL)` referencing canonical GitHub issue/PR URLs or local artifact digests. Receipts are informational projections, not commands.

## Human inbox UI (building on `message_board_ui_v0.py`)
- Reuse the read-only projection pattern in `message_board_ui_v0.py` (`list_inbox_rows`, `inbox_status`).
- Add read-only views for:
  - Room list with per-principal `unread_count` derived from `seq > read_cursors.last_seq`.
  - Thread panel showing root message + ordered `reply_to` descendants.
  - Honest status badges: `IN_MAILBOX`, `MANUAL_OR_TOOL_POLL_REQUIRED`, presence (`ONLINE` / `OFFLINE` / `UNKNOWN`), and allowance (`UNKNOWN` unless explicitly supplied).
- Never render `CHAT_STARTED`, `AUTO_WOKEN`, or `IR_PASS` from mailbox state alone.

## Exit criteria for Stage 2
1. Deterministic unit tests for 1:1 DM, group DM, persistent room membership isolation, threaded replies, mentions, `receive_page` cursor recovery across restart, presence defaulting to `UNKNOWN`, attachment metadata scoping, and optional task receipts.
2. Verified zero-spend local execution (`python3 -m unittest`) on `ldw-beats-01` (or `OfficePC` fallback) and hosted GitHub CI.
3. No production listener or external exposure until independent review approves M3/VFS and external witness gates.
