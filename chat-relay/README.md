# LDW Chat Relay — standalone local transport proof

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
- Direct-message admission also requires the compact UTF-8 JSON singleton page to fit within 32 KiB (`MESSAGE_EXCEEDS_PAGE_BUDGET` otherwise). HTTP request bodies must fit within 16 KiB (`REQUEST_TOO_LARGE`); escaping and envelope overhead count, so 8 KiB of raw text is not a guarantee of admission. Refusals do not insert a new message. A pre-existing oversized head refuses bounded retrieval rather than skipping it; do not ACK unread content. Group-specific routes are outside this direct-message paging contract.
- Maximum 8 concurrently admitted HTTP client workers, 2-second socket idle timeout and 4-second absolute socket connection deadline (including incomplete unauthenticated headers/bodies). The local server refuses excess connections instead of spawning unbounded threads.
- UUID replay is idempotent even after acknowledgement until expiry; changed content with the same UUID fails 409.
- In-memory only by default: no disk queues, external traffic, bearer/body logging, general shell, credentials or customer data. The default `Mailbox` is unchanged.
- Only synthetic/public non-sensitive messages are within this proof scope.

## Optional restart journal (not the default)

`durable_mailbox.py` is a separate opt-in adapter. It is not used by `relay.py`, the loopback listener, Site, or MCP. A trusted caller must pass `opt_in="local-sqlite-synthetic-public"` and a private directory. The journal can replay synthetic public messages across a process restart, including acknowledgement and reply-to, until the persisted wall-clock TTL. It does not store the master secret or role tokens, does not open a socket, and does not mean `CHAT_STARTED` or `IR_PASS`. See `DURABLE_MAILBOX.md`. Deployment remains unauthorized.

## Run the synthetic tests

From the repository root:

    python3 -m unittest discover -s chat-relay -p 'test_*.py' -v

The test suite covers two-role delivery and provenance-checked replies, role spoofing/unknown-role refusal, changed-UUID conflict, retry after acknowledgement, expiry, size and schema rejection, global and per-sender mailbox capacity, ACK tombstone quota, unrelated sender admission, loopback-only binding, invalid bearer, partial-header connection admission and non-sensitive health.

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
