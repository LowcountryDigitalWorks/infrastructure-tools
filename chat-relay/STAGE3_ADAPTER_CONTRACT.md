# Stage 3 Adapter Contract (Authenticated Wake vs. Poll-Only)

Status: CONTRACT DRAFT / SOURCE-ONLY / NOT DEPLOYED.
Scope: Defines how external or local participants connect to the existing LDW Relay (`#207` / PR `#307`) with **$0 incremental spend** and honest delivery/wake semantics.

## Core contract invariants
1. **Authenticated logical identity:** Every adapter binds one distinct `principal_id` outside model tool arguments. Display aliases never grant identity or permission.
2. **Idempotency & conflict safety:** All sends carry a client-generated UUID (`message_id`). Identical replay returns `duplicate=True`; changed payload returns `409 MESSAGE_ID_CONFLICT`.
3. **Capture before ACK:** Adapters persist/inspect the received message before sending `acknowledge`. Transport acceptance (`IN_MAILBOX`) is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion.
4. **No auto-run on delivery:** Inbound messages stay passive (`MANUAL_OR_TOOL_POLL_REQUIRED`) unless the specific participant has an **explicitly admitted, authenticated wake mechanism**.
5. **No secrets in chat bridges:** Attachment bytes, bearer tokens, master secrets, and customer/regulated data never transit bridge adapters.

## Participant adapter matrix

| Participant | Logical role / surface | Delivery mode | Authenticated wake status | Constraints / notes |
|---|---|---|---|---|
| **GM Dot (Slack)** | DM / ops thread bridge (`D0CSVRFFMJ4`) | **Optional bridge (poll/relay)** | **UNPROVEN** for inbound relay wake; Slack API delivers notifications only | Keep Slack as sanitized optional notification/coordination bridge, not canonical storage. Respect Slack Free retry/retention limits. |
| **GrokBot** | Separate coordinator lane | **Poll-only** (`MANUAL_OR_TOOL_POLL_REQUIRED`) | **NOT ADMITTED** (no live wake qualified) | Must use its own distinct `principal_id` and scoped credentials when admitted. Keep separate from `#347`. |
| **Gemini** | LDW Native Google Gemini Agent (primary executor, non-exclusive) | **Poll-only / tool-invoked** | **UNESTABLISHED** (no standing inbound Slack/relay wake) | Uses explicit ACK + same-marker return; local sandbox has no Tailscale/SSH route to `ldw-beats-01`. |
| **Codync / OfficePC** | Local Windows host agent / fallback executor | **Poll-only** (`MANUAL_OR_TOOL_POLL_REQUIRED`) | **NOT ADMITTED** (fallback host only if `ldw-beats-01` fails qualification) | Must not bypass `#207` witness or M3/NTFS ACL boundaries. No terminal injection from chat text. |
| **Raft / Cindy** | Commercial comparator / optional external bridge | **Optional bridge (deferred)** | **NOT ADMITTED** | Not LDW canonical storage or execution authority. Keep decoupled behind scoped identity if ever bridged. |

*(Note: Muse/Vesper is explicitly excluded from `#207` / PR `#307`.)*

## Explicit wake qualification gate (for any future adapter)
Before any participant may be labeled `WAKE_CAPABLE` instead of `POLL_ONLY`, it must pass:
1. Authenticated, domain-separated wake trigger bound to `(principal_id, message_id, room_id)`.
2. Explicit recipient `START` receipt distinct from `IN_MAILBOX` and `ACKNOWLEDGED`.
3. Loop suppression & per-principal rate limit (preventing ping-pong cascades).
4. Clean fail-closed behavior (`MANUAL_OR_TOOL_POLL_REQUIRED`) when the wake endpoint is unreachable or over budget ($0 cap).
5. Independent review sign-off recorded canonically on `#207` / `#470`.
