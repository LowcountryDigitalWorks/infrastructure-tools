# CHAT-RELAY-001 Gate B — Site HTTPS typed tool contract (source-only)

Status: **SYNTHETIC / SOURCE-ONLY**. Not installed in ChatGPT, not deployed, not Operations Bridge (#623).

## Scope

- Fixed Site tool surface: `send_message`, `receive_messages`, `ack_message` only.
- Owner-private **HTTPS** gateway boundary is the **future target** (`target_intent_scheme=https`).
- Tests use `SyntheticLoopbackGatewayTransport` with **`actual_wire_scheme=http_loopback_only`** (plaintext loopback). This is **not** TLS proof.
- Same HMAC role bearer and `/v1/*` envelope semantics as loopback `relay.py`.
- Successful delivery states remain `IN_MAILBOX`, `MAILBOX_READ`, `ACKNOWLEDGED`.
- Adapter adds `delivery_notice: IN_MAILBOX / NOT_AUTO_WOKEN` on send/receive; never `CHAT_STARTED` or `IR_PASS`.

## Direct message wire contract

- `send_message` accepts `message_id`, `recipient`, `body`, and optional `reply_to`; the adapter supplies the construction-bound sender. Body text must be nonempty, valid UTF-8, and no more than 8,192 UTF-8 bytes (the JSON Schema `maxLength` is not a byte limit).
- Request admission uses compact UTF-8 JSON with a 16,384-byte cap, including the envelope and escapes. `REQUEST_TOO_LARGE` is refused before transport when the encoded send exceeds that cap. Direct mailbox admission also requires the encoded singleton bounded response to fit 32,768 bytes (`MESSAGE_EXCEEDS_PAGE_BUDGET`). These are distinct limits; the raw body maximum does not guarantee wire admission.
- `receive_messages` takes optional integer `limit` (1–20, default 20) and Boolean `bounded` (default false). `bounded: true` requests `/v1/receive?page=1&limit=N`; `bounded: false` or omission preserves the legacy call/result shape. The synthetic transport caps encoded responses at 32,768 bytes in either mode; a legacy count-only read may refuse `RESPONSE_TOO_LARGE`.
- Bounded responses include a Boolean `has_more` in addition to `state`, `messages`, and adapter-added `delivery_notice`. The server returns a byte-fitting ordered prefix of the current recipient's unacknowledged messages. `has_more: true` means additional messages were pending at that poll, not a cursor or guaranteed next snapshot. An empty page cannot report true. A pre-existing unpageable head refuses retrieval without skipping it. Do not ACK an unread message.
- Read-only polls do not mutate acknowledgement state. After processing a full message, explicitly invoke `ack_message` with its UUID as the same recipient; poll again for remaining messages. No receipt proves a ChatGPT turn started or completed.
- Validate exact role/UUID identity, requested count, unique message IDs, UTF-8 body bounds, finite numeric timestamps, and bounded metadata. Known upstream relay error codes are preserved through a fixed allowlist; malformed or unknown codes map to `RELAY_REFUSED`. Direct sends preserve `SENDER_QUOTA_EXCEEDED` when the sender quota is exhausted; `GroupLocalRelay` counts both direct and group messages against that allowance; group-only error codes and group-specific tool/routes are not part of this Site surface.
- The 32 KiB response cap is enforced by the synthetic HTTP transport; arbitrary injected transport implementations are not TLS or byte-boundary evidence. Real HTTPS admission and distinct ordinary ChatGPT Chat role tests remain required.

## Out of scope

- No public listener, Cloudflare deployment, ChatGPT plugin install, auto-wake, or #623 Site V1 tool widening.
- No model-supplied bearer, sender, or role override fields.
- No persistence, queue export, or credential logging.

## Tests

```bash
python -m unittest discover -s chat-relay -p 'test_*.py' -v
```

Historical Gate B negatives live in `test_site_https_adapter.py`; additional direct validation, pagination and encoded-admission coverage is in `test_site_validation.py`, `test_relay_validation.py`, `test_relay_page.py`, and `test_encoded_admission.py`. Run the complete repository suite before acceptance.
