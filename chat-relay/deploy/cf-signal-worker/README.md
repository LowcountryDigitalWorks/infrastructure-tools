# Cloudflare Worker — Payload-Free Monotonic Signal Relay

**Status:** Ready-to-deploy source package (**NOT deployed live** — no Cloudflare credentials or `wrangler` CLI exist in the assistant build sandbox).

## Hybrid `$0` Architecture Split

1. **`ldw-beats-01` (system of record):** Keeps the durable SQLite store, mailbox, audit export bundles, secrets, and private state on local POSIX storage. Zero cloud database lock-in, single-writer integrity, no inbound ports opened.
2. **Cloudflare Worker (edge poke relay):** Holds **only** payload-free monotonic room cursors (`room_id`, `seq`, `changed_at`, `event_type`, `etag`). Remote hooks (such as Muse-Vesper `>=5s` polling) can check `ETag` / `304 Not Modified` cheaply even if home Wi-Fi drops, without exposing message bodies, attachments, or credentials.

Contract parity matches `chat-relay/event_signal.py` (`EVENT_SIGNAL_CONTRACT_VERSION = "v0"`):
- `GET /health` — non-sensitive liveness response (`wake_authority: "NONE"`).
- `GET /signal/:room_id` — returns snapshot JSON with quoted SHA-256 `ETag` and `Cache-Control: public, max-age=5`; honors `If-None-Match` with `304 Not Modified`.
- `POST /signal/:room_id` — requires `Authorization: Bearer <SIGNAL_WRITE_TOKEN>` verified via SHA-256 + `crypto.subtle.timingSafeEqual`. Accepts only `{room_id, seq, changed_at, event_type}`; rejects any extra/body/secret fields with `400 POKE_PAYLOAD_FORBIDDEN`. Enforces monotonic `seq` (`409 SIGNAL_SEQ_REGRESSION` on lower `seq`, `409 SIGNAL_CONFLICT` on same `seq` with different `event_type`, `DUPLICATE_NOOP` on exact replay).
- Security headers: `default-src 'none'` CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, CORS disabled.

## Free-Tier Quota Math (`$0/mo`, resets `00:00 UTC`)

- **Workers Free:** 100,000 requests/day, 10 ms CPU/invocation ([Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/)).
- **KV Free:** 100,000 reads/day, 1,000 writes/day, 1 write/sec per key, 1 GB storage ([KV limits](https://developers.cloudflare.com/kv/platform/limits/)).
- **1 room polled every 5s:** `86,400 / 5 = 17,280` requests/day (~17% of the 100k/day Worker free tier). `Cache-Control: public, max-age=5` and `If-None-Match` → `304` keep KV reads low; writes happen only when `seq` advances (well under 1,000 writes/day).

## Copy-Paste Deploy Commands (Owner-Executed)

Run from `chat-relay/deploy/cf-signal-worker/`:

```bash
# 1. Copy example config (never commit real IDs or secrets)
cp wrangler.toml.example wrangler.toml

# 2. Authenticate and create the KV namespace
npx wrangler login
npx wrangler kv namespace create SIGNAL_KV
# Paste the returned namespace `id` into `wrangler.toml`

# 3. Store the write token as an encrypted Worker secret (generate >=32 random bytes locally)
npx wrangler secret put SIGNAL_WRITE_TOKEN

# 4. Deploy to *.workers.dev
npx wrangler deploy
```

## Smoke Test After Owner Deploy

```bash
WORKER_URL="https://ldw-relay-signal.<your-subdomain>.workers.dev"

curl -sS "$WORKER_URL/health"
curl -i "$WORKER_URL/signal/pilot-room"

# Conditional poll using returned ETag (expects HTTP/2 304)
curl -i -H 'If-None-Match: "<etag>"' "$WORKER_URL/signal/pilot-room"
```

## Governance Reminders

- Never store message bodies, attachments, tokens, passwords, or customer data in `SIGNAL_KV`.
- `wake_authority` is always `"NONE"`; a poke signals pollers to check the authenticated mailbox and does **not** prove delivery or start a turn.
- Keep `BO#458` admission holds active (`muse`/`vesper` 5-min `poll_only`) until separately cleared.
