# Cloudflare Worker `$0` Free-Tier Poke/Signal Blueprint (Reference Only)

> **Status: STATIC REFERENCE BLUEPRINT — NOT DEPLOYED.**
> Zero secrets stored, zero Cloudflare account changes made, `$0` incremental spend.
> Do **not** deploy until explicitly approved under separate owner authorization.

## 1. Purpose & Design Invariant

A payload-free signal/poke endpoint tells polling clients *whether* a room sequence advanced without carrying message bodies, credentials, or wake authority:

```json
{
  "schema": "ldw-signal-poke-v1",
  "room_id": "room-ops",
  "seq": 42,
  "changed_at": "2026-12-20T22:00:00Z",
  "event_type": "NEW_MESSAGE",
  "wake_authority": "NONE"
}
```

- Matches `chat-relay/event_signal.py` monotonic `seq` contract.
- Supports RFC 9110 `ETag` / `If-None-Match` conditional `GET` returning **`304 Not Modified`** (zero body regenerated when `seq` is unchanged).
- Contains **no** message text, bearer tokens, raw webhook IDs, or dispatch authority.
- **Muse-Vesper caveat:** Muse requires hooks `>= 5s`, and the `BO#458` admission hold keeps `muse`/`vesper` strictly `poll_only` at a **5-minute (`300s`) floor** regardless of any future poke layer.

## 2. Cloudflare Free Plan Limits (Verified Dec 2026)

| Resource | Free Tier Cap | Notes |
| --- | --- | --- |
| **Workers Requests** | `100,000 / day` (reset `00:00 UTC`) | `10 ms` CPU time per invocation; no charge for duration |
| **Workers KV** | `100,000` reads/day, `1,000` writes/day, `1,000` deletes/day, `1,000` list/day, `1 GB` stored | `1,000` writes/day is tight for frequent multi-room pokes |
| **Durable Objects (SQLite-backed only)** | `100,000` req/day (shared with Workers), `13,000 GB-s/day`, `5M` SQL rows read/day, `100,000` rows written/day, `5 GB` stored | Preferred over KV if atomic monotonic `seq` updates exceed `1,000/day` |

**Sources:**
- [Cloudflare Workers Limits](https://developers.cloudflare.com/workers/platform/limits/)
- [Cloudflare Workers Pricing](https://developers.cloudflare.com/workers/platform/pricing/)
- [Cloudflare Durable Objects Pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
- [Cloudflare Workers Cache API](https://developers.cloudflare.com/workers/runtime-apis/cache/)

## 3. Minimal Reference Handler (Not Deployed)

```javascript
// Static template only — requires owner approval, secret binding (SHA-256 bearer
// digest), and rate limiting before any real deployment.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const roomId = url.searchParams.get("room_id");
    if (!roomId || !/^[a-z0-9_-]{1,64}$/.test(roomId)) {
      return new Response(JSON.stringify({ error: "INVALID_ROOM_ID" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }

    if (request.method === "GET" && url.pathname === "/signal") {
      // Example read-only ETag check against Durable Object or KV metadata.
      const state = await env.SIGNALS.get(`room:${roomId}`, { type: "json" });
      const bodyObj = state ?? {
        schema: "ldw-signal-poke-v1",
        room_id: roomId,
        seq: 0,
        changed_at: null,
        event_type: "NONE",
        wake_authority: "NONE",
      };
      const etag = `"ldw-${roomId}-${bodyObj.seq}"`;
      if (request.headers.get("If-None-Match") === etag) {
        return new Response(null, { status: 304, headers: { ETag: etag } });
      }
      return new Response(JSON.stringify(bodyObj), {
        status: 200,
        headers: {
          "content-type": "application/json",
          ETag: etag,
          "Cache-Control": "no-cache",
        },
      });
    }

    return new Response(JSON.stringify({ error: "METHOD_NOT_ALLOWED" }), {
      status: 405,
      headers: { "content-type": "application/json" },
    });
  },
};
```

## 4. Security Checklist Before Any Future Deployment

1. Confirm `$0` daily request budget headroom and choose **SQLite-backed Durable Objects** over KV if writes may exceed `1,000/day`.
2. Authenticate `POST /signal` updates with constant-time SHA-256 bearer digest comparison or Standard Webhooks `whsec_` HMAC-SHA256 (`webhook_verify.py` contract).
3. Enforce strict `room_id` allowlist, `1 KiB` body cap, and monotonic `seq` increment (reject regressions).
4. Never store or return message bodies, participant tokens, or raw webhook IDs.
5. Keep `wake_authority: "NONE"` and respect `BO#458` 5-min `poll_only` floor for `muse`/`vesper`.
