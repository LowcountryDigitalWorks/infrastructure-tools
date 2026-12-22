/**
 * LDW Chat Relay — Payload-Free Monotonic Signal Relay (Cloudflare Worker)
 *
 * Hybrid $0 architecture:
 * - Durable SQLite store, mailbox, audit bundles, and private state stay on `ldw-beats-01`.
 * - This Worker relays ONLY payload-free monotonic pokes (`room_id`, `seq`, `changed_at`,
 *   `event_type`, `etag`) so remote pollers/hooks (e.g. Muse-Vesper >=5s hook) stay reachable
 *   without opening inbound ports on `ldw-beats-01` or breaking on home Wi-Fi drops.
 *
 * Contract parity: `chat-relay/event_signal.py` (`EVENT_SIGNAL_CONTRACT_VERSION = "v0"`).
 * Status: LIVE SOURCE (deployed on ldw-relay-signal; never deploy from the assistant sandbox).
 */

const EVENT_SIGNAL_CONTRACT_VERSION = "v0";
const ROOM_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ALLOWED_POKE_KEYS = new Set(["room_id", "seq", "changed_at", "event_type"]);
const SIGNAL_EVENT_TYPES = new Set([
  "message_persisted",
  "delivery_updated",
  "ack_recorded",
  "handoff_ready",
  "manual_poke",
]);
const STATUS_NOTICE = "IN_MAILBOX_POLL_REQUIRED";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'",
  "X-Frame-Options": "DENY",
};

const MAX_BODY_BYTES = 1024;
const KV_PREFIX = "signal:v0:";

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function errorResponse(status, code, detail = "") {
  const payload = { error: code, status };
  if (detail) payload.detail = detail;
  return jsonResponse(payload, status, { "Cache-Control": "no-store" });
}

function normalizeRoomId(raw) {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().toLowerCase();
  if (!ROOM_ID_RE.test(cleaned)) return null;
  return cleaned;
}

function canonicalStringify(value) {
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new TypeError("non-finite number");
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalStringify).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalStringify(value[k])).join(",") + "}";
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function computeEtag(roomsMap) {
  const canonical = canonicalStringify({
    contract_version: EVENT_SIGNAL_CONTRACT_VERSION,
    rooms: roomsMap,
  });
  const hex = await sha256Hex(canonical);
  return `"${hex.slice(0, 32)}"`;
}

async function timingSafeBearerCheck(authHeader, expectedToken) {
  if (typeof expectedToken !== "string" || expectedToken.length === 0) {
    return false;
  }
  const prefix = "Bearer ";
  const provided =
    typeof authHeader === "string" && authHeader.startsWith(prefix)
      ? authHeader.slice(prefix.length)
      : "";
  const enc = new TextEncoder();
  // Hash both values to fixed 32-byte digests before timingSafeEqual so lengths always match.
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
    crypto.subtle.digest("SHA-256", enc.encode(expectedToken)),
  ]);
  const equal = crypto.subtle.timingSafeEqual(a, b);
  return equal && provided.length > 0;
}

function normalizeEtagForWeakCompare(tag) {
  return tag.startsWith("W/") ? tag.slice(2).trim() : tag;
}

function ifNoneMatchHit(headerValue, etag) {
  if (!headerValue) return false;
  const target = normalizeEtagForWeakCompare(etag.trim());
  const candidates = headerValue.split(",").map((v) => v.trim());
  return candidates.some((c) => c === "*" || normalizeEtagForWeakCompare(c) === target);
}

function parseStoredEntry(raw) {
  if (!raw) return { ok: true, entry: null };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, entry: null };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !Number.isSafeInteger(parsed.seq) || parsed.seq < 0) {
    return { ok: false, entry: null };
  }
  return { ok: true, entry: parsed };
}

function validatePokePayload(raw, urlRoomId) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, status: 400, code: "INVALID_POKE_PAYLOAD" };
  }
  const keys = Object.keys(raw);
  for (const key of keys) {
    if (!ALLOWED_POKE_KEYS.has(key)) {
      return { ok: false, status: 400, code: "POKE_PAYLOAD_FORBIDDEN", detail: `unexpected key: ${key}` };
    }
  }
  const roomId = normalizeRoomId(raw.room_id);
  if (!roomId || roomId !== urlRoomId) {
    return { ok: false, status: 400, code: "INVALID_ROOM_ID" };
  }
  if (!Number.isSafeInteger(raw.seq) || raw.seq < 0) {
    return { ok: false, status: 400, code: "INVALID_SEQ" };
  }
  if (
    typeof raw.changed_at !== "string" ||
    raw.changed_at.trim().length === 0 ||
    raw.changed_at.length > 64 ||
    /[\u0000-\u001f\u007f]/.test(raw.changed_at)
  ) {
    return { ok: false, status: 400, code: "INVALID_CHANGED_AT" };
  }
  if (typeof raw.event_type !== "string" || !SIGNAL_EVENT_TYPES.has(raw.event_type)) {
    return { ok: false, status: 400, code: "INVALID_EVENT_TYPE" };
  }
  return {
    ok: true,
    poke: {
      room_id: roomId,
      seq: raw.seq,
      changed_at: raw.changed_at.trim(),
      event_type: raw.event_type,
    },
  };
}

function buildSnapshot(roomId, entry, etag) {
  const rooms = entry ? { [roomId]: entry } : {};
  return {
    contract_version: EVENT_SIGNAL_CONTRACT_VERSION,
    etag,
    generated_at: new Date().toISOString(),
    wake_authority: "NONE",
    delivery_status: STATUS_NOTICE,
    rooms,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method.toUpperCase();

    if (pathname === "/health") {
      if (method !== "GET" && method !== "HEAD") {
        return errorResponse(405, "METHOD_NOT_ALLOWED");
      }
      return jsonResponse(
        {
          status: "ok",
          service: "ldw-relay-signal-worker",
          contract_version: EVENT_SIGNAL_CONTRACT_VERSION,
          wake_authority: "NONE",
          payload_mode: "monotonic_poke_only",
        },
        200,
        { "Cache-Control": "public, max-age=15" },
      );
    }

    const match = pathname.match(/^\/signal\/([^/]+)$/);
    if (!match) {
      return errorResponse(404, "NOT_FOUND");
    }

    let decodedRoom;
    try {
      decodedRoom = decodeURIComponent(match[1]);
    } catch {
      return errorResponse(400, "INVALID_ROOM_ID");
    }
    const roomId = normalizeRoomId(decodedRoom);
    if (!roomId) {
      return errorResponse(400, "INVALID_ROOM_ID");
    }

    const kvKey = `${KV_PREFIX}${roomId}`;

    if (method === "GET" || method === "HEAD") {
      const existingRaw = await env.SIGNAL_KV.get(kvKey);
      const stored = parseStoredEntry(existingRaw);
      if (!stored.ok) {
        return errorResponse(500, "SIGNAL_STORE_CORRUPT");
      }
      const entry = stored.entry;
      const roomsMap = entry ? { [roomId]: entry } : {};
      const etag = await computeEtag(roomsMap);
      const cacheHeaders = {
        ETag: etag,
        "Cache-Control": "public, max-age=5",
      };

      if (ifNoneMatchHit(request.headers.get("If-None-Match"), etag)) {
        return new Response(null, {
          status: 304,
          headers: { ...SECURITY_HEADERS, ...cacheHeaders },
        });
      }

      if (method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...SECURITY_HEADERS,
            ...cacheHeaders,
          },
        });
      }

      return jsonResponse(buildSnapshot(roomId, entry, etag), 200, cacheHeaders);
    }

    if (method === "POST") {
      const authorized = await timingSafeBearerCheck(
        request.headers.get("Authorization"),
        env.SIGNAL_WRITE_TOKEN,
      );
      if (!authorized) {
        return errorResponse(401, "UNAUTHORIZED");
      }

      const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
      if (!contentType.includes("application/json")) {
        return errorResponse(415, "UNSUPPORTED_MEDIA_TYPE");
      }

      const contentLengthHeader = request.headers.get("Content-Length");
      if (contentLengthHeader !== null && /^[0-9]+$/.test(contentLengthHeader.trim())) {
        if (Number(contentLengthHeader.trim()) > MAX_BODY_BYTES) {
          return errorResponse(413, "REQUEST_TOO_LARGE");
        }
      }

      const text = await request.text();
      if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) {
        return errorResponse(413, "REQUEST_TOO_LARGE");
      }

      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        return errorResponse(400, "INVALID_JSON");
      }

      const validation = validatePokePayload(parsed, roomId);
      if (!validation.ok) {
        return errorResponse(validation.status, validation.code, validation.detail);
      }
      const next = validation.poke;

      const existingRaw = await env.SIGNAL_KV.get(kvKey);
      const stored = parseStoredEntry(existingRaw);
      if (!stored.ok) {
        return errorResponse(500, "SIGNAL_STORE_CORRUPT");
      }
      const existing = stored.entry;

      if (existing) {
        if (next.seq < existing.seq) {
          return errorResponse(409, "SIGNAL_SEQ_REGRESSION");
        }
        if (next.seq === existing.seq) {
          if (next.event_type !== existing.event_type) {
            return errorResponse(409, "SIGNAL_CONFLICT");
          }
          const etag = await computeEtag({ [roomId]: existing });
          return jsonResponse(
            {
              decision: "DUPLICATE_NOOP",
              ...buildSnapshot(roomId, existing, etag),
            },
            200,
            { ETag: etag, "Cache-Control": "no-store" },
          );
        }
      }

      await env.SIGNAL_KV.put(kvKey, JSON.stringify(next));
      const etag = await computeEtag({ [roomId]: next });
      return jsonResponse(
        {
          decision: "EMIT",
          ...buildSnapshot(roomId, next, etag),
        },
        200,
        { ETag: etag, "Cache-Control": "no-store" },
      );
    }

    return errorResponse(405, "METHOD_NOT_ALLOWED");
  },
};
