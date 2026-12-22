"""Contract tests for the ready-to-deploy Cloudflare Worker signal relay.

Verifies parity between `chat-relay/deploy/cf-signal-worker/worker.js` and
`chat-relay/event_signal.py` (stdlib only, zero network, zero live deploy).
"""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

from event_signal import (
    ALLOWED_POKE_KEYS,
    EVENT_SIGNAL_CONTRACT_VERSION,
    SIGNAL_EVENT_TYPES,
    _ROOM_ID_RE,
)

CF_DIR = Path(__file__).resolve().parent / "deploy" / "cf-signal-worker"
WORKER_JS = CF_DIR / "worker.js"
WRANGLER_EXAMPLE = CF_DIR / "wrangler.toml.example"
CF_README = CF_DIR / "README.md"


class CfSignalWorkerContractTests(unittest.TestCase):
    def test_package_files_exist(self) -> None:
        self.assertTrue(WORKER_JS.is_file())
        self.assertTrue(WRANGLER_EXAMPLE.is_file())
        self.assertTrue(CF_README.is_file())

    def test_worker_js_matches_event_signal_contract(self) -> None:
        src = WORKER_JS.read_text(encoding="utf-8")
        self.assertIn(f'EVENT_SIGNAL_CONTRACT_VERSION = "{EVENT_SIGNAL_CONTRACT_VERSION}"', src)
        self.assertIn(_ROOM_ID_RE.pattern, src)
        for key in ALLOWED_POKE_KEYS:
            self.assertIn(f'"{key}"', src)
        for event_type in SIGNAL_EVENT_TYPES:
            self.assertIn(f'"{event_type}"', src)

    def test_worker_js_security_and_monotonic_guards(self) -> None:
        src = WORKER_JS.read_text(encoding="utf-8")
        self.assertIn("crypto.subtle.timingSafeEqual", src)
        self.assertIn("SHA-256", src)
        self.assertIn("POKE_PAYLOAD_FORBIDDEN", src)
        self.assertIn("SIGNAL_SEQ_REGRESSION", src)
        self.assertIn("SIGNAL_CONFLICT", src)
        self.assertIn("DUPLICATE_NOOP", src)
        self.assertIn("If-None-Match", src)
        self.assertIn("status: 304", src)
        self.assertIn("Cache-Control", src)
        self.assertIn("public, max-age=5", src)
        self.assertIn("default-src 'none'", src)
        self.assertIn("wake_authority: \"NONE\"", src)
        self.assertNotIn("Access-Control-Allow-Origin", src)
        self.assertIn("function buildSnapshot(roomId, entry, etag)", src)
        self.assertIn("const rooms = entry ? { [roomId]: entry } : {};", src)

    def test_wrangler_example_has_no_secrets(self) -> None:
        cfg = WRANGLER_EXAMPLE.read_text(encoding="utf-8")
        self.assertIn("REPLACE_WITH_KV_NAMESPACE_ID", cfg)
        self.assertIn("workers_dev = true", cfg)
        self.assertNotIn("whsec_", cfg)
        self.assertNotIn("SIGNAL_WRITE_TOKEN =", cfg)

    def test_node_syntax_check_if_available(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not available")
        proc = subprocess.run(
            [node, "--check", str(WORKER_JS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

    def test_worker_js_runtime_edge_cases(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node binary not available")
        script = r"""
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import { pathToFileURL } from "node:url";

if (typeof globalThis.crypto.subtle.timingSafeEqual !== "function") {
  globalThis.crypto.subtle.timingSafeEqual = (a, b) =>
    nodeCrypto.timingSafeEqual(new Uint8Array(a), new Uint8Array(b));
}

const workerUrl = pathToFileURL(process.argv[1]).href;
const { default: worker } = await import(workerUrl);

const kvData = new Map();
const env = {
  SIGNAL_WRITE_TOKEN: "synthetic-test-token-123",
  SIGNAL_KV: {
    async get(k) { return kvData.has(k) ? kvData.get(k) : null; },
    async put(k, v) { kvData.set(k, v); },
  },
};

const req = (path, init = {}) => new Request(`https://worker.test${path}`, init);

// Health GET ok + security headers; POST 405
let res = await worker.fetch(req("/health"), env);
assert.equal(res.status, 200);
assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
assert.equal(res.headers.get("Content-Security-Policy"), "default-src 'none'");
assert.equal((await res.json()).wake_authority, "NONE");
res = await worker.fetch(req("/health", { method: "POST" }), env);
assert.equal(res.status, 405);

// Malformed percent-encoded room ID -> 400 INVALID_ROOM_ID (no 500 crash)
res = await worker.fetch(req("/signal/%ZZ"), env);
assert.equal(res.status, 400);
assert.equal((await res.json()).error, "INVALID_ROOM_ID");

// Empty room GET -> 200 with ETag; strong & weak If-None-Match -> 304
res = await worker.fetch(req("/signal/pilot-room"), env);
assert.equal(res.status, 200);
const etag = res.headers.get("ETag");
assert.ok(etag && etag.startsWith('"') && etag.endsWith('"'));

res = await worker.fetch(req("/signal/pilot-room", { headers: { "If-None-Match": etag } }), env);
assert.equal(res.status, 304);
assert.equal(res.headers.get("X-Frame-Options"), "DENY");

res = await worker.fetch(req("/signal/pilot-room", { headers: { "If-None-Match": `W/${etag}` } }), env);
assert.equal(res.status, 304);

// Unauthorized POST -> 401
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": "Bearer wrong" },
  body: "{}",
}), env);
assert.equal(res.status, 401);

// Non-JSON content type -> 415
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "text/plain", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: "{}",
}), env);
assert.equal(res.status, 415);

// Oversized Content-Length -> 413
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "Content-Length": "4096",
    "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}`,
  },
  body: "{}",
}), env);
assert.equal(res.status, 413);

// Non-safe integer seq (1e20) -> 400 INVALID_SEQ
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({
    room_id: "pilot-room",
    seq: 1e20,
    changed_at: "2026-12-22T00:00:00Z",
    event_type: "manual_poke",
  }),
}), env);
assert.equal(res.status, 400);
assert.equal((await res.json()).error, "INVALID_SEQ");

// Control char in changed_at -> 400 INVALID_CHANGED_AT
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({
    room_id: "pilot-room",
    seq: 1,
    changed_at: "2026-12-22T00:00:00Z\n",
    event_type: "manual_poke",
  }),
}), env);
assert.equal(res.status, 400);
assert.equal((await res.json()).error, "INVALID_CHANGED_AT");

// Non-finite NaN JSON -> 400 INVALID_JSON
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: '{"room_id":"pilot-room","seq":NaN}',
}), env);
assert.equal(res.status, 400);
assert.equal((await res.json()).error, "INVALID_JSON");

// Extra key -> 400 POKE_PAYLOAD_FORBIDDEN
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({
    room_id: "pilot-room",
    seq: 1,
    changed_at: "2026-12-22T00:00:00Z",
    event_type: "manual_poke",
    body: "forbidden",
  }),
}), env);
assert.equal(res.status, 400);
assert.equal((await res.json()).error, "POKE_PAYLOAD_FORBIDDEN");

// Valid EMIT -> DUPLICATE_NOOP -> SEQ_REGRESSION -> SIGNAL_CONFLICT
const poke2 = {
  room_id: "pilot-room",
  seq: 2,
  changed_at: "2026-12-22T00:00:00Z",
  event_type: "message_persisted",
};
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify(poke2),
}), env);
assert.equal(res.status, 200);
assert.equal((await res.json()).decision, "EMIT");

res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify(poke2),
}), env);
assert.equal(res.status, 200);
assert.equal((await res.json()).decision, "DUPLICATE_NOOP");

res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({ ...poke2, seq: 1 }),
}), env);
assert.equal(res.status, 409);
assert.equal((await res.json()).error, "SIGNAL_SEQ_REGRESSION");

res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({ ...poke2, event_type: "ack_recorded" }),
}), env);
assert.equal(res.status, 409);
assert.equal((await res.json()).error, "SIGNAL_CONFLICT");

// Corrupted KV entry -> structured 500 SIGNAL_STORE_CORRUPT (no throw)
kvData.set("signal:v0:pilot-room", "{not-json");
res = await worker.fetch(req("/signal/pilot-room"), env);
assert.equal(res.status, 500);
assert.equal((await res.json()).error, "SIGNAL_STORE_CORRUPT");
res = await worker.fetch(req("/signal/pilot-room", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Authorization": `Bearer ${env.SIGNAL_WRITE_TOKEN}` },
  body: JSON.stringify({ ...poke2, seq: 3 }),
}), env);
assert.equal(res.status, 500);
assert.equal((await res.json()).error, "SIGNAL_STORE_CORRUPT");
"""
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script, str(WORKER_JS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
