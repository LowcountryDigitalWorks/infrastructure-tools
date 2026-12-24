"""End-to-end loopback HTTP test for chat-relay/relay_server.py.

Spins up a real ``HardenedRelayHTTPServer`` (``ThreadingHTTPServer``) on an
ephemeral loopback port (``port=0``) against a temporary synthetic SQLite
store, temporary ``tokens.json``, local ``signal.json``, and a local fake
loopback Cloudflare Signal Worker endpoint.

Zero external dependencies, zero live credentials, clean teardown with zero
``ResourceWarning``s.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path

from cf_signal_client import CfSignalClient
from durable_mailbox import OPT_IN as STAGE2_OPT_IN
from frontdoor_bearer import digest_bearer_token
from relay_server import (
    HardenedRelayHTTPServer,
    RelayServerApp,
    load_token_bindings,
)
from stage2_messenger import Stage2Messenger


class _FakeCfSignalServer:
    """Minimal loopback HTTP stand-in for deploy/cf-signal-worker/worker.js."""

    def __init__(self, expected_token: str) -> None:
        self.expected_token = expected_token
        self.received_pokes: list[dict[str, object]] = []
        self.received_auth: list[str | None] = []
        self._lock = threading.Lock()
        self._event = threading.Event()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/signal/"):
                    room = self.path[len("/signal/"):]
                    payload = json.dumps(
                        {"ok": True, "room_id": room, "seq": 0, "rooms": {}},
                        separators=(",", ":"),
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.send_header("ETag", '"fake-etag-0"')
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                auth = self.headers.get("Authorization")
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if auth != f"Bearer {parent.expected_token}":
                    self.send_response(401)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                with parent._lock:
                    parent.received_pokes.append(data)
                    parent.received_auth.append(auth)
                    parent._event.set()
                resp = json.dumps(
                    {"ok": True, "room_id": data.get("room_id"), "seq": data.get("seq")},
                    separators=(",", ":"),
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def wait_for_poke(self, *, count: int = 1, timeout_s: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                if len(self.received_pokes) >= count:
                    return True
            time.sleep(0.02)
        return False

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3.0)


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class TestRelayServerLoopbackE2E(unittest.TestCase):
    """Full loopback HTTP E2E flow covering health, inbox, compose, CSRF, search, pagination, and signals."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.store_dir = self.root / "store"
        self.store_dir.mkdir(mode=0o700)
        os.chmod(self.store_dir, 0o700)
        self.signal_file = self.root / "signal.json"
        self.tokens_file = self.root / "tokens.json"

        self.raw_token = "tok-e2e-" + ("x" * 24)
        self.cf_write_token = "cf-write-" + ("w" * 24)
        self.tokens_file.write_text(
            json.dumps({
                "bindings": [{
                    "role": "gm-dot",
                    "principal_id": "gm-dot",
                    "token_sha256": digest_bearer_token(self.raw_token),
                    "allowed_rooms": ["pilot-room"],
                    "allowed_actions": ["read_room", "poll_mailbox", "post_message"],
                }]
            }),
            encoding="utf-8",
        )
        os.chmod(self.tokens_file, 0o600)
        self.bindings = load_token_bindings(self.tokens_file)

        self.messenger = Stage2Messenger(
            b"m" * 32,
            self.store_dir,
            opt_in=STAGE2_OPT_IN,
            allowed_roles=("gm-dot", "muse"),
        )
        self.messenger.create_room("gm-dot", "pilot-room", "room", "Pilot Room", ["gm-dot", "muse"])
        # Seed 5 synthetic messages so pagination, search, sort, and density all exercise real data.
        for i in range(1, 6):
            sender = "muse" if i % 2 == 0 else "gm-dot"
            self.messenger.post_message(
                sender,
                {
                    "message_id": f"00000000-0000-4000-8000-{i:012x}",
                    "room_id": "pilot-room",
                    "sender": sender,
                    "body": f"Synthetic message {i} alpha-marker" if i == 3 else f"Synthetic message {i}",
                },
            )

        self.fake_cf = _FakeCfSignalServer(self.cf_write_token)
        self.cf_client = CfSignalClient(
            self.fake_cf.base_url,
            write_token=self.cf_write_token,
            timeout_s=5.0,
        )
        self.log_buf = StringIO()
        self.app = RelayServerApp(
            messenger=self.messenger,
            bindings=self.bindings,
            store_dir=self.store_dir,
            signal_file=self.signal_file,
            cf_client=self.cf_client,
            log_stream=self.log_buf,
            csrf_secret=b"c" * 32,
        )
        self.server = HardenedRelayHTTPServer(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=3.0)
        self.fake_cf.close()
        if hasattr(self.messenger, "close"):
            self.messenger.close()

    def test_full_loopback_http_e2e_flow(self) -> None:
        auth = {"Authorization": f"Bearer {self.raw_token}"}

        # 1. GET /health -> 200 READY_READ_ONLY + ETag / 304
        status, headers, raw = _http_request(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        health = json.loads(raw.decode("utf-8"))
        self.assertEqual(health.get("status"), "READY_READ_ONLY")
        etag = headers.get("etag")
        self.assertTrue(etag)
        status_304, _, raw_304 = _http_request(
            self.port, "GET", "/health", headers={"If-None-Match": etag or ""}
        )
        self.assertEqual(status_304, 304)
        self.assertEqual(raw_304, b"")

        # 2. Authenticated GET /inbox -> 200, strict CSP with form-action 'self', Jump to reply & CSRF
        status, headers, raw = _http_request(
            self.port, "GET", "/inbox?room_id=pilot-room", headers=auth
        )
        self.assertEqual(status, 200)
        html_body = raw.decode("utf-8")
        csp = headers.get("content-security-policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertIn("href='#compose'", html_body)
        self.assertIn("id='compose' class='compose-form'", html_body)
        csrf_match = re.search(
            r"action='/inbox/rooms/pilot-room/messages'[^>]*>.*?name='csrf_token' value='([^']+)'",
            html_body,
            re.DOTALL,
        )
        self.assertIsNotNone(csrf_match, "Expected room compose CSRF token in HTML")
        csrf_token = csrf_match.group(1) if csrf_match else ""

        # 3. Unauthenticated POST -> 401
        form_data = urllib.parse.urlencode({
            "csrf_token": csrf_token,
            "room_id": "pilot-room",
            "body": "Should fail unauth",
        }).encode("utf-8")
        status_401, _, _ = _http_request(
            self.port,
            "POST",
            "/inbox/rooms/pilot-room/messages",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form_data,
        )
        self.assertEqual(status_401, 401)

        # 4. Authenticated POST with bad CSRF -> 403
        bad_csrf_data = urllib.parse.urlencode({
            "csrf_token": "bad-csrf-token-value",
            "room_id": "pilot-room",
            "body": "Should fail bad CSRF",
        }).encode("utf-8")
        status_403, _, _ = _http_request(
            self.port,
            "POST",
            "/inbox/rooms/pilot-room/messages",
            headers={**auth, "Content-Type": "application/x-www-form-urlencoded"},
            body=bad_csrf_data,
        )
        self.assertEqual(status_403, 403)

        # 5. Authenticated POST with valid CSRF -> 303 PRG redirect + signal.json + fake CF poke
        ok_form = urllib.parse.urlencode({
            "csrf_token": csrf_token,
            "room_id": "pilot-room",
            "body": "E2E compose reply omega-needle",
            "density": "compact",
            "sort": "newest",
        }).encode("utf-8")
        status_303, hdrs_303, _ = _http_request(
            self.port,
            "POST",
            "/inbox/rooms/pilot-room/messages",
            headers={**auth, "Content-Type": "application/x-www-form-urlencoded"},
            body=ok_form,
        )
        self.assertEqual(status_303, 303)
        location = hdrs_303.get("location", "")
        self.assertIn("room_id=pilot-room", location)
        self.assertIn("density=compact", location)
        self.assertIn("sort=newest", location)

        # Wait for daemon poke thread to emit local signal.json and POST to fake CF endpoint
        self.assertTrue(
            self.fake_cf.wait_for_poke(count=1, timeout_s=5.0),
            "Expected fake loopback CF signal endpoint to receive a poke",
        )
        self.assertTrue(self.signal_file.exists(), "Expected local signal.json to be written")
        signal_payload = json.loads(self.signal_file.read_text(encoding="utf-8"))
        self.assertTrue(signal_payload.get("etag"))
        rooms_map = signal_payload.get("rooms", {})
        self.assertIn("pilot-room", rooms_map)
        self.assertGreaterEqual(int(rooms_map["pilot-room"].get("seq", 0)), 1)
        self.assertNotIn("body", rooms_map["pilot-room"])

        poke = self.fake_cf.received_pokes[0]
        self.assertEqual(poke.get("room_id"), "pilot-room")
        self.assertGreaterEqual(int(poke.get("seq", 0)), 1)
        self.assertNotIn("body", poke)
        self.assertEqual(self.fake_cf.received_auth[0], f"Bearer {self.cf_write_token}")

        # 6. ?q= search + result count chip
        status_q, _, raw_q = _http_request(
            self.port, "GET", "/inbox?room_id=pilot-room&q=alpha-marker", headers=auth
        )
        self.assertEqual(status_q, 200)
        body_q = raw_q.decode("utf-8")
        self.assertIn("search-chip", body_q)
        self.assertIn("Showing 1 match for &ldquo;alpha-marker&rdquo; (of 6)", body_q)
        self.assertIn("Synthetic message 3 <mark class='search-hit'>alpha-marker</mark>", body_q)

        # 7. ?page= / ?limit= pagination (includes Top anchor link)
        status_p2, _, raw_p2 = _http_request(
            self.port, "GET", "/inbox?room_id=pilot-room&limit=2&page=2", headers=auth
        )
        self.assertEqual(status_p2, 200)
        body_p2 = raw_p2.decode("utf-8")
        self.assertIn("Showing 3&ndash;4 of 6 &middot; Page 2 of 3", body_p2)
        self.assertIn("rel='prev'", body_p2)
        self.assertIn("rel='next'", body_p2)
        self.assertIn("top-link' href='#room-heading'", body_p2)

        # 8. ?density=compact
        status_d, _, raw_d = _http_request(
            self.port, "GET", "/inbox?room_id=pilot-room&density=compact", headers=auth
        )
        self.assertEqual(status_d, 200)
        self.assertIn("<body class='density-compact'>", raw_d.decode("utf-8"))

        # 9. ?sort=oldest
        status_s, _, raw_s = _http_request(
            self.port, "GET", "/inbox?room_id=pilot-room&sort=oldest", headers=auth
        )
        self.assertEqual(status_s, 200)
        body_s = raw_s.decode("utf-8")
        self.assertIn("name='sort' value='oldest'", body_s)
        self.assertIn("aria-current='true'>Oldest</a>", body_s)
        idx_first = body_s.find("Synthetic message 1")
        idx_last = body_s.find("E2E compose reply omega-needle")
        self.assertGreater(idx_first, -1)
        self.assertGreater(idx_last, -1)
        self.assertLess(idx_first, idx_last)


if __name__ == "__main__":
    unittest.main()
