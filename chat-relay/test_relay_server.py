"""Tests for chat-relay/relay_server.py (ephemeral loopback only, never standing)."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from io import StringIO
from pathlib import Path

from durable_mailbox import OPT_IN as STAGE2_OPT_IN
from frontdoor_bearer import BearerRoleBinding, digest_bearer_token
from relay import RelayError
from relay_server import (
    HardenedRelayHTTPServer,
    RelayServerApp,
    load_token_bindings,
    main,
    validate_bind_host,
)
from stage2_messenger import Stage2Messenger


class TestRelayServerValidation(unittest.TestCase):
    def test_validate_bind_host_refuses_wildcard_and_public(self) -> None:
        self.assertEqual(validate_bind_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_bind_host("localhost"), "localhost")
        with self.assertRaises(RelayError):
            validate_bind_host("0.0.0.0")
        with self.assertRaises(RelayError):
            validate_bind_host("0.0.0.0", allow_tailscale=True)
        with self.assertRaises(RelayError):
            validate_bind_host("::", allow_tailscale=True)
        with self.assertRaises(RelayError):
            validate_bind_host("100.96.22.78", allow_tailscale=False)
        self.assertEqual(validate_bind_host("100.96.22.78", allow_tailscale=True), "100.96.22.78")
        with self.assertRaises(RelayError):
            validate_bind_host("8.8.8.8", allow_tailscale=True)

    def test_load_token_bindings_rejects_plaintext_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tokens.json"
            p.write_text(
                json.dumps({
                    "bindings": [{
                        "role": "gm-dot",
                        "principal_id": "gm-dot",
                        "token": "plaintext-must-fail",
                        "token_sha256": digest_bearer_token("x" * 24),
                        "allowed_rooms": ["pilot-room"],
                    }]
                }),
                encoding="utf-8",
            )
            with self.assertRaises(RelayError) as ctx:
                load_token_bindings(p)
            self.assertEqual(ctx.exception.code, "PLAINTEXT_TOKEN_FORBIDDEN")

    def test_main_refuses_non_loopback_without_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc = main([
                "--host", "0.0.0.0",
                "--store-dir", td,
                "--tokens-file", str(Path(td) / "missing.json"),
            ])
            self.assertEqual(rc, 2)


class TestRelayServerHTTP(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.store_dir = Path(self._td.name) / "store"
        self.store_dir.mkdir(mode=0o700)
        os.chmod(self.store_dir, 0o700)
        self.signal_file = Path(self._td.name) / "signal.json"
        self.raw_token_a = "tok-alpha-" + ("a" * 24)
        self.raw_token_b = "tok-beta-" + ("b" * 24)
        self.bindings = (
            BearerRoleBinding(
                role="gm-dot",
                principal_id="gm-dot",
                token_sha256=digest_bearer_token(self.raw_token_a),
                allowed_rooms=frozenset({"pilot-room"}),
            ),
            BearerRoleBinding(
                role="gemini",
                principal_id="gemini",
                token_sha256=digest_bearer_token(self.raw_token_b),
                allowed_rooms=frozenset({"other-room"}),
            ),
        )
        self.messenger = Stage2Messenger(
            b"s" * 32,
            self.store_dir,
            opt_in=STAGE2_OPT_IN,
            allowed_roles=("gm-dot", "gemini"),
        )
        self.log_buf = StringIO()
        self.app = RelayServerApp(
            messenger=self.messenger,
            bindings=self.bindings,
            store_dir=self.store_dir,
            signal_file=self.signal_file,
            log_stream=self.log_buf,
        )
        self.app.ensure_allowed_rooms()
        self.server = HardenedRelayHTTPServer(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.messenger.close()
        self._td.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:
            data = exc.read()
            hdr = dict(exc.headers.items())
            exc.close()
            return exc.code, hdr, data

    def test_health_etag_304_and_status_html(self) -> None:
        code, hdrs, raw = self._req("GET", "/health")
        self.assertEqual(code, 200)
        etag = hdrs.get("ETag")
        self.assertTrue(etag)
        parsed = json.loads(raw.decode("utf-8"))
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["wake_authority"], "NONE")
        self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))

        code304, _, raw304 = self._req("GET", "/health", headers={"If-None-Match": etag})
        self.assertEqual(code304, 304)
        self.assertEqual(raw304, b"")

        scode, shdrs, sraw = self._req("GET", "/status")
        self.assertEqual(scode, 200)
        self.assertIn("text/html", shdrs.get("Content-Type", ""))
        self.assertIn("default-src 'none'", shdrs.get("Content-Security-Policy", ""))
        self.assertNotIn(b"<script", sraw.lower())

    def test_auth_allowlist_post_idempotency_conflict_and_pagination(self) -> None:
        # Missing auth -> 401
        code, _, _ = self._req("GET", "/api/rooms")
        self.assertEqual(code, 401)

        # Wrong room -> 403
        code, _, _ = self._req("GET", "/api/rooms/other-room/messages", token=self.raw_token_a)
        self.assertEqual(code, 403)

        # List rooms scoped to caller
        code, _, raw = self._req("GET", "/api/rooms", token=self.raw_token_a)
        self.assertEqual(code, 200)
        rooms = json.loads(raw.decode("utf-8"))["rooms"]
        self.assertEqual([r["room_id"] for r in rooms], ["pilot-room"])

        # Unknown field -> 400
        bad_payload = json.dumps({"message_id": "00000000-0000-4000-8000-000000000002", "body": "hi", "extra": 1}).encode("utf-8")
        code, _, _ = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=bad_payload)
        self.assertEqual(code, 400)

        # Valid POST -> 201
        msg_payload = json.dumps({"message_id": "00000000-0000-4000-8000-000000000001", "body": "hello relay"}).encode("utf-8")
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=msg_payload)
        self.assertEqual(code, 201)
        data = json.loads(raw.decode("utf-8"))
        self.assertTrue(data["capture_before_ack"])
        self.assertFalse(data["duplicate"])
        self.assertEqual(data["wake_authority"], "NONE")

        # Duplicate POST -> 200 idempotent no-op
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=msg_payload)
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["duplicate"])

        # Conflicting body with same message_id -> 409
        conflict_payload = json.dumps({"message_id": "00000000-0000-4000-8000-000000000001", "body": "different body"}).encode("utf-8")
        code, _, _ = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=conflict_payload)
        self.assertEqual(code, 409)

        # Bounded read
        code, _, raw = self._req("GET", "/api/rooms/pilot-room/messages?after_seq=0&limit=5", token=self.raw_token_a)
        self.assertEqual(code, 200)
        msgs = json.loads(raw.decode("utf-8"))["messages"]
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["body"], "hello relay")

        # Ensure neither raw tokens nor message bodies appear in JSONL logs
        logs = self.log_buf.getvalue()
        self.assertNotIn(self.raw_token_a, logs)
        self.assertNotIn("hello relay", logs)


if __name__ == "__main__":
    unittest.main()
