"""Tests for chat-relay/relay_server.py (ephemeral loopback only, never standing)."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from io import StringIO
from pathlib import Path

from durable_mailbox import OPT_IN as STAGE2_OPT_IN
from frontdoor_bearer import BearerRoleBinding, digest_bearer_token
from relay import RelayError
from cf_signal_client import CfSignalClient
from relay_server import (
    DEFAULT_PORT,
    HardenedRelayHTTPServer,
    RelayServerApp,
    build_arg_parser,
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

    def test_default_port_and_secret_env(self) -> None:
        self.assertEqual(DEFAULT_PORT, 8788)
        args = build_arg_parser().parse_args([
            "--store-dir", "/tmp/synthetic-store",
            "--tokens-file", "/tmp/synthetic-tokens.json",
        ])
        self.assertEqual(args.port, 8788)
        self.assertEqual(args.secret_env, "RELAY_MASTER_SECRET")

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

    def test_html_inbox_routes_and_search_filter(self) -> None:
        # Unauthenticated landing -> 200 HTML, zero JS, strict CSP
        code, hdrs, raw = self._req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("text/html", hdrs.get("Content-Type", ""))
        self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))
        self.assertNotIn(b"<script", raw.lower())

        # Unauthenticated room_id -> 401 HTML
        code, _, raw = self._req("GET", "/?room_id=pilot-room")
        self.assertEqual(code, 401)
        self.assertIn(b"UNAUTHORIZED", raw)

        # Post a message, then fetch authenticated HTML inbox on / and /inbox
        msg_payload = json.dumps({
            "message_id": "00000000-0000-4000-8000-000000000010",
            "body": "Alpha status check",
        }).encode("utf-8")
        code, _, _ = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=msg_payload)
        self.assertEqual(code, 201)

        for route in ("/?room_id=pilot-room", "/inbox?room_id=pilot-room&q=alpha"):
            code, hdrs, raw = self._req("GET", route, token=self.raw_token_a)
            self.assertEqual(code, 200)
            self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))
            body = raw.decode("utf-8")
            self.assertIn("pilot-room", body)
            self.assertIn("id-chip", body)
            self.assertIn("Alpha status check", body)
            self.assertNotIn("<script", body.lower())

        # Forbidden room -> 403 HTML
        code, _, raw = self._req("GET", "/?room_id=other-room", token=self.raw_token_a)
        self.assertEqual(code, 403)
        self.assertIn(b"ROOM_NOT_ALLOWED", raw)

        # Missing room (bad token) -> 401 HTML
        code, _, raw = self._req("GET", "/inbox", token="bad-" + "x" * 24)
        self.assertEqual(code, 401)
        self.assertIn(b"INVALID_BEARER_TOKEN", raw)

    def test_fault_injection_payloads_and_auth_states(self) -> None:
        # Malformed JSON -> 400
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=b"{bad")
        self.assertEqual(code, 400)
        self.assertEqual(json.loads(raw)["error"], "INVALID_JSON")

        # Non-object JSON -> 400
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=b"[1,2,3]")
        self.assertEqual(code, 400)
        self.assertEqual(json.loads(raw)["error"], "INVALID_JSON_OBJECT")

        # Oversized body (> 8 KiB) -> 413
        big_body = json.dumps({
            "message_id": "00000000-0000-4000-8000-000000000020",
            "body": "x" * 9000,
        }).encode("utf-8")
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=big_body)
        self.assertEqual(code, 413)
        self.assertEqual(json.loads(raw)["error"], "BODY_TOO_LARGE")

        # Oversized JSON (> 16 KiB) -> 413
        huge = b"{" + (b" " * 17000) + b"}"
        code, _, raw = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=huge)
        self.assertEqual(code, 413)
        self.assertEqual(json.loads(raw)["error"], "JSON_TOO_LARGE")

        # Bad bearer token -> 401
        code, _, raw = self._req("GET", "/api/rooms", token="wrong-" + "z" * 24)
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw)["error"], "INVALID_BEARER_TOKEN")

    def test_revoked_and_expired_tokens_and_tailscale_readonly_refusal(self) -> None:
        revoked_tok = "tok-revoked-" + ("r" * 20)
        expired_tok = "tok-expired-" + ("e" * 20)
        app = RelayServerApp(
            messenger=self.messenger,
            bindings=(
                BearerRoleBinding(
                    role="gm-dot",
                    principal_id="gm-dot",
                    token_sha256=digest_bearer_token(revoked_tok),
                    allowed_rooms=frozenset({"pilot-room"}),
                    active=False,
                ),
                BearerRoleBinding(
                    role="gemini",
                    principal_id="gemini",
                    token_sha256=digest_bearer_token(expired_tok),
                    allowed_rooms=frozenset({"pilot-room"}),
                    expires_at=100.0,
                ),
            ),
            store_dir=self.store_dir,
            log_stream=StringIO(),
            clock=lambda: 200.0,
        )
        with self.assertRaises(RelayError) as ctx_rev:
            app.authenticate_header(f"Bearer {revoked_tok}")
        self.assertEqual(ctx_rev.exception.code, "TOKEN_REVOKED")
        self.assertEqual(ctx_rev.exception.status, 403)

        with self.assertRaises(RelayError) as ctx_exp:
            app.authenticate_header(f"Bearer {expired_tok}")
        self.assertEqual(ctx_exp.exception.code, "TOKEN_EXPIRED")
        self.assertEqual(ctx_exp.exception.status, 401)

        # CLI refuses --local-readonly-inbox on Tailscale bind
        rc = main([
            "--host", "100.96.22.78",
            "--bind-tailscale",
            "--local-readonly-inbox",
            "--store-dir", str(self.store_dir),
            "--tokens-file", str(self.store_dir / "missing.json"),
        ])
        self.assertEqual(rc, 2)

    def test_concurrent_post_idempotency_and_cf_poke_failure_isolation(self) -> None:
        class _FailingCfClient:
            def __init__(self) -> None:
                self.called = threading.Event()

            def post_poke(
                self,
                room_id: str,
                *,
                seq: int,
                changed_at: str,
                event_type: str,
            ) -> None:
                self.called.set()
                raise RuntimeError("simulated CF outage")

        failing_cf = _FailingCfClient()
        self.app.cf_client = failing_cf

        payload = json.dumps({
            "message_id": "00000000-0000-4000-8000-000000000099",
            "body": "concurrent idempotency check",
        }).encode("utf-8")
        barrier = threading.Barrier(6)
        statuses: list[int] = []
        lock = threading.Lock()

        def _worker() -> None:
            barrier.wait(timeout=5)
            st, _, _ = self._req("POST", "/api/rooms/pilot-room/messages", token=self.raw_token_a, body=payload)
            with lock:
                statuses.append(st)

        threads = [threading.Thread(target=_worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(sorted(statuses), [200, 200, 200, 200, 200, 201])
        self.assertTrue(failing_cf.called.wait(timeout=5))
        # Ensure CF poke failure was logged without failing durable capture
        self.assertIn("signal_cf_error", self.log_buf.getvalue())

    def test_emit_signal_async_calls_cf_client_post_poke_with_keyword_args(self) -> None:
        called = threading.Event()
        captured: dict[str, object] = {}

        class _FakeResponse:
            status = 200
            headers = {"ETag": '"test-etag"'}

            def __enter__(self) -> "_FakeResponse":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def getcode(self) -> int:
                return 200

            def read(self, n: int = -1) -> bytes:
                return b'{"decision":"OK"}'

        def _fake_urlopen(req: urllib.request.Request, timeout: float = 10.0) -> _FakeResponse:
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["payload"] = json.loads((req.data or b"{}").decode("utf-8"))
            called.set()
            return _FakeResponse()

        self.app.cf_client = CfSignalClient(
            "https://ldw-relay-signal.example.invalid",
            write_token="synthetic-test-token",
            urlopen=_fake_urlopen,
        )
        self.app.emit_signal_async(room_id="pilot-room", seq=7)
        self.assertTrue(called.wait(timeout=5))
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["url"], "https://ldw-relay-signal.example.invalid/signal/pilot-room")
        payload = captured["payload"]
        assert isinstance(payload, dict)
        self.assertEqual(set(payload.keys()), {"room_id", "seq", "changed_at", "event_type"})
        self.assertEqual(payload["room_id"], "pilot-room")
        self.assertEqual(payload["seq"], 7)
        self.assertEqual(payload["event_type"], "message_persisted")
        logs = self.log_buf.getvalue()
        self.assertIn("signal_cf_push", logs)
        self.assertNotIn("signal_cf_error", logs)
        self.assertNotIn("signal_local_error", logs)
        self.assertNotIn("synthetic-test-token", logs)
        self.assertTrue(self.signal_file.exists())
        snap = json.loads(self.signal_file.read_text(encoding="utf-8"))
        self.assertEqual(snap["rooms"]["pilot-room"]["seq"], 7)

    def test_emit_signal_async_writes_local_signal_snapshot_and_ignores_stale_seq(self) -> None:
        self.app.cf_client = None
        self.app.emit_signal_async(room_id="pilot-room", seq=5)
        deadline = time.monotonic() + 5.0
        while not self.signal_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.signal_file.exists(), "signal.json was not written")
        snap = json.loads(self.signal_file.read_text(encoding="utf-8"))
        self.assertEqual(snap["contract_version"], "v0")
        self.assertEqual(snap["wake_authority"], "NONE")
        self.assertTrue(snap["etag"].startswith('"'))
        room = snap["rooms"]["pilot-room"]
        self.assertEqual(room["seq"], 5)
        self.assertEqual(room["event_type"], "message_persisted")
        self.assertIsInstance(room["changed_at"], float)
        self.assertEqual(set(room.keys()), {"seq", "changed_at", "event_type"})

        # Out-of-order older seq must be ignored cleanly without logging signal_local_error
        self.app.emit_signal_async(room_id="pilot-room", seq=3)
        time.sleep(0.1)
        snap_after = json.loads(self.signal_file.read_text(encoding="utf-8"))
        self.assertEqual(snap_after["rooms"]["pilot-room"]["seq"], 5)
        logs = self.log_buf.getvalue()
        self.assertNotIn("signal_local_error", logs)


if __name__ == "__main__":
    unittest.main()
