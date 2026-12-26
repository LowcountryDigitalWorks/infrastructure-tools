"""Offline unit tests for `grokbot_webhook.py` (zero external deps, zero secrets)."""
from __future__ import annotations

import hashlib
import hmac
import http.server
import io
import json
import tempfile
import threading
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path

import grokbot_webhook as gw
from relay import RelayError


def _sample_env(**overrides: str) -> dict[str, str]:
    base = {
        "GROKBOT_WEBHOOK_URL": "https://example.invalid/webhook/agent-relay-inbound-wake",
        "GROKBOT_WEBHOOK_SECRET": "synthetic-test-bearer-token-only",
    }
    base.update(overrides)
    return base


def _sample_envelope(seq: int = 10, **kwargs: object) -> dict[str, object]:
    return gw.build_wake_envelope(
        seq=seq,
        message_id=f"msg-{seq}",
        sender="muse",
        summary=f"Synthetic wake for seq {seq}",
        timestamp="2026-12-24T05:00:00Z",
        conversation_id="conv-1",
        thread_id="thread-1",
        **kwargs,  # type: ignore[arg-type]
    )


class TestConfigAndRedaction(unittest.TestCase):
    def test_defaults_disabled_and_redacts_repr(self) -> None:
        cfg = gw.GrokbotWebhookConfig.from_mapping(_sample_env())
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.auth_header_name, "Authorization")
        self.assertEqual(cfg.timeout_s, gw.DEFAULT_TIMEOUT_S)
        self.assertEqual(cfg.max_payload_bytes, 4096)
        rendered = repr(cfg)
        self.assertNotIn("synthetic-test-bearer-token-only", rendered)
        self.assertNotIn("example.invalid", rendered)

    def test_custom_auth_header_and_env_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / "grokbot.env"
            env_path.write_text(
                "# comment\n"
                "GROKBOT_WEBHOOK_URL=https://example.invalid/hook\n"
                "GROKBOT_WEBHOOK_AUTH_HEADER='X-Custom-Key: test-value-123'\n"
                "GROKBOT_WEBHOOK_HMAC_SECRET=test-hmac-secret\n"
                "GROKBOT_WEBHOOK_TIMEOUT_S=14\n"
                "GROKBOT_WEBHOOK_MAX_PAYLOAD_BYTES=8192\n",
                encoding="utf-8",
            )
            cfg = gw.GrokbotWebhookConfig.from_env(env_file=env_path, environ={})
            self.assertEqual(cfg.auth_header_name, "X-Custom-Key")
            self.assertEqual(cfg.auth_header_value, "test-value-123")
            self.assertEqual(cfg.hmac_secret, "test-hmac-secret")
            self.assertEqual(cfg.timeout_s, 14.0)
            self.assertEqual(cfg.max_payload_bytes, 8192)
            self.assertNotIn("test-hmac-secret", repr(cfg))

    def test_url_validation_rejects_non_https_and_credentials(self) -> None:
        for bad in (
            "",
            "http://example.invalid/hook",
            "ftp://example.invalid/hook",
            "https://user:pass@example.invalid/hook",
            "https://example.invalid/hook#frag",
        ):
            with self.assertRaises(RelayError):
                gw.validate_webhook_url(bad)
        for good in (
            "https://example.invalid/hook",
            "http://127.0.0.1:18080/hook",
            "http://localhost:18080/hook",
            "http://[::1]:18080/hook",
        ):
            self.assertEqual(gw.validate_webhook_url(good), good)

    def test_bounds_rejected(self) -> None:
        with self.assertRaises(RelayError):
            gw.GrokbotWebhookConfig.from_mapping(_sample_env(GROKBOT_WEBHOOK_TIMEOUT_S="30"))
        with self.assertRaises(RelayError):
            gw.GrokbotWebhookConfig.from_mapping(_sample_env(GROKBOT_WEBHOOK_MAX_PAYLOAD_BYTES="16384"))
        with self.assertRaises(RelayError):
            gw.GrokbotWebhookConfig.from_mapping({"GROKBOT_WEBHOOK_URL": "https://example.invalid/hook"})


class TestEnvelopeAndSignature(unittest.TestCase):
    def test_message_and_channel_envelope_validation(self) -> None:
        env = _sample_envelope(42)
        body, seq, event_id = gw.validate_and_encode_envelope(env)
        self.assertEqual(seq, 42)
        self.assertEqual(event_id, "ldw-relay-seq-42")
        decoded = json.loads(body.decode("utf-8"))
        self.assertEqual(decoded["cursor"], "42")
        self.assertEqual(decoded["data"]["agent"], "GrokBot")

        ch_env = _sample_envelope(
            43,
            event_name=gw.EVENT_CHANNEL_MESSAGE,
            channel="ops-relay",
            reply_thread_id="r-1",
        )
        ch_body, ch_seq, _ = gw.validate_and_encode_envelope(ch_env)
        self.assertEqual(ch_seq, 43)
        self.assertEqual(json.loads(ch_body.decode("utf-8"))["data"]["channel"], "ops-relay")

    def test_payload_size_cap_enforced(self) -> None:
        oversized = _sample_envelope(1)
        oversized["data"]["summary"] = "x" * 5000  # type: ignore[index]
        with self.assertRaises(RelayError) as ctx:
            gw.validate_and_encode_envelope(oversized, max_payload_bytes=4096)
        self.assertEqual(ctx.exception.status, 413)
        self.assertEqual(ctx.exception.code, "PAYLOAD_TOO_LARGE")

    def test_stripe_style_hmac_signature(self) -> None:
        body = b'{"cursor":"7","eventId":"ldw-relay-seq-7"}'
        secret = "synthetic-hmac-key"
        ts = 1798088400
        sig = gw.compute_stripe_style_signature(body, secret, ts)
        expected = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.".encode("utf-8") + body,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(sig, f"t={ts},v1={expected}")


class TestPusherBehavior(unittest.TestCase):
    def test_disabled_by_default_never_calls_transport(self) -> None:
        calls: list[bytes] = []
        cfg = gw.GrokbotWebhookConfig.from_mapping(_sample_env())
        pusher = gw.GrokbotWebhookPusher(
            cfg,
            transport=lambda u, b, h, t: (calls.append(b), 202)[1],
        )
        res = pusher.push_if_advanced(_sample_envelope(5))
        self.assertEqual(res.decision, gw.DECISION_DISABLED)
        self.assertEqual(calls, [])

    def test_push_on_change_and_accepts_2xx(self) -> None:
        statuses = [200, 202, 204]
        seen_headers: list[dict[str, str]] = []

        def fake_transport(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
            seen_headers.append(headers)
            return statuses.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            store = gw.CursorStateStore(Path(tmp) / "cursor.json")
            cfg = gw.GrokbotWebhookConfig.from_mapping(
                _sample_env(
                    GROKBOT_WEBHOOK_ENABLED="1",
                    GROKBOT_WEBHOOK_HMAC_SECRET="hmac-test-only",
                )
            )
            pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=store,
                transport=fake_transport,
                clock=lambda: 1798088400.0,
            )

            r1 = pusher.push_if_advanced(_sample_envelope(10))
            self.assertEqual(r1.decision, gw.DECISION_SENT)
            self.assertEqual(r1.http_status, 200)
            self.assertEqual(store.read_last_seq(), 10)
            self.assertEqual(seen_headers[0]["Authorization"], "Bearer synthetic-test-bearer-token-only")
            self.assertEqual(seen_headers[0]["User-Agent"], "ldw-chat-relay/1.0")
            self.assertTrue(seen_headers[0][gw.DEFAULT_HMAC_HEADER].startswith("t=1798088400,v1="))

            # Equal and older seq -> silent no-op (no HTTP request)
            r_eq = pusher.push_if_advanced(_sample_envelope(10))
            r_old = pusher.push_if_advanced(_sample_envelope(9))
            self.assertEqual(r_eq.decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(r_old.decision, gw.DECISION_NOOP_UNCHANGED)
            self.assertEqual(len(seen_headers), 1)

            # Advancing seq accepts 202 and 204
            self.assertEqual(pusher.push_if_advanced(_sample_envelope(11)).http_status, 202)
            self.assertEqual(pusher.push_if_advanced(_sample_envelope(12)).http_status, 204)
            self.assertEqual(store.read_last_seq(), 12)

    def test_5xx_retries_are_idempotent_with_identical_body(self) -> None:
        bodies: list[bytes] = []
        sleeps: list[float] = []
        seq_statuses = [503, 502, 202]

        def fake_transport(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
            bodies.append(body)
            return seq_statuses.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            store = gw.CursorStateStore(Path(tmp) / "cursor.json")
            cfg = gw.GrokbotWebhookConfig.from_mapping(
                _sample_env(GROKBOT_WEBHOOK_ENABLED="1", GROKBOT_WEBHOOK_MAX_RETRIES="2")
            )
            pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=store,
                transport=fake_transport,
                sleep_fn=sleeps.append,
            )
            res = pusher.push_if_advanced(_sample_envelope(20))
            self.assertEqual(res.decision, gw.DECISION_SENT)
            self.assertEqual(res.attempts, 3)
            self.assertEqual(len(bodies), 3)
            self.assertEqual(bodies[0], bodies[1])
            self.assertEqual(bodies[1], bodies[2])
            self.assertEqual(sleeps, [0.5, 1.0])
            self.assertEqual(store.read_last_seq(), 20)

    def test_4xx_does_not_retry_and_does_not_advance_cursor(self) -> None:
        calls = 0

        def fake_transport(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
            nonlocal calls
            calls += 1
            return 401

        with tempfile.TemporaryDirectory() as tmp:
            store = gw.CursorStateStore(Path(tmp) / "cursor.json")
            cfg = gw.GrokbotWebhookConfig.from_mapping(
                _sample_env(GROKBOT_WEBHOOK_ENABLED="1", GROKBOT_WEBHOOK_MAX_RETRIES="2")
            )
            pusher = gw.GrokbotWebhookPusher(cfg, state_store=store, transport=fake_transport)
            res = pusher.push_if_advanced(_sample_envelope(30))
            self.assertEqual(res.decision, gw.DECISION_CLIENT_ERROR)
            self.assertEqual(calls, 1)
            self.assertEqual(res.http_status, 401)
            self.assertEqual(store.read_last_seq(), -1)

    def test_transient_network_error_exhaustion_holds_cursor(self) -> None:
        calls = 0

        def fake_transport(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> int:
            nonlocal calls
            calls += 1
            raise urllib.error.URLError("timed out")

        with tempfile.TemporaryDirectory() as tmp:
            store = gw.CursorStateStore(Path(tmp) / "cursor.json")
            cfg = gw.GrokbotWebhookConfig.from_mapping(
                _sample_env(GROKBOT_WEBHOOK_ENABLED="1", GROKBOT_WEBHOOK_MAX_RETRIES="1")
            )
            pusher = gw.GrokbotWebhookPusher(
                cfg,
                state_store=store,
                transport=fake_transport,
                sleep_fn=lambda _: None,
            )
            res = pusher.push_if_advanced(_sample_envelope(31))
            self.assertEqual(res.decision, gw.DECISION_RETRY_EXHAUSTED)
            self.assertEqual(calls, 2)
            self.assertEqual(res.error_code, "TRANSPORT_ERROR")
            self.assertEqual(store.read_last_seq(), -1)

    def test_loopback_http_end_to_end(self) -> None:
        captured: dict[str, object] = {}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                captured["body"] = self.rfile.read(length)
                captured["auth"] = self.headers.get("Authorization")
                captured["sig"] = self.headers.get(gw.DEFAULT_HMAC_HEADER)
                captured["ua"] = self.headers.get("User-Agent")
                self.send_response(202)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = gw.GrokbotWebhookConfig.from_mapping(
                _sample_env(
                    GROKBOT_WEBHOOK_URL=f"http://127.0.0.1:{port}/wake",
                    GROKBOT_WEBHOOK_ENABLED="1",
                    GROKBOT_WEBHOOK_HMAC_SECRET="loopback-secret",
                )
            )
            pusher = gw.GrokbotWebhookPusher(cfg, clock=lambda: 1798088400.0)
            res = pusher.push_if_advanced(_sample_envelope(50))
            self.assertEqual(res.decision, gw.DECISION_SENT)
            self.assertEqual(res.http_status, 202)
            self.assertEqual(captured["auth"], "Bearer synthetic-test-bearer-token-only")
            self.assertEqual(captured["ua"], "ldw-chat-relay/1.0")
            body = captured["body"]
            assert isinstance(body, bytes)
            self.assertEqual(
                captured["sig"],
                gw.compute_stripe_style_signature(body, "loopback-secret", 1798088400),
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_check_config_and_dry_run_and_opt_in_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / "grokbot.env"
            payload_path = Path(tmp) / "payload.json"
            env_path.write_text(
                "GROKBOT_WEBHOOK_URL=https://example.invalid/hook\n"
                "GROKBOT_WEBHOOK_SECRET=secret-never-printed\n",
                encoding="utf-8",
            )
            payload_path.write_text(json.dumps(_sample_envelope(99)), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gw.main(["--env-file", str(env_path), "--check-config"])
            self.assertEqual(rc, 0)
            self.assertNotIn("secret-never-printed", buf.getvalue())
            self.assertFalse(json.loads(buf.getvalue())["enabled"])

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = gw.main(["--env-file", str(env_path), "--dry-run", "--payload-file", str(payload_path)])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["decision"], gw.DECISION_DRY_RUN)

            # Live send without --opt-in must fail closed
            rc3 = gw.main(["--env-file", str(env_path), "--send-once", "--payload-file", str(payload_path)])
            self.assertEqual(rc3, 2)


    def test_symlink_and_size_caps_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_env = root / "real.env"
            real_env.write_text(
                "GROKBOT_WEBHOOK_URL=https://example.invalid/hook\n"
                "GROKBOT_WEBHOOK_SECRET=secret\n",
                encoding="utf-8",
            )
            env_link = root / "link.env"
            env_link.symlink_to(real_env)
            with self.assertRaises(gw.RelayError) as ctx:
                gw.parse_env_file(env_link)
            self.assertEqual(ctx.exception.code, "ENV_FILE_SYMLINK_REFUSED")

            big_env = root / "big.env"
            big_env.write_text("X=" + ("a" * (gw.MAX_ENV_FILE_BYTES + 1)), encoding="utf-8")
            with self.assertRaises(gw.RelayError) as ctx_big:
                gw.parse_env_file(big_env)
            self.assertEqual(ctx_big.exception.code, "FILE_TOO_LARGE")

            real_state = root / "real-state.json"
            real_state.write_text('{"lastSeq": 1}', encoding="utf-8")
            state_link = root / "link-state.json"
            state_link.symlink_to(real_state)
            with self.assertRaises(gw.RelayError) as ctx_state:
                gw.CursorStateStore(state_link).read_last_seq()
            self.assertEqual(ctx_state.exception.code, "STATE_FILE_SYMLINK_REFUSED")

            real_payload = root / "payload.json"
            real_payload.write_text(json.dumps(_sample_envelope(1)), encoding="utf-8")
            payload_link = root / "link-payload.json"
            payload_link.symlink_to(real_payload)
            err_buf = io.StringIO()
            with redirect_stdout(io.StringIO()):
                import contextlib
                with contextlib.redirect_stderr(err_buf):
                    rc = gw.main(["--env-file", str(real_env), "--dry-run", "--payload-file", str(payload_link)])
            self.assertEqual(rc, 2)
            self.assertIn("PAYLOAD_FILE_SYMLINK_REFUSED", err_buf.getvalue())

    def test_nonfinite_clock_rejected(self) -> None:
        cfg = gw.GrokbotWebhookConfig(
            url="https://example.invalid/hook",
            auth_header_name="Authorization",
            auth_header_value="Bearer synth",
            enabled=True,
            hmac_secret="hmac-synth",
        )
        for bad_clock in (lambda: float("nan"), lambda: float("inf"), lambda: True):
            with self.subTest(bad_clock=bad_clock):
                pusher = gw.GrokbotWebhookPusher(
                    cfg,
                    transport=lambda *_args: 200,
                    clock=bad_clock,  # type: ignore[arg-type]
                )
                with self.assertRaises(gw.RelayError) as ctx:
                    pusher.push_if_advanced(_sample_envelope(5))
                self.assertEqual(ctx.exception.code, "INVALID_CLOCK")

    def test_redirects_refused_without_retry_or_auth_forwarding(self) -> None:
        import http.server
        import threading

        seen: list[tuple[str, str | None]] = []
        redirect_code = {"val": 307}

        class _RedirectHook(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                seen.append((self.path, self.headers.get("Authorization")))
                if self.path == "/hook":
                    self.send_response(redirect_code["val"])
                    self.send_header("Location", "/leaked")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHook)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                state_path = Path(tmp) / "cursor.json"
                store = gw.CursorStateStore(state_path)
                cfg = gw.GrokbotWebhookConfig(
                    url=f"http://127.0.0.1:{port}/hook",
                    auth_header_name="Authorization",
                    auth_header_value="Bearer synth-never-redirected",
                    enabled=True,
                    max_retries=2,
                    backoff_base_s=0.0,
                )
                pusher = gw.GrokbotWebhookPusher(cfg, state_store=store)
                for code in (301, 302, 303, 307, 308):
                    with self.subTest(status=code):
                        redirect_code["val"] = code
                        seen.clear()
                        res = pusher.push_if_advanced(_sample_envelope(10))
                        self.assertEqual(res.decision, gw.DECISION_CLIENT_ERROR)
                        self.assertEqual(res.http_status, code)
                        self.assertEqual(res.error_code, "REDIRECT_REFUSED")
                        self.assertEqual(res.attempts, 1)
                        self.assertEqual(seen, [("/hook", "Bearer synth-never-redirected")])
                        self.assertEqual(store.read_last_seq(), -1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

if __name__ == "__main__":
    unittest.main()
