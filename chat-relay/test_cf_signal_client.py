"""Offline unit tests for `cf_signal_client.py` (zero network, zero secrets)."""
from __future__ import annotations

import io
import json
import os
import unittest
import urllib.error
from contextlib import redirect_stdout
from email.message import Message
from unittest import mock

import cf_signal_client
from relay import RelayError


class _FakeResponse:
    def __init__(self, status: int, payload: dict | None = None, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = json.dumps(payload or {}).encode("utf-8")
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def getcode(self) -> int:
        return self.status

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class CfSignalClientTests(unittest.TestCase):
    def test_url_validation_requires_https_except_loopback(self) -> None:
        self.assertEqual(
            cf_signal_client.validate_worker_base_url("https://relay.example.workers.dev/"),
            "https://relay.example.workers.dev",
        )
        self.assertEqual(
            cf_signal_client.validate_worker_base_url("http://127.0.0.1:8787"),
            "http://127.0.0.1:8787",
        )
        self.assertEqual(
            cf_signal_client.validate_worker_base_url("http://localhost:8787/"),
            "http://localhost:8787",
        )
        with self.assertRaises(RelayError) as ctx:
            cf_signal_client.validate_worker_base_url("http://relay.example.workers.dev")
        self.assertEqual(ctx.exception.code, "HTTPS_REQUIRED")

        with self.assertRaises(RelayError):
            cf_signal_client.validate_worker_base_url("https://user:pass@relay.example.workers.dev")
        with self.assertRaises(RelayError):
            cf_signal_client.validate_worker_base_url("https://relay.example.workers.dev?token=abc")

    def test_repr_never_leaks_write_token(self) -> None:
        secret = "super-secret-token-value-123456"
        client = cf_signal_client.CfSignalClient("https://relay.example.workers.dev", write_token=secret)
        self.assertNotIn(secret, repr(client))
        self.assertIn("has_write_token=True", repr(client))

    def test_poke_payload_allowlist_rejects_extra_keys(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            cf_signal_client.validate_poke_dict(
                {
                    "room_id": "pilot-room",
                    "seq": 1,
                    "changed_at": "2026-12-20T21:50:00Z",
                    "event_type": "manual_poke",
                    "body": "should be rejected",
                },
                "pilot-room",
            )
        self.assertEqual(ctx.exception.code, "POKE_PAYLOAD_FORBIDDEN")

    def test_health_and_get_signal_304(self) -> None:
        seen: list[tuple[str, str, dict[str, str]]] = []

        def fake_open(req, timeout=10.0):
            seen.append((req.get_method(), req.full_url, dict(req.header_items())))
            if req.full_url.endswith("/health"):
                return _FakeResponse(200, {"status": "ok", "wake_authority": "NONE"})
            if req.get_header("If-none-match") == '"abc123"':
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", Message(), None)
            return _FakeResponse(
                200,
                {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 2}}},
                headers={"ETag": '"abc123"'},
            )

        client = cf_signal_client.CfSignalClient("https://relay.example.workers.dev", urlopen=fake_open)
        h = client.health()
        self.assertTrue(h.ok)
        self.assertEqual(h.status_code, 200)

        g1 = client.get_signal("pilot-room")
        self.assertTrue(g1.ok)
        self.assertEqual(g1.etag, '"abc123"')
        self.assertFalse(g1.not_modified)

        g2 = client.get_signal("pilot-room", if_none_match='"abc123"')
        self.assertTrue(g2.ok)
        self.assertTrue(g2.not_modified)
        self.assertEqual(g2.status_code, 304)
        self.assertEqual(g2.decision, "NOT_MODIFIED")

    def test_post_poke_emit_and_conflict_no_token_leak(self) -> None:
        secret = "tok-never-echo-9999"

        def fake_open_emit(req, timeout=10.0):
            self.assertEqual(req.get_header("Authorization"), f"Bearer {secret}")
            body = json.loads(req.data.decode("utf-8"))
            self.assertEqual(set(body.keys()), {"room_id", "seq", "changed_at", "event_type"})
            return _FakeResponse(200, {"decision": "EMIT", "etag": '"e1"'}, headers={"ETag": '"e1"'})

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            write_token=secret,
            urlopen=fake_open_emit,
        )
        res = client.post_poke(
            "pilot-room",
            seq=3,
            changed_at="2026-12-20T21:55:00Z",
            event_type="message_persisted",
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.decision, "EMIT")
        self.assertNotIn(secret, json.dumps(res.to_safe_dict()))

        def fake_open_conflict(req, timeout=10.0):
            err_body = io.BytesIO(json.dumps({"error": "SIGNAL_SEQ_REGRESSION", "status": 409}).encode("utf-8"))
            raise urllib.error.HTTPError(req.full_url, 409, "Conflict", Message(), err_body)

        client_conflict = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            write_token=secret,
            urlopen=fake_open_conflict,
        )
        c_res = client_conflict.post_poke(
            "pilot-room",
            seq=1,
            changed_at="2026-12-20T21:55:00Z",
            event_type="message_persisted",
        )
        self.assertFalse(c_res.ok)
        self.assertEqual(c_res.status_code, 409)
        self.assertEqual(c_res.error_code, "SIGNAL_SEQ_REGRESSION")
        self.assertNotIn(secret, json.dumps(c_res.to_safe_dict()))

    def test_timeout_holds_without_blind_retry(self) -> None:
        calls = 0

        def fake_timeout(req, timeout=10.0):
            nonlocal calls
            calls += 1
            raise TimeoutError("timed out")

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            write_token="tok-abc",
            urlopen=fake_timeout,
        )
        res = client.post_poke(
            "pilot-room",
            seq=4,
            changed_at="2026-12-20T21:56:00Z",
            event_type="manual_poke",
        )
        self.assertEqual(calls, 1)
        self.assertFalse(res.ok)
        self.assertEqual(res.decision, "HOLD_UNKNOWN_TIMEOUT")
        self.assertEqual(res.error_code, "REQUEST_TIMEOUT")

    def test_missing_write_token_refuses_post(self) -> None:
        client = cf_signal_client.CfSignalClient("https://relay.example.workers.dev")
        with self.assertRaises(RelayError) as ctx:
            client.post_poke(
                "pilot-room",
                seq=1,
                changed_at="2026-12-20T21:56:00Z",
                event_type="manual_poke",
            )
        self.assertEqual(ctx.exception.code, "MISSING_WRITE_TOKEN")

    def test_cli_usage_error_returns_2(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cf_signal_client.main(["--url", "http://example.com", "--json", "health"])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["error_code"], "HTTPS_REQUIRED")

    def test_invalid_timeout_values_rejected(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), 0, -1.0, 31.0, True):
            with self.subTest(timeout_s=bad):
                with self.assertRaises(RelayError) as ctx:
                    cf_signal_client.CfSignalClient(
                        "https://relay.example.workers.dev",
                        timeout_s=bad,
                    )
                self.assertEqual(ctx.exception.code, "INVALID_TIMEOUT")


    def test_extract_room_seq_handles_canonical_and_edge_shapes(self) -> None:
        self.assertEqual(
            cf_signal_client.extract_room_seq({"rooms": {"pilot-room": {"seq": 9}}}, "pilot-room"),
            9,
        )
        self.assertEqual(cf_signal_client.extract_room_seq({"rooms": {}}, "pilot-room"), 0)
        self.assertEqual(cf_signal_client.extract_room_seq({"signal": {"seq": 4}}, "pilot-room"), 4)
        self.assertEqual(cf_signal_client.extract_room_seq({"seq": 2}, "pilot-room"), 2)
        for bad in ({"rooms": {"pilot-room": {"seq": -1}}}, {"rooms": {"pilot-room": {"seq": True}}}, {"rooms": {"pilot-room": {"seq": "7"}}}, None):
            self.assertEqual(cf_signal_client.extract_room_seq(bad, "pilot-room"), 0)

    def test_cli_poke_reads_env_token_and_auto_increments_seq(self) -> None:
        secret = "cli-poke-secret-never-print-42"
        calls: list[tuple[str, dict | None]] = []

        def fake_open(req, timeout=10.0):
            payload = json.loads(req.data.decode("utf-8")) if req.data else None
            calls.append((req.get_method(), payload))
            if req.get_method() == "GET":
                return _FakeResponse(
                    200,
                    {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 11}}},
                    headers={"ETag": '"etag-11"'},
                )
            self.assertEqual(req.get_header("Authorization"), f"Bearer {secret}")
            return _FakeResponse(
                200,
                {"decision": "EMIT", "wake_authority": "NONE", "etag": '"etag-12"'},
                headers={"ETag": '"etag-12"'},
            )

        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"LDW_SIGNAL_WRITE_TOKEN": secret}, clear=False), mock.patch(
            "cf_signal_client._default_urlopen", side_effect=fake_open
        ), redirect_stdout(buf):
            rc = cf_signal_client.main(
                ["--url", "https://relay.example.workers.dev", "--format", "json", "poke", "pilot-room"]
            )
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertNotIn(secret, out)
        parsed = json.loads(out)
        self.assertEqual(parsed["decision"], "EMIT")
        self.assertEqual(parsed["etag"], '"etag-12"')
        self.assertEqual([m for m, _ in calls], ["GET", "POST"])
        self.assertEqual(calls[1][1]["seq"], 12)

    def test_cli_poke_missing_token_returns_2_and_get_timeout_skips_post(self) -> None:
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(buf):
            rc = cf_signal_client.main(
                ["--url", "https://relay.example.workers.dev", "--format", "table", "poke", "pilot-room"]
            )
        self.assertEqual(rc, 2)
        self.assertIn("MISSING_WRITE_TOKEN", buf.getvalue())

        methods: list[str] = []

        def fake_get_timeout(req, timeout=10.0):
            methods.append(req.get_method())
            raise TimeoutError("timed out")

        buf2 = io.StringIO()
        with mock.patch.dict(os.environ, {"LDW_SIGNAL_WRITE_TOKEN": "tok-temp"}, clear=False), mock.patch(
            "cf_signal_client._default_urlopen", side_effect=fake_get_timeout
        ), redirect_stdout(buf2):
            rc2 = cf_signal_client.main(
                ["--url", "https://relay.example.workers.dev", "--format", "json", "poke", "pilot-room"]
            )
        self.assertEqual(rc2, 1)
        self.assertEqual(methods, ["GET"])
        self.assertEqual(json.loads(buf2.getvalue())["decision"], "HOLD_UNKNOWN_TIMEOUT")

    def test_stale_etag_eventual_consistency_and_duplicate_noop(self) -> None:
        responses = iter([
            _FakeResponse(200, {"decision": "EMIT", "etag": '"etag-2"'}, headers={"ETag": '"etag-2"'}),
            _FakeResponse(200, {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 1}}}, headers={"ETag": '"etag-1"'}),
            _FakeResponse(200, {"decision": "DUPLICATE_NOOP", "etag": '"etag-2"'}, headers={"ETag": '"etag-2"'}),
            _FakeResponse(200, {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 2}}}, headers={"ETag": '"etag-2"'}),
        ])

        def fake_seq(req, timeout=10.0):
            return next(responses)

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            write_token="tok-ec-1",
            urlopen=fake_seq,
        )
        emit = client.post_poke("pilot-room", seq=2, changed_at="2026-12-22T05:00:00Z", event_type="message_persisted")
        self.assertTrue(emit.ok)
        self.assertEqual(emit.etag, '"etag-2"')

        stale_read = client.get_signal("pilot-room")
        self.assertTrue(stale_read.ok)
        self.assertEqual(stale_read.etag, '"etag-1"')
        self.assertEqual(cf_signal_client.extract_room_seq(stale_read.data, "pilot-room"), 1)

        dup = client.post_poke("pilot-room", seq=2, changed_at="2026-12-22T05:00:01Z", event_type="message_persisted")
        self.assertTrue(dup.ok)
        self.assertEqual(dup.decision, "DUPLICATE_NOOP")

        settled = client.get_signal("pilot-room")
        self.assertEqual(settled.etag, '"etag-2"')
        self.assertEqual(cf_signal_client.extract_room_seq(settled.data, "pilot-room"), 2)


    def test_user_agent_header_and_validation(self) -> None:
        seen_ua: list[str] = []

        def fake_open(req, timeout=10.0):
            seen_ua.append(req.get_header("User-agent") or "")
            return _FakeResponse(200, {"rooms": {"pilot-room": {"seq": 1}}}, headers={"ETag": '"e1"'})

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            user_agent="CrewStewPoller/0.1",
            urlopen=fake_open,
        )
        res = client.get_signal("pilot-room")
        self.assertTrue(res.ok)
        self.assertEqual(seen_ua, ["CrewStewPoller/0.1"])

        default_client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            urlopen=fake_open,
        )
        default_client.get_signal("pilot-room")
        self.assertFalse(seen_ua[-1].lower().startswith("python-urllib"))

        for bad_ua in ("", "   ", "Python-urllib/3.11", "python-urllib/3.12", "bad\r\nua"):
            with self.subTest(user_agent=bad_ua):
                with self.assertRaises(RelayError) as ctx:
                    cf_signal_client.CfSignalClient(
                        "https://relay.example.workers.dev",
                        user_agent=bad_ua,
                    )
                self.assertEqual(ctx.exception.code, "INVALID_USER_AGENT")

    def test_poll_room_once_advance_304_idle_and_403(self) -> None:
        def fake_open(req, timeout=10.0):
            if req.get_header("If-none-match") == '"etag-1"':
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", Message(), None)
            if req.full_url.endswith("/blocked"):
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", Message(), io.BytesIO(b""))
            return _FakeResponse(
                200,
                {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 1}}},
                headers={"ETag": '"etag-1"'},
            )

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            user_agent="CrewStewPoller/0.1",
            urlopen=fake_open,
        )
        p1 = client.poll_room_once("pilot-room")
        self.assertTrue(p1.ok)
        self.assertEqual(p1.decision, "ADVANCE")
        self.assertTrue(p1.advanced)
        self.assertEqual(p1.seq, 1)
        self.assertEqual(p1.etag, '"etag-1"')

        p2 = client.poll_room_once("pilot-room", last_etag=p1.etag, last_seq=p1.seq)
        self.assertTrue(p2.ok)
        self.assertEqual(p2.decision, "IDLE")
        self.assertFalse(p2.advanced)
        self.assertTrue(p2.not_modified)
        self.assertEqual(p2.seq, 1)

        p3 = client.poll_room_once("pilot-room", last_etag=None, last_seq=1)
        self.assertTrue(p3.ok)
        self.assertEqual(p3.decision, "IDLE")
        self.assertFalse(p3.advanced)
        self.assertEqual(p3.seq, 1)

        p4 = client.poll_room_once("blocked", last_seq=1)
        self.assertFalse(p4.ok)
        self.assertEqual(p4.decision, "ERROR")
        self.assertEqual(p4.status_code, 403)
        self.assertEqual(p4.seq, 1)

    def test_poll_room_once_monotonic_high_water_on_stale_cache(self) -> None:
        """Stale-cache seq=1 after seq=2 must NOT lower seq/etag or re-emit ADVANCE/2."""
        responses = iter([
            _FakeResponse(
                200,
                {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 1}}},
                headers={"ETag": '"etag-1"'},
            ),
            _FakeResponse(
                200,
                {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 2}}},
                headers={"ETag": '"etag-2"'},
            ),
            urllib.error.HTTPError("https://relay.example.workers.dev/signal/pilot-room", 304, "Not Modified", Message(), None),
            _FakeResponse(
                200,
                {"contract_version": "v0", "rooms": {"pilot-room": {"seq": 3}}},
                headers={"ETag": '"etag-3"'},
            ),
        ])

        def fake_open(req, timeout=10.0):
            nxt = next(responses)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt

        client = cf_signal_client.CfSignalClient(
            "https://relay.example.workers.dev",
            user_agent="CrewStewPoller/0.1",
            urlopen=fake_open,
        )
        # Start at persisted checkpoint (seq=2, etag='"etag-2"').
        last_seq = 2
        last_etag = '"etag-2"'

        stale = client.poll_room_once("pilot-room", last_etag=last_etag, last_seq=last_seq)
        self.assertTrue(stale.ok)
        self.assertEqual(stale.decision, "IDLE")
        self.assertFalse(stale.advanced)
        self.assertEqual(stale.seq, 2)
        self.assertEqual(stale.etag, '"etag-2"')
        last_seq, last_etag = stale.seq, stale.etag

        settled = client.poll_room_once("pilot-room", last_etag=last_etag, last_seq=last_seq)
        self.assertTrue(settled.ok)
        self.assertEqual(settled.decision, "IDLE")
        self.assertFalse(settled.advanced)
        self.assertEqual(settled.seq, 2)
        self.assertEqual(settled.etag, '"etag-2"')
        last_seq, last_etag = settled.seq, settled.etag

        not_mod = client.poll_room_once("pilot-room", last_etag=last_etag, last_seq=last_seq)
        self.assertTrue(not_mod.ok)
        self.assertEqual(not_mod.decision, "IDLE")
        self.assertTrue(not_mod.not_modified)
        self.assertEqual(not_mod.seq, 2)
        self.assertEqual(not_mod.etag, '"etag-2"')
        last_seq, last_etag = not_mod.seq, not_mod.etag

        adv = client.poll_room_once("pilot-room", last_etag=last_etag, last_seq=last_seq)
        self.assertTrue(adv.ok)
        self.assertEqual(adv.decision, "ADVANCE")
        self.assertTrue(adv.advanced)
        self.assertEqual(adv.seq, 3)
        self.assertEqual(adv.etag, '"etag-3"')

    def test_poll_room_once_malformed_and_missing_target_fail_closed(self) -> None:
        bad_payloads = [
            (["not", "an", "object"], "INVALID_SIGNAL_RESPONSE"),
            ({"rooms": {}}, "ROOM_NOT_FOUND"),
            ({"rooms": {"pilot-room": "bad"}}, "INVALID_SIGNAL_RESPONSE"),
            ({"rooms": {"pilot-room": {"seq": "2"}}}, "INVALID_SIGNAL_SEQ"),
            ({"rooms": {"pilot-room": {"seq": True}}}, "INVALID_SIGNAL_SEQ"),
            ({"rooms": {"pilot-room": {"seq": -1}}}, "INVALID_SIGNAL_SEQ"),
            ({"unexpected": 1}, "MISSING_SIGNAL_SEQ"),
        ]
        for payload, expected_err in bad_payloads:
            with self.subTest(payload=payload):
                client = cf_signal_client.CfSignalClient(
                    "https://relay.example.workers.dev",
                    urlopen=lambda req, timeout=10.0, p=payload: _FakeResponse(200, p, headers={"ETag": '"bad"'}),
                )
                res = client.poll_room_once("pilot-room", last_etag='"etag-5"', last_seq=5)
                self.assertFalse(res.ok)
                self.assertEqual(res.decision, "ERROR")
                self.assertFalse(res.advanced)
                self.assertEqual(res.seq, 5)
                self.assertEqual(res.etag, '"etag-5"')
                self.assertEqual(res.error_code, expected_err)

    def test_redirects_refused_without_forwarding_auth(self) -> None:
        import http.server
        import threading

        seen_targets: list[tuple[str, str | None]] = []

        class _RedirectServer(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                seen_targets.append((self.path, self.headers.get("Authorization")))
                if self.path.startswith("/signal/redirect-"):
                    code = int(self.path.rsplit("-", 1)[1])
                    self.send_response(code)
                    self.send_header("Location", "/leaked-target")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"decision":"EMIT"}')

        server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectServer)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = cf_signal_client.CfSignalClient(
                f"http://127.0.0.1:{port}",
                write_token="synthetic-token-never-forwarded",
            )
            for code in (301, 302, 303, 307, 308):
                with self.subTest(status=code):
                    seen_targets.clear()
                    res = client.post_poke(
                        f"redirect-{code}",
                        seq=1,
                        changed_at="2026-12-26T00:00:00Z",
                        event_type="message_persisted",
                    )
                    self.assertFalse(res.ok)
                    self.assertEqual(res.status_code, code)
                    self.assertEqual(res.error_code, "REDIRECT_REFUSED")
                    self.assertEqual(len(seen_targets), 1)
                    self.assertTrue(seen_targets[0][0].startswith(f"/signal/redirect-{code}"))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

if __name__ == "__main__":
    unittest.main()
