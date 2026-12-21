"""Offline unit tests for `cf_signal_client.py` (zero network, zero secrets)."""
from __future__ import annotations

import io
import json
import unittest
import urllib.error
from contextlib import redirect_stdout
from email.message import Message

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


if __name__ == "__main__":
    unittest.main()
