"""Unit and localhost ephemeral-port HTTP tests for receiver_endpoint.py."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from admission_authority import (
    ADMISSION_SCHEMA,
    AdmissionAuthority,
    _get_store_ledger_id,
)
from grokbot_webhook import (
    DEFAULT_HMAC_HEADER,
    GrokbotWebhookConfig,
    GrokbotWebhookPusher,
    build_wake_envelope,
    compute_stripe_style_signature,
)
from receiver_correlation import (
    CORRELATION_SCHEMA,
    STAGE_REPLY,
    STAGE_TERMINAL,
    ReceiverCorrelationStore,
)
from receiver_endpoint import (
    RECEIVER_OPT_IN_TOKEN,
    LoopbackReceiverHTTPServer,
    ReceiverEndpointConfig,
    ReceiverEndpointService,
    create_receiver_server,
    provision_secret_file,
    read_secret_file,
    main as receiver_main,
    parse_and_validate_webhook_json,
    verify_grokbot_signature,
)
from relay_common import RelayError

_TEST_HMAC_SECRET = "synthetic-test-hmac-secret-value-001"
_TEST_MASTER_SECRET = b"synthetic-master-secret-key-32b!"


def _make_envelope(seq: int = 1, message_id: str = "msg-1", **extra: object) -> dict[str, object]:
    env = build_wake_envelope(
        seq=seq,
        message_id=message_id,
        sender="muse",
        summary=f"Synthetic message {seq}",
        timestamp="2026-12-26T20:00:00Z",
        agent="GrokBot",
    )
    env.update(extra)
    return env


def _encode(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], dict[str, str]]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, json.loads(raw.decode("utf-8")), resp_headers
    finally:
        conn.close()


class _ServerHarness:
    """Context manager managing an ephemeral-port loopback server cleanly."""

    def __init__(self, server: LoopbackReceiverHTTPServer) -> None:
        self.server = server
        self.host, self.port = server.server_address[:2]
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)

    def __enter__(self) -> "_ServerHarness":
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5.0)


class ReceiverEndpointConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, **overrides: str) -> dict[str, str]:
        env = {
            "CREWSTEW_RECEIVER_HMAC_SECRET": _TEST_HMAC_SECRET,
            "CREWSTEW_ADMISSION_MASTER_SECRET": _TEST_MASTER_SECRET.decode("ascii"),
            "CREWSTEW_CORRELATION_PATH": str(self.root / "corr.json"),
            "CREWSTEW_ADMISSION_PATH": str(self.root / "adm.json"),
        }
        env.update(overrides)
        return env

    def test_defaults_disabled_and_loopback_only_and_redacted_repr(self) -> None:
        cfg = ReceiverEndpointConfig.from_mapping(self._base_env())
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.port, 0)
        text = repr(cfg)
        self.assertNotIn(_TEST_HMAC_SECRET, text)
        self.assertNotIn(_TEST_MASTER_SECRET.decode("ascii"), text)
        self.assertIn("<redacted>", text)

    def test_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping(
                self._base_env(CREWSTEW_RECEIVER_HOST="0.0.0.0")
            )
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "NON_LOOPBACK_BIND_REFUSED")

    def test_cli_check_config_and_serve_opt_in_guards(self) -> None:
        env_file = self.root / "receiver.env"
        env_file.write_text(
            "\n".join(f"{k}={v}" for k, v in self._base_env().items()) + "\n",
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)
        self.assertEqual(receiver_main(["--env-file", str(env_file), "--check-config"]), 0)
        # Disabled by default -> exit 2
        self.assertEqual(
            receiver_main(["--env-file", str(env_file), "--opt-in", RECEIVER_OPT_IN_TOKEN, "--serve"]),
            2,
        )
        # Enabled without opt-in -> exit 2
        env_file.write_text(
            "\n".join(f"{k}={v}" for k, v in self._base_env(CREWSTEW_RECEIVER_ENABLED="1").items()) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(receiver_main(["--env-file", str(env_file), "--serve"]), 2)


class ReceiverEndpointUnitTests(unittest.TestCase):
    def test_verify_signature_valid_and_key_rotation(self) -> None:
        body = _encode(_make_envelope(seq=1))
        now = 1_700_000_000
        sig_good = compute_stripe_style_signature(body, _TEST_HMAC_SECRET, now)
        # Multi-signature header containing an old digest and the current valid digest.
        old_v1 = "0" * 64
        header = f"t={now},v1={old_v1},v1={sig_good.split('v1=')[1]}"
        ts = verify_grokbot_signature(
            headers={DEFAULT_HMAC_HEADER.lower(): header},
            raw_body=body,
            secret=_TEST_HMAC_SECRET,
            now=now + 10,
            tolerance_s=300,
        )
        self.assertEqual(ts, now)

    def test_verify_signature_rejects_bad_and_stale(self) -> None:
        body = _encode(_make_envelope(seq=1))
        now = 1_700_000_000
        bad_sig = compute_stripe_style_signature(body, "wrong-secret-value", now)
        with self.assertRaises(RelayError) as ctx:
            verify_grokbot_signature(
                headers={DEFAULT_HMAC_HEADER: bad_sig},
                raw_body=body,
                secret=_TEST_HMAC_SECRET,
                now=now,
            )
        self.assertEqual(ctx.exception.status, 401)
        self.assertEqual(ctx.exception.code, "HMAC_SIGNATURE_INVALID")

        stale_sig = compute_stripe_style_signature(body, _TEST_HMAC_SECRET, now - 301)
        with self.assertRaises(RelayError) as ctx_stale:
            verify_grokbot_signature(
                headers={DEFAULT_HMAC_HEADER: stale_sig},
                raw_body=body,
                secret=_TEST_HMAC_SECRET,
                now=now,
                tolerance_s=300,
            )
        self.assertEqual(ctx_stale.exception.status, 401)
        self.assertEqual(ctx_stale.exception.code, "HMAC_TIMESTAMP_SKEW")

        with self.assertRaises(RelayError) as ctx_missing:
            verify_grokbot_signature(
                headers={},
                raw_body=body,
                secret=_TEST_HMAC_SECRET,
                now=now,
            )
        self.assertEqual(ctx_missing.exception.status, 401)
        self.assertEqual(ctx_missing.exception.code, "HMAC_SIGNATURE_MISSING")

    def test_parse_strict_json_rejects_known_new_and_malformed(self) -> None:
        with self.assertRaises(RelayError) as ctx_kn:
            parse_and_validate_webhook_json(_encode(_make_envelope(known_new=True)))
        self.assertEqual(ctx_kn.exception.status, 403)
        self.assertEqual(ctx_kn.exception.code, "EXTERNAL_KNOWN_NEW_REFUSED")

        nested = _make_envelope()
        nested["data"] = {**nested["data"], "knownNew": True}  # type: ignore[dict-item]
        with self.assertRaises(RelayError) as ctx_kn2:
            parse_and_validate_webhook_json(_encode(nested))
        self.assertEqual(ctx_kn2.exception.status, 403)
        self.assertEqual(ctx_kn2.exception.code, "EXTERNAL_KNOWN_NEW_REFUSED")

        with self.assertRaises(RelayError) as ctx_dup:
            parse_and_validate_webhook_json(b'{"a":1,"a":2}')
        self.assertEqual(ctx_dup.exception.status, 400)
        self.assertEqual(ctx_dup.exception.code, "DUPLICATE_JSON_KEY")

        with self.assertRaises(RelayError) as ctx_nan:
            parse_and_validate_webhook_json(b'{"eventId":"x","val":NaN}')
        self.assertEqual(ctx_nan.exception.status, 400)
        self.assertEqual(ctx_nan.exception.code, "NONFINITE_JSON_NUMBER")

        with self.assertRaises(RelayError) as ctx_root:
            parse_and_validate_webhook_json(b"[1,2,3]")
        self.assertEqual(ctx_root.exception.status, 400)
        self.assertEqual(ctx_root.exception.code, "INVALID_ENVELOPE")

        with self.assertRaises(RelayError) as ctx_empty:
            parse_and_validate_webhook_json(b"")
        self.assertEqual(ctx_empty.exception.status, 400)
        self.assertEqual(ctx_empty.exception.code, "EMPTY_BODY")


class ReceiverEndpointHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.corr_path = self.root / "correlation.json"
        self.adm_path = self.root / "admission.json"
        self.now_value = float(int(time.time()))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_config(self, **overrides: object) -> ReceiverEndpointConfig:
        kwargs: dict[str, object] = {
            "hmac_secret": _TEST_HMAC_SECRET,
            "correlation_path": self.corr_path,
            "admission_path": self.adm_path,
            "admission_master_secret": _TEST_MASTER_SECRET,
            "host": "127.0.0.1",
            "port": 0,
            "enabled": True,
            "room_id": "pilot-room",
            "lineage_epoch": "epoch-1",
            "max_payload_bytes": 1024,
            "dispatcher_mode": "pinned",
            "dispatcher_allowlist": ("test-pinned-adapter",),
            "dispatcher_adapter_id": "test-pinned-adapter",
        }
        kwargs.update(overrides)
        return ReceiverEndpointConfig(**kwargs)  # type: ignore[arg-type]

    def _signed_headers(self, body: bytes, *, ts: int | None = None, secret: str = _TEST_HMAC_SECRET) -> dict[str, str]:
        sig_ts = int(self.now_value) if ts is None else ts
        return {
            "Content-Type": "application/json",
            DEFAULT_HMAC_HEADER: compute_stripe_style_signature(body, secret, sig_ts),
        }

    def test_valid_signed_delivery_lifecycle_and_duplicate_replay(self) -> None:
        dispatched: list[str] = []

        def dispatch(env: dict[str, object]) -> str:
            dispatched.append(str(env["eventId"]))
            return "COMPLETED"

        cfg = self._make_config()
        server = create_receiver_server(cfg, dispatch_fn=dispatch, clock=lambda: self.now_value)
        with _ServerHarness(server) as h:
            env = _make_envelope(seq=42, message_id="m-42")
            body = _encode(env)
            status, payload, resp_headers = _http_request(
                h.host, h.port, "POST", "/webhook", body=body, headers=self._signed_headers(body)
            )
            self.assertEqual(status, 200)
            self.assertEqual(resp_headers.get("cache-control"), "no-store")
            self.assertEqual(resp_headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(payload["status"], "ACCEPTED")
            self.assertEqual(payload["stage"], STAGE_TERMINAL)
            self.assertEqual(payload["terminalStatus"], "COMPLETED")
            self.assertEqual(payload["dispatchOutcome"], "COMPLETED")
            self.assertFalse(payload["replyDelivered"])
            self.assertFalse(payload["duplicate"])
            self.assertEqual(payload["duplicateCount"], 0)
            self.assertTrue(str(payload["eventDigest"]).endswith("..."))
            self.assertNotIn("ldw-relay-seq-42", json.dumps(payload))
            self.assertEqual(dispatched, ["ldw-relay-seq-42"])

            # Verify authority seam persisted CONSUMED bound to exact ledger_id & lineage_epoch.
            expected_ledger = _get_store_ledger_id(server.service.correlation_store)
            adm_summary = server.service.admission_authority.summary()
            self.assertEqual(adm_summary["schema"], ADMISSION_SCHEMA)
            self.assertEqual(adm_summary["lineage_epoch"], "epoch-1")
            self.assertEqual(adm_summary["ledger_id"], expected_ledger)
            self.assertEqual(adm_summary["consumed_count"], 1)

            # Duplicate replay -> 409 idempotent, dispatch NOT re-executed.
            dup_status, dup_payload, _ = _http_request(
                h.host, h.port, "POST", "/webhook", body=body, headers=self._signed_headers(body)
            )
            self.assertEqual(dup_status, 200)
            self.assertEqual(dup_payload["status"], "DUPLICATE")
            self.assertEqual(dup_payload["code"], "DUPLICATE_EVENT")
            self.assertTrue(dup_payload["idempotentReplay"])
            self.assertTrue(dup_payload["duplicate"])
            self.assertEqual(dup_payload["duplicateCount"], 1)
            self.assertEqual(dup_payload["stage"], STAGE_TERMINAL)
            self.assertEqual(dispatched, ["ldw-relay-seq-42"])

            # Verify /health and /status are redacted and non-secret.
            h_status, h_payload, _ = _http_request(h.host, h.port, "GET", "/health")
            self.assertEqual(h_status, 200)
            self.assertTrue(h_payload["ready"])
            self.assertEqual(h_payload["mode"], "loopback_only")

            s_status, s_payload, _ = _http_request(h.host, h.port, "GET", "/status")
            self.assertEqual(s_status, 200)
            s_dump = json.dumps(s_payload)
            self.assertNotIn(_TEST_HMAC_SECRET, s_dump)
            self.assertNotIn(_TEST_MASTER_SECRET.decode("ascii"), s_dump)
            self.assertNotIn("ldw-relay-seq-42", s_dump)
            self.assertNotIn(expected_ledger, s_dump)
            self.assertEqual(s_payload["counters"]["acceptedTotal"], 1)
            self.assertEqual(s_payload["counters"]["duplicatesTotal"], 1)
            self.assertEqual(s_payload["correlation"]["schema"], CORRELATION_SCHEMA)
            self.assertEqual(s_payload["correlation"]["stageCounts"]["TERMINAL"], 1)
            self.assertEqual(s_payload["correlation"]["stageCounts"]["REPLY"], 0)

    def test_security_rejections_over_http(self) -> None:
        cfg = self._make_config(max_payload_bytes=512, dispatcher_mode="none", dispatcher_allowlist=(), dispatcher_adapter_id=None)
        server = create_receiver_server(cfg, clock=lambda: self.now_value)
        with _ServerHarness(server) as h:
            env = _make_envelope(seq=10, message_id="m-10")
            body = _encode(env)

            # Bad HMAC -> 401
            st, pl, _ = _http_request(
                h.host,
                h.port,
                "POST",
                "/webhook",
                body=body,
                headers=self._signed_headers(body, secret="wrong-secret"),
            )
            self.assertEqual(st, 401)
            self.assertEqual(pl["code"], "HMAC_SIGNATURE_INVALID")

            # Stale timestamp -> 401
            st, pl, _ = _http_request(
                h.host,
                h.port,
                "POST",
                "/webhook",
                body=body,
                headers=self._signed_headers(body, ts=int(self.now_value) - 600),
            )
            self.assertEqual(st, 401)
            self.assertEqual(pl["code"], "HMAC_TIMESTAMP_SKEW")

            # Oversized body -> 413
            big_env = _make_envelope(seq=11, message_id="m-11")
            big_env["data"]["summary"] = "x" * 700  # type: ignore[index]
            big_body = _encode(big_env)
            self.assertGreater(len(big_body), 512)
            st, pl, _ = _http_request(
                h.host,
                h.port,
                "POST",
                "/webhook",
                body=big_body,
                headers=self._signed_headers(big_body),
            )
            self.assertEqual(st, 413)
            self.assertEqual(pl["code"], "PAYLOAD_TOO_LARGE")

            # Injected known_new: true -> 403
            kn_body = _encode(_make_envelope(seq=12, message_id="m-12", known_new=True))
            st, pl, _ = _http_request(
                h.host,
                h.port,
                "POST",
                "/webhook",
                body=kn_body,
                headers=self._signed_headers(kn_body),
            )
            self.assertEqual(st, 403)
            self.assertEqual(pl["code"], "EXTERNAL_KNOWN_NEW_REFUSED")

            # Malformed JSON -> 400
            bad_json = b"{not valid json"
            st, pl, _ = _http_request(
                h.host,
                h.port,
                "POST",
                "/webhook",
                body=bad_json,
                headers=self._signed_headers(bad_json),
            )
            self.assertEqual(st, 400)
            self.assertEqual(pl["code"], "INVALID_JSON")

            # Wrong HTTP methods & unknown paths
            st, pl, _ = _http_request(h.host, h.port, "GET", "/webhook")
            self.assertEqual(st, 405)
            st, pl, _ = _http_request(h.host, h.port, "POST", "/health")
            self.assertEqual(st, 405)
            st, pl, _ = _http_request(h.host, h.port, "GET", "/nope")
            self.assertEqual(st, 404)

            # Nothing was admitted or recorded.
            self.assertEqual(server.service.correlation_store.summary()["record_count"], 0)

    def test_restart_persistence_and_grokbot_pusher_interop(self) -> None:
        cfg = self._make_config(dispatcher_mode="none", dispatcher_allowlist=(), dispatcher_adapter_id=None)
        env = _make_envelope(seq=77, message_id="m-77")

        # Instance 1 receives signed delivery from actual GrokbotWebhookPusher.
        server1 = create_receiver_server(cfg, clock=lambda: self.now_value)
        with _ServerHarness(server1) as h1:
            pusher_cfg = GrokbotWebhookConfig(
                url=f"http://{h1.host}:{h1.port}/webhook",
                auth_header_name="Authorization",
                auth_header_value="Bearer synthetic-unused-token",
                enabled=True,
                hmac_secret=_TEST_HMAC_SECRET,
                max_payload_bytes=1024,
            )
            pusher = GrokbotWebhookPusher(pusher_cfg, clock=lambda: self.now_value)
            res = pusher.push_if_advanced(env)
            self.assertEqual(res.decision, "SENT")
            self.assertEqual(res.http_status, 200)

        # Instance 2 restarts from persisted JSON files and blocks replay.
        server2 = create_receiver_server(cfg, clock=lambda: self.now_value)
        with _ServerHarness(server2) as h2:
            body = _encode(env)
            st, pl, _ = _http_request(
                h2.host,
                h2.port,
                "POST",
                "/webhook",
                body=body,
                headers=self._signed_headers(body),
            )
            self.assertEqual(st, 200)
            self.assertEqual(pl["status"], "DUPLICATE")
            self.assertEqual(pl["duplicateCount"], 1)
            self.assertEqual(pl["stage"], "RECEIVED")

            st_status, s_payload, _ = _http_request(h2.host, h2.port, "GET", "/status")
            self.assertEqual(st_status, 200)
            self.assertEqual(s_payload["correlation"]["recordCount"], 1)
            self.assertEqual(s_payload["correlation"]["totalDuplicates"], 1)
            self.assertEqual(s_payload["admission"]["consumedCount"], 1)

    def test_disabled_service_and_external_proof_mode_and_dispatch_failure(self) -> None:
        # Disabled service returns 503.
        disabled_cfg = self._make_config(enabled=False, dispatcher_mode="none", dispatcher_allowlist=(), dispatcher_adapter_id=None)
        disabled_service = ReceiverEndpointService(disabled_cfg, clock=lambda: self.now_value)
        body = _encode(_make_envelope(seq=1))
        st, pl = disabled_service.handle_delivery(headers=self._signed_headers(body), raw_body=body)
        self.assertEqual(st, 503)
        self.assertEqual(pl["code"], "RECEIVER_DISABLED")

        # Strict mode without auto-issue refuses unproved new event.
        strict_cfg = self._make_config(
            correlation_path=self.root / "strict_corr.json",
            admission_path=self.root / "strict_adm.json",
            auto_issue_admission=False,
            dispatcher_mode="none",
            dispatcher_allowlist=(),
            dispatcher_adapter_id=None,
        )
        strict_service = ReceiverEndpointService(strict_cfg, clock=lambda: self.now_value)
        st, pl = strict_service.handle_delivery(headers=self._signed_headers(body), raw_body=body)
        self.assertEqual(st, 403)
        self.assertEqual(pl["code"], "ADMISSION_PROOF_REQUIRED")

        # Dispatch failure records TERMINAL=FAILED and still reaches REPLY.
        def boom(_env: dict[str, object]) -> str:
            raise RuntimeError("synthetic boom")

        fail_cfg = self._make_config(
            correlation_path=self.root / "fail_corr.json",
            admission_path=self.root / "fail_adm.json",
        )
        fail_service = ReceiverEndpointService(
            fail_cfg, dispatch_fn=boom, clock=lambda: self.now_value
        )
        st, pl = fail_service.handle_delivery(headers=self._signed_headers(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["stage"], "TERMINAL")
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")


    def test_explicit_reply_delivery_and_uncertain_dispatch_exception(self) -> None:
        cfg_ok = self._make_config()
        srv_ok = create_receiver_server(
            cfg_ok,
            dispatch_fn=lambda _env: {"status": "COMPLETED", "reply_delivered": True},
            clock=lambda: self.now_value,
        )
        with _ServerHarness(srv_ok) as h:
            env = _make_envelope(seq=90, message_id="m-90")
            body = _encode(env)
            status, payload, _ = _http_request(
                h.host, h.port, "POST", "/webhook", body=body, headers=self._signed_headers(body)
            )
            self.assertEqual(status, 200)
            self.assertEqual(payload["stage"], STAGE_REPLY)
            self.assertTrue(payload["replyDelivered"])

        def _boom(_env: dict[str, object]) -> str:
            raise RuntimeError("boom")

        env2 = _make_envelope(seq=91, message_id="m-91")
        body2 = _encode(env2)
        srv_err = create_receiver_server(
            self._make_config(),
            dispatch_fn=_boom,
            clock=lambda: self.now_value,
        )
        with _ServerHarness(srv_err) as h2:
            status, payload, _ = _http_request(
                h2.host, h2.port, "POST", "/webhook", body=body2, headers=self._signed_headers(body2)
            )
            self.assertEqual(status, 200)
            self.assertEqual(payload["stage"], STAGE_TERMINAL)
            self.assertEqual(payload["terminalStatus"], "UNCERTAIN")
            self.assertEqual(payload["dispatchOutcome"], "UNCERTAIN")
            self.assertFalse(payload["replyDelivered"])


class TestTR460ReceiverRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.now_value = 1700000000.0
        self.secret = "s" * 32

    def tearDown(self) -> None:
        self._td.cleanup()

    def _cfg(self, *, pinned: bool = True) -> ReceiverEndpointConfig:
        return ReceiverEndpointConfig(
            enabled=True,
            hmac_secret=self.secret,
            correlation_path=self.root / "corr.json",
            admission_path=self.root / "adm.json",
            admission_master_secret=b"a" * 32,
            auto_issue_admission=True,
            dispatcher_mode="pinned" if pinned else "none",
            dispatcher_allowlist=("test-tr460-adapter",) if pinned else (),
            dispatcher_adapter_id="test-tr460-adapter" if pinned else None,
        )

    def _signed(self, body: bytes) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            DEFAULT_HMAC_HEADER: compute_stripe_style_signature(body, self.secret, int(self.now_value)),
        }

    def test_ensure_persisted_refuses_recreate_and_health_fails_closed(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: self.now_value)
        body = _encode(_make_envelope(seq=1, message_id="m-1"))
        st, _ = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertTrue(cfg.correlation_path.exists())

        # Delete correlation store after initialization: must NOT recreate, /health must fail closed.
        cfg.correlation_path.unlink()
        with self.assertRaises(RelayError) as ctx:
            svc.correlation_store.ensure_persisted()
        self.assertEqual(ctx.exception.status, 503)
        self.assertEqual(ctx.exception.code, "CORRELATION_STORE_MISSING")
        self.assertFalse(cfg.correlation_path.exists())

        h = svc.health_payload()
        self.assertFalse(h["ready"])
        self.assertFalse(h["persisted"])
        self.assertFalse(h["lineageBound"])
        self.assertEqual(h["status"], "DEGRADED")

        # Subsequent delivery while store is missing MUST refuse receipt and NOT recreate file.
        body2 = _encode(_make_envelope(seq=2, message_id="m-missing"))
        st_miss, pl_miss = svc.handle_delivery(headers=self._signed(body2), raw_body=body2)
        self.assertEqual(st_miss, 503)
        self.assertEqual(pl_miss["code"], "CORRELATION_STORE_MISSING")
        self.assertFalse(cfg.correlation_path.exists())

        # Corrupt file must fail both /health AND handle_delivery closed.
        cfg.correlation_path.write_text("{not-valid-json", encoding="utf-8")
        cfg.correlation_path.chmod(0o600)
        h2 = svc.health_payload()
        self.assertFalse(h2["ready"])
        self.assertEqual(h2["status"], "DEGRADED")

        body3 = _encode(_make_envelope(seq=3, message_id="m-corrupt"))
        st_corr, pl_corr = svc.handle_delivery(headers=self._signed(body3), raw_body=body3)
        self.assertEqual(st_corr, 400)
        self.assertEqual(pl_corr["code"], "CORRELATION_CORRUPT")

    def test_none_callback_and_restart_replay_persist_uncertain(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(cfg, dispatch_fn=lambda _env: None, clock=lambda: self.now_value)
        body = _encode(_make_envelope(seq=2, message_id="m-2"))
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")
        self.assertEqual(pl["dispatchOutcome"], "UNCERTAIN")
        self.assertFalse(pl["replyDelivered"])

        # Restart service on the same persisted files and replay duplicate.
        svc2 = ReceiverEndpointService(cfg, dispatch_fn=lambda _env: {"status": "COMPLETED", "reply_delivered": True}, clock=lambda: self.now_value)
        st2, pl2 = svc2.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st2, 200)
        self.assertTrue(pl2["duplicate"])
        self.assertEqual(pl2["terminalStatus"], "UNCERTAIN")
        self.assertEqual(pl2["dispatchOutcome"], "UNCERTAIN")

    def test_uncertain_disposition_and_monotonic_reconciliation(self) -> None:
        from receiver_correlation import RECOVERY_POST_DISPATCH_UNCERTAIN, STAGE_REPLY, STAGE_TERMINAL

        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: None,
            reconciliation_secret="test-reconciliation-secret-tr460",
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=4, message_id="m-uncertain-reconcile")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")
        self.assertEqual(pl["stage"], STAGE_TERMINAL)

        # Recovery state must be durably UNCERTAIN (not generic TERMINAL).
        rec = svc.correlation_store.evaluate_recovery_state(event_id, sender_dispatched=True)
        self.assertEqual(rec["classification"], RECOVERY_POST_DISPATCH_UNCERTAIN)
        self.assertTrue(rec.get("requires_reconciliation"))
        self.assertFalse(rec["safe_to_blind_retry"])

        # Advancing UNCERTAIN straight to STAGE_REPLY must be refused.
        with self.assertRaises(RelayError) as ctx:
            svc.correlation_store.advance_stage(event_id, STAGE_REPLY)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "CORRELATION_UNCERTAIN_REQUIRES_RECONCILIATION")

        # Forged/freeform-only authority label without valid HMAC evidence must fail closed.
        with self.assertRaises(RelayError) as ctx_auth:
            svc.reconcile_uncertain_event(
                event_id,
                resolved_status="COMPLETED",
                authority_id="operator:eddie",
                evidence_mac="0" * 64,
                reply_delivered=False,
            )
        self.assertEqual(ctx_auth.exception.status, 403)
        self.assertEqual(ctx_auth.exception.code, "CORRELATION_RECONCILIATION_UNAUTHENTICATED")

        # Clock regression during reconciliation must fail closed even with valid MAC.
        earlier = self.now_value - 10.0
        svc_back = ReceiverEndpointService(
            self._cfg(pinned=False),
            reconciliation_secret="test-reconciliation-secret-tr460",
            clock=lambda: earlier,
        )
        mac_back = svc_back.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        with self.assertRaises(RelayError) as ctx2:
            svc_back.reconcile_uncertain_event(
                event_id,
                resolved_status="COMPLETED",
                authority_id="operator:eddie",
                evidence_mac=mac_back,
                reply_delivered=False,
            )
        self.assertEqual(ctx2.exception.status, 409)
        self.assertEqual(ctx2.exception.code, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")

        # Authenticated monotonic reconciliation WITHOUT reply_delivered leaves stage at TERMINAL.
        later = self.now_value + 5.0
        svc_ok = ReceiverEndpointService(
            self._cfg(pinned=False),
            reconciliation_secret="test-reconciliation-secret-tr460",
            clock=lambda: later,
        )
        mac_ok = svc_ok.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        res = svc_ok.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac_ok,
            reply_delivered=False,
        )
        self.assertEqual(res["status"], "RECONCILED")
        self.assertEqual(res["stage"], STAGE_TERMINAL)
        self.assertEqual(res["terminalStatus"], "COMPLETED")
        self.assertFalse(res["replyDelivered"])

        # MAC bound to reply_delivered=False cannot be replayed with reply_delivered=True.
        # And second reconciliation must be refused (monotonic, no regression).
        mac_failed = svc_ok.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="FAILED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        with self.assertRaises(RelayError) as ctx3:
            svc_ok.reconcile_uncertain_event(
                event_id,
                resolved_status="FAILED",
                authority_id="operator:eddie",
                evidence_mac=mac_failed,
            )
        self.assertEqual(ctx3.exception.status, 409)
        self.assertEqual(ctx3.exception.code, "CORRELATION_NOT_UNCERTAIN")

    def test_uncertain_atomic_reply_and_reload_envelope_and_unhashable_callback(self) -> None:
        from receiver_correlation import STAGE_REPLY

        cfg = self._cfg()
        # Unhashable status returned from callback must map cleanly to UNCERTAIN (never TypeError).
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": ["unhashable"], "reply_delivered": True},
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=5, message_id="m-unhashable")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")

        # Atomic reconciliation + STAGE_REPLY commit with bound evidence MAC.
        later = self.now_value + 10.0
        svc2 = ReceiverEndpointService(
            self._cfg(pinned=False),
            reconciliation_secret="test-reconciliation-secret-tr460",
            clock=lambda: later,
        )
        mac_reply = svc2.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=True,
        )
        res = svc2.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac_reply,
            reply_delivered=True,
        )
        self.assertEqual(res["stage"], STAGE_REPLY)
        self.assertEqual(res["terminalStatus"], "COMPLETED")
        self.assertTrue(res["replyDelivered"])

        # Corrupt persisted reconciled_at > updated_at -> reload must fail closed.
        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        for rec in raw_doc["records"].values():
            rec["reconciled_at"] = rec["updated_at"] + 100.0
        cfg.correlation_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cfg.correlation_path.chmod(0o600)
        with self.assertRaises(RelayError) as ctx:
            svc2.correlation_store.verify_integrity()
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "CORRELATION_RECONCILIATION_INVALID")


    def test_tr463_reply_delivered_derived_from_stage_including_duplicate_readback(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "FAILED", "reply_delivered": True},
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=6, message_id="m-failed-raw-reply")
        body = _encode(env)
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "FAILED")
        self.assertFalse(pl["replyDelivered"])

        # Duplicate replay and restart readback must also report replyDelivered=False.
        svc_restart = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: self.now_value + 1.0)
        st_dup, pl_dup = svc_restart.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st_dup, 200)
        self.assertTrue(pl_dup["duplicate"])
        self.assertEqual(pl_dup["terminalStatus"], "FAILED")
        self.assertFalse(pl_dup["replyDelivered"])

        # UNCERTAIN callback with raw reply_delivered=True must also return replyDelivered=False.
        env_u = _make_envelope(seq=7, message_id="m-uncertain-raw-reply")
        body_u = _encode(env_u)
        svc_u = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": True},
            clock=lambda: self.now_value + 2.0,
        )
        st_u, pl_u = svc_u.handle_delivery(headers=self._signed(body_u), raw_body=body_u)
        self.assertEqual(st_u, 200)
        self.assertEqual(pl_u["terminalStatus"], "UNCERTAIN")
        self.assertFalse(pl_u["replyDelivered"])
        st_u_dup, pl_u_dup = svc_restart.handle_delivery(headers=self._signed(body_u), raw_body=body_u)
        self.assertEqual(st_u_dup, 200)
        self.assertTrue(pl_u_dup["duplicate"])
        self.assertFalse(pl_u_dup["replyDelivered"])

    def test_tr463_reply_stage_timestamp_before_reconciled_at_refused(self) -> None:
        from receiver_correlation import STAGE_REPLY

        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=8, message_id="m-ts-reconcile")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")

        # Reconcile at t + 20 without committing STAGE_REPLY yet.
        reconcile_time = self.now_value + 20.0
        svc_rec = ReceiverEndpointService(
            self._cfg(pinned=False),
            reconciliation_secret="test-reconciliation-secret-tr463",
            clock=lambda: reconcile_time,
        )
        mac = svc_rec.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        svc_rec.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac,
            reply_delivered=False,
        )

        # Clock sample between TERMINAL (t) and reconciled_at (t+20) must be refused.
        mid_time = self.now_value + 10.0
        svc_mid = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: mid_time)
        with self.assertRaises(RelayError) as ctx:
            svc_mid.correlation_store.advance_stage(event_id, STAGE_REPLY)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "CORRELATION_STAGE_TIMESTAMP_REGRESSION")

        # Clock sample >= reconciled_at succeeds.
        svc_ok = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: reconcile_time + 1.0)
        rec = svc_ok.correlation_store.advance_stage(event_id, STAGE_REPLY)
        self.assertEqual(rec.stage, STAGE_REPLY)

    def test_tr463_separate_reconciliation_secret_and_authority_allowlist(self) -> None:
        cfg = self._cfg()
        # Reusing delivery HMAC secret must be refused.
        with self.assertRaises(RelayError) as ctx_reuse:
            ReceiverEndpointService(self._cfg(pinned=False), reconciliation_secret=cfg.hmac_secret)
        self.assertEqual(ctx_reuse.exception.status, 400)
        self.assertEqual(ctx_reuse.exception.code, "RECONCILIATION_SECRET_REUSE_REFUSED")

        # Empty or CR/LF secret must be refused.
        for bad_secret in ("", "bad\nsecret", "bad\rsecret"):
            with self.assertRaises(RelayError) as ctx_bad:
                ReceiverEndpointService(self._cfg(pinned=False), reconciliation_secret=bad_secret)
            self.assertEqual(ctx_bad.exception.status, 400)
            self.assertEqual(ctx_bad.exception.code, "INVALID_RECONCILIATION_SECRET")

        # Deliver an UNCERTAIN event.
        env = _make_envelope(seq=9, message_id="m-sep-secret")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        svc_delivery = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            allow_delivery_secret_fallback=True,
            clock=lambda: self.now_value,
        )
        st, pl = svc_delivery.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")

        # MAC computed with delivery secret must be rejected when separate secret is configured.
        sep_secret = "independent-operator-reconciliation-key-2026"
        svc_sep = ReceiverEndpointService(
            self._cfg(pinned=False),
            reconciliation_secret=sep_secret,
            clock=lambda: self.now_value + 5.0,
        )
        delivery_mac = svc_delivery.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        with self.assertRaises(RelayError) as ctx_unauth:
            svc_sep.reconcile_uncertain_event(
                event_id,
                resolved_status="COMPLETED",
                authority_id="operator:eddie",
                evidence_mac=delivery_mac,
                reply_delivered=False,
            )
        self.assertEqual(ctx_unauth.exception.status, 403)
        self.assertEqual(ctx_unauth.exception.code, "CORRELATION_RECONCILIATION_UNAUTHENTICATED")

        # Freeform authority_id with spaces must be refused.
        sep_mac = svc_sep.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        with self.assertRaises(RelayError) as ctx_auth:
            svc_sep.reconcile_uncertain_event(
                event_id,
                resolved_status="COMPLETED",
                authority_id="Eddie approved manually",
                evidence_mac=sep_mac,
                reply_delivered=False,
            )
        self.assertEqual(ctx_auth.exception.status, 400)
        self.assertEqual(ctx_auth.exception.code, "CORRELATION_RECONCILIATION_AUTHORITY_INVALID")

        # Valid separate-secret MAC succeeds and persists reconciliation_verified=True.
        res = svc_sep.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=sep_mac,
            reply_delivered=False,
        )
        self.assertEqual(res["status"], "RECONCILED")
        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        for rec in raw_doc["records"].values():
            self.assertTrue(rec["reconciliation_verified"])

    def test_tr463_legacy_record_missing_digest_marks_unverified_and_rejects_spaces(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            reconciliation_secret="test-reconciliation-secret-legacy",
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=10, message_id="m-legacy-digest")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, _pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)

        mac = svc.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        svc.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac,
            reply_delivered=False,
        )

        # Strip reconciliation_digest and reconciliation_verified to simulate a legacy record.
        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        for rec in raw_doc["records"].values():
            rec.pop("reconciliation_digest", None)
            rec.pop("reconciliation_verified", None)
        cfg.correlation_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cfg.correlation_path.chmod(0o600)

        svc_reload = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: self.now_value + 5.0)
        svc_reload.correlation_store.verify_integrity()
        loaded = list(svc_reload.correlation_store._records.values())[0]
        self.assertFalse(loaded["reconciliation_verified"])

        # Corrupt reconciled_by with spaces -> reload must fail closed.
        for rec in raw_doc["records"].values():
            rec["reconciled_by"] = "operator eddie freeform"
        cfg.correlation_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cfg.correlation_path.chmod(0o600)
        with self.assertRaises(RelayError) as ctx:
            svc_reload.correlation_store.verify_integrity()
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "CORRELATION_RECONCILIATION_INVALID")

    def test_tr464_omitted_reconciliation_secret_fails_closed_by_default(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=11, message_id="m-default-fail-closed")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, pl = svc.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)
        self.assertEqual(pl["terminalStatus"], "UNCERTAIN")

        # Without reconciliation_secret (or explicit allow_delivery_secret_fallback=True),
        # both MAC generation and reconciliation must fail closed.
        with self.assertRaises(RelayError) as ctx_mac:
            svc.compute_reconciliation_evidence_mac(
                event_id,
                resolved_status="COMPLETED",
                authority_id="operator:eddie",
            )
        self.assertEqual(ctx_mac.exception.status, 403)
        self.assertEqual(ctx_mac.exception.code, "RECONCILIATION_SECRET_REQUIRED")

        with self.assertRaises(RelayError) as ctx_rec:
            svc.reconcile_uncertain_event(
                event_id,
                resolved_status="COMPLETED",
                authority_id="operator:eddie",
                evidence_mac="0" * 64,
            )
        self.assertEqual(ctx_rec.exception.status, 403)
        self.assertEqual(ctx_rec.exception.code, "RECONCILIATION_SECRET_REQUIRED")

    def test_tr464_fallback_and_legacy_digest_marked_unverified_in_recovery_output(self) -> None:
        cfg = self._cfg()
        svc_fb = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            allow_delivery_secret_fallback=True,
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=12, message_id="m-fb-unverified")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        st, _pl = svc_fb.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st, 200)

        mac_fb = svc_fb.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        res_fb = svc_fb.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac_fb,
            reply_delivered=False,
        )
        self.assertEqual(res_fb["reconciliationKeyScope"], "DELIVERY_SECRET_FALLBACK")
        self.assertFalse(res_fb["reconciliationVerified"])

        rec_state = svc_fb.correlation_store.evaluate_recovery_state(event_id, sender_dispatched=True)
        self.assertFalse(rec_state["reconciliation_verified"])
        self.assertEqual(rec_state["reconciliation_key_scope"], "DELIVERY_SECRET_FALLBACK")
        self.assertTrue(rec_state["reconciliation_unverified_legacy"])

        # Legacy digest-present record lacking reconciliation_key_scope must ALSO be
        # labeled reconciliation_verified=False and LEGACY_UNKNOWN in reload and recovery output.
        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        for rec in raw_doc["records"].values():
            self.assertIn("reconciliation_digest", rec)
            rec.pop("reconciliation_key_scope", None)
            rec.pop("reconciliation_verified", None)
        cfg.correlation_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cfg.correlation_path.chmod(0o600)

        svc_reload = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: self.now_value + 5.0)
        legacy_state = svc_reload.correlation_store.evaluate_recovery_state(event_id, sender_dispatched=True)
        self.assertFalse(legacy_state["reconciliation_verified"])
        self.assertEqual(legacy_state["reconciliation_key_scope"], "LEGACY_UNKNOWN")
        self.assertTrue(legacy_state["reconciliation_unverified_legacy"])

    def test_tr464_separate_secret_recovery_output_marks_verified(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            reconciliation_secret="separate-operator-key-tr464",
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=13, message_id="m-sep-verified")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        svc.handle_delivery(headers=self._signed(body), raw_body=body)
        mac = svc.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=False,
        )
        res = svc.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac,
            reply_delivered=False,
        )
        self.assertEqual(res["reconciliationKeyScope"], "SEPARATE_SECRET")
        self.assertTrue(res["reconciliationVerified"])
        state = svc.correlation_store.evaluate_recovery_state(event_id, sender_dispatched=True)
        self.assertTrue(state["reconciliation_verified"])
        self.assertEqual(state["reconciliation_key_scope"], "SEPARATE_SECRET")
        self.assertNotIn("reconciliation_unverified_legacy", state)

    def test_tr465_historical_464_record_migrates_without_discarding_evidence(self) -> None:
        cfg = self._cfg()
        svc = ReceiverEndpointService(
            cfg,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            reconciliation_secret="separate-operator-key-tr465",
            clock=lambda: self.now_value,
        )
        env = _make_envelope(seq=14, message_id="m-hist-464")
        body = _encode(env)
        _parsed_env, event_id, _seq = parse_and_validate_webhook_json(body)
        svc.handle_delivery(headers=self._signed(body), raw_body=body)
        mac = svc.compute_reconciliation_evidence_mac(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=True,
        )
        svc.reconcile_uncertain_event(
            event_id,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac,
            reply_delivered=True,
        )

        # Simulate historical #464 record: digest present, reconciliation_verified=True,
        # NO reconciliation_key_scope.
        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        saved_digest = None
        saved_reconciled_at = None
        saved_reconciled_by = None
        for rec in raw_doc["records"].values():
            saved_digest = rec["reconciliation_digest"]
            saved_reconciled_at = rec["reconciled_at"]
            saved_reconciled_by = rec["reconciled_by"]
            rec.pop("reconciliation_key_scope", None)
            rec["reconciliation_verified"] = True
        cfg.correlation_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cfg.correlation_path.chmod(0o600)

        svc_reload = ReceiverEndpointService(self._cfg(pinned=False), clock=lambda: self.now_value + 5.0)
        svc_reload.correlation_store.verify_integrity()
        loaded = list(svc_reload.correlation_store._records.values())[0]
        self.assertEqual(loaded["reconciliation_key_scope"], "LEGACY_UNKNOWN")
        self.assertFalse(loaded["reconciliation_verified"])
        self.assertEqual(loaded["reconciliation_digest"], saved_digest)
        self.assertEqual(loaded["reconciled_at"], saved_reconciled_at)
        self.assertEqual(loaded["reconciled_by"], saved_reconciled_by)

        # Duplicate HTTP replay must surface migrated provenance fields.
        st_dup, pl_dup = svc_reload.handle_delivery(headers=self._signed(body), raw_body=body)
        self.assertEqual(st_dup, 200)
        self.assertTrue(pl_dup["duplicate"])
        self.assertEqual(pl_dup["reconciliationKeyScope"], "LEGACY_UNKNOWN")
        self.assertFalse(pl_dup["reconciliationVerified"])
        self.assertTrue(pl_dup["reconciliationUnverifiedLegacy"])

    def test_tr465_tombstone_preserves_reconciliation_provenance(self) -> None:
        from receiver_correlation import ReceiverCorrelationStore

        cfg = self._cfg()
        store = ReceiverCorrelationStore(
            cfg.correlation_path,
            max_records=1,
            max_tombstones=10,
            tombstone_ttl_s=60.0,
            clock=lambda: self.now_value,
        )
        svc = ReceiverEndpointService(
            cfg,
            correlation_store=store,
            dispatch_fn=lambda _env: {"status": "UNCERTAIN", "reply_delivered": False},
            allow_delivery_secret_fallback=True,
            clock=lambda: self.now_value,
        )
        env1 = _make_envelope(seq=15, message_id="m-tomb-prov-1")
        body1 = _encode(env1)
        _p1, eid1, _s1 = parse_and_validate_webhook_json(body1)
        svc.handle_delivery(headers=self._signed(body1), raw_body=body1)
        mac1 = svc.compute_reconciliation_evidence_mac(
            eid1,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            reply_delivered=True,
        )
        svc.reconcile_uncertain_event(
            eid1,
            resolved_status="COMPLETED",
            authority_id="operator:eddie",
            evidence_mac=mac1,
            reply_delivered=True,
        )

        # Inserting a second event evicts the completed first event into a tombstone.
        env2 = _make_envelope(seq=16, message_id="m-tomb-prov-2")
        body2 = _encode(env2)
        svc.handle_delivery(headers=self._signed(body2), raw_body=body2)

        raw_doc = json.loads(cfg.correlation_path.read_text(encoding="utf-8"))
        self.assertEqual(len(raw_doc["tombstones"]), 1)
        tomb = list(raw_doc["tombstones"].values())[0]
        self.assertEqual(tomb["reconciliation_key_scope"], "DELIVERY_SECRET_FALLBACK")
        self.assertFalse(tomb["reconciliation_verified"])
        self.assertTrue(tomb["reconciliation_unverified_legacy"])

        # Recovery state readback after reload from tombstoned record preserves provenance.
        store_reload = ReceiverCorrelationStore(
            cfg.correlation_path,
            max_records=1,
            max_tombstones=10,
            tombstone_ttl_s=60.0,
            clock=lambda: self.now_value + 1.0,
        )
        state = store_reload.evaluate_recovery_state(eid1, sender_dispatched=True)
        self.assertEqual(state["reconciliation_key_scope"], "DELIVERY_SECRET_FALLBACK")
        self.assertFalse(state["reconciliation_verified"])
        self.assertTrue(state["reconciliation_unverified_legacy"])

if __name__ == "__main__":
    unittest.main()


class TestPR469LauncherWiring(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _provision(self, name: str) -> tuple[Path, str]:
        path = self.root / name
        provision_secret_file(path)
        return path, read_secret_file(path)

    def test_provision_secret_file_exclusive_0600_zero_stdout(self) -> None:
        import io
        from contextlib import redirect_stdout

        target = self.root / "new.secret"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = receiver_main(["--provision-secret-file", str(target)])
        self.assertEqual(rc, 0)
        secret_val = read_secret_file(target)
        out = buf.getvalue()
        self.assertNotIn(secret_val, out)
        self.assertIn('"provisioned": true', out)
        if os.name == "posix":
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)
        # Exclusive create refuses overwrite
        with self.assertRaises(RelayError) as ctx:
            provision_secret_file(target)
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "SECRET_FILE_EXISTS")

    def test_secret_file_wiring_and_collision_rejection(self) -> None:
        hmac_p, hmac_s = self._provision("hmac.secret")
        adm_p, adm_s = self._provision("adm.secret")
        rec_p, rec_s = self._provision("rec.secret")
        corr_p = self.root / "corr.json"
        adm_store_p = self.root / "adm.json"

        env = {
            "CREWSTEW_RECEIVER_HMAC_SECRET_FILE": str(hmac_p),
            "CREWSTEW_ADMISSION_MASTER_SECRET_FILE": str(adm_p),
            "CREWSTEW_RECONCILIATION_SECRET_FILE": str(rec_p),
            "CREWSTEW_CORRELATION_PATH": str(corr_p),
            "CREWSTEW_ADMISSION_PATH": str(adm_store_p),
        }
        cfg = ReceiverEndpointConfig.from_mapping(env)
        self.assertEqual(cfg.hmac_secret, hmac_s)
        self.assertEqual(cfg.admission_master_secret, adm_s.encode("utf-8"))
        self.assertEqual(cfg.reconciliation_secret, rec_s)
        self.assertNotIn(rec_s, repr(cfg))

        # Alias: same secret file inode reused across two keys -> SECRET_FILE_ALIAS_REFUSED
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_RECONCILIATION_SECRET_FILE": str(hmac_p)})
        self.assertEqual(ctx.exception.code, "SECRET_FILE_ALIAS_REFUSED")

        # Distinct files with equal secret content -> content collision refused
        hmac_dup_p = self.root / "hmac_dup.secret"
        hmac_dup_p.write_text(hmac_s + "\n", encoding="utf-8")
        os.chmod(hmac_dup_p, 0o600)
        adm_dup_p = self.root / "adm_dup.secret"
        adm_dup_p.write_text(adm_s + "\n", encoding="utf-8")
        os.chmod(adm_dup_p, 0o600)

        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_RECONCILIATION_SECRET_FILE": str(hmac_dup_p)})
        self.assertEqual(ctx.exception.code, "RECONCILIATION_SECRET_REUSE_REFUSED")

        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_RECONCILIATION_SECRET_FILE": str(adm_dup_p)})
        self.assertEqual(ctx.exception.code, "RECONCILIATION_SECRET_REUSE_REFUSED")

        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_ADMISSION_MASTER_SECRET_FILE": str(hmac_dup_p)})
        self.assertEqual(ctx.exception.code, "SECRET_COLLISION_REFUSED")

        # Missing admission master secret fails closed
        env_no_adm = dict(env)
        del env_no_adm["CREWSTEW_ADMISSION_MASTER_SECRET_FILE"]
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping(env_no_adm)
        self.assertEqual(ctx.exception.code, "INVALID_ADMISSION_SECRET")

        # Missing correlation/admission paths fail closed
        env_no_corr = dict(env)
        del env_no_corr["CREWSTEW_CORRELATION_PATH"]
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping(env_no_corr)
        self.assertEqual(ctx.exception.code, "MISSING_CORRELATION_PATH")

        # Overlapping store paths fail closed
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_ADMISSION_PATH": str(corr_p)})
        self.assertEqual(ctx.exception.code, "STORE_PATH_OVERLAP_REFUSED")

        # Loose permissions on secret file fail closed on POSIX
        if os.name == "posix":
            os.chmod(rec_p, 0o644)
            with self.assertRaises(RelayError) as ctx:
                ReceiverEndpointConfig.from_mapping(env)
            self.assertEqual(ctx.exception.code, "INVALID_RECONCILIATION_SECRET_FILE")
            os.chmod(rec_p, 0o600)

        # Symlink store path fails closed on POSIX
        if hasattr(os, "symlink"):
            link_p = self.root / "corr_link.json"
            os.symlink(corr_p, link_p)
            with self.assertRaises(RelayError) as ctx:
                ReceiverEndpointConfig.from_mapping({**env, "CREWSTEW_CORRELATION_PATH": str(link_p)})
            self.assertEqual(ctx.exception.code, "INVALID_CORRELATION_PATH")

    def test_create_receiver_server_reconciliation_secret_and_dispatcher_lifecycle(self) -> None:
        import hashlib
        import hmac
        from receiver_correlation import STAGE_ACK
        hmac_p, hmac_s = self._provision("hmac.secret")
        adm_p, adm_s = self._provision("adm.secret")
        rec_p, rec_s = self._provision("rec.secret")
        cfg = ReceiverEndpointConfig(
            hmac_secret=hmac_s,
            correlation_path=self.root / "corr.json",
            admission_path=self.root / "adm.json",
            admission_master_secret=adm_s.encode("utf-8"),
            enabled=True,
            room_id="pilot-room",
            lineage_epoch="epoch-469",
            dispatcher_mode="pinned",
            dispatcher_allowlist=("synthetic-pinned-adapter",),
            dispatcher_adapter_id="synthetic-pinned-adapter",
        )
        # Separate reconciliation_secret wired explicitly through create_receiver_server()
        seen: list[str] = []

        def pinned_dispatch(envelope: dict[str, object]) -> dict[str, object]:
            seen.append(str(envelope["eventId"]))
            return {"status": "COMPLETED", "reply_delivered": True}

        server = create_receiver_server(
            cfg,
            dispatch_fn=pinned_dispatch,
            reconciliation_secret=rec_s,
            clock=lambda: 1766400000.0,
        )
        try:
            st = server.service.status_payload()
            self.assertEqual(st["configuredReconciliationKeyScope"], "SEPARATE_SECRET")
            self.assertEqual(st["dispatcherStatus"], "PINNED")
            body = _encode(_make_envelope(seq=99, message_id="m-99"))
            sig = f"t=1766400000,v1={hmac.new(hmac_s.encode('utf-8'), b'1766400000.' + body, hashlib.sha256).hexdigest()}"
            code, resp = server.service.handle_delivery(
                headers={"X-LDW-Relay-Signature": sig},
                raw_body=body,
            )
            self.assertEqual(code, 200)
            self.assertEqual(resp["stage"], STAGE_REPLY)
            self.assertTrue(resp["replyDelivered"])
            self.assertEqual(seen, ["ldw-relay-seq-99"])

            # Exact-ID replay does not re-execute dispatcher
            dup_code, dup_resp = server.service.handle_delivery(
                headers={"X-LDW-Relay-Signature": sig},
                raw_body=body,
            )
            self.assertEqual(dup_code, 200)
            self.assertEqual(dup_resp["status"], "DUPLICATE")
            self.assertEqual(dup_resp["stage"], STAGE_REPLY)
            self.assertEqual(seen, ["ldw-relay-seq-99"])
        finally:
            server.server_close()

        # Without dispatcher, reports NO_DISPATCHER / UNCONFIGURED instead of execution
        cfg_no_disp = ReceiverEndpointConfig(
            hmac_secret=hmac_s,
            correlation_path=self.root / "corr2.json",
            admission_path=self.root / "adm2.json",
            admission_master_secret=adm_s.encode("utf-8"),
            enabled=True,
            auto_advance_stages=True,
        )
        s2 = create_receiver_server(cfg_no_disp, clock=lambda: 1766400000.0)
        try:
            self.assertEqual(s2.service.status_payload()["dispatcherStatus"], "NO_DISPATCHER")
            body2 = _encode(_make_envelope(seq=100, message_id="m-100"))
            sig2 = f"t=1766400000,v1={hmac.new(hmac_s.encode('utf-8'), b'1766400000.' + body2, hashlib.sha256).hexdigest()}"
            c2, r2 = s2.service.handle_delivery(
                headers={"X-LDW-Relay-Signature": sig2},
                raw_body=body2,
            )
            self.assertEqual(c2, 200)
            self.assertEqual(r2["stage"], STAGE_ACK)
            self.assertEqual(r2["dispatchOutcome"], "NO_DISPATCHER")
            self.assertFalse(r2["replyDelivered"])
        finally:
            s2.server_close()

    def test_cli_check_config_with_secret_files_and_serve_requires_dispatcher_or_poll_only(self) -> None:
        import io
        from contextlib import redirect_stdout

        hmac_p, _ = self._provision("hmac.secret")
        adm_p, _ = self._provision("adm.secret")
        rec_p, rec_s = self._provision("rec.secret")
        env_file = self.root / "receiver.env"
        env_file.write_text(
            f"CREWSTEW_RECEIVER_HMAC_SECRET_FILE={hmac_p}\n"
            "CREWSTEW_RECEIVER_ENABLED=1\n",
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = receiver_main(
                [
                    "--env-file",
                    str(env_file),
                    "--admission-master-secret-file",
                    str(adm_p),
                    "--reconciliation-secret-file",
                    str(rec_p),
                    "--correlation-path",
                    str(self.root / "corr.json"),
                    "--admission-path",
                    str(self.root / "adm.json"),
                    "--check-config",
                ]
            )
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertNotIn(rec_s, out)
        parsed = json.loads(out)
        self.assertEqual(parsed["configuredReconciliationKeyScope"], "SEPARATE_SECRET")
        self.assertEqual(parsed["dispatcherMode"], "none")

        # --serve without --poll-only fails closed (DISPATCHER_REQUIRED)
        rc_serve = receiver_main(
            [
                "--env-file",
                str(env_file),
                "--admission-master-secret-file",
                str(adm_p),
                "--reconciliation-secret-file",
                str(rec_p),
                "--correlation-path",
                str(self.root / "corr.json"),
                "--admission-path",
                str(self.root / "adm.json"),
                "--opt-in",
                RECEIVER_OPT_IN_TOKEN,
                "--serve",
            ]
        )
        self.assertEqual(rc_serve, 2)


class TestPR470Residuals(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _provision(self, name: str) -> tuple[Path, str]:
        path = self.root / name
        provision_secret_file(path)
        return path, read_secret_file(path)

    def test_dispatcher_mode_x_binding_negative_matrix(self) -> None:
        _, hmac_s = self._provision("hmac.secret")
        _, adm_s = self._provision("adm.secret")
        corr_p = self.root / "corr.json"
        adm_store_p = self.root / "adm.json"
        dummy_fn = lambda _env: "COMPLETED"

        # 1. none + callback -> DISPATCHER_MODE_CONFLICT (before store creation)
        cfg_none = ReceiverEndpointConfig(
            hmac_secret=hmac_s,
            correlation_path=corr_p,
            admission_path=adm_store_p,
            admission_master_secret=adm_s.encode("utf-8"),
            enabled=True,
            dispatcher_mode="none",
        )
        with self.assertRaises(RelayError) as ctx:
            create_receiver_server(cfg_none, dispatch_fn=dummy_fn)
        self.assertEqual(ctx.exception.code, "DISPATCHER_MODE_CONFLICT")
        self.assertFalse(corr_p.exists())
        self.assertFalse(adm_store_p.exists())

        # 2. poll_only + callback -> DISPATCHER_MODE_CONFLICT (before store creation)
        cfg_poll = ReceiverEndpointConfig(
            hmac_secret=hmac_s,
            correlation_path=corr_p,
            admission_path=adm_store_p,
            admission_master_secret=adm_s.encode("utf-8"),
            enabled=True,
            dispatcher_mode="poll_only",
        )
        with self.assertRaises(RelayError) as ctx:
            create_receiver_server(cfg_poll, dispatch_fn=dummy_fn)
        self.assertEqual(ctx.exception.code, "DISPATCHER_MODE_CONFLICT")
        self.assertFalse(corr_p.exists())
        self.assertFalse(adm_store_p.exists())

        # 3. none + adapter_id -> DISPATCHER_MODE_CONFLICT
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig(
                hmac_secret=hmac_s,
                correlation_path=corr_p,
                admission_path=adm_store_p,
                admission_master_secret=adm_s.encode("utf-8"),
                dispatcher_mode="none",
                dispatcher_adapter_id="some-adapter",
            )
        self.assertEqual(ctx.exception.code, "DISPATCHER_MODE_CONFLICT")

        # 4. pinned without allowlist -> DISPATCHER_ALLOWLIST_REQUIRED
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig(
                hmac_secret=hmac_s,
                correlation_path=corr_p,
                admission_path=adm_store_p,
                admission_master_secret=adm_s.encode("utf-8"),
                dispatcher_mode="pinned",
            )
        self.assertEqual(ctx.exception.code, "DISPATCHER_ALLOWLIST_REQUIRED")

        # 5. pinned with allowlist but no adapter_id -> DISPATCHER_ADAPTER_REQUIRED
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig(
                hmac_secret=hmac_s,
                correlation_path=corr_p,
                admission_path=adm_store_p,
                admission_master_secret=adm_s.encode("utf-8"),
                dispatcher_mode="pinned",
                dispatcher_allowlist=("adapter-a",),
            )
        self.assertEqual(ctx.exception.code, "DISPATCHER_ADAPTER_REQUIRED")

        # 6. pinned with non-allowlisted adapter_id -> DISPATCHER_ADAPTER_NOT_ALLOWLISTED
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig(
                hmac_secret=hmac_s,
                correlation_path=corr_p,
                admission_path=adm_store_p,
                admission_master_secret=adm_s.encode("utf-8"),
                dispatcher_mode="pinned",
                dispatcher_allowlist=("adapter-a",),
                dispatcher_adapter_id="adapter-evil",
            )
        self.assertEqual(ctx.exception.code, "DISPATCHER_ADAPTER_NOT_ALLOWLISTED")

        # 7. pinned with valid config but missing callable -> DISPATCHER_REQUIRED
        cfg_pinned = ReceiverEndpointConfig(
            hmac_secret=hmac_s,
            correlation_path=corr_p,
            admission_path=adm_store_p,
            admission_master_secret=adm_s.encode("utf-8"),
            enabled=True,
            dispatcher_mode="pinned",
            dispatcher_allowlist=("adapter-a",),
            dispatcher_adapter_id="adapter-a",
        )
        with self.assertRaises(RelayError) as ctx:
            create_receiver_server(cfg_pinned, dispatch_fn=None)
        self.assertEqual(ctx.exception.code, "DISPATCHER_REQUIRED")
        self.assertFalse(corr_p.exists())

        # 8. pinned with mismatched runtime adapter id -> DISPATCHER_ADAPTER_MISMATCH
        with self.assertRaises(RelayError) as ctx:
            create_receiver_server(
                cfg_pinned,
                dispatch_fn=dummy_fn,
                dispatch_adapter_id="adapter-b",
            )
        self.assertEqual(ctx.exception.code, "DISPATCHER_ADAPTER_MISMATCH")
        self.assertFalse(corr_p.exists())

        # 9. poll_only status is strictly POLL_ONLY, never PINNED
        srv_poll = create_receiver_server(cfg_poll)
        try:
            self.assertEqual(srv_poll.service.status_payload()["dispatcherStatus"], "POLL_ONLY")
        finally:
            srv_poll.server_close()

    def test_exact_0600_mode_parent_chain_and_hardlink_inode_alias_checks(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX mode/inode checks only")
        hmac_p, _ = self._provision("hmac.secret")
        adm_p, _ = self._provision("adm.secret")
        rec_p, _ = self._provision("rec.secret")
        corr_p = self.root / "corr.json"
        adm_store_p = self.root / "adm.json"
        base_env = {
            "CREWSTEW_RECEIVER_HMAC_SECRET_FILE": str(hmac_p),
            "CREWSTEW_ADMISSION_MASTER_SECRET_FILE": str(adm_p),
            "CREWSTEW_RECONCILIATION_SECRET_FILE": str(rec_p),
            "CREWSTEW_CORRELATION_PATH": str(corr_p),
            "CREWSTEW_ADMISSION_PATH": str(adm_store_p),
        }

        # Exact 0600 rejects 0400 and 0700 (not just mode & 0o077)
        for bad_mode in (0o400, 0o700, 0o640, 0o644):
            os.chmod(rec_p, bad_mode)
            with self.assertRaises(RelayError) as ctx:
                ReceiverEndpointConfig.from_mapping(base_env)
            self.assertEqual(ctx.exception.code, "INVALID_RECONCILIATION_SECRET_FILE")
        os.chmod(rec_p, 0o600)

        # Hard link inode alias across two secret files rejected
        rec_hardlink = self.root / "rec_hardlink.secret"
        os.link(hmac_p, rec_hardlink)
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping(
                {**base_env, "CREWSTEW_RECONCILIATION_SECRET_FILE": str(rec_hardlink)}
            )
        self.assertEqual(ctx.exception.code, "SECRET_FILE_ALIAS_REFUSED")

        # Hard link inode alias across store files rejected
        corr_p.write_text("{}", encoding="utf-8")
        os.chmod(corr_p, 0o600)
        os.link(corr_p, adm_store_p)
        with self.assertRaises(RelayError) as ctx:
            ReceiverEndpointConfig.from_mapping(base_env)
        self.assertEqual(ctx.exception.code, "STORE_PATH_OVERLAP_REFUSED")
        adm_store_p.unlink()

        # Non-private parent directory (0755) rejected
        open_dir = self.root / "open_dir"
        open_dir.mkdir(mode=0o755)
        os.chmod(open_dir, 0o755)
        with self.assertRaises(RelayError) as ctx:
            provision_secret_file(open_dir / "s.secret")
        self.assertEqual(ctx.exception.code, "INVALID_SECRET_FILE")

        # Symlink in ancestor directory chain rejected
        real_sub = self.root / "real_sub"
        real_sub.mkdir(mode=0o700)
        sym_sub = self.root / "sym_sub"
        os.symlink(real_sub, sym_sub)
        with self.assertRaises(RelayError) as ctx:
            provision_secret_file(sym_sub / "s.secret")
        self.assertEqual(ctx.exception.code, "INVALID_SECRET_FILE")

        # Wrong expected_uid owner rejected
        with self.assertRaises(RelayError) as ctx:
            read_secret_file(hmac_p, expected_uid=os.geteuid() + 1)
        self.assertEqual(ctx.exception.code, "INVALID_SECRET_FILE")


class TestPR471PathEquivalence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rejects_relative_traversal_and_noncanonical_paths_before_fs_access(self) -> None:
        from receiver_endpoint import _validate_canonical_abs_path, validate_store_path

        valid_file = self.root / "inert.secret"
        provision_secret_file(valid_file)
        sub_dir = self.root / "sub"
        sub_dir.mkdir(mode=0o700)
        sym_dir = self.root / "sym_dir"
        if hasattr(os, "symlink"):
            os.symlink(sub_dir, sym_dir)

        bad_paths: list[str] = [
            "",
            "   ",
            "relative.secret",
            "./relative.secret",
            "../escape.secret",
            f"{self.root}/sub/../inert.secret",
            f"{self.root}/./inert.secret",
            f"{self.root}//inert.secret",
            f"{self.root}/inert.secret/",
            f"{self.root}/bad\x00name.secret",
            f"{self.root}/bad\nname.secret",
        ]
        if hasattr(os, "symlink"):
            bad_paths.append(f"{sym_dir}/../inert.secret")

        for bad in bad_paths:
            with self.subTest(path=bad):
                with self.assertRaises(RelayError):
                    _validate_canonical_abs_path(bad, error_code="INVALID_PATH")
                with self.assertRaises(RelayError):
                    read_secret_file(bad)
                with self.assertRaises(RelayError):
                    provision_secret_file(bad)
                with self.assertRaises(RelayError):
                    validate_store_path(bad, code="INVALID_PATH")

    def test_load_secret_derives_inode_identity_from_same_opened_fd_without_relstat(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX dir_fd/fstat checks only")
        from unittest import mock
        from receiver_endpoint import _load_distinct_secret_with_id

        secret_p = self.root / "inert_fd.secret"
        provision_secret_file(secret_p)
        expected_st = os.stat(secret_p)
        expected_id = (expected_st.st_dev, expected_st.st_ino)

        with mock.patch("receiver_endpoint.os.lstat", side_effect=AssertionError("os.lstat must not be called")):
            val, ident = _load_distinct_secret_with_id(
                {"CREWSTEW_RECONCILIATION_SECRET_FILE": str(secret_p)},
                file_key="CREWSTEW_RECONCILIATION_SECRET_FILE",
                value_keys=(),
                missing_code="MISSING_SECRET",
            )
        self.assertTrue(val)
        self.assertEqual(ident, expected_id)
