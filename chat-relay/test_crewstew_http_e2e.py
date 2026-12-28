"""Full-stack localhost HTTP E2E suite for CrewStew's three HTTP/UI adapters.

Exercises ``oauth_endpoint.py``, ``receiver_endpoint.py``, and
``control_panel_page.py`` together over real ephemeral-port loopback HTTP
sockets against real persisted disk stores (zero mocks):

1. ``oauth_endpoint.py``: PKCE ``S256`` authorization code -> token exchange ->
   refresh rotation -> reuse revocation -> ``GET /oauth/status`` redacted stats
   + strict security headers (``Cache-Control: no-store``, CSP, ``nosniff``).
2. ``receiver_endpoint.py``: Stripe-style signed webhook ``POST`` -> two-phase
   admission (``ISSUED -> PREPARED -> CONSUMED``) -> correlation progression
   (``RECEIVED -> ACK -> START -> TERMINAL -> REPLY``) -> lost-response
   duplicate replay handling -> real ``GET /status`` and ``GET /health`` JSON.
3. ``control_panel_page.py``: feeds the actual live JSON payloads returned by
   both servers into ``render_control_panel_page(...)`` and asserts zero-JS
   HTML, strict CSP header contract, zero schema drift, zero secret/hash leaks,
   and XSS escaping.
4. Restart persistence: stops and restarts both HTTP servers against the same
   ``0600``-hardened temp directory and verifies persisted state, duplicate
   replay suppression, and revoked refresh-token rejection survive restart.
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode

from admission_authority import ADMISSION_SCHEMA
import control_panel_page as cpp
from grokbot_webhook import (
    DECISION_SENT,
    DEFAULT_HMAC_HEADER,
    CursorStateStore,
    GrokbotWebhookConfig,
    GrokbotWebhookPusher,
    build_wake_envelope,
    compute_stripe_style_signature,
)
from oauth_endpoint import (
    STRICT_CSP_HEADER as OAUTH_STRICT_CSP,
    OAuthEndpointConfig,
    create_oauth_server,
)
from oauth_pkce import (
    derive_code_challenge,
    generate_code_verifier,
    hash_token_sha256,
)
from oauth_store import OAUTH_STORE_SCHEMA, DurableOAuthStore
from receiver_correlation import CORRELATION_SCHEMA, STAGE_RECEIVED, STAGE_TERMINAL
from receiver_endpoint import ReceiverEndpointConfig, create_receiver_server

_TEST_HMAC_SECRET = "synthetic-e2e-hmac-secret-999"
_TEST_MASTER_SECRET = b"synthetic-e2e-master-key-32bytes"
_CLIENT_ID = "crewstew-http-e2e-cli"
_REDIRECT_URI = "http://127.0.0.1:8788/oauth/callback"
_FORM_CT = "application/x-www-form-urlencoded"
_JSON_CT = "application/json; charset=utf-8"


def _http_json(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], dict[str, str], str]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        raw_text = raw.decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, json.loads(raw_text), resp_headers, raw_text
    finally:
        conn.close()


class _ServerHarness:
    """Manage an ephemeral-port loopback HTTP server on a background thread."""

    def __init__(self, server: object) -> None:
        self.server = server
        self.host, self.port = server.server_address[:2]  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)  # type: ignore[attr-defined]

    def __enter__(self) -> "_ServerHarness":
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.server.shutdown()  # type: ignore[attr-defined]
        self.server.server_close()  # type: ignore[attr-defined]
        self._thread.join(timeout=5.0)


def _signed_headers(raw_body: bytes, *, ts: int) -> dict[str, str]:
    sig = compute_stripe_style_signature(raw_body, _TEST_HMAC_SECRET, ts)
    return {
        "Content-Type": _JSON_CT,
        DEFAULT_HMAC_HEADER: sig,
    }


def _make_webhook_bytes(seq: int, message_id: str, summary: str | None = None) -> bytes:
    env = build_wake_envelope(
        seq=seq,
        message_id=message_id,
        sender="muse",
        summary=summary or f"E2E synthetic message {seq}",
        timestamp="2026-12-26T20:00:00Z",
        agent="GrokBot",
    )
    return json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8")


class CrewStewFullStackHttpE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.oauth_store_path = self.root / "oauth_store.json"
        self.corr_path = self.root / "receiver_corr.json"
        self.adm_path = self.root / "receiver_adm.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_oauth_store(self) -> tuple[str, str]:
        store = DurableOAuthStore(self.oauth_store_path, bootstrap=True)
        store.register_client(
            client_id=_CLIENT_ID,
            redirect_uris=[_REDIRECT_URI],
            allowed_scopes=["relay:read", "relay:send"],
        )
        verifier = generate_code_verifier()
        challenge = derive_code_challenge(verifier)
        code = store.issue_authorization_code(
            client_id=_CLIENT_ID,
            redirect_uri=_REDIRECT_URI,
            code_challenge=challenge,
            code_challenge_method="S256",
            scopes=["relay:read"],
        )
        os.chmod(self.oauth_store_path, 0o600)
        return code, verifier

    def _make_oauth_config(self) -> OAuthEndpointConfig:
        return OAuthEndpointConfig(
            store_path=self.oauth_store_path,
            host="127.0.0.1",
            port=0,
            enabled=True,
            bootstrap_store=False,
        )

    def _make_receiver_config(
        self,
        *,
        auto_advance: bool = False,
        pinned: bool = True,
    ) -> ReceiverEndpointConfig:
        return ReceiverEndpointConfig(
            hmac_secret=_TEST_HMAC_SECRET,
            correlation_path=self.corr_path,
            admission_path=self.adm_path,
            admission_master_secret=_TEST_MASTER_SECRET,
            host="127.0.0.1",
            port=0,
            enabled=True,
            room_id="crewstew-e2e-room",
            lineage_epoch="v1",
            auto_issue_admission=True,
            auto_advance_stages=auto_advance,
            dispatcher_mode="pinned" if pinned else "none",
            dispatcher_allowlist=("test-pinned-adapter",) if pinned else (),
            dispatcher_adapter_id="test-pinned-adapter" if pinned else None,
        )

    def test_full_stack_oauth_receiver_control_panel_and_restart_persistence(self) -> None:
        code, verifier = self._seed_oauth_store()
        now_ts = int(time.time())
        dispatched_ids: list[str] = []

        def dispatch(env: dict[str, object]) -> str:
            data = env.get("data")
            if isinstance(data, dict):
                dispatched_ids.append(str(data.get("messageId", "")))
            return "COMPLETED"

        oauth_srv_1 = create_oauth_server(self._make_oauth_config())
        recv_srv_1 = create_receiver_server(
            self._make_receiver_config(),
            dispatch_fn=dispatch,
            clock=lambda: float(now_ts),
        )

        with _ServerHarness(oauth_srv_1) as oauth_h, _ServerHarness(recv_srv_1) as recv_h:
            # --- 1. OAuth 2.1 PKCE S256 -> exchange -> rotate -> reuse revoke ---
            exchange_body = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": _CLIENT_ID,
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": verifier,
                }
            ).encode("utf-8")
            st, tok1, hdrs, _ = _http_json(
                oauth_h.host,
                oauth_h.port,
                "POST",
                "/oauth/token",
                body=exchange_body,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            self.assertEqual(hdrs.get("pragma"), "no-cache")
            self.assertEqual(hdrs.get("content-security-policy"), OAUTH_STRICT_CSP)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            access_1 = str(tok1["access_token"])
            refresh_1 = str(tok1["refresh_token"])
            family_id = str(tok1["family_id"])
            self.assertTrue(access_1)
            self.assertTrue(refresh_1)
            self.assertTrue(family_id)

            # Rotate refresh token once.
            rotate_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_1,
                    "client_id": _CLIENT_ID,
                }
            ).encode("utf-8")
            st, tok2, hdrs, _ = _http_json(
                oauth_h.host,
                oauth_h.port,
                "POST",
                "/oauth/token",
                body=rotate_body,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            self.assertEqual(hdrs.get("content-security-policy"), OAUTH_STRICT_CSP)
            access_2 = str(tok2["access_token"])
            refresh_2 = str(tok2["refresh_token"])
            self.assertNotEqual(refresh_1, refresh_2)
            self.assertEqual(tok2["family_id"], family_id)

            # Reusing refresh_1 must fail and revoke the whole family.
            st, err, hdrs, _ = _http_json(
                oauth_h.host,
                oauth_h.port,
                "POST",
                "/oauth/token",
                body=rotate_body,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            self.assertEqual(err.get("error"), "refresh_token_reused")
            self.assertEqual(hdrs.get("cache-control"), "no-store")
            self.assertEqual(hdrs.get("content-security-policy"), OAUTH_STRICT_CSP)

            # Rotated refresh_2 must now also be rejected because family was revoked.
            rotate2_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_2,
                    "client_id": _CLIENT_ID,
                }
            ).encode("utf-8")
            st, err2, _, _ = _http_json(
                oauth_h.host,
                oauth_h.port,
                "POST",
                "/oauth/token",
                body=rotate2_body,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            self.assertIn(err2.get("error"), ("invalid_grant", "refresh_token_reused"))

            # Fetch live redacted GET /oauth/status.
            st, oauth_status, o_hdrs, o_raw = _http_json(
                oauth_h.host,
                oauth_h.port,
                "GET",
                "/oauth/status",
            )
            self.assertEqual(st, 200)
            self.assertEqual(o_hdrs.get("cache-control"), "no-store")
            self.assertEqual(o_hdrs.get("pragma"), "no-cache")
            self.assertEqual(o_hdrs.get("content-security-policy"), OAUTH_STRICT_CSP)
            self.assertEqual(o_hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(oauth_status["schema"], OAUTH_STORE_SCHEMA)
            self.assertEqual(oauth_status["pkceMethodRequired"], "S256")
            self.assertTrue(oauth_status["persisted"])
            self.assertTrue(oauth_status["ready"])
            o_idx = oauth_status["indexStats"]
            assert isinstance(o_idx, dict)
            self.assertEqual(o_idx["registered_clients"], 1)
            self.assertEqual(o_idx["active_families"], 1)
            self.assertEqual(o_idx["total_families"], 1)
            self.assertEqual(o_idx["unrevoked_families"], 0)
            self.assertEqual(o_idx["revoked_families"], 1)
            self.assertEqual(o_idx["reuse_revoked_families"], 1)
            self.assertEqual(o_idx["access_index_size"], 0)
            o_cnt = oauth_status["counters"]
            assert isinstance(o_cnt, dict)
            self.assertEqual(o_cnt["tokensIssuedTotal"], 1)
            self.assertEqual(o_cnt["tokensRotatedTotal"], 1)
            self.assertEqual(o_cnt["rejectedTotal"], 2)

            # Ensure no raw secret/token/hash leaks in /oauth/status.
            for secret in (
                code,
                verifier,
                access_1,
                access_2,
                refresh_1,
                refresh_2,
                hash_token_sha256(access_1),
                hash_token_sha256(refresh_1),
                hash_token_sha256(refresh_2),
            ):
                self.assertNotIn(secret, o_raw)

            # --- 2. Receiver: signed POST -> admission -> correlation -> dup replay ---
            body_1 = _make_webhook_bytes(1, "msg-e2e-1")
            st, r1, r_hdrs, _ = _http_json(
                recv_h.host,
                recv_h.port,
                "POST",
                "/webhook",
                body=body_1,
                headers=_signed_headers(body_1, ts=now_ts),
            )
            self.assertEqual(st, 200)
            self.assertEqual(r_hdrs.get("cache-control"), "no-store")
            self.assertEqual(r_hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(r1["status"], "ACCEPTED")
            self.assertEqual(r1["stage"], STAGE_TERMINAL)
            self.assertEqual(r1["terminalStatus"], "COMPLETED")
            self.assertEqual(r1["dispatchOutcome"], "COMPLETED")
            self.assertFalse(r1["replyDelivered"])
            self.assertFalse(r1["duplicate"])
            self.assertEqual(r1["duplicateCount"], 0)
            self.assertEqual(dispatched_ids, ["msg-e2e-1"])

            # Lost-response duplicate replay must return 200 DUPLICATE idempotently
            # without re-running dispatcher.
            st, r1_dup, _, _ = _http_json(
                recv_h.host,
                recv_h.port,
                "POST",
                "/webhook",
                body=body_1,
                headers=_signed_headers(body_1, ts=now_ts),
            )
            self.assertEqual(st, 200)
            self.assertEqual(r1_dup["status"], "DUPLICATE")
            self.assertEqual(r1_dup["code"], "DUPLICATE_EVENT")
            self.assertTrue(r1_dup["idempotentReplay"])
            self.assertTrue(r1_dup["duplicate"])
            self.assertEqual(r1_dup["duplicateCount"], 1)
            self.assertEqual(dispatched_ids, ["msg-e2e-1"])

            # Fetch live redacted GET /health and GET /status.
            st, recv_health, h_hdrs, h_raw = _http_json(
                recv_h.host, recv_h.port, "GET", "/health"
            )
            self.assertEqual(st, 200)
            self.assertEqual(h_hdrs.get("cache-control"), "no-store")
            self.assertEqual(recv_health["correlationSchema"], CORRELATION_SCHEMA)
            self.assertEqual(recv_health["admissionSchema"], ADMISSION_SCHEMA)
            self.assertTrue(recv_health["ready"])
            self.assertTrue(recv_health["persisted"])
            self.assertTrue(recv_health["lineageBound"])
            self.assertEqual(recv_health["readinessMode"], "executable")

            st, recv_status, s_hdrs, s_raw = _http_json(
                recv_h.host, recv_h.port, "GET", "/status"
            )
            self.assertEqual(st, 200)
            self.assertEqual(s_hdrs.get("cache-control"), "no-store")
            r_cnt = recv_status["counters"]
            r_corr = recv_status["correlation"]
            r_adm = recv_status["admission"]
            assert isinstance(r_cnt, dict)
            assert isinstance(r_corr, dict)
            assert isinstance(r_adm, dict)
            self.assertEqual(r_cnt["acceptedTotal"], 1)
            self.assertEqual(r_cnt["duplicatesTotal"], 1)
            self.assertEqual(r_corr["recordCount"], 1)
            self.assertEqual(r_corr["totalDuplicates"], 1)
            self.assertEqual(r_adm["recordCount"], 1)
            self.assertEqual(r_adm["consumedCount"], 1)
            self.assertEqual(r_adm["preparedCount"], 0)

            for secret in (_TEST_HMAC_SECRET, _TEST_MASTER_SECRET.decode("ascii"), "msg-e2e-1"):
                self.assertNotIn(secret, h_raw)
                self.assertNotIn(secret, s_raw)

            # --- 3. Control Panel: feed ACTUAL live HTTP payloads ---
            merged_receiver = {**recv_health, **recv_status}
            html_page = cpp.render_control_panel_page(
                receiver=merged_receiver,
                oauth=oauth_status,
                disclosure_open=True,
            )
            cp_hdrs = cpp.control_panel_headers()
            self.assertEqual(cp_hdrs["Content-Security-Policy"], cpp.CONTROL_PANEL_CSP)
            self.assertIn("default-src 'none'", cp_hdrs["Content-Security-Policy"])
            self.assertNotIn("script-src", cp_hdrs["Content-Security-Policy"])
            self.assertEqual(cp_hdrs["Cache-Control"], "no-store")
            self.assertEqual(cp_hdrs["X-Content-Type-Options"], "nosniff")
            self.assertNotIn("<script", html_page.lower())

            # Verify zero schema drift: real nested fields are rendered accurately.
            for expected_fragment in (
                ">Readiness mode</span><span class='crewstew-v'>executable",
                ">Accepted</span><span class='crewstew-v'>1",
                ">Duplicates</span><span class='crewstew-v'>1",
                ">Correlated</span><span class='crewstew-v'>1",
                ">Total duplicates</span><span class='crewstew-v'>1",
                ">Admissions</span><span class='crewstew-v'>1",
                ">Consumed</span><span class='crewstew-v'>1",
                ">PKCE S256 required</span><span class='crewstew-v'>True",
                ">Registered clients</span><span class='crewstew-v'>1",
                ">Live sessions</span><span class='crewstew-v'>0",
                ">Revoked families</span><span class='crewstew-v'>1",
                ">Retained families</span><span class='crewstew-v'>1",
                ">Reuse alerts</span><span class='crewstew-v'>1",
                ">Tokens issued</span><span class='crewstew-v'>1",
                ">Tokens rotated</span><span class='crewstew-v'>1",
                ">Rejected</span><span class='crewstew-v'>2",
                ">Persisted</span><span class='crewstew-v'>True",
            ):
                with self.subTest(fragment=expected_fragment):
                    self.assertIn(expected_fragment, html_page)

            # Verify zero secret/token/hash leaks in rendered HTML.
            for secret in (
                code,
                verifier,
                access_1,
                access_2,
                refresh_1,
                refresh_2,
                hash_token_sha256(access_1),
                hash_token_sha256(refresh_1),
                hash_token_sha256(refresh_2),
                _TEST_HMAC_SECRET,
                _TEST_MASTER_SECRET.decode("ascii"),
            ):
                self.assertNotIn(secret, html_page)

            # Verify XSS escaping when untrusted strings are passed to title/heading.
            xss = "<script>alert('xss')</script>"
            xss_page = cpp.render_control_panel_page(
                receiver=merged_receiver,
                oauth=oauth_status,
                title=xss,
                heading=xss,
            )
            self.assertNotIn(xss, xss_page)
            self.assertNotIn("<script", xss_page.lower())
            self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", xss_page)

        # --- 4. Restart persistence against the exact same 0600 temp directory ---
        os.chmod(self.corr_path, 0o600)
        os.chmod(self.adm_path, 0o600)
        os.chmod(self.oauth_store_path, 0o600)
        dispatched_after_restart: list[str] = []

        def dispatch_after_restart(env: dict[str, object]) -> str:
            data = env.get("data")
            if isinstance(data, dict):
                dispatched_after_restart.append(str(data.get("messageId", "")))
            return "COMPLETED"

        oauth_srv_2 = create_oauth_server(self._make_oauth_config())
        recv_srv_2 = create_receiver_server(
            self._make_receiver_config(),
            dispatch_fn=dispatch_after_restart,
            clock=lambda: float(now_ts + 5),
        )

        with _ServerHarness(oauth_srv_2) as oauth_h2, _ServerHarness(recv_srv_2) as recv_h2:
            # OAuth store persisted: client still registered, revoked family still gone,
            # refresh_2 still rejected.
            st, o_status_2, _, _ = _http_json(oauth_h2.host, oauth_h2.port, "GET", "/oauth/status")
            self.assertEqual(st, 200)
            self.assertTrue(o_status_2["persisted"])
            self.assertEqual(o_status_2["indexStats"]["registered_clients"], 1)  # type: ignore[index]
            self.assertEqual(o_status_2["indexStats"]["active_families"], 1)  # type: ignore[index]
            self.assertEqual(o_status_2["indexStats"]["access_index_size"], 0)  # type: ignore[index]

            rotate2_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_2,
                    "client_id": _CLIENT_ID,
                }
            ).encode("utf-8")
            st, err_restart, _, _ = _http_json(
                oauth_h2.host,
                oauth_h2.port,
                "POST",
                "/oauth/token",
                body=rotate2_body,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            self.assertIn(err_restart.get("error"), ("invalid_grant", "refresh_token_reused"))

            # Receiver store persisted: duplicate replay after restart is suppressed
            # with duplicateCount incremented to 2 and dispatcher never called.
            body_1 = _make_webhook_bytes(1, "msg-e2e-1")
            st, r1_after, _, _ = _http_json(
                recv_h2.host,
                recv_h2.port,
                "POST",
                "/webhook",
                body=body_1,
                headers=_signed_headers(body_1, ts=now_ts + 5),
            )
            self.assertEqual(st, 200)
            self.assertEqual(r1_after["status"], "DUPLICATE")
            self.assertEqual(r1_after["duplicateCount"], 2)
            self.assertEqual(dispatched_after_restart, [])

            st, r_status_2, _, _ = _http_json(recv_h2.host, recv_h2.port, "GET", "/status")
            self.assertEqual(st, 200)
            self.assertEqual(r_status_2["correlation"]["recordCount"], 1)  # type: ignore[index]
            self.assertEqual(r_status_2["correlation"]["totalDuplicates"], 2)  # type: ignore[index]
            self.assertEqual(r_status_2["admission"]["consumedCount"], 1)  # type: ignore[index]

            # Feed post-restart payloads into control panel as well.
            st, r_health_2, _, _ = _http_json(recv_h2.host, recv_h2.port, "GET", "/health")
            self.assertEqual(st, 200)
            page_2 = cpp.render_control_panel_page(
                receiver={**r_health_2, **r_status_2},
                oauth=o_status_2,
            )
            self.assertIn(">Total duplicates</span><span class='crewstew-v'>2", page_2)
            self.assertNotIn("<script", page_2.lower())

    def test_receipt_only_mode_does_not_auto_advance_without_dispatcher(self) -> None:
        now_ts = int(time.time())
        recv_srv = create_receiver_server(
            self._make_receiver_config(auto_advance=False, pinned=False),
            dispatch_fn=None,
            clock=lambda: float(now_ts),
        )
        with _ServerHarness(recv_srv) as recv_h:
            body = _make_webhook_bytes(1, "msg-receipt-only-1")
            st, res, _, _ = _http_json(
                recv_h.host,
                recv_h.port,
                "POST",
                "/webhook",
                body=body,
                headers=_signed_headers(body, ts=now_ts),
            )
            self.assertEqual(st, 200)
            self.assertEqual(res["status"], "ACCEPTED")
            self.assertEqual(res["stage"], STAGE_RECEIVED)
            self.assertIsNone(res["terminalStatus"])

            st, health, _, _ = _http_json(recv_h.host, recv_h.port, "GET", "/health")
            self.assertEqual(st, 200)
            self.assertEqual(health["readinessMode"], "receipt_only")
            self.assertFalse(health["executorReady"])

            page = cpp.render_control_panel_page(receiver=health)
            self.assertIn(">Readiness mode</span><span class='crewstew-v'>receipt_only", page)


    def test_lost_response_pusher_recovery_across_restart(self) -> None:
        now_ts = int(time.time())
        dispatched: list[str] = []

        def dispatch(env: dict[str, object]) -> str:
            data = env.get("data")
            if isinstance(data, dict):
                dispatched.append(str(data.get("messageId", "")))
            return "COMPLETED"

        env = build_wake_envelope(
            seq=7,
            message_id="msg-lost-resp-7",
            sender="muse",
            summary="Lost response pusher recovery proof",
            timestamp="2026-12-26T20:05:00Z",
            agent="GrokBot",
        )
        cursor_path = self.root / "pusher_cursor.json"
        state_store = CursorStateStore(cursor_path)

        # Phase 1: receiver accepts and persists seq=7, transport drops response after server commit.
        recv_1 = create_receiver_server(
            self._make_receiver_config(),
            dispatch_fn=dispatch,
            clock=lambda: float(now_ts),
        )
        with _ServerHarness(recv_1) as h1:
            def _drop_after_commit(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> tuple[int, str]:
                conn = http.client.HTTPConnection(h1.host, h1.port, timeout=timeout_s)
                try:
                    conn.request("POST", "/webhook", body=body, headers=headers)
                    resp = conn.getresponse()
                    resp.read()
                    assert resp.status == 200
                finally:
                    conn.close()
                raise TimeoutError("simulated lost HTTP response after commit")

            cfg_1 = GrokbotWebhookConfig(
                url=f"http://{h1.host}:{h1.port}/webhook",
                auth_header_name="X-Test-Auth",
                auth_header_value="synthetic-e2e-auth",
                hmac_secret=_TEST_HMAC_SECRET,
                enabled=True,
                max_retries=0,
            )
            pusher_1 = GrokbotWebhookPusher(
                cfg_1,
                state_store=state_store,
                transport=_drop_after_commit,
                clock=lambda: float(now_ts),
                sleep_fn=lambda _s: None,
            )
            res_1 = pusher_1.push_if_advanced(env)
            self.assertNotEqual(res_1.decision, DECISION_SENT)
            # Cursor must NOT advance after lost response.
            self.assertEqual(state_store.read_last_seq(), -1)
            self.assertEqual(dispatched, ["msg-lost-resp-7"])

        # Phase 2: restart receiver from disk, retry via GrokbotWebhookPusher -> 200 DUPLICATE,
        # zero second dispatch, cursor advances cleanly to 7.
        os.chmod(self.corr_path, 0o600)
        os.chmod(self.adm_path, 0o600)
        recv_2 = create_receiver_server(
            self._make_receiver_config(),
            dispatch_fn=dispatch,
            clock=lambda: float(now_ts + 5),
        )
        with _ServerHarness(recv_2) as h2:
            captured_bodies: list[dict[str, object]] = []

            def _real_post(url: str, body: bytes, headers: dict[str, str], timeout_s: float) -> tuple[int, str]:
                conn = http.client.HTTPConnection(h2.host, h2.port, timeout=timeout_s)
                try:
                    conn.request("POST", "/webhook", body=body, headers=headers)
                    resp = conn.getresponse()
                    text = resp.read().decode("utf-8")
                    captured_bodies.append(json.loads(text))
                    return resp.status
                finally:
                    conn.close()

            cfg_2 = GrokbotWebhookConfig(
                url=f"http://{h2.host}:{h2.port}/webhook",
                auth_header_name="X-Test-Auth",
                auth_header_value="synthetic-e2e-auth",
                hmac_secret=_TEST_HMAC_SECRET,
                enabled=True,
                max_retries=0,
            )
            pusher_2 = GrokbotWebhookPusher(
                cfg_2,
                state_store=state_store,
                transport=_real_post,
                clock=lambda: float(now_ts + 5),
                sleep_fn=lambda _s: None,
            )
            result = pusher_2.push_if_advanced(env)
            self.assertEqual(result.decision, DECISION_SENT)
            self.assertEqual(result.http_status, 200)
            self.assertEqual(state_store.read_last_seq(), 7)
            self.assertEqual(dispatched, ["msg-lost-resp-7"])
            self.assertEqual(len(captured_bodies), 1)
            self.assertEqual(captured_bodies[0]["status"], "DUPLICATE")
            self.assertTrue(captured_bodies[0]["idempotentReplay"])


if __name__ == "__main__":
    unittest.main()
