"""Unit and localhost ephemeral-port HTTP tests for oauth_endpoint.py."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from oauth_endpoint import (
    OAUTH_OPT_IN_TOKEN,
    STRICT_CSP_HEADER,
    LoopbackOAuthHTTPServer,
    OAuthEndpointConfig,
    create_oauth_server,
    main as oauth_main,
    parse_strict_form_urlencoded,
)
from oauth_pkce import (
    OAuthError,
    derive_code_challenge,
    generate_code_verifier,
    hash_token_sha256,
)
from oauth_store import OAUTH_STORE_SCHEMA, DurableOAuthStore
from relay_common import RelayError

_CLIENT_ID = "crewstew-cli"
_REDIRECT_URI = "http://127.0.0.1:8788/oauth/callback"
_FORM_CT = "application/x-www-form-urlencoded"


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

    def __init__(self, server: LoopbackOAuthHTTPServer) -> None:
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


def _assert_security_headers(tc: unittest.TestCase, headers: dict[str, str]) -> None:
    tc.assertEqual(headers.get("cache-control"), "no-store")
    tc.assertEqual(headers.get("pragma"), "no-cache")
    tc.assertEqual(headers.get("content-security-policy"), STRICT_CSP_HEADER)
    tc.assertEqual(headers.get("x-content-type-options"), "nosniff")


class OAuthEndpointConfigAndGuardsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store_path = self.root / "oauth_store.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_defaults_disabled_loopback_only_and_redacted_repr(self) -> None:
        cfg = OAuthEndpointConfig.from_mapping({"CREWSTEW_OAUTH_STORE_PATH": str(self.store_path)})
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.port, 0)
        self.assertEqual(cfg.token_path, "/oauth/token")
        self.assertEqual(cfg.revoke_path, "/oauth/revoke")
        self.assertEqual(cfg.status_path, "/oauth/status")
        self.assertNotIn(str(self.store_path), repr(cfg))
        self.assertIn("<redacted>", repr(cfg))

    def test_refuses_non_loopback_hosts(self) -> None:
        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "example.com"):
            with self.assertRaises(RelayError) as ctx:
                OAuthEndpointConfig(store_path=self.store_path, host=bad_host)
            self.assertEqual(ctx.exception.code, "NON_LOOPBACK_BIND_REFUSED")

    def test_cli_check_config_and_serve_opt_in_guards(self) -> None:
        env_file = self.root / "oauth.env"
        env_file.write_text(
            f"CREWSTEW_OAUTH_STORE_PATH={self.store_path}\n"
            "CREWSTEW_OAUTH_ENABLED=0\n",
            encoding="utf-8",
        )
        os.chmod(env_file, 0o600)

        self.assertEqual(oauth_main(["--env-file", str(env_file), "--check-config"]), 0)
        # Disabled -> refused even with opt-in token.
        self.assertEqual(
            oauth_main(["--env-file", str(env_file), "--opt-in", OAUTH_OPT_IN_TOKEN, "--serve"]),
            2,
        )

        # Enabled without opt-in -> refused.
        env_file.write_text(
            f"CREWSTEW_OAUTH_STORE_PATH={self.store_path}\n"
            "CREWSTEW_OAUTH_ENABLED=1\n",
            encoding="utf-8",
        )
        self.assertEqual(oauth_main(["--env-file", str(env_file), "--serve"]), 2)
        self.assertEqual(
            oauth_main(["--env-file", str(env_file), "--opt-in", "WRONG_TOKEN", "--serve"]),
            2,
        )

    def test_strict_form_parser_rejects_duplicates_oversized_and_bad_encoding(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            parse_strict_form_urlencoded(b"grant_type=refresh_token&grant_type=authorization_code")
        self.assertEqual(ctx.exception.code, "DUPLICATE_FORM_KEY")

        with self.assertRaises(RelayError) as ctx:
            parse_strict_form_urlencoded(b"a=" + b"x" * 300, max_body_bytes=256)
        self.assertEqual(ctx.exception.status, 413)

        with self.assertRaises(RelayError) as ctx:
            parse_strict_form_urlencoded(b"a=%ZZ")
        self.assertEqual(ctx.exception.status, 400)


class OAuthEndpointHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store_path = self.root / "oauth_store.json"
        self.now = 1_766_800_000.0
        self.store = DurableOAuthStore(
            self.store_path,
            clock=lambda: self.now,
            bootstrap=True,
        )
        self.store.register_client(
            client_id=_CLIENT_ID,
            redirect_uris=[_REDIRECT_URI],
            allowed_scopes=["relay:read", "relay:send"],
            allow_admin=False,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _config(self, *, enabled: bool = True, max_body_bytes: int = 4096) -> OAuthEndpointConfig:
        return OAuthEndpointConfig(
            store_path=self.store_path,
            host="127.0.0.1",
            port=0,
            enabled=enabled,
            max_body_bytes=max_body_bytes,
        )

    def _issue_code(self, scopes: list[str] | None = None) -> tuple[str, str]:
        verifier = generate_code_verifier()
        challenge = derive_code_challenge(verifier, method="S256")
        code = self.store.issue_authorization_code(
            client_id=_CLIENT_ID,
            redirect_uri=_REDIRECT_URI,
            code_challenge=challenge,
            code_challenge_method="S256",
            scopes=scopes or ["relay:read"],
        )
        return code, verifier

    def test_full_pkce_flow_rotation_reuse_revocation_and_restart_persistence(self) -> None:
        code, verifier = self._issue_code(["relay:read", "relay:send"])
        server = create_oauth_server(self._config(), store=self.store, clock=lambda: self.now)

        with _ServerHarness(server) as h:
            # 1. Exchange authorization code with valid PKCE S256 verifier.
            body = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": _CLIENT_ID,
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": verifier,
                }
            ).encode("utf-8")
            status, payload, headers = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=body, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(status, 200)
            _assert_security_headers(self, headers)
            self.assertEqual(payload["token_type"], "Bearer")
            self.assertEqual(payload["scope"], "relay:read relay:send")
            at1 = str(payload["access_token"])
            rt1 = str(payload["refresh_token"])
            family_id = str(payload["family_id"])

            # 2. Rotate refresh token.
            rot_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": rt1,
                    "client_id": _CLIENT_ID,
                }
            ).encode("utf-8")
            status, rot_payload, rot_headers = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=rot_body, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(status, 200)
            _assert_security_headers(self, rot_headers)
            at2 = str(rot_payload["access_token"])
            rt2 = str(rot_payload["refresh_token"])
            self.assertNotEqual(at1, at2)
            self.assertNotEqual(rt1, rt2)

            # 3. Redacted /oauth/status leaks zero tokens, hashes, or client_ids.
            st_code, st_payload, st_headers = _http_request(h.host, h.port, "GET", "/oauth/status")
            self.assertEqual(st_code, 200)
            _assert_security_headers(self, st_headers)
            self.assertEqual(st_payload["schema"], OAUTH_STORE_SCHEMA)
            self.assertTrue(st_payload["ready"])
            st_text = json.dumps(st_payload)
            for secret in (
                at1,
                at2,
                rt1,
                rt2,
                hash_token_sha256(at2),
                hash_token_sha256(rt1),
                hash_token_sha256(rt2),
                _CLIENT_ID,
            ):
                self.assertNotIn(secret, st_text)

        # 4. Restart server from disk & verify replay of rotated rt1 revokes family.
        restarted_store = DurableOAuthStore(self.store_path, clock=lambda: self.now)
        restarted_server = create_oauth_server(self._config(), store=restarted_store, clock=lambda: self.now)
        with _ServerHarness(restarted_server) as h2:
            reuse_body = urlencode(
                {
                    "grant_type": "refresh_token",
                    "refresh_token": rt1,
                    "client_id": _CLIENT_ID,
                }
            ).encode("utf-8")
            status, err_payload, err_headers = _http_request(
                h2.host, h2.port, "POST", "/oauth/token", body=reuse_body, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(status, 400)
            _assert_security_headers(self, err_headers)
            self.assertEqual(err_payload["error"], "refresh_token_reused")

            # Active access token & refresh token must now be rejected.
            with self.assertRaises(OAuthError):
                restarted_store.verify_access_token(at2)
            fam = restarted_store.family_status(family_id)
            self.assertTrue(fam["revoked"])
            self.assertTrue(fam["reuse_detected"])

    def test_wrong_client_id_and_wrong_verifier_rejected(self) -> None:
        code1, verifier1 = self._issue_code()
        code2, _verifier2 = self._issue_code()
        wrong_verifier = generate_code_verifier()
        server = create_oauth_server(self._config(), store=self.store, clock=lambda: self.now)

        with _ServerHarness(server) as h:
            body_wrong_client = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code1,
                    "client_id": "other-client",
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": verifier1,
                }
            ).encode("utf-8")
            st1, p1, h1 = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=body_wrong_client, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st1, 400)
            _assert_security_headers(self, h1)
            self.assertEqual(p1["error"], "invalid_grant")

            body_wrong_ver = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code2,
                    "client_id": _CLIENT_ID,
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": wrong_verifier,
                }
            ).encode("utf-8")
            st2, p2, h2 = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=body_wrong_ver, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st2, 400)
            _assert_security_headers(self, h2)
            self.assertEqual(p2["error"], "invalid_grant")

    def test_duplicate_keys_oversized_policy_injection_and_revoke(self) -> None:
        code, verifier = self._issue_code()
        server = create_oauth_server(self._config(max_body_bytes=512), store=self.store, clock=lambda: self.now)

        with _ServerHarness(server) as h:
            # Duplicate form keys -> 400.
            st, p, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"grant_type=refresh_token&grant_type=authorization_code&client_id=x",
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            _assert_security_headers(self, hdrs)
            self.assertEqual(p["error_code"], "DUPLICATE_FORM_KEY")

            # Oversized body -> 413.
            st, p, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"grant_type=" + b"a" * 600,
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 413)
            _assert_security_headers(self, hdrs)
            self.assertEqual(p["error_code"], "PAYLOAD_TOO_LARGE")

            # Caller-supplied allowed_scopes refused -> 400.
            st, p, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"grant_type=refresh_token&allowed_scopes=relay:admin&client_id=x",
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            _assert_security_headers(self, hdrs)
            self.assertEqual(p["error_code"], "CALLER_POLICY_REFUSED")

            # Unknown route -> 404.
            st, _, hdrs = _http_request(h.host, h.port, "GET", "/unknown")
            self.assertEqual(st, 404)
            _assert_security_headers(self, hdrs)

            # Wrong method -> 405.
            st, _, hdrs = _http_request(h.host, h.port, "GET", "/oauth/token")
            self.assertEqual(st, 405)
            _assert_security_headers(self, hdrs)

            # Unsupported content type -> 415.
            st, _, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"{}",
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(st, 415)
            _assert_security_headers(self, hdrs)

            # Transfer-Encoding refused -> 400.
            st, p, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"5\r\na=1&b\r\n0\r\n\r\n",
                headers={"Content-Type": _FORM_CT, "Transfer-Encoding": "chunked"},
            )
            self.assertEqual(st, 400)
            _assert_security_headers(self, hdrs)
            self.assertEqual(p["error_code"], "TRANSFER_ENCODING_REFUSED")

            # Issue token pair then test POST /oauth/revoke.
            ex_body = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": _CLIENT_ID,
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": verifier,
                }
            ).encode("utf-8")
            st, ex_payload, _ = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=ex_body, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st, 200)
            fam_id = str(ex_payload["family_id"])
            access_token = str(ex_payload["access_token"])

            # Public /oauth/revoke refuses raw family_id mutation (operator-only).
            bad_rev = urlencode({"family_id": fam_id, "client_id": "attacker"}).encode("utf-8")
            st, err_payload, hdrs = _http_request(
                h.host, h.port, "POST", "/oauth/revoke", body=bad_rev, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st, 400)
            self.assertEqual(err_payload["error_code"], "FAMILY_REVOKE_REQUIRES_OPERATOR_AUTH")
            _assert_security_headers(self, hdrs)

            # Even with matching client_id, public /oauth/revoke refuses family_id.
            ok_rev = urlencode({"family_id": fam_id, "client_id": _CLIENT_ID}).encode("utf-8")
            st, err_payload2, hdrs = _http_request(
                h.host, h.port, "POST", "/oauth/revoke", body=ok_rev, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st, 400)
            self.assertEqual(err_payload2["error_code"], "FAMILY_REVOKE_REQUIRES_OPERATOR_AUTH")
            _assert_security_headers(self, hdrs)

            # Operator-only store method revokes the family cleanly.
            self.assertTrue(self.store.revoke_family(fam_id))
            with self.assertRaises(OAuthError):
                self.store.verify_access_token(access_token)

    def test_disabled_server_returns_503_on_mutations_and_redacted_status(self) -> None:
        server = create_oauth_server(self._config(enabled=False), store=self.store, clock=lambda: self.now)
        with _ServerHarness(server) as h:
            st, p, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/token",
                body=b"grant_type=refresh_token&refresh_token=x&client_id=y",
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 503)
            _assert_security_headers(self, hdrs)
            self.assertEqual(p["error_code"], "OAUTH_DISABLED")

            st, p, hdrs = _http_request(h.host, h.port, "GET", "/oauth/status")
            self.assertEqual(st, 200)
            _assert_security_headers(self, hdrs)
            self.assertFalse(p["enabled"])
            self.assertFalse(p["ready"])


    def test_rfc7009_token_revoke_unpersisted_not_ready_and_method_headers(self) -> None:
        code, verifier = self._issue_code(["relay:read"])
        server = create_oauth_server(self._config(), store=self.store, clock=lambda: self.now)

        with _ServerHarness(server) as h:
            ex_body = urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": _CLIENT_ID,
                    "redirect_uri": _REDIRECT_URI,
                    "code_verifier": verifier,
                }
            ).encode("utf-8")
            st, ex_payload, _ = _http_request(
                h.host, h.port, "POST", "/oauth/token", body=ex_body, headers={"Content-Type": _FORM_CT}
            )
            self.assertEqual(st, 200)
            refresh_tok = str(ex_payload["refresh_token"])
            access_tok = str(ex_payload["access_token"])

            # Missing client_id on token revocation -> 401.
            st, _, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/revoke",
                body=urlencode({"token": refresh_tok}).encode("utf-8"),
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 401)
            _assert_security_headers(self, hdrs)

            # Wrong client_id -> 401.
            st, _, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/revoke",
                body=urlencode({"token": refresh_tok, "client_id": "other-client"}).encode("utf-8"),
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 401)
            _assert_security_headers(self, hdrs)

            # Unsupported token_type_hint -> 400.
            st, _, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/revoke",
                body=urlencode(
                    {"token": refresh_tok, "client_id": _CLIENT_ID, "token_type_hint": "id_token"}
                ).encode("utf-8"),
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 400)
            _assert_security_headers(self, hdrs)

            # Authorized RFC 7009 token revoke -> uniform 200 {"status": "OK"} (no revoked differential).
            st, rev, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/revoke",
                body=urlencode(
                    {"token": refresh_tok, "client_id": _CLIENT_ID, "token_type_hint": "refresh_token"}
                ).encode("utf-8"),
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 200)
            _assert_security_headers(self, hdrs)
            self.assertEqual(rev, {"status": "OK"})
            self.assertNotIn("revoked", rev)
            with self.assertRaises(OAuthError):
                self.store.verify_access_token(access_tok)

            # Repeated revoke & unknown token -> identical uniform 200 {"status": "OK"}.
            st, rev2, hdrs = _http_request(
                h.host,
                h.port,
                "POST",
                "/oauth/revoke",
                body=urlencode({"token": refresh_tok, "client_id": _CLIENT_ID}).encode("utf-8"),
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 200)
            _assert_security_headers(self, hdrs)
            self.assertEqual(rev2, {"status": "OK"})
            self.assertNotIn("revoked", rev2)

            # HEAD returns empty body with strict security headers; OPTIONS returns 405 with headers.
            conn = http.client.HTTPConnection(h.host, h.port, timeout=5.0)
            try:
                conn.request("OPTIONS", "/oauth/token")
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 405)
                _assert_security_headers(self, {k.lower(): v for k, v in resp.getheaders()})
                conn.request("HEAD", "/oauth/status")
                head_resp = conn.getresponse()
                head_body = head_resp.read()
                self.assertEqual(head_body, b"")
                _assert_security_headers(self, {k.lower(): v for k, v in head_resp.getheaders()})
            finally:
                conn.close()

            # Duplicate Content-Length headers are rejected with 400 DUPLICATE_CONTENT_LENGTH.
            import socket
            raw_req = (
                f"POST /oauth/revoke HTTP/1.1\r\n"
                f"Host: {h.host}:{h.port}\r\n"
                f"Content-Type: {_FORM_CT}\r\n"
                f"Content-Length: 5\r\n"
                f"Content-Length: 5\r\n"
                f"Connection: close\r\n\r\na=b&c"
            ).encode("ascii")
            with socket.create_connection((h.host, h.port), timeout=5.0) as sock:
                sock.sendall(raw_req)
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            self.assertIn(b"400", raw_resp.split(b"\r\n", 1)[0])
            self.assertIn(b"DUPLICATE_CONTENT_LENGTH", raw_resp)

        # Storage fault during revoke_by_token must fail closed (500/503), not 200.
        orig_revoke = self.store.revoke_token
        def _corrupt_revoke(_tok: str, *, client_id: str | None = None, token_type_hint: str | None = None) -> bool:
            raise OAuthError("corrupt_state", "disk corrupt")
        self.store.revoke_token = _corrupt_revoke  # type: ignore[method-assign]
        try:
            fault_srv = create_oauth_server(self._config(), store=self.store, clock=lambda: self.now)
            with _ServerHarness(fault_srv) as hf:
                st, _, hdrs = _http_request(
                    hf.host,
                    hf.port,
                    "POST",
                    "/oauth/revoke",
                    body=urlencode({"token": "tok_x", "client_id": _CLIENT_ID}).encode("utf-8"),
                    headers={"Content-Type": _FORM_CT},
                )
                self.assertGreaterEqual(st, 500)
                _assert_security_headers(self, hdrs)
        finally:
            self.store.revoke_token = orig_revoke  # type: ignore[method-assign]

        # Missing/unpersisted store fails closed with 503 NOT_READY.
        missing_path = self.root / "missing_oauth.json"
        missing_store = DurableOAuthStore(missing_path, clock=lambda: self.now, bootstrap=False)
        missing_cfg = OAuthEndpointConfig(store_path=missing_path, host="127.0.0.1", port=0, enabled=True)
        missing_srv = create_oauth_server(missing_cfg, store=missing_store, clock=lambda: self.now)
        with _ServerHarness(missing_srv) as hm:
            st, st_p, hdrs = _http_request(hm.host, hm.port, "GET", "/oauth/status")
            self.assertEqual(st, 503)
            self.assertEqual(st_p["status"], "NOT_READY")
            self.assertFalse(st_p["ready"])
            _assert_security_headers(self, hdrs)

            st, tok_p, hdrs = _http_request(
                hm.host,
                hm.port,
                "POST",
                "/oauth/token",
                body=b"grant_type=refresh_token&refresh_token=x&client_id=y",
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 503)
            self.assertEqual(tok_p["error_code"], "NOT_READY")
            _assert_security_headers(self, hdrs)

            st, rev_p, hdrs = _http_request(
                hm.host,
                hm.port,
                "POST",
                "/oauth/revoke",
                body=b"token=x&client_id=y",
                headers={"Content-Type": _FORM_CT},
            )
            self.assertEqual(st, 503)
            self.assertEqual(rev_p["error_code"], "NOT_READY")
            _assert_security_headers(self, hdrs)


if __name__ == "__main__":
    unittest.main()
