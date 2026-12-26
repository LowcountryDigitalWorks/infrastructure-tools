from __future__ import annotations

import hashlib
import json
import os
from fixture_permissions import assert_private_permissions, write_private_fixture
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from deskpilot_hub.cbor_min import encode as cbor_encode
from deskpilot_hub.crypto_util import b64url_encode
from deskpilot_hub.errors import HubError
from deskpilot_hub.target_agent import TargetHttpServer, TargetRuntime, validate_bind_host
from deskpilot_hub.webauthn import origin_for_issuer, rp_id_for_issuer

from conftest import ISSUER, issue_tokens, write_targets


def _cookie_from(headers: dict) -> str:
    raw = headers.get("set-cookie", "")
    return raw.split(";", 1)[0]


def _sign_in(hub, *, mode: str = "30d") -> tuple[str, dict]:
    status, headers, page = hub["client"].form("/account", {
        "username": "eddie",
        "passphrase": hub["passphrase"],
        "session_mode": mode,
        "remember": "1" if mode == "30d" else "",
    })
    assert status == 200
    assert b"Owner control panel" in page
    return _cookie_from(headers), headers


def _mcp_session(hub):
    _, tokens, _ = issue_tokens(hub)
    auth = {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json"}
    status, headers, _ = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}},
        headers=auth,
    )
    assert status == 200
    return {**auth, "Mcp-Session-Id": headers["mcp-session-id"]}


def _call(hub, session, name, arguments):
    status, _, body = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        headers=session,
    )
    assert status == 200
    return body["result"]


def test_session_modes_cookies_revoke_and_signout_all(hub):
    status, headers, page = hub["client"].request("GET", "/oauth/authorize?response_type=code&client_id=missing")
    status, _, account = hub["client"].request("GET", "/account")
    assert status == 200
    assert b"30 days" in account
    assert b"Remember this browser for 30 days" not in account
    assert b'name="remember"' not in account
    assert b"No expire (until revoked)" in account
    assert b"This visit only" in account

    cookie_30, headers_30 = _sign_in(hub, mode="30d")
    assert "Max-Age=2592000" in headers_30["set-cookie"]
    stored = json.loads((hub["config_dir"] / "sessions.json").read_text(encoding="utf-8"))
    assert_private_permissions(hub["config_dir"] / "sessions.json", 0o600)
    record = next(iter(stored["sessions"].values()))
    assert record["mode"] == "30d"
    assert record["created_at"]
    assert record["last_seen_at"]
    assert "user_agent_summary" in record

    cookie_ne, headers_ne = _sign_in(hub, mode="no_expire")
    assert "Max-Age=34560000" in headers_ne["set-cookie"]
    stored = json.loads((hub["config_dir"] / "sessions.json").read_text(encoding="utf-8"))
    modes = {item["mode"] for item in stored["sessions"].values()}
    assert "no_expire" in modes
    assert any(item.get("no_expire") is True for item in stored["sessions"].values())

    status, headers, page = hub["client"].request("GET", "/account", headers={"Cookie": cookie_ne})
    assert status == 200
    assert "Max-Age=34560000" in headers.get("set-cookie", "")
    assert b"No-expire" in page

    status, headers, page = hub["client"].form("/account", {
        "username": "eddie",
        "passphrase": hub["passphrase"],
        "session_mode": "visit",
    })
    assert status == 200
    assert "set-cookie" not in headers or "Max-Age=0" in headers.get("set-cookie", "")

    sessions = json.loads((hub["config_dir"] / "sessions.json").read_text(encoding="utf-8"))["sessions"]
    session_id = next(item["id"] for item in sessions.values() if item["mode"] == "30d")
    status, _, page = hub["client"].form(
        f"/account/sessions/{session_id}/revoke",
        {},
        headers={"Cookie": cookie_30},
    )
    assert status == 200
    status, _, consent = hub["client"].request("GET", "/account", headers={"Cookie": cookie_30})
    assert b"Owner sign-in" in consent

    cookie_keep, _ = _sign_in(hub, mode="30d")
    status, _, page = hub["client"].request("POST", "/account/signout-all", body=b"", headers={"Cookie": cookie_keep})
    assert status == 200
    assert b"signed out" in page.lower()
    leftover = json.loads((hub["config_dir"] / "sessions.json").read_text(encoding="utf-8"))
    assert leftover["sessions"] == {}


def test_elevated_mode_fail_closed_approve_execute_expire_and_kill_switch(hub, tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    token = "elevated-target-token"
    runtime = TargetRuntime(token, sandbox)
    server = TargetHttpServer("127.0.0.1", 0, runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        token_file = hub["config_dir"] / "elevated.token"
        write_private_fixture(token_file, token + "\n")
        write_targets(hub["config_dir"], [{
            "name": "elev-target",
            "tailscale_host": "127.0.0.1",
            "base_url": f"http://127.0.0.1:{port}",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools"],
        }])
        hub["server"].app.registry.reload()
        session = _mcp_session(hub)

        denied = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "arguments": {},
        })
        assert denied["isError"] is True
        assert denied["structuredContent"]["error"] == "ELEVATED_APPROVAL_REQUIRED"
        assert denied["structuredContent"]["approval_url"].startswith(ISSUER + "/approvals")

        requested = _call(hub, session, "deskpilot_elevated_request", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "reason": "Need a bounded health snapshot",
            "ttl_minutes": 15,
        })
        payload = requested["structuredContent"]
        assert payload["status"] == "pending_owner_approval"
        approval_id = payload["approval_id"]
        assert payload["approval_url"].endswith("/approvals#" + approval_id)
        stored = json.loads((hub["config_dir"] / "elevated.json").read_text(encoding="utf-8"))
        assert_private_permissions(hub["config_dir"] / "elevated.json", 0o600)
        assert stored["leases"] == {}

        still_denied = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
        })
        assert still_denied["structuredContent"]["error"] == "ELEVATED_APPROVAL_REQUIRED"

        cookie, _ = _sign_in(hub)
        status, _, page = hub["client"].request("GET", "/approvals", headers={"Cookie": cookie})
        assert status == 200
        assert b"Approve (15m)" in page
        assert approval_id.encode() in page

        status, _, page = hub["client"].form(f"/approvals/{approval_id}/deny", {}, headers={"Cookie": cookie})
        assert status == 200
        denied_after = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
        })
        assert denied_after["structuredContent"]["error"] == "ELEVATED_APPROVAL_REQUIRED"

        requested = _call(hub, session, "deskpilot_elevated_request", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "reason": "Retry after deny",
        })
        approval_id = requested["structuredContent"]["approval_id"]
        status, _, page = hub["client"].form(
            f"/approvals/{approval_id}/approve",
            {"ttl_minutes": "15"},
            headers={"Cookie": cookie},
        )
        assert status == 200
        executed = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "arguments": {},
        })
        assert executed["isError"] is False
        assert executed["structuredContent"]["result"]["state"] == "SYSTEM_DIAGNOSTICS"

        injected = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "arguments": {"command": "id"},
        })
        assert injected["structuredContent"]["error"] == "IDENTITY_INJECTION_REFUSED"

        data = json.loads((hub["config_dir"] / "elevated.json").read_text(encoding="utf-8"))
        for lease in data["leases"].values():
            lease["expires_at"] = int(time.time()) - 5
        write_private_fixture(hub["config_dir"] / "elevated.json", json.dumps(data) + "\n")
        expired = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
        })
        assert expired["structuredContent"]["error"] == "ELEVATED_APPROVAL_REQUIRED"

        requested = _call(hub, session, "deskpilot_elevated_request", {
            "target": "elev-target",
            "scope": "system_diagnostics",
            "reason": "Kill switch check",
        })
        approval_id = requested["structuredContent"]["approval_id"]
        hub["client"].form(f"/approvals/{approval_id}/approve", {"ttl_minutes": "60"}, headers={"Cookie": cookie})
        status, _, page = hub["client"].form("/approvals/revoke-all", {}, headers={"Cookie": cookie})
        assert status == 200
        killed = _call(hub, session, "deskpilot_elevated_call", {
            "target": "elev-target",
            "scope": "system_diagnostics",
        })
        assert killed["structuredContent"]["error"] == "ELEVATED_APPROVAL_REQUIRED"
        revoked = _call(hub, session, "deskpilot_elevated_revoke", {})
        assert revoked["isError"] is False
        audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
        assert "elevated.request" in audit
        assert "elevated.approved" in audit
        assert "elevated.denied" in audit
        assert "elevated.call" in audit
        assert "elevated.revoke_all" in audit
        assert token not in audit
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_account_panel_client_revoke_audit_and_latency(hub, mock_target):
    host, port = mock_target.server_address[:2]
    token_file = hub["config_dir"] / "target.token"
    write_private_fixture(token_file, "target-secret-token\n")
    write_targets(hub["config_dir"], [{
        "name": "mock-target",
        "tailscale_host": "127.0.0.1",
        "base_url": f"http://127.0.0.1:{port}",
        "enabled": True,
        "auth_token_file": str(token_file),
        "capabilities": ["health", "typed_tools"],
    }])
    hub["server"].app.registry.reload()

    registered_a, tokens_a, _ = issue_tokens(hub)
    registered_b, tokens_b, _ = issue_tokens(hub)
    cookie, _ = _sign_in(hub)
    status, headers, page = hub["client"].request("GET", "/account", headers={"Cookie": cookie})
    assert status == 200
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"
    assert b"Connected OAuth clients" in page
    assert b"Active browser sessions" in page
    assert b"Targets health and latency" in page
    assert b"Recent activity" in page
    assert b"mock-target" in page
    assert b"ms" in page
    assert b"target-secret-token" not in page
    assert registered_a["client_id"].encode() in page

    status, _, page = hub["client"].form(
        f"/account/clients/{registered_a['client_id']}/revoke",
        {},
        headers={"Cookie": cookie},
    )
    assert status == 200
    status, _, body = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={"Authorization": "Bearer " + tokens_a["access_token"], "Accept": "application/json"},
    )
    assert status == 401
    status, _, body = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}},
        headers={"Authorization": "Bearer " + tokens_b["access_token"], "Accept": "application/json"},
    )
    assert status == 200
    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "client_id": registered_a["client_id"],
        "refresh_token": tokens_a["refresh_token"],
    })
    assert status == 401


def _p256_fixture():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_numbers()
    x = public.x.to_bytes(32, "big")
    y = public.y.to_bytes(32, "big")
    cose = cbor_encode({1: 2, 3: -7, -1: 1, -2: x, -3: y})
    cred_id = os.urandom(16)
    return private, cose, cred_id


def _auth_data(*, rp_id: str, sign_count: int, attested: bytes | None = None) -> bytes:
    flags = 0x01 | (0x40 if attested is not None else 0)
    data = hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + sign_count.to_bytes(4, "big")
    if attested is not None:
        data += attested
    return data


def test_webauthn_register_login_reject_and_delete(hub):
    cookie, _ = _sign_in(hub)
    status, _, options = hub["client"].json("POST", "/webauthn/register/options", {}, headers={"Cookie": cookie})
    assert status == 200
    private, cose, cred_id = _p256_fixture()
    rp_id = rp_id_for_issuer(ISSUER)
    origin = origin_for_issuer(ISSUER)
    attested = (b"\x00" * 16) + len(cred_id).to_bytes(2, "big") + cred_id + cose
    auth_data = _auth_data(rp_id=rp_id, sign_count=1, attested=attested)
    client_data = json.dumps({
        "type": "webauthn.create",
        "challenge": options["challenge"],
        "origin": origin,
    }, separators=(",", ":")).encode("utf-8")
    attestation = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
    status, _, registered = hub["client"].json("POST", "/webauthn/register/verify", {
        "id": b64url_encode(cred_id),
        "label": "pytest-key",
        "response": {
            "clientDataJSON": b64url_encode(client_data),
            "attestationObject": b64url_encode(attestation),
        },
    }, headers={"Cookie": cookie})
    assert status == 200
    stored = json.loads((hub["config_dir"] / "passkeys.json").read_text(encoding="utf-8"))
    assert_private_permissions(hub["config_dir"] / "passkeys.json", 0o600)
    cred_key = registered["id"]
    assert cred_key in stored["credentials"]

    status, _, page = hub["client"].request("GET", "/account")
    assert b"Sign in with Passkey" in page

    status, _, login_opts = hub["client"].json("POST", "/webauthn/login/options", {})
    assert status == 200
    login_auth = _auth_data(rp_id=rp_id, sign_count=2)
    login_client = json.dumps({
        "type": "webauthn.get",
        "challenge": login_opts["challenge"],
        "origin": origin,
    }, separators=(",", ":")).encode("utf-8")
    signature = private.sign(login_auth + hashlib.sha256(login_client).digest(), ec.ECDSA(hashes.SHA256()))
    status, headers, body = hub["client"].json("POST", "/webauthn/login/verify", {
        "id": cred_key,
        "session_mode": "no_expire",
        "response": {
            "clientDataJSON": b64url_encode(login_client),
            "authenticatorData": b64url_encode(login_auth),
            "signature": b64url_encode(signature),
        },
    })
    assert status == 200
    assert "Max-Age=34560000" in headers["set-cookie"]

    status, _, bad_opts = hub["client"].json("POST", "/webauthn/login/options", {})
    bad_client = json.dumps({
        "type": "webauthn.get",
        "challenge": bad_opts["challenge"],
        "origin": "https://evil.example",
    }, separators=(",", ":")).encode("utf-8")
    bad_auth = _auth_data(rp_id=rp_id, sign_count=3)
    bad_sig = private.sign(bad_auth + hashlib.sha256(bad_client).digest(), ec.ECDSA(hashes.SHA256()))
    status, _, bad = hub["client"].json("POST", "/webauthn/login/verify", {
        "id": cred_key,
        "response": {
            "clientDataJSON": b64url_encode(bad_client),
            "authenticatorData": b64url_encode(bad_auth),
            "signature": b64url_encode(bad_sig),
        },
    })
    assert status == 401
    assert bad["error"] == "WEBAUTHN_ORIGIN_INVALID"

    status, _, chal_opts = hub["client"].json("POST", "/webauthn/login/options", {})
    wrong_client = json.dumps({
        "type": "webauthn.get",
        "challenge": "not-the-challenge",
        "origin": origin,
    }, separators=(",", ":")).encode("utf-8")
    status, _, bad = hub["client"].json("POST", "/webauthn/login/verify", {
        "id": cred_key,
        "response": {
            "clientDataJSON": b64url_encode(wrong_client),
            "authenticatorData": b64url_encode(_auth_data(rp_id=rp_id, sign_count=4)),
            "signature": b64url_encode(bad_sig),
        },
    })
    assert status == 401
    assert bad["error"] == "WEBAUTHN_CHALLENGE_INVALID"

    status, _, chal_opts = hub["client"].json("POST", "/webauthn/login/options", {})
    good_client = json.dumps({
        "type": "webauthn.get",
        "challenge": chal_opts["challenge"],
        "origin": origin,
    }, separators=(",", ":")).encode("utf-8")
    status, _, bad = hub["client"].json("POST", "/webauthn/login/verify", {
        "id": cred_key,
        "response": {
            "clientDataJSON": b64url_encode(good_client),
            "authenticatorData": b64url_encode(_auth_data(rp_id=rp_id, sign_count=5)),
            "signature": b64url_encode(b"\x00" * 64),
        },
    })
    assert status == 401
    assert bad["error"] == "WEBAUTHN_SIGNATURE_INVALID"

    status, _, page = hub["client"].form(
        f"/account/passkeys/{cred_key}/delete",
        {},
        headers={"Cookie": cookie},
    )
    assert status == 200
    stored = json.loads((hub["config_dir"] / "passkeys.json").read_text(encoding="utf-8"))
    assert cred_key not in stored["credentials"]


def test_target_bind_allowlists_and_extended_read(tmp_path):
    try:
        validate_bind_host("0.0.0.0")
        raise AssertionError("wildcard bind should fail closed")
    except HubError as exc:
        assert exc.code == "TARGET_BIND_WILDCARD_REFUSED"
    try:
        validate_bind_host("::")
        raise AssertionError("wildcard bind should fail closed")
    except HubError as exc:
        assert exc.code == "TARGET_BIND_WILDCARD_REFUSED"
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_bind_host("100.64.1.20") == "100.64.1.20"
    try:
        validate_bind_host("8.8.8.8")
        raise AssertionError("public bind should fail closed")
    except HubError as exc:
        assert exc.code == "TARGET_BIND_REFUSED"

    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "note.txt").write_text("inside", encoding="utf-8")
    runtime = TargetRuntime("token", sandbox)
    lease = {"scope": "system_diagnostics", "expires_at": int(time.time()) + 60, "lease_id": "l1", "target": "local"}
    diag = runtime.elevated_call("system_diagnostics", {}, lease)
    assert diag["state"] == "SYSTEM_DIAGNOSTICS"

    try:
        runtime.elevated_call("service_status", {"service": "nginx"}, {**lease, "scope": "service_status"})
        raise AssertionError("empty service allowlist should fail closed")
    except HubError as exc:
        assert exc.code == "SERVICE_ALLOWLIST_EMPTY"
    try:
        runtime.elevated_call("extended_fs_read", {"root": str(allowed), "rel_path": "note.txt"}, {**lease, "scope": "extended_fs_read"})
        raise AssertionError("empty read roots should fail closed")
    except HubError as exc:
        assert exc.code == "READ_ROOTS_EMPTY"

    jailed = TargetRuntime("token", sandbox, allowed_read_roots=(str(allowed),), allowed_services=("deskpilot-hub",))
    read = jailed.elevated_call(
        "extended_fs_read",
        {"root": str(allowed), "rel_path": "note.txt"},
        {**lease, "scope": "extended_fs_read"},
    )
    assert read["value"] == "inside"
    try:
        jailed.elevated_call(
            "extended_fs_read",
            {"root": str(allowed), "rel_path": "../sandbox"},
            {**lease, "scope": "extended_fs_read"},
        )
        raise AssertionError("traversal should be refused")
    except HubError as exc:
        assert exc.code == "PATH_TRAVERSAL_REFUSED"


def test_owner_pages_csp_and_theme_selector(hub):
    for path in ("/", "/account", "/approvals"):
        status, headers, page = hub["client"].request("GET", path)
        assert status == 200
        csp = headers["content-security-policy"]
        assert "form-action 'self'" in csp
        assert "script-src 'self'" in csp
        assert b"data-theme-select" in page
        assert b"/static/hub.js" in page
        assert b"deskpilot_theme" not in page.lower()

    cookie, _ = _sign_in(hub)
    status, headers, page = hub["client"].request("GET", "/account", headers={"Cookie": cookie})
    assert status == 200
    assert b"Owner control panel" in page
    assert b"target-card" in page or b"Targets health" in page
    assert "content-security-policy" in headers
