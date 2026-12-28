from __future__ import annotations

import json
from fixture_permissions import assert_private_permissions, private_fixture_root, write_private_fixture
import threading
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from deskpilot_hub.cli import main
from deskpilot_hub.target_agent import TargetHttpServer, TargetRuntime, init_target, load_token

from conftest import ISSUER, pkce_pair, register_client, write_targets

CHATGPT_STABLE = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_CALLBACK = "https://chatgpt.com/connector/oauth/cb_test_123"


def _cookie_from(headers: dict) -> str:
    raw = headers.get("set-cookie", "")
    return raw.split(";", 1)[0]


def test_chatgpt_redirect_uris_register_and_authorize(hub):
    for redirect in (CHATGPT_STABLE, CHATGPT_CALLBACK):
        registered = register_client(hub["client"], redirect)
        _, challenge = pkce_pair()
        status, headers, page = hub["client"].request(
            "GET",
            "/oauth/authorize?" + urlencode({
                "response_type": "code",
                "client_id": registered["client_id"],
                "redirect_uri": redirect,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": ISSUER + "/mcp",
                "scope": "mcp",
            }),
        )
        assert status == 200
        assert b"30 days" in page
        assert b"Remember this browser for 30 days" not in page
        assert b'name="remember"' not in page
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert "content-security-policy" in headers


def test_authorize_html_error_for_invalid_client(hub):
    status, headers, page = hub["client"].request(
        "GET",
        "/oauth/authorize?response_type=code&client_id=missing&redirect_uri="
        + CHATGPT_STABLE
        + "&code_challenge=" + ("a" * 43)
        + "&code_challenge_method=S256",
        headers={"Accept": "text/html"},
    )
    assert status == 401
    assert b"Request refused" in page
    assert headers["content-type"].startswith("text/html")


def test_setup_cookie_one_click_refresh_and_signout_all(hub, tmp_path, capsys):
    rc = main(["mint-setup-link", "--config-dir", str(hub["config_dir"]), "--ttl-minutes", "30"])
    assert rc == 0
    url = capsys.readouterr().out.strip()
    token = url.rsplit("/", 1)[-1]
    assert url.startswith(ISSUER + "/setup/")
    stored = json.loads((hub["config_dir"] / "setup_tokens.json").read_text(encoding="utf-8"))
    assert token not in json.dumps(stored)
    assert_private_permissions(hub["config_dir"] / "setup_tokens.json", 0o600)

    status, _, page = hub["client"].request("GET", "/setup/" + token)
    assert status == 200
    assert b'autocomplete="new-password"' in page
    assert b'value="eddie"' in page

    (hub["config_dir"] / "owner.passphrase").write_text("legacy\n", encoding="utf-8")
    new_pass = "owner-passphrase-42"
    status, headers, success = hub["client"].form("/setup/" + token, {
        "username": "eddie",
        "passphrase": new_pass,
        "confirm": new_pass,
    })
    assert status == 200
    assert b"Passphrase saved" in success
    cookie = _cookie_from(headers)
    assert cookie.startswith("deskpilot_owner_session=")
    assert "HttpOnly" in headers["set-cookie"]
    assert "SameSite=Lax" in headers["set-cookie"]
    assert "Secure" in headers["set-cookie"]
    assert not (hub["config_dir"] / "owner.passphrase").exists()
    status, _, reused = hub["client"].request("GET", "/setup/" + token)
    assert status == 404

    registered = register_client(hub["client"], CHATGPT_STABLE)
    verifier, challenge = pkce_pair()
    status, _, consent = hub["client"].request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": CHATGPT_STABLE,
            "state": "abc",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": ISSUER,
            "scope": "mcp",
        }),
        headers={"Cookie": cookie},
    )
    assert status == 200
    assert b"Approve" in consent
    assert b"Owner passphrase" not in consent

    status, headers, _ = hub["client"].form("/oauth/authorize", {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": CHATGPT_STABLE,
        "state": "abc",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": ISSUER,
        "scope": "mcp",
        "approve": "1",
    }, headers={"Cookie": cookie})
    assert status == 302
    assert "form-action" not in headers["content-security-policy"]
    code = parse_qs(urlsplit(headers["location"]).query)["code"][0]
    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "authorization_code",
        "client_id": registered["client_id"],
        "code": code,
        "redirect_uri": CHATGPT_STABLE,
        "code_verifier": verifier,
        "resource": ISSUER + "/mcp",
    })
    assert status == 200
    tokens = json.loads(raw.decode())
    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "client_id": registered["client_id"],
        "refresh_token": tokens["refresh_token"],
    })
    assert status == 200

    status, headers, page = hub["client"].request("POST", "/account/signout-all", body=b"", headers={"Cookie": cookie})
    assert status == 200
    assert b"signed out" in page.lower()
    status, _, consent = hub["client"].request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": CHATGPT_STABLE,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": ISSUER,
            "scope": "mcp",
        }),
        headers={"Cookie": cookie},
    )
    assert status == 200
    assert b"Owner passphrase" in consent


def test_landing_page_and_account_passphrase_change(hub):
    status, headers, page = hub["client"].request("GET", "/")
    assert status == 200
    assert b"DeskPilot Remote MCP Hub" in page
    assert (ISSUER + "/mcp").encode() in page
    assert b"Copy MCP URL" in page
    assert b"100." not in page
    assert b"pc-office-2023" not in page
    assert b"Sign in to view target status" in page
    assert headers["x-frame-options"] == "DENY"

    status, headers, _ = hub["client"].form("/account", {
        "username": "eddie",
        "passphrase": hub["passphrase"],
        "remember": "1",
    })
    assert status == 200
    cookie = _cookie_from(headers)
    status, changed_headers, page = hub["client"].form("/account/passphrase", {
        "current": hub["passphrase"],
        "passphrase": "replacement-pass-99",
        "confirm": "replacement-pass-99",
    }, headers={"Cookie": cookie})
    assert status == 200
    assert b"Passphrase updated" in page
    assert b"revoked" in page
    status, _, signed_out = hub["client"].request("GET", "/account", headers={"Cookie": cookie})
    assert status == 200
    assert b"Owner passphrase" in signed_out
    fresh = _cookie_from(changed_headers)
    status, _, still_in = hub["client"].request("GET", "/account", headers={"Cookie": fresh})
    assert b"Change passphrase" in still_in


def test_mcp_unknown_session_404_annotations_and_cors(hub):
    registered, tokens, _ = __import__("conftest").issue_tokens(hub)
    auth = {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json"}
    status, headers, init = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}},
        headers=auth,
    )
    assert status == 200
    assert "access-control-allow-origin" not in headers
    assert "mcp-session-id" in headers["access-control-expose-headers"].lower()
    session = headers["mcp-session-id"]
    status, _, missing = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        headers={**auth, "Mcp-Session-Id": "expired-session"},
    )
    assert status == 404
    status, _, listed = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        headers={**auth, "Mcp-Session-Id": session},
    )
    tools = listed["result"]["tools"]
    assert len(tools) == 16
    for tool in tools:
        assert "annotations" in tool
        if tool["name"] in {
            "deskpilot_list_targets", "deskpilot_target_health", "deskpilot_hosts_list",
            "deskpilot_process_read", "deskpilot_fs_read", "deskpilot_run_fixed_canary",
            "deskpilot_elevated_status", "deskpilot_patch_queue_status",
            "deskpilot_allowlisted_socket_read",
        }:
            assert tool["annotations"]["readOnlyHint"] is True
            assert tool["annotations"]["idempotentHint"] is True
        else:
            assert tool["annotations"]["readOnlyHint"] is False
        if tool["name"] == "deskpilot_elevated_call":
            assert tool["annotations"]["destructiveHint"] is True
        else:
            assert tool["annotations"]["destructiveHint"] is False
        assert tool["annotations"]["openWorldHint"] is False


def test_init_target_and_hub_round_trip(hub, tmp_path, capsys):
    target_dir = tmp_path / "target"
    sandbox = tmp_path / "sandbox"
    token_file = target_dir / "token"
    rc = main([
        "init-target",
        "--config-dir", str(target_dir),
        "--sandbox-dir", str(sandbox),
        "--token-out", str(token_file),
    ])
    assert rc == 0
    out = capsys.readouterr().out
    token = token_file.read_text(encoding="utf-8").strip()
    assert token not in out
    assert_private_permissions(token_file, 0o600)
    assert_private_permissions(target_dir, 0o700)
    assert_private_permissions(sandbox, 0o700)

    runtime = TargetRuntime(load_token(token_file), sandbox, allow_writes=False)
    server = TargetHttpServer("127.0.0.1", 0, runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        write_targets(hub["config_dir"], [{
            "name": "local-linux",
            "tailscale_host": "127.0.0.1",
            "base_url": f"http://127.0.0.1:{port}",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools"],
        }])
        hub["server"].app.registry.reload()
        _, tokens, _ = __import__("conftest").issue_tokens(hub)
        auth = {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json"}
        status, headers, _ = hub["client"].json(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}},
            headers=auth,
        )
        session = {**auth, "Mcp-Session-Id": headers["mcp-session-id"]}

        def call(name, arguments):
            status, _, body = hub["client"].json(
                "POST", "/mcp",
                {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
                headers=session,
            )
            assert status == 200
            return body["result"]

        listed = call("deskpilot_list_targets", {})
        assert listed["structuredContent"]["targets"][0]["reachable"] is True
        health = call("deskpilot_target_health", {"target": "local-linux"})
        assert health["isError"] is False
        hosts = call("deskpilot_hosts_list", {"target": "local-linux", "arguments": {}})
        assert hosts["structuredContent"]["result"]["state"] == "HOSTS_ENUMERATED"
        canary = call("deskpilot_run_fixed_canary", {"target": "local-linux", "arguments": {}})
        assert canary["structuredContent"]["result"]["state"] == "CANARY_OK"
        procs = call("deskpilot_process_read", {"target": "local-linux", "arguments": {}})
        assert procs["structuredContent"]["result"]["state"] == "PROCESS_READ"
        denied = call("deskpilot_fs_write", {"target": "local-linux", "arguments": {"rel_path": "note.txt", "value": "hello"}})
        assert denied["isError"] is True
        assert denied["structuredContent"]["error"] == "WRITE_NOT_AUTHORIZED"
        write_targets(hub["config_dir"], [{
            "name": "local-linux",
            "tailscale_host": "127.0.0.1",
            "base_url": f"http://127.0.0.1:{port}",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools", "write"],
        }])
        hub["server"].app.registry.reload()
        still_denied = call("deskpilot_fs_write", {"target": "local-linux", "arguments": {"rel_path": "note.txt", "value": "hello"}})
        assert still_denied["isError"] is True
        assert still_denied["structuredContent"]["error"] == "WRITE_NOT_AUTHORIZED"
        runtime.allow_writes = True
        written = call("deskpilot_fs_write", {"target": "local-linux", "arguments": {"rel_path": "note.txt", "value": "hello"}})
        assert written["isError"] is False
        read = call("deskpilot_fs_read", {"target": "local-linux", "arguments": {"rel_path": "note.txt"}})
        assert read["structuredContent"]["result"]["value"] == "hello"
        traversal = call("deskpilot_fs_read", {"target": "local-linux", "arguments": {"rel_path": "../etc/passwd"}})
        assert traversal["isError"] is True
        blocked = call("deskpilot_call", {"target": "local-linux", "operation": "fs_read", "arguments": {"path": "note.txt"}})
        assert blocked["isError"] is True
        assert blocked["structuredContent"]["error"] == "IDENTITY_INJECTION_REFUSED"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_target_serve_fail_closed(tmp_path):
    rc = main(["target-serve", "--host", "127.0.0.1", "--port", "8741", "--token-file", str(tmp_path / "missing"), "--sandbox-dir", str(tmp_path)])
    assert rc == 1


def test_set_passphrase_cli(owner_env, tmp_path):
    path = private_fixture_root(tmp_path, "passphrase-file") / "new.pass"
    write_private_fixture(path, "cli-passphrase-77\n")
    rc = main(["set-passphrase", "--config-dir", str(owner_env["config_dir"]), "--passphrase-file", str(path)])
    assert rc == 0
