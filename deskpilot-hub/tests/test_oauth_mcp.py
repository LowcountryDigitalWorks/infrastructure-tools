from __future__ import annotations

import json
from fixture_permissions import assert_private_permissions, private_fixture_root, set_fixture_public_read, write_private_fixture
from pathlib import Path

from deskpilot_hub.cli import main
from deskpilot_hub.config import load_config
from deskpilot_hub.errors import HubError

from conftest import ISSUER, authorize, issue_tokens, pkce_pair, register_client, write_targets


def test_healthz_unauthenticated(hub):
    status, _, body = hub["client"].json("GET", "/healthz")
    assert status == 200
    assert body == {"service": "deskpilot-hub", "status": "ok", "version": "0.2.1.dev1"}


def test_protected_resource_and_authorization_server_metadata(hub):
    status, headers, body = hub["client"].json("GET", "/.well-known/oauth-protected-resource")
    assert status == 200
    assert body["resource"] == ISSUER + "/mcp"
    assert body["authorization_servers"] == [ISSUER]
    status, _, mcp_body = hub["client"].json("GET", "/.well-known/oauth-protected-resource/mcp")
    assert status == 200
    assert mcp_body["resource"] == ISSUER + "/mcp"
    status, _, as_body = hub["client"].json("GET", "/.well-known/oauth-authorization-server")
    assert status == 200
    assert as_body["issuer"] == ISSUER
    assert as_body["code_challenge_methods_supported"] == ["S256"]
    assert as_body["registration_endpoint"].endswith("/oauth/register")
    assert "client_secret_basic" in as_body["token_endpoint_auth_methods_supported"]
    assert as_body["authorization_response_iss_parameter_supported"] is True
    status, _, oidc = hub["client"].json("GET", "/.well-known/openid-configuration")
    assert status == 404
    assert oidc["error"] == "not_found"


def test_unauthenticated_mcp_returns_www_authenticate(hub):
    status, headers, body = hub["client"].json("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert status == 401
    assert body["error"] == "unauthorized"
    challenge = headers["www-authenticate"]
    assert 'resource_metadata="' + ISSUER + '/.well-known/oauth-protected-resource/mcp"' in challenge
    assert 'scope="mcp"' in challenge
    assert "access-control-allow-origin" not in headers
    assert "mcp-session-id" in headers.get("access-control-expose-headers", "").lower()


def test_dynamic_client_registration_rejects_invalid_redirect(hub):
    status, _, body = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["http://evil.example/callback"],
        "token_endpoint_auth_method": "none",
        "client_name": "bad",
    })
    assert status == 400
    assert body["error"] == "INVALID_REDIRECT_URI"


def test_pkce_plain_and_invalid_verifier_rejected(hub):
    client = hub["client"]
    registered = register_client(client)
    verifier, challenge = pkce_pair()
    status, _, _ = client.request(
        "GET",
        "/oauth/authorize?response_type=code&client_id="
        + registered["client_id"]
        + "&redirect_uri=http://127.0.0.1:9876/callback&code_challenge="
        + challenge
        + "&code_challenge_method=plain",
    )
    assert status == 400
    code = authorize(
        client,
        client_id=registered["client_id"],
        redirect_uri="http://127.0.0.1:9876/callback",
        challenge=challenge,
        passphrase=hub["passphrase"],
    )
    status, _, raw = client.form("/oauth/token", {
        "grant_type": "authorization_code",
        "client_id": registered["client_id"],
        "code": code,
        "redirect_uri": "http://127.0.0.1:9876/callback",
        "code_verifier": "a" * 43,
    })
    assert status == 400
    assert json.loads(raw.decode())["error"] == "INVALID_CODE_VERIFIER"


def test_full_oauth_refresh_rotation_and_mcp_tools(hub, mock_target):
    host, port = mock_target.server_address[:2]
    token_file = hub["config_dir"] / "target.token"
    write_private_fixture(token_file, "target-secret-token\n")
    write_targets(hub["config_dir"], [
        {
            "name": "mock-target",
            "tailscale_host": "127.0.0.1",
            "base_url": f"http://127.0.0.1:{port}",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools"],
        },
        {
            "name": "offline-target",
            "tailscale_host": "127.0.0.1",
            "base_url": "http://127.0.0.1:1",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools"],
        },
        {
            "name": "disabled-target",
            "tailscale_host": "plex-htpc",
            "base_url": "http://plex-htpc:8741",
            "enabled": False,
            "auth_token_env": "DESKPILOT_TARGET_PLEX_HTPC_TOKEN",
            "capabilities": ["health", "typed_tools"],
        },
    ])
    hub["server"].app.registry.reload()

    registered, tokens, _ = issue_tokens(hub)
    access = tokens["access_token"]
    refresh = tokens["refresh_token"]
    auth = {"Authorization": "Bearer " + access, "Accept": "application/json"}

    status, headers, init = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}},
        headers=auth,
    )
    assert status == 200
    session = headers["mcp-session-id"]
    assert init["result"]["serverInfo"]["name"] == "deskpilot-hub"
    auth_session = {**auth, "Mcp-Session-Id": session}

    status, _, listed = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        headers=auth_session,
    )
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert "deskpilot_list_targets" in names
    assert "deskpilot_target_health" in names
    assert "deskpilot_call" in names
    assert "deskpilot_hosts_list" in names

    status, _, called = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "deskpilot_list_targets", "arguments": {}}},
        headers=auth_session,
    )
    payload = called["result"]["structuredContent"]
    by_name = {item["name"]: item for item in payload["targets"]}
    assert by_name["mock-target"]["reachable"] is True
    assert by_name["offline-target"]["reachable"] is False
    assert by_name["disabled-target"]["enabled"] is False

    status, _, health = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "deskpilot_target_health", "arguments": {"target": "mock-target"}}},
        headers=auth_session,
    )
    assert health["result"]["isError"] is False
    assert health["result"]["structuredContent"]["target"]["reachable"] is True

    status, _, offline = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "deskpilot_target_health", "arguments": {"target": "offline-target"}}},
        headers=auth_session,
    )
    assert offline["result"]["isError"] is True
    assert offline["result"]["structuredContent"]["error"] == "TARGET_OFFLINE"

    status, _, proxied = hub["client"].json(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "deskpilot_call", "arguments": {"target": "mock-target", "operation": "hosts_list", "arguments": {}}}},
        headers=auth_session,
    )
    assert proxied["result"]["isError"] is False
    assert proxied["result"]["structuredContent"]["result"]["state"] == "HOSTS_ENUMERATED"

    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "client_id": registered["client_id"],
        "refresh_token": refresh,
    })
    assert status == 200
    rotated = json.loads(raw.decode())
    assert rotated["refresh_token"] != refresh
    status, _, reused = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "client_id": registered["client_id"],
        "refresh_token": refresh,
    })
    assert status == 400

    status, _, _ = hub["client"].request("DELETE", "/mcp", headers={**auth, "Mcp-Session-Id": session})
    assert status == 204

    audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
    assert "mcp.tool_ok" in audit
    assert access not in audit
    assert refresh not in audit
    assert hub["passphrase"] not in audit
    assert "target-secret-token" not in audit


def test_init_owner_permissions_and_fail_closed_startup(tmp_path: Path):
    secret_root = private_fixture_root(tmp_path, "secrets")
    config_dir = tmp_path / "cfg"
    passphrase_out = secret_root / "pass.txt"
    rc = main(["init-owner", "--config-dir", str(config_dir), "--issuer", ISSUER, "--passphrase-out", str(passphrase_out)])
    assert rc == 0
    for name in ("owner.json", "signing.key", "hub.json", "targets.json"):
        assert_private_permissions(config_dir / name, 0o600)
    assert_private_permissions(config_dir, 0o700)
    assert_private_permissions(passphrase_out, 0o600)
    load_config(config_dir)

    empty = tmp_path / "empty"
    empty.mkdir()
    try:
        load_config(empty)
        raise AssertionError("expected fail-closed startup")
    except HubError as exc:
        assert exc.code == "OWNER_CONFIG_REQUIRED"

    rc = main(["serve", "--config-dir", str(empty), "--host", "127.0.0.1", "--port", "8787"])
    assert rc == 1


def test_serve_refuses_world_readable_secrets(owner_env):
    path = owner_env["config_dir"] / "signing.key"
    set_fixture_public_read(path, enabled=True)
    try:
        try:
            load_config(owner_env["config_dir"])
            raise AssertionError("expected insecure permissions refusal")
        except HubError as exc:
            assert exc.code == "INSECURE_CONFIG_PERMISSIONS"
    finally:
        set_fixture_public_read(path, enabled=False)
    assert_private_permissions(path, 0o600)
    load_config(owner_env["config_dir"])
