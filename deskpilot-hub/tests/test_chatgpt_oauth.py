from __future__ import annotations

import base64
import json
from urllib.parse import quote, urlencode

from conftest import ISSUER, authorize, pkce_pair


def _basic_header(client_id: str, client_secret: str) -> str:
    raw = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def test_dcr_client_secret_basic_and_rfc7591_optional_fields(hub):
    status, _, body = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["authorization_code"],
        "client_name": "ChatGPT",
        "client_uri": "https://chatgpt.com",
        "software_id": "chatgpt-mcp",
        "software_version": "1.0",
        "logo_uri": "https://chatgpt.com/logo.png",
        "contacts": ["oauth@example.test"],
        "tos_uri": "https://chatgpt.com/tos",
        "policy_uri": "https://chatgpt.com/privacy",
        "scope": "mcp",
        "application_type": "web",
    })
    assert status == 201
    assert body["token_endpoint_auth_method"] == "client_secret_basic"
    assert body["client_secret"]
    assert body["client_secret_expires_at"] == 0
    assert body["grant_types"] == ["authorization_code", "refresh_token"]
    audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
    assert body["client_secret"] not in audit


def test_token_and_refresh_with_client_secret_basic(hub):
    status, _, registered = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["http://127.0.0.1:9876/callback"],
        "token_endpoint_auth_method": "client_secret_basic",
        "client_name": "basic-client",
    })
    assert status == 201
    verifier, challenge = pkce_pair()
    code = authorize(
        hub["client"],
        client_id=registered["client_id"],
        redirect_uri="http://127.0.0.1:9876/callback",
        challenge=challenge,
        passphrase=hub["passphrase"],
    )
    bad = hub["client"].form("/oauth/token", {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://127.0.0.1:9876/callback",
        "code_verifier": verifier,
        "resource": ISSUER,
    }, headers={"Authorization": _basic_header(registered["client_id"], "wrong-secret")})
    assert bad[0] == 401
    assert json.loads(bad[2].decode())["error"] == "INVALID_CLIENT"

    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": "http://127.0.0.1:9876/callback",
        "code_verifier": verifier,
        "resource": ISSUER,
    }, headers={"Authorization": _basic_header(registered["client_id"], registered["client_secret"])})
    assert status == 200
    tokens = json.loads(raw.decode())
    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
    }, headers={"Authorization": _basic_header(registered["client_id"], registered["client_secret"])})
    assert status == 200
    rotated = json.loads(raw.decode())
    assert rotated["refresh_token"] != tokens["refresh_token"]
    audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
    assert "oauth.token_rejected" in audit
    assert registered["client_secret"] not in audit
    assert tokens["access_token"] not in audit


def test_protected_resource_parity_www_authenticate_and_cors_preflight(hub):
    status, headers, body = hub["client"].json("GET", "/.well-known/oauth-protected-resource")
    assert status == 200
    assert body["resource"] == ISSUER + "/mcp"
    status, _, mcp_body = hub["client"].json("GET", "/.well-known/oauth-protected-resource/mcp")
    assert status == 200
    assert mcp_body["resource"] == ISSUER + "/mcp"
    status, headers, _ = hub["client"].json("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert status == 401
    assert 'resource_metadata="' + ISSUER + '/.well-known/oauth-protected-resource/mcp"' in headers["www-authenticate"]

    for path in (
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server",
        "/oauth/register",
        "/oauth/token",
        "/mcp",
    ):
        status, headers, _ = hub["client"].request("OPTIONS", path)
        assert status == 204
        assert "access-control-allow-origin" not in headers


def test_legacy_remember_checkbox_removed(hub):
    status, _, account = hub["client"].request("GET", "/account")
    assert status == 200
    assert b'type="checkbox"' not in account
    assert b"Remember this browser for 30 days" not in account
    registered = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "none",
        "client_name": "chatgpt",
    })[2]
    _, challenge = pkce_pair()
    status, _, page = hub["client"].request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": ISSUER + "/mcp",
            "scope": "mcp",
        }),
    )
    assert status == 200
    assert b'type="checkbox"' not in page
    assert b"Remember this browser for 30 days" not in page
    assert b"No expire (until revoked)" in page
    assert b"This visit only" in page


def test_oauth_authorize_csp_allows_validated_chatgpt_redirect(hub):
    registered = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "none",
        "client_name": "chatgpt",
    })[2]
    _, challenge = pkce_pair()
    status, headers, page = hub["client"].request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": ISSUER + "/mcp",
            "scope": "mcp",
        }),
    )
    assert status == 200
    assert b"Approve" in page or b"Authorize" in page
    csp = headers["content-security-policy"]
    assert "form-action 'self' https://chatgpt.com" in csp

    status, headers, _ = hub["client"].form("/oauth/authorize", {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": ISSUER + "/mcp",
        "scope": "mcp",
        "passphrase": "wrong-passphrase-value",
    })
    assert status == 401
    assert "form-action 'self' https://chatgpt.com" in headers["content-security-policy"]

    status, headers, _ = hub["client"].form("/oauth/authorize", {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": ISSUER + "/mcp",
        "scope": "mcp",
        "passphrase": hub["passphrase"],
    })
    assert status == 302
    assert headers["location"].startswith("https://chatgpt.com/")
    assert "form-action 'self' https://chatgpt.com" in headers["content-security-policy"]

    status, headers, _ = hub["client"].request("GET", "/account")
    assert status == 200
    assert "form-action 'self';" in headers["content-security-policy"]
    assert "https://chatgpt.com" not in headers["content-security-policy"]


def test_oauth_authorize_rejects_unregistered_redirect_with_self_only_csp(hub):
    registered = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "none",
        "client_name": "chatgpt",
    })[2]
    _, challenge = pkce_pair()
    status, headers, _ = hub["client"].request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "https://evil.example/oauth/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": ISSUER + "/mcp",
            "scope": "mcp",
        }),
    )
    assert status == 400
    csp = headers["content-security-policy"]
    assert "form-action 'self'" in csp
    assert "https://evil.example" not in csp
    assert "form-action 'self' https://" not in csp


def test_register_rejection_is_audited_without_secrets(hub):
    status, _, body = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["http://evil.example/callback"],
        "token_endpoint_auth_method": "client_secret_basic",
        "client_secret": "should-not-be-logged",
    })
    assert status == 400
    audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
    assert "oauth.register_rejected" in audit
    assert "should-not-be-logged" not in audit
