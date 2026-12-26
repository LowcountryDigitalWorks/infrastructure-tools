"""Independent review corrections: CSP, CORS, OAuth redirect allowlists."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from deskpilot_hub.errors import HubError
from deskpilot_hub.oauth import validate_redirect_uri
from deskpilot_hub.pages import HTML_HEADERS, html_headers_for_oauth_redirect, redirect_form_action_origin
from deskpilot_hub.crypto_util import write_private_file
from conftest import HubClient
from deskpilot_hub.config import HUB_FILE, load_config
from deskpilot_hub.http_server import HubHttpServer


def test_csp_uses_self_stylesheet_not_unsafe_inline():
    csp = HTML_HEADERS["Content-Security-Policy"]
    assert "style-src 'self'" in csp
    assert "'unsafe-inline'" not in csp


def test_redirect_form_action_origin_from_validated_uri():
    assert redirect_form_action_origin("https://chatgpt.com/connector_platform_oauth_redirect") == "https://chatgpt.com"
    assert redirect_form_action_origin("http://127.0.0.1:9876/callback") == "http://127.0.0.1:9876"
    assert redirect_form_action_origin("javascript:alert(1)") is None
    assert redirect_form_action_origin("https://evil.com;https://other") is None


def test_html_headers_for_oauth_redirect_omits_form_action_for_validated_uri():
    csp = html_headers_for_oauth_redirect("https://chatgpt.com/cb")["Content-Security-Policy"]
    assert "form-action" not in csp
    assert "style-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "connect-src 'self'" in csp
    assert "* " not in csp
    base = html_headers_for_oauth_redirect("not-a-uri")["Content-Security-Policy"]
    assert base == HTML_HEADERS["Content-Security-Policy"]
    assert "form-action 'self'" in base


def test_hub_css_served_with_no_store(hub):
    status, headers, body = hub["client"].request("GET", "/static/hub.css")
    assert status == 200
    assert headers.get("content-type", "").startswith("text/css")
    assert headers.get("cache-control") == "no-store"
    assert b":root" in body
    page_status, _, page = hub["client"].request("GET", "/")
    assert page_status == 200
    assert '/static/hub.css' in page.decode("utf-8")
    assert "<style>" not in page.decode("utf-8")


def test_cors_no_wildcard_by_default(hub):
    status, headers, _ = hub["client"].json("GET", "/.well-known/oauth-authorization-server")
    assert status == 200
    assert "access-control-allow-origin" not in headers


def test_cors_allowlisted_origin_echoed(tmp_path: Path, owner_env):
    hub_path = owner_env["config_dir"] / HUB_FILE
    data = json.loads(hub_path.read_text(encoding="utf-8"))
    data["allowed_cors_origins"] = ["https://chatgpt.com"]
    write_private_file(hub_path, json.dumps(data, indent=2, sort_keys=True) + "\n")
    config = load_config(owner_env["config_dir"], host="127.0.0.1", port=0)
    server = HubHttpServer(config)
    thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    client = HubClient(host, port)
    try:
        status, headers, _ = client.json(
            "GET",
            "/.well-known/oauth-authorization-server",
            headers={"Origin": "https://chatgpt.com"},
        )
        assert status == 200
        assert headers.get("access-control-allow-origin") == "https://chatgpt.com"
        assert headers.get("vary") == "Origin"
        assert "access-control-allow-credentials" not in headers
        bad_status, bad_headers, _ = client.json(
            "GET",
            "/.well-known/oauth-authorization-server",
            headers={"Origin": "https://evil.example"},
        )
        assert bad_status == 200
        assert "access-control-allow-origin" not in bad_headers
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_redirect_https_and_loopback_allowed():
    validate_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect")
    validate_redirect_uri("http://127.0.0.1:9876/callback")
    validate_redirect_uri("http://localhost/cb")


def test_redirect_custom_scheme_rejected_by_default():
    with pytest.raises(HubError) as exc:
        validate_redirect_uri("com.openai.chatgpt://oauth")
    assert exc.value.code == "INVALID_REDIRECT_URI"


def test_redirect_custom_scheme_opt_in():
    allow = frozenset({"com.openai.chatgpt"})
    assert validate_redirect_uri(
        "com.openai.chatgpt://callback",
        allowed_custom_schemes=allow,
    )


def test_dcr_rejects_unknown_custom_scheme(hub):
    status, _, body = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["myapp://cb"],
        "token_endpoint_auth_method": "none",
    })
    assert status == 400
    assert body["error"] == "INVALID_REDIRECT_URI"


def test_chatgpt_https_redirect_still_registers(hub):
    status, _, body = hub["client"].json("POST", "/oauth/register", {
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "none",
    })
    assert status == 201