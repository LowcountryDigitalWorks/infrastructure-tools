"""DeskPilot v0.4.0 PR 1: owner fleet API, console serving, theme cookie."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from deskpilot_hub.crypto_util import write_private_file
from deskpilot_hub.pages import HTML_HEADERS
from deskpilot_hub.target_agent import TargetHttpServer, TargetRuntime, init_target, load_token
from deskpilot_hub.theme import parse_theme_cookie, stamp_html_theme

from conftest import write_targets


def _sign_in(hub) -> str:
    status, headers, _ = hub["client"].form("/account", {
        "passphrase": hub["passphrase"],
        "session_mode": "30d",
    })
    assert status == 200
    cookie = headers.get("set-cookie", "").split(";", 1)[0]
    assert cookie.startswith("deskpilot_owner_session=")
    return cookie


def _start_target(tmp_path: Path, *, roots: tuple[str, ...] = ()):
    target_dir = tmp_path / "target"
    sandbox = target_dir / "sandbox"
    token_file = target_dir / "token"
    init_target(target_dir, sandbox, token_file)
    runtime = TargetRuntime(load_token(token_file), sandbox, allowed_read_roots=roots)
    server = TargetHttpServer("127.0.0.1", 0, runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, token_file, runtime


def test_theme_cookie_allowlist_and_html_stamp():
    assert parse_theme_cookie(None) == "system"
    assert parse_theme_cookie("deskpilot_theme=dark") == "dark"
    assert parse_theme_cookie("deskpilot_theme=neon") == "system"
    stamped = stamp_html_theme('<html lang="en"><head></head></html>', "light")
    assert stamped.startswith('<html lang="en" data-theme="light">')


def test_existing_pages_stamp_theme_and_keep_csp(hub):
    status, headers, page = hub["client"].request(
        "GET",
        "/account",
        headers={"Cookie": "deskpilot_theme=dark"},
    )
    assert status == 200
    assert b'<html lang="en" data-theme="dark">' in page
    csp = headers["content-security-policy"]
    assert "font-src 'self'" in csp
    assert "img-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "'unsafe-inline'" not in csp
    assert HTML_HEADERS["Content-Security-Policy"] == csp


def test_console_redirects_unauthenticated_to_sign_in(hub):
    status, headers, _ = hub["client"].request("GET", "/console/fleet")
    assert status == 302
    assert headers["location"] == "/account?next=/console/fleet"
    status, _, page = hub["client"].request("GET", "/account?next=/console/fleet")
    assert status == 200
    assert b'name="next" value="/console/fleet"' in page


def test_sign_in_returns_to_console(hub):
    status, headers, _ = hub["client"].form("/account", {
        "passphrase": hub["passphrase"],
        "session_mode": "30d",
        "next": "/console/fleet",
    })
    assert status == 302
    assert headers["location"] == "/console/fleet"


def test_console_index_served_for_owner_and_spa_fallback(hub):
    cookie = _sign_in(hub)
    for path in ("/console", "/console/", "/console/fleet", "/console/fleet/ldw-beats-01", "/console/settings"):
        status, headers, page = hub["client"].request("GET", path, headers={"Cookie": cookie + "; deskpilot_theme=light"})
        assert status == 200, path
        assert b"DeskPilot" in page
        assert b'data-theme="light"' in page
        assert b"<script>" not in page.lower()
        assert b"<style" not in page.lower()
        assert b"unsafe-inline" not in page.lower()
        csp = headers["content-security-policy"]
        assert "font-src 'self'" in csp
        assert "img-src 'self'" in csp
        assert headers.get("cache-control") == "no-store"


def test_passkey_console_return_uses_allowlisted_next():
    source = Path(__file__).resolve().parents[1] / "deskpilot_hub" / "static" / "webauthn.js"
    text = source.read_text(encoding="utf-8")
    assert "safeConsoleNext" in text
    assert "window.location.assign(nextPath)" in text
    assert 'nextPath.indexOf("/console/")' not in text


def test_console_assets_are_served(hub):
    status, headers, body = hub["client"].request("GET", "/console/theme-boot.js")
    assert status == 200
    assert b"deskpilot_theme" in body
    assert "javascript" in headers.get("content-type", "")


def test_owner_fleet_requires_session(hub):
    status, _, body = hub["client"].json("GET", "/api/owner/fleet")
    assert status == 401
    assert body["error"] == "OWNER_AUTH_REQUIRED"


def test_owner_fleet_forwards_health_fields_and_records_last_seen(hub, tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    server, thread, token_file, _runtime = _start_target(tmp_path, roots=(str(allowed),))
    try:
        port = server.server_address[1]
        write_targets(hub["config_dir"], [
            {
                "name": "ldw-beats-01",
                "tailscale_host": "127.0.0.1",
                "base_url": f"http://127.0.0.1:{port}",
                "enabled": True,
                "auth_token_file": str(token_file),
                "capabilities": ["health", "typed_tools"],
            },
            {
                "name": "plex-htpc",
                "tailscale_host": "plex-htpc",
                "base_url": "http://plex-htpc:8741",
                "enabled": False,
                "auth_token_env": "DESKPILOT_TARGET_PLEX_HTPC_TOKEN",
                "capabilities": ["health"],
            },
        ])
        hub["server"].app.registry.reload()
        cookie = _sign_in(hub)
        status, _, fleet = hub["client"].json("GET", "/api/owner/fleet", headers={"Cookie": cookie})
        assert status == 200
        by_name = {row["name"]: row for row in fleet["targets"]}
        online = by_name["ldw-beats-01"]
        assert online["status"] == "online"
        assert online["platform"] in {"linux", "windows"}
        assert online["host"]
        assert online["version"] == "0.4.0"
        assert online["arch"]
        assert online["allowed_read_roots"] == [str(allowed)]
        assert isinstance(online["last_seen"], int)
        assert online["latency_ms"] is not None
        disabled = by_name["plex-htpc"]
        assert disabled["status"] == "disabled"
        stored = json.loads((hub["config_dir"] / "last_seen.json").read_text(encoding="utf-8"))
        assert stored["targets"]["ldw-beats-01"] == online["last_seen"]

        status, _, detail = hub["client"].json(
            "GET",
            "/api/owner/fleet/ldw-beats-01",
            headers={"Cookie": cookie},
        )
        assert status == 200
        assert detail["name"] == "ldw-beats-01"
        assert detail["allowed_read_roots"] == [str(allowed)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unauthenticated_target_health_omits_roots(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    server, thread, _token_file, _runtime = _start_target(tmp_path, roots=(str(allowed),))
    try:
        from http.client import HTTPConnection

        port = server.server_address[1]
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/healthz")
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        conn.close()
        assert response.status == 200
        assert payload["version"] == "0.4.0"
        assert payload["platform"] in {"linux", "windows"}
        assert "allowed_read_roots" not in payload
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_owner_safe_checks_health_and_canary(hub, tmp_path):
    server, thread, token_file, _runtime = _start_target(tmp_path)
    try:
        port = server.server_address[1]
        write_targets(hub["config_dir"], [{
            "name": "ldw-beats-01",
            "tailscale_host": "127.0.0.1",
            "base_url": f"http://127.0.0.1:{port}",
            "enabled": True,
            "auth_token_file": str(token_file),
            "capabilities": ["health", "typed_tools"],
        }])
        hub["server"].app.registry.reload()
        cookie = _sign_in(hub)
        status, _, health = hub["client"].json(
            "POST",
            "/api/owner/targets/ldw-beats-01/checks/health",
            payload={},
            headers={"Cookie": cookie, "Origin": hub["issuer"]},
        )
        assert status == 200
        assert health["ok"] is True
        assert health["result"]["reachable"] is True

        status, _, canary = hub["client"].json(
            "POST",
            "/api/owner/targets/ldw-beats-01/checks/canary",
            payload={},
            headers={"Cookie": cookie, "Origin": hub["issuer"]},
        )
        assert status == 200
        assert canary["ok"] is True
        assert canary["result"]["state"] == "CANARY_OK"

        status, _, denied = hub["client"].json(
            "POST",
            "/api/owner/targets/ldw-beats-01/checks/canary",
            payload={},
            headers={"Cookie": cookie, "Origin": "https://evil.example"},
        )
        assert status == 403
        assert denied["error"] == "CSRF_REJECTED"

        status, _, refused = hub["client"].json(
            "POST",
            "/api/owner/targets/ldw-beats-01/checks/fs_write",
            payload={},
            headers={"Cookie": cookie, "Origin": hub["issuer"]},
        )
        assert status == 403
        assert refused["error"] == "CHECK_NOT_ALLOWED"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_older_target_health_falls_back_without_new_fields(hub, mock_target):
    port = mock_target.server_address[1]
    token_file = hub["config_dir"] / "mock.token"
    write_private_file(token_file, "target-secret-token\n")
    write_targets(hub["config_dir"], [{
        "name": "legacy-target",
        "tailscale_host": "127.0.0.1",
        "base_url": f"http://127.0.0.1:{port}",
        "enabled": True,
        "auth_token_file": str(token_file),
        "capabilities": ["health", "typed_tools"],
    }])
    hub["server"].app.registry.reload()
    cookie = _sign_in(hub)
    status, _, fleet = hub["client"].json("GET", "/api/owner/fleet", headers={"Cookie": cookie})
    assert status == 200
    row = fleet["targets"][0]
    assert row["reachable"] is True
    assert row["platform"] is None
    assert row["version"] is None
    assert row["allowed_read_roots"] is None
