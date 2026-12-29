"""DeskPilot v0.3.0 P0 read-only diagnostics and approval UX."""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from deskpilot_hub.errors import HubError
from deskpilot_hub.pages import approvals_page
from deskpilot_hub.target_agent import TargetRuntime
from deskpilot_hub.targets import dispatch_elevated, Target


def _lease(scope: str) -> dict:
    return {"scope": scope, "expires_at": int(time.time()) + 120, "lease_id": "lease-test", "target": "local"}


def _runtime(tmp_path: Path, roots: tuple[str, ...] = ()) -> tuple[TargetRuntime, Path]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    (allowed / "note.txt").write_text("hello world\nsecond line\nthird line\n", encoding="utf-8")
    (allowed / "sub").mkdir()
    (allowed / "sub" / "inner.txt").write_text("inner", encoding="utf-8")
    runtime = TargetRuntime("token", sandbox, allowed_read_roots=roots or (str(allowed),))
    return runtime, allowed


def test_extended_fs_read_actions_and_absolute_path(tmp_path):
    runtime, allowed = _runtime(tmp_path)
    lease = _lease("extended_fs_read")
    legacy = runtime.elevated_call(
        "extended_fs_read",
        {"root": str(allowed), "rel_path": "note.txt"},
        lease,
    )
    assert legacy["value"].startswith("hello world")
    assert legacy["action"] == "read"

    absolute = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(allowed / "note.txt"), "action": "read", "max_bytes": 5},
        lease,
    )
    assert absolute["value"] == "hello"
    assert absolute["truncated"] is True

    offset = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(allowed / "note.txt"), "offset": 6, "max_bytes": 5},
        lease,
    )
    assert offset["value"] == "world"

    tail = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(allowed / "note.txt"), "action": "tail", "lines": 2},
        lease,
    )
    assert "third line" in tail["value"]
    assert "hello world" not in tail["value"]

    listing = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(allowed), "action": "list"},
        lease,
    )
    names = {entry["name"] for entry in listing["entries"]}
    assert "note.txt" in names and "sub" in names
    assert all({"name", "type", "size", "mtime"} <= set(entry) for entry in listing["entries"])

    stat = runtime.elevated_call(
        "extended_fs_read",
        {"root": str(allowed), "rel_path": "note.txt", "action": "stat"},
        lease,
    )
    assert stat["exists"] is True
    assert stat["is_file"] is True
    assert stat["is_dir"] is False
    assert stat["size"] > 0


def test_extended_fs_read_traversal_symlink_and_actionable_errors(tmp_path):
    runtime, allowed = _runtime(tmp_path)
    lease = _lease("extended_fs_read")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("nope", encoding="utf-8")
    link = allowed / "escape"
    link.symlink_to(outside / "secret.txt")

    with pytest.raises(HubError) as traversal:
        runtime.elevated_call(
            "extended_fs_read",
            {"root": str(allowed), "rel_path": "../outside/secret.txt"},
            lease,
        )
    assert traversal.value.code == "PATH_TRAVERSAL_REFUSED"
    assert "supported_arguments" in traversal.value.extra

    with pytest.raises(HubError) as symlink:
        runtime.elevated_call("extended_fs_read", {"path": str(link)}, lease)
    assert symlink.value.code == "READ_ROOT_NOT_ALLOWED"
    assert "supported_arguments" in symlink.value.extra
    assert str(outside) not in json.dumps(symlink.value.as_dict())

    listing = runtime.elevated_call("extended_fs_read", {"path": str(allowed), "action": "list"}, lease)
    kinds = {entry["name"]: entry["type"] for entry in listing["entries"]}
    assert kinds["escape"] == "symlink_outside_root"

    empty = TargetRuntime("token", tmp_path / "sandbox")
    with pytest.raises(HubError) as roots:
        empty.elevated_call("extended_fs_read", {"path": str(allowed / "note.txt")}, lease)
    assert roots.value.code == "READ_ROOTS_EMPTY"
    assert "allowed-read-roots" in roots.value.extra["detail"]
    assert "supported_arguments" in roots.value.extra

    with pytest.raises(HubError) as missing_root:
        runtime.elevated_call("extended_fs_read", {"rel_path": "note.txt"}, lease)
    assert missing_root.value.code == "READ_ROOT_REQUIRED"
    assert "supported_arguments" in missing_root.value.extra

    with pytest.raises(HubError) as bad_action:
        runtime.elevated_call(
            "extended_fs_read",
            {"path": str(allowed / "note.txt"), "action": "delete"},
            lease,
        )
    assert bad_action.value.code == "INVALID_ARGUMENT"
    assert bad_action.value.extra["supported_arguments"]["action"] == ["read", "list", "stat", "tail"]


def test_local_http_check_loopback_only(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "http://example.com/away")
                self.end_headers()
                return
            body = b"dashboard-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        runtime = TargetRuntime("token", sandbox)
        lease = _lease("system_diagnostics")
        port = server.server_address[1]
        ok = runtime.elevated_call(
            "system_diagnostics",
            {"check": "local_http_check", "port": port, "http_path": "/"},
            lease,
        )
        assert ok["http_status"] == 200
        assert ok["snippet"] == "dashboard-ok"
        assert isinstance(ok["latency_ms"], int)

        via_url = runtime.elevated_call(
            "system_diagnostics",
            {"check": "local_http_check", "url": f"http://localhost:{port}/"},
            lease,
        )
        assert via_url["http_status"] == 200

        with pytest.raises(HubError) as remote:
            runtime.elevated_call(
                "system_diagnostics",
                {"check": "local_http_check", "url": "http://example.com/"},
                lease,
            )
        assert remote.value.code == "NON_LOCAL_HTTP_REFUSED"

        with pytest.raises(HubError) as redirected:
            runtime.elevated_call(
                "system_diagnostics",
                {"check": "local_http_check", "port": port, "http_path": "/redirect"},
                lease,
            )
        assert redirected.value.code == "NON_LOCAL_HTTP_REFUSED"
    finally:
        server.shutdown()
        server.server_close()


def test_docker_and_tailscale_summaries_omit_secrets(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    runtime = TargetRuntime("token", sandbox)
    lease = _lease("system_diagnostics")

    class Result:
        def __init__(self, stdout, returncode=0):
            self.stdout = stdout
            self.returncode = returncode

    def fake_run(argv, **kwargs):
        assert kwargs.get("shell") is False
        if argv[:2] == ["docker", "ps"]:
            return Result('{"ID":"abcdef1234567890","Names":"web","Image":"nginx","State":"running","Status":"Up","Labels":"secret=should-not-leak"}\n')
        if argv[:2] == ["tailscale", "status"]:
            return Result(json.dumps({
                "BackendState": "Running",
                "Self": {
                    "Online": True,
                    "DNSName": "ldw-beats-01.tailnet.ts.net.",
                    "TailscaleIPs": ["100.64.0.10"],
                    "PublicKey": "nodekey:SECRETKEY",
                },
                "Peer": {
                    "nodekey:PEERSECRET": {"Online": True, "PublicKey": "nodekey:PEERSECRET"},
                    "nodekey:OFFLINE": {"Online": False},
                },
            }))
        if argv[:3] in (["tailscale", "serve", "status"], ["tailscale", "funnel", "status"]):
            # 0.4.1: check=tailscale_status includes sanitized Serve/Funnel mapping summaries.
            return Result(json.dumps({
                "TCP": {"443": {"HTTPS": True}},
                "Web": {"ldw-beats-01.tailnet.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8085"}}}},
            }))
        raise AssertionError(argv)

    monkeypatch.setattr("deskpilot_hub.target_agent.subprocess.run", fake_run)
    docker = runtime.elevated_call("system_diagnostics", {"check": "docker_status"}, lease)
    assert docker["docker"]["available"] is True
    assert docker["docker"]["containers"][0]["name"] == "web"
    assert "should-not-leak" not in json.dumps(docker)
    tailscale = runtime.elevated_call("system_diagnostics", {"check": "tailscale_status"}, lease)
    dumped = json.dumps(tailscale)
    assert tailscale["tailscale"]["self"]["online"] is True
    assert tailscale["tailscale"]["peer_count"] == 2
    assert tailscale["tailscale"]["peer_online_count"] == 1
    assert "SECRETKEY" not in dumped
    assert "PEERSECRET" not in dumped
    assert "nodekey" not in dumped
    serve_maps = tailscale["tailscale"]["serve"]["mappings"]
    assert any(m["path"] == "/" and m["target"] == "http://127.0.0.1:8085" for m in serve_maps)

    def missing(argv, **kwargs):
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr("deskpilot_hub.target_agent.subprocess.run", missing)
    absent = runtime.elevated_call("system_diagnostics", {"check": "docker_status"}, lease)
    assert absent["docker"]["available"] is False


def test_approval_cards_show_requested_and_approved_ttl_and_revoke_button():
    page = approvals_page(
        signed_in=True,
        pending=[{
            "approval_id": "appr1",
            "target": "ldw-beats-01",
            "scope": "extended_fs_read",
            "reason": "read diagnostics",
            "ttl_minutes": 30,
        }],
        leases=[{
            "lease_id": "leaseABC",
            "target": "ldw-beats-01",
            "scope": "system_diagnostics",
            "ttl_seconds": 100,
            "requested_ttl_minutes": 30,
            "approved_ttl_minutes": 15,
        }],
    )
    assert "Requested TTL:" in page
    assert "Approve requested (30m)" in page
    assert "Approve (15m)" in page
    assert "Approve (60m)" in page
    assert "Approved TTL: 15 minutes" in page
    assert "Requested TTL: 30 minutes" in page
    assert "/approvals/leases/leaseABC/revoke" in page
    assert ">Revoke<" in page


def _sign_in(hub):
    status, headers, _ = hub["client"].form("/account", {
        "username": "eddie",
        "passphrase": hub["passphrase"],
        "session_mode": "30d",
        "next": "/approvals",
    })
    assert status in {200, 302}
    cookie = headers.get("set-cookie", "")
    return cookie.split(";", 1)[0]


def test_per_lease_revocation_and_csrf(hub):
    cookie = _sign_in(hub)
    store = hub["server"].app.elevated
    first = store.request(target="ldw-beats-01", scope="extended_fs_read", reason="one", ttl_minutes=30)
    second = store.request(target="ldw-beats-01", scope="system_diagnostics", reason="two", ttl_minutes=15)
    lease_a = store.approve(first["approval_id"], 15)
    lease_b = store.approve(second["approval_id"], 60)
    assert lease_a["requested_ttl_minutes"] == 30
    assert lease_a["ttl_minutes"] == 15

    status, _, page = hub["client"].request("GET", "/approvals", headers={"Cookie": cookie})
    assert status == 200
    assert b"Requested TTL: 30 minutes" in page
    assert b"Approved TTL: 15 minutes" in page
    assert f"/approvals/leases/{lease_a['lease_id']}/revoke".encode() in page

    status, _, body = hub["client"].request(
        "POST",
        f"/approvals/leases/{lease_a['lease_id']}/revoke",
        body=b"",
        headers={"Cookie": cookie, "Origin": "https://evil.example", "Content-Length": "0"},
    )
    assert status == 403
    assert b"CSRF_REJECTED" in body
    assert store.matching_lease("ldw-beats-01", "extended_fs_read") is not None

    status, _, page = hub["client"].form(
        f"/approvals/leases/{lease_a['lease_id']}/revoke",
        {},
        headers={"Cookie": cookie},
    )
    assert status == 200
    assert b"Elevated lease revoked." in page
    assert store.matching_lease("ldw-beats-01", "extended_fs_read") is None
    assert store.matching_lease("ldw-beats-01", "system_diagnostics") is not None
    audit = (hub["config_dir"] / "audit.jsonl").read_text(encoding="utf-8")
    assert "elevated.revoked" in audit
    assert lease_b["lease_id"]


def test_elevated_dispatch_allows_path_only_for_extended_fs_read():
    target = Target(
        name="local",
        tailscale_host="127.0.0.1",
        base_url="http://127.0.0.1:9",
        enabled=False,
        auth_token_env=None,
        auth_token_file=None,
        capabilities=("typed_tools",),
    )
    with pytest.raises(HubError) as blocked:
        dispatch_elevated(target, "system_diagnostics", {"path": "/tmp"}, {"lease_id": "x"})
    assert blocked.value.code == "IDENTITY_INJECTION_REFUSED"
    with pytest.raises(HubError) as allowed:
        dispatch_elevated(target, "extended_fs_read", {"path": "/tmp/note.txt"}, {"lease_id": "x"})
    assert allowed.value.code == "TARGET_DISABLED"
