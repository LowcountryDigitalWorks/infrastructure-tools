"""Synthetic acceptance tests for DeskPilot P0 unblock capabilities."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from deskpilot_hub import __version__
from deskpilot_hub.cli import build_parser, init_owner
from deskpilot_hub.config import load_config
from deskpilot_hub.crypto_util import chmod_private_dir, write_private_file
from deskpilot_hub.elevated import ElevatedStore
from deskpilot_hub.errors import HubError
from deskpilot_hub.target_agent import TargetHttpServer, TargetRuntime, _redact_text
from deskpilot_hub.targets import Target, probe_health


def _lease(scope: str, *, ttl_seconds: int = 120) -> dict:
    return {
        "scope": scope,
        "expires_at": int(time.time()) + ttl_seconds,
        "lease_id": "lease-p0-test",
        "target": "synthetic-host",
    }


def test_allowed_read_files_exact_and_stat_hash_read_tail(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    diag_dir = tmp_path / "diag"
    diag_dir.mkdir()
    target_file = diag_dir / "samples.jsonl"
    payload = '{"seq":1,"ok":true}\n{"seq":2,"ok":true}\n{"seq":3,"ok":true}\n'
    target_file.write_bytes(payload.encode("utf-8"))
    sibling = diag_dir / "other.jsonl"
    sibling.write_text("do-not-read\n", encoding="utf-8")

    runtime = TargetRuntime("tok", sandbox, allowed_read_files=(str(target_file),))
    lease = _lease("extended_fs_read")

    stat = runtime.elevated_call("extended_fs_read", {"path": str(target_file), "action": "stat"}, lease)
    assert stat["exists"] is True
    assert stat["is_file"] is True
    assert stat["size"] == len(payload.encode("utf-8"))
    assert isinstance(stat["mtime"], int)
    assert isinstance(stat["mtime_iso"], str) and stat["mtime_iso"].endswith("Z")
    assert stat["sha256"] == hashlib.sha256(payload.encode("utf-8")).hexdigest()

    ranged = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(target_file), "action": "read", "offset": 20, "limit": 19},
        lease,
    )
    assert ranged["value"] == '{"seq":2,"ok":true}'
    assert ranged["truncated"] is True

    tailed = runtime.elevated_call(
        "extended_fs_read",
        {"path": str(target_file), "action": "tail", "lines": 1},
        lease,
    )
    assert tailed["value"].strip() == '{"seq":3,"ok":true}'

    # Sibling file in the same directory must remain denied.
    with pytest.raises(HubError) as exc:
        runtime.elevated_call("extended_fs_read", {"path": str(sibling), "action": "read"}, lease)
    assert exc.value.code == "READ_ROOT_NOT_ALLOWED"

    # Directory listing of parent is not allowed for file-level allowlists.
    with pytest.raises(HubError) as list_exc:
        runtime.elevated_call("extended_fs_read", {"path": str(diag_dir), "action": "list"}, lease)
    assert list_exc.value.code == "READ_ROOT_NOT_ALLOWED"


def test_allowed_read_files_glob_single_dir_and_symlink_escape(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    receipts = tmp_path / "receipts"
    receipts.mkdir()
    matched = receipts / "job-progress-20260101T000000Z.json"
    matched.write_text('{"progress": 42}', encoding="utf-8")
    unmatched = receipts / "admin-secret.json"
    unmatched.write_text('{"secret": "nope"}', encoding="utf-8")
    nested = receipts / "sub"
    nested.mkdir()
    nested_file = nested / "job-progress-20260102T000000Z.json"
    nested_file.write_text('{"progress": 99}', encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "job-progress-escape.json"
    outside_secret.write_text('{"escaped": true}', encoding="utf-8")
    escape_link = receipts / "job-progress-link.json"
    escape_link.symlink_to(outside_secret)

    pattern = str(receipts / "job-progress-*.json")
    runtime = TargetRuntime("tok", sandbox, allowed_read_files=(pattern,))
    lease = _lease("extended_fs_read")

    stat = runtime.elevated_call("extended_fs_read", {"path": str(matched), "action": "stat"}, lease)
    assert stat["exists"] is True
    assert stat["sha256"] == hashlib.sha256(b'{"progress": 42}').hexdigest()

    # Non-matching file in same directory denied.
    with pytest.raises(HubError) as exc_other:
        runtime.elevated_call("extended_fs_read", {"path": str(unmatched), "action": "stat"}, lease)
    assert exc_other.value.code == "READ_ROOT_NOT_ALLOWED"

    # Subdirectory file denied (no recursion).
    with pytest.raises(HubError) as exc_nested:
        runtime.elevated_call("extended_fs_read", {"path": str(nested_file), "action": "stat"}, lease)
    assert exc_nested.value.code == "READ_ROOT_NOT_ALLOWED"

    # Symlink escaping directory denied.
    with pytest.raises(HubError) as exc_link:
        runtime.elevated_call("extended_fs_read", {"path": str(escape_link), "action": "read"}, lease)
    assert exc_link.value.code == "READ_ROOT_NOT_ALLOWED"

    # action=list on matched file denied.
    with pytest.raises(HubError) as exc_list:
        runtime.elevated_call("extended_fs_read", {"path": str(matched), "action": "list"}, lease)
    assert exc_list.value.code == "NOT_A_DIRECTORY"

    # Unapproved write remains denied.
    with pytest.raises(HubError) as exc_write:
        runtime.call("fs_write", {"rel_path": "demo.txt", "value": "blocked"})
    assert exc_write.value.code == "WRITE_NOT_AUTHORIZED"


def test_allowed_read_files_rejects_unsafe_patterns(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    for bad in (
        "relative/path.json",
        str(tmp_path / "**" / "*.json"),
        str(tmp_path / "*" / "file.json"),
        str(tmp_path / ".." / "escape.json"),
    ):
        with pytest.raises(HubError) as exc:
            TargetRuntime("tok", sandbox, allowed_read_files=(bad,))
        assert exc.value.code == "INVALID_ALLOWED_READ_FILE"


def test_allowlisted_local_health_probe_and_redaction(tmp_path):
    class HealthHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/api/health":
                body = json.dumps({
                    "status": "healthy",
                    "uptime_sec": 123,
                    "api_token": "super-secret-token-value",
                    "nested": {"session_cookie": "abc123", "mode": "ok"},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        allowed_url = f"http://127.0.0.1:{port}/api/health"
        runtime = TargetRuntime("tok", sandbox, allowed_health_urls=(allowed_url,))
        lease = _lease("system_diagnostics")

        # Default single allowlisted URL works for local_health_probe.
        probe = runtime.elevated_call("system_diagnostics", {"check": "local_health_probe"}, lease)
        assert probe["state"] == "LOCAL_HEALTH_PROBE"
        assert probe["reachable"] is True
        assert probe["http_status"] == 200
        assert probe["json_fields"]["status"] == "healthy"
        assert probe["json_fields"]["api_token"] == "[REDACTED]"
        assert probe["json_fields"]["nested"]["session_cookie"] == "[REDACTED]"
        assert "super-secret-token-value" not in probe["snippet"]

        inspect = runtime.elevated_call("system_diagnostics", {"check": "service_health_inspect"}, lease)
        assert inspect["state"] == "SERVICE_HEALTH_INSPECT"
        assert len(inspect["local_health_probes"]) == 1
        assert inspect["local_health_probes"][0]["http_status"] == 200
        assert inspect["local_health_probes"][0]["json_fields"]["api_token"] == "[REDACTED]"

        # Non-allowlisted loopback URL is rejected.
        with pytest.raises(HubError) as exc_other:
            runtime.elevated_call(
                "system_diagnostics",
                {"check": "local_health_probe", "url": f"http://127.0.0.1:{port}/admin"},
                lease,
            )
        assert exc_other.value.code == "HEALTH_URL_NOT_ALLOWLISTED"

        # Non-loopback URL is rejected.
        with pytest.raises(HubError) as exc_ext:
            runtime.elevated_call(
                "system_diagnostics",
                {"check": "local_health_probe", "url": "http://192.0.2.10:8085/api/health"},
                lease,
            )
        assert exc_ext.value.code == "NON_LOCAL_HTTP_REFUSED"

        # Empty allowlist fails closed for local_health_probe.
        empty_rt = TargetRuntime("tok", sandbox)
        with pytest.raises(HubError) as exc_empty:
            empty_rt.elevated_call("system_diagnostics", {"check": "local_health_probe"}, lease)
        assert exc_empty.value.code == "HEALTH_URLS_EMPTY"
    finally:
        srv.shutdown()
        srv.server_close()


def test_per_target_capability_advertisement_and_probe_health(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    sample = tmp_path / "sample.jsonl"
    sample.write_text("line1\n", encoding="utf-8")
    runtime = TargetRuntime(
        "secret-target-token",
        sandbox,
        allowed_read_roots=(str(tmp_path),),
        allowed_read_files=(str(sample),),
        allowed_health_urls=("http://127.0.0.1:8085/api/health",),
    )

    health = runtime.health()
    assert health["version"] == __version__
    caps = health["capabilities"]
    assert caps["allowed_read_root_count"] == 1
    assert caps["allowed_read_file_count"] == 1
    assert caps["allowed_health_url_count"] == 1
    assert "local_health_probe" in caps["diagnostic_checks"]
    assert "listening_sockets" in caps["diagnostic_checks"]
    # Never leak configured paths or URLs in capability advertisement.
    serialized = json.dumps(health)
    assert "sample.jsonl" not in serialized
    assert "8085" not in serialized

    hosts = runtime.call("hosts_list", {})
    assert hosts["version"] == __version__
    assert hosts["capabilities"]["allowed_read_file_count"] == 1

    # Verify hub probe_health forwards version, host, platform, and capabilities.
    server = TargetHttpServer("127.0.0.1", 0, runtime)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        priv_dir = tmp_path / "priv"
        chmod_private_dir(priv_dir)
        tok_file = priv_dir / "tok.txt"
        write_private_file(tok_file, "secret-target-token\n")
        target = Target(
            name="synthetic-host",
            tailscale_host="127.0.0.1",
            base_url=f"http://127.0.0.1:{port}",
            enabled=True,
            auth_token_env=None,
            auth_token_file=str(tok_file),
            capabilities=("health", "typed_tools"),
        )
        probed = probe_health(target)
        assert probed["reachable"] is True
        assert probed["version"] == __version__
        assert probed["capabilities"]["allowed_health_url_count"] == 1
    finally:
        server.shutdown()
        server.server_close()


def test_lease_expiry_and_individual_revocation(tmp_path):
    init_owner(tmp_path, "https://hub.example.invalid", None)
    cfg = load_config(tmp_path)
    store = ElevatedStore(cfg)
    req1 = store.request(target="host-a", scope="extended_fs_read", reason="check 1", ttl_minutes=15)
    req2 = store.request(target="host-a", scope="system_diagnostics", reason="check 2", ttl_minutes=15)
    lease1 = store.approve(req1["approval_id"], 15)
    lease2 = store.approve(req2["approval_id"], 15)

    assert store.matching_lease("host-a", "extended_fs_read") is not None
    assert store.matching_lease("host-a", "system_diagnostics") is not None

    # Revoke only lease1; lease2 must remain active.
    revoked = store.revoke_lease(lease1["lease_id"])
    assert revoked["status"] == "revoked"
    assert store.matching_lease("host-a", "extended_fs_read") is None
    assert store.matching_lease("host-a", "system_diagnostics") is not None

    # Target agent rejects expired leases fail-closed.
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    runtime = TargetRuntime("tok", sandbox)
    with pytest.raises(HubError) as exc:
        runtime.elevated_call("system_diagnostics", {"check": "summary"}, _lease("system_diagnostics", ttl_seconds=-5))
    assert exc.value.code == "ELEVATED_LEASE_EXPIRED"


def test_listening_sockets_redaction_and_cli_flags(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    runtime = TargetRuntime("tok", sandbox)
    sockets = runtime.elevated_call("system_diagnostics", {"check": "listening_sockets"}, _lease("system_diagnostics"))
    assert sockets["state"] == "LISTENING_SOCKETS"
    assert isinstance(sockets["sockets"], list)

    redacted = _redact_text("Authorization: Bearer abcdef1234567890 token=mysecret123")
    assert "abcdef1234567890" not in redacted
    assert "mysecret123" not in redacted

    parser = build_parser()
    args = parser.parse_args([
        "target-serve",
        "--token-file", "/tmp/tok",
        "--sandbox-dir", "/tmp/sb",
        "--allowed-read-files", "/tmp/a.jsonl,/tmp/b-*.json",
        "--allowed-health-urls", "http://127.0.0.1:8085/api/health",
    ])
    assert args.allowed_read_files == "/tmp/a.jsonl,/tmp/b-*.json"
    assert args.allowed_health_urls == "http://127.0.0.1:8085/api/health"
