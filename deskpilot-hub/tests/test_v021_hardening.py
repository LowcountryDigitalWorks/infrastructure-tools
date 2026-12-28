"""DeskPilot v0.2.1 QA and hardening regressions (#453)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from deskpilot_hub import inspection_ops
from deskpilot_hub.errors import HubError
from deskpilot_hub.oauth import MAX_PENDING_CODES, AuthCode
from deskpilot_hub.target_agent import TargetRuntime, _windows_process_summary
from deskpilot_hub.targets import COMMANDER_OPERATIONS


def _runtime(tmp_path: Path) -> TargetRuntime:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(exist_ok=True)
    return TargetRuntime("t" * 32, sandbox)


def _queue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str = "PC-Office-2023") -> Path:
    root = tmp_path / "patch-queue"
    (root / "done").mkdir(parents=True)
    (root / "failed").mkdir()
    monkeypatch.setenv("DESKPILOT_PATCH_QUEUE_ROOT", str(root))
    monkeypatch.setattr("deskpilot_hub.target_agent._hostname", lambda: host)
    monkeypatch.delenv("DESKPILOT_PATCH_QUEUE_HOSTS", raising=False)
    return root


def test_new_operations_are_registered_read_only():
    from deskpilot_hub.targets import WRITE_OPERATIONS
    assert {"patch_queue_status", "allowlisted_socket_read"} <= COMMANDER_OPERATIONS
    assert not ({"patch_queue_status", "allowlisted_socket_read"} & WRITE_OPERATIONS)


def test_patch_queue_status_summarizes_done_and_failed(tmp_path, monkeypatch):
    root = _queue(tmp_path, monkeypatch)
    digest = "a" * 64
    (root / "done" / "job1.json").write_text(json.dumps({
        "status": "applied", "sha256": digest, "secret_note": "do-not-leak",
    }), encoding="utf-8")
    (root / "failed" / "job2.txt").write_text("plain failure text", encoding="utf-8")
    result = _runtime(tmp_path).call("patch_queue_status", {})
    assert result["state"] == "PATCH_QUEUE_STATUS"
    assert result["queue_present"] is True
    done = result["buckets"]["done"]
    failed = result["buckets"]["failed"]
    assert done["count"] == 1 and failed["count"] == 1
    row = done["receipts"][0]
    assert row["name"] == "job1.json"
    assert row["receipt_status"] == "applied"
    assert row["pinned_digest"] == digest
    assert len(row["sha256"]) == 64
    assert failed["receipts"][0]["format"] == "non_json"
    serialized = json.dumps(result)
    assert "do-not-leak" not in serialized
    assert "plain failure text" not in serialized
    assert str(root) not in serialized


def test_patch_queue_status_bucket_filter_and_limit(tmp_path, monkeypatch):
    root = _queue(tmp_path, monkeypatch)
    for index in range(5):
        path = root / "done" / f"r{index}.json"
        path.write_text("{}", encoding="utf-8")
        os.utime(path, (time.time() - index, time.time() - index))
    result = _runtime(tmp_path).call("patch_queue_status", {"bucket": "done", "limit": 2})
    assert set(result["buckets"]) == {"done"}
    assert result["buckets"]["done"]["count"] == 5
    assert result["buckets"]["done"]["truncated"] is True
    assert [row["name"] for row in result["buckets"]["done"]["receipts"]] == ["r0.json", "r1.json"]


@pytest.mark.parametrize("arguments", [
    {"bucket": "pending"},
    {"limit": 0},
    {"limit": 51},
    {"limit": True},
    {"limit": "5"},
])
def test_patch_queue_status_rejects_bad_arguments(tmp_path, monkeypatch, arguments):
    _queue(tmp_path, monkeypatch)
    with pytest.raises(HubError) as exc:
        _runtime(tmp_path).call("patch_queue_status", arguments)
    assert exc.value.code == "INVALID_ARGUMENT"


@pytest.mark.parametrize("arguments", [{"path": "C:/LDW"}, {"rel_path": "../x"}, {"root": "/"}])
def test_patch_queue_status_rejects_caller_paths(tmp_path, monkeypatch, arguments):
    _queue(tmp_path, monkeypatch)
    with pytest.raises(HubError) as exc:
        _runtime(tmp_path).call("patch_queue_status", arguments)
    assert exc.value.code == "UNKNOWN_ARGUMENT_FIELD"


def test_patch_queue_status_refused_off_allowlisted_host(tmp_path, monkeypatch):
    _queue(tmp_path, monkeypatch, host="ldw-beats-01")
    with pytest.raises(HubError) as exc:
        _runtime(tmp_path).call("patch_queue_status", {})
    assert exc.value.code == "OPERATION_NOT_AVAILABLE_ON_TARGET"
    assert exc.value.status == 403


def test_patch_queue_status_missing_queue(tmp_path, monkeypatch):
    monkeypatch.setenv("DESKPILOT_PATCH_QUEUE_ROOT", str(tmp_path / "absent"))
    monkeypatch.setattr("deskpilot_hub.target_agent._hostname", lambda: "pc-office-2023")
    result = _runtime(tmp_path).call("patch_queue_status", {})
    assert result["queue_present"] is False
    assert result["buckets"] == {}


def test_patch_queue_status_skips_symlinks_and_unsafe_names(tmp_path, monkeypatch):
    root = _queue(tmp_path, monkeypatch)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"status": "outside-secret"}), encoding="utf-8")
    try:
        (root / "done" / "link.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    (root / "done" / "ok.json").write_text("{}", encoding="utf-8")
    (root / "done" / "bad name.json").write_text("{}", encoding="utf-8")
    bucket = _runtime(tmp_path).call("patch_queue_status", {"bucket": "done"})["buckets"]["done"]
    assert [row["name"] for row in bucket["receipts"]] == ["ok.json"]
    assert bucket["skipped_unsafe"] == 2


def test_patch_queue_status_skips_symlinked_bucket(tmp_path, monkeypatch):
    root = _queue(tmp_path, monkeypatch)
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "leak.json").write_text("{}", encoding="utf-8")
    (root / "failed").rmdir()
    try:
        (root / "failed").symlink_to(other, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    bucket = _runtime(tmp_path).call("patch_queue_status", {"bucket": "failed"})["buckets"]["failed"]
    assert bucket["receipts"] == []
    assert bucket["skipped_unsafe"] == 1


def test_patch_queue_oversized_receipt_not_hashed(tmp_path, monkeypatch):
    root = _queue(tmp_path, monkeypatch)
    (root / "done" / "big.json").write_bytes(b"x" * (inspection_ops.MAX_RECEIPT_BYTES + 1))
    row = _runtime(tmp_path).call("patch_queue_status", {"bucket": "done"})["buckets"]["done"]["receipts"][0]
    assert row["format"] == "too_large"
    assert row["sha256"] is None


@pytest.fixture
def beats(monkeypatch):
    monkeypatch.setattr("deskpilot_hub.target_agent._hostname", lambda: "ldw-beats-01")
    monkeypatch.delenv("DESKPILOT_SOCKET_READ_HOSTS", raising=False)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc inspection")
def test_socket_read_reports_own_listener_without_argv(tmp_path, beats):
    marker = tmp_path / "deskpilot_hub_probe.py"
    marker.write_text(
        "import socket, sys, time\n"
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()\n"
        "print(s.getsockname()[1], flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, str(marker), "--token", "super-secret-value"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        port = int(proc.stdout.readline().strip())
        deadline = time.time() + 5
        result: dict = {}
        while time.time() < deadline:
            result = _runtime(tmp_path).call("allowlisted_socket_read", {"process": "deskpilot"})
            if any(row["local_port"] == port for row in result["sockets"]):
                break
            time.sleep(0.1)
        assert result["state"] == "ALLOWLISTED_SOCKET_READ"
        assert any(row["pid"] == proc.pid for row in result["processes"])
        match = [row for row in result["sockets"] if row["local_port"] == port]
        assert match and match[0]["pid"] == proc.pid
        assert match[0]["local_address"] == "127.0.0.1"
        serialized = json.dumps(result)
        assert "super-secret-value" not in serialized
        assert str(marker) not in serialized
        assert all(row["cmdline_redacted"] is True for row in result["processes"])
    finally:
        proc.kill()
        proc.wait(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()


def test_socket_read_refused_off_allowlisted_host(tmp_path, monkeypatch):
    monkeypatch.setattr("deskpilot_hub.target_agent._hostname", lambda: "pc-office-2023")
    with pytest.raises(HubError) as exc:
        _runtime(tmp_path).call("allowlisted_socket_read", {})
    assert exc.value.code == "OPERATION_NOT_AVAILABLE_ON_TARGET"


@pytest.mark.parametrize("arguments,code", [
    ({"process": "sshd"}, "PROCESS_NOT_ALLOWLISTED"),
    ({"process": "python"}, "PROCESS_NOT_ALLOWLISTED"),
    ({"pid": 1}, "UNKNOWN_ARGUMENT_FIELD"),
    ({"limit": 33}, "INVALID_ARGUMENT"),
    ({"limit": 0}, "INVALID_ARGUMENT"),
])
def test_socket_read_allowlist_and_bounds(tmp_path, beats, arguments, code):
    with pytest.raises(HubError) as exc:
        _runtime(tmp_path).call("allowlisted_socket_read", arguments)
    assert exc.value.code == code


def test_session_close_missing_id_is_invalid_argument(tmp_path):
    runtime = TargetRuntime("t" * 32, _runtime(tmp_path).sandbox_dir, allow_writes=True)
    with pytest.raises(HubError) as exc:
        runtime.call("session_close", {})
    assert exc.value.code == "INVALID_ARGUMENT"
    with pytest.raises(HubError) as exc:
        runtime.call("session_close", {"session_id": "deadbeef"})
    assert exc.value.code == "SESSION_NOT_OPEN"


def test_process_read_limit_and_sample_metadata(tmp_path):
    runtime = _runtime(tmp_path)
    result = runtime.call("process_read", {"limit": 3})
    assert result["limit"] == 3
    assert result["sample"] is True
    assert len(result["processes"]) <= 3
    for bad in (0, 51, True, "3"):
        with pytest.raises(HubError) as exc:
            runtime.call("process_read", {"limit": bad})
        assert exc.value.code == "INVALID_ARGUMENT"


def test_windows_process_cpu_unmeasured(monkeypatch):
    class Done:
        stdout = '"python.exe","123","Console","1","10,000 K"\n'
    monkeypatch.setattr("deskpilot_hub.target_agent.subprocess.run", lambda *a, **k: Done())
    rows = _windows_process_summary()
    assert rows[0]["cpu_ticks"] is None
    assert rows[0]["cpu_measured"] is False


def test_typed_tool_schemas_require_arguments():
    from deskpilot_hub.mcp_protocol import TOOLS
    tools = {tool["name"]: tool for tool in TOOLS}
    assert tools["deskpilot_session_close"]["inputSchema"]["properties"]["arguments"]["required"] == ["session_id"]
    assert tools["deskpilot_fs_read"]["inputSchema"]["properties"]["arguments"]["required"] == ["rel_path"]
    assert "deskpilot_patch_queue_status" in tools
    assert "deskpilot_allowlisted_socket_read" in tools
    assert tools["deskpilot_patch_queue_status"]["annotations"]["readOnlyHint"] is True


def _oauth(hub):
    for value in hub.values():
        oauth = getattr(value, "oauth", None)
        if oauth is not None:
            return oauth
    pytest.skip("hub fixture has no oauth server")


def test_pending_auth_codes_are_pruned_and_bounded(hub):
    oauth = _oauth(hub)
    now = int(time.time())
    oauth._codes.clear()
    oauth._codes["expired"] = AuthCode("expired", "c", "https://x/cb", "p", "r", "s", now - 5)
    oauth._codes["used"] = AuthCode("used", "c", "https://x/cb", "p", "r", "s", now + 50, used=True)
    for index in range(MAX_PENDING_CODES + 5):
        key = f"k{index}"
        oauth._codes[key] = AuthCode(key, "c", "https://x/cb", "p", "r", "s", now + 10 + index)
    oauth._prune_codes()
    assert "expired" not in oauth._codes
    assert "used" not in oauth._codes
    assert len(oauth._codes) < MAX_PENDING_CODES
    assert "k0" not in oauth._codes


def test_malformed_content_length_returns_400(hub):
    status, _, body = hub["client"].request(
        "POST", "/oauth/register", body=b"{}", headers={"Content-Length": "abc", "Content-Type": "application/json"}
    )
    assert status == 400
    assert b"MALFORMED_CONTENT_LENGTH" in body


def test_cross_site_owner_post_rejected(hub):
    client = hub["client"]
    status, _, body = client.request(
        "POST", "/account/signout-all", body=b"", headers={"Origin": "https://evil.example", "Content-Length": "0"}
    )
    assert status == 403
    assert b"CSRF_REJECTED" in body
    status, _, body = client.request(
        "POST", "/account/signout-all", body=b"", headers={"Sec-Fetch-Site": "cross-site", "Content-Length": "0"}
    )
    assert status == 403


def test_same_origin_owner_post_not_csrf_rejected(hub):
    status, _, body = hub["client"].request(
        "POST", "/account/signout-all", body=b"", headers={"Sec-Fetch-Site": "same-origin", "Content-Length": "0"}
    )
    assert b"CSRF_REJECTED" not in body
    assert status != 403


def test_custom_scheme_redirect_keeps_form_action_self():
    from deskpilot_hub.pages import HTML_HEADERS, html_headers_for_oauth_redirect
    headers = html_headers_for_oauth_redirect("cursor://anysphere.cursor-retrieval/oauth/callback")
    assert headers["Content-Security-Policy"] == HTML_HEADERS["Content-Security-Policy"]
    assert "Custom-scheme" in (html_headers_for_oauth_redirect.__doc__ or "")
    assert "401" in (html_headers_for_oauth_redirect.__doc__ or "")


def test_installer_scopes_wildcard_bind_flag():
    path = Path(__file__).resolve().parents[1] / "deploy" / "windows" / "install-deskpilot-target.ps1"
    text = path.read_text(encoding="utf-8")
    assert "--allow-wildcard-bind\"" not in text.split("$argList = ", 1)[1].split("\n", 1)[0]
    assert "-contains $tailscaleIp" in text
    assert "$argList += \" --allow-wildcard-bind\"" in text
