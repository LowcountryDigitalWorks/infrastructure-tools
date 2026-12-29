"""DeskPilot 0.4.1: fixes for 0.4.0 live-testing developer feedback (synthetic fixtures only)."""
from __future__ import annotations

import json
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from deskpilot_hub import target_agent
from deskpilot_hub.crypto_util import chmod_private_dir, write_private_file
from deskpilot_hub.errors import HubError
from deskpilot_hub.target_agent import TargetHttpServer, TargetRuntime, _redact_preview
from deskpilot_hub.targets import MAX_REMOTE_BYTES, Target, dispatch_elevated


def _lease(scope: str) -> dict:
    return {
        "scope": scope,
        "expires_at": int(time.time()) + 120,
        "lease_id": "lease-041-test",
        "target": "synthetic-host",
    }


class _BodyServer:
    def __init__(self, body: bytes, content_type: str = "application/json"):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                self.wfile.write(outer.body)

        self.body = body
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.srv.shutdown()
        self.srv.server_close()


# --- 1. Health redaction consistency -------------------------------------------------------

AUTH_SECRET = "synthetic-auth-mode-value-7f3a"


def test_health_authentication_field_redacted_in_json_fields_and_snippet(tmp_path):
    body = json.dumps({
        "status": "ok",
        "authentication": AUTH_SECRET,
        "Authentication": "second-" + AUTH_SECRET,
        "nested": {"auth_mode": "third-" + AUTH_SECRET, "version": "1.2.3"},
        "authorization": "Basic Zm9vOmJhcg==",
    }).encode("utf-8")
    with _BodyServer(body) as srv:
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir()
        url = f"http://127.0.0.1:{srv.port}/api/health"
        runtime = TargetRuntime("tok", sandbox, allowed_health_urls=(url,))
        lease = _lease("system_diagnostics")
        probe = runtime.elevated_call("system_diagnostics", {"check": "local_health_probe"}, lease)
        assert probe["json_fields"]["authentication"] == "[REDACTED]"
        assert probe["json_fields"]["Authentication"] == "[REDACTED]"
        assert probe["json_fields"]["nested"]["auth_mode"] == "[REDACTED]"
        assert probe["json_fields"]["authorization"] == "[REDACTED]"
        assert probe["json_fields"]["status"] == "ok"
        assert AUTH_SECRET not in probe["snippet"]
        assert "Zm9vOmJhcg" not in probe["snippet"]
        assert "[REDACTED]" in probe["snippet"]
        assert AUTH_SECRET not in json.dumps(probe)

        check = runtime.elevated_call("system_diagnostics", {"check": "local_http_check", "url": url}, lease)
        assert AUTH_SECRET not in check["snippet"]
        assert check["json_fields"]["authentication"] == "[REDACTED]"

        inspect = runtime.elevated_call("system_diagnostics", {"check": "service_health_inspect"}, lease)
        assert AUTH_SECRET not in json.dumps(inspect)


def test_truncated_and_non_json_previews_redact_sensitive_keys():
    truncated = '{"status":"ok","authentication":"' + AUTH_SECRET + '","blob":"' + "x" * 5000
    assert AUTH_SECRET not in _redact_preview(truncated)
    nested = '{"a":{"cookie_jar":{"k":"' + AUTH_SECRET + '"}},"session":["' + AUTH_SECRET + '"],"b":1'
    assert AUTH_SECRET not in _redact_preview(nested)
    escaped = '{"authentication":"abc\\"' + AUTH_SECRET + '","ok":true}'
    assert AUTH_SECRET not in _redact_preview(escaped)
    text = "authentication=" + AUTH_SECRET + " status=ok"
    assert AUTH_SECRET not in _redact_preview(text)
    obj_value = '{"secret_obj": {"inner": "' + AUTH_SECRET + '"}, "status": "ok"'
    assert AUTH_SECRET not in _redact_preview(obj_value)
    # Non-sensitive content is preserved.
    assert '"status":"ok"' in _redact_preview('{"status":"ok","authentication":"x"}').replace(" ", "")


# --- 2. extended_fs_read full 65,536-byte read over the hub transport -----------------------

def _start_target(runtime: TargetRuntime):
    server = TargetHttpServer("127.0.0.1", 0, runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _hub_target(tmp_path: Path, port: int) -> Target:
    priv = tmp_path / "priv"
    chmod_private_dir(priv)
    tok = priv / "tok.txt"
    write_private_file(tok, "synthetic-target-token\n")
    return Target(
        name="synthetic-host",
        tailscale_host="127.0.0.1",
        base_url=f"http://127.0.0.1:{port}",
        enabled=True,
        auth_token_env=None,
        auth_token_file=str(tok),
        capabilities=("health", "typed_tools"),
    )


@pytest.mark.parametrize("kind", ["control_bytes", "quotes_backslashes", "ascii"])
def test_full_65536_byte_extended_fs_read_succeeds_through_hub(tmp_path, kind):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    big = tmp_path / "big.log"
    if kind == "control_bytes":
        data = b"\x01" * 65536  # worst case: each byte -> \u0001 (6 JSON bytes)
    elif kind == "quotes_backslashes":
        data = (b'"\\' * 32768)
    else:
        data = (b"abcdefgh" * 8192)
    assert len(data) == 65536
    big.write_bytes(data)
    runtime = TargetRuntime("synthetic-target-token", sandbox, allowed_read_files=(str(big),))
    server, port = _start_target(runtime)
    try:
        target = _hub_target(tmp_path, port)
        lease = _lease("extended_fs_read")
        result = dispatch_elevated(
            target,
            "extended_fs_read",
            {"path": str(big), "action": "read", "max_bytes": 65536},
            lease,
        )
        assert result["state"] == "EXTENDED_FILE_READ"
        assert result["bytes"] == 65536
        default_max = dispatch_elevated(target, "extended_fs_read", {"path": str(big), "action": "read"}, lease)
        assert default_max["bytes"] == 65536
        tail = dispatch_elevated(target, "extended_fs_read", {"path": str(big), "action": "tail", "lines": 500}, lease)
        assert tail["state"] == "EXTENDED_FILE_TAIL"
    finally:
        server.shutdown()
        server.server_close()


def test_remote_ceiling_covers_worst_case_escaped_read():
    worst = json.dumps({"value": "\x01" * 65536}, separators=(",", ":")).encode("utf-8")
    assert len(worst) <= MAX_REMOTE_BYTES
    assert MAX_REMOTE_BYTES >= 6 * 65536


# --- 3. docker_status unavailable reasons ---------------------------------------------------

def _completed(rc: int, stderr: str = "", stdout: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["docker"], rc, stdout=stdout, stderr=stderr)


@pytest.mark.parametrize(
    "outcome,expected",
    [
        (FileNotFoundError(), "binary_not_found"),
        (PermissionError(), "permission_denied"),
        (subprocess.TimeoutExpired(["docker"], 4.0), "command_timeout"),
        (OSError(5, "io"), "error"),
        (_completed(1, "permission denied while trying to connect to the Docker daemon socket"), "permission_denied"),
        (_completed(1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"), "daemon_unreachable"),
        (_completed(1, "something unexpected"), "error"),
    ],
)
def test_docker_status_unavailable_reasons(monkeypatch, outcome, expected):
    def fake_run(*args, **kwargs):
        assert kwargs.get("shell") is False
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(target_agent.subprocess, "run", fake_run)
    status = target_agent._docker_status()
    assert status["available"] is False
    assert status["reason"] == expected
    assert isinstance(status["hint"], str) and status["hint"]
    assert status["containers"] == []


def test_docker_status_available_has_no_reason(monkeypatch):
    rows = json.dumps([{"ID": "abcdef123456789", "Names": "dash", "Image": "img", "State": "running", "Status": "Up"}])
    monkeypatch.setattr(target_agent.subprocess, "run", lambda *a, **k: _completed(0, stdout=rows))
    status = target_agent._docker_status()
    assert status["available"] is True
    assert status["count"] == 1
    assert "reason" not in status


def test_docker_status_never_uses_socket_or_shell(monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((list(argv), kwargs.get("shell")))
        return _completed(0, stdout="[]")

    monkeypatch.setattr(target_agent.subprocess, "run", fake_run)
    target_agent._docker_status(include_inspect=True)
    assert seen and all(argv[0] == "docker" and shell is False for argv, shell in seen)


# --- 4. Serve/Funnel mapping summaries + tailnet HTTPS probe --------------------------------

SERVE_JSON = {
    "TCP": {"443": {"HTTPS": True}},
    "Web": {
        "beats.example-tailnet.ts.net:443": {
            "Handlers": {
                "/": {"Proxy": "http://127.0.0.1:8085"},
                "/secret": {"Proxy": "http://user:pw@127.0.0.1:9000/x?token=abc"},
            }
        }
    },
    "AllowFunnel": {"beats.example-tailnet.ts.net:443": False},
}


def test_tailscale_status_includes_sanitized_serve_and_funnel(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        if argv[:2] == ["tailscale", "status"]:
            return _completed(0, stdout=json.dumps({"BackendState": "Running", "Self": {"DNSName": "beats.example-tailnet.ts.net.", "Online": True, "TailscaleIPs": ["100.64.0.9"]}, "Peer": {}}))
        if argv[:3] == ["tailscale", "serve", "status"]:
            return _completed(0, stdout=json.dumps(SERVE_JSON))
        if argv[:3] == ["tailscale", "funnel", "status"]:
            return _completed(0, stdout="{}")
        raise AssertionError(argv)

    monkeypatch.setattr(target_agent.subprocess, "run", fake_run)
    runtime = TargetRuntime.__new__(TargetRuntime)  # not used; call helper directly
    del runtime
    ts = target_agent._tailscale_status(include_serve_funnel=True)
    assert ts["available"] is True
    serve = ts["serve"]
    assert serve["available"] is True and serve["configured"] is True
    paths = {(m["path"], m["handler"]) for m in serve["mappings"]}
    assert ("/", "proxy") in paths
    root = next(m for m in serve["mappings"] if m["path"] == "/")
    assert root["target"] == "http://127.0.0.1:8085"
    assert root["funnel_enabled"] is False
    dumped = json.dumps(ts)
    assert "user:pw" not in dumped and "token=abc" not in dumped
    assert ts["funnel"]["configured"] is False
    assert ["tailscale", "serve", "status", "--json"] in calls
    assert ["tailscale", "funnel", "status", "--json"] in calls


def test_tailscale_status_check_requests_serve_funnel(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    runtime = TargetRuntime("tok", sandbox)
    seen = {}

    def fake_status(*, include_serve_funnel=False):
        seen["include"] = include_serve_funnel
        return {"available": False}

    monkeypatch.setattr(target_agent, "_tailscale_status", fake_status)
    out = runtime.elevated_call("system_diagnostics", {"check": "tailscale_status"}, _lease("system_diagnostics"))
    assert out["state"] == "TAILSCALE_STATUS"
    assert seen["include"] is True


def test_serve_summary_failure_reasons(monkeypatch):
    monkeypatch.setattr(target_agent.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    assert target_agent._tailscale_serve_summary(["tailscale", "serve", "status", "--json"]) == {"available": False, "reason": "binary_not_found"}


TAILNET_URL = "https://beats.example-tailnet.ts.net/api/health"


def test_tailnet_https_allowlist_normalization_fail_closed(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    rt = TargetRuntime("tok", sandbox, allowed_health_urls=(TAILNET_URL, "http://127.0.0.1:8085/api/health"))
    assert rt.allowed_health_urls == ("https://beats.example-tailnet.ts.net:443/api/health", "http://127.0.0.1:8085/api/health")
    for bad in (
        "https://example.com/api/health",
        "https://evil.ts.net.example.com/",
        "https://ts.net/",
        "https://user:pw@beats.example-tailnet.ts.net/",
        "https://beats.example-tailnet.ts.net/?token=x",
        "https://100.64.0.9/api/health",
    ):
        with pytest.raises(HubError) as exc:
            TargetRuntime("tok", sandbox, allowed_health_urls=(bad,))
        assert exc.value.code in {"INVALID_ALLOWED_HEALTH_URL", "NON_LOCAL_HTTP_REFUSED", "INVALID_ARGUMENT"}


def test_tailnet_https_probe_requires_allowlist_and_probe_check(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    lease = _lease("system_diagnostics")
    rt = TargetRuntime("tok", sandbox, allowed_health_urls=("http://127.0.0.1:8085/api/health",))
    with pytest.raises(HubError) as exc:
        rt.elevated_call("system_diagnostics", {"check": "local_health_probe", "url": TAILNET_URL}, lease)
    assert exc.value.code == "HEALTH_URL_NOT_ALLOWLISTED"
    with pytest.raises(HubError) as exc2:
        rt.elevated_call("system_diagnostics", {"check": "local_health_probe", "url": "https://example.com/"}, lease)
    assert exc2.value.code == "NON_LOCAL_HTTP_REFUSED"
    rt2 = TargetRuntime("tok", sandbox, allowed_health_urls=(TAILNET_URL,))
    with pytest.raises(HubError) as exc3:
        rt2.elevated_call("system_diagnostics", {"check": "local_http_check", "url": TAILNET_URL}, lease)
    assert exc3.value.code == "NON_LOCAL_HTTP_REFUSED"
    empty = TargetRuntime("tok", sandbox)
    with pytest.raises(HubError) as exc4:
        empty.elevated_call("system_diagnostics", {"check": "local_health_probe", "url": TAILNET_URL}, lease)
    assert exc4.value.code == "HEALTH_URLS_EMPTY"


def test_tailnet_https_probe_refuses_public_resolution(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    rt = TargetRuntime("tok", sandbox, allowed_health_urls=(TAILNET_URL,))
    monkeypatch.setattr(target_agent, "_resolve_tailnet_addresses", lambda host, port: ["203.0.113.10"])
    with pytest.raises(HubError) as exc:
        rt.elevated_call("system_diagnostics", {"check": "local_health_probe"}, _lease("system_diagnostics"))
    assert exc.value.code == "TAILNET_ADDRESS_REFUSED"
    monkeypatch.setattr(target_agent, "_resolve_tailnet_addresses", lambda host, port: ["100.64.0.9", "198.51.100.1"])
    with pytest.raises(HubError) as exc2:
        rt.elevated_call("system_diagnostics", {"check": "local_health_probe"}, _lease("system_diagnostics"))
    assert exc2.value.code == "TAILNET_ADDRESS_REFUSED"


def test_tailnet_https_connection_enforces_tls_verification():
    conn = target_agent._PinnedHTTPSConnection("beats.example-tailnet.ts.net", "100.64.0.9", 443, 1.0)
    assert conn._context.verify_mode == ssl.CERT_REQUIRED
    assert conn._context.check_hostname is True


def test_tailnet_https_probe_redacts_structured_and_snippet(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    rt = TargetRuntime("tok", sandbox, allowed_health_urls=(TAILNET_URL,))
    monkeypatch.setattr(target_agent, "_resolve_tailnet_addresses", lambda host, port: ["100.64.0.9"])
    body = json.dumps({"status": "ok", "authentication": AUTH_SECRET, "demo": False}).encode()

    class FakeResponse:
        status = 200

        def read(self, n):
            return body

    captured = {}

    class FakeConn:
        def __init__(self, host, ip, port, timeout):
            captured["args"] = (host, ip, port)

        def request(self, method, path, headers=None):
            captured["path"] = path

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(target_agent, "_PinnedHTTPSConnection", FakeConn)
    out = rt.elevated_call("system_diagnostics", {"check": "local_health_probe"}, _lease("system_diagnostics"))
    assert out["state"] == "TAILNET_HTTPS_HEALTH_PROBE"
    assert out["http_status"] == 200
    assert out["tls_verified"] is True
    assert captured["args"] == ("beats.example-tailnet.ts.net", "100.64.0.9", 443)
    assert captured["path"] == "/api/health"
    assert out["json_fields"]["authentication"] == "[REDACTED]"
    assert AUTH_SECRET not in out["snippet"]
    assert out["json_fields"]["demo"] is False


def test_tailnet_https_probe_reports_tls_failure(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    rt = TargetRuntime("tok", sandbox, allowed_health_urls=(TAILNET_URL,))
    monkeypatch.setattr(target_agent, "_resolve_tailnet_addresses", lambda host, port: ["100.64.0.9"])

    class FailingConn:
        def __init__(self, *a, **k):
            pass

        def request(self, *a, **k):
            raise ssl.SSLCertVerificationError("self signed")

        def close(self):
            pass

    monkeypatch.setattr(target_agent, "_PinnedHTTPSConnection", FailingConn)
    out = rt.elevated_call("system_diagnostics", {"check": "local_health_probe"}, _lease("system_diagnostics"))
    assert out["reachable"] is False
    assert out["reason"] == "tls_verification_failed"
    assert out["tls_verified"] is False
