"""Fail-closed loopback Linux target agent for DeskPilot hub dispatch."""
from __future__ import annotations

import hmac
import json
import os
import platform
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import RLock

from deskpilot_hub.crypto_util import require_private_file, write_private_file
from deskpilot_hub.errors import HubError
from deskpilot_hub.targets import COMMANDER_OPERATIONS, WRITE_OPERATIONS

MAX_BODY = 65536
MAX_FILE_BYTES = 65536
MAX_PROCESSES = 12
SESSION_TTL_SECONDS = 15 * 60


def generate_target_token() -> str:
    import secrets
    return secrets.token_urlsafe(32)


def init_target(config_dir: Path, sandbox_dir: Path, token_out: Path) -> dict[str, str]:
    config_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(config_dir, 0o700)
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(sandbox_dir, 0o700)
    token = generate_target_token()
    write_private_file(token_out, token + "\n")
    meta = {
        "sandbox_dir": str(sandbox_dir.resolve()),
        "token_file": str(token_out),
    }
    write_private_file(config_dir / "target.json", json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return {"config_dir": str(config_dir), "sandbox_dir": str(sandbox_dir), "token_file": str(token_out)}


def load_token(token_file: Path) -> str:
    if not token_file.is_file():
        raise HubError("TARGET_TOKEN_REQUIRED", status=500)
    try:
        require_private_file(token_file)
    except PermissionError as exc:
        raise HubError("TARGET_TOKEN_INSECURE", status=500) from exc
    token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise HubError("TARGET_TOKEN_REQUIRED", status=500)
    return token


def _hostname() -> str:
    return socket.gethostname()


def _uptime_seconds() -> float:
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, IndexError, ValueError):
        return 0.0


def _jail_path(sandbox: Path, rel_path: object) -> Path:
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        raise HubError("INVALID_REL_PATH")
    parts = Path(rel_path).parts
    if any(part in {"..", ""} for part in parts):
        raise HubError("PATH_TRAVERSAL_REFUSED")
    sandbox_real = Path(os.path.realpath(sandbox))
    resolved = Path(os.path.realpath(sandbox / rel_path))
    try:
        resolved.relative_to(sandbox_real)
    except ValueError:
        raise HubError("PATH_TRAVERSAL_REFUSED") from None
    return resolved


def _process_summary() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    proc = Path("/proc")
    if not proc.is_dir():
        return rows
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name = ""
        rss_kb = 0
        for line in status.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    rss_kb = int(parts[1])
        cpu = 0
        fields = stat.split()
        if len(fields) > 14:
            try:
                cpu = int(fields[13]) + int(fields[14])
            except ValueError:
                cpu = 0
        rows.append({"pid": int(entry.name), "name": name[:64], "rss_kb": rss_kb, "cpu_ticks": cpu})
    rows.sort(key=lambda item: (int(item["rss_kb"]), int(item["cpu_ticks"])), reverse=True)
    return rows[:MAX_PROCESSES]


class TargetRuntime:
    def __init__(self, token: str, sandbox_dir: Path, *, allow_writes: bool = False):
        if not sandbox_dir.is_dir():
            raise HubError("SANDBOX_REQUIRED", status=500)
        self.token = token
        self.sandbox_dir = sandbox_dir.resolve()
        self.allow_writes = allow_writes
        self._lock = RLock()
        self._sessions: dict[str, float] = {}

    def authorized(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        presented = header[7:].strip()
        return hmac.compare_digest(presented, self.token)

    def health(self) -> dict[str, str]:
        return {
            "service": "deskpilot-target",
            "status": "ok",
            "host": _hostname(),
            "platform": "linux" if sys.platform.startswith("linux") else sys.platform,
        }

    def call(self, tool: object, arguments: object) -> dict:
        if not isinstance(tool, str) or tool not in COMMANDER_OPERATIONS:
            raise HubError("UNKNOWN_OPERATION")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise HubError("MALFORMED_ARGUMENTS")
        if tool in WRITE_OPERATIONS and not self.allow_writes:
            raise HubError("WRITE_NOT_AUTHORIZED", status=403)
        if tool == "hosts_list":
            return {
                "state": "HOSTS_ENUMERATED",
                "hosts": [_hostname()],
                "os": platform.platform(),
                "kernel": platform.release(),
                "uptime_seconds": _uptime_seconds(),
                "sandbox_ready": self.sandbox_dir.is_dir(),
            }
        if tool == "session_open":
            sid = os.urandom(8).hex()
            with self._lock:
                self._gc()
                self._sessions[sid] = time.time() + SESSION_TTL_SECONDS
            return {"state": "SESSION_OPEN", "session_id": sid, "host": _hostname()}
        if tool == "session_close":
            sid = arguments.get("session_id")
            with self._lock:
                if not isinstance(sid, str) or sid not in self._sessions:
                    raise HubError("SESSION_NOT_OPEN")
                self._sessions.pop(sid, None)
            return {"state": "SESSION_CLOSED", "session_id": sid}
        if tool == "run_fixed_canary":
            readable = os.access(self.sandbox_dir, os.R_OK)
            return {
                "state": "CANARY_OK",
                "uptime_seconds": _uptime_seconds(),
                "python": sys.version.split()[0],
                "sandbox_readable": readable,
                "timestamp": int(time.time()),
            }
        if tool == "process_read":
            return {"state": "PROCESS_READ", "processes": _process_summary()}
        if tool == "fs_read":
            path = _jail_path(self.sandbox_dir, arguments.get("rel_path"))
            if not path.is_file():
                raise HubError("FILE_NOT_FOUND", status=404)
            data = path.read_bytes()
            if len(data) > MAX_FILE_BYTES:
                raise HubError("FILE_TOO_LARGE")
            return {"state": "FILE_READ", "rel_path": arguments.get("rel_path"), "value": data.decode("utf-8")}
        if tool == "fs_write":
            path = _jail_path(self.sandbox_dir, arguments.get("rel_path"))
            value = arguments.get("value")
            if not isinstance(value, str):
                raise HubError("MALFORMED_ARGUMENTS")
            encoded = value.encode("utf-8")
            if len(encoded) > MAX_FILE_BYTES:
                raise HubError("FILE_TOO_LARGE")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encoded)
            return {"state": "FILE_WRITTEN", "rel_path": arguments.get("rel_path"), "bytes": len(encoded)}
        raise HubError("UNKNOWN_OPERATION")

    def _gc(self) -> None:
        now = time.time()
        expired = [sid for sid, exp in self._sessions.items() if exp < now]
        for sid in expired:
            self._sessions.pop(sid, None)


class TargetHandler(BaseHTTPRequestHandler):
    server: "TargetHttpServer"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] in {"/healthz", "/health"}:
            self._send(200, self.server.runtime.health())
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] != "/v1/tools/call":
            self._send(404, {"error": "not_found"})
            return
        if not self.server.runtime.authorized(self.headers.get("Authorization")):
            self._send(401, {"error": "unauthorized"})
            return
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_BODY:
            self._send(413, {"error": "REQUEST_TOO_LARGE"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise HubError("MALFORMED_ARGUMENTS")
            result = self.server.runtime.call(payload.get("tool"), payload.get("arguments") or {})
            self._send(200, result)
        except HubError as exc:
            self._send(exc.status, exc.as_dict())
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"error": "MALFORMED_ARGUMENTS"})


class TargetHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host: str, port: int, runtime: TargetRuntime):
        if host not in {"127.0.0.1", "localhost"}:
            raise HubError("TARGET_BIND_LOOPBACK_ONLY", status=500)
        self.runtime = runtime
        super().__init__((host, port), TargetHandler)


def serve_target(host: str, port: int, token_file: Path, sandbox_dir: Path, *, allow_writes: bool = False) -> None:
    token = load_token(token_file)
    if not sandbox_dir.is_dir():
        raise HubError("SANDBOX_REQUIRED", status=500)
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise HubError("UNSAFE_BIND", status=500)
    runtime = TargetRuntime(token, sandbox_dir, allow_writes=allow_writes)
    server = TargetHttpServer(host, port, runtime)
    try:
        server.serve_forever()
    finally:
        server.server_close()
