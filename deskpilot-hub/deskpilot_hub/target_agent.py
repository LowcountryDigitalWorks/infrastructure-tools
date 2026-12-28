"""Fail-closed DeskPilot target agent for Linux and Windows 10/11."""
from __future__ import annotations

import csv
import hmac
import io
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import RLock

from deskpilot_hub.crypto_util import chmod_private_dir, require_private_file, write_private_file
from deskpilot_hub.errors import HubError
from deskpilot_hub.inspection_ops import allowlisted_socket_read, patch_queue_status
from deskpilot_hub.targets import COMMANDER_OPERATIONS, WRITE_OPERATIONS

MAX_PROCESS_LIMIT = 50

MAX_BODY = 65536
MAX_FILE_BYTES = 65536
MAX_PROCESSES = 12
SESSION_TTL_SECONDS = 15 * 60
TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
ELEVATED_OPERATIONS = frozenset({
    "system_diagnostics",
    "service_status",
    "service_restart",
    "extended_fs_read",
})


def generate_target_token() -> str:
    import secrets
    return secrets.token_urlsafe(32)


def init_target(config_dir: Path, sandbox_dir: Path, token_out: Path) -> dict[str, str]:
    chmod_private_dir(config_dir)
    chmod_private_dir(sandbox_dir)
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


def _is_windows() -> bool:
    return sys.platform.startswith("win")


def _uptime_seconds() -> float:
    if _is_windows():
        try:
            import ctypes
            return float(ctypes.windll.kernel32.GetTickCount64()) / 1000.0
        except (AttributeError, OSError, ValueError):
            return 0.0
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, IndexError, ValueError):
        return 0.0


def _jail_path(root: Path, rel_path: object) -> Path:
    if not isinstance(rel_path, str) or not rel_path:
        raise HubError("INVALID_REL_PATH")
    if rel_path.startswith("/") or rel_path.startswith("\\") or (len(rel_path) >= 2 and rel_path[1] == ":"):
        raise HubError("INVALID_REL_PATH")
    normalized = rel_path.replace("\\", "/")
    parts = Path(normalized).parts
    if any(part in {"..", ""} for part in parts):
        raise HubError("PATH_TRAVERSAL_REFUSED")
    root_real = Path(os.path.realpath(root))
    resolved = Path(os.path.realpath(root / normalized))
    try:
        resolved.relative_to(root_real)
    except ValueError:
        raise HubError("PATH_TRAVERSAL_REFUSED") from None
    return resolved


def _linux_process_summary() -> list[dict[str, object]]:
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
    return rows


def _windows_process_summary() -> list[dict[str, object]]:
    try:
        completed = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows: list[dict[str, object]] = []
    reader = csv.reader(io.StringIO(completed.stdout or ""))
    for item in reader:
        if len(item) < 5:
            continue
        name = item[0][:64]
        pid_text = item[1].replace(",", "")
        mem_text = item[4].replace(",", "").replace(" K", "").replace("K", "").strip()
        if not pid_text.isdigit():
            continue
        rss_kb = int(mem_text) if mem_text.isdigit() else 0
        # tasklist does not report CPU time; report unmeasured instead of a misleading 0.
        rows.append({"pid": int(pid_text), "name": name, "rss_kb": rss_kb, "cpu_ticks": None, "cpu_measured": False})
    rows.sort(key=lambda item: int(item["rss_kb"]), reverse=True)
    return rows


def _process_summary(limit: int = MAX_PROCESSES) -> list[dict[str, object]]:
    if _is_windows():
        return _windows_process_summary()[:limit]
    return _linux_process_summary()[:limit]


def _memory_summary() -> dict[str, int]:
    if _is_windows():
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return {
                    "total_kb": int(status.ullTotalPhys // 1024),
                    "available_kb": int(status.ullAvailPhys // 1024),
                }
        except (AttributeError, OSError, ValueError):
            return {"total_kb": 0, "available_kb": 0}
        return {"total_kb": 0, "available_kb": 0}
    total = 0
    available = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                total = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                available = int(line.split()[1])
    except (OSError, IndexError, ValueError):
        return {"total_kb": 0, "available_kb": 0}
    return {"total_kb": total, "available_kb": available}


def validate_bind_host(host: str, *, allow_wildcard: bool = False) -> str:
    if not isinstance(host, str) or not host:
        raise HubError("TARGET_BIND_REFUSED", status=500)
    if host in {"127.0.0.1", "localhost", "::1"}:
        return host
    if host in {"0.0.0.0", "::", "*"}:
        if not allow_wildcard:
            raise HubError("TARGET_BIND_WILDCARD_REFUSED", status=500)
        return host
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise HubError("TARGET_BIND_REFUSED", status=500) from exc
    if isinstance(address, ipaddress.IPv4Address) and address in TAILSCALE_CGNAT:
        return host
    raise HubError("TARGET_BIND_REFUSED", status=500)


def parse_csv_list(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    items = []
    for part in value.split(","):
        item = part.strip()
        if item:
            items.append(item)
    return tuple(items)


class TargetRuntime:
    def __init__(
        self,
        token: str,
        sandbox_dir: Path,
        *,
        allow_writes: bool = False,
        allowed_services: tuple[str, ...] = (),
        allowed_read_roots: tuple[str, ...] = (),
    ):
        if not sandbox_dir.is_dir():
            raise HubError("SANDBOX_REQUIRED", status=500)
        self.token = token
        self.sandbox_dir = sandbox_dir.resolve()
        self.allow_writes = allow_writes
        self.allowed_services = tuple(allowed_services)
        self.allowed_read_roots = tuple(Path(root).expanduser() for root in allowed_read_roots)
        self._lock = RLock()
        self._sessions: dict[str, float] = {}

    def authorized(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        presented = header[7:].strip()
        return hmac.compare_digest(presented, self.token)

    def health(self) -> dict[str, str]:
        if sys.platform.startswith("linux"):
            platform_name = "linux"
        elif _is_windows():
            platform_name = "windows"
        else:
            platform_name = sys.platform
        return {
            "service": "deskpilot-target",
            "status": "ok",
            "host": _hostname(),
            "platform": platform_name,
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
            if not isinstance(sid, str) or not sid:
                raise HubError("INVALID_ARGUMENT")
            with self._lock:
                if sid not in self._sessions:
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
            limit = arguments.get("limit", MAX_PROCESSES)
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > MAX_PROCESS_LIMIT:
                raise HubError("INVALID_ARGUMENT")
            rows = _process_summary(limit)
            return {
                "state": "PROCESS_READ",
                "processes": rows,
                "limit": limit,
                "sample": True,
                "sort": "rss_kb desc, cpu_ticks desc",
                "cpu_measured": not _is_windows(),
            }
        if tool == "patch_queue_status":
            return patch_queue_status(arguments, _hostname())
        if tool == "allowlisted_socket_read":
            return allowlisted_socket_read(arguments, _hostname())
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

    def elevated_call(self, operation: object, arguments: object, lease: object) -> dict:
        if not isinstance(operation, str) or operation not in ELEVATED_OPERATIONS:
            raise HubError("UNKNOWN_OPERATION")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise HubError("MALFORMED_ARGUMENTS")
        self._require_lease(lease, operation)
        if operation == "system_diagnostics":
            return self._system_diagnostics()
        if operation == "service_status":
            return self._service_status(arguments.get("service"))
        if operation == "service_restart":
            return self._service_restart(arguments.get("service"))
        if operation == "extended_fs_read":
            return self._extended_fs_read(arguments.get("root"), arguments.get("rel_path"))
        raise HubError("UNKNOWN_OPERATION")

    def _require_lease(self, lease: object, operation: str) -> None:
        if not isinstance(lease, dict):
            raise HubError("ELEVATED_APPROVAL_REQUIRED", status=403)
        if lease.get("scope") != operation:
            raise HubError("ELEVATED_APPROVAL_REQUIRED", status=403)
        try:
            expires_at = int(lease.get("expires_at", 0))
        except (TypeError, ValueError) as exc:
            raise HubError("ELEVATED_APPROVAL_REQUIRED", status=403) from exc
        if expires_at <= int(time.time()):
            raise HubError("ELEVATED_LEASE_EXPIRED", status=403)

    def _system_diagnostics(self) -> dict:
        disk = shutil.disk_usage(self.sandbox_dir)
        services = []
        for name in self.allowed_services[:12]:
            try:
                services.append(self._service_status(name))
            except HubError as exc:
                services.append({"service": name, "status": exc.code})
        return {
            "state": "SYSTEM_DIAGNOSTICS",
            "host": _hostname(),
            "platform": self.health()["platform"],
            "uptime_seconds": _uptime_seconds(),
            "memory": _memory_summary(),
            "disk": {
                "total_bytes": int(disk.total),
                "used_bytes": int(disk.used),
                "free_bytes": int(disk.free),
            },
            "allowlisted_services": services,
        }

    def _require_service(self, service: object) -> str:
        if not self.allowed_services:
            raise HubError("SERVICE_ALLOWLIST_EMPTY", status=403)
        if not isinstance(service, str) or not SERVICE_NAME_RE.fullmatch(service):
            raise HubError("SERVICE_NAME_INVALID")
        if service not in self.allowed_services:
            raise HubError("SERVICE_NOT_ALLOWLISTED", status=403)
        return service

    def _run_allowlisted(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                shell=False,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HubError("SERVICE_COMMAND_FAILED", status=503) from exc

    def _service_status(self, service: object) -> dict:
        name = self._require_service(service)
        if _is_windows():
            completed = self._run_allowlisted(["sc.exe", "query", name])
        else:
            completed = self._run_allowlisted(["systemctl", "--user", "is-active", name])
        stdout = (completed.stdout or "")[:500]
        active = completed.returncode == 0
        return {
            "state": "SERVICE_STATUS",
            "service": name,
            "active": active,
            "detail": stdout.strip()[:240],
        }

    def _service_restart(self, service: object) -> dict:
        name = self._require_service(service)
        if _is_windows():
            stop = self._run_allowlisted(["sc.exe", "stop", name])
            start = self._run_allowlisted(["sc.exe", "start", name])
            ok = start.returncode == 0
            detail = ((stop.stdout or "") + " " + (start.stdout or "")).strip()[:240]
        else:
            completed = self._run_allowlisted(["systemctl", "--user", "restart", name])
            ok = completed.returncode == 0
            detail = (completed.stdout or completed.stderr or "").strip()[:240]
        if not ok:
            raise HubError("SERVICE_RESTART_FAILED", status=503)
        return {"state": "SERVICE_RESTARTED", "service": name, "detail": detail}

    def _extended_fs_read(self, root: object, rel_path: object) -> dict:
        if not self.allowed_read_roots:
            raise HubError("READ_ROOTS_EMPTY", status=403)
        if not isinstance(root, str) or not root:
            raise HubError("READ_ROOT_REQUIRED")
        allowed = None
        requested = Path(os.path.realpath(Path(root).expanduser()))
        for candidate in self.allowed_read_roots:
            if Path(os.path.realpath(candidate)) == requested:
                allowed = candidate
                break
        if allowed is None:
            raise HubError("READ_ROOT_NOT_ALLOWLISTED", status=403)
        path = _jail_path(Path(allowed), rel_path)
        if not path.is_file():
            raise HubError("FILE_NOT_FOUND", status=404)
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            raise HubError("FILE_TOO_LARGE")
        return {
            "state": "EXTENDED_FILE_READ",
            "root": str(Path(os.path.realpath(allowed))),
            "rel_path": rel_path,
            "value": data.decode("utf-8"),
        }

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
        path = self.path.split("?", 1)[0]
        if path not in {"/v1/tools/call", "/v1/elevated/call"}:
            self._send(404, {"error": "not_found"})
            return
        if not self.server.runtime.authorized(self.headers.get("Authorization")):
            self._send(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._send(400, {"error": "MALFORMED_CONTENT_LENGTH"})
            return
        if length < 0 or length > MAX_BODY:
            self._send(413, {"error": "REQUEST_TOO_LARGE"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise HubError("MALFORMED_ARGUMENTS")
            if path == "/v1/elevated/call":
                result = self.server.runtime.elevated_call(
                    payload.get("operation"),
                    payload.get("arguments") or {},
                    payload.get("lease"),
                )
            else:
                result = self.server.runtime.call(payload.get("tool"), payload.get("arguments") or {})
            self._send(200, result)
        except HubError as exc:
            self._send(exc.status, exc.as_dict())
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"error": "MALFORMED_ARGUMENTS"})


class TargetHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        host: str,
        port: int,
        runtime: TargetRuntime,
        *,
        allow_wildcard_bind: bool = False,
    ):
        validate_bind_host(host, allow_wildcard=allow_wildcard_bind)
        self.runtime = runtime
        super().__init__((host, port), TargetHandler)


def serve_target(
    host: str,
    port: int,
    token_file: Path,
    sandbox_dir: Path,
    *,
    allow_wildcard_bind: bool = False,
    allow_writes: bool = False,
    allowed_services: tuple[str, ...] = (),
    allowed_read_roots: tuple[str, ...] = (),
) -> None:
    token = load_token(token_file)
    if not sandbox_dir.is_dir():
        raise HubError("SANDBOX_REQUIRED", status=500)
    runtime = TargetRuntime(
        token,
        sandbox_dir,
        allow_writes=allow_writes,
        allowed_services=allowed_services,
        allowed_read_roots=allowed_read_roots,
    )
    server = TargetHttpServer(host, port, runtime, allow_wildcard_bind=allow_wildcard_bind)
    try:
        server.serve_forever()
    finally:
        server.server_close()
