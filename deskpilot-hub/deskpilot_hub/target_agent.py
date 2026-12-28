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

from deskpilot_hub import __version__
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



FS_READ_ACTIONS = ("read", "list", "stat", "tail")
MAX_LIST_ENTRIES = 200
DEFAULT_TAIL_LINES = 100
MAX_TAIL_LINES = 500
MAX_HTTP_PREVIEW = 4096
LOCAL_HTTP_TIMEOUT_SECONDS = 3.0
DIAGNOSTIC_CHECKS = ("summary", "docker_status", "tailscale_status", "disk_usage", "local_http_check")
LOOPBACK_HTTP_HOSTS = frozenset({"127.0.0.1", "localhost"})

EXTENDED_FS_READ_SUPPORTED = {
    "path": "Approved absolute path inside a configured allowed read root. Use this OR (root, rel_path).",
    "root": "Exact configured allowed read root (backwards-compatible form, paired with rel_path).",
    "rel_path": "Path relative to root. Use '.' for the root directory itself.",
    "action": list(FS_READ_ACTIONS),
    "max_bytes": f"Integer 1..{MAX_FILE_BYTES}; bounds read/tail output (default {MAX_FILE_BYTES}).",
    "offset": "Integer >= 0 byte offset for action=read (default 0).",
    "lines": f"Integer 1..{MAX_TAIL_LINES} lines for action=tail (default {DEFAULT_TAIL_LINES}).",
}
SYSTEM_DIAGNOSTICS_SUPPORTED = {
    "check": list(DIAGNOSTIC_CHECKS),
    "port": "Integer 1..65535, required for check=local_http_check.",
    "loopback_host": sorted(LOOPBACK_HTTP_HOSTS),
    "http_path": "Path beginning with '/', default '/'. Loopback only.",
    "url": "Optional http://127.0.0.1:<port>/<path> or http://localhost:<port>/<path> instead of port/http_path.",
}


def _fs_hint(code: str, detail: str) -> HubError:
    status = 403 if code in {"READ_ROOTS_EMPTY", "READ_ROOT_NOT_ALLOWED", "READ_ROOT_NOT_ALLOWLISTED", "PATH_TRAVERSAL_REFUSED"} else 400
    if code == "FILE_NOT_FOUND":
        status = 404
    return HubError(code, detail, status=status, extra={"detail": detail, "supported_arguments": EXTENDED_FS_READ_SUPPORTED})


def _diag_hint(code: str, detail: str, status: int = 400) -> HubError:
    return HubError(code, detail, status=status, extra={"detail": detail, "supported_arguments": SYSTEM_DIAGNOSTICS_SUPPORTED})


def _within(child: Path, root: Path) -> bool:
    child_s = os.path.normcase(str(child))
    root_s = os.path.normcase(str(root))
    if child_s == root_s:
        return True
    prefix = root_s if root_s.endswith(os.sep) else root_s + os.sep
    return child_s.startswith(prefix)


def _is_absolute_path(value: str) -> bool:
    if value.startswith("/") or value.startswith("\\\\"):
        return True
    return len(value) >= 3 and value[1] == ":" and value[2] in {"/", "\\"}


def _entry_type(path: Path) -> str:
    try:
        if path.is_symlink():
            return "symlink"
        if path.is_dir():
            return "dir"
        if path.is_file():
            return "file"
    except OSError:
        return "unknown"
    return "other"


def _mtime(stat_result: os.stat_result) -> int:
    return int(stat_result.st_mtime)


def _bounded_int(value: object, *, default: int, minimum: int, maximum: int, name: str) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fs_hint("INVALID_ARGUMENT", f"{name} must be an integer between {minimum} and {maximum}.")
    if value < minimum or value > maximum:
        raise _fs_hint("INVALID_ARGUMENT", f"{name} must be an integer between {minimum} and {maximum}.")
    return value


def _run_fixed(argv: list[str], timeout: float = 4.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _docker_status() -> dict[str, object]:
    completed = _run_fixed(["docker", "ps", "--format", "json"])
    if completed is None or completed.returncode != 0:
        return {"available": False, "containers": [], "count": 0}
    containers: list[dict[str, object]] = []
    raw = completed.stdout or ""
    rows: list[object] = []
    stripped = raw.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = []
        if isinstance(parsed, list):
            rows = parsed
    else:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        containers.append({
            "id": str(row.get("ID") or row.get("Id") or "")[:12],
            "name": str(row.get("Names") or row.get("Name") or "")[:80],
            "image": str(row.get("Image") or "")[:120],
            "state": str(row.get("State") or "")[:32],
            "status": str(row.get("Status") or "")[:80],
        })
    return {"available": True, "containers": containers, "count": len(containers)}


def _tailscale_status() -> dict[str, object]:
    completed = _run_fixed(["tailscale", "status", "--json"])
    if completed is None or completed.returncode != 0:
        return {"available": False}
    try:
        parsed = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError:
        return {"available": False}
    if not isinstance(parsed, dict):
        return {"available": False}
    self_node = parsed.get("Self") if isinstance(parsed.get("Self"), dict) else {}
    ips = self_node.get("TailscaleIPs") if isinstance(self_node.get("TailscaleIPs"), list) else []
    safe_ips = [str(ip)[:64] for ip in ips[:8] if isinstance(ip, str)]
    peers = parsed.get("Peer") if isinstance(parsed.get("Peer"), dict) else {}
    online = 0
    for peer in peers.values():
        if isinstance(peer, dict) and peer.get("Online") is True:
            online += 1
    dns_name = self_node.get("DNSName")
    return {
        "available": True,
        "backend_state": str(parsed.get("BackendState") or "")[:32],
        "self": {
            "online": bool(self_node.get("Online")) if isinstance(self_node.get("Online"), bool) else None,
            "dns_name": str(dns_name)[:253] if isinstance(dns_name, str) else "",
            "tailscale_ips": safe_ips,
        },
        "peer_count": len(peers),
        "peer_online_count": online,
    }


def _parse_local_http_target(arguments: dict) -> tuple[str, int, str]:
    url = arguments.get("url")
    host = arguments.get("loopback_host", "127.0.0.1")
    port = arguments.get("port")
    path = arguments.get("http_path", "/")
    if url is not None:
        if not isinstance(url, str) or not url:
            raise _diag_hint("INVALID_ARGUMENT", "url must be an http loopback URL.")
        from urllib.parse import urlsplit
        parsed = urlsplit(url)
        if parsed.scheme != "http" or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise _diag_hint("NON_LOCAL_HTTP_REFUSED", "local_http_check accepts only http://127.0.0.1 or http://localhost.", 403)
        host = (parsed.hostname or "").lower()
        port = parsed.port
        path = parsed.path or "/"
    if not isinstance(host, str) or host.lower() not in LOOPBACK_HTTP_HOSTS:
        raise _diag_hint("NON_LOCAL_HTTP_REFUSED", "local_http_check is limited to 127.0.0.1 and localhost.", 403)
    host = host.lower()
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _diag_hint("INVALID_ARGUMENT", "port must be an integer from 1 to 65535.")
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise _diag_hint("INVALID_ARGUMENT", "http_path must start with a single '/'.")
    if any(ch in path for ch in ("\r", "\n", "\\", " ")):
        raise _diag_hint("INVALID_ARGUMENT", "http_path contains unsupported characters.")
    if "://" in path:
        raise _diag_hint("NON_LOCAL_HTTP_REFUSED", "http_path must not contain a URL.", 403)
    return host, port, path


def _location_is_loopback(location: str, base_host: str) -> bool:
    from urllib.parse import urljoin, urlsplit
    if not location:
        return True
    absolute = urljoin(f"http://{base_host}/", location)
    parsed = urlsplit(absolute)
    if parsed.scheme != "http":
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in LOOPBACK_HTTP_HOSTS


def _local_http_check(arguments: dict) -> dict[str, object]:
    import http.client

    host, port, path = _parse_local_http_target(arguments)
    connect_host = "127.0.0.1" if host == "localhost" else host
    started = time.perf_counter()
    conn = http.client.HTTPConnection(connect_host, port, timeout=LOCAL_HTTP_TIMEOUT_SECONDS)
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "deskpilot-target", "Accept": "*/*"})
        response = conn.getresponse()
        raw = response.read(MAX_HTTP_PREVIEW + 1)
        location = response.getheader("Location") or ""
        status = int(response.status)
    except OSError:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return {
            "state": "LOCAL_HTTP_CHECK",
            "reachable": False,
            "loopback_host": host,
            "port": port,
            "http_path": path,
            "http_status": None,
            "latency_ms": latency_ms,
            "snippet": "",
        }
    finally:
        conn.close()
    latency_ms = int((time.perf_counter() - started) * 1000)
    if 300 <= status < 400 and location and not _location_is_loopback(location, host):
        raise _diag_hint("NON_LOCAL_HTTP_REFUSED", "Redirect target is not loopback; redirect was not followed.", 403)
    preview = raw[:MAX_HTTP_PREVIEW]
    return {
        "state": "LOCAL_HTTP_CHECK",
        "reachable": True,
        "loopback_host": host,
        "port": port,
        "http_path": path,
        "http_status": status,
        "latency_ms": latency_ms,
        "snippet": preview.decode("utf-8", errors="replace"),
        "truncated": len(raw) > MAX_HTTP_PREVIEW,
        "redirect_followed": False,
    }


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

    def health(self, *, authenticated: bool = False) -> dict:
        if sys.platform.startswith("linux"):
            platform_name = "linux"
        elif _is_windows():
            platform_name = "windows"
        else:
            platform_name = sys.platform
        payload: dict = {
            "service": "deskpilot-target",
            "status": "ok",
            "host": _hostname(),
            "platform": platform_name,
            "version": __version__,
            "arch": platform.machine() or None,
        }
        if authenticated:
            payload["allowed_read_roots"] = [str(root) for root in self.allowed_read_roots]
        return payload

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
            return self._system_diagnostics(arguments)
        if operation == "service_status":
            return self._service_status(arguments.get("service"))
        if operation == "service_restart":
            return self._service_restart(arguments.get("service"))
        if operation == "extended_fs_read":
            return self._extended_fs_read(arguments)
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

    def _system_diagnostics(self, arguments: dict | None = None) -> dict:
        arguments = arguments or {}
        check = arguments.get("check", "summary")
        if check is None:
            check = "summary"
        if not isinstance(check, str) or check not in DIAGNOSTIC_CHECKS:
            raise _diag_hint("INVALID_ARGUMENT", "check must be one of: " + ", ".join(DIAGNOSTIC_CHECKS) + ".")
        if check == "local_http_check":
            return _local_http_check(arguments)
        if check == "docker_status":
            return {"state": "DOCKER_STATUS", "host": _hostname(), "docker": _docker_status()}
        if check == "tailscale_status":
            return {"state": "TAILSCALE_STATUS", "host": _hostname(), "tailscale": _tailscale_status()}
        disk = shutil.disk_usage(self.sandbox_dir)
        disk_view = {
            "total_bytes": int(disk.total),
            "used_bytes": int(disk.used),
            "free_bytes": int(disk.free),
        }
        if check == "disk_usage":
            return {"state": "DISK_USAGE", "host": _hostname(), "disk": disk_view}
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
            "disk": disk_view,
            "allowlisted_services": services,
            "docker": _docker_status(),
            "tailscale": _tailscale_status(),
        }

    def _resolve_extended_path(self, arguments: dict) -> tuple[Path, Path, str]:
        if not self.allowed_read_roots:
            raise _fs_hint(
                "READ_ROOTS_EMPTY",
                "No allowed read roots are configured on this target. Start deskpilot-target with --allowed-read-roots <dir>[,<dir>...].",
            )
        roots = [(candidate, Path(os.path.realpath(candidate))) for candidate in self.allowed_read_roots]
        absolute = arguments.get("path")
        if absolute is not None:
            if not isinstance(absolute, str) or not absolute:
                raise _fs_hint("INVALID_ARGUMENT", "path must be a non-empty absolute path string.")
            if not _is_absolute_path(absolute):
                raise _fs_hint("INVALID_ARGUMENT", "path must be absolute. For a relative path, pass root and rel_path.")
            resolved = Path(os.path.realpath(Path(absolute).expanduser()))
            matched = None
            matched_real = None
            for candidate, real_root in roots:
                if _within(resolved, real_root) and (matched_real is None or len(str(real_root)) > len(str(matched_real))):
                    matched = candidate
                    matched_real = real_root
            if matched is None or matched_real is None:
                raise _fs_hint(
                    "READ_ROOT_NOT_ALLOWED",
                    "path is outside the configured allowed read roots (after resolving symlinks).",
                )
            rel = os.path.relpath(str(resolved), str(matched_real))
            return resolved, matched_real, rel.replace("\\", "/")
        root = arguments.get("root")
        rel_path = arguments.get("rel_path")
        if not isinstance(root, str) or not root:
            raise _fs_hint("READ_ROOT_REQUIRED", "Provide an approved absolute path, or root plus rel_path.")
        requested = Path(os.path.realpath(Path(root).expanduser()))
        allowed = None
        for candidate, real_root in roots:
            if real_root == requested:
                allowed = candidate
                break
        if allowed is None:
            raise _fs_hint("READ_ROOT_NOT_ALLOWLISTED", "root must exactly match a configured allowed read root. Or pass an approved absolute path.")
        if rel_path is None:
            rel_path = "."
        try:
            path = _jail_path(Path(allowed), rel_path)
        except HubError as exc:
            raise _fs_hint(exc.code, "rel_path must stay inside root and must not contain '..'.") from None
        return path, Path(os.path.realpath(allowed)), str(rel_path)

    def _extended_fs_read(self, arguments: dict) -> dict:
        action = arguments.get("action", "read")
        if action is None:
            action = "read"
        if not isinstance(action, str) or action not in FS_READ_ACTIONS:
            raise _fs_hint("INVALID_ARGUMENT", "action must be one of: read, list, stat, tail.")
        path, root_real, rel = self._resolve_extended_path(arguments)
        if action == "stat":
            return self._fs_stat(path, root_real, rel)
        if action == "list":
            return self._fs_list(path, root_real, rel)
        if action == "tail":
            return self._fs_tail(path, root_real, rel, arguments)
        return self._fs_read(path, root_real, rel, arguments)

    def _fs_stat(self, path: Path, root_real: Path, rel: str) -> dict:
        if not path.exists():
            return {
                "state": "EXTENDED_FILE_STAT",
                "action": "stat",
                "rel_path": rel,
                "exists": False,
                "is_file": False,
                "is_dir": False,
                "size": None,
                "mtime": None,
            }
        info = path.stat()
        return {
            "state": "EXTENDED_FILE_STAT",
            "action": "stat",
            "rel_path": rel,
            "exists": True,
            "is_file": path.is_file(),
            "is_dir": path.is_dir(),
            "size": int(info.st_size),
            "mtime": _mtime(info),
        }

    def _fs_list(self, path: Path, root_real: Path, rel: str) -> dict:
        if not path.exists():
            raise _fs_hint("FILE_NOT_FOUND", "Directory was not found under the approved read root.")
        if not path.is_dir():
            raise _fs_hint("NOT_A_DIRECTORY", "action=list requires a directory. Use action=read, tail, or stat for files.")
        entries = []
        truncated = False
        try:
            children = sorted(path.iterdir(), key=lambda item: item.name.lower())
        except OSError as exc:
            raise _fs_hint("READ_FAILED", "Directory could not be listed.") from exc
        for child in children:
            if len(entries) >= MAX_LIST_ENTRIES:
                truncated = True
                break
            kind = _entry_type(child)
            size = None
            mtime = None
            try:
                info = child.lstat()
                size = int(info.st_size)
                mtime = _mtime(info)
            except OSError:
                pass
            if kind == "symlink":
                try:
                    target_real = Path(os.path.realpath(child))
                    if not _within(target_real, root_real):
                        kind = "symlink_outside_root"
                except OSError:
                    kind = "symlink"
            entries.append({"name": child.name[:255], "type": kind, "size": size, "mtime": mtime})
        return {
            "state": "EXTENDED_DIR_LIST",
            "action": "list",
            "rel_path": rel,
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
            "limit": MAX_LIST_ENTRIES,
        }

    def _fs_read(self, path: Path, root_real: Path, rel: str, arguments: dict) -> dict:
        if not path.exists():
            raise _fs_hint("FILE_NOT_FOUND", "File was not found under the approved read root.")
        if not path.is_file():
            raise _fs_hint("NOT_A_FILE", "action=read requires a file. Use action=list or stat for directories.")
        max_bytes = _bounded_int(arguments.get("max_bytes"), default=MAX_FILE_BYTES, minimum=1, maximum=MAX_FILE_BYTES, name="max_bytes")
        offset = arguments.get("offset", 0)
        if offset is None:
            offset = 0
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise _fs_hint("INVALID_ARGUMENT", "offset must be an integer >= 0.")
        size = path.stat().st_size
        explicit_bound = "max_bytes" in arguments or "offset" in arguments
        if not explicit_bound and size > MAX_FILE_BYTES:
            raise _fs_hint("FILE_TOO_LARGE", f"File exceeds {MAX_FILE_BYTES} bytes. Retry with max_bytes and offset, or use action=tail.")
        with path.open("rb") as handle:
            handle.seek(offset)
            data = handle.read(max_bytes + 1)
        truncated = len(data) > max_bytes or (offset + min(len(data), max_bytes) < size)
        data = data[:max_bytes]
        return {
            "state": "EXTENDED_FILE_READ",
            "action": "read",
            "root": str(root_real),
            "rel_path": rel,
            "offset": offset,
            "bytes": len(data),
            "truncated": truncated,
            "value": data.decode("utf-8", errors="replace"),
        }

    def _fs_tail(self, path: Path, root_real: Path, rel: str, arguments: dict) -> dict:
        if not path.exists():
            raise _fs_hint("FILE_NOT_FOUND", "File was not found under the approved read root.")
        if not path.is_file():
            raise _fs_hint("NOT_A_FILE", "action=tail requires a file.")
        lines = _bounded_int(arguments.get("lines"), default=DEFAULT_TAIL_LINES, minimum=1, maximum=MAX_TAIL_LINES, name="lines")
        max_bytes = _bounded_int(arguments.get("max_bytes"), default=MAX_FILE_BYTES, minimum=1, maximum=MAX_FILE_BYTES, name="max_bytes")
        size = path.stat().st_size
        start = max(0, size - max_bytes)
        with path.open("rb") as handle:
            handle.seek(start)
            data = handle.read(max_bytes)
        text = data.decode("utf-8", errors="replace")
        split = text.splitlines()
        if start > 0 and split:
            split = split[1:]
        chosen = split[-lines:]
        value = "\n".join(chosen)
        if text.endswith("\n") and chosen:
            value += "\n"
        return {
            "state": "EXTENDED_FILE_TAIL",
            "action": "tail",
            "rel_path": rel,
            "lines": len(chosen),
            "truncated": start > 0 or len(split) > len(chosen),
            "value": value,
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
            authenticated = self.server.runtime.authorized(self.headers.get("Authorization"))
            self._send(200, self.server.runtime.health(authenticated=authenticated))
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
