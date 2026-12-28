"""DeskPilot v0.2.1 bounded, read-only inspection operations.

* ``patch_queue_status`` - summary of ``done``/``failed`` patch-queue receipts on
  the allowlisted patch host (default ``pc-office-2023``). The queue root is
  fixed by target configuration, never by the caller. Receipt contents are
  never returned; only bounded metadata and allowlisted scalar fields.
* ``allowlisted_socket_read`` - socket/process identity readback on the
  allowlisted inspection host (default ``ldw-beats-01``), restricted to
  CrewStew/DeskPilot processes. Raw argv is never transmitted; command lines
  are matched against fixed markers and results are redacted.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import stat
import sys
import time
from pathlib import Path

from deskpilot_hub.errors import HubError

PATCH_QUEUE_HOSTS_ENV = "DESKPILOT_PATCH_QUEUE_HOSTS"
PATCH_QUEUE_ROOT_ENV = "DESKPILOT_PATCH_QUEUE_ROOT"
SOCKET_READ_HOSTS_ENV = "DESKPILOT_SOCKET_READ_HOSTS"
DEFAULT_PATCH_QUEUE_HOSTS = ("pc-office-2023",)
DEFAULT_SOCKET_READ_HOSTS = ("ldw-beats-01",)
PATCH_BUCKETS = ("done", "failed")
DEFAULT_PATCH_LIMIT = 20
MAX_PATCH_LIMIT = 50
MAX_RECEIPT_BYTES = 65536
MAX_SCAN_ENTRIES = 500
MAX_SOCKET_ROWS = 32
MAX_SOCKET_PROCESSES = 32
MAX_PROC_SCAN = 4096
SAFE_RECEIPT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_SCALAR = re.compile(r"^[A-Za-z0-9 ._:/@+-]{1,128}$")
DIGEST_RE = re.compile(r"^(?:sha256:)?[A-Fa-f0-9]{40,64}$")
RECEIPT_STATUS_KEYS = ("status", "state", "result", "outcome")
RECEIPT_DIGEST_KEYS = ("sha256", "digest", "patch_sha256", "pinned_digest", "commit")

# Fixed identity markers for CrewStew / DeskPilot processes. Callers cannot add markers.
PROCESS_MARKERS: dict[str, tuple[str, ...]] = {
    "deskpilot": ("deskpilot_hub", "deskpilot-hub", "deskpilot-target", "deskpilot_target"),
    "crewstew": ("crewstew", "crew-stew", "chat-relay", "chat_relay"),
}
PROCESS_FILTERS = ("all", "deskpilot", "crewstew")


def _env_hosts(env_key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(env_key)
    if raw is None:
        return default
    return tuple(part.strip().lower() for part in raw.split(",") if part.strip())


def _host_allowed(hostname: str, env_key: str, default: tuple[str, ...]) -> bool:
    name = (hostname or "").strip().lower()
    short = name.split(".", 1)[0]
    allowed = _env_hosts(env_key, default)
    return bool(name) and (name in allowed or short in allowed)


def patch_queue_root() -> Path:
    configured = os.environ.get(PATCH_QUEUE_ROOT_ENV)
    if configured:
        return Path(configured)
    if sys.platform.startswith("win"):
        return Path("C:/LDW/patch-queue")
    return Path("/var/lib/ldw/patch-queue")


def _bounded_limit(value: object, default: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise HubError("INVALID_ARGUMENT")
    if value < 1 or value > maximum:
        raise HubError("INVALID_ARGUMENT")
    return value


def _reject_unknown(arguments: dict, allowed: set[str]) -> None:
    if set(arguments) - allowed:
        raise HubError("UNKNOWN_ARGUMENT_FIELD")


def _is_link_or_reparse(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse)


def _safe_scalar(value: object) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return str(value)[:128]
    if isinstance(value, str) and SAFE_SCALAR.fullmatch(value):
        return value
    return None


def _receipt_fields(data: bytes) -> dict[str, object]:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return {"format": "non_json"}
    if not isinstance(document, dict):
        return {"format": "non_object"}
    fields: dict[str, object] = {"format": "json"}
    for key in RECEIPT_STATUS_KEYS:
        scalar = _safe_scalar(document.get(key))
        if scalar is not None:
            fields["receipt_status"] = scalar
            break
    for key in RECEIPT_DIGEST_KEYS:
        value = document.get(key)
        if isinstance(value, str) and DIGEST_RE.fullmatch(value):
            fields["pinned_digest"] = value.lower()
            break
    return fields


def _summarize_bucket(bucket_dir: Path, root_real: Path, limit: int, now: float) -> dict[str, object]:
    summary: dict[str, object] = {
        "present": False,
        "count": 0,
        "truncated": False,
        "skipped_unsafe": 0,
        "receipts": [],
    }
    if not os.path.lexists(bucket_dir):
        return summary
    if _is_link_or_reparse(bucket_dir) or not bucket_dir.is_dir():
        summary["skipped_unsafe"] = 1
        return summary
    bucket_real = Path(os.path.realpath(bucket_dir))
    try:
        bucket_real.relative_to(root_real)
    except ValueError:
        summary["skipped_unsafe"] = 1
        return summary
    summary["present"] = True
    entries: list[tuple[float, str, Path, int]] = []
    scanned = 0
    try:
        iterator = os.scandir(bucket_dir)
    except OSError:
        summary["skipped_unsafe"] = 1
        return summary
    with iterator:
        for entry in iterator:
            scanned += 1
            if scanned > MAX_SCAN_ENTRIES:
                summary["truncated"] = True
                break
            path = Path(entry.path)
            if not SAFE_RECEIPT_NAME.fullmatch(entry.name) or _is_link_or_reparse(path):
                summary["skipped_unsafe"] = int(summary["skipped_unsafe"]) + 1
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                summary["skipped_unsafe"] = int(summary["skipped_unsafe"]) + 1
                continue
            if not stat.S_ISREG(info.st_mode):
                summary["skipped_unsafe"] = int(summary["skipped_unsafe"]) + 1
                continue
            entries.append((info.st_mtime, entry.name, path, info.st_size))
    entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
    summary["count"] = len(entries)
    if len(entries) > limit:
        summary["truncated"] = True
    receipts: list[dict[str, object]] = []
    for mtime, name, path, size in entries[:limit]:
        row: dict[str, object] = {
            "name": name,
            "bytes": int(size),
            "modified_at": int(mtime),
            "age_seconds": max(0, int(now - mtime)),
        }
        if size > MAX_RECEIPT_BYTES:
            row["sha256"] = None
            row["format"] = "too_large"
        else:
            try:
                real = Path(os.path.realpath(path))
                real.relative_to(bucket_real)
                with open(path, "rb") as handle:
                    data = handle.read(MAX_RECEIPT_BYTES + 1)
            except (OSError, ValueError):
                row["sha256"] = None
                row["format"] = "unreadable"
            else:
                if len(data) > MAX_RECEIPT_BYTES:
                    row["sha256"] = None
                    row["format"] = "too_large"
                else:
                    row["sha256"] = hashlib.sha256(data).hexdigest()
                    row.update(_receipt_fields(data))
        receipts.append(row)
    summary["receipts"] = receipts
    if receipts:
        summary["latest"] = receipts[0]["name"]
    return summary


def patch_queue_status(arguments: dict, hostname: str) -> dict[str, object]:
    """Typed read-only summary of done/failed patch-queue receipts."""
    if not _host_allowed(hostname, PATCH_QUEUE_HOSTS_ENV, DEFAULT_PATCH_QUEUE_HOSTS):
        raise HubError("OPERATION_NOT_AVAILABLE_ON_TARGET", status=403)
    _reject_unknown(arguments, {"bucket", "limit"})
    bucket = arguments.get("bucket", "all")
    if bucket not in {"all", *PATCH_BUCKETS}:
        raise HubError("INVALID_ARGUMENT")
    limit = _bounded_limit(arguments.get("limit"), DEFAULT_PATCH_LIMIT, MAX_PATCH_LIMIT)
    root = patch_queue_root()
    result: dict[str, object] = {
        "state": "PATCH_QUEUE_STATUS",
        "host": hostname,
        "read_only": True,
        "limit": limit,
        "queue_present": False,
        "buckets": {},
    }
    if not root.is_dir() or _is_link_or_reparse(root):
        return result
    root_real = Path(os.path.realpath(root))
    result["queue_present"] = True
    now = time.time()
    buckets = PATCH_BUCKETS if bucket == "all" else (bucket,)
    result["buckets"] = {
        name: _summarize_bucket(root / name, root_real, limit, now) for name in buckets
    }
    return result


def _linux_processes() -> tuple[list[dict[str, object]], bool]:
    rows: list[dict[str, object]] = []
    complete = True
    proc = Path("/proc")
    scanned = 0
    try:
        names = sorted((entry.name for entry in proc.iterdir() if entry.name.isdigit()), key=int)
    except OSError:
        return rows, False
    for pid_text in names:
        scanned += 1
        if scanned > MAX_PROC_SCAN:
            complete = False
            break
        base = proc / pid_text
        try:
            comm = (base / "comm").read_text(encoding="utf-8", errors="replace").strip()
            raw = (base / "cmdline").read_bytes()[:8192]
        except OSError:
            complete = False
            continue
        argv = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
        haystack = " ".join([comm, *argv[:3]]).lower()
        matched = sorted(
            label for label, markers in PROCESS_MARKERS.items() if any(marker in haystack for marker in markers)
        )
        if not matched:
            continue
        rows.append({
            "pid": int(pid_text),
            "name": comm[:64],
            "matched": matched,
            "argc": len(argv),
            "cmdline_redacted": True,
        })
    return rows, complete


def _parse_proc_net(path: Path, family: str, proto: str, inodes: dict[str, int]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except OSError:
        return rows
    for line in lines:
        parts = line.split()
        if len(parts) < 10:
            continue
        pid = inodes.get(parts[9])
        if pid is None:
            continue
        if proto == "tcp" and parts[3] != "0A":
            continue
        try:
            addr_hex, port_hex = parts[1].split(":")
            port = int(port_hex, 16)
            if family == "ipv4":
                address = socket.inet_ntop(socket.AF_INET, bytes.fromhex(addr_hex)[::-1])
            else:
                raw = bytes.fromhex(addr_hex)
                raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                address = socket.inet_ntop(socket.AF_INET6, raw)
        except (ValueError, OSError):
            continue
        rows.append({
            "pid": pid,
            "protocol": proto if family == "ipv4" else proto + "6",
            "local_address": address,
            "local_port": port,
            "listening": True,
        })
    return rows


def _linux_sockets(pids: set[int]) -> tuple[list[dict[str, object]], bool]:
    inodes: dict[str, int] = {}
    complete = True
    for pid in sorted(pids):
        fd_dir = Path("/proc") / str(pid) / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            complete = False
            continue
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                inodes[target[8:-1]] = pid
    rows: list[dict[str, object]] = []
    for family, proto, name in (
        ("ipv4", "tcp", "/proc/net/tcp"),
        ("ipv6", "tcp", "/proc/net/tcp6"),
        ("ipv4", "udp", "/proc/net/udp"),
        ("ipv6", "udp", "/proc/net/udp6"),
    ):
        rows.extend(_parse_proc_net(Path(name), family, proto, inodes))
    rows.sort(key=lambda row: (int(row["pid"]), str(row["protocol"]), int(row["local_port"])))
    return rows, complete


def allowlisted_socket_read(arguments: dict, hostname: str) -> dict[str, object]:
    """Bounded read-only socket/process identity readback for CrewStew/DeskPilot."""
    if not _host_allowed(hostname, SOCKET_READ_HOSTS_ENV, DEFAULT_SOCKET_READ_HOSTS):
        raise HubError("OPERATION_NOT_AVAILABLE_ON_TARGET", status=403)
    _reject_unknown(arguments, {"process", "limit"})
    process = arguments.get("process", "all")
    if process not in PROCESS_FILTERS:
        raise HubError("PROCESS_NOT_ALLOWLISTED", status=403)
    limit = _bounded_limit(arguments.get("limit"), MAX_SOCKET_ROWS, MAX_SOCKET_ROWS)
    result: dict[str, object] = {
        "state": "ALLOWLISTED_SOCKET_READ",
        "host": hostname,
        "read_only": True,
        "filter": process,
        "cmdline_policy": "raw argv never returned; fixed CrewStew/DeskPilot markers only",
        "processes": [],
        "sockets": [],
        "complete": False,
    }
    if not sys.platform.startswith("linux"):
        result["platform_supported"] = False
        return result
    result["platform_supported"] = True
    processes, proc_complete = _linux_processes()
    if process != "all":
        processes = [row for row in processes if process in row["matched"]]
    process_truncated = len(processes) > MAX_SOCKET_PROCESSES
    processes = processes[:MAX_SOCKET_PROCESSES]
    sockets, sock_complete = _linux_sockets({int(row["pid"]) for row in processes})
    socket_truncated = len(sockets) > limit
    result["processes"] = processes
    result["sockets"] = sockets[:limit]
    result["truncated"] = process_truncated or socket_truncated
    result["complete"] = proc_complete and sock_complete and not result["truncated"]
    return result
