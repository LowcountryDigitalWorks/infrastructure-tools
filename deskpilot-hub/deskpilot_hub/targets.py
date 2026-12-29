"""Config-driven Tailscale target registry and fail-closed remote dispatch."""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from deskpilot_hub.crypto_util import require_private_file
from deskpilot_hub.errors import HubError

TARGET_NAME = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
COMMANDER_OPERATIONS = frozenset({
    "hosts_list",
    "session_open",
    "session_close",
    "fs_read",
    "fs_write",
    "run_fixed_canary",
    "process_read",
    "patch_queue_status",
    "allowlisted_socket_read",
})
WRITE_OPERATIONS = frozenset({
    "fs_write",
    "session_open",
    "session_close",
})
FORBIDDEN_ARG_KEYS = frozenset({
    "grant",
    "operator",
    "host",
    "privilege",
    "owner_decision",
    "approval",
    "shell",
    "argv",
    "command",
    "path",
    "token",
    "authorization",
})
POLICY_DENIAL_CODES = frozenset({
    "WRITE_NOT_AUTHORIZED",
    "OPERATION_NOT_AVAILABLE_ON_TARGET",
    "PROCESS_NOT_ALLOWLISTED",
    "TARGET_CAPABILITY_MISSING",
})
# extended_fs_read advertises up to 65,536 raw bytes. The target JSON-encodes that payload with
# ensure_ascii escaping, where one raw byte can expand to at most 6 bytes (\u00XX for control
# bytes or U+FFFD replacement characters), plus envelope metadata. Size the hub ceiling to fit a
# worst-case full 65,536-byte read so the advertised limit is actually deliverable.
MAX_EXTENDED_READ_BYTES = 65536
MAX_JSON_ESCAPE_EXPANSION = 6
MAX_REMOTE_ENVELOPE_BYTES = 65536
MAX_REMOTE_BYTES = MAX_EXTENDED_READ_BYTES * MAX_JSON_ESCAPE_EXPANSION + MAX_REMOTE_ENVELOPE_BYTES
REMOTE_TIMEOUT_SECONDS = 4.0


@dataclass(frozen=True)
class Target:
    name: str
    tailscale_host: str
    base_url: str
    enabled: bool
    auth_token_env: str | None
    auth_token_file: str | None
    capabilities: tuple[str, ...]

    def public_view(self, *, reachable: bool | None = None, health: dict | None = None) -> dict[str, Any]:
        view: dict[str, Any] = {
            "name": self.name,
            "tailscale_host": self.tailscale_host,
            "enabled": self.enabled,
            "capabilities": list(self.capabilities),
            "write_enabled": "write" in self.capabilities,
        }
        if reachable is not None:
            view["reachable"] = reachable
        if health is not None:
            view["health"] = health
        return view


def _load_token(target: Target) -> str | None:
    if target.auth_token_env:
        value = os.environ.get(target.auth_token_env)
        if value:
            return value
    if target.auth_token_file:
        path = Path(target.auth_token_file).expanduser()
        if path.is_file():
            try:
                require_private_file(path)
            except PermissionError:
                raise HubError("TARGET_TOKEN_INSECURE", status=403) from None
            token = path.read_text(encoding="utf-8").strip()
            if token:
                return token
    return None


def _validate_base_url(base_url: str, tailscale_host: str) -> str:
    parsed = urlsplit(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HubError("TARGET_BASE_URL_INVALID")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise HubError("TARGET_BASE_URL_INVALID")
    host = parsed.hostname.lower()
    allowed = {tailscale_host.lower(), "127.0.0.1", "localhost"}
    if host not in allowed and not host.startswith("100."):
        raise HubError("TARGET_BASE_URL_HOST_MISMATCH")
    return base_url.rstrip("/")


def parse_targets(document: dict) -> list[Target]:
    raw = document.get("targets")
    if not isinstance(raw, list):
        raise HubError("TARGETS_INVALID")
    seen: set[str] = set()
    targets: list[Target] = []
    for item in raw:
        if not isinstance(item, dict):
            raise HubError("TARGETS_INVALID")
        name = item.get("name")
        tailscale_host = item.get("tailscale_host")
        base_url = item.get("base_url")
        enabled = item.get("enabled", False)
        capabilities = item.get("capabilities", ["health"])
        if not isinstance(name, str) or not TARGET_NAME.fullmatch(name):
            raise HubError("TARGET_NAME_INVALID")
        if name in seen:
            raise HubError("TARGET_NAME_DUPLICATE")
        if not isinstance(tailscale_host, str) or not tailscale_host or "/" in tailscale_host:
            raise HubError("TARGET_HOST_INVALID")
        if not isinstance(base_url, str):
            raise HubError("TARGET_BASE_URL_INVALID")
        if not isinstance(enabled, bool):
            raise HubError("TARGET_ENABLED_INVALID")
        if not isinstance(capabilities, list) or not all(isinstance(cap, str) for cap in capabilities):
            raise HubError("TARGET_CAPABILITIES_INVALID")
        env_name = item.get("auth_token_env")
        file_name = item.get("auth_token_file")
        if env_name is not None and (not isinstance(env_name, str) or not env_name):
            raise HubError("TARGET_AUTH_INVALID")
        if file_name is not None and (not isinstance(file_name, str) or not file_name):
            raise HubError("TARGET_AUTH_INVALID")
        seen.add(name)
        targets.append(Target(
            name=name,
            tailscale_host=tailscale_host,
            base_url=_validate_base_url(base_url, tailscale_host),
            enabled=enabled,
            auth_token_env=env_name,
            auth_token_file=file_name,
            capabilities=tuple(capabilities),
        ))
    return targets


def validate_enabled_targets(targets: list[Target]) -> None:
    for target in targets:
        if not target.enabled:
            continue
        if not target.auth_token_env and not target.auth_token_file:
            raise HubError(
                "TARGET_AUTH_REQUIRED",
                f"{target.name} is enabled without authentication",
                status=500,
            )
        if not _load_token(target):
            raise HubError(
                "TARGET_AUTH_REQUIRED",
                f"{target.name} authentication is missing",
                status=500,
            )


class TargetRegistry:
    def __init__(self, path: Path):
        self.path = path
        self._targets = self._load()

    def _load(self) -> dict[str, Target]:
        try:
            require_private_file(self.path)
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise HubError("TARGETS_MISSING", status=500) from exc
        except (OSError, json.JSONDecodeError, PermissionError) as exc:
            raise HubError("TARGETS_INVALID", status=500) from exc
        if not isinstance(document, dict):
            raise HubError("TARGETS_INVALID", status=500)
        targets = parse_targets(document)
        validate_enabled_targets(targets)
        return {target.name: target for target in targets}

    def reload(self) -> None:
        self._targets = self._load()

    def get(self, name: object) -> Target:
        if not isinstance(name, str) or name not in self._targets:
            raise HubError("TARGET_UNKNOWN", status=404)
        return self._targets[name]

    def list_targets(self) -> list[Target]:
        return [self._targets[name] for name in sorted(self._targets)]


TARGET_POLICY_CODES = frozenset({
    "READ_ROOTS_EMPTY",
    "READ_ROOT_REQUIRED",
    "READ_ROOT_NOT_ALLOWED",
    "READ_ROOT_NOT_ALLOWLISTED",
    "PATH_TRAVERSAL_REFUSED",
    "SERVICE_ALLOWLIST_EMPTY",
    "SERVICE_NOT_ALLOWLISTED",
    "ELEVATED_APPROVAL_REQUIRED",
    "ELEVATED_LEASE_EXPIRED",
    "NON_LOCAL_HTTP_REFUSED",
    "HEALTH_URLS_EMPTY",
    "HEALTH_URL_NOT_ALLOWLISTED",
})


def _safe_error_extra(parsed: object) -> dict:
    if not isinstance(parsed, dict):
        return {}
    extra = {}
    detail = parsed.get("detail")
    if isinstance(detail, str) and detail:
        extra["detail"] = detail[:500]
    message = parsed.get("message")
    if isinstance(message, str) and message and message != parsed.get("error"):
        extra["message"] = message[:500]
    supported = parsed.get("supported_arguments")
    if isinstance(supported, dict):
        extra["supported_arguments"] = supported
    return extra


def _elevated_forbidden(scope: object, arguments: dict) -> set[str]:
    forbidden = set(arguments) & FORBIDDEN_ARG_KEYS
    if scope == "extended_fs_read":
        # Approved absolute path is a documented extended_fs_read argument, not identity injection.
        forbidden -= {"path"}
    return forbidden


def _connection(base_url: str):
    parsed = urlsplit(base_url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        return HTTPSConnection(parsed.hostname, port, timeout=REMOTE_TIMEOUT_SECONDS)
    return HTTPConnection(parsed.hostname, port, timeout=REMOTE_TIMEOUT_SECONDS)


def remote_request(target: Target, method: str, path: str, body: dict | None = None) -> dict[str, Any]:
    if not target.enabled:
        raise HubError("TARGET_DISABLED", status=403)
    token = _load_token(target)
    if (target.auth_token_env or target.auth_token_file) and not token:
        raise HubError("TARGET_UNAUTHORIZED", status=401)
    conn = _connection(target.base_url)
    headers = {"Accept": "application/json", "User-Agent": "deskpilot-hub"}
    payload = None
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        raw = response.read(MAX_REMOTE_BYTES + 1)
    except OSError:
        raise HubError("TARGET_OFFLINE", status=503) from None
    finally:
        conn.close()
    if len(raw) > MAX_REMOTE_BYTES:
        raise HubError("TARGET_RESPONSE_TOO_LARGE", status=502)
    if response.status == 401:
        raise HubError("TARGET_UNAUTHORIZED", status=401)
    if response.status == 403:
        try:
            denied = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            denied = {}
        code = denied.get("error") if isinstance(denied, dict) else None
        if isinstance(code, str) and code in POLICY_DENIAL_CODES:
            # Policy denial is distinct from an authentication failure.
            raise HubError(code, status=403, extra=_safe_error_extra(denied))
        if isinstance(code, str) and code in TARGET_POLICY_CODES:
            # Target-side policy refusal (for example READ_ROOTS_EMPTY) must stay actionable.
            raise HubError(code, status=403, extra=_safe_error_extra(denied))
        raise HubError("TARGET_UNAUTHORIZED", status=403)
    if response.status >= 500 or response.status == 0:
        raise HubError("TARGET_OFFLINE", status=503)
    try:
        parsed = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise HubError("TARGET_INVALID_RESPONSE", status=502) from None
    if not isinstance(parsed, dict):
        raise HubError("TARGET_INVALID_RESPONSE", status=502)
    if response.status >= 400:
        code = parsed.get("error")
        if not isinstance(code, str) or len(code) > 80:
            code = "TARGET_REFUSED"
        raise HubError(code, status=response.status, extra=_safe_error_extra(parsed))
    return parsed


def _optional_str(payload: dict, key: str) -> str | None:
    value = payload.get(key)
    if isinstance(value, str) and value.strip():
        return value.strip()[:200]
    return None


def _optional_roots(payload: dict) -> list[str] | None:
    roots = payload.get("allowed_read_roots")
    if not isinstance(roots, list):
        return None
    out: list[str] = []
    for item in roots:
        if isinstance(item, str) and item.strip():
            out.append(item.strip()[:500])
    return out


def probe_health(target: Target, last_seen: object | None = None) -> dict[str, Any]:
    if not target.enabled:
        result = {"status": "disabled", "reachable": False, "latency_ms": None}
        if last_seen is not None:
            result["last_seen"] = last_seen.get(target.name)
        return result
    last_error = "TARGET_OFFLINE"
    started = time.perf_counter()
    for path in ("/healthz", "/health"):
        try:
            payload = remote_request(target, "GET", path)
            status = payload.get("status", "ok")
            latency_ms = int((time.perf_counter() - started) * 1000)
            result: dict[str, Any] = {
                "status": status if isinstance(status, str) else "ok",
                "reachable": True,
                "latency_ms": latency_ms,
                "service": payload.get("service") if isinstance(payload.get("service"), str) else None,
                "platform": _optional_str(payload, "platform"),
                "host": _optional_str(payload, "host"),
                "version": _optional_str(payload, "version"),
                "arch": _optional_str(payload, "arch"),
                "allowed_read_roots": _optional_roots(payload),
            }
            if isinstance(payload.get("capabilities"), dict):
                result["capabilities"] = payload["capabilities"]
            if last_seen is not None:
                result["last_seen"] = last_seen.record(target.name)
            return result
        except HubError as exc:
            last_error = exc.code
            if exc.code in {"TARGET_DISABLED", "TARGET_UNAUTHORIZED", "TARGET_TOKEN_INSECURE"}:
                break
    latency_ms = int((time.perf_counter() - started) * 1000)
    result = {"status": last_error, "reachable": False, "latency_ms": latency_ms}
    if last_seen is not None:
        result["last_seen"] = last_seen.get(target.name)
    return result


def fleet_status(target: Target, health: dict[str, Any]) -> str:
    if not target.enabled:
        return "disabled"
    if health.get("reachable"):
        return "online"
    code = str(health.get("status") or "")
    if code == "TARGET_UNAUTHORIZED":
        return "unauthorized"
    if code == "TARGET_TOKEN_INSECURE":
        return "token_insecure"
    return "offline"


def dispatch_operation(target: Target, operation: object, arguments: object) -> dict[str, Any]:
    if not isinstance(operation, str) or operation not in COMMANDER_OPERATIONS:
        raise HubError("UNKNOWN_OPERATION")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise HubError("MALFORMED_ARGUMENTS")
    extra = set(arguments) & FORBIDDEN_ARG_KEYS
    if extra:
        raise HubError("IDENTITY_INJECTION_REFUSED")
    if operation in WRITE_OPERATIONS and "write" not in target.capabilities:
        raise HubError("WRITE_NOT_AUTHORIZED", status=403)
    if "typed_tools" not in target.capabilities and "commander" not in target.capabilities:
        raise HubError("TARGET_CAPABILITY_MISSING", status=403)
    return remote_request(
        target,
        "POST",
        "/v1/tools/call",
        {"tool": operation, "arguments": arguments},
    )


def dispatch_elevated(target: Target, scope: object, arguments: object, lease: dict) -> dict[str, Any]:
    if not isinstance(scope, str) or scope not in {
        "service_status",
        "service_restart",
        "system_diagnostics",
        "extended_fs_read",
    }:
        raise HubError("ELEVATED_SCOPE_INVALID")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise HubError("MALFORMED_ARGUMENTS")
    extra = _elevated_forbidden(scope, arguments)
    if extra:
        raise HubError("IDENTITY_INJECTION_REFUSED")
    if "typed_tools" not in target.capabilities and "commander" not in target.capabilities:
        raise HubError("TARGET_CAPABILITY_MISSING", status=403)
    return remote_request(
        target,
        "POST",
        "/v1/elevated/call",
        {
            "operation": scope,
            "arguments": arguments,
            "lease": {
                "lease_id": lease.get("lease_id"),
                "target": lease.get("target"),
                "scope": lease.get("scope"),
                "expires_at": lease.get("expires_at"),
            },
        },
    )
