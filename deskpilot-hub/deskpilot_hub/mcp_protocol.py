"""Streamable HTTP MCP JSON-RPC dispatcher for DeskPilot tools."""
from __future__ import annotations

import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import RLock
from typing import Any

from deskpilot_hub import SERVICE_NAME, __version__
from deskpilot_hub.audit import AuditLog
from deskpilot_hub.errors import HubError
from deskpilot_hub.elevated import ELEVATED_SCOPES, ElevatedStore
from deskpilot_hub.targets import (
    COMMANDER_OPERATIONS,
    FORBIDDEN_ARG_KEYS,
    TargetRegistry,
    dispatch_elevated,
    dispatch_operation,
    probe_health,
)

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
MAX_FRAME = 65536

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
MUTATING_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "openWorldHint": False,
}
DESTRUCTIVE_ANNOTATIONS = {
    "readOnlyHint": False,
    "destructiveHint": True,
    "idempotentHint": False,
    "openWorldHint": False,
}
READ_ONLY_TOOLS = frozenset({
    "deskpilot_patch_queue_status",
    "deskpilot_allowlisted_socket_read",
    "deskpilot_list_targets",
    "deskpilot_target_health",
    "deskpilot_hosts_list",
    "deskpilot_process_read",
    "deskpilot_fs_read",
    "deskpilot_run_fixed_canary",
    "deskpilot_elevated_status",
})

HUB_TOOLS = (
    {
        "name": "deskpilot_list_targets",
        "description": "List configured DeskPilot targets and live Tailscale reachability.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "deskpilot_target_health",
        "description": "Check health of one named DeskPilot target over Tailscale.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "deskpilot_call",
        "description": (
            "Dispatch a closed Commander/DeskPilot operation to a named target. "
            "Allowed operations: hosts_list, session_open, session_close, fs_read, "
            "fs_write, run_fixed_canary, process_read, patch_queue_status, "
            "allowlisted_socket_read. File operations use rel_path."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "operation": {"type": "string", "enum": sorted(COMMANDER_OPERATIONS)},
                "arguments": {"type": "object"},
            },
            "required": ["target", "operation"],
            "additionalProperties": False,
        },
        "annotations": MUTATING_ANNOTATIONS,
    },
    {
        "name": "deskpilot_elevated_status",
        "description": "Return active elevated leases and pending owner approval requests. Standard Mode remains fail-closed.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "deskpilot_elevated_request",
        "description": (
            "Create a pending owner approval request for a time-boxed elevated lease. "
            "Never auto-approves. Scopes: service_status, service_restart, system_diagnostics, extended_fs_read."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "scope": {"type": "string", "enum": sorted(ELEVATED_SCOPES)},
                "reason": {"type": "string"},
                "ttl_minutes": {"type": "integer", "minimum": 1, "maximum": 60},
            },
            "required": ["target", "scope", "reason"],
            "additionalProperties": False,
        },
        "annotations": MUTATING_ANNOTATIONS,
    },
    {
        "name": "deskpilot_elevated_call",
        "description": (
            "Execute an allowlisted elevated operation against a named target only when an "
            "active owner-approved lease matches both target and scope. Arbitrary shell is refused. "
            "extended_fs_read arguments: path (approved absolute path) OR root + rel_path "
            "(root must exactly match a configured allowed read root; rel_path is relative, '.' for the root). "
            "action is one of read (default), list, stat, tail. read accepts max_bytes (1..65536) and offset (>=0). "
            "tail accepts lines (default 100, max 500) and max_bytes. list returns up to 200 entries "
            "(name, type, size, mtime) and does not follow symlinks outside the root. "
            "stat returns exists, is_file, is_dir, size, mtime. "
            "system_diagnostics arguments: optional check in summary (default), docker_status, "
            "tailscale_status, disk_usage, local_http_check. local_http_check requires port (1..65535) "
            "and accepts loopback_host (127.0.0.1 or localhost) and http_path (default /), or url set to "
            "http://127.0.0.1:<port>/... or http://localhost:<port>/.... Non-loopback hosts are refused "
            "with NON_LOCAL_HTTP_REFUSED. Docker and Tailscale summaries omit keys and secrets. "
            "Errors include detail and supported_arguments when arguments or read roots are invalid."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "scope": {"type": "string", "enum": sorted(ELEVATED_SCOPES)},
                "arguments": {
                    "type": "object",
                    "description": (
                        "Scope-specific arguments. extended_fs_read: path | (root, rel_path), "
                        "action=read|list|stat|tail, max_bytes, offset, lines. "
                        "system_diagnostics: check=summary|docker_status|tailscale_status|disk_usage|local_http_check, "
                        "port, loopback_host, http_path, url. service_status/service_restart: service."
                    ),
                    "properties": {
                        "path": {"type": "string", "description": "extended_fs_read only: approved absolute path."},
                        "root": {"type": "string", "description": "extended_fs_read: exact allowed read root."},
                        "rel_path": {"type": "string", "description": "extended_fs_read: relative path under root."},
                        "action": {"type": "string", "enum": ["read", "list", "stat", "tail"]},
                        "max_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
                        "offset": {"type": "integer", "minimum": 0},
                        "lines": {"type": "integer", "minimum": 1, "maximum": 500},
                        "check": {"type": "string", "enum": ["summary", "docker_status", "docker_logs", "tailscale_status", "disk_usage", "local_http_check", "local_health_probe", "service_health_inspect", "listening_sockets"]},
                        "container": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 65536},
                        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "loopback_host": {"type": "string", "enum": ["127.0.0.1", "localhost"]},
                        "http_path": {"type": "string"},
                        "url": {"type": "string"},
                        "service": {"type": "string"},
                    },
                },
            },
            "required": ["target", "scope"],
            "additionalProperties": False,
        },
        "annotations": DESTRUCTIVE_ANNOTATIONS,
    },
    {
        "name": "deskpilot_elevated_revoke",
        "description": "Revoke all active elevated leases immediately (kill switch).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": MUTATING_ANNOTATIONS,
    },
)


def _proxy_tool(operation: str) -> dict[str, Any]:
    name = f"deskpilot_{operation}"
    properties: dict[str, Any] = {
        "target": {"type": "string"},
        "arguments": {"type": "object"},
    }
    argument_schema: dict[str, Any] | None = None
    if operation == "fs_read":
        argument_schema = {
            "type": "object",
            "properties": {"rel_path": {"type": "string"}},
            "required": ["rel_path"],
        }
    elif operation == "fs_write":
        argument_schema = {
            "type": "object",
            "properties": {
                "rel_path": {"type": "string"},
                "value": {"type": "string"},
            },
            "required": ["rel_path", "value"],
        }
    elif operation == "session_close":
        argument_schema = {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        }
    elif operation == "process_read":
        argument_schema = {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "Maximum rows to return (default 12). Result is a sample sorted by rss_kb desc.",
                },
            },
        }
    elif operation == "patch_queue_status":
        argument_schema = {
            "type": "object",
            "properties": {
                "bucket": {"type": "string", "enum": ["all", "done", "failed"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "additionalProperties": False,
        }
    elif operation == "allowlisted_socket_read":
        argument_schema = {
            "type": "object",
            "properties": {
                "process": {"type": "string", "enum": ["all", "deskpilot", "crewstew"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 32},
            },
            "additionalProperties": False,
        }
    if argument_schema is not None:
        properties["arguments"] = argument_schema
    descriptions = {
        "patch_queue_status": (
            "Read-only summary of done/failed patch-queue receipts on the allowlisted patch host "
            "(pc-office-2023). Fixed configured queue root; returns counts, bounded receipt metadata, "
            "sha256 and allowlisted status/digest fields. Never returns receipt contents or accepts paths."
        ),
        "allowlisted_socket_read": (
            "Bounded read-only listening-socket and process identity readback on ldw-beats-01, "
            "restricted to CrewStew/DeskPilot processes. Raw command lines are never returned."
        ),
    }
    return {
        "name": name,
        "description": descriptions.get(
            operation, f"Proxy Commander operation {operation} to a named target over Tailscale."
        ),
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": ["target"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS if name in READ_ONLY_TOOLS else MUTATING_ANNOTATIONS,
    }


TOOLS = list(HUB_TOOLS) + [_proxy_tool(name) for name in sorted(COMMANDER_OPERATIONS)]
TOOL_NAMES = frozenset(tool["name"] for tool in TOOLS)


class McpSessionStore:
    def __init__(self) -> None:
        self._lock = RLock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def create(self) -> str:
        session_id = secrets.token_urlsafe(24)
        with self._lock:
            self._sessions[session_id] = {"initialized": False}
        return session_id

    def get(self, session_id: str | None) -> dict[str, Any] | None:
        if not session_id:
            return None
        with self._lock:
            return self._sessions.get(session_id)

    def mark_initialized(self, session_id: str) -> None:
        with self._lock:
            if session_id in self._sessions:
                self._sessions[session_id]["initialized"] = True

    def delete(self, session_id: str | None) -> bool:
        if not session_id:
            return False
        with self._lock:
            return self._sessions.pop(session_id, None) is not None



_TARGET_ERROR_MESSAGES = {
    "TARGET_OFFLINE": "Target did not respond to the health probe. Check that the DeskPilot target agent is running and reachable.",
    "TARGET_DISABLED": "Target is disabled in the hub registry.",
    "TARGET_UNAUTHORIZED": "Target rejected the hub credential. Check the target token enrollment.",
    "TARGET_TOKEN_INSECURE": "Target token file permissions are too open. Restrict the token file before retrying.",
    "TARGET_INVALID_RESPONSE": "Target returned a response the hub could not parse.",
    "TARGET_PROBE_ERROR": "Target health probe failed unexpectedly. Other targets are unaffected.",
}


def _correlation_id() -> str:
    return secrets.token_hex(8)


def _target_error_message(code: str) -> str:
    return _TARGET_ERROR_MESSAGES.get(code, "Target health probe failed. Other targets are unaffected.")


def _annotate_unreachable(health: dict[str, Any], *, target_name: str) -> dict[str, Any]:
    if health.get("reachable"):
        return health
    code = str(health.get("status") or "TARGET_OFFLINE")
    annotated = dict(health)
    annotated["error"] = code
    annotated["message"] = _target_error_message(code)
    annotated["correlation_id"] = _correlation_id()
    annotated["hub_version"] = __version__
    annotated["target"] = target_name
    return annotated


def _probe_target(target, last_seen) -> dict[str, Any]:
    try:
        health = probe_health(target, last_seen)
    except Exception:
        health = {
            "status": "TARGET_PROBE_ERROR",
            "reachable": False,
            "latency_ms": None,
        }
    if not isinstance(health, dict):
        health = {"status": "TARGET_PROBE_ERROR", "reachable": False, "latency_ms": None}
    return _annotate_unreachable(health, target_name=target.name)


class McpDispatcher:
    def __init__(self, registry: TargetRegistry, audit: AuditLog, elevated: ElevatedStore | None = None, last_seen=None):
        self.registry = registry
        self.audit = audit
        self.elevated = elevated
        self.last_seen = last_seen
        self.sessions = McpSessionStore()

    def handle_rpc(self, message: object, session_id: str | None) -> tuple[dict | None, str | None, int]:
        if isinstance(message, list):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "BATCH_UNSUPPORTED"}}, session_id, 400
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "INVALID_REQUEST"}}, session_id, 400
        method = message.get("method")
        if not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32600, "message": "INVALID_REQUEST"}}, session_id, 400
        is_notification = "id" not in message
        if method == "initialize":
            result = self._initialize(message)
            new_session = result.pop("_session_id")
            return result, new_session, 200
        session = self.sessions.get(session_id)
        if session is None:
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32000, "message": "SESSION_REQUIRED"}}, session_id, 404
        if method == "notifications/initialized":
            self.sessions.mark_initialized(session_id or "")
            return None, session_id, 202
        if is_notification:
            return None, session_id, 202
        if method == "ping":
            return {"jsonrpc": "2.0", "id": message["id"], "result": {}}, session_id, 200
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": message["id"], "result": {"tools": TOOLS}}, session_id, 200
        if method == "tools/call":
            return self._tools_call(message, session_id), session_id, 200
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {"code": -32601, "message": "METHOD_NOT_FOUND"},
        }, session_id, 200

    def _initialize(self, message: dict) -> dict:
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        requested = params.get("protocolVersion")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        session_id = self.sessions.create()
        self.sessions.mark_initialized(session_id)
        result = {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVICE_NAME, "version": __version__},
                "instructions": (
                    "Authenticated DeskPilot hub. Use deskpilot_list_targets and "
                    "deskpilot_target_health before proxying closed Commander operations."
                ),
            },
        }
        result["_session_id"] = session_id
        return result

    def _tools_call(self, message: dict, session_id: str | None) -> dict:
        params = message.get("params")
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32602, "message": "INVALID_PARAMS"}}
        name = params.get("name")
        arguments = params.get("arguments", {})
        if name not in TOOL_NAMES:
            self.audit.write("mcp.tool_unknown", tool=str(name)[:80])
            return self._tool_error(message.get("id"), "UNKNOWN_TOOL")
        try:
            payload = self._invoke(str(name), arguments)
            self.audit.write("mcp.tool_ok", tool=name, session=bool(session_id))
            return {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), sort_keys=True)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        except HubError as exc:
            self.audit.write("mcp.tool_error", tool=name, error=exc.code)
            return self._tool_error(message.get("id"), exc.code, extra=exc.extra)
        except Exception:
            correlation_id = _correlation_id()
            self.audit.write("mcp.tool_error", tool=name, error="INTERNAL_ERROR", correlation_id=correlation_id)
            return self._tool_error(
                message.get("id"),
                "INTERNAL_ERROR",
                extra={
                    "message": "DeskPilot hit an unexpected error while handling this tool. Retry, and include the correlation ID if it repeats.",
                    "correlation_id": correlation_id,
                    "hub_version": __version__,
                    "tool": str(name),
                },
            )

    def _tool_error(self, request_id: object, code: str, extra: dict | None = None) -> dict:
        payload = {"error": code}
        if extra:
            payload.update(extra)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
                "structuredContent": payload,
                "isError": True,
            },
        }

    def _invoke(self, name: str, arguments: object) -> dict[str, Any]:
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise HubError("MALFORMED_ARGUMENTS")
        if name == "deskpilot_list_targets":
            if arguments:
                raise HubError("UNKNOWN_ARGUMENT_FIELD")
            registered = list(self.registry.list_targets())
            if registered:
                workers = min(8, len(registered))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    healths = list(pool.map(lambda target: _probe_target(target, self.last_seen), registered))
            else:
                healths = []
            targets = [
                target.public_view(reachable=bool(health.get("reachable")), health=health)
                for target, health in zip(registered, healths)
            ]
            return {"targets": targets, "hub_version": __version__}
        if name == "deskpilot_target_health":
            extra = set(arguments) - {"target"}
            if extra or "target" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            target = self.registry.get(arguments["target"])
            health = _probe_target(target, self.last_seen)
            if not target.enabled:
                raise HubError(
                    "TARGET_DISABLED",
                    status=403,
                    extra={
                        "message": _target_error_message("TARGET_DISABLED"),
                        "correlation_id": health.get("correlation_id") or _correlation_id(),
                        "hub_version": __version__,
                        "target": target.name,
                    },
                )
            if not health.get("reachable"):
                code = str(health.get("status") or "TARGET_OFFLINE")
                raise HubError(
                    code,
                    status=503,
                    extra={
                        "message": health.get("message") or _target_error_message(code),
                        "correlation_id": health.get("correlation_id") or _correlation_id(),
                        "hub_version": __version__,
                        "target": target.name,
                        "health": health,
                    },
                )
            return {"target": target.public_view(reachable=True, health=health), "hub_version": __version__}
        if name == "deskpilot_call":
            extra = set(arguments) - {"target", "operation", "arguments"}
            if extra or "target" not in arguments or "operation" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            target = self.registry.get(arguments["target"])
            result = dispatch_operation(target, arguments["operation"], arguments.get("arguments") or {})
            return {"target": target.name, "operation": arguments["operation"], "result": result}
        if name == "deskpilot_elevated_status":
            if arguments:
                raise HubError("UNKNOWN_ARGUMENT_FIELD")
            if self.elevated is None:
                raise HubError("ELEVATED_UNAVAILABLE", status=500)
            return self.elevated.status()
        if name == "deskpilot_elevated_request":
            extra = set(arguments) - {"target", "scope", "reason", "ttl_minutes"}
            if extra or "target" not in arguments or "scope" not in arguments or "reason" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            if self.elevated is None:
                raise HubError("ELEVATED_UNAVAILABLE", status=500)
            self.registry.get(arguments["target"])
            result = self.elevated.request(
                target=arguments["target"],
                scope=arguments["scope"],
                reason=arguments["reason"],
                ttl_minutes=arguments.get("ttl_minutes"),
            )
            self.audit.write(
                "elevated.request",
                approval_id=result["approval_id"],
                target=result["target"],
                scope=result["scope"],
                status=result["status"],
            )
            return result
        if name == "deskpilot_elevated_call":
            extra = set(arguments) - {"target", "scope", "arguments"}
            if extra or "target" not in arguments or "scope" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            nested = arguments.get("arguments") or {}
            if not isinstance(nested, dict):
                raise HubError("MALFORMED_ARGUMENTS")
            forbidden = set(nested) & FORBIDDEN_ARG_KEYS
            if arguments.get("scope") == "extended_fs_read":
                forbidden -= {"path"}
            if forbidden:
                raise HubError("IDENTITY_INJECTION_REFUSED")
            if self.elevated is None:
                raise HubError("ELEVATED_UNAVAILABLE", status=500)
            target = self.registry.get(arguments["target"])
            try:
                lease = self.elevated.require_lease(target.name, str(arguments["scope"]))
            except HubError as exc:
                self.audit.write(
                    "elevated.call_denied",
                    target=target.name,
                    scope=str(arguments["scope"]),
                    status=exc.code,
                )
                raise
            result = dispatch_elevated(target, arguments["scope"], nested, lease)
            self.audit.write(
                "elevated.call",
                target=target.name,
                scope=str(arguments["scope"]),
                lease_id=lease.get("lease_id"),
                status="ok",
            )
            return {"target": target.name, "scope": arguments["scope"], "result": result}
        if name == "deskpilot_elevated_revoke":
            if arguments:
                raise HubError("UNKNOWN_ARGUMENT_FIELD")
            if self.elevated is None:
                raise HubError("ELEVATED_UNAVAILABLE", status=500)
            count = self.elevated.revoke_all()
            self.audit.write("elevated.revoke_all", revoked=count, status="ok")
            return {"revoked": count, "mode": "standard"}
        if name.startswith("deskpilot_"):
            operation = name.removeprefix("deskpilot_")
            if operation in COMMANDER_OPERATIONS:
                extra = set(arguments) - {"target", "arguments"}
                if extra or "target" not in arguments:
                    raise HubError("MALFORMED_ARGUMENTS")
                target = self.registry.get(arguments["target"])
                result = dispatch_operation(target, operation, arguments.get("arguments") or {})
                return {"target": target.name, "operation": operation, "result": result}
        raise HubError("UNKNOWN_TOOL")
