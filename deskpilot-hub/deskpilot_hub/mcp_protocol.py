"""Streamable HTTP MCP JSON-RPC dispatcher for DeskPilot tools."""
from __future__ import annotations

import json
import secrets
from threading import RLock
from typing import Any

from deskpilot_hub import SERVICE_NAME, __version__
from deskpilot_hub.audit import AuditLog
from deskpilot_hub.errors import HubError
from deskpilot_hub.targets import COMMANDER_OPERATIONS, TargetRegistry, dispatch_operation, probe_health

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
READ_ONLY_TOOLS = frozenset({
    "deskpilot_list_targets",
    "deskpilot_target_health",
    "deskpilot_hosts_list",
    "deskpilot_process_read",
    "deskpilot_fs_read",
    "deskpilot_run_fixed_canary",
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
            "fs_write, run_fixed_canary, process_read. File operations use rel_path."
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
)


def _proxy_tool(operation: str) -> dict[str, Any]:
    name = f"deskpilot_{operation}"
    properties: dict[str, Any] = {
        "target": {"type": "string"},
        "arguments": {"type": "object"},
    }
    if operation in {"fs_read", "fs_write"}:
        properties["arguments"] = {
            "type": "object",
            "properties": {
                "rel_path": {"type": "string"},
                "value": {"type": "string"},
            },
        }
    return {
        "name": name,
        "description": f"Proxy Commander operation {operation} to a named target over Tailscale.",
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


class McpDispatcher:
    def __init__(self, registry: TargetRegistry, audit: AuditLog):
        self.registry = registry
        self.audit = audit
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
            return self._tool_error(message.get("id"), exc.code)

    def _tool_error(self, request_id: object, code: str) -> dict:
        payload = {"error": code}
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
            targets = []
            for target in self.registry.list_targets():
                health = probe_health(target)
                targets.append(target.public_view(reachable=bool(health.get("reachable")), health=health))
            return {"targets": targets}
        if name == "deskpilot_target_health":
            extra = set(arguments) - {"target"}
            if extra or "target" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            target = self.registry.get(arguments["target"])
            health = probe_health(target)
            if not target.enabled:
                raise HubError("TARGET_DISABLED", status=403)
            if not health.get("reachable"):
                raise HubError(str(health.get("status") or "TARGET_OFFLINE"), status=503)
            return {"target": target.public_view(reachable=True, health=health)}
        if name == "deskpilot_call":
            extra = set(arguments) - {"target", "operation", "arguments"}
            if extra or "target" not in arguments or "operation" not in arguments:
                raise HubError("MALFORMED_ARGUMENTS")
            target = self.registry.get(arguments["target"])
            result = dispatch_operation(target, arguments["operation"], arguments.get("arguments") or {})
            return {"target": target.name, "operation": arguments["operation"], "result": result}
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
