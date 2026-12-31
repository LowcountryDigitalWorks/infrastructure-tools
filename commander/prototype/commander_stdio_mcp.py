"""Bounded LOCAL stdio MCP compatibility fixture for #209, not a deployed server.

Only 2025-11-25 lifecycle, no network listener, no real host enrollment.
Default is status-only. An explicit local launch flag enables one fixed
synthetic canary in a disposable signed journal-backed session. Never use
this fixture as a privileged or remote executor.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile
import time
import uuid

VERSION = "2025-11-25"
MAX_LINE = 16384
MAX_MESSAGES = 4096
STATUS = "commander_status"
CANARY = "commander_synthetic_canary"
EMPTY_SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}


def _tool(name, description, read_only):
    return {"name": name, "description": description, "inputSchema": EMPTY_SCHEMA,
            "annotations": {"readOnlyHint": read_only, "destructiveHint": False,
                            "idempotentHint": True, "openWorldHint": False}}


def _result(value, error=False):
    return {"content": [{"type": "text", "text": json.dumps(value, separators=(",", ":"))}],
            "isError": error}


def _reject_constant(value):
    raise ValueError("INVALID_CONSTANT")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_KEY")
        result[key] = value
    return result


class LocalFixture:
    def __init__(self, enabled=False):
        self.enabled = enabled
        self._attempted = False
        self._open_attempted = False
        self._temp = None
        self._bridge = None
        self._request = None
        self._harness = None
        self._closed = False

    def status(self):
        return {"scope": "LOCAL_SYNTHETIC_ONLY", "canary_enabled": self.enabled,
                "remote": False, "privileged": False}

    def canary(self):
        if not self.enabled or self._closed:
            return {"status": "BLOCKED", "reason": "CANARY_DISABLED"}
        if not self._attempted:
            # Never issue a second grant after partial startup, expiry or fault.
            self._attempted = True
            failure_reason = "FIXTURE_STARTUP_UNAVAILABLE"
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from commander_bridge_canary import CanaryBridge, Request, OPERATION
                from local_tool_loopback_harness import LocalToolLoopbackHarness
                from session import OwnerPolicy
                self._temp = tempfile.TemporaryDirectory(prefix="ldw-commander-stdio-")
                root = Path(self._temp.name)
                self._harness = LocalToolLoopbackHarness(
                    Ed25519PrivateKey.generate(),
                    OwnerPolicy("stdio-fixture", "fixture-operator", "fixture-host", "MAINTAIN", 30),
                    root, use_host_journal=True, journal_path=root / "host.db")
                self._harness.issue_grant(20)
                failure_reason = "FIXTURE_SESSION_UNAVAILABLE"
                self._open_attempted = True
                opened = self._harness.invoke("session_open", {})
                if (type(opened) is not dict or opened.get("state") != "SESSION_OPEN" or
                        opened.get("session_id") is None or
                        opened.get("session_id") != self._harness._dispatcher.session_id):
                    raise RuntimeError(failure_reason)
                failure_reason = "FIXTURE_STARTUP_UNAVAILABLE"
                now = int(time.time())
                self._request = Request("1.0", str(uuid.uuid4()), "fixture-bridge",
                                        OPERATION, now, now + 10, "fixture-key", "fixture-correlation", {})
                self._bridge = CanaryBridge(self._harness._dispatcher, "fixture-bridge")
            except BaseException as exc:
                self.close()
                if not isinstance(exc, Exception):
                    raise
                return {"status": "BLOCKED", "reason": failure_reason}
        if self._bridge is None:
            return {"status": "BLOCKED", "reason": "FIXTURE_SESSION_UNAVAILABLE"}
        try:
            return asdict(self._bridge.run(self._request))
        except Exception:
            return {"status": "AMBIGUOUS", "reason": "FIXTURE_RESULT_UNCERTAIN"}

    def close(self):
        # This object is disposable and entirely synthetic. Disable effects
        # before cleanup. A typed refusal is NOT a successful close. Keep the
        # local journal and references together for a later bounded close
        # attempt; never reopen or mint a replacement grant to clear a refusal.
        # Exact close accepts a live grant or an expired but settled session.
        # Unresolved RESERVED or other unconfirmed journal state still fails
        # closed. If final EOF cleanup is unresolved, serve fails rather than
        # reporting success. Process teardown may dispose synthetic
        # TemporaryDirectory state; this is not durable quarantine or real
        # host recovery.
        self._closed = True
        self._request = None
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None
        if self._harness is not None:
            if self._open_attempted:
                sid = self._harness._dispatcher.session_id
                if sid is None:
                    raise RuntimeError("FIXTURE_CLOSE_UNCONFIRMED")
                try:
                    closed = self._harness.invoke("session_close", {"session_id": sid})
                except Exception:
                    raise RuntimeError("FIXTURE_CLOSE_UNCONFIRMED") from None
                # The accepted dispatcher merges the revoke receipt over the
                # close envelope, so its actual success state is REVOKED.
                if (type(closed) is not dict or closed.get("state") != "REVOKED" or
                        closed.get("session_id") != sid or
                        self._harness._dispatcher.session_id is not None):
                    raise RuntimeError("FIXTURE_CLOSE_UNCONFIRMED")
            # No session_open attempt, or exact positive revocation.
            self._harness = None
        if self._temp is not None:
            self._temp.cleanup()
            self._temp = None


class Protocol:
    def __init__(self, fixture):
        self.fixture = fixture
        self.state = "NEW"

    def _error(self, request_id, code, message):
        return {"jsonrpc": "2.0", "id": request_id,
                "error": {"code": code, "message": message}}

    def handle(self, request):
        if type(request) is not dict or request.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid Request")
        if set(request) - {"jsonrpc", "id", "method", "params"}:
            return self._error(None, -32600, "Invalid Request")
        has_id = "id" in request
        rid = request.get("id")
        if has_id and not ((type(rid) is int and abs(rid) <= 2**53-1) or
                           (type(rid) is str and len(rid) <= 128)):
            return self._error(None, -32600, "Invalid Request")
        method = request.get("method")
        params = request.get("params", {})
        if type(method) is not str or type(params) is not dict:
            return self._error(rid, -32600, "Invalid Request") if has_id else None
        # Narrow inert MCP metadata only; never forward, log or authorize by it.
        # Codex adds a thread UUID to calls, not discovery. No task support.
        if has_id and method in {"tools/list", "tools/call"} and "_meta" in params:
            meta = params["_meta"]
            allowed = {"progressToken"} | ({"threadId"} if method == "tools/call" else set())
            if (type(meta) is not dict or set(meta) - allowed or
                    ("progressToken" in meta and type(meta["progressToken"]) not in (int, str))):
                return self._error(rid, -32602, "Invalid params")
            if "threadId" in meta:
                tid = meta["threadId"]
                try:
                    valid = type(tid) is str and len(tid) == 36 and str(uuid.UUID(tid)) == tid
                except ValueError:
                    valid = False
                if not valid:
                    return self._error(rid, -32602, "Invalid params")
            params = {key: value for key, value in params.items() if key != "_meta"}
        if not has_id:
            if method == "notifications/initialized" and self.state == "INITIALIZING":
                self.state = "READY"
            return None
        if method == "initialize" and self.state == "NEW":
            if (type(params.get("protocolVersion")) is not str or
                type(params.get("capabilities")) is not dict or
                type(params.get("clientInfo")) is not dict):
                return self._error(rid, -32602, "Invalid params")
            self.state = "INITIALIZING"
            result = {"protocolVersion": VERSION, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "ldw-commander-local-fixture", "version": "0.1.0"}}
        elif method == "ping":
            result = {}
        elif method not in {"tools/list", "tools/call"}:
            # A modern discovery probe may fall back to legacy initialize.
            return self._error(rid, -32601, "Method not found")
        elif self.state != "READY":
            return self._error(rid, -32000, "Not initialized")
        elif method == "tools/list":
            if params:
                return self._error(rid, -32602, "Invalid params")
            tools = [_tool(STATUS, "Read local synthetic fixture mode only.", True)]
            if self.fixture.enabled:
                tools.append(_tool(CANARY, "Run one fixed disposable local proof; no user command.", False))
            result = {"tools": tools}
        else:
            if set(params) - {"name", "arguments"} or type(params.get("name")) is not str:
                return self._error(rid, -32602, "Invalid params")
            args = params.get("arguments", {})
            if type(args) is not dict or args:
                return self._error(rid, -32602, "Invalid params")
            name = params["name"]
            if name == STATUS:
                result = _result(self.fixture.status())
            elif name == CANARY and self.fixture.enabled:
                value = self.fixture.canary()
                result = _result(value, value.get("status") != "PASS")
            else:
                return self._error(rid, -32602, "Unknown tool")
        return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve(source, sink, fixture):
    protocol = Protocol(fixture)
    try:
        for _ in range(MAX_MESSAGES):
            line = source.readline(MAX_LINE + 1)
            if not line:
                break
            if len(line) > MAX_LINE or not line.endswith(b"\n"):
                # Bound memory and avoid resynchronizing attacker fragments.
                break
            try:
                request = json.loads(line.decode("utf-8"), object_pairs_hook=_unique,
                                     parse_constant=_reject_constant)
                response = protocol.handle(request)
            except (ValueError, UnicodeError, RecursionError):
                response = protocol._error(None, -32700, "Parse error")
            if response is not None:
                sink.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
                sink.flush()
    finally:
        fixture.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--synthetic-canary", action="store_true")
    args = parser.parse_args()
    serve(sys.stdin.buffer, sys.stdout.buffer, LocalFixture(args.synthetic_canary))


if __name__ == "__main__":
    main()
