"""Loopback HTTP server for health, OAuth, and Streamable HTTP MCP."""
from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from deskpilot_hub import SERVICE_NAME, __version__
from deskpilot_hub.audit import AuditLog
from deskpilot_hub.config import HubConfig
from deskpilot_hub.errors import HubError
from deskpilot_hub.mcp_protocol import MAX_FRAME, McpDispatcher
from deskpilot_hub.oauth import OAuthServer
from deskpilot_hub.targets import TargetRegistry

MAX_BODY = 65536


def _json_bytes(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


CONSENT_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DeskPilot owner authorization</title>
  <style>
    body {{ font-family: sans-serif; max-width: 36rem; margin: 3rem auto; color: #122; }}
    label {{ display: block; margin: 1rem 0 0.4rem; }}
    input[type=password] {{ width: 100%; padding: 0.5rem; }}
    button {{ margin-top: 1rem; padding: 0.5rem 1rem; }}
    .muted {{ color: #456; }}
  </style>
</head>
<body>
  <h1>DeskPilot Remote MCP Hub</h1>
  <p>Authorize <strong>{client_name}</strong> to access this owner-only hub.</p>
  <p class="muted">Redirect: {redirect_uri}</p>
  <form method="post" action="/oauth/authorize">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="client_id" value="{client_id}">
    <input type="hidden" name="redirect_uri" value="{redirect_uri}">
    <input type="hidden" name="state" value="{state}">
    <input type="hidden" name="code_challenge" value="{code_challenge}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="resource" value="{resource}">
    <input type="hidden" name="scope" value="{scope}">
    <label for="passphrase">Owner passphrase</label>
    <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
    <button type="submit">Authorize</button>
  </form>
</body>
</html>
"""


class HubApplication:
    def __init__(self, config: HubConfig):
        self.config = config
        self.audit = AuditLog(config.path("audit.jsonl"))
        self.oauth = OAuthServer(config, self.audit)
        self.registry = TargetRegistry(config.path("targets.json"))
        self.mcp = McpDispatcher(self.registry, self.audit)


class HubHandler(BaseHTTPRequestHandler):
    server: "HubHttpServer"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _app(self) -> HubApplication:
        return self.server.app

    def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: object, headers: dict[str, str] | None = None) -> None:
        merged = {"Content-Type": "application/json"}
        if headers:
            merged.update(headers)
        self._send(status, _json_bytes(payload), merged)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_BODY:
            raise HubError("REQUEST_TOO_LARGE", status=413)
        return self.rfile.read(length) if length else b""

    def _unauthorized(self) -> None:
        self._app().audit.write("mcp.unauthorized", path=urlsplit(self.path).path)
        self._send_json(
            401,
            {"error": "unauthorized"},
            {"WWW-Authenticate": self._app().oauth.www_authenticate()},
        )

    def _bearer_token(self) -> str | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        token = header[7:].strip()
        return token or None

    def _require_mcp_auth(self) -> dict | None:
        token = self._bearer_token()
        if not token:
            self._unauthorized()
            return None
        try:
            return self._app().oauth.verify_access_token(token)
        except HubError:
            self._unauthorized()
            return None

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, b"", {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
            "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        })

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path == "/healthz":
                self._send_json(200, {"status": "ok", "service": SERVICE_NAME, "version": __version__})
                return
            if path in {"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"}:
                self._send_json(200, self._app().oauth.protected_resource_metadata(), {
                    "Access-Control-Allow-Origin": "*",
                })
                return
            if path in {"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"}:
                self._send_json(200, self._app().oauth.authorization_server_metadata(), {
                    "Access-Control-Allow-Origin": "*",
                })
                return
            if path == "/oauth/authorize":
                query = parse_qs(parsed.query)
                request = self._app().oauth.authorize_form(query)
                page = CONSENT_PAGE.format(**{key: html.escape(str(value), quote=True) for key, value in request.items()})
                self._send(200, page.encode("utf-8"), {"Content-Type": "text/html; charset=utf-8"})
                return
            if path == "/mcp":
                if self._require_mcp_auth() is None:
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                if self._app().mcp.sessions.get(session_id) is None:
                    self._send_json(400, {"error": "SESSION_REQUIRED"})
                    return
                self._send(200, b": deskpilot-hub\n\n", {
                    "Content-Type": "text/event-stream",
                    "Cache-Control": "no-store",
                    "Mcp-Session-Id": session_id or "",
                })
                return
            self._send_json(404, {"error": "not_found"})
        except HubError as exc:
            self._send_json(exc.status, exc.as_dict())

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            raw = self._read_body()
            if path == "/oauth/register":
                try:
                    body = json.loads(raw.decode("utf-8") or "{}")
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise HubError("INVALID_CLIENT_METADATA") from exc
                if not isinstance(body, dict):
                    raise HubError("INVALID_CLIENT_METADATA")
                self._send_json(201, self._app().oauth.register_client(body))
                return
            if path == "/oauth/authorize":
                form = self._app().oauth.parse_form(raw)
                location = self._app().oauth.complete_authorization(form)
                self._send(302, b"", {"Location": location})
                return
            if path == "/oauth/token":
                form = self._app().oauth.parse_form(raw)
                self._send_json(200, self._app().oauth.token(form))
                return
            if path == "/mcp":
                if self._require_mcp_auth() is None:
                    return
                if len(raw) > MAX_FRAME:
                    raise HubError("REQUEST_TOO_LARGE", status=413)
                try:
                    message = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "PARSE_ERROR"}})
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                result, new_session, status = self._app().mcp.handle_rpc(message, session_id)
                headers = {"Content-Type": "application/json"}
                if new_session:
                    headers["Mcp-Session-Id"] = new_session
                elif session_id:
                    headers["Mcp-Session-Id"] = session_id
                accept = self.headers.get("Accept", "")
                if result is None:
                    self._send(status, b"", headers)
                    return
                if "text/event-stream" in accept and "application/json" not in accept:
                    payload = b"event: message\ndata: " + _json_bytes(result) + b"\n\n"
                    headers["Content-Type"] = "text/event-stream"
                    self._send(status, payload, headers)
                    return
                self._send_json(status, result, headers)
                return
            self._send_json(404, {"error": "not_found"})
        except HubError as exc:
            self._send_json(exc.status, exc.as_dict())

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/mcp":
            self._send_json(404, {"error": "not_found"})
            return
        if self._require_mcp_auth() is None:
            return
        session_id = self.headers.get("Mcp-Session-Id")
        if not self._app().mcp.sessions.delete(session_id):
            self._send_json(404, {"error": "SESSION_NOT_FOUND"})
            return
        self._app().audit.write("mcp.session_deleted")
        self._send(204, b"")


class HubHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, config: HubConfig):
        self.app = HubApplication(config)
        super().__init__((config.host, config.port), HubHandler)


def serve(config: HubConfig) -> None:
    server = HubHttpServer(config)
    try:
        server.serve_forever()
    finally:
        server.server_close()
