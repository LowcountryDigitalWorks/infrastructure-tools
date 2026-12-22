"""Loopback HTTP server for health, OAuth, owner UI, and Streamable HTTP MCP."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from deskpilot_hub import SERVICE_NAME, __version__
from deskpilot_hub.audit import AuditLog
from deskpilot_hub.config import HubConfig
from deskpilot_hub.crypto_util import verify_passphrase
from deskpilot_hub.errors import HubError
from deskpilot_hub.mcp_protocol import MAX_FRAME, McpDispatcher
from deskpilot_hub.oauth import OAuthServer
from deskpilot_hub.owner_auth import OwnerAuth
from deskpilot_hub.pages import (
    HTML_HEADERS,
    account_page,
    consent_page,
    error_page,
    landing_page,
    setup_page,
    setup_success_page,
)
from deskpilot_hub.targets import TargetRegistry, probe_health

MAX_BODY = 65536
MCP_CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
}


def _json_bytes(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


class HubApplication:
    def __init__(self, config: HubConfig):
        self.config = config
        self.audit = AuditLog(config.path("audit.jsonl"))
        self.oauth = OAuthServer(config, self.audit)
        self.owner = OwnerAuth(config)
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

    def _send_html(self, status: int, page: str, headers: dict[str, str] | None = None) -> None:
        merged = dict(HTML_HEADERS)
        if headers:
            merged.update(headers)
        self._send(status, page.encode("utf-8"), merged)

    def _wants_html(self) -> bool:
        accept = self.headers.get("Accept", "")
        return "text/html" in accept or self.command == "GET"

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > MAX_BODY:
            raise HubError("REQUEST_TOO_LARGE", status=413)
        return self.rfile.read(length) if length else b""

    def _session_token(self) -> str | None:
        return self._app().owner.parse_cookie(self.headers.get("Cookie"))

    def _session_ok(self) -> bool:
        return self._app().owner.session_valid(self._session_token())

    def _unauthorized(self) -> None:
        self._app().audit.write("mcp.unauthorized", path=urlsplit(self.path).path)
        headers = {"WWW-Authenticate": self._app().oauth.www_authenticate(), **MCP_CORS}
        self._send_json(401, {"error": "unauthorized"}, headers)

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

    def _html_error(self, exc: HubError) -> None:
        self._send_html(exc.status, error_page("Request refused", exc.message or exc.code))

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, b"", {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
            "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
            "Access-Control-Expose-Headers": "Mcp-Session-Id, WWW-Authenticate",
        })

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path == "/":
                targets = None
                if self._session_ok():
                    targets = []
                    for target in self._app().registry.list_targets():
                        if not target.enabled:
                            continue
                        health = probe_health(target)
                        targets.append({
                            "name": target.name,
                            "status": "online" if health.get("reachable") else "offline",
                        })
                page = landing_page(
                    status="ok",
                    version=__version__,
                    mcp_url=self._app().config.mcp_resource,
                    targets=targets,
                )
                self._send_html(200, page)
                return
            if path == "/healthz":
                self._send_json(200, {"status": "ok", "service": SERVICE_NAME, "version": __version__})
                return
            if path == "/.well-known/oauth-protected-resource":
                self._send_json(200, self._app().oauth.protected_resource_metadata(), {
                    "Access-Control-Allow-Origin": "*",
                })
                return
            if path == "/.well-known/oauth-protected-resource/mcp":
                self._send_json(200, self._app().oauth.protected_resource_metadata(mcp_resource=True), {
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
                self._send_html(200, consent_page(request, remembered=self._session_ok()))
                return
            if path.startswith("/setup/"):
                token = path[len("/setup/"):]
                if not self._app().owner.setup_token_valid(token):
                    self._send_html(404, error_page("Setup link expired", "This one-time setup link is invalid or already used."))
                    return
                self._send_html(200, setup_page(token))
                return
            if path == "/account":
                self._send_html(200, account_page(signed_in=self._session_ok()))
                return
            if path == "/account/signout":
                token = self._session_token()
                self._app().owner.revoke_session(token)
                self._send(302, b"", {
                    "Location": "/account",
                    "Set-Cookie": self._app().owner.cookie_header("", clear=True),
                    **HTML_HEADERS,
                })
                return
            if path == "/mcp":
                if self._require_mcp_auth() is None:
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                if self._app().mcp.sessions.get(session_id) is None:
                    self._send_json(404, {"error": "SESSION_REQUIRED"}, MCP_CORS)
                    return
                self._send(200, b": deskpilot-hub\n\n", {
                    "Content-Type": "text/event-stream",
                    "Cache-Control": "no-store",
                    "Mcp-Session-Id": session_id or "",
                    **MCP_CORS,
                })
                return
            self._send_json(404, {"error": "not_found"})
        except HubError as exc:
            if path.startswith("/oauth/authorize") or path.startswith("/setup/") or path.startswith("/account") or path == "/":
                self._html_error(exc)
            else:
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
                session_ok = self._session_ok()
                location = self._app().oauth.complete_authorization(form, session_ok=session_ok)
                headers = {"Location": location}
                if form.get("remember") == "1" and not session_ok:
                    token = self._app().owner.create_session()
                    headers["Set-Cookie"] = self._app().owner.cookie_header(token)
                self._send(302, b"", headers)
                return
            if path == "/oauth/token":
                form = self._app().oauth.parse_form(raw)
                self._send_json(200, self._app().oauth.token(form))
                return
            if path.startswith("/setup/"):
                token = path[len("/setup/"):]
                form = self._app().oauth.parse_form(raw)
                try:
                    self._app().owner.complete_setup(token, form.get("passphrase", ""), form.get("confirm"))
                    self._app().oauth.revoke_all_grants()
                except HubError as exc:
                    page = setup_page(token, error=exc.message or exc.code) if exc.status != 404 else error_page(
                        "Setup link expired", "This one-time setup link is invalid or already used."
                    )
                    self._send_html(exc.status, page)
                    return
                session = self._app().owner.create_session()
                self._app().audit.write("owner.setup_completed", grants="revoked")
                self._send_html(200, setup_success_page(), {"Set-Cookie": self._app().owner.cookie_header(session)})
                return
            if path == "/account":
                form = self._app().oauth.parse_form(raw)
                self._app().owner.reload_owner()
                if not verify_passphrase(form.get("passphrase", ""), self._app().config.owner):
                    self._send_html(401, account_page(signed_in=False, error="Owner passphrase was not accepted."))
                    return
                headers = {}
                if form.get("remember") == "1":
                    session = self._app().owner.create_session()
                    headers["Set-Cookie"] = self._app().owner.cookie_header(session)
                self._send_html(200, account_page(signed_in=True, notice="Signed in."), headers)
                return
            if path == "/account/passphrase":
                if not self._session_ok():
                    self._send_html(401, account_page(signed_in=False, error="Sign in to change the passphrase."))
                    return
                form = self._app().oauth.parse_form(raw)
                self._app().owner.reload_owner()
                if not verify_passphrase(form.get("current", ""), self._app().config.owner):
                    self._send_html(401, account_page(signed_in=True, error="Current passphrase was not accepted."))
                    return
                try:
                    self._app().owner.set_passphrase(form.get("passphrase", ""), form.get("confirm"))
                    self._app().oauth.revoke_all_grants()
                except HubError as exc:
                    self._send_html(exc.status, account_page(signed_in=True, error=exc.message or exc.code))
                    return
                session = self._app().owner.create_session()
                self._app().audit.write("owner.passphrase_changed", grants="revoked")
                self._send_html(200, account_page(signed_in=True, notice="Passphrase updated. Previous browser sessions and refresh grants were revoked."), {
                    "Set-Cookie": self._app().owner.cookie_header(session),
                })
                return
            if path == "/account/signout-all":
                if not self._session_ok():
                    self._send_html(401, account_page(signed_in=False, error="Sign in to manage sessions."))
                    return
                self._app().owner.signout_all()
                self._app().audit.write("owner.signout_all")
                self._send_html(200, account_page(signed_in=False, notice="All browser sessions were signed out."), {
                    "Set-Cookie": self._app().owner.cookie_header("", clear=True),
                })
                return
            if path == "/mcp":
                if self._require_mcp_auth() is None:
                    return
                if len(raw) > MAX_FRAME:
                    raise HubError("REQUEST_TOO_LARGE", status=413)
                try:
                    message = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "PARSE_ERROR"}}, MCP_CORS)
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                result, new_session, status = self._app().mcp.handle_rpc(message, session_id)
                headers = {"Content-Type": "application/json", **MCP_CORS}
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
            if path.startswith("/oauth/authorize") or path.startswith("/setup/") or path.startswith("/account"):
                self._html_error(exc)
            else:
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
            self._send_json(404, {"error": "SESSION_NOT_FOUND"}, MCP_CORS)
            return
        self._app().audit.write("mcp.session_deleted")
        self._send(204, b"", MCP_CORS)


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
