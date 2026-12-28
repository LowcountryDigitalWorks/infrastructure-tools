"""Loopback HTTP server for health, OAuth, owner UI, and Streamable HTTP MCP."""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from deskpilot_hub import SERVICE_NAME, __version__
from deskpilot_hub.audit import AuditLog
from deskpilot_hub.config import HubConfig
from deskpilot_hub.crypto_util import verify_passphrase
from deskpilot_hub.elevated import ElevatedStore
from deskpilot_hub.errors import HubError
from deskpilot_hub.mcp_protocol import MAX_FRAME, McpDispatcher
from deskpilot_hub.oauth import OAuthServer
from deskpilot_hub.owner_auth import (
    SESSION_MODE_NO_EXPIRE,
    SESSION_MODE_VISIT,
    OwnerAuth,
    parse_session_mode,
)
from deskpilot_hub.pages import (
    HTML_HEADERS,
    account_dashboard_page,
    account_page,
    approvals_page,
    consent_page,
    error_page,
    html_headers_for_oauth_redirect,
    landing_page,
    setup_page,
    setup_success_page,
)
from deskpilot_hub.targets import TargetRegistry, probe_health
from deskpilot_hub.webauthn import PasskeyStore

MAX_BODY = 65536
MCP_EXPOSE_HEADERS = "Mcp-Session-Id, WWW-Authenticate"
STATIC_FILES = {
    "/static/hub.js": ("hub.js", "application/javascript; charset=utf-8"),
    "/static/hub.css": ("hub.css", "text/css; charset=utf-8"),
    "/static/webauthn.js": ("webauthn.js", "application/javascript; charset=utf-8"),
}


def _json_bytes(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


class HubApplication:
    def __init__(self, config: HubConfig):
        self.config = config
        self.audit = AuditLog(config.path("audit.jsonl"))
        self.oauth = OAuthServer(config, self.audit)
        self.owner = OwnerAuth(config)
        self.passkeys = PasskeyStore(config)
        self.elevated = ElevatedStore(config)
        self.registry = TargetRegistry(config.path("targets.json"))
        self.mcp = McpDispatcher(self.registry, self.audit, self.elevated)


class HubHandler(BaseHTTPRequestHandler):
    server: "HubHttpServer"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _log_access(self, status: int, error: str | None = None) -> None:
        path = urlsplit(self.path).path
        line = f"{self.command} {path} {status}"
        if error:
            line += f" err={error}"
        print(line, file=sys.stderr, flush=True)

    def _app(self) -> HubApplication:
        return self.server.app

    def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None, error: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)
        self._log_access(status, error)

    def _send_json(self, status: int, payload: object, headers: dict[str, str] | None = None, error: str | None = None) -> None:
        merged = {"Content-Type": "application/json"}
        if headers:
            merged.update(headers)
        self._send(status, _json_bytes(payload), merged, error=error)

    def _send_html(self, status: int, page: str, headers: dict[str, str] | None = None, error: str | None = None) -> None:
        merged = dict(HTML_HEADERS)
        slide = self._slide_cookie_header()
        if slide:
            merged["Set-Cookie"] = slide
        if headers:
            merged.update(headers)
        self._send(status, page.encode("utf-8"), merged, error=error)

    def _wants_html(self) -> bool:
        accept = self.headers.get("Accept", "")
        return "text/html" in accept or self.command == "GET"

    def _require_same_origin_owner_post(self, path: str) -> None:
        """Explicit CSRF check for owner browser POST routes (beyond SameSite=Lax).

        Browsers send Origin and/or Sec-Fetch-Site on cross-site form posts. A
        request is refused when Sec-Fetch-Site is cross-site/same-site, or when a
        present Origin (or Referer) does not match this hub. Requests carrying
        none of these headers (non-browser API clients) are left to the session
        cookie check.
        """
        owner_route = (
            path == "/account"
            or path.startswith("/account/")
            or path.startswith("/approvals/")
            or path in {"/webauthn/register/options", "/webauthn/register/verify"}
            or path == "/oauth/authorize"
        )
        if not owner_route:
            return
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site in {"cross-site", "same-site"}:
            raise HubError("CSRF_REJECTED", status=403)
        origin = self.headers.get("Origin")
        if origin is None:
            referer = self.headers.get("Referer")
            if referer:
                parts = urlsplit(referer)
                origin = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else "invalid"
        if origin is None:
            return
        candidate = origin.strip().rstrip("/").lower()
        # Browsers serialize Origin as "null" on same-origin form POSTs when the
        # document's referrer policy hid the origin (for example a cached
        # no-referrer page). Sec-Fetch-Site is a forbidden header name, so a
        # cross-site page cannot set it to same-origin. Accept that pair only.
        # Origin: null without Sec-Fetch-Site: same-origin stays rejected.
        if candidate == "null" and fetch_site == "same-origin":
            return
        issuer = urlsplit(self._app().config.issuer)
        accepted = {f"{issuer.scheme}://{issuer.netloc}".lower()}
        host = (self.headers.get("Host") or "").strip().lower()
        if host:
            accepted.update({f"http://{host}", f"https://{host}"})
        if candidate not in accepted:
            raise HubError("CSRF_REJECTED", status=403)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise HubError("MALFORMED_CONTENT_LENGTH", status=400) from None
        if length < 0 or length > MAX_BODY:
            raise HubError("REQUEST_TOO_LARGE", status=413)
        return self.rfile.read(length) if length else b""

    def _cors_headers(self, *, mcp: bool = False) -> dict[str, str]:
        headers: dict[str, str] = {}
        if mcp:
            headers["Access-Control-Expose-Headers"] = MCP_EXPOSE_HEADERS
        origin = self.headers.get("Origin")
        if not origin:
            return headers
        if origin in self._app().config.allowed_cors_origins:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Vary"] = "Origin"
            if mcp:
                headers["Access-Control-Allow-Headers"] = (
                    "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id"
                )
                headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        return headers

    def _session_token(self) -> str | None:
        return self._app().owner.parse_cookie(self.headers.get("Cookie"))

    def _session_record(self) -> dict | None:
        return self._app().owner.touch_session(self._session_token())

    def _session_ok(self) -> bool:
        return self._session_record() is not None

    def _slide_cookie_header(self) -> str | None:
        token = self._session_token()
        record = self._app().owner.touch_session(token)
        if not token or not record:
            return None
        if record.get("mode") == SESSION_MODE_NO_EXPIRE or record.get("no_expire") is True:
            return self._app().owner.cookie_header(token, mode=SESSION_MODE_NO_EXPIRE)
        return None

    def _user_agent(self) -> str | None:
        return self.headers.get("User-Agent")

    def _issue_session_cookie(self, form: dict[str, str]) -> str | None:
        mode = parse_session_mode(form)
        if mode == SESSION_MODE_VISIT:
            return None
        token = self._app().owner.create_session(mode=mode, user_agent=self._user_agent())
        return self._app().owner.cookie_header(token, mode=mode)

    def _dashboard(self, *, error: str | None = None, notice: str | None = None) -> str:
        targets = []
        for target in self._app().registry.list_targets():
            health = probe_health(target)
            targets.append({
                "name": target.name,
                "enabled": target.enabled,
                "reachable": bool(health.get("reachable")),
                "latency_ms": health.get("latency_ms"),
            })
        return account_dashboard_page(
            error=error,
            notice=notice,
            clients=self._app().oauth.list_clients_public(),
            sessions=self._app().owner.list_sessions(self._session_token()),
            targets=targets,
            activity=self._app().audit.recent(30),
            passkeys=self._app().passkeys.list_public(),
        )

    def _require_owner_html(self) -> bool:
        if self._session_ok():
            return True
        self._send_html(401, account_page(signed_in=False, error="Sign in to continue.", passkeys=self._app().passkeys.has_passkeys()))
        return False

    def _unauthorized(self) -> None:
        self._app().audit.write("mcp.unauthorized", path=urlsplit(self.path).path)
        headers = {"WWW-Authenticate": self._app().oauth.www_authenticate(), **self._cors_headers(mcp=True)}
        self._send_json(401, {"error": "unauthorized"}, headers, error="unauthorized")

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

    def _html_error(self, exc: HubError, headers: dict[str, str] | None = None) -> None:
        self._send_html(exc.status, error_page("Request refused", exc.message or exc.code), headers, error=exc.code)

    def _validated_authorize_redirect(self, params: dict[str, list[str]] | dict[str, str]) -> str | None:
        query = {
            key: value if isinstance(value, list) else [value]
            for key, value in params.items()
        }
        try:
            request = self._app().oauth.authorize_form(query)
        except HubError:
            return None
        redirect_uri = request.get("redirect_uri")
        return redirect_uri if isinstance(redirect_uri, str) else None

    def _parse_json(self, raw: bytes) -> dict:
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HubError("MALFORMED_ARGUMENTS") from exc
        if not isinstance(body, dict):
            raise HubError("MALFORMED_ARGUMENTS")
        return body

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, b"", self._cors_headers(mcp=True))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path in STATIC_FILES:
                name, content_type = STATIC_FILES[path]
                data = (Path(__file__).resolve().parent / "static" / name).read_bytes()
                self._send(200, data, {"Content-Type": content_type, "Cache-Control": "no-store"})
                return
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
                self._send_json(200, self._app().oauth.protected_resource_metadata(), self._cors_headers())
                return
            if path == "/.well-known/oauth-protected-resource/mcp":
                self._send_json(200, self._app().oauth.protected_resource_metadata(mcp_resource=True), self._cors_headers())
                return
            if path == "/.well-known/oauth-authorization-server":
                self._send_json(200, self._app().oauth.authorization_server_metadata(), self._cors_headers())
                return
            if path == "/oauth/authorize":
                query = parse_qs(parsed.query)
                request = self._app().oauth.authorize_form(query)
                self._send_html(200, consent_page(
                    request,
                    remembered=self._session_ok(),
                    passkeys=self._app().passkeys.has_passkeys(),
                ), html_headers_for_oauth_redirect(request.get("redirect_uri")))
                return
            if path.startswith("/setup/"):
                token = path[len("/setup/"):]
                if not self._app().owner.setup_token_valid(token):
                    self._send_html(404, error_page("Setup link expired", "This one-time setup link is invalid or already used."))
                    return
                self._send_html(200, setup_page(token))
                return
            if path == "/account":
                if self._session_ok():
                    self._send_html(200, self._dashboard())
                else:
                    self._send_html(200, account_page(signed_in=False, passkeys=self._app().passkeys.has_passkeys()))
                return
            if path == "/approvals":
                signed_in = self._session_ok()
                self._send_html(200, approvals_page(
                    signed_in=signed_in,
                    pending=self._app().elevated.pending_list() if signed_in else [],
                    leases=self._app().elevated.active_leases() if signed_in else [],
                    passkeys=self._app().passkeys.has_passkeys(),
                ))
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
                    self._send_json(404, {"error": "SESSION_REQUIRED"}, self._cors_headers(mcp=True), error="SESSION_REQUIRED")
                    return
                self._send(200, b": deskpilot-hub\n\n", {
                    "Content-Type": "text/event-stream",
                    "Cache-Control": "no-store",
                    "Mcp-Session-Id": session_id or "",
                    **self._cors_headers(mcp=True),
                })
                return
            self._send_json(404, {"error": "not_found"}, error="not_found")
        except HubError as exc:
            if path.startswith("/oauth/authorize"):
                redirect_uri = self._validated_authorize_redirect(parse_qs(parsed.query))
                self._html_error(exc, html_headers_for_oauth_redirect(redirect_uri) if redirect_uri else None)
            elif (
                path.startswith("/setup/")
                or path.startswith("/account")
                or path.startswith("/approvals")
                or path == "/"
            ):
                self._html_error(exc)
            else:
                self._send_json(exc.status, exc.as_dict(), error=exc.code)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            raw = self._read_body()
            self._require_same_origin_owner_post(path)
            if path == "/oauth/register":
                try:
                    body = self._parse_json(raw)
                    self._send_json(201, self._app().oauth.register_client(body), self._cors_headers())
                except HubError as exc:
                    self._app().audit.write("oauth.register_rejected", error=exc.code)
                    self._send_json(exc.status, exc.as_dict(), self._cors_headers(), error=exc.code)
                return
            if path == "/oauth/authorize":
                form = self._app().oauth.parse_form(raw)
                redirect_uri = self._validated_authorize_redirect(form)
                oauth_headers = html_headers_for_oauth_redirect(redirect_uri)
                try:
                    session_ok = self._session_ok()
                    location = self._app().oauth.complete_authorization(form, session_ok=session_ok)
                    headers = dict(oauth_headers)
                    headers["Location"] = location
                    if not session_ok:
                        cookie = self._issue_session_cookie(form)
                        if cookie:
                            headers["Set-Cookie"] = cookie
                    self._send(302, b"", headers)
                except HubError as exc:
                    self._html_error(exc, oauth_headers if redirect_uri else None)
                return
            if path == "/oauth/token":
                try:
                    form = self._app().oauth.parse_form(raw)
                    self._send_json(200, self._app().oauth.token(form, authorization=self.headers.get("Authorization")), self._cors_headers())
                except HubError as exc:
                    self._app().audit.write("oauth.token_rejected", error=exc.code)
                    self._send_json(exc.status, exc.as_dict(), self._cors_headers(), error=exc.code)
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
                session = self._app().owner.create_session(user_agent=self._user_agent())
                self._app().audit.write("owner.setup_completed", grants="revoked")
                self._send_html(200, setup_success_page(), {"Set-Cookie": self._app().owner.cookie_header(session)})
                return
            if path == "/account":
                form = self._app().oauth.parse_form(raw)
                self._app().owner.reload_owner()
                if not verify_passphrase(form.get("passphrase", ""), self._app().config.owner):
                    self._send_html(401, account_page(signed_in=False, error="Owner passphrase was not accepted.", passkeys=self._app().passkeys.has_passkeys()))
                    return
                headers = {}
                cookie = self._issue_session_cookie(form)
                if cookie:
                    headers["Set-Cookie"] = cookie
                    self._app().audit.write("owner.session_created", mode=parse_session_mode(form))
                next_path = form.get("next") or ""
                if next_path in {"/approvals", "/account", "/"}:
                    headers["Location"] = next_path
                    self._send(302, b"", headers)
                    return
                self._send_html(200, self._dashboard(notice="Signed in."), headers)
                return
            if path == "/account/passphrase":
                if not self._require_owner_html():
                    return
                form = self._app().oauth.parse_form(raw)
                self._app().owner.reload_owner()
                if not verify_passphrase(form.get("current", ""), self._app().config.owner):
                    self._send_html(401, self._dashboard(error="Current passphrase was not accepted."))
                    return
                try:
                    self._app().owner.set_passphrase(form.get("passphrase", ""), form.get("confirm"))
                    self._app().oauth.revoke_all_grants()
                except HubError as exc:
                    self._send_html(exc.status, self._dashboard(error=exc.message or exc.code))
                    return
                session = self._app().owner.create_session(user_agent=self._user_agent())
                self._app().audit.write("owner.passphrase_changed", grants="revoked")
                self._send_html(
                    200,
                    self._dashboard(
                        notice="Passphrase updated. Previous browser sessions and refresh grants were revoked."
                    ),
                    {"Set-Cookie": self._app().owner.cookie_header(session)},
                )
                return
            if path == "/account/signout-all":
                if not self._session_ok():
                    self._send_html(401, account_page(signed_in=False, error="Sign in to manage sessions.", passkeys=self._app().passkeys.has_passkeys()))
                    return
                self._app().owner.signout_all()
                self._app().audit.write("owner.signout_all")
                self._send_html(200, account_page(signed_in=False, notice="All browser sessions were signed out.", passkeys=self._app().passkeys.has_passkeys()), {
                    "Set-Cookie": self._app().owner.cookie_header("", clear=True),
                })
                return
            if path.startswith("/account/sessions/") and path.endswith("/revoke"):
                if not self._require_owner_html():
                    return
                session_id = path[len("/account/sessions/"):-len("/revoke")]
                current_id = self._app().owner.session_id_for_token(self._session_token())
                revoked = self._app().owner.revoke_session_id(session_id)
                if not revoked:
                    raise HubError("SESSION_NOT_FOUND", status=404)
                self._app().audit.write("owner.session_revoked", session_id=session_id)
                headers = {}
                if current_id == session_id:
                    headers["Set-Cookie"] = self._app().owner.cookie_header("", clear=True)
                    self._send_html(200, account_page(signed_in=False, notice="Session revoked.", passkeys=self._app().passkeys.has_passkeys()), headers)
                    return
                self._send_html(200, self._dashboard(notice="Session revoked."))
                return
            if path.startswith("/account/clients/") and path.endswith("/revoke"):
                if not self._require_owner_html():
                    return
                client_id = path[len("/account/clients/"):-len("/revoke")]
                self._app().oauth.revoke_client(client_id)
                self._send_html(200, self._dashboard(notice="Client revoked."))
                return
            if path.startswith("/account/passkeys/") and path.endswith("/delete"):
                if not self._require_owner_html():
                    return
                cred_id = path[len("/account/passkeys/"):-len("/delete")]
                self._app().passkeys.delete(cred_id)
                self._app().audit.write("owner.passkey_deleted")
                self._send_html(200, self._dashboard(notice="Passkey deleted."))
                return
            if path == "/webauthn/register/options":
                if not self._session_ok():
                    raise HubError("OWNER_AUTH_REQUIRED", status=401)
                self._send_json(200, self._app().passkeys.register_options())
                return
            if path == "/webauthn/register/verify":
                if not self._session_ok():
                    raise HubError("OWNER_AUTH_REQUIRED", status=401)
                body = self._parse_json(raw)
                record = self._app().passkeys.register_verify(body, label=body.get("label") if isinstance(body.get("label"), str) else None)
                self._app().audit.write("owner.passkey_registered", label=record.get("label"))
                self._send_json(200, record)
                return
            if path == "/webauthn/login/options":
                self._send_json(200, self._app().passkeys.login_options())
                return
            if path == "/webauthn/login/verify":
                body = self._parse_json(raw)
                self._app().passkeys.login_verify(body)
                mode = parse_session_mode({"session_mode": str(body.get("session_mode") or "30d")})
                headers = {}
                if mode != SESSION_MODE_VISIT:
                    token = self._app().owner.create_session(mode=mode, user_agent=self._user_agent())
                    headers["Set-Cookie"] = self._app().owner.cookie_header(token, mode=mode)
                self._app().audit.write("owner.passkey_login", mode=mode)
                self._send_json(200, {"status": "ok", "mode": mode}, headers)
                return
            if path.startswith("/approvals/leases/") and path.endswith("/revoke"):
                if not self._require_owner_html():
                    return
                lease_id = path[len("/approvals/leases/"):-len("/revoke")]
                revoked = self._app().elevated.revoke_lease(lease_id)
                self._app().audit.write(
                    "elevated.revoked",
                    lease_id=revoked.get("lease_id"),
                    target=revoked.get("target"),
                    scope=revoked.get("scope"),
                    status="revoked",
                )
                self._send_html(200, approvals_page(
                    signed_in=True,
                    pending=self._app().elevated.pending_list(),
                    leases=self._app().elevated.active_leases(),
                    notice="Elevated lease revoked.",
                ))
                return
            if path == "/approvals/revoke-all":
                if not self._require_owner_html():
                    return
                count = self._app().elevated.revoke_all()
                self._app().audit.write("elevated.revoke_all", revoked=count, status="ok")
                self._send_html(200, approvals_page(
                    signed_in=True,
                    pending=self._app().elevated.pending_list(),
                    leases=self._app().elevated.active_leases(),
                    notice="All elevated leases were revoked.",
                ))
                return
            if path.startswith("/approvals/") and path.endswith("/approve"):
                if not self._require_owner_html():
                    return
                approval_id = path[len("/approvals/"):-len("/approve")]
                form = self._app().oauth.parse_form(raw)
                ttl = int(form.get("ttl_minutes") or "15")
                lease = self._app().elevated.approve(approval_id, ttl)
                self._app().audit.write(
                    "elevated.approved",
                    approval_id=approval_id,
                    target=lease.get("target"),
                    scope=lease.get("scope"),
                    ttl_minutes=lease.get("ttl_minutes"),
                    status="approved",
                )
                self._send_html(200, approvals_page(
                    signed_in=True,
                    pending=self._app().elevated.pending_list(),
                    leases=self._app().elevated.active_leases(),
                    notice="Elevated lease approved.",
                ))
                return
            if path.startswith("/approvals/") and path.endswith("/deny"):
                if not self._require_owner_html():
                    return
                approval_id = path[len("/approvals/"):-len("/deny")]
                self._app().elevated.deny(approval_id)
                self._app().audit.write("elevated.denied", approval_id=approval_id, status="denied")
                self._send_html(200, approvals_page(
                    signed_in=True,
                    pending=self._app().elevated.pending_list(),
                    leases=self._app().elevated.active_leases(),
                    notice="Request denied.",
                ))
                return
            if path == "/mcp":
                if self._require_mcp_auth() is None:
                    return
                if len(raw) > MAX_FRAME:
                    raise HubError("REQUEST_TOO_LARGE", status=413)
                try:
                    message = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "PARSE_ERROR"}}, self._cors_headers(mcp=True))
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                result, new_session, status = self._app().mcp.handle_rpc(message, session_id)
                headers = {"Content-Type": "application/json", **self._cors_headers(mcp=True)}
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
            self._send_json(404, {"error": "not_found"}, error="not_found")
        except HubError as exc:
            if path.startswith("/webauthn/"):
                self._send_json(exc.status, exc.as_dict(), error=exc.code)
            elif path.startswith("/oauth/authorize"):
                self._html_error(exc)
            elif (
                path.startswith("/setup/")
                or path.startswith("/account")
                or path.startswith("/approvals")
            ):
                self._html_error(exc)
            else:
                self._send_json(exc.status, exc.as_dict(), error=exc.code)

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/mcp":
            self._send_json(404, {"error": "not_found"}, error="not_found")
            return
        if self._require_mcp_auth() is None:
            return
        session_id = self.headers.get("Mcp-Session-Id")
        if not self._app().mcp.sessions.delete(session_id):
            self._send_json(404, {"error": "SESSION_NOT_FOUND"}, self._cors_headers(mcp=True), error="SESSION_NOT_FOUND")
            return
        self._app().audit.write("mcp.session_deleted")
        self._send(204, b"", self._cors_headers(mcp=True))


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
