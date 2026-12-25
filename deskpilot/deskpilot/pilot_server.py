"""Cloud-pilot HTTP surface for identity callbacks, tenant isolation, and crawl."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Mapping
from urllib.parse import parse_qs, urlsplit

from deskpilot import SERVICE_NAME, __version__
from deskpilot.crawler.ssrf import Resolver
from deskpilot.crawler.tool import run_crawl_tool
from deskpilot.errors import DeskPilotError
from deskpilot.http_transport import HttpTransport
from deskpilot.identity_providers.adapter import IdentityAdapter
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.sessions import SessionStore
from deskpilot.tenants import TenantRegistry, load_tenant_registry

MAX_BODY = 65536
SESSION_COOKIE = "deskpilot_session"
BILLING_STATUS = {
    "billing_vendor": None,
    "invoices": "not_configured",
    "subscription_hooks": "ready",
    "notes": "Attach a billing vendor later via DESKPILOT_BILLING_WEBHOOK_SECRET and DESKPILOT_BILLING_PRICE_ID.",
}


def _json_bytes(payload: object) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _query_map(raw: str) -> dict[str, str]:
    parsed = parse_qs(raw, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _bearer_token(headers: Mapping[str, str]) -> str | None:
    authorization = headers.get("authorization") or headers.get("Authorization") or ""
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        return token or None
    cookie = headers.get("cookie") or headers.get("Cookie") or ""
    for part in cookie.split(";"):
        name, _, value = part.strip().partition("=")
        if name == SESSION_COOKIE and value:
            return value
    return None


@dataclass(frozen=True)
class PilotResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class PilotApplication:
    def __init__(
        self,
        *,
        identity: IdentityAdapter,
        tenants: TenantRegistry,
        sessions: SessionStore | None = None,
        crawl_transport: HttpTransport | None = None,
        crawl_resolver: Resolver | None = None,
    ):
        self.identity = identity
        self.tenants = tenants
        self.sessions = sessions or SessionStore()
        self.crawl_transport = crawl_transport
        self.crawl_resolver = crawl_resolver

    def dispatch(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
    ) -> PilotResponse:
        method = method.upper()
        query = dict(query or {})
        headers = {str(key).lower(): str(value) for key, value in dict(headers or {}).items()}
        body = body or b""
        try:
            return self._dispatch(method, path, query=query, headers=headers, body=body)
        except DeskPilotError as exc:
            return self._json(exc.status, exc.as_dict())

    def _dispatch(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str],
        headers: dict[str, str],
        body: bytes,
    ) -> PilotResponse:
        if method == "GET" and path == "/healthz":
            return self._json(200, {
                "service": SERVICE_NAME,
                "status": "ok",
                "surface": "commercial-pilot",
                "version": __version__,
            })
        if method == "GET" and path == "/auth/start":
            return self._auth_start(query)
        if method == "GET" and path.startswith("/auth/callback/"):
            provider_id = path[len("/auth/callback/"):]
            return self._auth_callback(provider_id, query)
        if method == "GET" and path == "/v1/session":
            session = self.sessions.require(_bearer_token(headers))
            return self._json(200, {
                "email": session.identity.email,
                "provider_id": session.identity.provider_id,
                "subject": session.identity.subject,
                "tenant_id": session.tenant_id,
            })
        if method == "GET" and path == "/v1/billing/status":
            self.sessions.require(_bearer_token(headers))
            return self._json(200, BILLING_STATUS)
        tenant_prefix = "/v1/tenants/"
        if path.startswith(tenant_prefix):
            return self._tenant_route(method, path[len(tenant_prefix):], headers=headers, body=body)
        raise DeskPilotError("NOT_FOUND", status=404)

    def _auth_start(self, query: dict[str, str]) -> PilotResponse:
        redirect_uri = query.get("redirect_uri") or ""
        provider_id = query.get("provider") or None
        started = self.identity.start_login(redirect_uri=redirect_uri, provider_id=provider_id)
        return self._json(200, started)

    def _auth_callback(self, provider_id: str, query: dict[str, str]) -> PilotResponse:
        if not provider_id or "/" in provider_id:
            raise DeskPilotError("IDENTITY_PROVIDER_UNKNOWN", status=404)
        identity = self.identity.complete_login(query, provider_id=provider_id)
        tenant = self.tenants.tenant_for_email(identity.email)
        session = self.sessions.create(tenant_id=tenant.id, identity=identity)
        payload = {
            "email": identity.email,
            "provider_id": identity.provider_id,
            "session_token": session.token,
            "subject": identity.subject,
            "tenant_id": tenant.id,
        }
        response = self._json(200, payload)
        headers = dict(response.headers)
        headers["Set-Cookie"] = f"{SESSION_COOKIE}={session.token}; HttpOnly; Path=/; SameSite=Lax"
        return PilotResponse(status=response.status, headers=headers, body=response.body)

    def _tenant_route(
        self,
        method: str,
        remainder: str,
        *,
        headers: dict[str, str],
        body: bytes,
    ) -> PilotResponse:
        session = self.sessions.require(_bearer_token(headers))
        parts = [item for item in remainder.split("/") if item]
        if not parts:
            raise DeskPilotError("NOT_FOUND", status=404)
        tenant_id = parts[0]
        if method == "GET" and parts[1:] == ["targets"]:
            return self._json(200, {
                "targets": self.tenants.list_targets(session.tenant_id, tenant_id),
                "tenant_id": tenant_id,
            })
        if len(parts) >= 3 and parts[1] == "targets":
            target_name = parts[2]
            if method == "GET" and len(parts) == 3:
                return self._json(200, self.tenants.get_target(session.tenant_id, tenant_id, target_name))
            if method == "POST" and parts[3:] == ["control"]:
                payload = self._read_json(body)
                action = payload.get("action")
                if not isinstance(action, str):
                    raise DeskPilotError("TARGET_ACTION_INVALID", status=400)
                return self._json(200, self.tenants.control_target(
                    session.tenant_id,
                    tenant_id,
                    target_name,
                    action,
                ))
        if method == "POST" and parts[1:] == ["crawl"]:
            self.tenants.assert_session_tenant(session.tenant_id, tenant_id)
            payload = self._read_json(body)
            result = run_crawl_tool(
                payload,
                transport=self.crawl_transport,
                resolver=self.crawl_resolver,
            )
            result["tenant_id"] = tenant_id
            return self._json(200, result)
        raise DeskPilotError("NOT_FOUND", status=404)

    def _read_json(self, body: bytes) -> dict:
        if len(body) > MAX_BODY:
            raise DeskPilotError("BODY_TOO_LARGE", status=413)
        if not body:
            raise DeskPilotError("BODY_REQUIRED", status=400)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DeskPilotError("BODY_INVALID", status=400) from exc
        if not isinstance(payload, dict):
            raise DeskPilotError("BODY_INVALID", status=400)
        return payload

    def _json(self, status: int, payload: object) -> PilotResponse:
        return PilotResponse(
            status=status,
            headers={"Content-Type": "application/json; charset=utf-8"},
            body=_json_bytes(payload),
        )


class PilotHandler(BaseHTTPRequestHandler):
    server: "PilotHttpServer"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _handle(self, method: str) -> None:
        parsed = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            response = PilotResponse(
                status=413,
                headers={"Content-Type": "application/json; charset=utf-8"},
                body=_json_bytes({"error": "BODY_TOO_LARGE", "message": "BODY_TOO_LARGE"}),
            )
        else:
            body = self.rfile.read(length) if length else b""
            response = self.server.app.dispatch(
                method,
                parsed.path,
                query=_query_map(parsed.query),
                headers={key: value for key, value in self.headers.items()},
                body=body,
            )
        self.send_response(response.status)
        for key, value in response.headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response.body)


class PilotHttpServer(ThreadingHTTPServer):
    def __init__(self, host: str, port: int, app: PilotApplication):
        super().__init__((host, port), PilotHandler)
        self.app = app


def build_application_from_env(env: Mapping[str, str] | None = None) -> PilotApplication:
    environ = env if env is not None else os.environ
    identity_path = environ.get("DESKPILOT_IDENTITY_CONFIG") or "config/identity.example.json"
    tenants_path = environ.get("DESKPILOT_TENANTS_CONFIG") or "config/tenants.example.json"
    identity = IdentityAdapter(load_identity_config(identity_path, env=environ))
    tenants = load_tenant_registry(tenants_path)
    return PilotApplication(identity=identity, tenants=tenants)


def serve_pilot(host: str, port: int, app: PilotApplication | None = None) -> None:
    application = app or build_application_from_env()
    server = PilotHttpServer(host, port, application)
    try:
        server.serve_forever()
    finally:
        server.server_close()
