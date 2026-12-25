"""Cloud-pilot HTTP surface for identity callbacks, tenant isolation, and crawl."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import RLock
from typing import Mapping
from urllib.parse import parse_qs, urlsplit

from deskpilot import SERVICE_NAME, __version__
from deskpilot.commercial.entitlements import EntitlementEngine, load_entitlement_store
from deskpilot.commercial.plans import load_plan_catalog
from deskpilot.commercial.stripe_portal import build_customer_portal_session_request
from deskpilot.commercial.stripe_webhooks import StripeWebhookProcessor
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
        entitlements: EntitlementEngine | None = None,
        webhook_processor: StripeWebhookProcessor | None = None,
    ):
        self.identity = identity
        self.tenants = tenants
        self.sessions = sessions or SessionStore()
        self.crawl_transport = crawl_transport
        self.crawl_resolver = crawl_resolver
        self.entitlements = entitlements
        self.webhook_processor = webhook_processor
        self._crawl_lock = RLock()
        self._active_crawls: dict[str, int] = {}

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
            session = self.sessions.require(_bearer_token(headers))
            return self._json(200, self._billing_status(session.tenant_id))
        if method == "GET" and path == "/v1/entitlements":
            session = self.sessions.require(_bearer_token(headers))
            return self._json(200, self._entitlement_payload(session.tenant_id))
        if method == "POST" and path == "/v1/billing/portal":
            session = self.sessions.require(_bearer_token(headers))
            return self._billing_portal(session.tenant_id, body)
        if method == "POST" and path == "/v1/billing/stripe/webhook":
            return self._stripe_webhook(headers, body)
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
        self._enforce_login(tenant.id, provider_id)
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
            self._enforce_access(session.tenant_id, tenant_id)
            self._enforce_target_quota(session.tenant_id, tenant_id)
            return self._json(200, {
                "targets": self.tenants.list_targets(session.tenant_id, tenant_id),
                "tenant_id": tenant_id,
            })
        if len(parts) >= 3 and parts[1] == "targets":
            target_name = parts[2]
            if method == "GET" and len(parts) == 3:
                self._enforce_access(session.tenant_id, tenant_id)
                return self._json(200, self.tenants.get_target(session.tenant_id, tenant_id, target_name))
            if method == "POST" and parts[3:] == ["control"]:
                payload = self._read_json(body)
                action = payload.get("action")
                if not isinstance(action, str):
                    raise DeskPilotError("TARGET_ACTION_INVALID", status=400)
                self._enforce_target_control(session.tenant_id, tenant_id, target_name, action)
                return self._json(200, self.tenants.control_target(
                    session.tenant_id,
                    tenant_id,
                    target_name,
                    action,
                ))
        if method == "POST" and parts[1:] == ["crawl"]:
            self.tenants.assert_session_tenant(session.tenant_id, tenant_id)
            self._enforce_access(session.tenant_id, tenant_id)
            payload = self._read_json(body)
            self._begin_crawl(tenant_id)
            try:
                result = run_crawl_tool(
                    payload,
                    transport=self.crawl_transport,
                    resolver=self.crawl_resolver,
                )
            finally:
                self._end_crawl(tenant_id)
            result["tenant_id"] = tenant_id
            return self._json(200, result)
        raise DeskPilotError("NOT_FOUND", status=404)

    def _commercial_enforced(self) -> bool:
        return self.entitlements is not None and self.entitlements.mode == "commercial"

    def _enforce_access(self, session_tenant_id: str, requested_tenant_id: str) -> None:
        self.tenants.assert_session_tenant(session_tenant_id, requested_tenant_id)
        if self._commercial_enforced():
            self.entitlements.require_access(requested_tenant_id)

    def _enabled_target_count(self, tenant_id: str) -> int:
        tenant = self.tenants.require_tenant(tenant_id)
        return sum(1 for target in tenant.targets.values() if target.enabled)

    def _enforce_target_quota(self, session_tenant_id: str, tenant_id: str) -> None:
        if not self._commercial_enforced():
            return
        self.entitlements.assert_quota(
            tenant_id,
            "connected_targets",
            self._enabled_target_count(tenant_id),
        )
        del session_tenant_id

    def _enforce_target_control(
        self,
        session_tenant_id: str,
        tenant_id: str,
        target_name: str,
        action: str,
    ) -> None:
        self._enforce_access(session_tenant_id, tenant_id)
        if not self._commercial_enforced() or action != "enable":
            return
        current = self.tenants.get_target(session_tenant_id, tenant_id, target_name)
        enabled = self._enabled_target_count(tenant_id)
        projected = enabled if current["enabled"] else enabled + 1
        self.entitlements.assert_quota(tenant_id, "connected_targets", projected)

    def _enforce_login(self, tenant_id: str, provider_id: str) -> None:
        if not self._commercial_enforced():
            return
        self.entitlements.require_access(tenant_id)
        projected_sessions = self.sessions.count_for_tenant(tenant_id) + 1
        self.entitlements.assert_quota(tenant_id, "concurrent_sessions", projected_sessions)
        provider = self.identity.config.providers.get(provider_id)
        if provider is not None and provider.kind == "generic_oidc":
            self.entitlements.assert_feature(tenant_id, "oidc_sso")

    def _begin_crawl(self, tenant_id: str) -> None:
        if not self._commercial_enforced():
            return
        with self._crawl_lock:
            current = self._active_crawls.get(tenant_id, 0) + 1
            self.entitlements.assert_quota(tenant_id, "concurrent_sessions", current)
            self._active_crawls[tenant_id] = current

    def _end_crawl(self, tenant_id: str) -> None:
        if not self._commercial_enforced():
            return
        with self._crawl_lock:
            current = self._active_crawls.get(tenant_id, 0) - 1
            if current <= 0:
                self._active_crawls.pop(tenant_id, None)
            else:
                self._active_crawls[tenant_id] = current

    def _entitlement_payload(self, tenant_id: str) -> dict:
        if self.entitlements is None:
            return {
                "allowed": True,
                "mode": "self-hosted",
                "reason": "self_hosted_bypass",
                "workspace_id": tenant_id,
            }
        connected = self._enabled_target_count(tenant_id)
        sessions = self.sessions.count_for_tenant(tenant_id)
        return self.entitlements.inspect(
            tenant_id,
            connected_targets=connected,
            concurrent_sessions=sessions,
        )

    def _billing_status(self, tenant_id: str) -> dict:
        payload = dict(BILLING_STATUS)
        if self.entitlements is None or self.entitlements.mode == "self-hosted":
            payload["deployment_mode"] = "self-hosted"
            payload["entitlements"] = "bypassed"
            return payload
        payload["billing_vendor"] = "stripe" if self.webhook_processor is not None else None
        payload["deployment_mode"] = "commercial"
        payload["entitlements"] = "enforced"
        payload["workspace"] = self.entitlements.evaluate(tenant_id).as_dict()
        return payload

    def _billing_portal(self, tenant_id: str, body: bytes) -> PilotResponse:
        self._enforce_access(tenant_id, tenant_id)
        payload = self._read_json(body)
        return_url = payload.get("return_url")
        customer_id = payload.get("customer_id")
        if not isinstance(customer_id, str) or not customer_id:
            record = self.entitlements.store.get(tenant_id) if self.entitlements is not None else None
            customer_id = record.stripe_customer_id if record is not None else None
        request = build_customer_portal_session_request(
            customer_id=customer_id or "",
            return_url=return_url if isinstance(return_url, str) else "",
            configuration_id=payload.get("configuration_id") if isinstance(payload.get("configuration_id"), str) else None,
        )
        return self._json(200, {
            "live_request": False,
            "portal_session_request": request.as_dict(),
            "workspace_id": tenant_id,
        })

    def _stripe_webhook(self, headers: dict[str, str], body: bytes) -> PilotResponse:
        if self.webhook_processor is None:
            raise DeskPilotError("BILLING_WEBHOOK_UNCONFIGURED", status=503)
        if len(body) > MAX_BODY:
            raise DeskPilotError("BODY_TOO_LARGE", status=413)
        result = self.webhook_processor.ingest(body, headers)
        return self._json(200, result)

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


def _deployment_mode(environ: Mapping[str, str]) -> str:
    raw = (environ.get("DESKPILOT_DEPLOYMENT_MODE") or "self-hosted").strip().lower()
    if raw in {"self-hosted", "self_hosted", "local"}:
        return "self-hosted"
    if raw in {"commercial", "hosted"}:
        return "commercial"
    raise DeskPilotError("DEPLOYMENT_MODE_INVALID", status=500)


def build_application_from_env(env: Mapping[str, str] | None = None) -> PilotApplication:
    environ = env if env is not None else os.environ
    identity_path = environ.get("DESKPILOT_IDENTITY_CONFIG") or "config/identity.example.json"
    tenants_path = environ.get("DESKPILOT_TENANTS_CONFIG") or "config/tenants.example.json"
    plans_path = environ.get("DESKPILOT_PLANS_CONFIG") or "config/plans.example.json"
    entitlements_path = environ.get("DESKPILOT_ENTITLEMENTS_CONFIG") or "config/entitlements.example.json"
    identity = IdentityAdapter(load_identity_config(identity_path, env=environ))
    tenants = load_tenant_registry(tenants_path)
    catalog = load_plan_catalog(plans_path)
    store = load_entitlement_store(entitlements_path)
    mode = _deployment_mode(environ)
    grace_raw = environ.get("DESKPILOT_ENTITLEMENT_GRACE_SECONDS")
    grace = int(grace_raw) if grace_raw and grace_raw.isdigit() else None
    engine = EntitlementEngine(catalog=catalog, store=store, mode=mode, grace_period_seconds=grace)
    secret = (environ.get("DESKPILOT_STRIPE_WEBHOOK_SECRET") or environ.get("DESKPILOT_BILLING_WEBHOOK_SECRET") or "").strip()
    processor = StripeWebhookProcessor(engine=engine, webhook_secret=secret) if secret else None
    return PilotApplication(
        identity=identity,
        tenants=tenants,
        entitlements=engine,
        webhook_processor=processor,
    )


def serve_pilot(host: str, port: int, app: PilotApplication | None = None) -> None:
    application = app or build_application_from_env()
    server = PilotHttpServer(host, port, application)
    try:
        server.serve_forever()
    finally:
        server.server_close()
