"""Deterministic multi-tenant OAuth/OIDC and crawler smoke harness. No live network."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.adapter import IdentityAdapter
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.pilot_server import PilotApplication
from deskpilot.sessions import SessionStore
from deskpilot.tenants import load_tenant_registry
from conftest import (
    IDENTITY_ENV,
    MapTransport,
    frozen_clock,
    html_response,
    make_rsa_jwk,
    public_resolver,
    sign_id_token,
)


GOOGLE_REDIRECT = "https://deskpilot.example.test/auth/callback/google"
GITHUB_REDIRECT = "https://deskpilot.example.test/auth/callback/github"
SSO_REDIRECT = "https://deskpilot.example.test/auth/callback/sso"
NOW = 1_700_000_000

TENANTS = {
    "tenants": [
        {
            "id": "tenant-a",
            "allowed_emails": ["owner@example.test"],
            "targets": [{"name": "office-a", "enabled": True}],
        },
        {
            "id": "tenant-b",
            "allowed_emails": ["dev@example.test"],
            "targets": [{"name": "office-b", "enabled": True}],
        },
        {
            "id": "tenant-sso",
            "allowed_emails": ["user@example.test"],
            "targets": [{"name": "office-sso", "enabled": True}],
        },
    ]
}


def _identity_config() -> dict:
    return {
        "default_provider": "google",
        "identity_providers": [
            {
                "id": "google",
                "kind": "google_oidc",
                "client_id_env": "DESKPILOT_GOOGLE_CLIENT_ID",
                "client_secret_env": "DESKPILOT_GOOGLE_CLIENT_SECRET",
                "redirect_uris": [GOOGLE_REDIRECT],
                "allowed_emails": ["owner@example.test"],
            },
            {
                "id": "github",
                "kind": "github_oauth",
                "client_id_env": "DESKPILOT_GITHUB_CLIENT_ID",
                "client_secret_env": "DESKPILOT_GITHUB_CLIENT_SECRET",
                "redirect_uris": [GITHUB_REDIRECT],
                "allowed_emails": ["dev@example.test"],
            },
            {
                "id": "sso",
                "kind": "generic_oidc",
                "client_id_env": "DESKPILOT_OIDC_CLIENT_ID",
                "client_secret_env": "DESKPILOT_OIDC_CLIENT_SECRET",
                "issuer": "https://idp.example.test",
                "redirect_uris": [SSO_REDIRECT],
                "allowed_emails": ["user@example.test"],
            },
        ],
    }


def _app(transport: MapTransport, crawl_transport: MapTransport | None = None) -> PilotApplication:
    identity = IdentityAdapter(
        load_identity_config(_identity_config(), env=IDENTITY_ENV),
        transport=transport,
        clock=frozen_clock(NOW),
    )
    return PilotApplication(
        identity=identity,
        tenants=load_tenant_registry(TENANTS),
        sessions=SessionStore(clock=frozen_clock(NOW)),
        crawl_transport=crawl_transport,
        crawl_resolver=public_resolver,
    )


def _json(response) -> dict:
    return json.loads(response.body.decode("utf-8"))


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": "Bearer " + token}


def _identity_transport(app: PilotApplication) -> MapTransport:
    transport = app.identity.transport
    assert isinstance(transport, MapTransport)
    return transport


def _google_login(app: PilotApplication) -> dict:
    started = _json(app.dispatch("GET", "/auth/start", query={
        "provider": "google",
        "redirect_uri": GOOGLE_REDIRECT,
    }))
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    private_key, jwk = make_rsa_jwk()
    id_token = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "email": "owner@example.test",
            "email_verified": True,
            "name": "Owner",
            "nonce": nonce,
            "iat": NOW,
            "exp": NOW + 300,
        },
    )
    _identity_transport(app).routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {
            "status": 200,
            "body": {"id_token": id_token, "token_type": "Bearer"},
        },
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
    })
    callback = app.dispatch("GET", "/auth/callback/google", query={
        "code": "auth-code",
        "state": started["state"],
    })
    assert callback.status == 200
    return _json(callback)


def _github_login(app: PilotApplication) -> dict:
    started = _json(app.dispatch("GET", "/auth/start", query={
        "provider": "github",
        "redirect_uri": GITHUB_REDIRECT,
    }))
    _identity_transport(app).routes.update({
        ("POST", "https://github.com/login/oauth/access_token"): {
            "status": 200,
            "body": {"access_token": "gho_test", "token_type": "bearer"},
        },
        ("GET", "https://api.github.com/user"): {
            "status": 200,
            "body": {"id": 42, "login": "dev", "name": "Dev", "email": None},
        },
        ("GET", "https://api.github.com/user/emails"): {
            "status": 200,
            "body": [{"email": "dev@example.test", "primary": True, "verified": True}],
        },
    })
    callback = app.dispatch("GET", "/auth/callback/github", query={
        "code": "gh-code",
        "state": started["state"],
    })
    assert callback.status == 200
    return _json(callback)


def _sso_login(app: PilotApplication) -> dict:
    discovery = {
        "issuer": "https://idp.example.test",
        "authorization_endpoint": "https://idp.example.test/authorize",
        "token_endpoint": "https://idp.example.test/token",
        "jwks_uri": "https://idp.example.test/jwks",
        "userinfo_endpoint": "https://idp.example.test/userinfo",
    }
    transport = _identity_transport(app)
    transport.routes[("GET", "https://idp.example.test/.well-known/openid-configuration")] = {
        "status": 200,
        "body": discovery,
    }
    started = _json(app.dispatch("GET", "/auth/start", query={
        "provider": "sso",
        "redirect_uri": SSO_REDIRECT,
    }))
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    private_key, jwk = make_rsa_jwk()
    id_token = sign_id_token(
        private_key,
        {
            "iss": "https://idp.example.test",
            "aud": "oidc-client-id",
            "sub": "sso-subject",
            "email": "user@example.test",
            "email_verified": True,
            "nonce": nonce,
            "iat": NOW,
            "exp": NOW + 300,
        },
    )
    transport.routes[("POST", "https://idp.example.test/token")] = {
        "status": 200,
        "body": {"id_token": id_token},
    }
    transport.routes[("GET", "https://idp.example.test/jwks")] = {
        "status": 200,
        "body": {"keys": [jwk]},
    }
    callback = app.dispatch("GET", "/auth/callback/sso", query={
        "code": "sso-code",
        "state": started["state"],
    })
    assert callback.status == 200
    return _json(callback)


def test_healthz_is_unauthenticated_and_deterministic():
    app = _app(MapTransport({}))
    response = app.dispatch("GET", "/healthz")
    assert response.status == 200
    payload = _json(response)
    assert payload["status"] == "ok"
    assert payload["surface"] == "commercial-pilot"


def test_google_github_and_generic_oidc_smoke_map_to_tenants():
    google_app = _app(MapTransport({}))
    google = _google_login(google_app)
    assert google["tenant_id"] == "tenant-a"
    assert google["email"] == "owner@example.test"

    github_app = _app(MapTransport({}))
    github = _github_login(github_app)
    assert github["tenant_id"] == "tenant-b"
    assert github["email"] == "dev@example.test"

    sso_app = _app(MapTransport({}))
    sso = _sso_login(sso_app)
    assert sso["tenant_id"] == "tenant-sso"
    assert sso["email"] == "user@example.test"


def test_tenant_a_cannot_read_or_control_tenant_b_targets():
    app = _app(MapTransport({}))
    tenant_a = _google_login(app)
    tenant_b = _github_login(app)

    own = app.dispatch(
        "GET",
        "/v1/tenants/tenant-a/targets",
        headers=_auth_headers(tenant_a["session_token"]),
    )
    assert own.status == 200
    assert _json(own)["targets"] == [{"enabled": True, "name": "office-a"}]

    crossed = app.dispatch(
        "GET",
        "/v1/tenants/tenant-b/targets",
        headers=_auth_headers(tenant_a["session_token"]),
    )
    assert crossed.status == 403
    assert _json(crossed)["error"] == "TENANT_ISOLATION"

    read_other = app.dispatch(
        "GET",
        "/v1/tenants/tenant-b/targets/office-b",
        headers=_auth_headers(tenant_a["session_token"]),
    )
    assert read_other.status == 403
    assert _json(read_other)["error"] == "TENANT_ISOLATION"

    control_other = app.dispatch(
        "POST",
        "/v1/tenants/tenant-b/targets/office-b/control",
        headers=_auth_headers(tenant_a["session_token"]),
        body=json.dumps({"action": "disable"}).encode("utf-8"),
    )
    assert control_other.status == 403
    assert _json(control_other)["error"] == "TENANT_ISOLATION"

    still_enabled = app.dispatch(
        "GET",
        "/v1/tenants/tenant-b/targets/office-b",
        headers=_auth_headers(tenant_b["session_token"]),
    )
    assert still_enabled.status == 200
    assert _json(still_enabled)["enabled"] is True

    unauthenticated = app.dispatch("GET", "/v1/tenants/tenant-a/targets")
    assert unauthenticated.status == 401
    assert _json(unauthenticated)["error"] == "SESSION_REQUIRED"


def test_sso_session_cannot_control_google_tenant_target():
    app = _app(MapTransport({}))
    sso = _sso_login(app)
    denied = app.dispatch(
        "POST",
        "/v1/tenants/tenant-a/targets/office-a/control",
        headers=_auth_headers(sso["session_token"]),
        body=json.dumps({"action": "disable"}).encode("utf-8"),
    )
    assert denied.status == 403
    assert _json(denied)["error"] == "TENANT_ISOLATION"


def test_crawler_guardrail_smoke_blocks_loopback_and_allows_public_page():
    crawl_transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 404, "body": ""},
        ("GET", "https://example.test/"): html_response(
            "<html><head><title>Public</title></head><body><p>Hello</p></body></html>"
        ),
    })
    app = _app(MapTransport({}), crawl_transport=crawl_transport)
    session = _google_login(app)

    blocked = app.dispatch(
        "POST",
        "/v1/tenants/tenant-a/crawl",
        headers=_auth_headers(session["session_token"]),
        body=json.dumps({"url": "http://127.0.0.1/", "max_pages": 1, "max_depth": 0}).encode("utf-8"),
    )
    assert blocked.status == 400
    assert _json(blocked)["error"] == "SSRF_BLOCKED"

    allowed = app.dispatch(
        "POST",
        "/v1/tenants/tenant-a/crawl",
        headers=_auth_headers(session["session_token"]),
        body=json.dumps({
            "url": "https://example.test/",
            "max_pages": 1,
            "max_depth": 0,
            "domain_allowlist": ["example.test"],
        }).encode("utf-8"),
    )
    assert allowed.status == 200
    payload = _json(allowed)
    assert payload["ok"] is True
    assert payload["tenant_id"] == "tenant-a"
    assert payload["result"]["pages"][0]["title"] == "Public"

    cross_crawl = app.dispatch(
        "POST",
        "/v1/tenants/tenant-b/crawl",
        headers=_auth_headers(session["session_token"]),
        body=json.dumps({"url": "https://example.test/"}).encode("utf-8"),
    )
    assert cross_crawl.status == 403
    assert _json(cross_crawl)["error"] == "TENANT_ISOLATION"


def test_billing_status_requires_session_and_has_no_vendor():
    app = _app(MapTransport({}))
    denied = app.dispatch("GET", "/v1/billing/status")
    assert denied.status == 401
    session = _google_login(app)
    status = app.dispatch("GET", "/v1/billing/status", headers=_auth_headers(session["session_token"]))
    assert status.status == 200
    payload = _json(status)
    assert payload["billing_vendor"] is None
    assert payload["subscription_hooks"] == "ready"


def test_unmapped_identity_fails_closed():
    registry = load_tenant_registry(TENANTS)
    with pytest.raises(DeskPilotError) as unmapped:
        registry.tenant_for_email("nobody@example.test")
    assert unmapped.value.code == "TENANT_UNMAPPED"
