"""Commercial pilot entitlement gates preserve tenant isolation and self-hosted defaults."""
from __future__ import annotations

import json
from pathlib import Path

from urllib.parse import parse_qs, urlsplit

from deskpilot.commercial.entitlements import EntitlementEngine, load_entitlement_store
from deskpilot.commercial.plans import load_plan_catalog
from deskpilot.commercial.stripe_webhooks import StripeWebhookProcessor, compute_stripe_signature
from deskpilot.identity_providers.adapter import IdentityAdapter
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.pilot_server import PilotApplication
from deskpilot.sessions import SessionStore
from deskpilot.tenants import load_tenant_registry
from conftest import IDENTITY_ENV, MapTransport, frozen_clock, make_rsa_jwk, public_resolver, sign_id_token
from test_multitenant_oauth_smoke import (
    GOOGLE_REDIRECT,
    NOW,
    SSO_REDIRECT,
    TENANTS,
    _app,
    _auth_headers,
    _google_login,
    _identity_config,
    _identity_transport,
    _json,
    _sso_login,
)

ROOT = Path(__file__).resolve().parents[1]
PLANS = load_plan_catalog(ROOT / "config" / "plans.example.json")
SECRET = "whsec_test_deskpilot_offline"


def _commercial_app(*, records: list[dict], webhook: bool = False) -> PilotApplication:
    identity = IdentityAdapter(
        load_identity_config(_identity_config(), env=IDENTITY_ENV),
        transport=MapTransport({}),
        clock=frozen_clock(NOW),
    )
    store = load_entitlement_store({"entitlements": records})
    engine = EntitlementEngine(
        catalog=PLANS,
        store=store,
        mode="commercial",
        clock=frozen_clock(NOW),
        grace_period_seconds=100,
    )
    processor = StripeWebhookProcessor(engine=engine, webhook_secret=SECRET, clock=frozen_clock(NOW)) if webhook else None
    return PilotApplication(
        identity=identity,
        tenants=load_tenant_registry(TENANTS),
        sessions=SessionStore(clock=frozen_clock(NOW)),
        crawl_resolver=public_resolver,
        entitlements=engine,
        webhook_processor=processor,
    )


def test_existing_smoke_app_without_engine_keeps_self_hosted_behavior():
    app = _app(MapTransport({}))
    session = _google_login(app)
    listed = app.dispatch(
        "GET",
        "/v1/tenants/tenant-a/targets",
        headers=_auth_headers(session["session_token"]),
    )
    assert listed.status == 200
    entitlements = app.dispatch(
        "GET",
        "/v1/entitlements",
        headers=_auth_headers(session["session_token"]),
    )
    assert entitlements.status == 200
    assert _json(entitlements)["reason"] == "self_hosted_bypass"


def _complete_google_callback(app: PilotApplication):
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
    return app.dispatch("GET", "/auth/callback/google", query={
        "code": "auth-code",
        "state": started["state"],
    })


def test_commercial_mode_fails_closed_without_entitlement_and_blocks_sso_on_free():
    app = _commercial_app(records=[])
    callback = _complete_google_callback(app)
    assert callback.status == 402
    assert _json(callback)["error"] == "ENTITLEMENT_MISSING"

    entitled = _commercial_app(records=[{
        "workspace_id": "tenant-sso",
        "plan_id": "free",
        "status": "active",
        "current_period_end": NOW + 1000,
    }])
    discovery = {
        "issuer": "https://idp.example.test",
        "authorization_endpoint": "https://idp.example.test/authorize",
        "token_endpoint": "https://idp.example.test/token",
        "jwks_uri": "https://idp.example.test/jwks",
        "userinfo_endpoint": "https://idp.example.test/userinfo",
    }
    transport = _identity_transport(entitled)
    transport.routes[("GET", "https://idp.example.test/.well-known/openid-configuration")] = {
        "status": 200,
        "body": discovery,
    }
    started = _json(entitled.dispatch("GET", "/auth/start", query={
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
    transport.routes[("POST", "https://idp.example.test/token")] = {"status": 200, "body": {"id_token": id_token}}
    transport.routes[("GET", "https://idp.example.test/jwks")] = {"status": 200, "body": {"keys": [jwk]}}
    blocked = entitled.dispatch("GET", "/auth/callback/sso", query={
        "code": "sso-code",
        "state": started["state"],
    })
    assert blocked.status == 402
    assert _json(blocked)["error"] == "ENTITLEMENT_FEATURE_DISABLED"


def test_commercial_founding_login_enforces_session_quota_and_allows_targets():
    app = _commercial_app(records=[{
        "workspace_id": "tenant-a",
        "plan_id": "free",
        "status": "active",
        "current_period_end": NOW + 1000,
    }])
    first = _google_login(app)
    listed = app.dispatch(
        "GET",
        "/v1/tenants/tenant-a/targets",
        headers=_auth_headers(first["session_token"]),
    )
    assert listed.status == 200
    inspected = app.dispatch(
        "GET",
        "/v1/entitlements",
        headers=_auth_headers(first["session_token"]),
    )
    assert inspected.status == 200
    payload = _json(inspected)
    assert payload["plan_id"] == "free"
    assert payload["quota_checks"]["concurrent_sessions"]["current"] == 1
    app.identity._jwks._entries.clear()
    blocked = _complete_google_callback(app)
    assert blocked.status == 402
    assert _json(blocked)["error"] == "ENTITLEMENT_QUOTA_EXCEEDED"


def test_commercial_webhook_and_portal_are_offline_and_session_gated():
    app = _commercial_app(
        records=[{
            "workspace_id": "tenant-a",
            "plan_id": "founding",
            "status": "active",
            "current_period_end": NOW + 1000,
            "stripe_customer_id": "cus_123456",
        }],
        webhook=True,
    )
    session = _google_login(app)
    portal = app.dispatch(
        "POST",
        "/v1/billing/portal",
        headers=_auth_headers(session["session_token"]),
        body=json.dumps({"return_url": "https://deskpilot.example.test/billing/return"}).encode("utf-8"),
    )
    assert portal.status == 200
    payload = _json(portal)
    assert payload["live_request"] is False
    assert payload["portal_session_request"]["body"]["customer"] == "cus_123456"

    event = {
        "id": "evt_live_shape",
        "object": "event",
        "type": "customer.subscription.updated",
        "created": NOW + 5,
        "data": {"object": {
            "id": "sub_123",
            "object": "subscription",
            "customer": "cus_123456",
            "status": "active",
            "current_period_end": NOW + 8000,
            "metadata": {"workspace_id": "tenant-a", "ldw_sku": "founding-customer-50"},
        }},
    }
    raw = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
    unsigned = app.dispatch("POST", "/v1/billing/stripe/webhook", body=raw)
    assert unsigned.status == 400
    signed = app.dispatch(
        "POST",
        "/v1/billing/stripe/webhook",
        headers={"Stripe-Signature": compute_stripe_signature(raw, SECRET, NOW)},
        body=raw,
    )
    assert signed.status == 200
    assert _json(signed)["applied"] is True

    billing = app.dispatch("GET", "/v1/billing/status", headers=_auth_headers(session["session_token"]))
    assert billing.status == 200
    status = _json(billing)
    assert status["subscription_hooks"] == "ready"
    assert status["entitlements"] == "enforced"


def test_self_hosted_engine_preserves_sso_and_target_control():
    identity = IdentityAdapter(
        load_identity_config(_identity_config(), env=IDENTITY_ENV),
        transport=MapTransport({}),
        clock=frozen_clock(NOW),
    )
    engine = EntitlementEngine.self_hosted(catalog=PLANS, clock=frozen_clock(NOW))
    app = PilotApplication(
        identity=identity,
        tenants=load_tenant_registry(TENANTS),
        sessions=SessionStore(clock=frozen_clock(NOW)),
        crawl_resolver=public_resolver,
        entitlements=engine,
    )
    sso = _sso_login(app)
    listed = app.dispatch(
        "GET",
        "/v1/tenants/tenant-sso/targets",
        headers=_auth_headers(sso["session_token"]),
    )
    assert listed.status == 200
    control = app.dispatch(
        "POST",
        "/v1/tenants/tenant-sso/targets/office-sso/control",
        headers=_auth_headers(sso["session_token"]),
        body=json.dumps({"action": "disable"}).encode("utf-8"),
    )
    assert control.status == 200
    assert _json(control)["enabled"] is False
