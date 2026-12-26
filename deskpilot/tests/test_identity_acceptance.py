from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.jwks import verify_id_token
from conftest import (
    MapTransport,
    generic_oidc_config,
    google_config,
    make_rsa_jwk,
    sign_id_token,
)
from test_identity_oauth import GOOGLE_REDIRECT, _adapter


def _google_login_token(private_key, nonce: str, now: int, **claims) -> str:
    payload = {
        "iss": "https://accounts.google.com",
        "aud": "google-client-id",
        "sub": "google-subject",
        "email": "owner@example.test",
        "email_verified": True,
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }
    payload.update(claims)
    return sign_id_token(private_key, payload)


def test_oidc_requires_verified_boolean_email_and_rejects_userinfo_only():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)

    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    missing_verified = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "email": "owner@example.test",
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        },
    )
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {"status": 200, "body": {"id_token": missing_verified}},
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
    })
    with pytest.raises(DeskPilotError) as missing:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert missing.value.code == "IDENTITY_EMAIL_UNVERIFIED"

    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    coerced = _google_login_token(private_key, nonce, now, email_verified="true")
    adapter.transport.routes[("POST", "https://oauth2.googleapis.com/token")] = {
        "status": 200,
        "body": {"id_token": coerced},
    }
    with pytest.raises(DeskPilotError) as coerced_err:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert coerced_err.value.code == "IDENTITY_EMAIL_UNVERIFIED"

    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    adapter.transport.routes[("POST", "https://oauth2.googleapis.com/token")] = {
        "status": 200,
        "body": {"access_token": "opaque-access"},
    }
    adapter.transport.routes[("GET", "https://openidconnect.googleapis.com/v1/userinfo")] = {
        "status": 200,
        "body": {"sub": "google-subject", "email": "owner@example.test", "email_verified": True},
    }
    with pytest.raises(DeskPilotError) as no_id_token:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert no_id_token.value.code == "ID_TOKEN_REQUIRED"


def test_userinfo_may_supplement_but_subject_must_match():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)
    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    id_token = _google_login_token(private_key, nonce, now)
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {
            "status": 200,
            "body": {"id_token": id_token, "access_token": "opaque-access"},
        },
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
        ("GET", "https://openidconnect.googleapis.com/v1/userinfo"): {
            "status": 200,
            "body": {"sub": "other-subject", "email": "owner@example.test", "email_verified": True},
        },
    })
    with pytest.raises(DeskPilotError) as mismatch:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert mismatch.value.code == "USERINFO_SUBJECT_MISMATCH"


def test_discovery_requires_exact_issuer_and_https_endpoints():
    now = 1_700_000_000
    adapter = _adapter(
        generic_oidc_config(),
        MapTransport({
            ("GET", "https://idp.example.test/.well-known/openid-configuration"): {
                "status": 200,
                "body": {
                    "issuer": "https://idp.example.test/",
                    "authorization_endpoint": "https://idp.example.test/authorize",
                    "token_endpoint": "https://idp.example.test/token",
                    "jwks_uri": "https://idp.example.test/jwks",
                },
            }
        }),
        now=now,
    )
    with pytest.raises(DeskPilotError) as issuer:
        adapter.start_login(redirect_uri="https://deskpilot.example.test/auth/callback/sso", provider_id="sso")
    assert issuer.value.code == "OIDC_ISSUER_MISMATCH"

    adapter = _adapter(
        generic_oidc_config(),
        MapTransport({
            ("GET", "https://idp.example.test/.well-known/openid-configuration"): {
                "status": 200,
                "body": {
                    "issuer": "https://idp.example.test",
                    "authorization_endpoint": "http://idp.example.test/authorize",
                    "token_endpoint": "https://idp.example.test/token",
                    "jwks_uri": "https://idp.example.test/jwks",
                },
            }
        }),
        now=now,
    )
    with pytest.raises(DeskPilotError) as endpoint:
        adapter.start_login(redirect_uri="https://deskpilot.example.test/auth/callback/sso", provider_id="sso")
    assert endpoint.value.code == "OIDC_ENDPOINT_INVALID"

    adapter = _adapter(
        generic_oidc_config(),
        MapTransport({
            ("GET", "https://idp.example.test/.well-known/openid-configuration"): {
                "status": 200,
                "body": {
                    "issuer": "https://idp.example.test",
                    "authorization_endpoint": ["https://idp.example.test/authorize"],
                    "token_endpoint": "https://idp.example.test/token",
                    "jwks_uri": "https://idp.example.test/jwks",
                },
            }
        }),
        now=now,
    )
    with pytest.raises(DeskPilotError) as typed:
        adapter.start_login(redirect_uri="https://deskpilot.example.test/auth/callback/sso", provider_id="sso")
    assert typed.value.code == "OIDC_ENDPOINT_INVALID"


def test_azp_and_claim_types_are_enforced():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    multi = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": ["google-client-id", "other-client"],
            "sub": "google-subject",
            "nonce": "abc",
            "iat": now,
            "exp": now + 300,
        },
    )
    with pytest.raises(DeskPilotError) as missing_azp:
        verify_id_token(
            multi,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert missing_azp.value.code == "ID_TOKEN_AZP_INVALID"

    bad_azp = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": ["google-client-id", "other-client"],
            "azp": "other-client",
            "sub": "google-subject",
            "nonce": "abc",
            "iat": now,
            "exp": now + 300,
        },
    )
    with pytest.raises(DeskPilotError) as azp:
        verify_id_token(
            bad_azp,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert azp.value.code == "ID_TOKEN_AZP_INVALID"

    string_exp = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "nonce": "abc",
            "iat": now,
            "exp": str(now + 300),
        },
    )
    with pytest.raises(DeskPilotError) as typed:
        verify_id_token(
            string_exp,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert typed.value.code == "ID_TOKEN_INVALID"

    missing_iat = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "nonce": "abc",
            "exp": now + 300,
        },
    )
    with pytest.raises(DeskPilotError) as iat:
        verify_id_token(
            missing_iat,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert iat.value.code == "ID_TOKEN_INVALID"

    scheme_less_issuer = sign_id_token(
        private_key,
        {
            "iss": "accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "nonce": "abc",
            "iat": now,
            "exp": now + 300,
        },
    )
    with pytest.raises(DeskPilotError) as issuer:
        verify_id_token(
            scheme_less_issuer,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert issuer.value.code == "ID_TOKEN_ISSUER_MISMATCH"


def test_jwks_rotation_refreshes_once_after_unknown_kid():
    first_key, first_jwk = make_rsa_jwk()
    second_key, second_jwk = make_rsa_jwk()
    second_jwk = dict(second_jwk)
    second_jwk["kid"] = "rotated-key"
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)
    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    id_token = sign_id_token(
        second_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "email": "owner@example.test",
            "email_verified": True,
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        },
        kid="rotated-key",
    )
    fetches = {"count": 0}

    class RotatingTransport(MapTransport):
        def request(self, method, url, **kwargs):
            if method == "GET" and url == "https://www.googleapis.com/oauth2/v3/certs":
                fetches["count"] += 1
                body = {"keys": [first_jwk]} if fetches["count"] == 1 else {"keys": [second_jwk]}
                self.routes[(method, url)] = {"status": 200, "body": body}
            return super().request(method, url, **kwargs)

    adapter.transport = RotatingTransport({
        ("POST", "https://oauth2.googleapis.com/token"): {"status": 200, "body": {"id_token": id_token}},
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [first_jwk]}},
    })
    adapter._jwks.transport = adapter.transport
    identity = adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert identity.email == "owner@example.test"
    assert fetches["count"] == 2
