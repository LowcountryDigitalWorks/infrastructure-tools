from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.adapter import IdentityAdapter
from deskpilot.identity_providers.config import load_identity_config
from deskpilot.identity_providers.jwks import verify_id_token
from conftest import (
    IDENTITY_ENV,
    MapTransport,
    frozen_clock,
    generic_oidc_config,
    github_config,
    google_config,
    make_rsa_jwk,
    sign_id_token,
)


GOOGLE_REDIRECT = "https://deskpilot.example.test/auth/callback/google"


def _adapter(config: dict, transport: MapTransport, now: int = 1_700_000_000) -> IdentityAdapter:
    return IdentityAdapter(load_identity_config(config, env=IDENTITY_ENV), transport=transport, clock=frozen_clock(now))


def test_google_pkce_state_nonce_and_allowlist_success():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)
    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT, provider_id="google")
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"] == [started["state"]]
    nonce = query["nonce"][0]
    pending = adapter._pending[started["state"]]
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
            "iat": now,
            "exp": now + 300,
        },
    )
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {
            "status": 200,
            "body": {"id_token": id_token, "token_type": "Bearer"},
        },
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
    })
    identity = adapter.complete_login({"code": "auth-code", "state": started["state"]}, provider_id="google")
    assert identity.email == "owner@example.test"
    assert identity.subject == "google-subject"
    assert identity.account_key == "https://accounts.google.com|google-subject"
    token_call = adapter.transport.calls[0]
    assert b"code_verifier=" in (token_call["body"] or b"")
    assert pending.code_verifier.encode("ascii") in (token_call["body"] or b"")
    jwks_calls = [call for call in adapter.transport.calls if call["url"] == "https://www.googleapis.com/oauth2/v3/certs"]
    assert len(jwks_calls) == 1


def test_state_nonce_and_pkce_mismatch_fail_closed():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)
    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    with pytest.raises(DeskPilotError) as state:
        adapter.complete_login({"code": "auth-code", "state": "wrong-state"})
    assert state.value.code == "STATE_MISMATCH"

    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    bad_nonce_token = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "email": "owner@example.test",
            "email_verified": True,
            "nonce": "not-" + nonce,
            "iat": now,
            "exp": now + 300,
        },
    )
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {
            "status": 200,
            "body": {"id_token": bad_nonce_token},
        },
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
    })
    with pytest.raises(DeskPilotError) as nonce_err:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert nonce_err.value.code == "NONCE_MISMATCH"

    started_again = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {"status": 400, "body": {"error": "invalid_grant"}},
    })
    with pytest.raises(DeskPilotError) as pkce:
        adapter.complete_login({"code": "replayed", "state": started_again["state"]})
    assert pkce.value.code == "TOKEN_EXCHANGE_FAILED"


def test_disallowed_email_and_redirect_are_rejected():
    adapter = _adapter(google_config(), MapTransport({}))
    with pytest.raises(DeskPilotError) as redirect:
        adapter.start_login(redirect_uri="https://evil.example.test/callback")
    assert redirect.value.code == "REDIRECT_URI_NOT_ALLOWED"

    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    adapter = _adapter(google_config(), MapTransport({}), now=now)
    started = adapter.start_login(redirect_uri=GOOGLE_REDIRECT)
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    id_token = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "email": "intruder@example.test",
            "email_verified": True,
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        },
    )
    adapter.transport.routes.update({
        ("POST", "https://oauth2.googleapis.com/token"): {"status": 200, "body": {"id_token": id_token}},
        ("GET", "https://www.googleapis.com/oauth2/v3/certs"): {"status": 200, "body": {"keys": [jwk]}},
    })
    with pytest.raises(DeskPilotError) as denied:
        adapter.complete_login({"code": "auth-code", "state": started["state"]})
    assert denied.value.code == "IDENTITY_NOT_ALLOWED"


def test_github_userinfo_verified_email_allowlist():
    adapter = _adapter(github_config(), MapTransport({}))
    started = adapter.start_login(
        redirect_uri="https://deskpilot.example.test/auth/callback/github",
        provider_id="github",
    )
    adapter.transport.routes.update({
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
    identity = adapter.complete_login({"code": "gh-code", "state": started["state"]}, provider_id="github")
    assert identity.email == "dev@example.test"
    assert identity.subject == "42"
    assert identity.account_key == "https://github.com|42"


def test_generic_oidc_discovery_and_id_token():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    discovery = {
        "issuer": "https://idp.example.test",
        "authorization_endpoint": "https://idp.example.test/authorize",
        "token_endpoint": "https://idp.example.test/token",
        "jwks_uri": "https://idp.example.test/jwks",
        "userinfo_endpoint": "https://idp.example.test/userinfo",
    }
    adapter = _adapter(
        generic_oidc_config(),
        MapTransport({("GET", "https://idp.example.test/.well-known/openid-configuration"): {"status": 200, "body": discovery}}),
        now=now,
    )
    started = adapter.start_login(redirect_uri="https://deskpilot.example.test/auth/callback/sso", provider_id="sso")
    nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
    id_token = sign_id_token(
        private_key,
        {
            "iss": "https://idp.example.test",
            "aud": "oidc-client-id",
            "sub": "sso-subject",
            "email": "user@example.test",
            "email_verified": True,
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        },
    )
    adapter.transport.routes[("POST", "https://idp.example.test/token")] = {"status": 200, "body": {"id_token": id_token}}
    adapter.transport.routes[("GET", "https://idp.example.test/jwks")] = {"status": 200, "body": {"keys": [jwk]}}
    identity = adapter.complete_login({"code": "sso-code", "state": started["state"]}, provider_id="sso")
    assert identity.email == "user@example.test"


def test_expired_id_token_and_pkce_helpers():
    from deskpilot.identity_providers.pkce import generate_code_verifier, pkce_s256

    verifier = generate_code_verifier()
    challenge = pkce_s256(verifier)
    assert len(challenge) >= 43
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    token = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-subject",
            "nonce": "abc",
            "exp": now - 120,
            "iat": now - 180,
        },
    )
    with pytest.raises(DeskPilotError) as expired:
        verify_id_token(
            token,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert expired.value.code == "ID_TOKEN_EXPIRED"


def test_id_token_rejects_alg_none_and_wrong_audience():
    private_key, jwk = make_rsa_jwk()
    now = 1_700_000_000
    token = sign_id_token(
        private_key,
        {
            "iss": "https://accounts.google.com",
            "aud": "someone-else",
            "sub": "google-subject",
            "nonce": "abc",
            "exp": now + 300,
            "iat": now,
        },
    )
    with pytest.raises(DeskPilotError) as audience:
        verify_id_token(
            token,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce="abc",
            now=now,
        )
    assert audience.value.code == "ID_TOKEN_AUDIENCE_MISMATCH"

    none_token = ".".join(("eyJhbGciOiJub25lIn0", "eyJzdWIiOiIxIn0", ""))
    with pytest.raises(DeskPilotError) as alg:
        verify_id_token(
            none_token,
            jwks={"keys": [jwk]},
            issuer="https://accounts.google.com",
            audience="google-client-id",
            nonce=None,
            now=now,
        )
    assert alg.value.code in {"ID_TOKEN_INVALID", "ID_TOKEN_ALG_UNSUPPORTED"}
