"""Pluggable OAuth 2.0 / OIDC relying-party adapter."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, replace
from threading import RLock
from typing import Any, Mapping
from urllib.parse import urlencode

from deskpilot.errors import DeskPilotError
from deskpilot.http_transport import HttpTransport, StdlibHttpTransport
from deskpilot.identity_providers.config import IdentityProviderConfig, IdentityRuntimeConfig
from deskpilot.identity_providers.jwks import RemoteJwksProvider, verify_id_token
from deskpilot.identity_providers.pkce import (
    constant_time_equals,
    generate_code_verifier,
    generate_token,
    pkce_s256,
)
from deskpilot.identity_providers.redirect import validate_redirect_uri

LOGIN_TTL_SECONDS = 600
MAX_PENDING_LOGINS = 256


@dataclass
class PendingLogin:
    provider_id: str
    state: str
    nonce: str
    code_verifier: str
    redirect_uri: str
    expires_at: int
    used: bool = False


@dataclass(frozen=True)
class AuthenticatedIdentity:
    provider_id: str
    subject: str
    email: str
    email_verified: bool
    name: str
    raw_claims: dict


def _json_body(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeskPilotError("IDENTITY_RESPONSE_INVALID", status=502) from exc


def _form_encode(fields: Mapping[str, str]) -> bytes:
    return urlencode(fields).encode("utf-8")


class IdentityAdapter:
    def __init__(
        self,
        config: IdentityRuntimeConfig,
        *,
        transport: HttpTransport | None = None,
        clock=None,
    ):
        self.config = config
        self.transport = transport or StdlibHttpTransport()
        self._clock = clock or (lambda: int(time.time()))
        self._lock = RLock()
        self._pending: dict[str, PendingLogin] = {}
        self._resolved: dict[str, IdentityProviderConfig] = {}

    def _now(self) -> int:
        return int(self._clock())

    def _purge_locked(self) -> None:
        now = self._now()
        expired = [state for state, item in self._pending.items() if item.used or item.expires_at <= now]
        for state in expired:
            self._pending.pop(state, None)

    def get_provider(self, provider_id: str | None = None) -> IdentityProviderConfig:
        chosen = provider_id or self.config.default_provider
        if not chosen or chosen not in self.config.providers:
            raise DeskPilotError("IDENTITY_PROVIDER_UNKNOWN", status=404)
        return self._resolve_provider(self.config.providers[chosen])

    def _resolve_provider(self, provider: IdentityProviderConfig) -> IdentityProviderConfig:
        cached = self._resolved.get(provider.id)
        if cached is not None:
            return cached
        resolved = provider
        if provider.kind == "generic_oidc" and (
            not provider.authorization_endpoint or not provider.token_endpoint or not provider.jwks_uri
        ):
            resolved = self._discover_oidc(provider)
        self._resolved[provider.id] = resolved
        return resolved

    def _discover_oidc(self, provider: IdentityProviderConfig) -> IdentityProviderConfig:
        response = self.transport.request("GET", provider.discovery_url, timeout=10.0, max_bytes=262_144)
        if response.status != 200:
            raise DeskPilotError("OIDC_DISCOVERY_FAILED", status=502)
        payload = _json_body(response.body)
        if not isinstance(payload, dict):
            raise DeskPilotError("OIDC_DISCOVERY_FAILED", status=502)
        issuer = str(payload.get("issuer") or "")
        if issuer.rstrip("/") != provider.issuer.rstrip("/"):
            raise DeskPilotError("OIDC_ISSUER_MISMATCH", status=502)
        authorization_endpoint = str(payload.get("authorization_endpoint") or provider.authorization_endpoint)
        token_endpoint = str(payload.get("token_endpoint") or provider.token_endpoint)
        jwks_uri = str(payload.get("jwks_uri") or provider.jwks_uri)
        userinfo_endpoint = str(payload.get("userinfo_endpoint") or provider.userinfo_endpoint)
        if not authorization_endpoint or not token_endpoint or not jwks_uri:
            raise DeskPilotError("OIDC_DISCOVERY_FAILED", status=502)
        return replace(
            provider,
            authorization_endpoint=authorization_endpoint,
            token_endpoint=token_endpoint,
            jwks_uri=jwks_uri,
            userinfo_endpoint=userinfo_endpoint,
        )

    def start_login(self, *, redirect_uri: str, provider_id: str | None = None) -> dict:
        provider = self.get_provider(provider_id)
        allowed = validate_redirect_uri(redirect_uri, provider.redirect_uris)
        state = generate_token(24)
        nonce = generate_token(24)
        verifier = generate_code_verifier()
        challenge = pkce_s256(verifier)
        pending = PendingLogin(
            provider_id=provider.id,
            state=state,
            nonce=nonce,
            code_verifier=verifier,
            redirect_uri=allowed,
            expires_at=self._now() + LOGIN_TTL_SECONDS,
        )
        with self._lock:
            self._purge_locked()
            if len(self._pending) >= MAX_PENDING_LOGINS:
                raise DeskPilotError("IDENTITY_LOGIN_CAPACITY", status=503)
            self._pending[state] = pending
        params = {
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": allowed,
            "scope": " ".join(provider.scopes),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if provider.kind != "github_oauth":
            params["nonce"] = nonce
        if provider.kind == "google_oidc":
            params["access_type"] = "online"
            params["prompt"] = "select_account"
        return {
            "provider_id": provider.id,
            "authorization_url": provider.authorization_endpoint + "?" + urlencode(params),
            "state": state,
        }

    def complete_login(self, query: Mapping[str, str], *, provider_id: str | None = None) -> AuthenticatedIdentity:
        if query.get("error"):
            raise DeskPilotError("IDENTITY_PROVIDER_ERROR", str(query.get("error")), status=401)
        state = query.get("state") or ""
        code = query.get("code") or ""
        if not state or not code:
            raise DeskPilotError("IDENTITY_CALLBACK_INVALID", status=401)
        with self._lock:
            self._purge_locked()
            pending = self._pending.get(state)
            if pending is None or pending.used or pending.expires_at <= self._now():
                raise DeskPilotError("STATE_MISMATCH", status=401)
            if not constant_time_equals(pending.state, state):
                raise DeskPilotError("STATE_MISMATCH", status=401)
            if provider_id and provider_id != pending.provider_id:
                raise DeskPilotError("STATE_MISMATCH", status=401)
            pending.used = True
        provider = self.get_provider(pending.provider_id)
        tokens = self._exchange_code(provider, code=code, pending=pending)
        identity = self._identity_from_tokens(provider, tokens, pending)
        provider.authorize_identity(identity.email)
        return identity

    def _exchange_code(self, provider: IdentityProviderConfig, *, code: str, pending: PendingLogin) -> dict:
        fields = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": pending.redirect_uri,
            "client_id": provider.client_id,
            "code_verifier": pending.code_verifier,
        }
        if provider.client_secret:
            fields["client_secret"] = provider.client_secret
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        response = self.transport.request(
            "POST",
            provider.token_endpoint,
            headers=headers,
            body=_form_encode(fields),
            timeout=10.0,
            max_bytes=262_144,
        )
        if response.status != 200:
            raise DeskPilotError("TOKEN_EXCHANGE_FAILED", status=401)
        payload = _json_body(response.body)
        if not isinstance(payload, dict) or payload.get("error"):
            raise DeskPilotError("TOKEN_EXCHANGE_FAILED", status=401)
        return payload

    def _identity_from_tokens(
        self,
        provider: IdentityProviderConfig,
        tokens: dict,
        pending: PendingLogin,
    ) -> AuthenticatedIdentity:
        if provider.kind == "github_oauth":
            return self._github_identity(provider, tokens)
        id_token = tokens.get("id_token")
        claims: dict = {}
        if isinstance(id_token, str) and id_token:
            jwks = RemoteJwksProvider(self.transport, provider.jwks_uri).get_jwks()
            claims = self._verify_provider_id_token(provider, id_token, pending.nonce)
        elif provider.userinfo_endpoint and tokens.get("access_token"):
            claims = self._userinfo(provider, str(tokens["access_token"]))
            token_nonce = claims.get("nonce")
            if token_nonce is not None and token_nonce != pending.nonce:
                raise DeskPilotError("NONCE_MISMATCH", status=401)
        else:
            raise DeskPilotError("ID_TOKEN_REQUIRED", status=401)
        email = claims.get("email")
        email_verified = bool(claims.get("email_verified", False))
        if provider.kind == "google_oidc" and email and claims.get("email_verified") is False:
            raise DeskPilotError("IDENTITY_EMAIL_UNVERIFIED", status=403)
        subject = str(claims.get("sub") or "")
        if not subject:
            raise DeskPilotError("IDENTITY_SUBJECT_REQUIRED", status=401)
        return AuthenticatedIdentity(
            provider_id=provider.id,
            subject=subject,
            email=str(email or "").strip().lower(),
            email_verified=email_verified,
            name=str(claims.get("name") or ""),
            raw_claims=dict(claims),
        )

    def _verify_provider_id_token(self, provider: IdentityProviderConfig, id_token: str, nonce: str) -> dict:
        jwks = RemoteJwksProvider(self.transport, provider.jwks_uri).get_jwks()
        issuers = [provider.issuer]
        if provider.kind == "google_oidc":
            issuers = ["https://accounts.google.com", "accounts.google.com"]
        last_error: DeskPilotError | None = None
        for issuer in issuers:
            try:
                return verify_id_token(
                    id_token,
                    jwks=jwks,
                    issuer=issuer,
                    audience=provider.client_id,
                    nonce=nonce,
                    now=self._now(),
                )
            except DeskPilotError as exc:
                last_error = exc
                if exc.code != "ID_TOKEN_ISSUER_MISMATCH":
                    raise
        if last_error is not None:
            raise last_error
        raise DeskPilotError("ID_TOKEN_ISSUER_MISMATCH", status=401)

    def _userinfo(self, provider: IdentityProviderConfig, access_token: str) -> dict:
        response = self.transport.request(
            "GET",
            provider.userinfo_endpoint,
            headers={"Authorization": "Bearer " + access_token, "Accept": "application/json"},
            timeout=10.0,
            max_bytes=262_144,
        )
        if response.status != 200:
            raise DeskPilotError("USERINFO_FAILED", status=401)
        payload = _json_body(response.body)
        if not isinstance(payload, dict):
            raise DeskPilotError("USERINFO_FAILED", status=401)
        return payload

    def _github_identity(self, provider: IdentityProviderConfig, tokens: dict) -> AuthenticatedIdentity:
        access_token = tokens.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise DeskPilotError("TOKEN_EXCHANGE_FAILED", status=401)
        headers = {
            "Authorization": "Bearer " + access_token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "DeskPilot/0.3",
        }
        user_response = self.transport.request(
            "GET",
            provider.userinfo_endpoint,
            headers=headers,
            timeout=10.0,
            max_bytes=262_144,
        )
        if user_response.status != 200:
            raise DeskPilotError("USERINFO_FAILED", status=401)
        user = _json_body(user_response.body)
        if not isinstance(user, dict):
            raise DeskPilotError("USERINFO_FAILED", status=401)
        email = str(user.get("email") or "").strip().lower()
        verified = False
        emails_response = self.transport.request(
            "GET",
            "https://api.github.com/user/emails",
            headers=headers,
            timeout=10.0,
            max_bytes=262_144,
        )
        if emails_response.status == 200:
            emails = _json_body(emails_response.body)
            if isinstance(emails, list):
                primary = None
                for item in emails:
                    if not isinstance(item, dict):
                        continue
                    candidate = str(item.get("email") or "").strip().lower()
                    if item.get("primary") and candidate:
                        primary = item
                        break
                    if primary is None and item.get("verified") and candidate:
                        primary = item
                if primary:
                    email = str(primary.get("email") or email).strip().lower()
                    verified = bool(primary.get("verified"))
        if not verified:
            raise DeskPilotError("IDENTITY_EMAIL_UNVERIFIED", status=403)
        subject = str(user.get("id") or user.get("login") or "")
        if not subject:
            raise DeskPilotError("IDENTITY_SUBJECT_REQUIRED", status=401)
        return AuthenticatedIdentity(
            provider_id=provider.id,
            subject=subject,
            email=email,
            email_verified=verified,
            name=str(user.get("name") or user.get("login") or ""),
            raw_claims={"user": user},
        )
