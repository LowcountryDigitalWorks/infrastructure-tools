"""Config-driven identity provider loading. Secrets come only from the environment."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.redirect import normalize_redirect_uri

PROVIDER_KINDS = frozenset({"google_oidc", "github_oauth", "generic_oidc"})
GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"
GITHUB_AUTHORIZATION_ENDPOINT = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_ENDPOINT = "https://github.com/login/oauth/access_token"
GITHUB_USER_ENDPOINT = "https://api.github.com/user"
GITHUB_EMAILS_ENDPOINT = "https://api.github.com/user/emails"


def require_https_url(value: object, *, code: str, status: int = 500) -> str:
    if not isinstance(value, str) or not value:
        raise DeskPilotError(code, status=status)
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.fragment:
        raise DeskPilotError(code, status=status)
    return value


def _require_https_url(value: object, *, code: str) -> str:
    return require_https_url(value, code=code, status=500)


def _string_list(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
    items: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip():
            raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
        items.append(entry.strip())
    return tuple(dict.fromkeys(items))


def _env_secret(env: Mapping[str, str], name: object, *, required: bool) -> str:
    if not isinstance(name, str) or not name.strip():
        if required:
            raise DeskPilotError("IDENTITY_SECRET_ENV_REQUIRED", status=500)
        return ""
    value = str(env.get(name.strip(), "")).strip()
    if required and not value:
        raise DeskPilotError("IDENTITY_SECRET_MISSING", f"{name.strip()} is not set", status=500)
    return value


@dataclass(frozen=True)
class IdentityProviderConfig:
    id: str
    kind: str
    client_id: str
    client_secret: str
    redirect_uris: frozenset[str]
    allowed_emails: frozenset[str]
    allowed_domains: frozenset[str]
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str
    scopes: tuple[str, ...]
    discovery_url: str

    def authorize_identity(self, email: str | None) -> None:
        if not email or "@" not in email:
            raise DeskPilotError("IDENTITY_EMAIL_REQUIRED", status=403)
        normalized = email.strip().lower()
        local, _, domain = normalized.partition("@")
        if not local or not domain:
            raise DeskPilotError("IDENTITY_EMAIL_REQUIRED", status=403)
        if normalized in self.allowed_emails:
            return
        if domain in self.allowed_domains:
            return
        raise DeskPilotError("IDENTITY_NOT_ALLOWED", status=403)


@dataclass(frozen=True)
class IdentityRuntimeConfig:
    providers: dict[str, IdentityProviderConfig]
    default_provider: str | None


def _parse_provider(raw: object, env: Mapping[str, str]) -> IdentityProviderConfig:
    if not isinstance(raw, dict):
        raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
    provider_id = raw.get("id")
    kind = raw.get("kind")
    if not isinstance(provider_id, str) or not provider_id.strip():
        raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
    if kind not in PROVIDER_KINDS:
        raise DeskPilotError("IDENTITY_PROVIDER_KIND_UNSUPPORTED", status=500)

    client_id = _env_secret(env, raw.get("client_id_env"), required=True)
    secret_required = kind != "github_oauth" or bool(raw.get("client_secret_env"))
    if kind == "github_oauth" and not raw.get("client_secret_env"):
        secret_required = True
    client_secret = _env_secret(env, raw.get("client_secret_env"), required=secret_required)

    redirect_uris = tuple(normalize_redirect_uri(item) for item in _string_list(raw.get("redirect_uris")))
    if not redirect_uris:
        raise DeskPilotError("REDIRECT_URI_ALLOWLIST_REQUIRED", status=500)

    allowed_emails = frozenset(item.lower() for item in _string_list(raw.get("allowed_emails")))
    allowed_domains = frozenset(item.lower().lstrip("@") for item in _string_list(raw.get("allowed_domains")))
    if not allowed_emails and not allowed_domains:
        raise DeskPilotError("IDENTITY_ALLOWLIST_REQUIRED", status=500)

    scopes = _string_list(raw.get("scopes"))
    discovery_url = ""
    issuer = ""
    authorization_endpoint = ""
    token_endpoint = ""
    jwks_uri = ""
    userinfo_endpoint = ""

    if kind == "google_oidc":
        issuer = GOOGLE_ISSUER
        authorization_endpoint = GOOGLE_AUTHORIZATION_ENDPOINT
        token_endpoint = GOOGLE_TOKEN_ENDPOINT
        jwks_uri = GOOGLE_JWKS_URI
        userinfo_endpoint = GOOGLE_USERINFO_ENDPOINT
        scopes = scopes or ("openid", "email", "profile")
    elif kind == "github_oauth":
        issuer = "https://github.com"
        authorization_endpoint = GITHUB_AUTHORIZATION_ENDPOINT
        token_endpoint = GITHUB_TOKEN_ENDPOINT
        userinfo_endpoint = GITHUB_USER_ENDPOINT
        scopes = scopes or ("read:user", "user:email")
    elif kind == "generic_oidc":
        issuer = _require_https_url(raw.get("issuer"), code="OIDC_ISSUER_INVALID")
        discovery_url = str(raw.get("discovery_url") or (issuer.rstrip("/") + "/.well-known/openid-configuration"))
        discovery_url = _require_https_url(discovery_url, code="OIDC_DISCOVERY_INVALID")
        if raw.get("authorization_endpoint"):
            authorization_endpoint = _require_https_url(raw.get("authorization_endpoint"), code="OIDC_ENDPOINT_INVALID")
        if raw.get("token_endpoint"):
            token_endpoint = _require_https_url(raw.get("token_endpoint"), code="OIDC_ENDPOINT_INVALID")
        if raw.get("jwks_uri"):
            jwks_uri = _require_https_url(raw.get("jwks_uri"), code="OIDC_ENDPOINT_INVALID")
        if raw.get("userinfo_endpoint"):
            userinfo_endpoint = _require_https_url(raw.get("userinfo_endpoint"), code="OIDC_ENDPOINT_INVALID")
        scopes = scopes or ("openid", "email", "profile")
    else:
        raise DeskPilotError("IDENTITY_PROVIDER_KIND_UNSUPPORTED", status=500)

    return IdentityProviderConfig(
        id=provider_id.strip(),
        kind=str(kind),
        client_id=client_id,
        client_secret=client_secret,
        redirect_uris=frozenset(redirect_uris),
        allowed_emails=allowed_emails,
        allowed_domains=allowed_domains,
        issuer=issuer,
        authorization_endpoint=authorization_endpoint,
        token_endpoint=token_endpoint,
        jwks_uri=jwks_uri,
        userinfo_endpoint=userinfo_endpoint,
        scopes=scopes,
        discovery_url=discovery_url,
    )


def load_identity_config(
    source: str | Path | dict,
    *,
    env: Mapping[str, str] | None = None,
) -> IdentityRuntimeConfig:
    environ = env if env is not None else os.environ
    if isinstance(source, dict):
        payload = source
    else:
        path = Path(source)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500) from exc
    if not isinstance(payload, dict):
        raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
    raw_providers = payload.get("identity_providers")
    if not isinstance(raw_providers, list) or not raw_providers:
        raise DeskPilotError("IDENTITY_CONFIG_INVALID", status=500)
    providers: dict[str, IdentityProviderConfig] = {}
    for item in raw_providers:
        parsed = _parse_provider(item, environ)
        if parsed.id in providers:
            raise DeskPilotError("IDENTITY_PROVIDER_DUPLICATE", status=500)
        providers[parsed.id] = parsed
    default_provider = payload.get("default_provider")
    if default_provider is not None:
        if not isinstance(default_provider, str) or default_provider not in providers:
            raise DeskPilotError("IDENTITY_DEFAULT_PROVIDER_INVALID", status=500)
    return IdentityRuntimeConfig(providers=providers, default_provider=default_provider)
