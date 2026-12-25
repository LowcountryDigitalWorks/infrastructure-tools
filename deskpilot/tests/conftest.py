from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from deskpilot.http_transport import HttpResponse
from deskpilot.identity_providers.pkce import b64url_encode


PUBLIC_IP = "93.184.216.34"


def public_resolver(hostname: str) -> list[str]:
    mapping = {
        "example.test": [PUBLIC_IP],
        "docs.example.test": [PUBLIC_IP],
        "cdn.example.test": [PUBLIC_IP],
        "accounts.google.com": [PUBLIC_IP],
        "oauth2.googleapis.com": [PUBLIC_IP],
        "www.googleapis.com": [PUBLIC_IP],
        "openidconnect.googleapis.com": [PUBLIC_IP],
        "github.com": [PUBLIC_IP],
        "api.github.com": [PUBLIC_IP],
        "idp.example.test": [PUBLIC_IP],
        "loopback.example.test": ["127.0.0.1"],
        "rfc1918.example.test": ["10.0.0.8"],
        "metadata.example.test": ["169.254.169.254"],
        "linklocal.example.test": ["fe80::1"],
    }
    if hostname in mapping:
        return list(mapping[hostname])
    raise AssertionError(f"unexpected DNS lookup for {hostname}")


@dataclass
class MapTransport:
    routes: dict[tuple[str, str], HttpResponse | dict]
    calls: list[dict] = field(default_factory=list)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 10.0,
        max_bytes: int = 1_048_576,
    ) -> HttpResponse:
        del timeout
        self.calls.append({"method": method.upper(), "url": url, "headers": dict(headers or {}), "body": body})
        key = (method.upper(), url)
        if key not in self.routes:
            # Allow token endpoints to ignore query strings already absent.
            raise AssertionError(f"unexpected HTTP {method} {url}")
        item = self.routes[key]
        if isinstance(item, HttpResponse):
            payload = item.body[:max_bytes]
            return HttpResponse(status=item.status, headers=item.headers, body=payload, url=item.url)
        status = int(item.get("status", 200))
        raw_headers = {str(k).lower(): str(v) for k, v in dict(item.get("headers") or {}).items()}
        raw_body = item.get("body", b"")
        if isinstance(raw_body, (dict, list)):
            raw_body = json.dumps(raw_body).encode("utf-8")
            raw_headers.setdefault("content-type", "application/json")
        elif isinstance(raw_body, str):
            raw_body = raw_body.encode("utf-8")
        return HttpResponse(status=status, headers=raw_headers, body=raw_body[:max_bytes], url=url)


def html_response(body: str, *, status: int = 200, headers: dict | None = None) -> dict:
    merged = {"content-type": "text/html; charset=utf-8"}
    if headers:
        merged.update(headers)
    return {"status": status, "headers": merged, "body": body}


def make_rsa_jwk() -> tuple[rsa.RSAPrivateKey, dict]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": "test-key",
        "use": "sig",
        "alg": "RS256",
        "n": b64url_encode(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url_encode(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }
    return private_key, jwk


def sign_id_token(private_key: rsa.RSAPrivateKey, claims: dict, *, kid: str = "test-key") -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    header_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"


def google_config(**overrides) -> dict:
    provider = {
        "id": "google",
        "kind": "google_oidc",
        "client_id_env": "DESKPILOT_GOOGLE_CLIENT_ID",
        "client_secret_env": "DESKPILOT_GOOGLE_CLIENT_SECRET",
        "redirect_uris": ["https://deskpilot.example.test/auth/callback/google"],
        "allowed_domains": ["lowcountrydigitalworks.com"],
        "allowed_emails": ["owner@example.test"],
    }
    provider.update(overrides)
    return {"default_provider": "google", "identity_providers": [provider]}


def github_config() -> dict:
    return {
        "identity_providers": [
            {
                "id": "github",
                "kind": "github_oauth",
                "client_id_env": "DESKPILOT_GITHUB_CLIENT_ID",
                "client_secret_env": "DESKPILOT_GITHUB_CLIENT_SECRET",
                "redirect_uris": ["https://deskpilot.example.test/auth/callback/github"],
                "allowed_emails": ["dev@example.test"],
            }
        ]
    }


def generic_oidc_config() -> dict:
    return {
        "identity_providers": [
            {
                "id": "sso",
                "kind": "generic_oidc",
                "client_id_env": "DESKPILOT_OIDC_CLIENT_ID",
                "client_secret_env": "DESKPILOT_OIDC_CLIENT_SECRET",
                "issuer": "https://idp.example.test",
                "redirect_uris": ["https://deskpilot.example.test/auth/callback/sso"],
                "allowed_domains": ["example.test"],
            }
        ]
    }


IDENTITY_ENV = {
    "DESKPILOT_GOOGLE_CLIENT_ID": "google-client-id",
    "DESKPILOT_GOOGLE_CLIENT_SECRET": "google-client-secret",
    "DESKPILOT_GITHUB_CLIENT_ID": "github-client-id",
    "DESKPILOT_GITHUB_CLIENT_SECRET": "github-client-secret",
    "DESKPILOT_OIDC_CLIENT_ID": "oidc-client-id",
    "DESKPILOT_OIDC_CLIENT_SECRET": "oidc-client-secret",
}


def frozen_clock(ts: int | None = None):
    value = int(time.time() if ts is None else ts)

    def _clock() -> int:
        return value

    return _clock
