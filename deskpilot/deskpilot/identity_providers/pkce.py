"""PKCE S256 helpers for OAuth 2.0 / OIDC authorization-code flows."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

CODE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def generate_code_verifier() -> str:
    verifier = secrets.token_urlsafe(64)
    if not CODE_VERIFIER_RE.fullmatch(verifier):
        verifier = b64url_encode(secrets.token_bytes(32))
        while len(verifier) < 43:
            verifier += b64url_encode(secrets.token_bytes(8))
        verifier = verifier[:128]
    return verifier


def pkce_s256(verifier: str) -> str:
    if not isinstance(verifier, str) or not CODE_VERIFIER_RE.fullmatch(verifier):
        raise ValueError("INVALID_CODE_VERIFIER")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def constant_time_equals(left: str, right: str) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
