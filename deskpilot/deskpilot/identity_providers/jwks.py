"""JWKS fetch and ID-token verification interfaces (RS256 / ES256)."""
from __future__ import annotations

import json
import time
from threading import RLock
from typing import Any, Callable, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from deskpilot.errors import DeskPilotError
from deskpilot.http_transport import HttpTransport
from deskpilot.identity_providers.pkce import b64url_decode


class JwksProvider(Protocol):
    def get_jwks(self) -> dict:
        ...


class IdTokenVerifier(Protocol):
    def verify(
        self,
        token: str,
        *,
        issuer: str,
        audience: str,
        nonce: str | None,
        now: int | None = None,
    ) -> dict:
        ...


def _json_loads(raw: bytes | str) -> Any:
    try:
        if isinstance(raw, bytes):
            return json.loads(raw.decode("utf-8"))
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeskPilotError("JWKS_INVALID", status=502) from exc


def fetch_jwks(transport: HttpTransport, jwks_uri: str, *, timeout: float = 10.0) -> dict:
    response = transport.request("GET", jwks_uri, timeout=timeout, max_bytes=262_144)
    if response.status != 200:
        raise DeskPilotError("JWKS_FETCH_FAILED", status=502)
    payload = _json_loads(response.body)
    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        raise DeskPilotError("JWKS_INVALID", status=502)
    return payload


def _rsa_public_key(jwk: Mapping[str, Any]) -> rsa.RSAPublicKey:
    try:
        n = int.from_bytes(b64url_decode(str(jwk["n"])), "big")
        e = int.from_bytes(b64url_decode(str(jwk["e"])), "big")
    except (KeyError, ValueError, TypeError) as exc:
        raise DeskPilotError("JWKS_INVALID", status=502) from exc
    return rsa.RSAPublicNumbers(e, n).public_key()


def _ec_public_key(jwk: Mapping[str, Any]) -> ec.EllipticCurvePublicKey:
    try:
        x = int.from_bytes(b64url_decode(str(jwk["x"])), "big")
        y = int.from_bytes(b64url_decode(str(jwk["y"])), "big")
        crv = str(jwk.get("crv") or "")
    except (KeyError, ValueError, TypeError) as exc:
        raise DeskPilotError("JWKS_INVALID", status=502) from exc
    if crv != "P-256":
        raise DeskPilotError("ID_TOKEN_ALG_UNSUPPORTED", status=401)
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def _select_jwk(jwks: Mapping[str, Any], kid: str | None, alg: str) -> Mapping[str, Any]:
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        raise DeskPilotError("JWKS_INVALID", status=502)
    candidates: list[Mapping[str, Any]] = []
    for item in keys:
        if not isinstance(item, dict):
            continue
        if kid and item.get("kid") != kid:
            continue
        key_alg = item.get("alg")
        if key_alg and key_alg != alg:
            continue
        use = item.get("use")
        if use and use != "sig":
            continue
        candidates.append(item)
    if not candidates:
        raise DeskPilotError("JWKS_KEY_NOT_FOUND", status=401)
    return candidates[0]


def parse_jwt(token: str) -> tuple[dict, dict, bytes, bytes]:
    if not isinstance(token, str) or token.count(".") != 2:
        raise DeskPilotError("ID_TOKEN_INVALID", status=401)
    header_b64, payload_b64, signature_b64 = token.split(".")
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        signature = b64url_decode(signature_b64)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DeskPilotError("ID_TOKEN_INVALID", status=401) from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise DeskPilotError("ID_TOKEN_INVALID", status=401)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return header, payload, signature, signing_input


def _verify_signature(alg: str, jwk: Mapping[str, Any], signing_input: bytes, signature: bytes) -> None:
    try:
        if alg == "RS256":
            key = _rsa_public_key(jwk)
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return
        if alg == "ES256":
            key = _ec_public_key(jwk)
            if len(signature) != 64:
                raise DeskPilotError("ID_TOKEN_INVALID", status=401)
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"),
                int.from_bytes(signature[32:], "big"),
            )
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
            return
    except InvalidSignature as exc:
        raise DeskPilotError("ID_TOKEN_SIGNATURE_INVALID", status=401) from exc
    raise DeskPilotError("ID_TOKEN_ALG_UNSUPPORTED", status=401)


JWKS_CACHE_TTL_SECONDS = 300
JWKS_MAX_CACHED_URIS = 16
JWKS_MAX_KEYS = 32


def _require_string_claim(payload: Mapping[str, Any], name: str, *, code: str = "ID_TOKEN_INVALID") -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise DeskPilotError(code, status=401)
    return value


def _require_unix_time(payload: Mapping[str, Any], name: str, *, required: bool) -> int | None:
    if name not in payload:
        if required:
            raise DeskPilotError("ID_TOKEN_INVALID", status=401)
        return None
    value = payload.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise DeskPilotError("ID_TOKEN_INVALID", status=401)
    return value


def _audience_values(claim: object) -> list[str]:
    if isinstance(claim, str) and claim:
        return [claim]
    if isinstance(claim, list) and claim and all(isinstance(item, str) and item for item in claim):
        return list(claim)
    raise DeskPilotError("ID_TOKEN_AUDIENCE_MISMATCH", status=401)


def _validate_authorized_party(payload: Mapping[str, Any], audiences: list[str], audience: str) -> None:
    azp = payload.get("azp")
    if len(audiences) > 1:
        if not isinstance(azp, str) or azp != audience:
            raise DeskPilotError("ID_TOKEN_AZP_INVALID", status=401)
        return
    if azp is None:
        return
    if not isinstance(azp, str) or azp != audience:
        raise DeskPilotError("ID_TOKEN_AZP_INVALID", status=401)


def verify_id_token(
    token: str,
    *,
    jwks: Mapping[str, Any],
    issuer: str,
    audience: str,
    nonce: str | None,
    now: int | None = None,
    leeway_seconds: int = 60,
) -> dict:
    header, payload, signature, signing_input = parse_jwt(token)
    alg = header.get("alg")
    if alg not in {"RS256", "ES256"}:
        raise DeskPilotError("ID_TOKEN_ALG_UNSUPPORTED", status=401)
    kid = header.get("kid")
    jwk = _select_jwk(jwks, str(kid) if kid else None, str(alg))
    _verify_signature(str(alg), jwk, signing_input, signature)

    current = int(time.time() if now is None else now)
    iss = _require_string_claim(payload, "iss", code="ID_TOKEN_ISSUER_MISMATCH")
    if iss != issuer:
        raise DeskPilotError("ID_TOKEN_ISSUER_MISMATCH", status=401)
    _require_string_claim(payload, "sub", code="IDENTITY_SUBJECT_REQUIRED")
    audiences = _audience_values(payload.get("aud"))
    if audience not in audiences:
        raise DeskPilotError("ID_TOKEN_AUDIENCE_MISMATCH", status=401)
    _validate_authorized_party(payload, audiences, audience)
    exp = _require_unix_time(payload, "exp", required=True)
    if exp is None or current > exp + leeway_seconds:
        raise DeskPilotError("ID_TOKEN_EXPIRED", status=401)
    issued = _require_unix_time(payload, "iat", required=False)
    if issued is not None and issued > current + leeway_seconds:
        raise DeskPilotError("ID_TOKEN_INVALID", status=401)
    if nonce is not None:
        token_nonce = payload.get("nonce")
        if not isinstance(token_nonce, str) or token_nonce != nonce:
            raise DeskPilotError("NONCE_MISMATCH", status=401)
    return payload


class StaticJwksProvider:
    def __init__(self, jwks: dict):
        self._jwks = jwks

    def get_jwks(self) -> dict:
        return self._jwks


class RemoteJwksProvider:
    def __init__(self, transport: HttpTransport, jwks_uri: str, *, timeout: float = 10.0):
        self.transport = transport
        self.jwks_uri = jwks_uri
        self.timeout = timeout
        self._cached: dict | None = None

    def get_jwks(self) -> dict:
        if self._cached is None:
            self._cached = fetch_jwks(self.transport, self.jwks_uri, timeout=self.timeout)
        return self._cached


class CachingJwksStore:
    """Bounded in-memory JWKS cache with TTL and one rotation refresh."""

    def __init__(
        self,
        transport: HttpTransport,
        *,
        timeout: float = 10.0,
        ttl_seconds: int = JWKS_CACHE_TTL_SECONDS,
        clock: Callable[[], int] | None = None,
    ):
        self.transport = transport
        self.timeout = timeout
        self.ttl_seconds = ttl_seconds
        self._clock = clock or (lambda: int(time.time()))
        self._lock = RLock()
        self._entries: dict[str, tuple[int, dict]] = {}

    def get_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> dict:
        now = int(self._clock())
        with self._lock:
            cached = self._entries.get(jwks_uri)
            if cached is not None and not force_refresh and now < cached[0]:
                return cached[1]
        payload = fetch_jwks(self.transport, jwks_uri, timeout=self.timeout)
        keys = payload.get("keys")
        if not isinstance(keys, list):
            raise DeskPilotError("JWKS_INVALID", status=502)
        bounded = {"keys": keys[:JWKS_MAX_KEYS]}
        with self._lock:
            if jwks_uri not in self._entries and len(self._entries) >= JWKS_MAX_CACHED_URIS:
                oldest = min(self._entries.items(), key=lambda item: item[1][0])[0]
                self._entries.pop(oldest, None)
            self._entries[jwks_uri] = (now + self.ttl_seconds, bounded)
        return bounded
