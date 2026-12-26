"""Pure stdlib OAuth 2.1 / PKCE (S256) core helpers for CrewStew.

Matches ``chat-relay/docs/oauth21-pkce-contract.md``:
- Mandatory PKCE ``S256`` (``plain`` is rejected).
- Exact-match ``redirect_uri`` validation (no wildcards, no fragments, no userinfo).
- Least-privilege scope validation (``relay:read|send|signal|admin``) with client
  policy enforcement including default scope validation.
- Digest-only ``SHA-256`` token storage with constant-time ``hmac.compare_digest``.
- Refresh-token rotation with client binding checked before reuse revocation.
- Immediate removal of superseded access-token digests on rotation and revocation.
- Bounded active code/family indexes, bounded per-family refresh replay history,
  and absolute refresh-family lifetime cap with fail-closed capacity behavior
  (purging expired entries first; never silently dropping active/unexpired
  replay markers).
- Thread-safe in-memory tracker; NOT yet wired to HTTP.

Prerequisites before HTTP enablement:
- Server-derived client registry policy (never trust caller-supplied
  ``registered_redirect_uris``, ``allowed_scopes``, or ``allow_admin``).
- Durable atomic restart persistence (temp file + ``fsync`` + atomic replace,
  ``0600`` owner-only mode, ``O_NOFOLLOW | O_CLOEXEC``, ``S_ISREG``, strict
  RFC 8259 JSON with ``allow_nan=False``) preserving rotated-refresh replay
  tombstones and ``revoked`` state through ``absolute_expires_at`` across
  process restarts.
- Single-use authorization-code exchange and refresh-token rotation executed
  inside an atomic durable transaction before returning issued tokens.
- Zero network calls, zero external dependencies, zero plaintext tokens persisted.
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlsplit

ALLOWED_SCOPES: frozenset[str] = frozenset(
    {"relay:read", "relay:send", "relay:signal", "relay:admin"}
)
DEFAULT_SCOPES: tuple[str, ...] = ("relay:read",)
ADMIN_SCOPE = "relay:admin"

DEFAULT_AUTH_CODE_TTL_S = 60.0
DEFAULT_ACCESS_TOKEN_TTL_S = 900.0
DEFAULT_REFRESH_TOKEN_TTL_S = 86400.0
DEFAULT_MAX_FAMILY_LIFETIME_S = 7 * 86400.0
DEFAULT_MAX_ROTATIONS_PER_FAMILY = 64
DEFAULT_MAX_ACTIVE_CODES = 1024
DEFAULT_MAX_ACTIVE_FAMILIES = 1024

_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class OAuthError(ValueError):
    """Structured OAuth 2.1 validation or state error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class TokenPair:
    """Issued OAuth 2.1 bearer + refresh token pair (returned once, never stored plaintext).

    ``access_token`` and ``refresh_token`` are excluded from ``repr()`` as
    defense-in-depth so secrets do not leak into tracebacks or structured logs.
    """

    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    scopes: tuple[str, ...]
    expires_in: int
    family_id: str
    token_type: str = "Bearer"


@dataclass
class _AuthCodeRecord:
    client_id: str
    redirect_uri: str
    code_challenge: str
    scopes: tuple[str, ...]
    expires_at: float
    used: bool = False


@dataclass
class _TokenFamily:
    family_id: str
    client_id: str
    scopes: tuple[str, ...]
    created_at: float
    absolute_expires_at: float
    active_access_sha256: str
    access_expires_at: float
    active_refresh_sha256: str
    refresh_expires_at: float
    rotated_refresh_sha256s: set[str]
    revoked: bool = False
    reuse_detected: bool = False


def _validate_finite_positive(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OAuthError("invalid_request", f"{name} must be a positive finite number")
    out = float(value)
    if not math.isfinite(out) or out <= 0:
        raise OAuthError("invalid_request", f"{name} must be a positive finite number")
    return out


def _validate_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise OAuthError("invalid_request", f"{name} must be a positive integer")
    return value


def _validate_clock_value(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OAuthError("invalid_clock", "clock must return a finite number")
    out = float(value)
    if not math.isfinite(out):
        raise OAuthError("invalid_clock", "clock must return a finite number")
    return out


def _b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def generate_code_verifier(nbytes: int = 48) -> str:
    """Generate an RFC 7636 PKCE code verifier (43-128 URL-safe chars)."""
    if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes < 32 or nbytes > 96:
        raise OAuthError("invalid_request", "nbytes must be an int between 32 and 96")
    verifier = secrets.token_urlsafe(nbytes)
    if not _PKCE_VERIFIER_RE.match(verifier):
        raise OAuthError("server_error", "generated verifier violated RFC 7636 charset")
    return verifier


def derive_code_challenge(code_verifier: str, method: str = "S256") -> str:
    """Derive a mandatory PKCE ``S256`` code challenge from ``code_verifier``."""
    if method != "S256":
        raise OAuthError("invalid_request", "only code_challenge_method='S256' is allowed")
    if not isinstance(code_verifier, str) or not _PKCE_VERIFIER_RE.match(code_verifier):
        raise OAuthError("invalid_grant", "code_verifier must match RFC 7636 [43..128] chars")
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url_no_pad(digest)


def verify_code_challenge(
    code_verifier: str,
    expected_challenge: str,
    method: str = "S256",
) -> bool:
    """Constant-time PKCE ``S256`` verifier check (returns False on ``plain`` or malformed input)."""
    if method != "S256":
        return False
    if not isinstance(code_verifier, str) or not _PKCE_VERIFIER_RE.match(code_verifier):
        return False
    if not isinstance(expected_challenge, str) or not _PKCE_CHALLENGE_RE.match(expected_challenge):
        return False
    computed = derive_code_challenge(code_verifier, method="S256")
    return hmac.compare_digest(computed, expected_challenge)


def _normalize_allowed_scopes(allowed: Iterable[str] | None) -> frozenset[str]:
    if allowed is None:
        return ALLOWED_SCOPES
    if isinstance(allowed, (str, bytes)) or not isinstance(allowed, Iterable):
        raise OAuthError("invalid_scope", "allowed scopes must be an iterable of scope strings")
    items = list(allowed)
    for item in items:
        if not isinstance(item, str) or not item or item != item.strip():
            raise OAuthError("invalid_scope", "allowed scope entries must be non-empty trimmed strings")
    permitted = frozenset(items)
    if not permitted:
        raise OAuthError("invalid_scope", "allowed scopes must not be empty")
    if not permitted.issubset(ALLOWED_SCOPES):
        unknown_allowed = sorted(permitted - ALLOWED_SCOPES)
        raise OAuthError("invalid_scope", f"unknown allowed scopes: {', '.join(unknown_allowed)}")
    return permitted


def validate_scopes(
    requested: Iterable[str] | str | None,
    *,
    allowed: Iterable[str] | None = None,
    allow_admin: bool = False,
) -> tuple[str, ...]:
    """Validate and normalize least-privilege OAuth scopes against client policy."""
    permitted = _normalize_allowed_scopes(allowed)

    if requested is None:
        if not set(DEFAULT_SCOPES).issubset(permitted):
            missing = ", ".join(sorted(set(DEFAULT_SCOPES) - permitted))
            raise OAuthError(
                "invalid_scope",
                f"default scope not permitted by client policy: {missing}",
            )
        return DEFAULT_SCOPES

    if isinstance(requested, str):
        raw_items = [part for part in requested.split(" ") if part]
    elif isinstance(requested, (list, tuple, set, frozenset)):
        raw_items = list(requested)
    else:
        raise OAuthError("invalid_scope", "scopes must be a space-delimited string or iterable")

    if not raw_items:
        raise OAuthError("invalid_scope", "at least one scope is required")

    normalized: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str) or not item or item != item.strip():
            raise OAuthError("invalid_scope", "scope entries must be non-empty trimmed strings")
        if item not in ALLOWED_SCOPES or item not in permitted:
            raise OAuthError("invalid_scope", f"scope not permitted: {item}")
        if item == ADMIN_SCOPE and not allow_admin:
            raise OAuthError("invalid_scope", "relay:admin requires explicit allow_admin=True")
        normalized.add(item)
    return tuple(sorted(normalized))


def validate_redirect_uri(uri: str, registered_uris: Iterable[str]) -> str:
    """Validate an exact-match OAuth 2.1 ``redirect_uri`` (no wildcards, fragments, or userinfo)."""
    if not isinstance(uri, str) or not uri or "*" in uri or "#" in uri:
        raise OAuthError("invalid_redirect_uri", "redirect_uri must not be empty or contain '*' or '#'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in uri):
        raise OAuthError("invalid_redirect_uri", "redirect_uri must not contain whitespace or control chars")
    if isinstance(registered_uris, (str, bytes)) or not isinstance(registered_uris, Iterable):
        raise OAuthError("invalid_redirect_uri", "registered_uris must be an iterable of exact URI strings")
    registered_set: set[str] = set()
    for entry in registered_uris:
        if not isinstance(entry, str) or not entry:
            raise OAuthError("invalid_redirect_uri", "registered_uris entries must be non-empty strings")
        registered_set.add(entry)
    if not registered_set:
        raise OAuthError("invalid_redirect_uri", "registered_uris must not be empty")
    parsed = urlsplit(uri)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise OAuthError("invalid_redirect_uri", "redirect_uri must be an absolute https or loopback http URI")
    if parsed.username is not None or parsed.password is not None:
        raise OAuthError("invalid_redirect_uri", "redirect_uri must not contain userinfo")
    if parsed.scheme == "http" and parsed.hostname.lower() not in _LOOPBACK_HOSTS:
        raise OAuthError("invalid_redirect_uri", "plain http redirect_uri is allowed only for loopback hosts")
    if uri not in registered_set:
        raise OAuthError("invalid_redirect_uri", "redirect_uri does not exactly match a registered URI")
    return uri


def hash_token_sha256(token: str) -> str:
    """Return lowercase hex ``SHA-256`` digest for an opaque token."""
    if not isinstance(token, str) or not token:
        raise OAuthError("invalid_token", "token must be a non-empty string")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_token_digest(token: str, expected_sha256: str) -> bool:
    """Verify an opaque token against its stored ``SHA-256`` hex digest in constant time."""
    if not isinstance(token, str) or not token:
        return False
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.match(expected_sha256):
        return False
    computed = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return hmac.compare_digest(computed, expected_sha256)


class OAuthTokenFamilyTracker:
    """Thread-safe, in-memory OAuth 2.1 auth-code & refresh-token rotation/reuse tracker.

    Stores only ``SHA-256`` digests of authorization codes, access tokens, and
    refresh tokens. Presenting an already-rotated refresh token with matching
    ``client_id`` triggers reuse detection, revokes the entire token family, and
    removes its active access-token digest immediately.

    Retention & capacity invariants:
    - Superseded access-token digests are removed from ``_access_index``
      immediately upon refresh rotation, reuse revocation, expiry revocation,
      or explicit ``revoke_family()``.
    - Every token family has an immutable ``absolute_expires_at``
      (``created_at + max_family_lifetime_s``); refresh rotations never extend
      a family past that hard cap.
    - Active code count, active family count, and per-family rotated refresh
      replay markers are strictly bounded. Expired/used entries are purged
      atomically first; if capacity is still full, new issuance/rotation fails
      closed without silently dropping active families or unexpired replay
      markers.

    Note: This module is a pure stdlib in-memory core (not wired to HTTP).
    Before enabling live OAuth endpoints, integrate server-side client registry
    policy (never trusting caller-supplied ``registered_redirect_uris``,
    ``allowed_scopes``, or ``allow_admin``) and durable restart-safe atomic
    persistence with replay tombstones retained through ``absolute_expires_at``.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        access_ttl_s: float = DEFAULT_ACCESS_TOKEN_TTL_S,
        refresh_ttl_s: float = DEFAULT_REFRESH_TOKEN_TTL_S,
        max_family_lifetime_s: float = DEFAULT_MAX_FAMILY_LIFETIME_S,
        max_rotations_per_family: int = DEFAULT_MAX_ROTATIONS_PER_FAMILY,
        max_active_codes: int = DEFAULT_MAX_ACTIVE_CODES,
        max_active_families: int = DEFAULT_MAX_ACTIVE_FAMILIES,
    ) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._access_ttl_s = _validate_finite_positive(access_ttl_s, "access_ttl_s")
        self._refresh_ttl_s = _validate_finite_positive(refresh_ttl_s, "refresh_ttl_s")
        self._max_family_lifetime_s = _validate_finite_positive(
            max_family_lifetime_s, "max_family_lifetime_s"
        )
        self._max_rotations_per_family = _validate_positive_int(
            max_rotations_per_family, "max_rotations_per_family"
        )
        self._max_active_codes = _validate_positive_int(max_active_codes, "max_active_codes")
        self._max_active_families = _validate_positive_int(
            max_active_families, "max_active_families"
        )
        self._lock = threading.Lock()
        self._codes: dict[str, _AuthCodeRecord] = {}
        self._families: dict[str, _TokenFamily] = {}
        self._refresh_index: dict[str, str] = {}
        self._access_index: dict[str, str] = {}

    def _now(self) -> float:
        return _validate_clock_value(self._clock())

    def _remove_active_access_index_unlocked(self, family: _TokenFamily) -> None:
        if family.active_access_sha256:
            if self._access_index.get(family.active_access_sha256) == family.family_id:
                del self._access_index[family.active_access_sha256]

    def _revoke_family_unlocked(self, family: _TokenFamily, *, reuse_detected: bool = False) -> None:
        family.revoked = True
        if reuse_detected:
            family.reuse_detected = True
        self._remove_active_access_index_unlocked(family)

    def _purge_expired_unlocked(self, now: float) -> dict[str, int]:
        expired_codes = [
            digest for digest, rec in self._codes.items()
            if rec.used or now >= rec.expires_at
        ]
        for digest in expired_codes:
            del self._codes[digest]

        # Retain families (including rotated-refresh replay history and revoked state)
        # through absolute_expires_at so purge_expired() never drops replay tombstones
        # early and never invalidates an access token that verify_access_token() still
        # accepts at the same clock timestamp (e.g. when access_ttl_s > refresh_ttl_s).
        expired_families = [
            fid for fid, fam in self._families.items()
            if now >= fam.absolute_expires_at
        ]
        for fid in expired_families:
            fam = self._families.pop(fid)
            self._remove_active_access_index_unlocked(fam)
            self._refresh_index.pop(fam.active_refresh_sha256, None)
            for old_rt in fam.rotated_refresh_sha256s:
                self._refresh_index.pop(old_rt, None)

        # Drop stale or expired access-token index entries; only remove entries that
        # verify_access_token() already rejects at `now`.
        stale_access = [
            digest for digest, fid in self._access_index.items()
            if fid not in self._families
            or self._families[fid].revoked
            or not hmac.compare_digest(digest, self._families[fid].active_access_sha256)
            or now >= self._families[fid].access_expires_at
            or now >= self._families[fid].absolute_expires_at
        ]
        for digest in stale_access:
            del self._access_index[digest]

        return {
            "purged_codes": len(expired_codes),
            "purged_families": len(expired_families),
            "purged_stale_access": len(stale_access),
        }

    def purge_expired(self) -> dict[str, int]:
        """Remove used/expired authorization codes, families past absolute_expires_at, and stale/expired access indexes."""
        with self._lock:
            return self._purge_expired_unlocked(self._now())

    def index_stats(self) -> dict[str, int]:
        """Return redacted in-memory index sizes and configured bounds (zero tokens, zero hashes)."""
        with self._lock:
            return {
                "active_codes": len(self._codes),
                "active_families": len(self._families),
                "access_index_size": len(self._access_index),
                "refresh_index_size": len(self._refresh_index),
                "max_active_codes": self._max_active_codes,
                "max_active_families": self._max_active_families,
                "max_rotations_per_family": self._max_rotations_per_family,
            }

    def issue_authorization_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        registered_redirect_uris: Iterable[str],
        code_challenge: str,
        code_challenge_method: str = "S256",
        scopes: Iterable[str] | str | None = None,
        allowed_scopes: Iterable[str] | None = None,
        allow_admin: bool = False,
        ttl_s: float = DEFAULT_AUTH_CODE_TTL_S,
    ) -> str:
        """Issue a single-use authorization code bound to client, redirect URI, PKCE S256, and scopes.

        Callers integrating HTTP endpoints MUST supply ``registered_redirect_uris``,
        ``allowed_scopes``, and ``allow_admin`` from authenticated server-side
        client/principal policy, never from untrusted request input.
        """
        if not isinstance(client_id, str) or not client_id.strip():
            raise OAuthError("invalid_client", "client_id must be a non-empty string")
        if code_challenge_method != "S256":
            raise OAuthError("invalid_request", "only code_challenge_method='S256' is allowed")
        if not isinstance(code_challenge, str) or not _PKCE_CHALLENGE_RE.match(code_challenge):
            raise OAuthError("invalid_request", "code_challenge must be a 43-char base64url S256 digest")

        exact_redirect = validate_redirect_uri(redirect_uri, registered_redirect_uris)
        norm_scopes = validate_scopes(scopes, allowed=allowed_scopes, allow_admin=allow_admin)
        code_ttl = _validate_finite_positive(ttl_s, "ttl_s")

        raw_code = secrets.token_urlsafe(32)
        code_digest = hash_token_sha256(raw_code)
        with self._lock:
            now = self._now()
            self._purge_expired_unlocked(now)
            if len(self._codes) >= self._max_active_codes:
                raise OAuthError(
                    "server_error",
                    "active authorization code capacity exceeded",
                )
            self._codes[code_digest] = _AuthCodeRecord(
                client_id=client_id.strip(),
                redirect_uri=exact_redirect,
                code_challenge=code_challenge,
                scopes=norm_scopes,
                expires_at=now + code_ttl,
            )
        return raw_code

    def exchange_authorization_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> TokenPair:
        """Atomically exchange a single-use authorization code with PKCE S256 verification."""
        if not isinstance(code, str) or not code:
            raise OAuthError("invalid_grant", "authorization code is required")
        code_digest = hash_token_sha256(code)
        with self._lock:
            record = self._codes.get(code_digest)
            if record is None:
                raise OAuthError("invalid_grant", "unknown authorization code")
            if record.used:
                raise OAuthError("invalid_grant", "authorization code already used")
            now = self._now()
            if now >= record.expires_at:
                record.used = True
                raise OAuthError("invalid_grant", "authorization code expired")
            # Purge expired families before checking active family capacity.
            self._purge_expired_unlocked(now)
            # Re-verify record presence in case clock edge purged it above.
            if code_digest not in self._codes:
                raise OAuthError("invalid_grant", "authorization code expired")
            if len(self._families) >= self._max_active_families:
                raise OAuthError(
                    "server_error",
                    "active token family capacity exceeded",
                )
            # Mark single-use before grant checks so failed replays cannot brute-force.
            record.used = True
            if not isinstance(client_id, str) or not hmac.compare_digest(client_id.strip(), record.client_id):
                raise OAuthError("invalid_grant", "client_id mismatch")
            if not isinstance(redirect_uri, str) or not hmac.compare_digest(redirect_uri, record.redirect_uri):
                raise OAuthError("invalid_grant", "redirect_uri mismatch")
            if not verify_code_challenge(code_verifier, record.code_challenge, method="S256"):
                raise OAuthError("invalid_grant", "PKCE S256 verification failed")

            family_id = f"fam_{secrets.token_urlsafe(12)}"
            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            access_digest = hash_token_sha256(access_token)
            refresh_digest = hash_token_sha256(refresh_token)
            absolute_expires_at = now + self._max_family_lifetime_s
            access_expires_at = min(now + self._access_ttl_s, absolute_expires_at)
            refresh_expires_at = min(now + self._refresh_ttl_s, absolute_expires_at)

            family = _TokenFamily(
                family_id=family_id,
                client_id=record.client_id,
                scopes=record.scopes,
                created_at=now,
                absolute_expires_at=absolute_expires_at,
                active_access_sha256=access_digest,
                access_expires_at=access_expires_at,
                active_refresh_sha256=refresh_digest,
                refresh_expires_at=refresh_expires_at,
                rotated_refresh_sha256s=set(),
            )
            self._families[family_id] = family
            self._access_index[access_digest] = family_id
            self._refresh_index[refresh_digest] = family_id
            expires_in = max(0, int(access_expires_at - now))
            return TokenPair(
                access_token=access_token,
                refresh_token=refresh_token,
                scopes=record.scopes,
                expires_in=expires_in,
                family_id=family_id,
            )

    def rotate_refresh_token(self, *, refresh_token: str, client_id: str) -> TokenPair:
        """Atomically rotate a refresh token; presenting a rotated token revokes the family.

        ``client_id`` binding is verified before any reuse-revocation side effect so
        an unbound wrong-client caller cannot revoke another client's active family.
        Superseded access-token digests are removed immediately on rotation or
        revocation. Expired families are purged before capacity rejection, and
        unexpired replay markers are never dropped.
        """
        if not isinstance(refresh_token, str) or not refresh_token:
            raise OAuthError("invalid_grant", "refresh_token is required")
        refresh_digest = hash_token_sha256(refresh_token)
        with self._lock:
            family_id = self._refresh_index.get(refresh_digest)
            if family_id is None:
                raise OAuthError("invalid_grant", "unknown refresh_token")
            family = self._families[family_id]

            if not isinstance(client_id, str) or not hmac.compare_digest(client_id.strip(), family.client_id):
                raise OAuthError("invalid_grant", "client_id mismatch")
            if refresh_digest in family.rotated_refresh_sha256s:
                self._revoke_family_unlocked(family, reuse_detected=True)
                raise OAuthError("refresh_token_reused", "rotated refresh token reused; family revoked")
            if family.revoked:
                self._remove_active_access_index_unlocked(family)
                raise OAuthError("invalid_grant", "token family is revoked")
            now = self._now()
            if now >= family.refresh_expires_at or now >= family.absolute_expires_at:
                self._revoke_family_unlocked(family)
                raise OAuthError("invalid_grant", "refresh_token expired")
            if not hmac.compare_digest(refresh_digest, family.active_refresh_sha256):
                self._revoke_family_unlocked(family, reuse_detected=True)
                raise OAuthError("refresh_token_reused", "refresh token mismatch; family revoked")
            if len(family.rotated_refresh_sha256s) >= self._max_rotations_per_family:
                raise OAuthError(
                    "invalid_grant",
                    "refresh family rotation limit reached; re-authenticate",
                )

            old_access_digest = family.active_access_sha256
            old_refresh_digest = family.active_refresh_sha256
            family.rotated_refresh_sha256s.add(old_refresh_digest)

            new_access = secrets.token_urlsafe(32)
            new_refresh = secrets.token_urlsafe(32)
            new_access_digest = hash_token_sha256(new_access)
            new_refresh_digest = hash_token_sha256(new_refresh)

            # Remove superseded access-token digest immediately so live families
            # never retain rotated-out bearer indexes.
            if self._access_index.get(old_access_digest) == family_id:
                del self._access_index[old_access_digest]

            family.active_access_sha256 = new_access_digest
            family.access_expires_at = min(now + self._access_ttl_s, family.absolute_expires_at)
            family.active_refresh_sha256 = new_refresh_digest
            family.refresh_expires_at = min(now + self._refresh_ttl_s, family.absolute_expires_at)

            self._access_index[new_access_digest] = family_id
            self._refresh_index[new_refresh_digest] = family_id
            expires_in = max(0, int(family.access_expires_at - now))
            return TokenPair(
                access_token=new_access,
                refresh_token=new_refresh,
                scopes=family.scopes,
                expires_in=expires_in,
                family_id=family_id,
            )

    def verify_access_token(
        self,
        access_token: str,
        *,
        required_scopes: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Verify an active opaque bearer access token and optional required scopes."""
        if not isinstance(access_token, str) or not access_token:
            raise OAuthError("invalid_token", "access_token is required")
        digest = hash_token_sha256(access_token)
        with self._lock:
            family_id = self._access_index.get(digest)
            if family_id is None:
                raise OAuthError("invalid_token", "unknown access_token")
            family = self._families[family_id]
            if family.revoked:
                self._remove_active_access_index_unlocked(family)
                raise OAuthError("invalid_token", "token family is revoked")
            if not hmac.compare_digest(digest, family.active_access_sha256):
                raise OAuthError("invalid_token", "access_token has been superseded")
            now = self._now()
            if now >= family.access_expires_at or now >= family.absolute_expires_at:
                raise OAuthError("invalid_token", "access_token expired")
            if required_scopes is not None:
                req = set(validate_scopes(required_scopes, allow_admin=True))
                if not req.issubset(set(family.scopes)):
                    missing = sorted(req - set(family.scopes))
                    raise OAuthError("insufficient_scope", f"missing scopes: {', '.join(missing)}")
            return {
                "family_id": family.family_id,
                "client_id": family.client_id,
                "scopes": family.scopes,
            }

    def revoke_family(self, family_id: str) -> bool:
        """Explicitly revoke a token family by ID and remove its active access index."""
        with self._lock:
            family = self._families.get(family_id)
            if family is None:
                return False
            self._revoke_family_unlocked(family)
            return True

    def family_status(self, family_id: str) -> dict[str, Any]:
        """Return a redacted summary for a token family (zero tokens, zero hashes)."""
        with self._lock:
            family = self._families.get(family_id)
            if family is None:
                raise OAuthError("invalid_grant", "unknown family_id")
            return {
                "family_id": family.family_id,
                "client_id": family.client_id,
                "scopes": family.scopes,
                "revoked": family.revoked,
                "reuse_detected": family.reuse_detected,
                "rotated_count": len(family.rotated_refresh_sha256s),
                "max_rotations": self._max_rotations_per_family,
                "absolute_expires_at": family.absolute_expires_at,
            }
