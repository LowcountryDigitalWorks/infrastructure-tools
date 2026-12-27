"""Durable atomic OAuth 2.1 store & server-derived client policy registry.

Zero external dependencies (Python 3.11+ stdlib only). Matches repository
persistence and fail-closed patterns from ``receiver_correlation.py`` and
``posix_open_safe.py``:

- Server-derived client registry (``client_id``, ``redirect_uris``,
  ``allowed_scopes``, ``allow_admin``, ``policy_version``). Issuance NEVER
  accepts caller-supplied redirect allowlists, scope allowlists, or admin
  booleans.
- Policy generation binding: every issued authorization code and token family
  binds the client's server-derived ``policy_version``. Calling
  ``register_client(..., replace=True)`` increments ``policy_version`` and
  explicitly invalidates prior grants (marks prior codes used and revokes
  prior token families while retaining refresh replay history through
  ``absolute_expires_at``). ``exchange_authorization_code()``,
  ``rotate_refresh_token()``, and ``verify_access_token()`` all recheck the
  current client policy and generation.
- Digest-only persistence (schema ``crewstew-oauth-store-v2``): stores ONLY
  lowercase 64-char ``SHA-256`` hex digests of authorization codes, access
  tokens, and refresh tokens. Plaintext secrets are never written to disk.
- Atomic durable writes via ``atomic_write_bytes(..., mode=0o600,
  refuse_symlink=True, fsync_dir_after=True)`` serialized with
  ``advisory_file_lock(..., mode=0o600)``.
- Symlink/non-regular/widened-permission (``0o077``) refusal on load using
  ``O_NOFOLLOW | O_CLOEXEC`` and ``os.fstat()``.
- Strict RFC 8259 JSON (duplicate-key rejection, non-finite constant
  rejection, ``allow_nan=False``) and fail-closed schema/unknown-field/capacity
  validation.
- Explicit ``bootstrapped`` marker distinguishing first-time bootstrap from a
  missing previously initialized store (fails closed if a previously initialized
  store disappears or lacks its bootstrap marker).
- Persists explicit ``access_active`` status per family AND rebuilds
  ``_access_index`` using the current wall clock sampled inside the acquired
  lock so purged expired access tokens never reappear after reload.
- Single-use authorization-code exchange, refresh-token rotation, reuse
  revocation, and explicit family revocation execute inside atomic durable
  transactions so state survives process restarts identically.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Any

from oauth_pkce import (
    ADMIN_SCOPE,
    DEFAULT_ACCESS_TOKEN_TTL_S,
    DEFAULT_AUTH_CODE_TTL_S,
    DEFAULT_MAX_ACTIVE_CODES,
    DEFAULT_MAX_ACTIVE_FAMILIES,
    DEFAULT_MAX_FAMILY_LIFETIME_S,
    DEFAULT_MAX_ROTATIONS_PER_FAMILY,
    DEFAULT_REFRESH_TOKEN_TTL_S,
    OAuthError,
    TokenPair,
    _AuthCodeRecord,
    _PKCE_CHALLENGE_RE,
    _SHA256_HEX_RE,
    _TokenFamily,
    _normalize_allowed_scopes,
    _validate_clock_value,
    _validate_finite_positive,
    _validate_positive_int,
    hash_token_sha256,
    validate_redirect_uri,
    validate_scopes,
    verify_code_challenge,
)
from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay_common import RelayError

OAUTH_STORE_SCHEMA = "crewstew-oauth-store-v2"
DEFAULT_MAX_CLIENTS = 256
DEFAULT_LOCK_TIMEOUT_S = 5.0

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "bootstrapped",
        "updated_at",
        "access_ttl_s",
        "refresh_ttl_s",
        "max_family_lifetime_s",
        "max_rotations_per_family",
        "max_active_codes",
        "max_active_families",
        "max_clients",
        "clients",
        "codes",
        "families",
    }
)
_POLICY_KEYS = frozenset(
    {"client_id", "redirect_uris", "allowed_scopes", "allow_admin", "policy_version"}
)
_CODE_KEYS = frozenset(
    {
        "client_id",
        "redirect_uri",
        "code_challenge",
        "scopes",
        "expires_at",
        "used",
        "policy_version",
    }
)
_FAMILY_KEYS = frozenset(
    {
        "family_id",
        "client_id",
        "scopes",
        "created_at",
        "absolute_expires_at",
        "active_access_sha256",
        "access_expires_at",
        "access_active",
        "active_refresh_sha256",
        "refresh_expires_at",
        "rotated_refresh_sha256s",
        "revoked",
        "reuse_detected",
        "policy_version",
    }
)
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-:]{0,127}$")


class _PersistAndRaise(Exception):
    """Internal sentinel: persist mutated state atomically, then raise ``exc``."""

    def __init__(self, exc: OAuthError) -> None:
        super().__init__(str(exc))
        self.exc = exc


@dataclass(frozen=True)
class ClientPolicy:
    """Server-derived OAuth 2.1 client policy persisted in the registry."""

    client_id: str
    redirect_uris: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    allow_admin: bool = False
    policy_version: int = 1


@dataclass
class _StoreState:
    clients: dict[str, ClientPolicy]
    codes: dict[str, _AuthCodeRecord]
    families: dict[str, _TokenFamily]
    access_index: dict[str, str]
    refresh_index: dict[str, str]
    code_policy_versions: dict[str, int] = field(default_factory=dict)
    family_policy_versions: dict[str, int] = field(default_factory=dict)
    family_access_active: dict[str, bool] = field(default_factory=dict)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise OAuthError("corrupt_state", f"duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_nonfinite_constant(token: str) -> Any:
    raise OAuthError("corrupt_state", f"non-finite JSON constant rejected: {token}")


def _validate_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OAuthError("corrupt_state", f"{name} must be a finite number")
    out = float(value)
    if not math.isfinite(out):
        raise OAuthError("corrupt_state", f"{name} must be a finite number")
    return out


def _validate_client_id(value: Any) -> str:
    if type(value) is not str or not _CLIENT_ID_RE.match(value):
        raise OAuthError("invalid_client", "client_id must be a valid ASCII identifier")
    return value


def _validate_digest_hex(value: Any, name: str) -> str:
    if type(value) is not str or not _SHA256_HEX_RE.match(value):
        raise OAuthError("corrupt_state", f"{name} must be a 64-char lowercase SHA-256 hex digest")
    return value


def _validate_exact_keys(mapping: Any, expected: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(mapping, dict):
        raise OAuthError("corrupt_state", f"{label} must be a JSON object")
    keys = set(mapping.keys())
    unknown = sorted(keys - expected)
    if unknown:
        raise OAuthError("corrupt_state", f"unknown {label} fields: {', '.join(unknown)}")
    missing = sorted(expected - keys)
    if missing:
        raise OAuthError("corrupt_state", f"missing {label} fields: {', '.join(missing)}")
    return mapping


def _build_client_policy(
    *,
    client_id: str,
    redirect_uris: Iterable[str],
    allowed_scopes: Iterable[str],
    allow_admin: bool = False,
    policy_version: int = 1,
) -> ClientPolicy:
    cid = _validate_client_id(client_id)
    if type(allow_admin) is not bool:
        raise OAuthError("invalid_client", "allow_admin must be a boolean")
    if type(policy_version) is not int or policy_version <= 0:
        raise OAuthError("corrupt_state", "policy_version must be a positive integer")
    if isinstance(redirect_uris, (str, bytes)) or not isinstance(redirect_uris, Iterable):
        raise OAuthError("invalid_redirect_uri", "redirect_uris must be an iterable of exact URI strings")
    raw_uris = list(redirect_uris)
    if not raw_uris:
        raise OAuthError("invalid_redirect_uri", "redirect_uris must not be empty")
    seen_uris: set[str] = set()
    for uri in raw_uris:
        if type(uri) is not str or not uri:
            raise OAuthError("invalid_redirect_uri", "redirect_uris entries must be non-empty strings")
        if uri in seen_uris:
            raise OAuthError("invalid_redirect_uri", "duplicate redirect_uri in client policy")
        validate_redirect_uri(uri, [uri])
        seen_uris.add(uri)

    norm_allowed = _normalize_allowed_scopes(allowed_scopes)
    if ADMIN_SCOPE in norm_allowed and not allow_admin:
        raise OAuthError("invalid_scope", "relay:admin in allowed_scopes requires allow_admin=True")
    return ClientPolicy(
        client_id=cid,
        redirect_uris=tuple(sorted(seen_uris)),
        allowed_scopes=tuple(sorted(norm_allowed)),
        allow_admin=allow_admin,
        policy_version=policy_version,
    )


def _read_regular_private_bytes(path: Path) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == 40:  # ELOOP
            raise OAuthError("corrupt_state", "symlink refused for OAuth store") from exc
        raise OAuthError("corrupt_state", "failed to open OAuth store") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OAuthError("corrupt_state", "non-regular file refused for OAuth store")
        if os.name == "posix" and (stat.S_IMODE(st.st_mode) & 0o077):
            raise OAuthError("corrupt_state", "widened permissions refused for OAuth store (require 0600)")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


def _scopes_allowed_by_policy(scopes: tuple[str, ...], policy: ClientPolicy) -> bool:
    allowed = set(policy.allowed_scopes)
    if ADMIN_SCOPE in scopes and not policy.allow_admin:
        return False
    return set(scopes).issubset(allowed)


class DurableOAuthStore:
    """Thread-safe, process-restart-safe durable OAuth 2.1 / PKCE (S256) store.

    All auth-code issuance relies exclusively on the persisted server-derived
    ``ClientPolicy`` registry. Token exchanges, refresh rotations, reuse
    revocations, and explicit revocations persist atomically with ``0600``
    permissions before returning.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] | None = None,
        access_ttl_s: float = DEFAULT_ACCESS_TOKEN_TTL_S,
        refresh_ttl_s: float = DEFAULT_REFRESH_TOKEN_TTL_S,
        max_family_lifetime_s: float = DEFAULT_MAX_FAMILY_LIFETIME_S,
        max_rotations_per_family: int = DEFAULT_MAX_ROTATIONS_PER_FAMILY,
        max_active_codes: int = DEFAULT_MAX_ACTIVE_CODES,
        max_active_families: int = DEFAULT_MAX_ACTIVE_FAMILIES,
        max_clients: int = DEFAULT_MAX_CLIENTS,
        lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
        bootstrap: bool = False,
    ) -> None:
        self._path = Path(path)
        self._clock: Callable[[], float] = clock or time.time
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
        self._max_clients = _validate_positive_int(max_clients, "max_clients")
        if (
            isinstance(lock_timeout_s, bool)
            or not isinstance(lock_timeout_s, (int, float))
            or not math.isfinite(lock_timeout_s)
            or lock_timeout_s < 0
        ):
            raise OAuthError("invalid_request", "lock_timeout_s must be a non-negative finite number")
        if type(bootstrap) is not bool:
            raise OAuthError("invalid_request", "bootstrap must be a boolean")
        self._lock_timeout_s = float(lock_timeout_s)
        self._thread_lock = threading.Lock()
        self._initialized = False

        if self._path.is_symlink():
            raise OAuthError("corrupt_state", "symlink refused for OAuth store")
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        if self._path.exists():
            with self._lock_context():
                now = self._now()
                self._load_unlocked(now)
            self._initialized = True
        elif lock_path.exists() and not bootstrap:
            raise OAuthError("corrupt_state", "previously initialized OAuth store is missing")
        elif bootstrap:
            with self._lock_context():
                now = self._now()
                self._save_unlocked(self._empty_state(), now)

    @property
    def path(self) -> Path:
        return self._path

    def _now(self) -> float:
        return round(_validate_clock_value(self._clock()), 6)

    def _lock_context(self):
        lock_path = self._path.with_name(f"{self._path.name}.lock")
        try:
            return advisory_file_lock(lock_path, mode=0o600, timeout_s=self._lock_timeout_s)
        except RelayError as exc:
            raise OAuthError("server_error", f"lock acquisition failed: {exc.code}") from exc

    def _empty_state(self) -> _StoreState:
        return _StoreState(
            clients={},
            codes={},
            families={},
            access_index={},
            refresh_index={},
            code_policy_versions={},
            family_policy_versions={},
            family_access_active={},
        )

    def _remove_active_access_index(self, state: _StoreState, family: _TokenFamily) -> None:
        state.family_access_active[family.family_id] = False
        if family.active_access_sha256:
            if state.access_index.get(family.active_access_sha256) == family.family_id:
                del state.access_index[family.active_access_sha256]

    def _revoke_family(
        self, state: _StoreState, family: _TokenFamily, *, reuse_detected: bool = False
    ) -> None:
        family.revoked = True
        if reuse_detected:
            family.reuse_detected = True
        self._remove_active_access_index(state, family)

    def _purge_expired(self, state: _StoreState, now: float) -> dict[str, int]:
        expired_codes = [
            digest for digest, rec in state.codes.items()
            if rec.used or now >= rec.expires_at
        ]
        for digest in expired_codes:
            del state.codes[digest]
            state.code_policy_versions.pop(digest, None)

        expired_families = [
            fid for fid, fam in state.families.items()
            if now >= fam.absolute_expires_at
        ]
        for fid in expired_families:
            fam = state.families.pop(fid)
            self._remove_active_access_index(state, fam)
            state.family_policy_versions.pop(fid, None)
            state.family_access_active.pop(fid, None)
            state.refresh_index.pop(fam.active_refresh_sha256, None)
            for old_rt in fam.rotated_refresh_sha256s:
                state.refresh_index.pop(old_rt, None)

        stale_access_count = 0
        for fid, fam in state.families.items():
            if not state.family_access_active.get(fid, False):
                continue
            if fam.revoked or now >= fam.access_expires_at or now >= fam.absolute_expires_at:
                state.family_access_active[fid] = False
                if state.access_index.get(fam.active_access_sha256) == fid:
                    del state.access_index[fam.active_access_sha256]
                stale_access_count += 1

        # Also clean any orphaned entries in access_index.
        orphaned = [
            digest for digest, fid in state.access_index.items()
            if fid not in state.families
            or state.families[fid].revoked
            or not state.family_access_active.get(fid, False)
            or not hmac.compare_digest(digest, state.families[fid].active_access_sha256)
            or now >= state.families[fid].access_expires_at
            or now >= state.families[fid].absolute_expires_at
        ]
        for digest in orphaned:
            del state.access_index[digest]
            stale_access_count += 1

        return {
            "purged_codes": len(expired_codes),
            "purged_families": len(expired_families),
            "purged_stale_access": stale_access_count,
        }

    def _deserialize_policy(self, key: str, raw: Any) -> ClientPolicy:
        obj = _validate_exact_keys(raw, _POLICY_KEYS, "client policy")
        cid = _validate_client_id(obj["client_id"])
        if cid != key:
            raise OAuthError("corrupt_state", "client policy key does not match client_id")
        return _build_client_policy(
            client_id=cid,
            redirect_uris=obj["redirect_uris"],
            allowed_scopes=obj["allowed_scopes"],
            allow_admin=obj["allow_admin"],
            policy_version=obj["policy_version"],
        )

    def _deserialize_code(self, digest: str, raw: Any) -> tuple[_AuthCodeRecord, int]:
        _validate_digest_hex(digest, "code_digest")
        obj = _validate_exact_keys(raw, _CODE_KEYS, "auth code record")
        cid = _validate_client_id(obj["client_id"])
        redirect_uri = obj["redirect_uri"]
        if type(redirect_uri) is not str or not redirect_uri:
            raise OAuthError("corrupt_state", "auth code redirect_uri invalid")
        validate_redirect_uri(redirect_uri, [redirect_uri])
        challenge = obj["code_challenge"]
        if type(challenge) is not str or not _PKCE_CHALLENGE_RE.match(challenge):
            raise OAuthError("corrupt_state", "auth code challenge invalid")
        scopes_raw = obj["scopes"]
        if not isinstance(scopes_raw, list):
            raise OAuthError("corrupt_state", "auth code scopes must be a list")
        scopes = validate_scopes(scopes_raw, allow_admin=True)
        expires_at = _validate_finite_float(obj["expires_at"], "code.expires_at")
        used = obj["used"]
        if type(used) is not bool:
            raise OAuthError("corrupt_state", "code.used must be a boolean")
        policy_version = obj["policy_version"]
        if type(policy_version) is not int or policy_version <= 0:
            raise OAuthError("corrupt_state", "code.policy_version must be a positive integer")
        return (
            _AuthCodeRecord(
                client_id=cid,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                scopes=scopes,
                expires_at=expires_at,
                used=used,
            ),
            policy_version,
        )

    def _deserialize_family(self, fid_key: str, raw: Any) -> tuple[_TokenFamily, int, bool]:
        obj = _validate_exact_keys(raw, _FAMILY_KEYS, "token family")
        fid = obj["family_id"]
        if type(fid) is not str or not fid or fid != fid_key:
            raise OAuthError("corrupt_state", "family_id key mismatch")
        cid = _validate_client_id(obj["client_id"])
        scopes_raw = obj["scopes"]
        if not isinstance(scopes_raw, list):
            raise OAuthError("corrupt_state", "family scopes must be a list")
        scopes = validate_scopes(scopes_raw, allow_admin=True)
        created_at = _validate_finite_float(obj["created_at"], "family.created_at")
        abs_exp = _validate_finite_float(obj["absolute_expires_at"], "family.absolute_expires_at")
        access_exp = _validate_finite_float(obj["access_expires_at"], "family.access_expires_at")
        refresh_exp = _validate_finite_float(obj["refresh_expires_at"], "family.refresh_expires_at")
        if abs_exp < created_at:
            raise OAuthError("corrupt_state", "family absolute_expires_at precedes created_at")
        if access_exp > abs_exp or refresh_exp > abs_exp:
            raise OAuthError("corrupt_state", "family token expiry exceeds absolute_expires_at")
        active_at = _validate_digest_hex(obj["active_access_sha256"], "active_access_sha256")
        active_rt = _validate_digest_hex(obj["active_refresh_sha256"], "active_refresh_sha256")
        access_active = obj["access_active"]
        if type(access_active) is not bool:
            raise OAuthError("corrupt_state", "family.access_active must be a boolean")
        rotated_raw = obj["rotated_refresh_sha256s"]
        if not isinstance(rotated_raw, list):
            raise OAuthError("corrupt_state", "rotated_refresh_sha256s must be a list")
        if len(rotated_raw) > self._max_rotations_per_family:
            raise OAuthError("corrupt_state", "rotated_refresh_sha256s exceeds configured capacity")
        rotated: set[str] = set()
        for entry in rotated_raw:
            d = _validate_digest_hex(entry, "rotated_refresh_sha256")
            if d in rotated:
                raise OAuthError("corrupt_state", "duplicate digest in rotated_refresh_sha256s")
            if d == active_rt:
                raise OAuthError("corrupt_state", "active_refresh_sha256 appears in rotated history")
            rotated.add(d)
        revoked = obj["revoked"]
        reuse_detected = obj["reuse_detected"]
        if type(revoked) is not bool or type(reuse_detected) is not bool:
            raise OAuthError("corrupt_state", "family revocation flags must be booleans")
        policy_version = obj["policy_version"]
        if type(policy_version) is not int or policy_version <= 0:
            raise OAuthError("corrupt_state", "family.policy_version must be a positive integer")
        return (
            _TokenFamily(
                family_id=fid,
                client_id=cid,
                scopes=scopes,
                created_at=created_at,
                absolute_expires_at=abs_exp,
                active_access_sha256=active_at,
                access_expires_at=access_exp,
                active_refresh_sha256=active_rt,
                refresh_expires_at=refresh_exp,
                rotated_refresh_sha256s=rotated,
                revoked=revoked,
                reuse_detected=reuse_detected,
            ),
            policy_version,
            access_active,
        )

    def _load_unlocked(self, now: float) -> _StoreState:
        if self._path.is_symlink():
            raise OAuthError("corrupt_state", "symlink refused for OAuth store")
        if not self._path.exists():
            if self._initialized:
                raise OAuthError("corrupt_state", "previously initialized OAuth store is missing")
            return self._empty_state()
        raw = _read_regular_private_bytes(self._path)
        try:
            doc = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_nonfinite_constant,
            )
        except OAuthError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OAuthError("corrupt_state", "invalid JSON in OAuth store") from exc

        doc = _validate_exact_keys(doc, _TOP_LEVEL_KEYS, "OAuth store")
        if doc["schema"] != OAUTH_STORE_SCHEMA:
            raise OAuthError("corrupt_state", "unsupported OAuth store schema")
        if doc["bootstrapped"] is not True:
            raise OAuthError("corrupt_state", "missing or invalid bootstrap marker in OAuth store")
        _validate_finite_float(doc["updated_at"], "updated_at")
        for field_name in ("access_ttl_s", "refresh_ttl_s", "max_family_lifetime_s"):
            _validate_finite_positive(doc[field_name], field_name)
        for field_name in (
            "max_rotations_per_family",
            "max_active_codes",
            "max_active_families",
            "max_clients",
        ):
            _validate_positive_int(doc[field_name], field_name)

        raw_clients = doc["clients"]
        raw_codes = doc["codes"]
        raw_families = doc["families"]
        if not isinstance(raw_clients, dict) or not isinstance(raw_codes, dict) or not isinstance(raw_families, dict):
            raise OAuthError("corrupt_state", "OAuth store collections must be JSON objects")

        if len(raw_clients) > self._max_clients:
            raise OAuthError("corrupt_state", "persisted client count exceeds capacity")
        if len(raw_codes) > self._max_active_codes:
            raise OAuthError("corrupt_state", "persisted code count exceeds capacity")
        if len(raw_families) > self._max_active_families:
            raise OAuthError("corrupt_state", "persisted family count exceeds capacity")

        clients = {
            cid: self._deserialize_policy(cid, pol)
            for cid, pol in raw_clients.items()
        }
        codes: dict[str, _AuthCodeRecord] = {}
        code_policy_versions: dict[str, int] = {}
        for digest, rec in raw_codes.items():
            code_obj, code_ver = self._deserialize_code(digest, rec)
            codes[digest] = code_obj
            code_policy_versions[digest] = code_ver

        families: dict[str, _TokenFamily] = {}
        family_policy_versions: dict[str, int] = {}
        family_access_active: dict[str, bool] = {}
        for fid, fam in raw_families.items():
            fam_obj, fam_ver, access_active = self._deserialize_family(fid, fam)
            families[fid] = fam_obj
            family_policy_versions[fid] = fam_ver
            family_access_active[fid] = access_active

        # Rebuild access_index using explicit access_active status AND current clock.
        access_index: dict[str, str] = {}
        refresh_index: dict[str, str] = {}
        for fid, fam in families.items():
            is_access_live = (
                not fam.revoked
                and family_access_active[fid]
                and now < fam.access_expires_at
                and now < fam.absolute_expires_at
            )
            if is_access_live:
                if fam.active_access_sha256 in access_index:
                    raise OAuthError("corrupt_state", "duplicate active_access_sha256 across families")
                access_index[fam.active_access_sha256] = fid
            if fam.active_refresh_sha256 in refresh_index:
                raise OAuthError("corrupt_state", "duplicate active_refresh_sha256 across families")
            refresh_index[fam.active_refresh_sha256] = fid
            for old_rt in fam.rotated_refresh_sha256s:
                if old_rt in refresh_index:
                    raise OAuthError("corrupt_state", "duplicate rotated_refresh_sha256 across families")
                refresh_index[old_rt] = fid

        self._initialized = True
        return _StoreState(
            clients=clients,
            codes=codes,
            families=families,
            access_index=access_index,
            refresh_index=refresh_index,
            code_policy_versions=code_policy_versions,
            family_policy_versions=family_policy_versions,
            family_access_active=family_access_active,
        )

    def _save_unlocked(self, state: _StoreState, now: float) -> None:
        payload = {
            "schema": OAUTH_STORE_SCHEMA,
            "bootstrapped": True,
            "updated_at": round(now, 6),
            "access_ttl_s": self._access_ttl_s,
            "refresh_ttl_s": self._refresh_ttl_s,
            "max_family_lifetime_s": self._max_family_lifetime_s,
            "max_rotations_per_family": self._max_rotations_per_family,
            "max_active_codes": self._max_active_codes,
            "max_active_families": self._max_active_families,
            "max_clients": self._max_clients,
            "clients": {
                cid: {
                    "client_id": pol.client_id,
                    "redirect_uris": list(pol.redirect_uris),
                    "allowed_scopes": list(pol.allowed_scopes),
                    "allow_admin": pol.allow_admin,
                    "policy_version": pol.policy_version,
                }
                for cid, pol in sorted(state.clients.items())
            },
            "codes": {
                digest: {
                    "client_id": rec.client_id,
                    "redirect_uri": rec.redirect_uri,
                    "code_challenge": rec.code_challenge,
                    "scopes": list(rec.scopes),
                    "expires_at": rec.expires_at,
                    "used": rec.used,
                    "policy_version": state.code_policy_versions.get(digest, 1),
                }
                for digest, rec in sorted(state.codes.items())
            },
            "families": {
                fid: {
                    "family_id": fam.family_id,
                    "client_id": fam.client_id,
                    "scopes": list(fam.scopes),
                    "created_at": fam.created_at,
                    "absolute_expires_at": fam.absolute_expires_at,
                    "active_access_sha256": fam.active_access_sha256,
                    "access_expires_at": fam.access_expires_at,
                    "access_active": bool(
                        state.family_access_active.get(fid, not fam.revoked)
                    ),
                    "active_refresh_sha256": fam.active_refresh_sha256,
                    "refresh_expires_at": fam.refresh_expires_at,
                    "rotated_refresh_sha256s": sorted(fam.rotated_refresh_sha256s),
                    "revoked": fam.revoked,
                    "reuse_detected": fam.reuse_detected,
                    "policy_version": state.family_policy_versions.get(fid, 1),
                }
                for fid, fam in sorted(state.families.items())
            },
        }
        data = (
            json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode("utf-8")
        try:
            atomic_write_bytes(self._path, data, mode=0o600, refuse_symlink=True, fsync_dir_after=True)
        except RelayError as exc:
            raise OAuthError("server_error", f"atomic write failed: {exc.code}") from exc
        self._initialized = True

    def _transact(self, fn: Callable[[_StoreState, float], Any], *, persist: bool = True) -> Any:
        with self._thread_lock:
            with self._lock_context():
                # Sample wall clock strictly INSIDE the acquired lock.
                now = self._now()
                state = self._load_unlocked(now)
                try:
                    result = fn(state, now)
                except _PersistAndRaise as sentinel:
                    self._save_unlocked(state, now)
                    raise sentinel.exc from None
                if persist:
                    self._save_unlocked(state, now)
                return result

    def register_client(
        self,
        *,
        client_id: str,
        redirect_uris: Iterable[str],
        allowed_scopes: Iterable[str],
        allow_admin: bool = False,
        replace: bool = False,
    ) -> ClientPolicy:
        """Persist a server-derived client policy in the durable registry.

        When ``replace=True`` updates an existing client:
        - ``policy_version`` is incremented monotonically.
        - All prior unused authorization codes for that client are marked ``used=True``.
        - All prior token families for that client are revoked (``access_active=False``
          and removed from ``access_index``) while retaining refresh replay history
          through ``absolute_expires_at``.
        """
        base_policy = _build_client_policy(
            client_id=client_id,
            redirect_uris=redirect_uris,
            allowed_scopes=allowed_scopes,
            allow_admin=allow_admin,
        )

        def _op(state: _StoreState, _now: float) -> ClientPolicy:
            existing = state.clients.get(base_policy.client_id)
            if existing is not None and not replace:
                raise OAuthError("invalid_client", f"client_id already registered: {base_policy.client_id}")
            if existing is None and len(state.clients) >= self._max_clients:
                raise OAuthError("server_error", "client registry capacity exceeded")
            if existing is not None:
                policy = ClientPolicy(
                    client_id=base_policy.client_id,
                    redirect_uris=base_policy.redirect_uris,
                    allowed_scopes=base_policy.allowed_scopes,
                    allow_admin=base_policy.allow_admin,
                    policy_version=existing.policy_version + 1,
                )
                # Explicitly invalidate all prior grants issued under the older generation.
                for rec in state.codes.values():
                    if rec.client_id == policy.client_id:
                        rec.used = True
                for fam in state.families.values():
                    if fam.client_id == policy.client_id:
                        self._revoke_family(state, fam)
            else:
                policy = base_policy
            state.clients[policy.client_id] = policy
            return policy

        return self._transact(_op)

    def get_client_policy(self, client_id: str) -> ClientPolicy:
        cid = _validate_client_id(client_id)

        def _op(state: _StoreState, _now: float) -> ClientPolicy:
            pol = state.clients.get(cid)
            if pol is None:
                raise OAuthError("invalid_client", "unknown client_id")
            return pol

        return self._transact(_op, persist=False)

    def list_client_ids(self) -> tuple[str, ...]:
        def _op(state: _StoreState, _now: float) -> tuple[str, ...]:
            return tuple(sorted(state.clients.keys()))

        return self._transact(_op, persist=False)

    def purge_expired(self) -> dict[str, int]:
        """Remove used/expired codes, families past absolute_expires_at, and stale access indexes."""
        return self._transact(lambda state, now: self._purge_expired(state, now))

    def index_stats(self) -> dict[str, int]:
        """Return redacted counts and configured bounds (zero tokens, zero hashes)."""
        def _op(state: _StoreState, now: float) -> dict[str, int]:
            revoked_families = sum(1 for f in state.families.values() if f.revoked)
            retained_unrevoked_families = len(state.families) - revoked_families
            live_sessions = sum(
                1
                for f in state.families.values()
                if (
                    not f.revoked
                    and now < f.access_expires_at
                    and now < f.absolute_expires_at
                    and bool(state.family_access_active.get(f.family_id, False))
                )
            )
            reuse_revoked_families = sum(1 for f in state.families.values() if f.reuse_detected)
            return {
                "registered_clients": len(state.clients),
                "active_codes": len(state.codes),
                "active_families": len(state.families),
                "live_sessions": live_sessions,
                "unrevoked_families": live_sessions,
                "retained_unrevoked_families": retained_unrevoked_families,
                "revoked_families": revoked_families,
                "total_families": len(state.families),
                "reuse_revoked_families": reuse_revoked_families,
                "access_index_size": len(state.access_index),
                "refresh_index_size": len(state.refresh_index),
                "max_clients": self._max_clients,
                "max_active_codes": self._max_active_codes,
                "max_active_families": self._max_active_families,
                "max_rotations_per_family": self._max_rotations_per_family,
            }

        return self._transact(_op, persist=False)

    def issue_authorization_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        scopes: Iterable[str] | str | None = None,
        ttl_s: float = DEFAULT_AUTH_CODE_TTL_S,
    ) -> str:
        """Issue a single-use auth code strictly against persisted server-side client policy."""
        cid = _validate_client_id(client_id)
        if code_challenge_method != "S256":
            raise OAuthError("invalid_request", "only code_challenge_method='S256' is allowed")
        if not isinstance(code_challenge, str) or not _PKCE_CHALLENGE_RE.match(code_challenge):
            raise OAuthError("invalid_request", "code_challenge must be a 43-char base64url S256 digest")
        code_ttl = _validate_finite_positive(ttl_s, "ttl_s")

        raw_code = secrets.token_urlsafe(32)
        code_digest = hash_token_sha256(raw_code)

        def _op(state: _StoreState, now: float) -> str:
            policy = state.clients.get(cid)
            if policy is None:
                raise OAuthError("invalid_client", "unknown client_id")
            exact_redirect = validate_redirect_uri(redirect_uri, policy.redirect_uris)
            norm_scopes = validate_scopes(
                scopes,
                allowed=policy.allowed_scopes,
                allow_admin=policy.allow_admin,
            )
            self._purge_expired(state, now)
            if len(state.codes) >= self._max_active_codes:
                raise OAuthError("server_error", "active authorization code capacity exceeded")
            state.codes[code_digest] = _AuthCodeRecord(
                client_id=policy.client_id,
                redirect_uri=exact_redirect,
                code_challenge=code_challenge,
                scopes=norm_scopes,
                expires_at=round(now + code_ttl, 6),
            )
            state.code_policy_versions[code_digest] = policy.policy_version
            return raw_code

        return self._transact(_op)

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

        def _op(state: _StoreState, now: float) -> TokenPair:
            record = state.codes.get(code_digest)
            if record is None:
                raise OAuthError("invalid_grant", "unknown authorization code")
            if record.used:
                raise OAuthError("invalid_grant", "authorization code already used")
            if now >= record.expires_at:
                record.used = True
                raise _PersistAndRaise(OAuthError("invalid_grant", "authorization code expired"))
            self._purge_expired(state, now)
            if code_digest not in state.codes:
                raise OAuthError("invalid_grant", "authorization code expired")
            if len(state.families) >= self._max_active_families:
                raise OAuthError("server_error", "active token family capacity exceeded")

            # Mark single-use before grant checks so failed attempts cannot brute-force.
            record.used = True
            if not isinstance(client_id, str) or not hmac.compare_digest(client_id.strip(), record.client_id):
                raise _PersistAndRaise(OAuthError("invalid_grant", "client_id mismatch"))
            if not isinstance(redirect_uri, str) or not hmac.compare_digest(redirect_uri, record.redirect_uri):
                raise _PersistAndRaise(OAuthError("invalid_grant", "redirect_uri mismatch"))
            if not verify_code_challenge(code_verifier, record.code_challenge, method="S256"):
                raise _PersistAndRaise(OAuthError("invalid_grant", "PKCE S256 verification failed"))

            policy = state.clients.get(record.client_id)
            code_version = state.code_policy_versions.get(code_digest, 1)
            if (
                policy is None
                or policy.policy_version != code_version
                or record.redirect_uri not in policy.redirect_uris
                or not _scopes_allowed_by_policy(record.scopes, policy)
            ):
                raise _PersistAndRaise(OAuthError("invalid_grant", "client policy changed; re-authenticate"))

            family_id = f"fam_{secrets.token_urlsafe(12)}"
            access_token = secrets.token_urlsafe(32)
            refresh_token = secrets.token_urlsafe(32)
            access_digest = hash_token_sha256(access_token)
            refresh_digest = hash_token_sha256(refresh_token)
            absolute_expires_at = round(now + self._max_family_lifetime_s, 6)
            access_expires_at = min(round(now + self._access_ttl_s, 6), absolute_expires_at)
            refresh_expires_at = min(round(now + self._refresh_ttl_s, 6), absolute_expires_at)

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
            state.families[family_id] = family
            state.family_policy_versions[family_id] = policy.policy_version
            state.family_access_active[family_id] = True
            state.access_index[access_digest] = family_id
            state.refresh_index[refresh_digest] = family_id
            expires_in = max(0, int(access_expires_at - now))
            return TokenPair(
                access_token=access_token,
                refresh_token=refresh_token,
                scopes=record.scopes,
                expires_in=expires_in,
                family_id=family_id,
            )

        return self._transact(_op)

    def rotate_refresh_token(self, *, refresh_token: str, client_id: str) -> TokenPair:
        """Atomically rotate a refresh token; presenting a rotated token revokes the family."""
        if not isinstance(refresh_token, str) or not refresh_token:
            raise OAuthError("invalid_grant", "refresh_token is required")
        refresh_digest = hash_token_sha256(refresh_token)

        def _op(state: _StoreState, now: float) -> TokenPair:
            family_id = state.refresh_index.get(refresh_digest)
            if family_id is None:
                raise OAuthError("invalid_grant", "unknown refresh_token")
            family = state.families[family_id]

            if not isinstance(client_id, str) or not hmac.compare_digest(client_id.strip(), family.client_id):
                raise OAuthError("invalid_grant", "client_id mismatch")
            if refresh_digest in family.rotated_refresh_sha256s:
                self._revoke_family(state, family, reuse_detected=True)
                raise _PersistAndRaise(
                    OAuthError("refresh_token_reused", "rotated refresh token reused; family revoked")
                )
            if family.revoked:
                self._remove_active_access_index(state, family)
                raise _PersistAndRaise(OAuthError("invalid_grant", "token family is revoked"))
            if now >= family.refresh_expires_at or now >= family.absolute_expires_at:
                self._revoke_family(state, family)
                raise _PersistAndRaise(OAuthError("invalid_grant", "refresh_token expired"))
            if not hmac.compare_digest(refresh_digest, family.active_refresh_sha256):
                self._revoke_family(state, family, reuse_detected=True)
                raise _PersistAndRaise(
                    OAuthError("refresh_token_reused", "refresh token mismatch; family revoked")
                )
            policy = state.clients.get(family.client_id)
            fam_version = state.family_policy_versions.get(family_id, 1)
            if (
                policy is None
                or policy.policy_version != fam_version
                or not _scopes_allowed_by_policy(family.scopes, policy)
            ):
                self._revoke_family(state, family)
                raise _PersistAndRaise(OAuthError("invalid_grant", "client policy changed; re-authenticate"))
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

            if state.access_index.get(old_access_digest) == family_id:
                del state.access_index[old_access_digest]

            family.active_access_sha256 = new_access_digest
            family.access_expires_at = min(round(now + self._access_ttl_s, 6), family.absolute_expires_at)
            family.active_refresh_sha256 = new_refresh_digest
            family.refresh_expires_at = min(round(now + self._refresh_ttl_s, 6), family.absolute_expires_at)
            state.family_access_active[family_id] = True

            state.access_index[new_access_digest] = family_id
            state.refresh_index[new_refresh_digest] = family_id
            expires_in = max(0, int(family.access_expires_at - now))
            return TokenPair(
                access_token=new_access,
                refresh_token=new_refresh,
                scopes=family.scopes,
                expires_in=expires_in,
                family_id=family_id,
            )

        return self._transact(_op)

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

        def _op(state: _StoreState, now: float) -> dict[str, Any]:
            family_id = state.access_index.get(digest)
            if family_id is None:
                raise OAuthError("invalid_token", "unknown access_token")
            family = state.families[family_id]
            if family.revoked or not state.family_access_active.get(family_id, False):
                raise OAuthError("invalid_token", "token family is revoked")
            if not hmac.compare_digest(digest, family.active_access_sha256):
                raise OAuthError("invalid_token", "access_token has been superseded")
            if now >= family.access_expires_at or now >= family.absolute_expires_at:
                raise OAuthError("invalid_token", "access_token expired")
            policy = state.clients.get(family.client_id)
            fam_version = state.family_policy_versions.get(family_id, 1)
            if (
                policy is None
                or policy.policy_version != fam_version
                or not _scopes_allowed_by_policy(family.scopes, policy)
            ):
                raise OAuthError("invalid_token", "client policy changed; re-authenticate")
            if required_scopes is not None:
                req = set(validate_scopes(required_scopes, allow_admin=True))
                if not req.issubset(set(family.scopes)):
                    missing = sorted(req - set(family.scopes))
                    raise OAuthError("insufficient_scope", f"missing scopes: {', '.join(missing)}")
            return {
                "family_id": family.family_id,
                "client_id": family.client_id,
                "scopes": family.scopes,
                "policy_version": fam_version,
            }

        return self._transact(_op, persist=False)

    def revoke_family(self, family_id: str) -> bool:
        """Explicitly revoke a token family by ID and persist immediately."""
        def _op(state: _StoreState, _now: float) -> bool:
            family = state.families.get(family_id)
            if family is None:
                return False
            self._revoke_family(state, family)
            return True

        return self._transact(_op)

    def revoke_token(
        self,
        token: str,
        *,
        client_id: str,
        token_type_hint: str | None = None,
    ) -> bool:
        """RFC 7009 token-possession revocation inside one durable transaction.

        Security seam note: this method implements a **public-client
        token-possession seam** — it compares the caller-supplied ``client_id``
        label against the stored ``family.client_id`` via constant-time
        comparison, and does NOT authenticate confidential clients or confer
        operator authority. Use ``revoke_family()`` for operator-authenticated
        revocation.

        Returns False for unknown or already-revoked tokens (200 no-op).
        Raises OAuthError("invalid_client", ...) when the token belongs to a different client.
        """
        if not isinstance(token, str) or not token:
            return False
        if not isinstance(client_id, str) or not client_id.strip():
            raise OAuthError("invalid_client", "client_id is required for token revocation")
        cleaned_client = client_id.strip()
        digest = hash_token_sha256(token)

        def _op(state: _StoreState, _now: float) -> bool:
            if token_type_hint == "access_token":
                family_id = state.access_index.get(digest) or state.refresh_index.get(digest)
            else:
                family_id = state.refresh_index.get(digest) or state.access_index.get(digest)
            if family_id is None:
                return False
            family = state.families.get(family_id)
            if family is None:
                return False
            if not hmac.compare_digest(cleaned_client, family.client_id):
                raise OAuthError("invalid_client", "token does not belong to client")
            if family.revoked:
                return False
            self._revoke_family(state, family)
            return True

        return self._transact(_op)

    def family_status(self, family_id: str) -> dict[str, Any]:
        """Return a redacted summary for a token family (zero tokens, zero hashes)."""
        def _op(state: _StoreState, _now: float) -> dict[str, Any]:
            family = state.families.get(family_id)
            if family is None:
                raise OAuthError("invalid_grant", "unknown family_id")
            return {
                "family_id": family.family_id,
                "client_id": family.client_id,
                "scopes": family.scopes,
                "revoked": family.revoked,
                "reuse_detected": family.reuse_detected,
                "access_active": bool(state.family_access_active.get(family_id, False)),
                "policy_version": state.family_policy_versions.get(family_id, 1),
                "rotated_count": len(family.rotated_refresh_sha256s),
                "max_rotations": self._max_rotations_per_family,
                "absolute_expires_at": family.absolute_expires_at,
            }

        return self._transact(_op, persist=False)
