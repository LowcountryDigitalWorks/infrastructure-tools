"""Zero-secret, stdlib-only v0 front-door per-role bearer adapter contract.

Muse/Vesper (and other hosted custom-connector surfaces) cannot attach custom
per-request HMAC-SHA256 signatures required by Gate A. This module defines the
offline, unit-tested v0 contract for a role-bound bearer token adapter that:

- Stores and compares ONLY SHA-256 hex digests of bearer tokens (never raw
  tokens in logs, responses, or snapshots) using constant-time
  `hmac.compare_digest`.
- Enforces strict `role -> principal_id -> allowed_rooms` and `allowed_actions`
  allowlists plus expiry timestamps (`401` on missing/invalid/expired tokens,
  `403` on cross-role, disallowed principal, or disallowed room/action).
- Enforces hard payload ceilings (`MAX_BODY_BYTES = 8192`,
  `MAX_JSON_BYTES = 16384`) and rejects unknown JSON fields (`400`).
- Rejects credential/secret markers in request bodies (`400`).
- Maps valid requests into internal Stage 2 / Stage 3 envelopes that ALWAYS
  preserve `wake_authority="NONE"`, `adapter_mode="poll_only"`, and
  `delivery_status="IN_MAILBOX / MANUAL_OR_TOOL_POLL_REQUIRED"` (capture
  before ACK; never implies task start or completion).

No network listeners, no port bindings, no real tokens, zero external deps.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from relay import RelayError, canonical_id, role_name
from relay_common import assert_no_secret_markers, non_empty_id
from stage3_adapters import EXCLUDED_PRINCIPALS, default_participant_registry

FRONTDOOR_BEARER_CONTRACT_VERSION = "0.1"
MAX_BODY_BYTES = 8192
MAX_JSON_BYTES = 16384
STATUS_NOTICE = "IN_MAILBOX / MANUAL_OR_TOOL_POLL_REQUIRED"

_ROOM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_ACTIONS = frozenset({"post_message", "read_room", "poll_mailbox"})
_ALLOWED_REQUEST_FIELDS = frozenset({
    "action",
    "message_id",
    "room_id",
    "body",
    "cursor",
    "limit",
    "client_note",
})
_DEFAULT_LIMIT = 20
_MAX_LIMIT = 20


def digest_bearer_token(raw_token: str) -> str:
    """Return lowercase SHA-256 hex digest of a bearer token string."""
    if type(raw_token) is not str or not raw_token or raw_token.strip() != raw_token:
        raise RelayError(400, "INVALID_TOKEN_FORMAT")
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _normalize_room_id(room_id: object) -> str:
    if type(room_id) is not str or not _ROOM_ID_RE.match(room_id):
        raise RelayError(400, "INVALID_ROOM_ID")
    return room_id


def _validate_digest(digest: str) -> str:
    if type(digest) is not str or not _HEX64_RE.match(digest):
        raise RelayError(400, "INVALID_TOKEN_DIGEST")
    return digest


@dataclass(frozen=True)
class BearerRoleBinding:
    """Immutable allowlist binding one role token digest to a principal."""

    role: str
    principal_id: str
    token_sha256: str
    allowed_rooms: frozenset[str]
    allowed_actions: frozenset[str] = _ALLOWED_ACTIONS
    expires_at: float | None = None
    active: bool = True

    def __post_init__(self) -> None:
        role_name(self.role)
        role_name(self.principal_id)
        _validate_digest(self.token_sha256)
        if not self.allowed_rooms:
            raise RelayError(400, "EMPTY_ROOM_ALLOWLIST")
        for rid in self.allowed_rooms:
            _normalize_room_id(rid)
        if not self.allowed_actions or not self.allowed_actions.issubset(_ALLOWED_ACTIONS):
            raise RelayError(400, "INVALID_ACTION_ALLOWLIST")
        if self.expires_at is not None and (
            isinstance(self.expires_at, bool)
            or not isinstance(self.expires_at, (int, float))
            or not math.isfinite(self.expires_at)
        ):
            raise RelayError(400, "INVALID_EXPIRY")


def _extract_bearer_token(authorization_header: object) -> str:
    if type(authorization_header) is not str:
        raise RelayError(401, "MISSING_AUTHORIZATION")
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise RelayError(401, "INVALID_AUTH_SCHEME")
    token = parts[1].strip()
    if not token or " " in token or "\n" in token or "\r" in token:
        raise RelayError(401, "INVALID_BEARER_TOKEN")
    return token


class FrontDoorBearerAdapter:
    """Offline v0 contract validator mapping bearer calls into Stage 2/3 envelopes."""

    def __init__(
        self,
        bindings: list[BearerRoleBinding] | tuple[BearerRoleBinding, ...],
        *,
        registry: Mapping | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._clock = clock if clock is not None else time.time
        self._registry = registry if registry is not None else default_participant_registry()
        self._by_role: dict[str, BearerRoleBinding] = {}
        for binding in bindings:
            if binding.role in self._by_role:
                raise RelayError(400, "DUPLICATE_ROLE_BINDING")
            self._by_role[binding.role] = binding

    def verify_and_authorize(
        self,
        *,
        claimed_role: object,
        authorization_header: object,
        raw_json_bytes: bytes | bytearray,
    ) -> dict:
        """Validate bearer auth, payload limits, schema, and allowlists.

        Returns an internal Stage 2/3-compatible envelope without mutating any
        live store or triggering any wake.
        """
        if not isinstance(raw_json_bytes, (bytes, bytearray)):
            raise RelayError(400, "INVALID_REQUEST_BYTES")
        if len(raw_json_bytes) > MAX_JSON_BYTES:
            raise RelayError(413, "JSON_TOO_LARGE")

        role = role_name(claimed_role)
        token = _extract_bearer_token(authorization_header)
        presented_digest = digest_bearer_token(token)

        binding = self._by_role.get(role)
        if binding is None:
            # Always perform a constant-time dummy compare to avoid early-return leaks.
            hmac.compare_digest(presented_digest, "0" * 64)
            raise RelayError(401, "UNKNOWN_BEARER_ROLE")

        digest_ok = hmac.compare_digest(presented_digest, binding.token_sha256)
        if not digest_ok:
            raise RelayError(401, "INVALID_BEARER_TOKEN")
        if not binding.active:
            raise RelayError(403, "TOKEN_REVOKED")

        raw_now = self._clock()
        if isinstance(raw_now, bool) or not isinstance(raw_now, (int, float)):
            raise RelayError(500, "INVALID_CLOCK_TIME")
        now = float(raw_now)
        if not math.isfinite(now):
            raise RelayError(500, "INVALID_CLOCK_TIME")
        if binding.expires_at is not None and now >= float(binding.expires_at):
            raise RelayError(401, "TOKEN_EXPIRED")

        if binding.principal_id in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        reg_entry = self._registry.get(binding.principal_id)
        if reg_entry is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        if getattr(reg_entry, "excluded", False):
            raise RelayError(403, "PRINCIPAL_EXCLUDED")

        # Strict JSON decode & unknown-field rejection.
        def _reject_nonfinite(token: str) -> None:
            raise ValueError(f"non-finite JSON constant: {token}")

        try:
            text = bytes(raw_json_bytes).decode("utf-8")
            parsed = json.loads(text, parse_constant=_reject_nonfinite)
        except (UnicodeDecodeError, ValueError) as exc:
            raise RelayError(400, "INVALID_JSON") from exc

        if not isinstance(parsed, dict):
            raise RelayError(400, "INVALID_JSON_OBJECT")

        unknown_fields = set(parsed.keys()) - _ALLOWED_REQUEST_FIELDS
        if unknown_fields:
            raise RelayError(400, "UNKNOWN_FIELD")

        assert_no_secret_markers(text)

        action = parsed.get("action")
        if type(action) is not str or action not in _ALLOWED_ACTIONS:
            raise RelayError(400, "INVALID_ACTION")
        if action not in binding.allowed_actions:
            raise RelayError(403, "ACTION_NOT_ALLOWED")

        room_id = _normalize_room_id(parsed.get("room_id"))
        if room_id not in binding.allowed_rooms:
            raise RelayError(403, "ROOM_NOT_ALLOWED")

        envelope: dict = {
            "contract_version": FRONTDOOR_BEARER_CONTRACT_VERSION,
            "auth_mode": "per_role_bearer_sha256",
            "role": binding.role,
            "principal_id": binding.principal_id,
            "action": action,
            "room_id": room_id,
            "adapter_mode": "poll_only",
            "wake_authority": "NONE",
            "capture_before_ack": True,
            "delivery_status": STATUS_NOTICE,
            "received_at": now,
        }

        if action == "post_message":
            msg_id = canonical_id(parsed.get("message_id"))
            body = parsed.get("body")
            if type(body) is not str or not body:
                raise RelayError(400, "INVALID_BODY")
            if len(body.encode("utf-8")) > MAX_BODY_BYTES:
                raise RelayError(413, "BODY_TOO_LARGE")
            envelope["message_id"] = msg_id
            envelope["body"] = body
            envelope["stage2_payload"] = {
                "message_id": msg_id,
                "room_id": room_id,
                "sender": binding.principal_id,
                "body": body,
            }
        elif action in ("read_room", "poll_mailbox"):
            cursor = parsed.get("cursor")
            if cursor is not None:
                envelope["cursor"] = non_empty_id(cursor, "INVALID_CURSOR")
            limit = parsed.get("limit", _DEFAULT_LIMIT)
            if type(limit) is not int or limit < 1 or limit > _MAX_LIMIT:
                raise RelayError(400, "INVALID_LIMIT")
            envelope["limit"] = limit

        if "client_note" in parsed and parsed["client_note"] is not None:
            note = parsed["client_note"]
            if type(note) is not str or len(note.encode("utf-8")) > 256:
                raise RelayError(400, "INVALID_CLIENT_NOTE")
            envelope["client_note"] = note

        return envelope

    def public_manifest(self) -> dict:
        """Return non-secret manifest (never exposes raw tokens or digests)."""
        return {
            "contract_version": FRONTDOOR_BEARER_CONTRACT_VERSION,
            "max_body_bytes": MAX_BODY_BYTES,
            "max_json_bytes": MAX_JSON_BYTES,
            "adapter_mode": "poll_only",
            "wake_authority": "NONE",
            "capture_before_ack": True,
            "roles": sorted(
                (
                    {
                        "role": b.role,
                        "principal_id": b.principal_id,
                        "allowed_rooms": sorted(b.allowed_rooms),
                        "allowed_actions": sorted(b.allowed_actions),
                        "active": b.active,
                        "has_expiry": b.expires_at is not None,
                    }
                    for b in self._by_role.values()
                ),
                key=lambda item: item["role"],
            ),
        }
