"""Shared zero-dependency primitives for LDW Chat Relay modules.

Provides:
- Strict ASCII identifier / token validation (`non_empty_id`).
- Canonical JSON serialization (`canonical_json`).
- Domain-separated keyed HMAC-SHA256 snapshot sealing and verification
  (`derive_mac_key`, `seal_snapshot`, `verify_snapshot`, fail-closed DURABLE_TAMPER).
- Secret-like marker screening (`assert_no_secret_markers`).
"""
from __future__ import annotations

import hashlib
import hmac
import json

from durable_mailbox import DurableRefused
from relay import RelayError, reject_json_constant

_FORBIDDEN_SECRET_MARKERS = (
    "bearer ",
    "private key",
    "begin ",
    "ldw_chat_relay_secret",
    "api_key",
    "password=",
    "xoxb-",
    "xoxp-",
    "ghp_",
    "github_pat_",
)


def non_empty_id(value: object, error_code: str, *, max_len: int = 128) -> str:
    """Validate a non-empty, whitespace-free ASCII identifier."""
    if type(value) is not str:
        raise RelayError(400, error_code)
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_len or not cleaned.isascii():
        raise RelayError(400, error_code)
    if any(ch.isspace() for ch in cleaned):
        raise RelayError(400, error_code)
    return cleaned


def canonical_json(data: object) -> str:
    """Serialize data deterministically as compact strict ASCII JSON."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    if type(text) is not str:
        raise RelayError(400, "INVALID_DIGEST_INPUT")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def derive_mac_key(master_secret: bytes, domain: bytes) -> bytes:
    """Derive a domain-separated HMAC-SHA256 key from master_secret."""
    if not isinstance(master_secret, (bytes, bytearray)) or not master_secret:
        raise RelayError(400, "INVALID_SECRET")
    if not isinstance(domain, (bytes, bytearray)) or not domain:
        raise RelayError(400, "INVALID_DOMAIN")
    return hmac.new(bytes(master_secret), bytes(domain), hashlib.sha256).digest()


def seal_snapshot(mac_key: bytes, domain: str, snapshot_data: dict) -> str:
    """Compute a domain-separated keyed HMAC-SHA256 over a snapshot dict."""
    payload = canonical_json({"domain": domain, "snapshot": snapshot_data})
    return hmac.new(mac_key, payload.encode("ascii"), hashlib.sha256).hexdigest()


def verify_snapshot(
    mac_key: bytes, domain: str, expected_mac: str, snapshot_data: dict
) -> None:
    """Fail closed with DURABLE_TAMPER if the snapshot MAC does not match."""
    if type(expected_mac) is not str or not expected_mac:
        raise DurableRefused("DURABLE_TAMPER")
    actual = seal_snapshot(mac_key, domain, snapshot_data)
    if not hmac.compare_digest(actual, expected_mac):
        raise DurableRefused("DURABLE_TAMPER")


def assert_no_secret_markers(value: object, *, error_code: str = "SECRET_LEAK_REFUSED") -> None:
    """Recursively reject strings containing obvious credential/token markers."""
    if isinstance(value, str):
        folded = value.casefold()
        if any(marker in folded for marker in _FORBIDDEN_SECRET_MARKERS):
            raise RelayError(400, error_code)
    elif isinstance(value, dict):
        for k, v in value.items():
            assert_no_secret_markers(k, error_code=error_code)
            assert_no_secret_markers(v, error_code=error_code)
    elif isinstance(value, (list, tuple)):
        for item in value:
            assert_no_secret_markers(item, error_code=error_code)
