"""Offline Standard Webhooks v1 (`whsec_` HMAC-SHA256) verifier (zero deps).

Implements the Standard Webhooks verification contract without binding any port,
storing secrets, or starting a live listener:
- Signing secret format: optional ``whsec_`` prefix followed by base64 bytes.
- Signed payload: exact raw request bytes formatted as
  ``{webhook-id}.{webhook-timestamp}.{raw_body}`` (never re-serialized JSON).
- Timestamp replay guard: rejects requests outside ``+/- tolerance_s``
  (default 300s / 5 min).
- Multi-signature key rotation: parses space-delimited ``v1,<base64>`` entries
  and compares each with constant-time ``hmac.compare_digest``.
- Zero secret leakage: error codes never include signing keys or raw signatures.
- Optional ``dedupe_check(webhook_id) -> bool`` hook for idempotency checks.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import time
from typing import Any, Callable, Mapping

from relay_common import RelayError

WHSEC_PREFIX = "whsec_"
SIG_VERSION = "v1"
DEFAULT_TOLERANCE_S = 300


def parse_whsec_key(secret: str) -> bytes:
    """Decode a ``whsec_``-prefixed (or raw base64) Standard Webhooks secret."""
    if type(secret) is not str or not secret.strip():
        raise RelayError(400, "INVALID_WEBHOOK_SECRET")
    body = secret.strip()
    if body.startswith(WHSEC_PREFIX):
        body = body[len(WHSEC_PREFIX):]
    if not body:
        raise RelayError(400, "INVALID_WEBHOOK_SECRET")
    try:
        key = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RelayError(400, "INVALID_WEBHOOK_SECRET") from exc
    if not key:
        raise RelayError(400, "INVALID_WEBHOOK_SECRET")
    return key


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for k, v in headers.items():
        if isinstance(k, str) and k.lower() == target and isinstance(v, str):
            return v.strip()
    return None


def _signed_content(webhook_id: str, webhook_timestamp: str, raw_body: bytes) -> bytes:
    prefix = f"{webhook_id}.{webhook_timestamp}.".encode("utf-8")
    return prefix + raw_body


def sign_standard_webhook(
    *,
    webhook_id: str,
    webhook_timestamp: int | str,
    raw_body: bytes,
    secret: str,
) -> str:
    """Compute a Standard Webhooks ``v1,<base64>`` signature for synthetic tests."""
    if type(webhook_id) is not str or not webhook_id.strip():
        raise RelayError(400, "INVALID_WEBHOOK_ID")
    if not isinstance(raw_body, (bytes, bytearray)):
        raise RelayError(400, "INVALID_WEBHOOK_BODY")
    ts_str = str(webhook_timestamp).strip()
    if not ts_str.lstrip("-").isdigit():
        raise RelayError(400, "INVALID_WEBHOOK_TIMESTAMP")
    key = parse_whsec_key(secret)
    content = _signed_content(webhook_id.strip(), ts_str, bytes(raw_body))
    digest = hmac.new(key, content, hashlib.sha256).digest()
    return f"{SIG_VERSION},{base64.b64encode(digest).decode('ascii')}"


def verify_standard_webhook(
    *,
    headers: Mapping[str, str],
    raw_body: bytes,
    secret: str,
    now: float | None = None,
    tolerance_s: int = DEFAULT_TOLERANCE_S,
    dedupe_check: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Verify a Standard Webhooks v1 request strictly offline (zero secret logs).

    Returns metadata ``{verified, webhook_id, webhook_timestamp, scheme,
    duplicate, matched_candidates, body_sha256}``. Raises ``RelayError`` on
    missing/invalid headers, stale timestamps, or signature mismatch.
    """
    if not isinstance(headers, Mapping):
        raise RelayError(400, "INVALID_WEBHOOK_HEADERS")
    if not isinstance(raw_body, (bytes, bytearray)):
        raise RelayError(400, "INVALID_WEBHOOK_BODY")
    if type(tolerance_s) is not int or tolerance_s < 0:
        raise RelayError(400, "INVALID_WEBHOOK_TOLERANCE")

    webhook_id = _get_header_ci(headers, "webhook-id")
    webhook_ts = _get_header_ci(headers, "webhook-timestamp")
    webhook_sig = _get_header_ci(headers, "webhook-signature")
    if not webhook_id or not webhook_ts or not webhook_sig:
        raise RelayError(401, "WEBHOOK_HEADERS_MISSING")

    if not webhook_ts.lstrip("-").isdigit():
        raise RelayError(401, "WEBHOOK_TIMESTAMP_INVALID")
    ts_int = int(webhook_ts)
    current = float(time.time() if now is None else now)
    if abs(current - ts_int) > tolerance_s:
        raise RelayError(401, "WEBHOOK_TIMESTAMP_SKEW")

    expected = sign_standard_webhook(
        webhook_id=webhook_id,
        webhook_timestamp=webhook_ts,
        raw_body=bytes(raw_body),
        secret=secret,
    ).encode("ascii")

    candidates = [tok for tok in webhook_sig.split() if tok]
    if not candidates:
        raise RelayError(401, "WEBHOOK_SIGNATURE_MISSING")

    matched = False
    v1_checked = 0
    for token in candidates:
        if "," not in token:
            continue
        version, _, _sig = token.partition(",")
        if version != SIG_VERSION:
            continue
        v1_checked += 1
        if hmac.compare_digest(token.encode("ascii", errors="replace"), expected):
            matched = True

    if v1_checked == 0:
        raise RelayError(401, "WEBHOOK_SIGNATURE_SCHEME_UNSUPPORTED")
    if not matched:
        raise RelayError(401, "WEBHOOK_SIGNATURE_INVALID")

    is_duplicate = bool(dedupe_check(webhook_id)) if dedupe_check is not None else False
    return {
        "verified": True,
        "webhook_id": webhook_id,
        "webhook_timestamp": ts_int,
        "scheme": SIG_VERSION,
        "duplicate": is_duplicate,
        "checked_candidates": v1_checked,
        "body_sha256": hashlib.sha256(bytes(raw_body)).hexdigest(),
        "wake_authority": "NONE",
    }
