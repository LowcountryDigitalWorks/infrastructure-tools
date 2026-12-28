"""Canonical JSON and SHA-256 helpers for deterministic artifacts."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_dumps(value: Any) -> str:
    """Serialize JSON-compatible data with sorted keys and no extra whitespace."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(value: str | bytes) -> str:
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def digest_json(value: Any) -> str:
    return sha256_hex(canonical_dumps(value))
