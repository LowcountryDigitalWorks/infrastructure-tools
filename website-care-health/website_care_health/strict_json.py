"""Fail-closed JSON loader that rejects duplicate keys and non-finite numbers."""

from __future__ import annotations

import json
from typing import Any


class StrictJsonError(ValueError):
    """Raised when input JSON is malformed or non-canonical."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise StrictJsonError(f"DUPLICATE_JSON_KEY:{key}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise StrictJsonError(f"NONFINITE_JSON_NUMBER:{token}")


def loads_strict(text: str) -> Any:
    if not isinstance(text, str):
        raise StrictJsonError("JSON_TEXT_REQUIRED")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except StrictJsonError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictJsonError(f"INVALID_JSON:{exc.msg}") from exc


def load_strict_path(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return loads_strict(handle.read())
