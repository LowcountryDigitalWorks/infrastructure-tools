"""Strict, zero-dependency configuration and environment loader for LDW Chat Relay.

Design goals:
- Fail-closed allowlist for ``LDW_RELAY_*`` environment variables.
- Zero secrets stored or accepted in config (explicitly refuses keys matching
  token/secret/password/auth/credential/api_key patterns and redacts values in
  error messages).
- Explicit type parsing and range bounds for poll floors, timeouts, byte caps,
  dedupe TTL/capacity, log rotation, webhook skew, and timezone.
- Enforces the active standing-listener governance hold
  (``LDW_RELAY_STANDING_LISTENER_ENABLED=true`` is rejected).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ENV_PREFIX = "LDW_RELAY_"

_SECRET_KEY_RE = re.compile(
    r"(SECRET|TOKEN|PASS(WORD|WD)?|API_?KEY|PRIVATE_?KEY|AUTH|CREDENTIAL|COOKIE|BEARER|WEBHOOK_KEY)",
    re.IGNORECASE,
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})

# (env_suffix, min_val, max_val, default_val)
_INT_FIELDS: dict[str, tuple[int, int, int]] = {
    "POLL_FLOOR_S": (60, 86400, 300),
    "HTTP_TIMEOUT_S": (1, 60, 10),
    "MAX_BODY_BYTES": (1024, 65536, 16384),
    "DEDUPE_TTL_S": (60, 604800, 86400),
    "DEDUPE_MAX_EVENTS": (100, 50000, 5000),
    "LOG_MAX_BYTES": (4096, 10_485_760, 1_048_576),
    "LOG_BACKUP_COUNT": (1, 20, 5),
    "WEBHOOK_SKEW_S": (30, 600, 300),
}

_ALLOWED_SUFFIXES: frozenset[str] = frozenset(
    set(_INT_FIELDS.keys())
    | {
        "TIMEZONE",
        "UNIFIED_STORE_OPT_IN",
        "STANDING_LISTENER_ENABLED",
        "STORE_DIR",
    }
)


class ConfigError(ValueError):
    """Raised when LDW Relay configuration violates schema or safety rules."""


@dataclass(frozen=True)
class RelayConfig:
    poll_floor_s: int = 300
    http_timeout_s: int = 10
    max_body_bytes: int = 16384
    dedupe_ttl_s: int = 86400
    dedupe_max_events: int = 5000
    log_max_bytes: int = 1_048_576
    log_backup_count: int = 5
    webhook_skew_s: int = 300
    timezone: str = "America/New_York"
    unified_store_opt_in: bool = False
    standing_listener_enabled: bool = False
    store_dir: str | None = None

    def to_safe_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable, secret-free dictionary of effective settings."""
        return {
            "poll_floor_s": self.poll_floor_s,
            "http_timeout_s": self.http_timeout_s,
            "max_body_bytes": self.max_body_bytes,
            "dedupe_ttl_s": self.dedupe_ttl_s,
            "dedupe_max_events": self.dedupe_max_events,
            "log_max_bytes": self.log_max_bytes,
            "log_backup_count": self.log_backup_count,
            "webhook_skew_s": self.webhook_skew_s,
            "timezone": self.timezone,
            "unified_store_opt_in": self.unified_store_opt_in,
            "standing_listener_enabled": self.standing_listener_enabled,
            "store_dir_set": self.store_dir is not None,
        }


def _parse_int_bounded(key: str, raw: str, min_val: int, max_val: int) -> int:
    text = raw.strip()
    if not text or not re.fullmatch(r"-?[0-9]+", text):
        raise ConfigError(f"{key} must be an integer within [{min_val}, {max_val}]")
    value = int(text)
    if value < min_val or value > max_val:
        raise ConfigError(f"{key} out of allowed bounds [{min_val}, {max_val}] (got {value})")
    return value


def _parse_bool(key: str, raw: str) -> bool:
    norm = raw.strip().lower()
    if norm in _TRUE_VALUES:
        return True
    if norm in _FALSE_VALUES:
        return False
    raise ConfigError(f"{key} must be a boolean (true/false/1/0/yes/no/on/off)")


def _validate_timezone(key: str, raw: str) -> str:
    tz_name = raw.strip()
    if not tz_name or len(tz_name) > 64:
        raise ConfigError(f"{key} must be a non-empty IANA timezone name")
    try:
        ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"{key} is not a recognized IANA timezone") from exc
    return tz_name


def _validate_store_dir(key: str, raw: str) -> str:
    text = raw.strip()
    if not text:
        raise ConfigError(f"{key} must not be empty when set")
    if "\x00" in text:
        raise ConfigError(f"{key} contains disallowed NUL byte")
    parts = re.split(r"[\\/]+", text)
    if ".." in parts:
        raise ConfigError(f"{key} must not contain parent-directory traversal ('..')")
    return text


def load_relay_config(
    env: Mapping[str, str] | None = None,
    *,
    fail_closed: bool = True,
) -> RelayConfig:
    """Load and validate ``LDW_RELAY_*`` settings from ``env`` (default ``os.environ``).

    Never logs or echoes raw secret-like values. Raises ``ConfigError`` on:
    - Any secret-like variable name under ``LDW_RELAY_*``.
    - Any unknown ``LDW_RELAY_*`` variable when ``fail_closed=True``.
    - Invalid types, out-of-range integers, invalid timezone, path traversal,
      or ``LDW_RELAY_STANDING_LISTENER_ENABLED=true`` (blocked by active hold).
    """
    source = os.environ if env is None else env
    unknown_keys: list[str] = []
    parsed_ints: dict[str, int] = {
        name: bounds[2] for name, bounds in _INT_FIELDS.items()
    }
    timezone_val = "America/New_York"
    unified_opt_in = False
    standing_enabled = False
    store_dir: str | None = None

    for key in sorted(source.keys()):
        if not key.startswith(ENV_PREFIX):
            continue
        suffix = key[len(ENV_PREFIX) :]
        if _SECRET_KEY_RE.search(suffix):
            raise ConfigError(f"{key} is disallowed: secret-bearing env vars are refused in RelayConfig")
        if suffix not in _ALLOWED_SUFFIXES:
            unknown_keys.append(key)
            continue
        raw = source[key]
        if suffix in _INT_FIELDS:
            min_v, max_v, _ = _INT_FIELDS[suffix]
            parsed_ints[suffix] = _parse_int_bounded(key, raw, min_v, max_v)
        elif suffix == "TIMEZONE":
            timezone_val = _validate_timezone(key, raw)
        elif suffix == "UNIFIED_STORE_OPT_IN":
            unified_opt_in = _parse_bool(key, raw)
        elif suffix == "STANDING_LISTENER_ENABLED":
            standing_enabled = _parse_bool(key, raw)
            if standing_enabled:
                raise ConfigError(
                    f"{key}=true is refused: standing live Relay listener remains held by governance gate"
                )
        elif suffix == "STORE_DIR":
            store_dir = _validate_store_dir(key, raw)

    if fail_closed and unknown_keys:
        raise ConfigError(f"Unknown LDW_RELAY_* config keys: {', '.join(unknown_keys)}")

    return RelayConfig(
        poll_floor_s=parsed_ints["POLL_FLOOR_S"],
        http_timeout_s=parsed_ints["HTTP_TIMEOUT_S"],
        max_body_bytes=parsed_ints["MAX_BODY_BYTES"],
        dedupe_ttl_s=parsed_ints["DEDUPE_TTL_S"],
        dedupe_max_events=parsed_ints["DEDUPE_MAX_EVENTS"],
        log_max_bytes=parsed_ints["LOG_MAX_BYTES"],
        log_backup_count=parsed_ints["LOG_BACKUP_COUNT"],
        webhook_skew_s=parsed_ints["WEBHOOK_SKEW_S"],
        timezone=timezone_val,
        unified_store_opt_in=unified_opt_in,
        standing_listener_enabled=standing_enabled,
        store_dir=store_dir,
    )
