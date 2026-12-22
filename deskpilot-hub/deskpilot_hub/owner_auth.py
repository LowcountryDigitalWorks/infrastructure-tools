"""Owner browser sessions, setup tokens, and passphrase updates."""
from __future__ import annotations

import json
import os
import secrets
import time
from pathlib import Path
from threading import RLock

from deskpilot_hub.config import (
    LEGACY_PASSPHRASE_FILE,
    OWNER_FILE,
    REFRESH_FILE,
    SESSIONS_FILE,
    SETUP_TOKENS_FILE,
    HubConfig,
)
from deskpilot_hub.crypto_util import hash_passphrase, sha256_hex, write_private_file
from deskpilot_hub.errors import HubError

SESSION_COOKIE = "deskpilot_owner_session"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60
DEFAULT_SETUP_TTL_MINUTES = 60
MAX_SETUP_TTL_MINUTES = 24 * 60


def _now() -> int:
    return int(time.time())


def _load_json(path: Path, default: dict) -> dict:
    if not path.is_file():
        write_private_file(path, json.dumps(default, indent=2) + "\n")
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default
    return data if isinstance(data, dict) else default


def _save_json(path: Path, data: dict) -> None:
    write_private_file(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


class OwnerAuth:
    def __init__(self, config: HubConfig):
        self.config = config
        self._lock = RLock()
        self._sessions = _load_json(config.path(SESSIONS_FILE), {"sessions": {}})
        self._setup = _load_json(config.path(SETUP_TOKENS_FILE), {"tokens": {}})

    def reload_owner(self) -> dict:
        path = self.config.path(OWNER_FILE)
        owner = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(owner, dict):
            raise HubError("OWNER_CONFIG_INVALID", status=500)
        object.__setattr__(self.config, "owner", owner)
        return owner

    def cookie_header(self, token: str, *, clear: bool = False) -> str:
        parts = [
            f"{SESSION_COOKIE}={'' if clear else token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0" if clear else f"Max-Age={SESSION_TTL_SECONDS}",
        ]
        if self.config.cookie_secure:
            parts.append("Secure")
        return "; ".join(parts)

    def parse_cookie(self, header: str | None) -> str | None:
        if not header:
            return None
        for part in header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE and value:
                return value
        return None

    def create_session(self) -> str:
        token = secrets.token_urlsafe(32)
        record = {"exp": _now() + SESSION_TTL_SECONDS, "created_at": _now()}
        with self._lock:
            sessions = self._reload_sessions()
            self._gc_sessions(sessions)
            sessions[sha256_hex(token)] = record
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)
        return token

    def _reload_sessions(self) -> dict:
        self._sessions = _load_json(self.config.path(SESSIONS_FILE), {"sessions": {}})
        return self._sessions.setdefault("sessions", {})

    def session_valid(self, token: str | None) -> bool:
        if not token:
            return False
        with self._lock:
            sessions = self._reload_sessions()
            self._gc_sessions(sessions)
            record = sessions.get(sha256_hex(token))
            return isinstance(record, dict) and int(record.get("exp", 0)) >= _now()

    def revoke_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            sessions = self._reload_sessions()
            sessions.pop(sha256_hex(token), None)
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)

    def signout_all(self) -> None:
        with self._lock:
            self._sessions = {"sessions": {}}
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)

    def _gc_sessions(self, sessions: dict) -> None:
        now = _now()
        expired = [key for key, record in sessions.items() if not isinstance(record, dict) or int(record.get("exp", 0)) < now]
        for key in expired:
            sessions.pop(key, None)

    def _reload_setup(self) -> dict:
        self._setup = _load_json(self.config.path(SETUP_TOKENS_FILE), {"tokens": {}})
        return self._setup.setdefault("tokens", {})

    def mint_setup_token(self, ttl_minutes: int = DEFAULT_SETUP_TTL_MINUTES) -> str:
        if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int) or not 1 <= ttl_minutes <= MAX_SETUP_TTL_MINUTES:
            raise HubError("SETUP_TTL_INVALID")
        token = secrets.token_urlsafe(32)
        with self._lock:
            tokens = self._reload_setup()
            self._gc_setup(tokens)
            tokens[sha256_hex(token)] = {"exp": _now() + ttl_minutes * 60}
            _save_json(self.config.path(SETUP_TOKENS_FILE), self._setup)
        return token

    def setup_token_valid(self, token: str) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self._lock:
            tokens = self._reload_setup()
            self._gc_setup(tokens)
            record = tokens.get(sha256_hex(token))
            return isinstance(record, dict) and int(record.get("exp", 0)) >= _now()

    def consume_setup_token(self, token: str) -> None:
        with self._lock:
            tokens = self._reload_setup()
            key = sha256_hex(token)
            record = tokens.get(key)
            if not isinstance(record, dict) or int(record.get("exp", 0)) < _now():
                raise HubError("SETUP_TOKEN_INVALID", status=404)
            tokens.pop(key, None)
            _save_json(self.config.path(SETUP_TOKENS_FILE), self._setup)

    def _gc_setup(self, tokens: dict) -> None:
        now = _now()
        expired = [key for key, record in tokens.items() if not isinstance(record, dict) or int(record.get("exp", 0)) < now]
        for key in expired:
            tokens.pop(key, None)

    def _validated_owner(self, passphrase: str, confirm: str | None) -> dict:
        if confirm is not None and passphrase != confirm:
            raise HubError("PASSPHRASE_MISMATCH")
        try:
            return hash_passphrase(passphrase)
        except ValueError as exc:
            raise HubError("PASSPHRASE_TOO_SHORT") from exc

    def _revoke_browser_sessions_locked(self) -> None:
        self._sessions = {"sessions": {}}
        _save_json(self.config.path(SESSIONS_FILE), self._sessions)

    def _write_owner_locked(self, owner: dict) -> None:
        write_private_file(self.config.path(OWNER_FILE), json.dumps(owner, indent=2, sort_keys=True) + "\n")
        legacy = self.config.path(LEGACY_PASSPHRASE_FILE)
        if legacy.exists():
            legacy.unlink()
        object.__setattr__(self.config, "owner", owner)

    def revoke_refresh_file(self) -> None:
        _save_json(self.config.path(REFRESH_FILE), {"tokens": {}})

    def set_passphrase(self, passphrase: str, confirm: str | None = None) -> None:
        """Replace the owner passphrase and drop every browser session.

        OAuth refresh grants are cleared on disk. The HTTP layer also drops
        the in-memory grant cache. A caller that should stay signed in must
        create a new session after this returns.
        """
        owner = self._validated_owner(passphrase, confirm)
        with self._lock:
            self._write_owner_locked(owner)
            self._revoke_browser_sessions_locked()
            self.revoke_refresh_file()

    def complete_setup(self, token: str, passphrase: str, confirm: str | None = None) -> None:
        """Validate, consume the one-time link, and replace owner state together.

        A failed passphrase check leaves the link and previous owner hash intact.
        A consumed link cannot be reused. Existing browser sessions are revoked.
        """
        owner = self._validated_owner(passphrase, confirm)
        if not isinstance(token, str) or not token:
            raise HubError("SETUP_TOKEN_INVALID", status=404)
        with self._lock:
            tokens = self._reload_setup()
            self._gc_setup(tokens)
            key = sha256_hex(token)
            record = tokens.get(key)
            if not isinstance(record, dict) or int(record.get("exp", 0)) < _now():
                raise HubError("SETUP_TOKEN_INVALID", status=404)
            self._write_owner_locked(owner)
            tokens.pop(key, None)
            _save_json(self.config.path(SETUP_TOKENS_FILE), self._setup)
            self._revoke_browser_sessions_locked()
            self.revoke_refresh_file()


def mint_setup_link(config_dir: Path, ttl_minutes: int = DEFAULT_SETUP_TTL_MINUTES) -> str:
    from deskpilot_hub.config import load_config

    config = load_config(config_dir)
    auth = OwnerAuth(config)
    token = auth.mint_setup_token(ttl_minutes)
    return f"{config.issuer}/setup/{token}"


def set_passphrase_from_cli(config_dir: Path, passphrase: str) -> None:
    from deskpilot_hub.config import load_config

    config = load_config(config_dir)
    OwnerAuth(config).set_passphrase(passphrase)
