"""Owner browser sessions, setup tokens, and passphrase updates."""
from __future__ import annotations

import json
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
NO_EXPIRE_COOKIE_MAX_AGE = 34560000
SESSION_MODE_30D = "30d"
SESSION_MODE_NO_EXPIRE = "no_expire"
SESSION_MODE_VISIT = "visit"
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


def summarize_user_agent(user_agent: str | None) -> str:
    if not isinstance(user_agent, str) or not user_agent.strip():
        return "unknown"
    return user_agent.strip()[:120]


def parse_session_mode(form: dict[str, str] | None) -> str:
    form = form or {}
    mode = (form.get("session_mode") or "").strip()
    if mode in {SESSION_MODE_30D, SESSION_MODE_NO_EXPIRE, SESSION_MODE_VISIT}:
        return mode
    if form.get("remember") == "1":
        return SESSION_MODE_30D
    return SESSION_MODE_VISIT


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

    def cookie_header(self, token: str, *, clear: bool = False, mode: str = SESSION_MODE_30D) -> str:
        if clear:
            max_age = 0
        elif mode == SESSION_MODE_NO_EXPIRE:
            max_age = NO_EXPIRE_COOKIE_MAX_AGE
        else:
            max_age = SESSION_TTL_SECONDS
        parts = [
            f"{SESSION_COOKIE}={'' if clear else token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            f"Max-Age={max_age}",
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

    def create_session(self, *, mode: str = SESSION_MODE_30D, user_agent: str | None = None) -> str:
        if mode not in {SESSION_MODE_30D, SESSION_MODE_NO_EXPIRE}:
            mode = SESSION_MODE_30D
        token = secrets.token_urlsafe(32)
        now = _now()
        record = {
            "id": secrets.token_urlsafe(12),
            "mode": mode,
            "no_expire": mode == SESSION_MODE_NO_EXPIRE,
            "created_at": now,
            "last_seen_at": now,
            "user_agent_summary": summarize_user_agent(user_agent),
            "exp": 0 if mode == SESSION_MODE_NO_EXPIRE else now + SESSION_TTL_SECONDS,
        }
        with self._lock:
            sessions = self._reload_sessions()
            self._gc_sessions(sessions)
            sessions[sha256_hex(token)] = record
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)
        return token

    def _reload_sessions(self) -> dict:
        self._sessions = _load_json(self.config.path(SESSIONS_FILE), {"sessions": {}})
        return self._sessions.setdefault("sessions", {})

    def _normalize_record(self, record: dict) -> dict:
        if "id" not in record:
            record["id"] = secrets.token_urlsafe(12)
        if record.get("no_expire") is True or record.get("mode") == SESSION_MODE_NO_EXPIRE:
            record["mode"] = SESSION_MODE_NO_EXPIRE
            record["no_expire"] = True
        else:
            record["mode"] = SESSION_MODE_30D
            record["no_expire"] = False
        record.setdefault("created_at", _now())
        record.setdefault("last_seen_at", record.get("created_at", _now()))
        record.setdefault("user_agent_summary", "unknown")
        return record

    def _record_valid(self, record: object) -> bool:
        if not isinstance(record, dict):
            return False
        self._normalize_record(record)
        if record.get("no_expire") is True:
            return True
        return int(record.get("exp", 0)) >= _now()

    def session_valid(self, token: str | None) -> bool:
        return self.touch_session(token) is not None

    def touch_session(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self._lock:
            sessions = self._reload_sessions()
            self._gc_sessions(sessions)
            key = sha256_hex(token)
            record = sessions.get(key)
            if not self._record_valid(record):
                _save_json(self.config.path(SESSIONS_FILE), self._sessions)
                return None
            assert isinstance(record, dict)
            record["last_seen_at"] = _now()
            sessions[key] = record
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)
            return dict(record)

    def list_sessions(self, current_token: str | None = None) -> list[dict]:
        current_hash = sha256_hex(current_token) if current_token else None
        with self._lock:
            sessions = self._reload_sessions()
            self._gc_sessions(sessions)
            rows = []
            for key, record in sessions.items():
                if not isinstance(record, dict):
                    continue
                self._normalize_record(record)
                rows.append({
                    "id": record["id"],
                    "mode": record["mode"],
                    "created_at": int(record.get("created_at") or 0),
                    "last_seen_at": int(record.get("last_seen_at") or 0),
                    "user_agent_summary": str(record.get("user_agent_summary") or "unknown"),
                    "current": key == current_hash,
                })
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)
        rows.sort(key=lambda item: item["last_seen_at"], reverse=True)
        return rows

    def revoke_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            sessions = self._reload_sessions()
            sessions.pop(sha256_hex(token), None)
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)

    def revoke_session_id(self, session_id: str) -> bool:
        if not isinstance(session_id, str) or not session_id:
            return False
        with self._lock:
            sessions = self._reload_sessions()
            match = None
            for key, record in sessions.items():
                if isinstance(record, dict) and record.get("id") == session_id:
                    match = key
                    break
            if match is None:
                return False
            sessions.pop(match, None)
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)
            return True

    def session_id_for_token(self, token: str | None) -> str | None:
        if not token:
            return None
        with self._lock:
            sessions = self._reload_sessions()
            record = sessions.get(sha256_hex(token))
            if isinstance(record, dict):
                self._normalize_record(record)
                return str(record.get("id"))
            return None

    def signout_all(self) -> None:
        with self._lock:
            self._sessions = {"sessions": {}}
            _save_json(self.config.path(SESSIONS_FILE), self._sessions)

    def _gc_sessions(self, sessions: dict) -> None:
        now = _now()
        expired = []
        for key, record in sessions.items():
            if not isinstance(record, dict):
                expired.append(key)
                continue
            self._normalize_record(record)
            if record.get("no_expire") is True:
                continue
            if int(record.get("exp", 0)) < now:
                expired.append(key)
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
        owner = self._validated_owner(passphrase, confirm)
        with self._lock:
            self._write_owner_locked(owner)
            self._revoke_browser_sessions_locked()
            self.revoke_refresh_file()

    def complete_setup(self, token: str, passphrase: str, confirm: str | None = None) -> None:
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
