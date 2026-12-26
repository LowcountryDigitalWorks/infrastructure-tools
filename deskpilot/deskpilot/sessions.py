"""In-memory commercial pilot sessions. Tokens never include secrets."""
from __future__ import annotations

import time
from dataclasses import dataclass
from threading import RLock

from deskpilot.errors import DeskPilotError
from deskpilot.identity_providers.adapter import AuthenticatedIdentity
from deskpilot.identity_providers.pkce import generate_token

SESSION_TTL_SECONDS = 3600
MAX_SESSIONS = 1024


@dataclass(frozen=True)
class PilotSession:
    token: str
    tenant_id: str
    identity: AuthenticatedIdentity
    expires_at: int


class SessionStore:
    def __init__(self, *, clock=None, ttl_seconds: int = SESSION_TTL_SECONDS):
        self._clock = clock or (lambda: int(time.time()))
        self._ttl = ttl_seconds
        self._lock = RLock()
        self._sessions: dict[str, PilotSession] = {}

    def _now(self) -> int:
        return int(self._clock())

    def _purge_locked(self) -> None:
        now = self._now()
        expired = [token for token, item in self._sessions.items() if item.expires_at <= now]
        for token in expired:
            self._sessions.pop(token, None)

    def create(self, *, tenant_id: str, identity: AuthenticatedIdentity) -> PilotSession:
        session = PilotSession(
            token=generate_token(32),
            tenant_id=tenant_id,
            identity=identity,
            expires_at=self._now() + self._ttl,
        )
        with self._lock:
            self._purge_locked()
            if len(self._sessions) >= MAX_SESSIONS:
                raise DeskPilotError("SESSION_CAPACITY", status=503)
            self._sessions[session.token] = session
        return session

    def require(self, token: str | None) -> PilotSession:
        if not token:
            raise DeskPilotError("SESSION_REQUIRED", status=401)
        with self._lock:
            self._purge_locked()
            session = self._sessions.get(token)
            if session is None or session.expires_at <= self._now():
                raise DeskPilotError("SESSION_INVALID", status=401)
            return session

    def count_for_tenant(self, tenant_id: str) -> int:
        with self._lock:
            self._purge_locked()
            return sum(1 for item in self._sessions.values() if item.tenant_id == tenant_id)
