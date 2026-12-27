"""JSONL audit log. Tokens, passphrases, and secrets are never written."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from threading import Lock

REDACT_KEYS = frozenset({
    "access_token",
    "refresh_token",
    "authorization",
    "code",
    "code_verifier",
    "code_challenge",
    "passphrase",
    "client_secret",
    "token",
    "password",
    "secret",
    "signing_key",
})


def _sanitize(value: object) -> object:
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in REDACT_KEYS:
                cleaned[str(key)] = "[redacted]"
            else:
                cleaned[str(key)] = _sanitize(item)
        return cleaned
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    if isinstance(value, str) and len(value) > 256:
        return value[:256] + "…"
    return value


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self._lock = Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
        os.chmod(self.path, 0o600)

    def write(self, event: str, **fields: object) -> None:
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
            **{key: _sanitize(value) for key, value in fields.items()},
        }
        line = json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n"
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)

    def recent(self, limit: int = 30) -> list[dict]:
        if limit < 1:
            return []
        with self._lock:
            if not self.path.is_file():
                return []
            lines = self.path.read_text(encoding="utf-8").splitlines()
        records: list[dict] = []
        for line in lines[-limit:]:
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                records.append(item)
        records.reverse()
        return records
