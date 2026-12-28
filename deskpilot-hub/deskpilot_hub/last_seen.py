"""Persist last successful target probe times."""
from __future__ import annotations

import json
import time
from pathlib import Path
from threading import RLock

from deskpilot_hub.crypto_util import write_private_file

LAST_SEEN_FILE = "last_seen.json"


class LastSeenStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = RLock()
        self._data = self._load()

    def _load(self) -> dict[str, int]:
        if not self.path.is_file():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        targets = raw.get("targets") if isinstance(raw, dict) else None
        if not isinstance(targets, dict):
            return {}
        out: dict[str, int] = {}
        for name, stamp in targets.items():
            if isinstance(name, str) and isinstance(stamp, int) and stamp > 0:
                out[name] = stamp
        return out

    def _save(self) -> None:
        write_private_file(
            self.path,
            json.dumps({"targets": self._data}, indent=2, sort_keys=True) + "\n",
        )

    def record(self, name: str, *, when: int | None = None) -> int:
        stamp = int(time.time() if when is None else when)
        with self._lock:
            self._data[name] = stamp
            self._save()
            return stamp

    def get(self, name: str) -> int | None:
        with self._lock:
            value = self._data.get(name)
            return value if isinstance(value, int) else None
