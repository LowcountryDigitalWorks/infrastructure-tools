"""Structured fail-closed errors. Messages never include secrets."""
from __future__ import annotations


class DeskPilotError(Exception):
    def __init__(
        self,
        code: str,
        message: str | None = None,
        status: int = 400,
        extra: dict | None = None,
    ):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.status = status
        self.extra = extra or {}

    def as_dict(self) -> dict:
        payload = {"error": self.code, "message": self.message}
        payload.update(self.extra)
        return payload
