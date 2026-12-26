"""Structured fail-closed errors. Messages never include secrets."""
from __future__ import annotations


class HubError(Exception):
    def __init__(self, code: str, message: str | None = None, status: int = 400):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.status = status

    def as_dict(self) -> dict[str, str]:
        return {"error": self.code, "message": self.message}
