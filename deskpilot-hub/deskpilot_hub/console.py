"""Serve the DeskPilot owner console SPA from package data."""
from __future__ import annotations

import mimetypes
import re
from pathlib import Path

CONSOLE_ROOT = Path(__file__).resolve().parent / "console"
SAFE_CONSOLE_NEXT = re.compile(r"^/console(?:/[A-Za-z0-9._~-]+)*$")
ASSET_PREFIX = "/console/assets/"
HASHED_NAME = re.compile(r"^[A-Za-z0-9._-]+$")

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".ttf": "font/ttf",
    ".json": "application/json",
    ".map": "application/json",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}


def safe_console_next(value: object) -> str:
    if not isinstance(value, str) or not value:
        return "/console/fleet"
    path = value.split("?", 1)[0]
    if path == "/console" or path == "/console/":
        return "/console/fleet"
    if SAFE_CONSOLE_NEXT.fullmatch(path) and ".." not in path:
        return path
    return "/console/fleet"


def is_console_path(path: str) -> bool:
    return path == "/console" or path.startswith("/console/")


def is_console_asset(path: str) -> bool:
    return path.startswith(ASSET_PREFIX) or path == "/console/theme-boot.js"


def _safe_file(relative: str) -> Path | None:
    if not relative or relative.startswith("/") or ".." in relative.split("/"):
        return None
    candidate = (CONSOLE_ROOT / relative).resolve()
    try:
        candidate.relative_to(CONSOLE_ROOT.resolve())
    except ValueError:
        return None
    if not candidate.is_file():
        return None
    return candidate


def content_type_for(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in CONTENT_TYPES:
        return CONTENT_TYPES[suffix]
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def read_index_html() -> str | None:
    index = CONSOLE_ROOT / "index.html"
    if not index.is_file():
        return None
    return index.read_text(encoding="utf-8")


def read_console_file(path: str) -> tuple[bytes, str, bool] | None:
    """Return (body, content_type, hashed_asset) for a /console request path."""
    if path == "/console/theme-boot.js":
        file_path = _safe_file("theme-boot.js")
        if file_path is None:
            return None
        return file_path.read_bytes(), content_type_for(file_path), False
    if path.startswith(ASSET_PREFIX):
        name = path[len(ASSET_PREFIX):]
        if not name or "/" in name or not HASHED_NAME.fullmatch(name):
            return None
        file_path = _safe_file(f"assets/{name}")
        if file_path is None:
            return None
        return file_path.read_bytes(), content_type_for(file_path), True
    return None
