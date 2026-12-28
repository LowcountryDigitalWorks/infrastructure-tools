"""Owner theme preference cookie and HTML stamping for zero-flash boot."""
from __future__ import annotations

THEME_COOKIE = "deskpilot_theme"
THEME_VALUES = frozenset({"light", "dark", "system"})
THEME_MAX_AGE = 31536000


def normalize_theme(value: object) -> str:
    if isinstance(value, str) and value in THEME_VALUES:
        return value
    return "system"


def parse_theme_cookie(header: str | None) -> str:
    if not header:
        return "system"
    for part in header.split(";"):
        name, _, value = part.strip().partition("=")
        if name == THEME_COOKIE:
            return normalize_theme(value.strip())
    return "system"


def theme_cookie_header(theme: str, *, secure: bool) -> str:
    value = normalize_theme(theme)
    parts = [
        f"{THEME_COOKIE}={value}",
        "Path=/",
        "SameSite=Lax",
        f"Max-Age={THEME_MAX_AGE}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def stamp_html_theme(page: str, theme: str) -> str:
    """Write data-theme onto the opening html tag without inline script."""
    value = normalize_theme(theme)
    if "<html " not in page:
        return page
    start = page.find("<html ")
    end = page.find(">", start)
    if start < 0 or end < 0:
        return page
    tag = page[start:end]
    if "data-theme=" in tag:
        return page
    stamped = tag + f' data-theme="{value}"'
    return page[:start] + stamped + page[end:]
