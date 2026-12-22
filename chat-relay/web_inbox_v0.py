"""Loopback-only zero-dependency HTML/JSON local web inbox extending Stage2RoomBoardProjection.

Security invariants:
- Refuses any non-loopback bind host (only `127.0.0.1`, `localhost`, `::1`).
- Strict Content-Security-Policy (no scripts, no external assets, no framing).
- All HTML values escaped with `html.escape(..., quote=True)`.
- Role-token authentication via `Authorization: Bearer <token>` on `/api/*` and
  optional on `/` (returns minimal unauthenticated landing when absent).
- Never exposes master secrets, tokens, or raw SQLite paths.
- NOT started automatically as a standing listener; invoke manually only if
  explicitly approved by the owner.

UX & accessibility invariants (Release W):
- WCAG 2.2 skip link (`#main` with `tabindex='-1'`), semantic landmarks
  (`<header>`, `<nav>`, `<main>`, `<footer>`), `aria-current='page'`, and
  high-contrast `:focus-visible` outlines (zero JavaScript).
- Copy-friendly ID chips (`user-select: all`), UTC timestamp formatting,
  clickable room links, and read-only `/status` view backed by `health_report.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from durable_mailbox import STATUS_NOTICE
from health_report import build_health_report
from message_board_ui_v0 import Stage2RoomBoardProjection
from relay import RelayError
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
MAX_SEARCH_QUERY_LEN = 128
_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

_BASE_CSS = (
    ":root{color-scheme:light dark;--bg:#faf9f9;--card:#fff;--fg:#111;--muted:#525866;"
    "--line:#d8dee6;--badge:#eef2f6;--accent:#e4effc;--accent-fg:#0b3b75;"
    "--focus:#0b57d0;--ok:#e6f4ea;--ok-fg:#135d2d;--warn:#fef3c7;--warn-fg:#78350f}"
    "@media (prefers-color-scheme:dark){:root{--bg:#101216;--card:#181b21;--fg:#f1f3f5;"
    "--muted:#a3aab8;--line:#2d333d;--badge:#232832;--accent:#1b2c44;--accent-fg:#a8cbff;"
    "--focus:#8ab4f8;--ok:#143020;--ok-fg:#86efac;--warn:#3b2b10;--warn-fg:#fde68a}}"
    "*{box-sizing:border-box}"
    "body{font-family:system-ui,-apple-system,sans-serif;max-width:980px;margin:0 auto;"
    "padding:20px 16px 40px;background:var(--bg);color:var(--fg);line-height:1.45}"
    ".skip-link{position:absolute;top:-4rem;left:16px;padding:8px 12px;border-radius:8px;"
    "background:var(--card);color:var(--fg);border:2px solid var(--focus);z-index:10;"
    "text-decoration:none;font-weight:600}"
    ".skip-link:focus{top:12px}"
    "a{color:var(--accent-fg);text-underline-offset:2px}"
    ":focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px}"
    "header{margin-bottom:16px}"
    "h1{font-size:22px;margin:0 0 8px}h2{font-size:17px;margin:22px 0 10px}"
    "nav{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 0}"
    "nav a{display:inline-flex;align-items:center;min-height:32px;padding:4px 12px;"
    "border-radius:8px;border:1px solid var(--line);background:var(--card);"
    "text-decoration:none;font-size:13px;color:var(--fg)}"
    "nav a[aria-current='page']{background:var(--accent);color:var(--accent-fg);"
    "border-color:var(--focus);font-weight:600}"
    ".meta{color:var(--muted);font-size:13px;margin:0 0 14px}"
    ".pill-row{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px}"
    ".badge{display:inline-block;padding:2px 9px;border-radius:999px;background:var(--badge);font-variant-numeric:tabular-nums;"
    "font-size:12px;color:var(--fg);border:1px solid transparent}"
    ".badge-unread{background:var(--accent);color:var(--accent-fg);font-weight:600}"
    ".badge-ok{background:var(--ok);color:var(--ok-fg);font-weight:600}"
    ".badge-warn{background:var(--warn);color:var(--warn-fg);font-weight:600}"
    ".rooms{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:8px}"
    ".room{background:var(--card);border:1px solid var(--line);border-radius:10px;"
    "padding:10px 12px;display:flex;justify-content:space-between;align-items:center;"
    "gap:12px;flex-wrap:wrap}"
    ".room.active{background:var(--accent);border-color:var(--focus)}"
    ".room-link{text-decoration:none;color:var(--fg);display:inline-flex;align-items:center;"
    "min-height:28px;font-weight:600}"
    ".id-chip{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;"
    "background:var(--badge);padding:1px 6px;border-radius:6px;user-select:all;overflow-wrap:anywhere}"
    ".muted{color:var(--muted);font-size:13px}"
    ".card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}"
    ".table-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}"
    "table{border-collapse:collapse;width:100%;font-size:13px}"
    "th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}"
    "th{font-weight:600;background:var(--badge)}"
    "tr:last-child td{border-bottom:none}"
    "footer{margin-top:28px;padding-top:12px;border-top:1px solid var(--line);"
    "font-size:12px;color:var(--muted)}"
    ".sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}"
    "@media print{body{max-width:none;padding:0;background:#fff;color:#000}"
    ".skip-link,nav,.quick-links{display:none!important}"
    ".card,.room,.table-wrap{break-inside:avoid;border-color:#999}}"
)


def assert_loopback_host(host: str) -> str:
    """Fail closed unless `host` is a loopback address or `localhost`."""
    if type(host) is not str or not host.strip():
        raise RelayError(400, "NON_LOCAL_BIND_REFUSED")
    cleaned = host.strip()
    if cleaned.casefold() == "localhost":
        return cleaned
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise RelayError(400, "NON_LOCAL_BIND_REFUSED") from exc
    if not ip.is_loopback:
        raise RelayError(400, "NON_LOCAL_BIND_REFUSED")
    return cleaned


def format_utc_timestamp(value: Any) -> str:
    """Format an epoch seconds/milliseconds value or ISO string into readable UTC."""
    if value is None or value == "":
        return "—"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return "—"
    return str(value)


def normalize_search_query(raw: str | None) -> str | None:
    """Normalize and bound a zero-JS `?q=` message search query."""
    if not isinstance(raw, str):
        return None
    cleaned = " ".join(raw.split())
    if not cleaned:
        return None
    return cleaned[:MAX_SEARCH_QUERY_LEN]


def filter_room_rows(rows: list[dict[str, Any]], query: str | None) -> list[dict[str, Any]]:
    """Case-insensitive substring filter over bounded message row fields."""
    norm = normalize_search_query(query)
    if norm is None:
        return rows
    needle = norm.casefold()
    matched: list[dict[str, Any]] = []
    for row in rows:
        haystack = " ".join(
            str(row.get(k, ""))
            for k in ("message_id", "sender", "preview", "body_preview", "body")
            if row.get(k) is not None
        ).casefold()
        if needle in haystack:
            matched.append(row)
    return matched


def _page_shell(
    *,
    title: str,
    heading: str,
    body_html: str,
    active_nav: str = "inbox",
    role: str | None = None,
) -> str:
    q_role = f"?role={quote(role, safe='')}" if role else ""
    nav_items = [
        ("inbox", f"/{q_role}", "Inbox"),
        ("status", f"/status{q_role}", "Health Status"),
        ("api_health", "/api/health", "JSON Health"),
    ]
    nav_html = "".join(
        f"<a href='{href}'"
        + (" aria-current='page'" if key == active_nav else "")
        + f">{label}</a>"
        for key, href, label in nav_items
    )
    return (
        "<!doctype html>"
        "<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title, quote=True)}</title>"
        f"<style>{_BASE_CSS}</style></head><body>"
        "<a class='skip-link' href='#main'>Skip to main content</a>"
        "<header>"
        f"<h1>{html.escape(heading, quote=True)}</h1>"
        f"<nav aria-label='Inbox views'>{nav_html}</nav>"
        "</header>"
        f"<main id='main' tabindex='-1'>{body_html}</main>"
        "<footer>Loopback-only, zero-JS, poll-only view &middot; "
        "<code>wake_authority: NONE</code> &middot; No secrets exposed.</footer>"
        "</body></html>"
    )


def render_inbox_html(
    *,
    role: str,
    rooms: list[dict[str, Any]],
    selected_room: str | None = None,
    room_rows: list[dict[str, Any]] | None = None,
    presence: dict[str, Any] | None = None,
    search_query: str | None = None,
) -> str:
    """Render a self-contained, zero-script, accessible, XSS-escaped HTML inbox page."""
    esc_role = html.escape(role, quote=True)
    esc_notice = html.escape(STATUS_NOTICE, quote=True)
    esc_presence = html.escape(
        str(presence.get("state", "UNKNOWN")) if isinstance(presence, dict) else "UNKNOWN",
        quote=True,
    )
    total_unread = sum(int(r.get("unread_count", 0)) for r in rooms)

    room_items: list[str] = []
    for room in rooms:
        rid = str(room.get("room_id", ""))
        title = str(room.get("title", rid))
        unread = int(room.get("unread_count", 0))
        kind = str(room.get("room_kind", "UNKNOWN"))
        is_active = selected_room == rid
        selected_cls = " class='room active'" if is_active else " class='room'"
        unread_cls = "badge badge-unread" if unread > 0 else "badge"
        current_attr = " aria-current='page'" if is_active else ""
        href = f"/?role={quote(role, safe='')}&amp;room_id={quote(rid, safe='')}"
        room_items.append(
            f"<li{selected_cls}><div>"
            f"<a class='room-link' href='{href}'{current_attr}>{html.escape(title, quote=True)}</a> "
            f"<span class='muted'><code class='id-chip'>{html.escape(rid, quote=True)}</code> &middot; "
            f"{html.escape(kind, quote=True)}</span></div>"
            f"<span class='{unread_cls}' aria-label='{unread} unread messages'>unread: {unread}</span></li>"
        )
    rooms_html = (
        "\n".join(room_items)
        if room_items
        else "<li class='room muted'>No rooms available yet for this role. Rooms appear once initialized.</li>"
    )

    rows_html = ""
    norm_query = normalize_search_query(search_query)
    if selected_room is not None:
        esc_sel = html.escape(selected_room, quote=True)
        all_rows = list(room_rows or [])
        filtered_rows = filter_room_rows(all_rows, norm_query)
        filter_html = ""
        if norm_query is not None:
            esc_q = html.escape(norm_query, quote=True)
            clear_href = f"/?role={quote(role, safe='')}&amp;room_id={quote(selected_room, safe='')}"
            filter_html = (
                "<p class='meta' role='status'>"
                f"Filter <code class='id-chip'>{esc_q}</code>: "
                f"showing {len(filtered_rows)} of {len(all_rows)} messages &middot; "
                f"<a href='{clear_href}'>Clear filter</a></p>"
            )
        else:
            filter_html = (
                "<p class='meta'>Filter messages with "
                "<code>?q=&lt;term&gt;</code> in the URL (zero-JS, case-insensitive).</p>"
            )
        row_items: list[str] = []
        for row in filtered_rows:
            sender = html.escape(str(row.get("sender", "UNKNOWN")), quote=True)
            mid = html.escape(str(row.get("message_id", "")), quote=True)
            preview = html.escape(str(row.get("preview", row.get("body_preview", ""))), quote=True)
            status = html.escape(str(row.get("delivery_status", STATUS_NOTICE)), quote=True)
            raw_ts = row.get("created_at") or row.get("timestamp") or row.get("created_ms")
            ts_label = html.escape(format_utc_timestamp(raw_ts), quote=True)
            row_items.append(
                f"<tr><td><code class='id-chip'>{mid}</code></td>"
                f"<td>{sender}</td>"
                f"<td>{preview}</td>"
                f"<td class='muted'>{ts_label}</td>"
                f"<td><span class='badge'>{status}</span></td></tr>"
            )
        body_rows = (
            "\n".join(row_items)
            or ("<tr><td colspan='5' class='muted'>No messages matched that filter.</td></tr>" if norm_query is not None else "<tr><td colspan='5' class='muted'>No messages in this room yet.</td></tr>")
        )
        rows_html = (
            f"<section aria-labelledby='room-heading'>"
            f"<h2 id='room-heading'>Room: <code class='id-chip'>{esc_sel}</code></h2>"
            f"{filter_html}"
            "<div class='table-wrap'><table>"
            f"<caption class='sr-only'>Messages in room {esc_sel}</caption>"
            "<thead><tr><th scope='col'>Message ID</th><th scope='col'>Sender</th>"
            "<th scope='col'>Preview</th><th scope='col'>Time (UTC)</th>"
            "<th scope='col'>Status</th></tr></thead>"
            f"<tbody>{body_rows}</tbody></table></div></section>"
        )

    unread_pill_cls = "badge badge-unread" if total_unread > 0 else "badge"
    body = (
        "<div class='pill-row' role='status' aria-label='Inbox summary'>"
        f"<span class='badge'>Role: {esc_role}</span>"
        f"<span class='badge'>Presence: {esc_presence}</span>"
        "<span class='badge'>Allowance: UNKNOWN</span>"
        "<span class='badge'>wake_authority: NONE</span>"
        f"<span class='badge'>Rooms: {len(rooms)}</span>"
        f"<span class='{unread_pill_cls}'>Total unread: {total_unread}</span>"
        "</div>"
        f"<p class='meta'>Delivery note: {esc_notice}</p>"
        "<section aria-labelledby='rooms-heading'>"
        "<h2 id='rooms-heading'>Rooms</h2>"
        f"<ul class='rooms'>{rooms_html}</ul>"
        "</section>"
        f"{rows_html}"
    )
    return _page_shell(
        title="LDW Relay Local Inbox (v0)",
        heading="LDW Relay Local Inbox (v0 — Poll-Only)",
        body_html=body,
        active_nav="inbox",
        role=role,
    )


def render_status_html(report: dict[str, Any], *, role: str | None = None) -> str:
    """Render a read-only, secret-redacted HTML operator status page."""
    safe_role = role if isinstance(role, str) and _SAFE_ID_RE.match(role) else None
    inbox_href = f"/?role={quote(safe_role, safe='')}" if safe_role else "/"
    ok = bool(report.get("ok"))
    status_label = html.escape(str(report.get("status", "UNKNOWN")), quote=True)
    badge_cls = "badge badge-ok" if ok else "badge badge-warn"
    doc = report.get("doctor", {})
    cfg = report.get("config", {})
    corr = html.escape(str(report.get("correlation_id", "")), quote=True)
    ts_str = html.escape(format_utc_timestamp(report.get("generated_at")), quote=True)
    warnings = doc.get("warnings") or []

    warn_html = ""
    if warnings:
        items = "".join(
            f"<li>{html.escape(str(w), quote=True)}</li>" for w in warnings
        )
        warn_html = (
            "<section aria-labelledby='warn-heading'>"
            "<h2 id='warn-heading'>Warnings</h2>"
            f"<div class='card'><ul>{items}</ul></div></section>"
        )

    cfg_note = "OK" if cfg.get("ok") else html.escape(str(cfg.get("error", "ERROR")), quote=True)
    rows = [
        ("Status", status_label),
        ("Correlation ID", f"<code class='id-chip'>{corr}</code>"),
        ("Generated (UTC)", ts_str),
        ("Core modules", f"{int(doc.get('loaded_modules', 0))}/{int(doc.get('total_modules', 0))}"),
        ("Registry bindings", str(int(doc.get("registry_bindings", 0)))),
        ("poll_only_ok", str(bool(doc.get("poll_only_ok")))),
        ("wake_none_ok", str(bool(doc.get("wake_none_ok")))),
        ("Config", cfg_note),
        ("wake_authority", html.escape(str(report.get("wake_authority", "NONE")), quote=True)),
        ("standing_listener_started", str(bool(report.get("standing_listener_started", False)))),
    ]
    tr_html = "\n".join(
        f"<tr><th scope='row'>{html.escape(k, quote=True)}</th><td>{v}</td></tr>"
        for k, v in rows
    )
    body = (
        "<div class='pill-row' role='status'>"
        f"<span class='{badge_cls}'>{status_label}</span>"
        "<span class='badge'>wake_authority: NONE</span>"
        "<span class='badge'>Read-only snapshot</span>"
        "</div>"
        "<section aria-labelledby='diag-heading'>"
        "<h2 id='diag-heading'>Preflight Summary</h2>"
        "<div class='table-wrap'><table>"
        "<caption class='sr-only'>LDW Relay operator health checks</caption>"
        f"<tbody>{tr_html}</tbody></table></div></section>"
        f"{warn_html}"
        "<p class='meta quick-links'>"
        f"Quick links: <a href='{inbox_href}'>Back to Inbox</a> &middot; "
        "<a href='/api/health'>JSON Health</a> &middot; "
        "<code>GET /api/rooms?role=&lt;role&gt;</code> (Bearer auth)"
        "</p>"
    )
    return _page_shell(
        title="LDW Relay Health Status (v0)",
        heading="LDW Relay Operator Status (Read-Only)",
        body_html=body,
        active_nav="status",
        role=safe_role,
    )


def render_error_html(
    *,
    code: str,
    message: str,
    role: str | None = None,
) -> str:
    """Render a minimal, XSS-escaped HTML error page with a safe return link."""
    esc_code = html.escape(code, quote=True)
    esc_msg = html.escape(message, quote=True)
    back_href = f"/?role={quote(role, safe='')}" if role else "/"
    body = (
        "<div class='card' role='alert'>"
        f"<p><span class='badge badge-warn'>{esc_code}</span> {esc_msg}</p>"
        f"<p class='muted'><a href='{back_href}'>Return to Inbox</a></p>"
        "</div>"
    )
    return _page_shell(
        title=f"LDW Relay — {code}",
        heading="LDW Relay Local Inbox (v0 — Poll-Only)",
        body_html=body,
        active_nav="inbox",
        role=role,
    )


def _render_landing_html() -> str:
    body = (
        "<div class='card'>"
        "<p>Loopback-only, poll-only inbox. To inspect rooms, provide "
        "<code>?role=&lt;role&gt;</code> and an "
        "<code>Authorization: Bearer &lt;token&gt;</code> header.</p>"
        "<p class='muted'>Use the <strong>Health Status</strong> tab above for a redacted "
        "read-only preflight snapshot, or <strong>JSON Health</strong> for machine-readable output.</p>"
        "</div>"
    )
    return _page_shell(
        title="LDW Relay Local Inbox (v0)",
        heading="LDW Relay Local Inbox (v0 — Poll-Only)",
        body_html=body,
        active_nav="inbox",
    )


def _extract_bearer(header_value: str | None) -> str | None:
    if not header_value:
        return None
    parts = header_value.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].casefold() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def make_inbox_handler(messenger: Stage2Messenger, *, config: Any | None = None):
    """Create a request handler bound to a Stage2Messenger instance."""
    handler_timeout = 10 if config is None else int(getattr(config, "http_timeout_s", 10))

    class _InboxHandler(BaseHTTPRequestHandler):
        timeout = handler_timeout

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr logging so tokens/paths never leak into logs.
            return

        def _send_headers(
            self,
            status: int,
            content_type: str | None,
            length: int | None,
            *,
            etag: str | None = None,
            cache_control: str = "no-store",
        ) -> None:
            self.send_response(status)
            if content_type is not None:
                self.send_header("Content-Type", content_type)
            if length is not None:
                self.send_header("Content-Length", str(length))
            if etag is not None:
                self.send_header("ETag", etag)
            self.send_header("Content-Security-Policy", _CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", cache_control)
            self.end_headers()

        def _etag_matches(self, etag: str) -> bool:
            inm = self.headers.get("If-None-Match")
            if not inm:
                return False
            candidates = [part.strip() for part in inm.split(",") if part.strip()]
            weak_etag = etag if etag.startswith("W/") else f"W/{etag}"
            for cand in candidates:
                if cand == "*":
                    return True
                cand_norm = cand[2:].strip() if cand.startswith("W/") else cand
                etag_norm = etag[2:].strip() if etag.startswith("W/") else etag
                if cand_norm == etag_norm or cand == weak_etag:
                    return True
            return False

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            conditional: bool = False,
        ) -> None:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
            etag = f'"{hashlib.sha256(raw).hexdigest()[:32]}"' if conditional else None
            if conditional and etag is not None and self._etag_matches(etag):
                self._send_headers(
                    304,
                    None,
                    None,
                    etag=etag,
                    cache_control="private, no-cache",
                )
                return
            self._send_headers(
                status,
                "application/json; charset=utf-8",
                len(raw),
                etag=etag,
                cache_control="private, no-cache" if conditional else "no-store",
            )
            self.wfile.write(raw)

        def _send_html(self, status: int, body: str) -> None:
            raw = body.encode("utf-8")
            self._send_headers(status, "text/html; charset=utf-8", len(raw))
            self.wfile.write(raw)

        def _auth_role(self, query: dict[str, list[str]]) -> str | None:
            role_values = query.get("role")
            if not role_values or len(role_values) != 1:
                return None
            role = role_values[0].strip()
            if not _SAFE_ID_RE.match(role):
                return None
            token = _extract_bearer(self.headers.get("Authorization"))
            if token is None:
                return None
            try:
                messenger.authenticate(role, token)
            except RelayError:
                return None
            return role

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query, keep_blank_values=False)

            if path == "/api/health":
                self._send_json(
                    200,
                    {"ok": True, "mode": "poll_only", "wake_authority": "NONE"},
                    conditional=True,
                )
                return

            if path == "/status":
                raw_roles = query.get("role")
                nav_role = (
                    raw_roles[0].strip()
                    if raw_roles and len(raw_roles) == 1 and _SAFE_ID_RE.match(raw_roles[0].strip())
                    else None
                )
                report = build_health_report()
                self._send_html(
                    200 if report["ok"] else 503,
                    render_status_html(report, role=nav_role),
                )
                return

            if path in ("/", "/inbox"):
                role = self._auth_role(query)
                if role is None:
                    self._send_html(200, _render_landing_html())
                    return
                proj = Stage2RoomBoardProjection(role, messenger)
                rooms = proj.list_room_summaries()["rooms"]
                presence = messenger.get_presence(role, role)
                selected = query.get("room_id", [None])[0]
                rows = None
                if selected is not None and _SAFE_ID_RE.match(selected):
                    try:
                        room_page = proj.read_room_rows(selected)
                    except RelayError as exc:
                        self._send_html(
                            exc.status,
                            render_error_html(
                                code=exc.code,
                                message=f"Room '{selected}' is not accessible for this role.",
                                role=role,
                            ),
                        )
                        return
                    rows = room_page.get("rows", []) if isinstance(room_page, dict) else room_page
                else:
                    selected = None
                raw_q = query.get("q", [None])[0]
                self._send_html(
                    200,
                    render_inbox_html(
                        role=role,
                        rooms=rooms,
                        selected_room=selected,
                        room_rows=rows,
                        presence=presence,
                        search_query=raw_q,
                    ),
                )
                return

            if path == "/api/rooms":
                role = self._auth_role(query)
                if role is None:
                    self._send_json(401, {"error": "UNAUTHORIZED"})
                    return
                proj = Stage2RoomBoardProjection(role, messenger)
                self._send_json(
                    200,
                    {
                        "role": role,
                        "rooms": proj.list_room_summaries()["rooms"],
                        "allowance": "UNKNOWN",
                        "wake_authority": "NONE",
                    },
                    conditional=True,
                )
                return

            if path.startswith("/api/rooms/"):
                room_id = path[len("/api/rooms/") :]
                if not _SAFE_ID_RE.match(room_id):
                    self._send_json(400, {"error": "INVALID_ROOM_ID"})
                    return
                role = self._auth_role(query)
                if role is None:
                    self._send_json(401, {"error": "UNAUTHORIZED"})
                    return
                proj = Stage2RoomBoardProjection(role, messenger)
                try:
                    room_page = proj.read_room_rows(room_id)
                except RelayError as exc:
                    self._send_json(exc.status, {"error": exc.code})
                    return
                rows = room_page.get("rows", []) if isinstance(room_page, dict) else room_page
                self._send_json(
                    200,
                    {
                        "room_id": room_id,
                        "rows": rows,
                        "delivery_status": STATUS_NOTICE,
                    },
                    conditional=True,
                )
                return

            self._send_json(404, {"error": "NOT_FOUND"})

    return _InboxHandler


class _HardenedLoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16


def create_loopback_server(
    messenger: Stage2Messenger,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    config: Any | None = None,
) -> ThreadingHTTPServer:
    """Create a loopback-only ThreadingHTTPServer without starting it forever."""
    safe_host = assert_loopback_host(host)
    return _HardenedLoopbackServer(
        (safe_host, port), make_inbox_handler(messenger, config=config)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="LDW Chat Relay loopback-only local web inbox (v0, poll-only)",
        epilog="Exit codes: 0=clean shutdown, 2=usage/config error (non-loopback bind or missing secret).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Loopback host only (127.0.0.1, localhost, ::1).")
    parser.add_argument("--port", type=int, default=8765, help="Loopback TCP port (default: 8765).")
    parser.add_argument("--journal-dir", required=True, help="Path to Stage 2 journal directory.")
    args = parser.parse_args(argv)

    try:
        safe_host = assert_loopback_host(args.host)
    except RelayError as exc:
        print(f"[ERR] {exc.code}: refusing non-loopback bind host", file=sys.stderr)
        return 2
    secret_env = os.environ.get("RELAY_MASTER_SECRET")
    if not secret_env:
        print("[ERR] RELAY_MASTER_SECRET environment variable is required", file=sys.stderr)
        return 2
    messenger = Stage2Messenger(
        secret_env.encode("utf-8"), Path(args.journal_dir), opt_in=STAGE2_OPT_IN
    )
    try:
        server = create_loopback_server(messenger, host=safe_host, port=args.port)
    except Exception:
        messenger.close()
        raise
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        messenger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
