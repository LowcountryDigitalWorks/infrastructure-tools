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
"""
from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from durable_mailbox import STATUS_NOTICE
from message_board_ui_v0 import Stage2RoomBoardProjection
from relay import RelayError
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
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


def render_inbox_html(
    *,
    role: str,
    rooms: list[dict[str, Any]],
    selected_room: str | None = None,
    room_rows: list[dict[str, Any]] | None = None,
    presence: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained, zero-script, XSS-escaped HTML inbox page."""
    esc_role = html.escape(role, quote=True)
    esc_notice = html.escape(STATUS_NOTICE, quote=True)
    esc_presence = html.escape(
        str(presence.get("state", "UNKNOWN")) if isinstance(presence, dict) else "UNKNOWN",
        quote=True,
    )

    room_items: list[str] = []
    for room in rooms:
        rid = str(room.get("room_id", ""))
        title = str(room.get("title", rid))
        unread = int(room.get("unread_count", 0))
        kind = str(room.get("room_kind", "UNKNOWN"))
        selected_cls = " class='room active'" if selected_room == rid else " class='room'"
        unread_cls = "badge badge-unread" if unread > 0 else "badge"
        room_items.append(
            f"<li{selected_cls}><div><strong>{html.escape(title, quote=True)}</strong> "
            f"<span class='muted'><code>{html.escape(rid, quote=True)}</code> &middot; "
            f"{html.escape(kind, quote=True)}</span></div>"
            f"<span class='{unread_cls}'>unread: {unread}</span></li>"
        )
    rooms_html = "\n".join(room_items) if room_items else "<li class='room muted'>No rooms</li>"

    rows_html = ""
    if selected_room is not None:
        row_items: list[str] = []
        for row in room_rows or []:
            sender = html.escape(str(row.get("sender", "UNKNOWN")), quote=True)
            mid = html.escape(str(row.get("message_id", "")), quote=True)
            preview = html.escape(str(row.get("preview", row.get("body_preview", ""))), quote=True)
            status = html.escape(str(row.get("delivery_status", STATUS_NOTICE)), quote=True)
            row_items.append(
                f"<tr><td><code>{mid}</code></td><td>{sender}</td>"
                f"<td>{preview}</td><td><span class='badge'>{status}</span></td></tr>"
            )
        body_rows = "\n".join(row_items) or "<tr><td colspan='4' class='muted'>No messages</td></tr>"
        rows_html = (
            f"<h2>Room: {html.escape(selected_room, quote=True)}</h2>"
            "<div class='table-wrap'><table><thead><tr><th>Message ID</th><th>Sender</th>"
            "<th>Preview</th><th>Status</th></tr></thead>"
            f"<tbody>{body_rows}</tbody></table></div>"
        )

    return (
        "<!doctype html>"
        "<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>LDW Relay Local Inbox (v0)</title>"
        "<style>"
        ":root{color-scheme:light dark;--bg:#faf9f9;--card:#fff;--fg:#111;--muted:#555;--line:#ddd;--badge:#eef2f6;--accent:#e8f1fb}"
        "@media (prefers-color-scheme:dark){:root{--bg:#111;--card:#1b1b1b;--fg:#eee;--muted:#aaa;--line:#333;--badge:#262c34;--accent:#1e2b3a}}"
        "*{box-sizing:border-box}"
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;background:var(--bg);color:var(--fg);line-height:1.45}"
        "h1{font-size:22px;margin:0 0 8px}h2{font-size:17px;margin:24px 0 10px}"
        ".meta{color:var(--muted);font-size:13px;margin:0 0 16px}"
        ".pill-row{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}"
        ".badge{display:inline-block;padding:2px 8px;border-radius:999px;background:var(--badge);font-size:12px;color:var(--fg)}"
        ".badge-unread{background:var(--accent);font-weight:600}"
        ".rooms{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:8px}"
        ".room{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}"
        ".room.active{background:var(--accent)}"
        ".muted{color:var(--muted);font-size:13px}"
        ".table-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}"
        "table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}"
        "tr:last-child td{border-bottom:none}"
        "</style></head><body>"
        "<h1>LDW Relay Local Inbox (v0 &mdash; Poll-Only)</h1>"
        "<div class='pill-row'>"
        f"<span class='badge'>Role: {esc_role}</span>"
        f"<span class='badge'>Presence: {esc_presence}</span>"
        "<span class='badge'>Allowance: UNKNOWN</span>"
        "<span class='badge'>wake_authority: NONE</span>"
        f"<span class='badge'>Rooms: {len(rooms)}</span>"
        "</div>"
        f"<p class='meta'>Delivery note: {esc_notice}</p>"
        "<h2>Rooms</h2>"
        f"<ul class='rooms'>{rooms_html}</ul>"
        f"{rows_html}"
        "</body></html>"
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
                )
                return

            if path == "/":
                role = self._auth_role(query)
                if role is None:
                    self._send_html(
                        200,
                        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
                        "<title>LDW Relay Local Inbox (v0)</title></head><body>"
                        "<h1>LDW Relay Local Inbox (v0)</h1>"
                        "<p>Loopback-only poll-only inbox. Provide "
                        "<code>?role=&lt;role&gt;</code> and "
                        "<code>Authorization: Bearer &lt;token&gt;</code>.</p>"
                        "</body></html>",
                    )
                    return
                proj = Stage2RoomBoardProjection(role, messenger)
                rooms = proj.list_room_summaries()["rooms"]
                presence = messenger.get_presence(role, role)
                selected = query.get("room_id", [None])[0]
                rows = None
                if selected is not None and _SAFE_ID_RE.match(selected):
                    room_page = proj.read_room_rows(selected)
                    rows = room_page.get("rows", []) if isinstance(room_page, dict) else room_page
                else:
                    selected = None
                self._send_html(
                    200,
                    render_inbox_html(
                        role=role,
                        rooms=rooms,
                        selected_room=selected,
                        room_rows=rows,
                        presence=presence,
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
        description="LDW Chat Relay loopback-only local web inbox (v0, poll-only)"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--journal-dir", required=True)
    args = parser.parse_args(argv)

    safe_host = assert_loopback_host(args.host)
    secret_env = os.environ.get("LDW_RELAY_MASTER_SECRET")
    if not secret_env:
        raise SystemExit("LDW_RELAY_MASTER_SECRET environment variable is required")
    messenger = Stage2Messenger(
        secret_env.encode("utf-8"), Path(args.journal_dir), opt_in=STAGE2_OPT_IN
    )
    server = create_loopback_server(messenger, host=safe_host, port=args.port)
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
