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
        room_items.append(
            f"<li><strong>{html.escape(title, quote=True)}</strong> "
            f"(<code>{html.escape(rid, quote=True)}</code>, "
            f"{html.escape(kind, quote=True)}) "
            f"&mdash; unread: {unread}</li>"
        )
    rooms_html = "\n".join(room_items) if room_items else "<li>No rooms</li>"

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
                f"<td>{preview}</td><td>{status}</td></tr>"
            )
        body_rows = "\n".join(row_items) or "<tr><td colspan='4'>No messages</td></tr>"
        rows_html = (
            f"<h2>Room: {html.escape(selected_room, quote=True)}</h2>"
            "<table><thead><tr><th>Message ID</th><th>Sender</th>"
            "<th>Preview</th><th>Status</th></tr></thead>"
            f"<tbody>{body_rows}</tbody></table>"
        )

    return (
        "<!doctype html>"
        "<html lang='en'><head><meta charset='utf-8'>"
        "<title>LDW Relay Local Inbox (v0)</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#111}"
        "table{border-collapse:collapse;width:100%;margin-top:12px}"
        "th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;font-size:14px}"
        ".meta{color:#444;font-size:13px}"
        "</style></head><body>"
        "<h1>LDW Relay Local Inbox (v0 &mdash; Poll-Only)</h1>"
        f"<p class='meta'>Role: <strong>{esc_role}</strong> | "
        f"Presence: <strong>{esc_presence}</strong> | "
        "Allowance: <strong>UNKNOWN</strong> | "
        f"Delivery note: {esc_notice}</p>"
        "<h2>Rooms</h2>"
        f"<ul>{rooms_html}</ul>"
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


def make_inbox_handler(messenger: Stage2Messenger):
    """Create a request handler bound to a Stage2Messenger instance."""

    class _InboxHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr logging so tokens/paths never leak into logs.
            return

        def _send_headers(self, status: int, content_type: str, length: int) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Content-Security-Policy", _CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
            self._send_headers(status, "application/json; charset=utf-8", len(raw))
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
                )
                return

            self._send_json(404, {"error": "NOT_FOUND"})

    return _InboxHandler


def create_loopback_server(
    messenger: Stage2Messenger, *, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Create a loopback-only ThreadingHTTPServer without starting it forever."""
    safe_host = assert_loopback_host(host)
    return ThreadingHTTPServer((safe_host, port), make_inbox_handler(messenger))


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
