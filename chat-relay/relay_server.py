"""Runnable zero-dependency HTTP relay server for LDW Chat Relay.

Security & governance invariants:
- Python stdlib only (`http.server.ThreadingHTTPServer`, `daemon_threads=True`,
  per-connection `timeout=10`, `request_queue_size=32`).
- Strictly binds to loopback (`127.0.0.1`, `localhost`, `::1`) by default.
  Refuses `0.0.0.0` / `::` / non-loopback hosts unless explicit
  `--bind-tailscale` is passed (and even then permits only Tailscale CGNAT
  `100.64.0.0/10` or loopback addresses, never wildcard `0.0.0.0` / `::`).
- Bearer authentication stores and compares ONLY lowercase 64-hex SHA-256
  digests (`hmac.compare_digest`), loaded from a private `0600` JSON file
  (`--tokens-file`). Zero plaintext tokens in source, logs, or responses.
- Strict CSP (`default-src 'none'`), zero JS, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`.
- Durable storage backed by `Stage2Messenger` (SQLite `journal_mode=DELETE`,
  `synchronous=EXTRA`, HMAC-SHA256 snapshot integrity, capture-before-ACK).
- Structured JSONL request logs via `relay_observability.format_event_jsonl()`
  (recursive secret redaction; never logs message bodies or auth headers).
- Optional non-blocking `event_signal.EventSignaler` (+ `signal.json` snapshot)
  and optional non-blocking `cf_signal_client.CfSignalClient` poke on `POST`.
- NEVER auto-started on import, unit tests, or CI.

Endpoints:
  GET  /, GET /inbox                    Zero-JS HTML inbox (Bearer auth or --local-readonly-inbox)
  GET  /health                          Read-only JSON health (`ETag`/`304`)
  GET  /status                          Read-only HTML health (zero JS, strict CSP)
  GET  /api/rooms                       Bearer-auth room list for caller role
  GET  /api/rooms/<room_id>/messages    Bearer-auth paginated read (`after_seq`, `limit`)
  POST /api/rooms/<room_id>/messages    Bearer-auth durable post (capture-before-ACK)

Exit codes:
  0  Clean shutdown
  1  Runtime / server startup error
  2  Invalid CLI arguments, unsafe bind host, or missing/invalid config/secrets
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import html
from urllib.parse import parse_qs, quote, unquote, urlparse

from cf_signal_client import CfSignalClient
from durable_mailbox import OPT_IN as STAGE2_OPT_IN, STATUS_NOTICE, DurableRefused
from event_signal import EventSignaler
from frontdoor_bearer import (
    MAX_BODY_BYTES,
    MAX_JSON_BYTES,
    BearerRoleBinding,
    _extract_bearer_token,
    digest_bearer_token,
)
from health_report import build_health_report
from relay import RelayError, canonical_id, role_name
from relay_common import assert_no_secret_markers
from relay_observability import format_event_jsonl, new_correlation_id, redact_sensitive
from stage2_messenger import Stage2Messenger
from message_board_ui_v0 import Stage2RoomBoardProjection
from web_inbox_v0 import (
    _CSP,
    _CSP_COMPOSE,
    _render_landing_html,
    assert_loopback_host,
    generate_csrf_token,
    render_error_html,
    DEFAULT_PAGE_LIMIT,
    normalize_limit,
    normalize_offset,
    render_inbox_html,
    render_status_html,
    verify_csrf_token,
)

SERVER_VERSION = "0.1"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8788
DEFAULT_LIMIT = 20
MAX_LIMIT = 20
DEFAULT_REQUEST_TIMEOUT_S = 10
_TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
_ROOM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_POST_FIELDS = frozenset({"message_id", "body", "reply_to"})


def _etag_for_bytes(data: bytes) -> str:
    return f'"sha256-{hashlib.sha256(data).hexdigest()[:32]}"'


def _matches_if_none_match(header_value: str | None, etag: str) -> bool:
    if not header_value:
        return False
    for candidate in header_value.split(","):
        token = candidate.strip()
        if token == "*":
            return True
        if token.startswith("W/"):
            token = token[2:].strip()
        if token == etag:
            return True
    return False


def validate_bind_host(host: str, *, allow_tailscale: bool = False) -> str:
    """Validate server bind address; fail closed against wildcard or WAN binds."""
    if type(host) is not str or not host.strip():
        raise RelayError(400, "NON_LOCAL_BIND_REFUSED")
    cleaned = host.strip()
    if not allow_tailscale:
        return assert_loopback_host(cleaned)
    if cleaned.casefold() == "localhost":
        return cleaned
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise RelayError(400, "NON_LOCAL_BIND_REFUSED") from exc
    if ip.is_unspecified or ip.is_multicast:
        raise RelayError(400, "WILDCARD_BIND_REFUSED")
    if ip.is_loopback:
        return cleaned
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_NET:
        return cleaned
    raise RelayError(400, "NON_TAILSCALE_BIND_REFUSED")


def load_token_bindings(tokens_path: str | Path) -> tuple[BearerRoleBinding, ...]:
    """Load SHA-256 digest-only bearer bindings from a private JSON file."""
    path = Path(tokens_path)
    if path.is_symlink():
        raise RelayError(400, "TOKENS_SYMLINK_REFUSED")
    if not path.is_file():
        raise RelayError(400, "TOKENS_FILE_MISSING")
    raw = path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, json.JSONDecodeError) as exc:
        raise RelayError(400, "INVALID_TOKENS_JSON") from exc

    entries = parsed.get("bindings") if isinstance(parsed, dict) else parsed
    if not isinstance(entries, list) or not entries:
        raise RelayError(400, "INVALID_TOKENS_SCHEMA")

    bindings: list[BearerRoleBinding] = []
    seen_roles: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            raise RelayError(400, "INVALID_TOKENS_SCHEMA")
        if "token" in item or "bearer" in item or "secret" in item:
            raise RelayError(400, "PLAINTEXT_TOKEN_FORBIDDEN")
        role = item.get("role")
        principal_id = item.get("principal_id", role)
        token_sha256 = item.get("token_sha256")
        allowed_rooms = item.get("allowed_rooms")
        allowed_actions = item.get("allowed_actions")
        expires_at = item.get("expires_at")
        active = item.get("active", True)
        if not isinstance(allowed_rooms, list) or not allowed_rooms:
            raise RelayError(400, "EMPTY_ROOM_ALLOWLIST")
        kwargs: dict[str, Any] = {
            "role": role,
            "principal_id": principal_id,
            "token_sha256": token_sha256,
            "allowed_rooms": frozenset(allowed_rooms),
            "expires_at": expires_at,
            "active": bool(active),
        }
        if allowed_actions is not None:
            if not isinstance(allowed_actions, list) or not allowed_actions:
                raise RelayError(400, "INVALID_ACTION_ALLOWLIST")
            kwargs["allowed_actions"] = frozenset(allowed_actions)
        binding = BearerRoleBinding(**kwargs)
        if binding.role in seen_roles:
            raise RelayError(400, "DUPLICATE_ROLE_BINDING")
        seen_roles.add(binding.role)
        bindings.append(binding)
        prev_entries = item.get("previous_tokens")
        if prev_entries is not None:
            if not isinstance(prev_entries, list):
                raise RelayError(400, "INVALID_TOKENS_SCHEMA")
            for prev in prev_entries:
                if not isinstance(prev, dict):
                    raise RelayError(400, "INVALID_TOKENS_SCHEMA")
                if "token" in prev or "bearer" in prev or "secret" in prev:
                    raise RelayError(400, "PLAINTEXT_TOKEN_FORBIDDEN")
                prev_kwargs = dict(kwargs)
                prev_kwargs["token_sha256"] = prev.get("token_sha256")
                prev_kwargs["expires_at"] = prev.get("expires_at")
                prev_kwargs["active"] = bool(active)
                bindings.append(BearerRoleBinding(**prev_kwargs))
    return tuple(bindings)


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RelayServerApp:
    """Thread-safe application state shared across HTTP handler threads."""

    def __init__(
        self,
        *,
        messenger: Stage2Messenger,
        bindings: tuple[BearerRoleBinding, ...],
        store_dir: Path | None = None,
        signal_file: Path | None = None,
        cf_client: CfSignalClient | None = None,
        log_stream: Any = None,
        clock: Any = None,
        local_readonly_inbox: bool = False,
        csrf_secret: bytes | None = None,
    ) -> None:
        if not bindings:
            raise RelayError(400, "EMPTY_TOKEN_BINDINGS")
        self.messenger = messenger
        self.bindings = bindings
        self.store_dir = store_dir
        self.signal_file = signal_file
        self.cf_client = cf_client
        self._log_stream = log_stream if log_stream is not None else sys.stderr
        self.local_readonly_inbox = bool(local_readonly_inbox)
        self._csrf_secret: bytes | None = bytes(csrf_secret) if csrf_secret else None
        self._log_lock = threading.Lock()
        self._clock = clock if clock is not None else time.time
        self._signaler = EventSignaler(clock=self._clock)
        self._signal_lock = threading.Lock()

    def log_event(self, event: str, *, level: str = "INFO", correlation_id: str | None = None, **fields: Any) -> None:
        line = format_event_jsonl(
            event,
            correlation_id=correlation_id or new_correlation_id(),
            level=level,
            component="relay_server",
            fields=redact_sensitive(fields),
            clock=self._clock,
        )
        with self._log_lock:
            self._log_stream.write(line + "\n")
            try:
                self._log_stream.flush()
            except Exception:
                pass

    def authenticate_header(self, authorization_header: object) -> BearerRoleBinding:
        """Constant-time SHA-256 digest lookup across all configured bindings."""
        raw_token = _extract_bearer_token(authorization_header)
        presented = digest_bearer_token(raw_token)
        matched: BearerRoleBinding | None = None
        for binding in self.bindings:
            # Always scan every binding in constant time (no early return leak).
            if hmac.compare_digest(presented, binding.token_sha256):
                matched = binding
        if matched is None:
            hmac.compare_digest(presented, "0" * 64)
            raise RelayError(401, "INVALID_BEARER_TOKEN")
        if not matched.active:
            raise RelayError(403, "TOKEN_REVOKED")
        now = float(self._clock())
        if matched.expires_at is not None and now >= float(matched.expires_at):
            raise RelayError(401, "TOKEN_EXPIRED")
        return matched

    def build_health(self) -> dict[str, Any]:
        return build_health_report(store_dir=self.store_dir)

    def ensure_allowed_rooms(self) -> None:
        """Ensure every room listed in token bindings exists in Stage2Messenger."""
        room_members: dict[str, set[str]] = {}
        for binding in self.bindings:
            for room_id in binding.allowed_rooms:
                if _ROOM_ID_RE.match(room_id):
                    room_members.setdefault(room_id, set()).add(binding.principal_id)
        for room_id, members in sorted(room_members.items()):
            sorted_members = tuple(sorted(members))
            actor = sorted_members[0]
            try:
                self.messenger.create_room(actor, room_id, "room", room_id, sorted_members)
            except RelayError as exc:
                if exc.code not in ("ROOM_EXISTS", "ROOM_ID_CONFLICT"):
                    raise

    def emit_signal_async(
        self,
        *,
        room_id: str,
        seq: int,
        target_principal: str = "gm-dot",
    ) -> None:
        """Record a local payload-free poke and optionally push to CF Worker."""
        poke = {
            "room_id": room_id,
            "seq": int(seq),
            "changed_at": _utc_now_iso(),
            "event_type": "message_persisted",
        }

        def _run() -> None:
            try:
                with self._signal_lock:
                    stale = False
                    try:
                        self._signaler.emit(
                            target_principal,
                            room_id=room_id,
                            seq=poke["seq"],
                            event_type=poke["event_type"],
                        )
                    except RelayError as exc:
                        # Under concurrent POSTs, an older seq thread can acquire
                        # _signal_lock after a newer seq already advanced the room.
                        if exc.code == "SIGNAL_SEQ_REGRESSION":
                            stale = True
                        else:
                            raise
                    if not stale and self.signal_file is not None:
                        self._signaler.write_signal_snapshot(self.signal_file, room_id=room_id)
            except Exception as exc:
                self.log_event(
                    "signal_local_error",
                    level="WARN",
                    room_id=room_id,
                    error_type=type(exc).__name__,
                )
            if self.cf_client is not None:
                try:
                    res = self.cf_client.post_poke(
                        room_id,
                        seq=poke["seq"],
                        changed_at=poke["changed_at"],
                        event_type=poke["event_type"],
                    )
                    self.log_event(
                        "signal_cf_push",
                        level="INFO" if res.ok else "WARN",
                        room_id=room_id,
                        seq=seq,
                        ok=res.ok,
                        decision=res.decision,
                        status_code=res.status_code,
                    )
                except Exception as exc:
                    self.log_event(
                        "signal_cf_error",
                        level="WARN",
                        room_id=room_id,
                        error_type=type(exc).__name__,
                    )

        if self.cf_client is not None or self.signal_file is not None:
            t = threading.Thread(target=_run, daemon=True, name="ldw-relay-poke")
            t.start()


class HardenedRelayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, server_address: tuple[str, int], app: RelayServerApp) -> None:
        self.app = app
        super().__init__(server_address, _make_handler(app))


def _make_handler(app: RelayServerApp) -> type[BaseHTTPRequestHandler]:
    class RelayRequestHandler(BaseHTTPRequestHandler):
        timeout = DEFAULT_REQUEST_TIMEOUT_S
        protocol_version = "HTTP/1.1"
        server_version = f"LDWRelayServer/{SERVER_VERSION}"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress default stderr plain-text access logs; emit redacted JSONL instead.
            return

        def _security_headers(
            self,
            content_type: str,
            content_length: int,
            *,
            etag: str | None = None,
            csp: str = _CSP,
        ) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_length))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", "no-store")
            if etag is not None:
                self.send_header("ETag", etag)

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            conditional: bool = False,
            correlation_id: str | None = None,
        ) -> None:
            raw = (
                json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
            ).encode("utf-8")
            etag = _etag_for_bytes(raw) if conditional else None
            if conditional and etag and _matches_if_none_match(self.headers.get("If-None-Match"), etag):
                self.send_response(304)
                self._security_headers("application/json; charset=utf-8", 0, etag=etag)
                self.end_headers()
                app.log_event(
                    "http_request",
                    correlation_id=correlation_id,
                    method=self.command,
                    path=urlparse(self.path).path,
                    status=304,
                )
                return
            self.send_response(status)
            self._security_headers("application/json; charset=utf-8", len(raw), etag=etag)
            self.end_headers()
            self.wfile.write(raw)
            app.log_event(
                "http_request",
                correlation_id=correlation_id,
                method=self.command,
                path=urlparse(self.path).path,
                status=status,
            )

        def _send_html(
            self,
            status: int,
            html_text: str,
            *,
            correlation_id: str | None = None,
            compose_csp: bool = False,
        ) -> None:
            raw = html_text.encode("utf-8")
            self.send_response(status)
            self._security_headers(
                "text/html; charset=utf-8",
                len(raw),
                csp=_CSP_COMPOSE if compose_csp else _CSP,
            )
            self.end_headers()
            self.wfile.write(raw)

        def _send_redirect(self, location: str, *, correlation_id: str | None = None) -> None:
            self.send_response(303)
            self.send_header("Location", location)
            self._security_headers("text/plain; charset=utf-8", 0, csp=_CSP_COMPOSE)
            self.end_headers()
            app.log_event(
                "http_request",
                correlation_id=correlation_id,
                method=self.command,
                path=urlparse(self.path).path,
                status=303,
            )

        def _render_authenticated_inbox(
            self,
            *,
            binding: BearerRoleBinding,
            selected: str | None,
            search_query: str | None = None,
            density: str | None = None,
            sort: str | None = None,
            limit: int | str | None = None,
            offset: int | str | None = None,
            page: int | str | None = None,
            status: int = 200,
            form_error: str | None = None,
            form_body: str = "",
            form_reply_to: str = "",
            form_room_id: str | None = None,
            correlation_id: str | None = None,
        ) -> None:
            role = binding.principal_id
            allowed_rooms = set(binding.allowed_rooms)
            proj = Stage2RoomBoardProjection(role, app.messenger)
            raw_rooms = proj.list_room_summaries()["rooms"]
            rooms = [r for r in raw_rooms if r.get("room_id") in allowed_rooms]
            presence = app.messenger.get_presence(role, role)
            rows: list[dict[str, Any]] | None = None
            has_more = False
            next_after_seq = None
            if selected is not None:
                try:
                    room_page = proj.read_room_rows(selected)
                    if isinstance(room_page, dict):
                        rows = room_page.get("rows", [])
                        has_more = bool(room_page.get("has_more"))
                        next_after_seq = room_page.get("next_after_seq")
                    else:
                        rows = room_page
                except RelayError:
                    rows = []
            can_compose = (
                "post_message" in binding.allowed_actions
                and app._csrf_secret is not None
            )
            csrf_token = (
                generate_csrf_token(app._csrf_secret, role, selected or "", now=app._clock())
                if can_compose and app._csrf_secret is not None
                else None
            )
            new_msg_csrf = (
                generate_csrf_token(app._csrf_secret, role, "", now=app._clock())
                if can_compose and app._csrf_secret is not None
                else None
            )
            self._send_html(
                status,
                render_inbox_html(
                    role=role,
                    rooms=rooms,
                    selected_room=selected,
                    room_rows=rows,
                    presence=presence,
                    search_query=search_query,
                    has_more=has_more,
                    next_after_seq=next_after_seq,
                    density=density,
                    sort=sort,
                    limit=limit,
                    offset=offset,
                    page=page,
                    can_compose=can_compose,
                    csrf_token=csrf_token,
                    new_msg_csrf_token=new_msg_csrf,
                    form_error=form_error,
                    form_body=form_body,
                    form_reply_to=form_reply_to,
                    form_room_id=form_room_id,
                    allowed_room_ids=sorted(allowed_rooms),
                ),
                correlation_id=correlation_id,
                compose_csp=can_compose,
            )
            app.log_event(
                "http_request",
                correlation_id=correlation_id,
                method=self.command,
                path=urlparse(self.path).path,
                status=status,
            )

        def _handle_error(self, exc: RelayError, *, want_html: bool = False, correlation_id: str | None = None) -> None:
            if want_html:
                self._send_html(
                    exc.status,
                    render_error_html(code=exc.code, message=exc.code.replace("_", " ").capitalize() + "."),
                    correlation_id=correlation_id,
                )
                return
            self._send_json(
                exc.status,
                {"ok": False, "error": exc.code, "correlation_id": correlation_id},
                correlation_id=correlation_id,
            )

        def do_GET(self) -> None:  # noqa: N802
            cid = new_correlation_id()
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query, keep_blank_values=False)

            if path == "/health":
                report = app.build_health()
                self._send_json(
                    200 if report["ok"] else 503,
                    {
                        "ok": report["ok"],
                        "status": report["status"],
                        "schema_version": report["schema_version"],
                        "server_version": SERVER_VERSION,
                        "wake_authority": "NONE",
                        "delivery_status": STATUS_NOTICE,
                        "loaded_modules": report["doctor"]["loaded_modules"],
                        "total_modules": report["doctor"]["total_modules"],
                        "registry_bindings": report["doctor"]["registry_bindings"],
                    },
                    conditional=True,
                    correlation_id=cid,
                )
                return

            if path in ("/", "/inbox"):
                auth_header = self.headers.get("Authorization")
                role: str | None = None
                allowed_rooms: set[str] | None = None
                auth_binding: BearerRoleBinding | None = None
                if auth_header:
                    try:
                        auth_binding = app.authenticate_header(auth_header)
                        if "read_room" not in auth_binding.allowed_actions and "poll_mailbox" not in auth_binding.allowed_actions:
                            raise RelayError(403, "ACTION_NOT_ALLOWED")
                        role = auth_binding.principal_id
                        allowed_rooms = set(auth_binding.allowed_rooms)
                    except RelayError as exc:
                        self._handle_error(exc, want_html=True, correlation_id=cid)
                        return
                elif app.local_readonly_inbox:
                    role_raw = qs.get("role", [None])[0]
                    if isinstance(role_raw, str) and _ROOM_ID_RE.match(role_raw):
                        for b in app.bindings:
                            if b.principal_id == role_raw or b.role == role_raw:
                                role = b.principal_id
                                allowed_rooms = set(b.allowed_rooms)
                                break
                    if role is None:
                        # Local-only readonly landing with role links for convenience
                        roles_links = "".join(
                            f"<li class='room'><a class='room-link' href='/?role={quote(b.principal_id, safe='')}'>"
                            f"<code class='id-chip'>{html.escape(b.principal_id, quote=True)}</code></a></li>"
                            for b in app.bindings
                        )
                        from web_inbox_v0 import _page_shell
                        body = (
                            "<div class='card'>"
                            "<p>Loopback read-only inbox mode enabled. Select a role:</p>"
                            f"<ul class='rooms'>{roles_links}</ul>"
                            "</div>"
                        )
                        self._send_html(
                            200,
                            _page_shell(
                                title="LDW Relay Local Inbox (v0)",
                                heading="LDW Relay Local Inbox (v0 — Read-Only)",
                                body_html=body,
                                active_nav="inbox",
                            ),
                            correlation_id=cid,
                        )
                        return
                else:
                    if qs.get("room_id"):
                        self._handle_error(RelayError(401, "UNAUTHORIZED"), want_html=True, correlation_id=cid)
                        return
                    self._send_html(200, _render_landing_html(), correlation_id=cid)
                    return

                proj = Stage2RoomBoardProjection(role, app.messenger)
                raw_rooms = proj.list_room_summaries()["rooms"]
                rooms = [
                    r for r in raw_rooms
                    if allowed_rooms is None or r.get("room_id") in allowed_rooms
                ]
                presence = app.messenger.get_presence(role, role)
                selected = qs.get("room_id", [None])[0]
                rows: list[dict[str, Any]] | None = None
                has_more = False
                next_after_seq = None
                if selected is not None:
                    if not _ROOM_ID_RE.match(selected):
                        self._handle_error(RelayError(400, "INVALID_ROOM_ID"), want_html=True, correlation_id=cid)
                        return
                    if allowed_rooms is not None and selected not in allowed_rooms:
                        self._send_html(
                            403,
                            render_error_html(
                                code="ROOM_NOT_ALLOWED",
                                message=f"Room '{selected}' is not accessible for this role.",
                                role=role,
                            ),
                            correlation_id=cid,
                        )
                        return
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
                            correlation_id=cid,
                        )
                        return
                    if isinstance(room_page, dict):
                        rows = room_page.get("rows", [])
                        has_more = bool(room_page.get("has_more"))
                        next_after_seq = room_page.get("next_after_seq")
                    else:
                        rows = room_page
                raw_q = qs.get("q", [None])[0]
                raw_sender = qs.get("sender", [None])[0]
                raw_density = qs.get("density", [None])[0]
                raw_sort = qs.get("sort", [None])[0]
                raw_limit = qs.get("limit", [None])[0]
                raw_offset = qs.get("offset", [None])[0]
                raw_page = qs.get("page", [None])[0]
                can_compose = (
                    auth_binding is not None
                    and "post_message" in auth_binding.allowed_actions
                    and app._csrf_secret is not None
                )
                csrf_token = (
                    generate_csrf_token(app._csrf_secret, role, selected or "", now=app._clock())
                    if can_compose and app._csrf_secret is not None
                    else None
                )
                new_msg_csrf = (
                    generate_csrf_token(app._csrf_secret, role, "", now=app._clock())
                    if can_compose and app._csrf_secret is not None
                    else None
                )
                self._send_html(
                    200,
                    render_inbox_html(
                        role=role,
                        rooms=rooms,
                        selected_room=selected,
                        room_rows=rows,
                        presence=presence,
                        search_query=raw_q,
                        sender_filter=raw_sender,
                        has_more=has_more,
                        next_after_seq=next_after_seq,
                        density=raw_density,
                        sort=raw_sort,
                        limit=raw_limit,
                        offset=raw_offset,
                        page=raw_page,
                        can_compose=can_compose,
                        csrf_token=csrf_token,
                        new_msg_csrf_token=new_msg_csrf,
                        allowed_room_ids=sorted(allowed_rooms) if allowed_rooms is not None else None,
                        available_roles=(
                            sorted({b.principal_id for b in app.bindings})
                            if (app.local_readonly_inbox and auth_binding is None)
                            else None
                        ),
                    ),
                    correlation_id=cid,
                    compose_csp=can_compose,
                )
                return

            if path == "/status":
                role_raw = qs.get("role", [None])[0]
                safe_role = role_raw if (isinstance(role_raw, str) and _ROOM_ID_RE.match(role_raw)) else None
                report = app.build_health()
                self._send_html(
                    200 if report["ok"] else 503,
                    render_status_html(report, role=safe_role, server_version=SERVER_VERSION),
                    correlation_id=cid,
                )
                return

            if path == "/api/rooms":
                try:
                    binding = app.authenticate_header(self.headers.get("Authorization"))
                    if "read_room" not in binding.allowed_actions and "poll_mailbox" not in binding.allowed_actions:
                        raise RelayError(403, "ACTION_NOT_ALLOWED")
                    listing = app.messenger.list_rooms(binding.principal_id)
                    allowed_rooms = [
                        r for r in listing.get("rooms", [])
                        if r.get("room_id") in binding.allowed_rooms
                    ]
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "principal_id": binding.principal_id,
                            "role": binding.role,
                            "rooms": allowed_rooms,
                            "wake_authority": "NONE",
                            "delivery_status": STATUS_NOTICE,
                        },
                        conditional=True,
                        correlation_id=cid,
                    )
                except RelayError as exc:
                    self._handle_error(exc, correlation_id=cid)
                return

            parts = [unquote(p) for p in path.strip("/").split("/")]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "rooms" and parts[3] == "messages":
                room_id = parts[2]
                try:
                    if not _ROOM_ID_RE.match(room_id):
                        raise RelayError(400, "INVALID_ROOM_ID")
                    binding = app.authenticate_header(self.headers.get("Authorization"))
                    if "read_room" not in binding.allowed_actions and "poll_mailbox" not in binding.allowed_actions:
                        raise RelayError(403, "ACTION_NOT_ALLOWED")
                    if room_id not in binding.allowed_rooms:
                        raise RelayError(403, "ROOM_NOT_ALLOWED")
                    try:
                        after_seq = int(qs.get("after_seq", ["0"])[0])
                        limit = int(qs.get("limit", [str(DEFAULT_LIMIT)])[0])
                    except ValueError as exc:
                        raise RelayError(400, "INVALID_PAGINATION") from exc
                    if after_seq < 0:
                        raise RelayError(400, "INVALID_CURSOR")
                    if not 1 <= limit <= MAX_LIMIT:
                        raise RelayError(400, "INVALID_LIMIT")
                    page = app.messenger.read_room_page(
                        binding.principal_id,
                        room_id,
                        after_seq=after_seq,
                        limit=limit,
                    )
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "room_id": room_id,
                            **page,
                            "wake_authority": "NONE",
                            "delivery_status": STATUS_NOTICE,
                        },
                        correlation_id=cid,
                    )
                except RelayError as exc:
                    self._handle_error(exc, correlation_id=cid)
                return

            self._handle_error(RelayError(404, "NOT_FOUND"), want_html=(path == "/"), correlation_id=cid)

        def _handle_html_post(
            self,
            *,
            room_from_path: str | None,
            correlation_id: str,
        ) -> None:
            try:
                # Fail closed: HTML compose requires an authenticated Bearer session.
                # --local-readonly-inbox NEVER enables unauthenticated writes.
                auth_header = self.headers.get("Authorization")
                if not auth_header:
                    raise RelayError(401, "UNAUTHORIZED")
                binding = app.authenticate_header(auth_header)
                if "post_message" not in binding.allowed_actions:
                    raise RelayError(403, "ACTION_NOT_ALLOWED")
                if app._csrf_secret is None:
                    raise RelayError(403, "CSRF_UNAVAILABLE")

                cl_header = self.headers.get("Content-Length")
                if cl_header is None:
                    raise RelayError(411, "LENGTH_REQUIRED")
                try:
                    content_length = int(cl_header)
                except ValueError as exc:
                    raise RelayError(400, "INVALID_CONTENT_LENGTH") from exc
                if content_length < 0 or content_length > MAX_JSON_BYTES:
                    raise RelayError(413, "FORM_TOO_LARGE")

                raw = self.rfile.read(content_length)
                if len(raw) != content_length:
                    raise RelayError(400, "INCOMPLETE_BODY")
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise RelayError(400, "INVALID_ENCODING") from exc

                form = parse_qs(text, keep_blank_values=True)
                csrf_token = (form.get("csrf_token") or [None])[0]
                csrf_scope_room = room_from_path if room_from_path is not None else ""
                if not verify_csrf_token(
                    app._csrf_secret,
                    binding.principal_id,
                    csrf_token,
                    csrf_scope_room,
                    now=app._clock(),
                ):
                    raise RelayError(403, "CSRF_INVALID")

                room_id = (
                    room_from_path
                    if room_from_path is not None
                    else (form.get("room_id") or [""])[0].strip()
                )
                if not _ROOM_ID_RE.match(room_id):
                    raise RelayError(400, "INVALID_ROOM_ID")
                if room_id not in binding.allowed_rooms:
                    raise RelayError(403, "ROOM_NOT_ALLOWED")

                raw_body = (form.get("body") or [""])[0]
                raw_reply = (form.get("reply_to") or [""])[0].strip()
                raw_density = (form.get("density") or [None])[0]
                raw_sort = (form.get("sort") or [None])[0]
                raw_q = (form.get("q") or [None])[0]
                raw_limit = (form.get("limit") or [None])[0]
                raw_offset = (form.get("offset") or [None])[0]
                norm_density = "compact" if isinstance(raw_density, str) and raw_density.strip().casefold() == "compact" else "comfortable"
                norm_sort = "newest" if isinstance(raw_sort, str) and raw_sort.strip().casefold() == "newest" else "oldest"
                norm_q = " ".join(raw_q.split())[:128] if isinstance(raw_q, str) and raw_q.strip() else None
                norm_limit = normalize_limit(raw_limit)
                norm_offset = normalize_offset(raw_offset, limit=norm_limit)
                selected_for_err = room_id if room_from_path is not None else None

                if not raw_body or not raw_body.strip():
                    self._render_authenticated_inbox(
                        binding=binding,
                        selected=selected_for_err,
                        status=400,
                        form_error="Message body cannot be empty.",
                        search_query=norm_q,
                        density=norm_density,
                        sort=norm_sort,
                        limit=norm_limit,
                        offset=norm_offset,
                        form_body=raw_body,
                        form_reply_to=raw_reply,
                        form_room_id=room_id,
                        correlation_id=correlation_id,
                    )
                    return
                if len(raw_body.encode("utf-8")) > MAX_BODY_BYTES:
                    self._render_authenticated_inbox(
                        binding=binding,
                        selected=selected_for_err,
                        status=413,
                        form_error=f"Message body exceeds {MAX_BODY_BYTES} bytes.",
                        search_query=norm_q,
                        density=norm_density,
                        sort=norm_sort,
                        limit=norm_limit,
                        offset=norm_offset,
                        form_body=raw_body[:256],
                        form_reply_to=raw_reply,
                        form_room_id=room_id,
                        correlation_id=correlation_id,
                    )
                    return
                try:
                    assert_no_secret_markers(raw_body)
                except RelayError:
                    self._render_authenticated_inbox(
                        binding=binding,
                        selected=selected_for_err,
                        status=400,
                        form_error="Message rejected: secret-like markers are not permitted.",
                        search_query=norm_q,
                        density=norm_density,
                        sort=norm_sort,
                        limit=norm_limit,
                        offset=norm_offset,
                        form_body="",
                        form_reply_to=raw_reply,
                        form_room_id=room_id,
                        correlation_id=correlation_id,
                    )
                    return

                msg_id = str(uuid.uuid4())
                envelope: dict[str, Any] = {
                    "message_id": msg_id,
                    "room_id": room_id,
                    "sender": binding.principal_id,
                    "body": raw_body,
                }
                if raw_reply:
                    try:
                        envelope["reply_to"] = canonical_id(raw_reply)
                    except RelayError:
                        self._render_authenticated_inbox(
                            binding=binding,
                            selected=selected_for_err,
                            status=400,
                            form_error="Reply-to message ID is invalid.",
                            search_query=norm_q,
                            density=norm_density,
                            sort=norm_sort,
                            limit=norm_limit,
                            offset=norm_offset,
                            form_body=raw_body,
                            form_reply_to=raw_reply,
                            form_room_id=room_id,
                            correlation_id=correlation_id,
                        )
                        return

                result = app.messenger.post_message(binding.principal_id, envelope)
                duplicate = bool(result.get("duplicate", False))
                seq = result.get("seq")
                if not duplicate and isinstance(seq, int):
                    app.emit_signal_async(room_id=room_id, seq=seq)

                redir_parts = [f"room_id={quote(room_id, safe='')}"]
                if norm_q is not None:
                    redir_parts.append(f"q={quote(norm_q, safe='')}")
                if norm_density == "compact":
                    redir_parts.append("density=compact")
                if norm_sort == "newest":
                    redir_parts.append("sort=newest")
                if norm_limit != DEFAULT_PAGE_LIMIT:
                    redir_parts.append(f"limit={norm_limit}")
                if norm_offset > 0:
                    redir_parts.append(f"offset={norm_offset}")
                self._send_redirect(
                    "/?" + "&".join(redir_parts),
                    correlation_id=correlation_id,
                )
            except RelayError as exc:
                self._handle_error(exc, want_html=True, correlation_id=correlation_id)
            except DurableRefused as exc:
                self._handle_error(RelayError(500, exc.code), want_html=True, correlation_id=correlation_id)

        def do_POST(self) -> None:  # noqa: N802
            cid = new_correlation_id()
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            parts = [unquote(p) for p in path.strip("/").split("/")]
            is_html_room_post = (
                len(parts) == 4 and parts[0] == "inbox" and parts[1] == "rooms" and parts[3] == "messages"
            )
            is_html_new_post = (len(parts) == 2 and parts[0] == "inbox" and parts[1] == "messages")
            if is_html_room_post or is_html_new_post:
                self._handle_html_post(
                    room_from_path=parts[2] if is_html_room_post else None,
                    correlation_id=cid,
                )
                return
            if not (len(parts) == 4 and parts[0] == "api" and parts[1] == "rooms" and parts[3] == "messages"):
                self._handle_error(RelayError(404, "NOT_FOUND"), correlation_id=cid)
                return

            room_id = parts[2]
            try:
                if not _ROOM_ID_RE.match(room_id):
                    raise RelayError(400, "INVALID_ROOM_ID")
                binding = app.authenticate_header(self.headers.get("Authorization"))
                if "post_message" not in binding.allowed_actions:
                    raise RelayError(403, "ACTION_NOT_ALLOWED")
                if room_id not in binding.allowed_rooms:
                    raise RelayError(403, "ROOM_NOT_ALLOWED")

                cl_header = self.headers.get("Content-Length")
                if cl_header is None:
                    raise RelayError(411, "LENGTH_REQUIRED")
                try:
                    content_length = int(cl_header)
                except ValueError as exc:
                    raise RelayError(400, "INVALID_CONTENT_LENGTH") from exc
                if content_length < 0 or content_length > MAX_JSON_BYTES:
                    raise RelayError(413, "JSON_TOO_LARGE")

                raw = self.rfile.read(content_length)
                if len(raw) != content_length:
                    raise RelayError(400, "INCOMPLETE_BODY")
                try:
                    text = raw.decode("utf-8")
                    payload = json.loads(text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
                except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                    raise RelayError(400, "INVALID_JSON") from exc

                if not isinstance(payload, dict):
                    raise RelayError(400, "INVALID_JSON_OBJECT")
                if set(payload.keys()) - _POST_FIELDS:
                    raise RelayError(400, "UNKNOWN_FIELD")

                assert_no_secret_markers(text)

                msg_id = canonical_id(payload.get("message_id"))
                body = payload.get("body")
                if type(body) is not str or not body:
                    raise RelayError(400, "INVALID_BODY")
                if len(body.encode("utf-8")) > MAX_BODY_BYTES:
                    raise RelayError(413, "BODY_TOO_LARGE")

                envelope: dict[str, Any] = {
                    "message_id": msg_id,
                    "room_id": room_id,
                    "sender": binding.principal_id,
                    "body": body,
                }
                if payload.get("reply_to") is not None:
                    envelope["reply_to"] = canonical_id(payload["reply_to"])

                result = app.messenger.post_message(binding.principal_id, envelope)
                duplicate = bool(result.get("duplicate", False))
                seq = result.get("seq")
                if not duplicate and isinstance(seq, int):
                    app.emit_signal_async(room_id=room_id, seq=seq)

                self._send_json(
                    200 if duplicate else 201,
                    {
                        "ok": True,
                        "capture_before_ack": True,
                        "duplicate": duplicate,
                        "message_id": msg_id,
                        "room_id": room_id,
                        "seq": seq,
                        "wake_authority": "NONE",
                        "delivery_status": STATUS_NOTICE,
                    },
                    correlation_id=cid,
                )
            except RelayError as exc:
                self._handle_error(exc, correlation_id=cid)
            except DurableRefused as exc:
                self._handle_error(RelayError(500, exc.code), correlation_id=cid)

    return RelayRequestHandler


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay_server.py",
        description="LDW Chat Relay hardened zero-dependency HTTP server (loopback default).",
        epilog="Exit codes: 0=clean shutdown, 1=runtime error, 2=invalid args/bind/config.",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind address (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--bind-tailscale",
        action="store_true",
        help="Allow binding to a Tailscale 100.64.0.0/10 IP (never allows 0.0.0.0 or ::).",
    )
    parser.add_argument(
        "--store-dir",
        required=True,
        help="Private (0700) directory holding stage2_messenger.sqlite.",
    )
    parser.add_argument(
        "--tokens-file",
        required=True,
        help="Private (0600) JSON file mapping roles to SHA-256 token digests.",
    )
    parser.add_argument(
        "--signal-file",
        default=None,
        help="Optional path for atomic payload-free signal.json snapshot.",
    )
    parser.add_argument(
        "--ensure-rooms",
        action="store_true",
        help="Create any missing rooms declared in --tokens-file on startup.",
    )
    parser.add_argument(
        "--local-readonly-inbox",
        action="store_true",
        help="Allow unauthenticated read-only HTML inbox view on strict loopback binds only.",
    )
    parser.add_argument(
        "--secret-env",
        default="RELAY_MASTER_SECRET",
        help="Environment variable holding the Stage 2 master secret (never logged).",
    )
    return parser


def _allowed_roles_from_bindings(bindings: tuple[BearerRoleBinding, ...]) -> tuple[str, ...]:
    return tuple(sorted({role_name(b.principal_id) for b in bindings}))


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        print("[ERR] --port must be between 1 and 65535", file=sys.stderr)
        return 2
    try:
        bind_host = validate_bind_host(args.host, allow_tailscale=args.bind_tailscale)
    except RelayError as exc:
        print(f"[ERR] refused bind host: {exc.code}", file=sys.stderr)
        return 2
    if args.local_readonly_inbox:
        try:
            assert_loopback_host(bind_host)
        except RelayError:
            print("[ERR] --local-readonly-inbox is only permitted on strict loopback binds", file=sys.stderr)
            return 2

    raw_secret = os.environ.get(args.secret_env, "")
    if not raw_secret or len(raw_secret) < 16:
        print(f"[ERR] missing or too-short master secret env var {args.secret_env}", file=sys.stderr)
        return 2

    try:
        bindings = load_token_bindings(args.tokens_file)
    except RelayError as exc:
        print(f"[ERR] invalid tokens file: {exc.code}", file=sys.stderr)
        return 2

    store_dir = Path(args.store_dir)
    if store_dir.is_symlink():
        print("[ERR] --store-dir must not be a symlink", file=sys.stderr)
        return 2
    if store_dir.exists() and not store_dir.is_dir():
        print("[ERR] --store-dir exists and is not a directory", file=sys.stderr)
        return 2
    store_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(store_dir, 0o700)

    cf_client: CfSignalClient | None = None
    if os.environ.get("LDW_SIGNAL_WORKER_URL") and os.environ.get("LDW_SIGNAL_WRITE_TOKEN"):
        try:
            cf_client = CfSignalClient.from_env()
        except RelayError as exc:
            print(f"[ERR] invalid CF signal worker env config: {exc.code}", file=sys.stderr)
            return 2

    messenger = Stage2Messenger(
        raw_secret.encode("utf-8"),
        store_dir,
        opt_in=STAGE2_OPT_IN,
        allowed_roles=_allowed_roles_from_bindings(bindings),
    )
    app = RelayServerApp(
        messenger=messenger,
        bindings=bindings,
        store_dir=store_dir,
        signal_file=Path(args.signal_file) if args.signal_file else None,
        cf_client=cf_client,
        local_readonly_inbox=args.local_readonly_inbox,
        csrf_secret=raw_secret.encode("utf-8"),
    )
    if args.ensure_rooms:
        try:
            app.ensure_allowed_rooms()
        except Exception:
            messenger.close()
            raise

    try:
        server = HardenedRelayHTTPServer((bind_host, args.port), app)
    except OSError as exc:
        messenger.close()
        print(f"[ERR] failed to bind {bind_host}:{args.port}: {exc}", file=sys.stderr)
        return 1

    stop_event = threading.Event()

    def _request_stop(signum: int, _frame: Any) -> None:
        if not stop_event.is_set():
            stop_event.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    app.log_event(
        "server_started",
        host=bind_host,
        port=args.port,
        bindings=len(bindings),
        cf_signal_enabled=cf_client is not None,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        messenger.close()
        app.log_event("server_stopped", host=bind_host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
