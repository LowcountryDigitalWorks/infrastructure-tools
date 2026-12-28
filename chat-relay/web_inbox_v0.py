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

UX & accessibility invariants (Release W + Pass 5 Design & UX Steward):
- WCAG 2.2 AA skip link (`#main` with `tabindex='-1'`), semantic landmarks
  (`<header>`, `<nav>`, `<main>`, `<footer>`), `aria-current='page'`, and
  high-contrast `:focus-visible` outlines (zero JavaScript).
- Neutral zinc/slate surfaces with a single indigo accent (shadcn/Basecoat visual
  reference only — zero external assets/dependencies, strict CSP).
- Text labels alongside every status color, clear unread and empty states,
  tighter message rows, native `<details>`/`<summary>` disclosures for diagnostics,
  320/390 px mobile reflow, and print styles.
- Copy-friendly ID chips (`user-select: all`), UTC timestamp formatting,
  clickable room links, and read-only `/status` view backed by `health_report.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import ipaddress
import json
import math
import os
import re
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache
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
_MSG_ANCHOR_RE = re.compile(r"[^A-Za-z0-9._-]")
_SAFE_INT_RE = re.compile(r"-?[0-9]+")
MAX_SEARCH_QUERY_LEN = 128
DEFAULT_PAGE_LIMIT = 20
MIN_PAGE_LIMIT = 1
MAX_PAGE_LIMIT = 100
MAX_PAGE_OFFSET = 1_000_000
_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)
_CSP_COMPOSE = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
CSRF_BUCKET_SECONDS = 3600

_BASE_CSS = (
    ":root{color-scheme:light dark;--bg:#fafafa;--card:#ffffff;--fg:#09090b;--muted:#52525b;"
    "--line:#e4e4e7;--row-hover:#f4f4f5;--badge:#f4f4f5;--accent:#eef2ff;--accent-fg:#3730a3;"
    "--focus:#4f46e5;--ring-soft:rgba(79,70,229,0.22);--ok:#ecfdf5;--ok-fg:#065f46;"
    "--ok-dot:#059669;--warn:#fffbeb;--warn-fg:#92400e;--warn-dot:#d97706;"
    "--err:#fef2f2;--err-fg:#991b1b;--err-dot:#dc2626;--btn-bg:#4f46e5;--btn-fg:#ffffff;"
    "--mark-bg:#fde68a;--mark-fg:#18181b;"
    "--radius-sm:6px;--radius-md:8px;--radius-pill:999px}"
    "@media (prefers-color-scheme:dark){:root{--bg:#09090b;--card:#18181b;--fg:#fafafa;"
    "--muted:#a1a1aa;--line:#27272a;--row-hover:#202024;--badge:#27272a;--accent:#1e1b4b;"
    "--accent-fg:#c7d2fe;--focus:#818cf8;--ring-soft:rgba(129,140,248,0.28);--ok:#064e3b;"
    "--ok-fg:#a7f3d0;--ok-dot:#34d399;--warn:#451a03;--warn-fg:#fde68a;--warn-dot:#fbbf24;"
    "--err:#450a0a;--err-fg:#fecaca;--err-dot:#f87171;--btn-bg:#818cf8;--btn-fg:#09090b;"
    "--mark-bg:#854d0e;--mark-fg:#fef9c3}}"
    "*{box-sizing:border-box}"
    "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;"
    "margin:0 auto;padding:16px 16px 40px;background:var(--bg);color:var(--fg);line-height:1.45}"
    ".skip-link{position:absolute;top:-4rem;left:16px;padding:8px 12px;border-radius:var(--radius-sm);"
    "background:var(--card);color:var(--fg);border:2px solid var(--focus);z-index:20;"
    "text-decoration:none;font-weight:600}"
    ".skip-link:focus{top:12px}"
    "a{color:var(--accent-fg);text-underline-offset:2px}"
    ".action-link{display:inline-flex;align-items:center;min-height:24px;padding:0 2px}"
    "code{overflow-wrap:anywhere}"
    ":focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:4px;"
    "box-shadow:0 0 0 3px var(--ring-soft)}"
    "header{position:sticky;top:0;z-index:10;background:var(--bg);"
    "margin:0 -16px 16px;padding:12px 16px;border-bottom:1px solid var(--line)}"
    "h1{font-size:20px;letter-spacing:-0.015em;margin:0 0 8px}"
    "h2{font-size:15px;letter-spacing:-0.01em;margin:18px 0 8px}"
    "nav{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 0}"
    "nav a{display:inline-flex;align-items:center;min-height:32px;padding:4px 11px;"
    "border-radius:var(--radius-sm);border:1px solid var(--line);background:var(--card);"
    "text-decoration:none;font-size:13px;font-weight:500;color:var(--fg)}"
    "nav a:hover{background:var(--row-hover);border-color:var(--muted)}"
    "nav a[aria-current='page']{background:var(--accent);color:var(--accent-fg);"
    "border-color:var(--focus);font-weight:600}"
    ".meta{color:var(--muted);font-size:12.5px;margin:0 0 10px}"
    ".pill-row{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 10px}"
    ".filter-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:0 0 10px}"
    ".filter-label{font-size:12px;font-weight:600;color:var(--muted);margin-right:2px}"
    ".filter-pill{display:inline-flex;align-items:center;min-height:28px;padding:2px 10px;"
    "border-radius:var(--radius-pill);border:1px solid var(--line);background:var(--card);"
    "color:var(--fg);font-size:12px;font-weight:500;text-decoration:none;overflow-wrap:anywhere}"
    ".filter-pill:hover{background:var(--row-hover);border-color:var(--muted)}"
    ".filter-pill[aria-current='true']{background:var(--accent);color:var(--accent-fg);"
    "border-color:var(--focus);font-weight:600}"
    ".badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;"
    "border-radius:var(--radius-pill);background:var(--badge);font-variant-numeric:tabular-nums;"
    "font-size:12px;color:var(--fg);border:1px solid var(--line)}"
    ".badge-unread{background:var(--accent);color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".badge-ok{background:var(--ok);color:var(--ok-fg);border-color:var(--ok-fg);font-weight:600}"
    ".badge-warn{background:var(--warn);color:var(--warn-fg);border-color:var(--warn-fg);font-weight:600}"
    ".badge-err{background:var(--err);color:var(--err-fg);border-color:var(--err-fg);font-weight:600}"
    ".status-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0;background:var(--muted)}"
    ".status-dot-ok{background:var(--ok-dot)}"
    ".status-dot-warn{background:var(--warn-dot)}"
    ".status-dot-err{background:var(--err-dot)}"
    ".status-dot-accent{background:var(--focus)}"
    ".role-badge{display:inline-flex;align-items:center;gap:4px;padding:1px 7px;"
    "border-radius:var(--radius-pill);background:var(--badge);border:1px solid var(--line);"
    "font-size:11.5px;font-weight:500;color:var(--fg);overflow-wrap:anywhere}"
    ".role-badge-self{background:var(--accent);color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".rooms{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:6px}"
    ".room{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md);"
    "padding:8px 12px;display:flex;justify-content:space-between;align-items:center;"
    "gap:10px;flex-wrap:wrap}"
    ".room:hover{background:var(--row-hover);border-color:var(--muted)}"
    ".room.active{background:var(--accent);border-color:var(--focus)}"
    ".room-main{min-width:0;display:flex;flex-direction:column;gap:2px}"
    ".room-meta{display:flex;flex-wrap:wrap;align-items:center;gap:6px}"
    ".room-link{text-decoration:none;color:var(--fg);display:inline-flex;align-items:center;"
    "min-height:24px;font-weight:600;font-size:14px;overflow-wrap:anywhere}"
    ".room-empty{border-style:dashed;color:var(--muted);padding:14px 12px;font-size:13px;"
    "flex-direction:column;align-items:flex-start;gap:4px}"
    ".id-chip{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;"
    "background:var(--badge);padding:2px 6px;border-radius:4px;border:1px solid var(--line);"
    "-webkit-user-select:all;user-select:all;overflow-wrap:anywhere}"
    ".muted{color:var(--muted);font-size:12.5px}"
    ".card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md);"
    "padding:12px 14px;overflow-wrap:anywhere}"
    ".card ul{margin:6px 0;padding-left:20px}.card li{overflow-wrap:anywhere}"
    ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));"
    "gap:8px;margin:0 0 12px}"
    ".kpi-card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md);"
    "padding:10px 12px;display:flex;flex-direction:column;gap:4px;min-width:0}"
    ".kpi-label{font-size:11.5px;font-weight:600;color:var(--muted);text-transform:uppercase;"
    "letter-spacing:0.04em}"
    ".kpi-value{font-size:15px;font-weight:600;color:var(--fg);font-variant-numeric:tabular-nums;"
    "display:inline-flex;align-items:center;gap:6px;overflow-wrap:anywhere}"
    ".diag{margin:10px 0 12px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md)}"
    ".diag summary{cursor:pointer;padding:8px 12px;font-size:12.5px;font-weight:600;color:var(--muted);"
    "list-style-position:inside}"
    ".diag summary:hover{color:var(--fg);background:var(--row-hover);border-radius:7px}"
    ".diag[open] summary:hover{border-radius:7px 7px 0 0}"
    ".diag-body{padding:10px 12px;border-top:1px solid var(--line);font-size:12.5px;color:var(--muted);overflow-wrap:anywhere}"
    ".table-wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md)}"
    "table{border-collapse:collapse;width:100%;font-size:12.5px}"
    "th,td{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top;"
    "overflow-wrap:anywhere;font-variant-numeric:tabular-nums}"
    "th{font-weight:600;font-size:12px;color:var(--muted);background:var(--badge)}"
    "tbody tr:hover{background:var(--row-hover)}"
    "#room-heading,tr[id^='msg-']{scroll-margin-top:96px}"
    "tr:target{background:var(--accent);outline:2px solid var(--focus);outline-offset:-2px}"
    "tr:last-child td{border-bottom:none}"
    ".reply-context{margin:0 0 4px;font-size:11.5px;color:var(--muted);line-height:1.3;overflow-wrap:anywhere}"
    ".reply-link{display:inline-flex;align-items:center;gap:4px;max-width:100%;padding:1px 6px;"
    "border-radius:4px;border:1px solid var(--line);background:var(--badge);color:var(--accent-fg);"
    "text-decoration:none;font-size:11.5px;font-weight:500;overflow-wrap:anywhere}"
    ".reply-link:hover{background:var(--accent);border-color:var(--focus)}"
    ".control-group{display:inline-flex;flex-wrap:wrap;align-items:center;gap:6px;margin-left:auto}"
    ".density-toggle,.sort-toggle{display:inline-flex;align-items:center;border:1px solid var(--line);"
    "border-radius:var(--radius-pill);background:var(--card);overflow:hidden}"
    ".density-pill,.sort-pill{display:inline-flex;align-items:center;justify-content:center;min-height:28px;"
    "padding:2px 10px;font-size:12px;font-weight:500;color:var(--fg);text-decoration:none;"
    "border-right:1px solid var(--line)}"
    ".density-pill:last-child,.sort-pill:last-child{border-right:none}"
    ".density-pill:hover,.sort-pill:hover{background:var(--row-hover)}"
    ".density-pill[aria-current='true'],.sort-pill[aria-current='true']{background:var(--accent);color:var(--accent-fg);font-weight:600}"
    ".refresh-link,.jump-link{gap:4px}"
    ".search-status{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 10px}"
    ".search-chip{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;padding:3px 10px;border-radius:var(--radius-pill);background:var(--accent);color:var(--accent-fg);border:1px solid var(--focus);font-size:12px;font-weight:500;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}"
    ".pagination{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin:10px 0 0;padding-top:8px}"
    ".pagination-links{display:inline-flex;flex-wrap:wrap;align-items:center;gap:6px}"
    ".page-link{gap:4px}"
    ".page-link.disabled{opacity:0.5;cursor:not-allowed;background:var(--badge);color:var(--muted)}"
    ".room-summary-strip{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 10px}"
    ".role-switcher{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:0 0 10px}"
    ".role-switcher-pill[aria-current='true']{background:var(--accent);color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".room-switcher{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:0 0 10px}"
    ".room-switcher-pill{gap:5px}"
    ".room-switcher-pill[aria-current='page']{background:var(--accent);color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".room-count{display:inline-flex;align-items:center;padding:0 6px;border-radius:var(--radius-pill);background:var(--badge);border:1px solid var(--line);font-size:11px;font-variant-numeric:tabular-nums;color:var(--muted)}"
    ".room-switcher-pill[aria-current='page'] .room-count{background:var(--card);color:var(--accent-fg);border-color:var(--focus)}"
    ".room-unread-pill{display:inline-flex;align-items:center;padding:0 6px;border-radius:var(--radius-pill);background:var(--focus);color:var(--btn-fg);font-size:11px;font-weight:600;font-variant-numeric:tabular-nums}"
    ".msg-cell-reply{border-left:3px solid var(--focus);padding-left:10px}"
    ".badge-prov-verified{background:var(--ok);color:var(--ok-fg);border-color:var(--ok-fg);font-weight:600}"
    ".badge-prov-fallback{background:var(--accent);color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".badge-prov-legacy{background:var(--warn);color:var(--warn-fg);border-color:var(--warn-fg);font-weight:600}"
    ".prov-wrap{display:inline-flex;flex-wrap:wrap;gap:4px;margin-top:4px}"
    ".kbd-hint{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10.5px;"
    "padding:0 4px;border-radius:3px;border:1px solid var(--line);background:var(--badge);"
    "color:var(--muted);margin-left:4px;font-weight:500}"
    "mark.search-hit{background:var(--mark-bg);color:var(--mark-fg);padding:0 2px;border-radius:3px}"
    ".density-compact th,.density-compact td{padding:3px 8px;font-size:12px;line-height:1.3}"
    ".density-compact .room{padding:5px 10px}"
    ".density-compact .reply-context{margin-bottom:2px;font-size:11px}"
    ".density-compact .unread-divider td{padding:2px 8px;font-size:11px}"
    ".unread-divider td{padding:4px 10px;background:var(--accent);color:var(--accent-fg);"
    "font-size:11.5px;font-weight:600;text-align:center;border-top:1px solid var(--focus);"
    "border-bottom:1px solid var(--focus)}"
    ".empty-cell{padding:20px 14px;text-align:center;color:var(--muted)}"
    ".empty-state{display:flex;flex-direction:column;align-items:center;gap:6px;max-width:440px;margin:0 auto}"
    ".empty-state strong{color:var(--fg);font-size:13.5px}"
    ".empty-state span{font-size:12.5px;line-height:1.4}"
    ".compose-form{display:flex;flex-direction:column;gap:8px;margin-top:12px;scroll-margin-top:96px;"
    "padding:12px 14px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md)}"
    ".compose-field{display:flex;flex-direction:column;gap:4px}"
    ".compose-label{font-size:12.5px;font-weight:600;color:var(--fg)}"
    ".compose-input,.compose-textarea{width:100%;min-height:44px;padding:10px 12px;"
    "font-family:inherit;font-size:14px;color:var(--fg);background:var(--bg);"
    "border:1px solid var(--line);border-radius:var(--radius-sm);overflow-wrap:anywhere}"
    ".compose-textarea{min-height:88px;resize:vertical}"
    ".compose-actions{position:sticky;bottom:0;padding-top:6px;background:var(--card)}"
    ".compose-submit{display:inline-flex;align-items:center;justify-content:center;"
    "align-self:flex-start;min-height:44px;padding:8px 18px;border:1px solid var(--focus);"
    "border-radius:var(--radius-sm);background:var(--btn-bg);color:var(--btn-fg);"
    "font-family:inherit;font-size:14px;font-weight:600;cursor:pointer}"
    ".compose-submit:hover{opacity:0.92}"
    ".form-error{margin:0;padding:8px 10px;border-radius:var(--radius-sm);background:var(--err);"
    "color:var(--err-fg);border:1px solid var(--err-fg);font-size:13px;overflow-wrap:anywhere}"
    "footer{margin-top:24px;padding-top:10px;border-top:1px solid var(--line);"
    "font-size:12px;color:var(--muted)}"
    ".sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}"
    "@media (prefers-reduced-motion:no-preference){"
    "nav a,.room,.filter-pill,.density-pill,.sort-pill,.reply-link,.compose-submit,.diag summary,.compose-input,.compose-textarea{"
    "transition:background-color 140ms ease,border-color 140ms ease,color 140ms ease,"
    "opacity 140ms ease,box-shadow 140ms ease}}"
    "@media (prefers-reduced-motion:reduce){"
    "*,*::before,*::after{animation-duration:0.01ms!important;transition-duration:0.01ms!important;"
    "scroll-behavior:auto!important}}"
    "@media (prefers-contrast:more){"
    ":root{--line:#52525b;--muted:#27272a;--focus:#312e81;--badge:#e4e4e7}"
    ".skip-link,:focus-visible{outline-width:3px}"
    ".badge,.room,.room-empty,.filter-pill,.id-chip,mark.search-hit{border-width:2px}"
    ".room-empty{border-style:solid}"
    "}"
    "@media (prefers-contrast:more) and (prefers-color-scheme:dark){"
    ":root{--line:#a1a1aa;--muted:#e4e4e7;--focus:#c7d2fe;--badge:#27272a}"
    "}"
    "@media (max-width:520px){body{padding:10px 10px 28px}"
    "header{margin:0 -10px 12px;padding:10px}h1{font-size:18px}"
    "nav a{min-height:44px;padding:6px 12px}"
    ".filter-pill,.refresh-link,.page-link,.clear-link{min-height:44px;padding:6px 12px}.room-switcher-pill,.role-switcher-pill,.jump-link{min-height:44px;padding:6px 12px}"
    ".control-group{margin-left:0;width:100%}"
    ".density-pill,.sort-pill{min-height:44px;padding:6px 12px}"
    ".action-link,.room-link,.reply-link{min-height:44px;padding:4px 8px}"
    ".id-chip{padding:3px 7px}"
    ".room{flex-direction:column;align-items:flex-start}"
    ".compose-submit{width:100%}"
    "th,td{padding:6px 8px;font-size:12px}}"
    "@media print{body{max-width:none;padding:0;background:#fff;color:#000}"
    "header{position:static;margin:0 0 12px;padding:0 0 8px}"
    ".skip-link,nav,.role-switcher,.room-switcher,.quick-links,.filter-bar,.pagination,.compose-form,.compose-actions,.refresh-link,.jump-link,.search-status .clear-link{display:none!important}"
    "mark.search-hit{background:#eee!important;color:#000!important;border:1px solid #999}"
    ".diag{border-color:#999}.card,.kpi-card,.room,.table-wrap{break-inside:avoid;border-color:#999}}"
)


def generate_csrf_token(
    secret: bytes,
    principal_id: str,
    room_id: str = "",
    *,
    now: float | None = None,
) -> str:
    """Derive a per-principal time-bucketed HMAC-SHA256 CSRF token."""
    ts = time.time() if now is None else float(now)
    bucket = int(ts // CSRF_BUCKET_SECONDS)
    msg = f"ldw-relay-csrf-v1:{principal_id}:{room_id}:{bucket}".encode("utf-8")
    digest = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"{bucket}:{digest}"


def verify_csrf_token(
    secret: bytes,
    principal_id: str,
    token: str | None,
    room_id: str = "",
    *,
    now: float | None = None,
) -> bool:
    """Constant-time verification of a time-bucketed HMAC-SHA256 CSRF token."""
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        return False
    if not isinstance(token, str) or ":" not in token:
        return False
    parts = token.split(":", 1)
    if len(parts) != 2:
        return False
    bucket_str, presented_hex = parts
    if not bucket_str.isdigit() or len(presented_hex) != 64:
        return False
    bucket = int(bucket_str)
    ts = time.time() if now is None else float(now)
    current_bucket = int(ts // CSRF_BUCKET_SECONDS)
    # Allow current bucket and immediately preceding bucket to avoid hour-boundary drops.
    if bucket not in (current_bucket, current_bucket - 1):
        return False
    msg = f"ldw-relay-csrf-v1:{principal_id}:{room_id}:{bucket}".encode("utf-8")
    expected_hex = hmac.new(bytes(secret), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(presented_hex, expected_hex)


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
        if not math.isfinite(ts):
            return "—"
        if ts > 1e12:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return "—"
    return str(value)


def normalize_density(raw: str | None) -> str:
    """Normalize optional `?density=` query parameter (`comfortable` or `compact`)."""
    if isinstance(raw, str) and raw.strip().casefold() == "compact":
        return "compact"
    return "comfortable"


def normalize_sort(raw: str | None) -> str:
    """Normalize optional `?sort=` query parameter (`oldest` or `newest`)."""
    if isinstance(raw, str) and raw.strip().casefold() == "newest":
        return "newest"
    return "oldest"


def _format_iso_utc(value: Any) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if math.isfinite(ts):
            if ts > 1e12:
                ts /= 1000.0
            try:
                return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OSError, OverflowError, ValueError):
                return ""
    return ""


def _msg_anchor_id(raw_id: str) -> str:
    cleaned = _MSG_ANCHOR_RE.sub("-", raw_id.strip())[:128]
    return f"msg-{cleaned}" if cleaned else ""


def _parse_safe_int(raw: Any) -> int | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip()
        if _SAFE_INT_RE.fullmatch(cleaned):
            try:
                return int(cleaned)
            except ValueError:
                return None
    return None


def normalize_limit(raw: Any) -> int:
    """Normalize optional `?limit=` query parameter to `[1, 100]` (default `20`)."""
    val = _parse_safe_int(raw)
    if val is None:
        return DEFAULT_PAGE_LIMIT
    if val < MIN_PAGE_LIMIT:
        return MIN_PAGE_LIMIT
    if val > MAX_PAGE_LIMIT:
        return MAX_PAGE_LIMIT
    return val


def normalize_offset(raw: Any, *, page: Any = None, limit: int = DEFAULT_PAGE_LIMIT) -> int:
    """Normalize optional `?offset=` (or 1-indexed `?page=`) to a safe non-negative int."""
    val = _parse_safe_int(raw)
    if val is not None:
        if val < 0:
            return 0
        return min(val, MAX_PAGE_OFFSET)
    page_num = _parse_safe_int(page)
    if page_num is not None and page_num >= 1:
        norm_lim = normalize_limit(limit)
        return min((page_num - 1) * norm_lim, MAX_PAGE_OFFSET)
    return 0


def _extract_last_activity_ts(items: list[dict[str, Any]]) -> Any:
    """Return the latest valid finite epoch timestamp (or ISO string) across dicts."""
    keys = (
        "last_activity",
        "last_message_at",
        "updated_at",
        "last_created_at",
        "last_ts",
        "created_at",
        "timestamp",
        "created_ms",
    )
    best_num: float | None = None
    best_raw: Any = None
    best_str: str | None = None
    for item in items:
        if not isinstance(item, dict):
            continue
        for k in keys:
            val = item.get(k)
            if val is None or val == "" or isinstance(val, bool):
                continue
            if isinstance(val, (int, float)):
                ts = float(val)
                if not math.isfinite(ts):
                    continue
                cmp_ts = ts / 1000.0 if ts > 1e12 else ts
                if best_num is None or cmp_ts > best_num:
                    best_num = cmp_ts
                    best_raw = val
            elif isinstance(val, str):
                cleaned = val.strip()
                if cleaned and (best_str is None or cleaned > best_str):
                    best_str = cleaned
    return best_raw if best_raw is not None else best_str


def _row_sender(row: dict[str, Any]) -> str:
    """Return canonical sender role from either projected (`sender_role`) or legacy (`sender`) rows."""
    raw = row.get("sender_role")
    if not isinstance(raw, str) or not raw.strip():
        raw = row.get("sender")
    return str(raw).strip() if raw is not None else ""


def _format_relative_age(age_seconds: Any) -> str | None:
    """Format a projected `age_seconds` value explicitly as relative age (never an absolute timestamp)."""
    if isinstance(age_seconds, bool) or not isinstance(age_seconds, (int, float)):
        return None
    val = float(age_seconds)
    if not math.isfinite(val):
        return None
    secs = max(0, int(val))
    return f"{secs}s ago (relative age)"


def _build_inbox_href(
    role: str,
    *,
    room_id: str | None = None,
    q: str | None = None,
    sender: str | None = None,
    density: str = "comfortable",
    sort: str = "oldest",
    limit: int = DEFAULT_PAGE_LIMIT,
    offset: int = 0,
) -> str:
    parts = [f"role={quote(role, safe='')}"]
    if room_id is not None:
        parts.append(f"room_id={quote(room_id, safe='')}")
    if q is not None:
        parts.append(f"q={quote(q, safe='')}")
    if sender is not None:
        parts.append(f"sender={quote(sender, safe='')}")
    if normalize_density(density) == "compact":
        parts.append("density=compact")
    if normalize_sort(sort) == "newest":
        parts.append("sort=newest")
    norm_lim = normalize_limit(limit)
    if norm_lim != DEFAULT_PAGE_LIMIT:
        parts.append(f"limit={norm_lim}")
    norm_off = normalize_offset(offset, limit=norm_lim)
    if norm_off > 0:
        parts.append(f"offset={norm_off}")
    return "/?" + "&amp;".join(parts)


def normalize_search_query(raw: str | None) -> str | None:
    """Normalize and bound a zero-JS `?q=` message search query."""
    if not isinstance(raw, str):
        return None
    cleaned = " ".join(raw.split())
    if not cleaned:
        return None
    return cleaned[:MAX_SEARCH_QUERY_LEN]


@lru_cache(maxsize=32)
def _compile_search_pattern(norm_query: str) -> re.Pattern[str]:
    return re.compile(re.escape(norm_query), re.IGNORECASE)


def highlight_escaped_text(raw_text: str, query: str | None) -> str:
    """HTML-escape ``raw_text`` and safely wrap case-insensitive literal matches in ``<mark>``.

    Matches are located on the raw unescaped string and every slice is passed
    through ``html.escape(..., quote=True)`` so neither XSS injection nor HTML
    entity corruption (e.g. searching ``amp`` inside ``&amp;``) is possible.
    """
    norm = normalize_search_query(query)
    if norm is None or not raw_text:
        return html.escape(raw_text, quote=True)
    pattern = _compile_search_pattern(norm)
    parts: list[str] = []
    last = 0
    for m in pattern.finditer(raw_text):
        if m.start() > last:
            parts.append(html.escape(raw_text[last : m.start()], quote=True))
        parts.append(
            f"<mark class='search-hit'>{html.escape(m.group(0), quote=True)}</mark>"
        )
        last = m.end()
    if last == 0:
        return html.escape(raw_text, quote=True)
    if last < len(raw_text):
        parts.append(html.escape(raw_text[last:], quote=True))
    return "".join(parts)


def normalize_sender_filter(raw: str | None) -> str | None:
    """Normalize and validate an optional exact `?sender=` role filter."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or not _SAFE_ID_RE.match(cleaned):
        return None
    return cleaned


def filter_room_rows(
    rows: list[dict[str, Any]],
    query: str | None,
    *,
    sender_filter: str | None = None,
) -> list[dict[str, Any]]:
    """Filter bounded message rows by exact sender role and/or case-insensitive text query."""
    norm_sender = normalize_sender_filter(sender_filter)
    result = rows
    if norm_sender is not None:
        target = norm_sender.casefold()
        result = [r for r in result if _row_sender(r).casefold() == target]
    norm = normalize_search_query(query)
    if norm is None:
        return result
    needle = norm.casefold()
    matched: list[dict[str, Any]] = []
    for row in result:
        haystack = " ".join(
            str(row.get(k, ""))
            for k in ("message_id", "sender_role", "sender", "preview", "body_preview", "body")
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
    body_class: str = "",
    density: str = "comfortable",
    sort: str = "oldest",
) -> str:
    q_role = f"?role={quote(role, safe='')}" if role else ""
    inbox_href = (
        _build_inbox_href(role, density=density, sort=sort)
        if role
        else "/"
    )
    nav_items = [
        ("inbox", inbox_href, "Inbox", "Alt+Shift+I"),
        ("status", f"/status{q_role}", "Health Status", "Alt+Shift+S"),
        ("api_health", "/api/health", "JSON Health", ""),
    ]
    nav_html = "".join(
        f"<a href='{href}'"
        + (" aria-current='page'" if key == active_nav else "")
        + (f" aria-keyshortcuts='{shortcut}'" if shortcut else "")
        + f">{label}</a>"
        for key, href, label, shortcut in nav_items
    )
    return (
        "<!doctype html>"
        "<html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title, quote=True)}</title>"
        f"<style>{_BASE_CSS}</style></head>"
        + (f"<body class='{html.escape(body_class, quote=True)}'>" if body_class else "<body>")
        + "<a class='skip-link' href='#main'>Skip to main content</a>"
        "<header>"
        f"<h1>{html.escape(heading, quote=True)}</h1>"
        f"<nav aria-label='Inbox views'>{nav_html}</nav>"
        "</header>"
        f"<main id='main' tabindex='-1'>{body_html}</main>"
        "<footer>Loopback-only, zero-JS, poll-only view &middot; "
        "<code>wake_authority: NONE</code> &middot; No secrets exposed.</footer>"
        "</body></html>"
    )


def _status_dot_class(state: str) -> str:
    """Map a status/presence string to a decorative status dot CSS modifier."""
    norm = state.strip().upper()
    if norm in ("ONLINE", "OK", "READY", "READY_READ_ONLY", "DELIVERED", "ACTIVE"):
        return "status-dot status-dot-ok"
    if norm in ("DEGRADED", "STALE", "WARN", "WARNING", "PENDING", "UNKNOWN"):
        return "status-dot status-dot-warn"
    if norm in ("OFFLINE", "ERROR", "ERR", "FAIL", "FAILED"):
        return "status-dot status-dot-err"
    return "status-dot"


def render_inbox_html(
    *,
    role: str,
    rooms: list[dict[str, Any]],
    selected_room: str | None = None,
    room_rows: list[dict[str, Any]] | None = None,
    presence: dict[str, Any] | None = None,
    search_query: str | None = None,
    sender_filter: str | None = None,
    has_more: bool = False,
    next_after_seq: int | None = None,
    density: str | None = None,
    sort: str | None = None,
    limit: int | str | None = None,
    offset: int | str | None = None,
    page: int | str | None = None,
    rendered_at: float | None = None,
    can_compose: bool = False,
    csrf_token: str | None = None,
    new_msg_csrf_token: str | None = None,
    form_error: str | None = None,
    form_body: str = "",
    form_reply_to: str = "",
    form_room_id: str | None = None,
    allowed_room_ids: list[str] | None = None,
    available_roles: list[str] | None = None,
) -> str:
    """Render a self-contained, zero-script, accessible, XSS-escaped HTML inbox page."""
    esc_role = html.escape(role, quote=True)
    esc_notice = html.escape(STATUS_NOTICE, quote=True)
    esc_presence = html.escape(
        str(presence.get("state", "UNKNOWN")) if isinstance(presence, dict) else "UNKNOWN",
        quote=True,
    )
    total_unread = sum(int(r.get("unread_count", 0)) for r in rooms)
    norm_density = normalize_density(density)
    norm_sort = normalize_sort(sort)
    norm_limit = normalize_limit(limit)
    norm_offset = normalize_offset(offset, page=page, limit=norm_limit)
    render_ts = time.time() if rendered_at is None else rendered_at
    rendered_utc = html.escape(format_utc_timestamp(render_ts), quote=True)
    rendered_iso = html.escape(_format_iso_utc(render_ts), quote=True)

    room_items: list[str] = []
    for room in rooms:
        rid = str(room.get("room_id", ""))
        title = str(room.get("title", rid))
        unread = int(room.get("unread_count", 0))
        kind = str(room.get("room_kind", "UNKNOWN"))
        is_active = selected_room == rid
        selected_cls = " class='room active'" if is_active else " class='room'"
        unread_cls = "badge badge-unread" if unread > 0 else "badge"
        unread_dot = "status-dot status-dot-accent" if unread > 0 else "status-dot status-dot-ok"
        unread_text = f"Unread: {unread}" if unread > 0 else "All caught up (0)"
        current_attr = " aria-current='page'" if is_active else ""
        href = _build_inbox_href(role, room_id=rid, density=norm_density, sort=norm_sort, limit=norm_limit)
        room_items.append(
            f"<li{selected_cls}><div class='room-main'>"
            f"<a class='room-link' href='{href}'{current_attr}>{html.escape(title, quote=True)}</a>"
            f"<span class='room-meta muted'><code class='id-chip'>{html.escape(rid, quote=True)}</code>"
            f"<span class='role-badge'>{html.escape(kind, quote=True)}</span></span></div>"
            f"<span class='{unread_cls}' aria-label='{unread} unread messages'>"
            f"<span class='{unread_dot}' aria-hidden='true'></span>{unread_text}</span></li>"
        )
    rooms_html = (
        "\n".join(room_items)
        if room_items
        else (
            "<li class='room room-empty' role='status'>"
            "<strong>No rooms available yet for this role.</strong>"
            "<span>Rooms appear once initialized. Check <a class='action-link' "
            f"href='/status?role={quote(role, safe='')}'>Health Status</a> to verify preflight readiness.</span>"
            "</li>"
        )
    )

    rows_html = ""
    visible_messages_count = (
        sum(int(r.get('message_count', 0)) for r in rooms if isinstance(r.get('message_count'), int) and not isinstance(r.get('message_count'), bool))
        if rooms else 0
    )
    last_activity_raw = _extract_last_activity_ts(rooms)
    norm_query = normalize_search_query(search_query)
    norm_sender = normalize_sender_filter(sender_filter)
    has_any_filter = norm_query is not None or norm_sender is not None
    if selected_room is not None:
        esc_sel = html.escape(selected_room, quote=True)
        all_rows = list(room_rows or [])
        filtered_rows = filter_room_rows(all_rows, norm_query, sender_filter=norm_sender)
        if norm_sort == "newest":
            filtered_rows = list(reversed(filtered_rows))
        total_filtered = len(filtered_rows)
        page_rows = filtered_rows[norm_offset : norm_offset + norm_limit]
        visible_messages_count = len(page_rows)
        room_last_ts = _extract_last_activity_ts(all_rows)
        if room_last_ts is not None:
            last_activity_raw = room_last_ts
        base_room_href = _build_inbox_href(
            role, room_id=selected_room, density=norm_density, sort=norm_sort, limit=norm_limit
        )
        comf_href = _build_inbox_href(
            role, room_id=selected_room, q=norm_query, sender=norm_sender, density="comfortable", sort=norm_sort,
            limit=norm_limit, offset=norm_offset,
        )
        comp_href = _build_inbox_href(
            role, room_id=selected_room, q=norm_query, sender=norm_sender, density="compact", sort=norm_sort,
            limit=norm_limit, offset=norm_offset,
        )
        oldest_href = _build_inbox_href(
            role, room_id=selected_room, q=norm_query, sender=norm_sender, density=norm_density, sort="oldest", limit=norm_limit
        )
        newest_href = _build_inbox_href(
            role, room_id=selected_room, q=norm_query, sender=norm_sender, density=norm_density, sort="newest", limit=norm_limit
        )
        sort_html = (
            "<div class='sort-toggle' role='group' aria-label='Message sort order'>"
            f"<a class='sort-pill' href='{oldest_href}'"
            + (" aria-current='true'" if norm_sort == "oldest" else "")
            + ">Oldest</a>"
            f"<a class='sort-pill' href='{newest_href}'"
            + (" aria-current='true'" if norm_sort == "newest" else "")
            + ">Newest</a></div>"
        )
        density_html = (
            "<div class='density-toggle' role='group' aria-label='Message density'>"
            f"<a class='density-pill' href='{comf_href}'"
            + (" aria-current='true'" if norm_density == "comfortable" else "")
            + ">Comfortable</a>"
            f"<a class='density-pill' href='{comp_href}'"
            + (" aria-current='true'" if norm_density == "compact" else "")
            + ">Compact</a></div>"
        )
        distinct_senders: list[str] = []
        for _r in all_rows:
            _s = _row_sender(_r)
            if _s and _s not in distinct_senders:
                distinct_senders.append(_s)
            if len(distinct_senders) >= 4:
                break
        pill_parts: list[str] = []
        if distinct_senders:
            all_current = " aria-current='true'" if not has_any_filter else ""
            pill_parts.append("<span class='filter-label'>Filter:</span>")
            pill_parts.append(f"<a class='filter-pill' href='{base_room_href}'{all_current}>All ({len(all_rows)})</a>")
            for _s in distinct_senders:
                esc_s = html.escape(_s, quote=True)
                s_href = _build_inbox_href(
                    role, room_id=selected_room, sender=_s, density=norm_density, sort=norm_sort, limit=norm_limit
                )
                s_current = " aria-current='true'" if (norm_sender is not None and norm_sender.casefold() == _s.casefold()) else ""
                pill_parts.append(f"<a class='filter-pill' href='{s_href}'{s_current}>{esc_s}</a>")
        jump_reply_html = (
            "<a class='filter-pill jump-link' href='#compose' aria-keyshortcuts='Alt+Shift+C'>&#8595; Jump to reply</a>"
            if (can_compose and csrf_token)
            else ""
        )
        pills_html = (
            "<div class='filter-bar' role='group' aria-label='Message filters, sort, and density'>"
            + "".join(pill_parts)
            + "<div class='control-group'>"
            + sort_html
            + density_html
            + jump_reply_html
            + "</div></div>"
        )
        switcher_parts: list[str] = []
        if rooms:
            for _rm in rooms:
                _rm_id = str(_rm.get("room_id", "")).strip()
                if not _rm_id:
                    continue
                _rm_title = str(_rm.get("title", _rm_id))
                _rm_is_active = _rm_id == selected_room
                _rm_cur = " aria-current='page'" if _rm_is_active else ""
                _rm_href = _build_inbox_href(
                    role,
                    room_id=_rm_id,
                    density=norm_density,
                    sort=norm_sort,
                    limit=norm_limit,
                )
                _rm_mc = _rm.get("message_count")
                if isinstance(_rm_mc, int) and not isinstance(_rm_mc, bool):
                    _count_val = _rm_mc
                else:
                    _count_val = int(_rm.get("unread_count", 0))
                _rm_unread = int(_rm.get("unread_count", 0))
                _rm_unread_html = (
                    f"<span class='room-unread-pill' aria-label='{_rm_unread} unread'>{_rm_unread} new</span>"
                    if _rm_unread > 0
                    else ""
                )
                switcher_parts.append(
                    f"<a class='filter-pill room-switcher-pill' href='{_rm_href}'{_rm_cur}>"
                    f"{html.escape(_rm_title, quote=True)}"
                    f"<span class='room-count' aria-label='{_count_val} messages'>{_count_val}</span>"
                    f"{_rm_unread_html}</a>"
                )
        room_switcher_html = (
            "<nav class='room-switcher' aria-label='Switch room'>"
            "<span class='filter-label'>Rooms:</span>"
            + "".join(switcher_parts)
            + "</nav>"
            if switcher_parts
            else ""
        )
        rows_by_id: dict[str, dict[str, Any]] = {}
        for _r in all_rows:
            _rid_m = str(_r.get("message_id", "")).strip()
            if _rid_m:
                rows_by_id[_rid_m] = _r
        visible_page_ids = {
            str(_r.get("message_id", "")).strip()
            for _r in page_rows
            if str(_r.get("message_id", "")).strip()
        }
        scope_note = (
            f" &middot; page-local filter on first {len(all_rows)} rows; newer messages exist"
            if has_more
            else ""
        )
        filter_html = ""
        if has_any_filter:
            match_word = "match" if total_filtered == 1 else "matches"
            parts_desc: list[str] = []
            if norm_sender is not None:
                parts_desc.append(f"sender &ldquo;{html.escape(norm_sender, quote=True)}&rdquo;")
            if norm_query is not None:
                parts_desc.append(f"&ldquo;{html.escape(norm_query, quote=True)}&rdquo;")
            filter_desc = " and ".join(parts_desc)
            filter_html = (
                "<div class='search-status' role='status'>"
                f"<span class='search-chip'>Showing {total_filtered} {match_word} for {filter_desc} (of {len(all_rows)}{scope_note})</span>"
                f"<a class='filter-pill clear-link action-link' href='{base_room_href}'>Clear</a>"
                "</div>"
            )
        else:
            more_hint = (
                f" Showing first {len(all_rows)} rows; newer messages exist in this room. Filters apply to this page only."
                if has_more
                else ""
            )
            filter_html = (
                "<p class='meta'>Filter messages with "
                "<code>?q=&lt;term&gt;</code> (text search) or <code>?sender=&lt;role&gt;</code> (exact sender) "
                f"in the URL (zero-JS).{more_hint}</p>"
            )
        filter_html = pills_html + filter_html
        row_items: list[str] = []
        unread_divider_shown = False
        uses_relative_age = False
        for row in page_rows:
            is_row_unread = bool(row.get("unread") or row.get("is_unread") or row.get("read") is False)
            if is_row_unread and not unread_divider_shown:
                unread_divider_shown = True
                row_items.append(
                    "<tr class='unread-divider'><td colspan='5'>New unread messages</td></tr>"
                )
            raw_sender = _row_sender(row) or "UNKNOWN"
            sender = html.escape(raw_sender, quote=True)
            is_self = raw_sender == role
            sender_cls = "role-badge role-badge-self" if is_self else "role-badge"
            self_cue = " (you)" if is_self else ""
            raw_mid = str(row.get("message_id", ""))
            mid = html.escape(raw_mid, quote=True)
            anchor = _msg_anchor_id(raw_mid)
            tr_open = f"<tr id='{html.escape(anchor, quote=True)}'>" if anchor else "<tr>"
            raw_reply = str(row.get("reply_to") or row.get("in_reply_to") or "").strip()
            reply_ctx_html = ""
            if raw_reply:
                if raw_reply in visible_page_ids:
                    parent_anchor = _msg_anchor_id(raw_reply)
                    esc_reply_id = html.escape(raw_reply, quote=True)
                    parent_row = rows_by_id.get(raw_reply)
                    if parent_row is not None:
                        p_sender = html.escape(_row_sender(parent_row), quote=True)
                        p_text = str(parent_row.get("preview", parent_row.get("body_preview", ""))).strip()
                        if len(p_text) > 64:
                            p_text = p_text[:63] + "…"
                        esc_p_text = html.escape(p_text, quote=True)
                        label = f"&#8617; {p_sender}: {esc_p_text}" if (p_sender and esc_p_text) else (
                            f"&#8617; {esc_p_text}" if esc_p_text else f"&#8617; {esc_reply_id}"
                        )
                    else:
                        label = f"&#8617; Reply to {esc_reply_id}"
                    href_attr = f"#{html.escape(parent_anchor, quote=True)}" if parent_anchor else "#"
                    reply_ctx_html = (
                        f"<div class='reply-context'>"
                        f"<a class='reply-link' href='{href_attr}'>{label}</a></div>"
                    )
                else:
                    reply_ctx_html = (
                        "<div class='reply-context'>"
                        "<span class='reply-missing muted'>&#8617; Parent not shown in this view</span></div>"
                    )
            raw_preview = str(row.get("preview", row.get("body_preview", "")))
            preview = highlight_escaped_text(raw_preview, norm_query)
            raw_status = str(row.get("delivery_status", STATUS_NOTICE))
            status = html.escape(raw_status, quote=True)
            abs_ts = row.get("created_at") or row.get("timestamp") or row.get("created_ms")
            if abs_ts is not None and abs_ts != "":
                time_display = format_utc_timestamp(abs_ts)
            else:
                rel_age = _format_relative_age(row.get("age_seconds"))
                if rel_age is not None:
                    uses_relative_age = True
                    time_display = rel_age
                else:
                    time_display = "—"
            msg_td_cls = " class='msg-cell-reply'" if raw_reply else ""
            raw_prov = row.get("reconciliation_key_scope") or row.get("provenance_scope")
            prov_badge = ""
            if isinstance(raw_prov, str):
                p_norm = raw_prov.strip().upper()
                if p_norm == "SEPARATE_SECRET":
                    prov_badge = "<div class='prov-wrap'><span class='badge badge-prov-verified' title='Verified with separate reconciliation secret'><span class='status-dot status-dot-ok' aria-hidden='true'></span>SEPARATE_SECRET</span></div>"
                elif p_norm == "DELIVERY_SECRET_FALLBACK":
                    prov_badge = "<div class='prov-wrap'><span class='badge badge-prov-fallback' title='Reconciled via internal fallback seam'><span class='status-dot status-dot-accent' aria-hidden='true'></span>DELIVERY_SECRET_FALLBACK</span></div>"
                elif p_norm == "LEGACY_UNKNOWN":
                    prov_badge = "<div class='prov-wrap'><span class='badge badge-prov-legacy' title='Legacy record without key scope provenance'><span class='status-dot status-dot-warn' aria-hidden='true'></span>LEGACY_UNKNOWN</span></div>"
            row_items.append(
                f"{tr_open}<td><code class='id-chip'>{mid}</code></td>"
                f"<td><span class='{sender_cls}'>{sender}{self_cue}</span></td>"
                f"<td{msg_td_cls}>{reply_ctx_html}{preview}</td>"
                f"<td class='muted'>{html.escape(time_display, quote=True)}</td>"
                f"<td><span class='badge'>{status}</span>{prov_badge}</td></tr>"
            )
        empty_action = (
            f" <a class='action-link' href='#compose'>Jump to reply form</a>"
            if can_compose and csrf_token
            else ""
        )
        empty_hint = (
            "<div class='empty-state'>"
            "<strong>No messages in this room yet.</strong>"
            "<span>Use the reply form below to post the first message." + empty_action
            + "</span></div>"
            if can_compose and csrf_token
            else (
                "<div class='empty-state'>"
                "<strong>No messages in this room yet.</strong>"
                "<span>This read-only poll view updates when you refresh. New messages appear automatically on the next check.</span>"
                "</div>"
            )
        )
        empty_filter_scope = (
            f" This page-local filter only checked the first {len(all_rows)} rows; newer messages exist in this room."
            if has_more
            else ""
        )
        clear_label = (
            "clear <code>?q=</code>"
            if (norm_query is not None and norm_sender is None)
            else "clear filters"
        )
        body_rows = (
            "\n".join(row_items)
            or (
                f"<tr><td colspan='5' class='empty-cell' role='status'>"
                f"<div class='empty-state'><strong>No messages matched that filter.</strong>"
                f"<span>Try a different term or <a class='action-link' href='{base_room_href}'>{clear_label}</a>.{empty_filter_scope}</span>"
                f"</div></td></tr>"
                if has_any_filter
                else (
                    "<tr><td colspan='5' class='empty-cell' role='status'>"
                    "<div class='empty-state'><strong>No messages on this page. Use Prev to return to earlier messages.</strong></div></td></tr>"
                    if norm_offset > 0
                    else f"<tr><td colspan='5' class='empty-cell' role='status'>{empty_hint}</td></tr>"
                )
            )
        )
        pagination_html = ""
        if total_filtered > norm_limit or norm_offset > 0:
            start_idx = norm_offset + 1 if page_rows else 0
            end_idx = norm_offset + len(page_rows) if page_rows else 0
            curr_page = (norm_offset // norm_limit) + 1
            total_pages = max(1, (total_filtered + norm_limit - 1) // norm_limit)
            has_prev = norm_offset > 0
            has_next = norm_offset + norm_limit < total_filtered
            prev_offset = max(0, norm_offset - norm_limit)
            next_offset = norm_offset + norm_limit
            if has_prev:
                prev_href = _build_inbox_href(
                    role, room_id=selected_room, q=norm_query,
                    density=norm_density, sort=norm_sort, limit=norm_limit, offset=prev_offset,
                )
                prev_el = f"<a class='filter-pill page-link' rel='prev' href='{prev_href}'>&#8592; Prev</a>"
            else:
                prev_el = "<span class='filter-pill page-link disabled' aria-disabled='true'>&#8592; Prev</span>"
            if has_next:
                next_href = _build_inbox_href(
                    role, room_id=selected_room, q=norm_query,
                    density=norm_density, sort=norm_sort, limit=norm_limit, offset=next_offset,
                )
                next_el = f"<a class='filter-pill page-link' rel='next' href='{next_href}'>Next &#8594;</a>"
            else:
                next_el = "<span class='filter-pill page-link disabled' aria-disabled='true'>Next &#8594;</span>"
            range_text = (
                f"Showing {start_idx}&ndash;{end_idx} of {total_filtered} &middot; Page {curr_page} of {total_pages}"
                if page_rows
                else f"0 of {total_filtered} &middot; Offset {norm_offset}"
            )
            pagination_html = (
                "<nav class='pagination' aria-label='Message pagination'>"
                f"<span class='meta' style='margin:0'>{range_text}</span>"
                f"<div class='pagination-links'>{prev_el}{next_el}<a class='filter-pill jump-link top-link' href='#room-heading'>&#8593; Top</a></div>"
                "</nav>"
            )
        reply_form_html = ""
        if can_compose and csrf_token:
            esc_csrf = html.escape(csrf_token, quote=True)
            esc_action = f"/inbox/rooms/{quote(selected_room, safe='')}/messages"
            err_html = (
                f"<p class='form-error' role='alert'>{html.escape(form_error, quote=True)}</p>"
                if form_error and (form_room_id is None or form_room_id == selected_room)
                else ""
            )
            esc_fbody = html.escape(form_body if (form_room_id is None or form_room_id == selected_room) else "", quote=True)
            esc_freply = html.escape(form_reply_to if (form_room_id is None or form_room_id == selected_room) else "", quote=True)
            reply_form_html = (
                f"<form method='POST' action='{esc_action}' id='compose' class='compose-form' aria-label='Reply in {esc_sel}'>"
                f"<input type='hidden' name='csrf_token' value='{esc_csrf}'>"
                f"<input type='hidden' name='room_id' value='{esc_sel}'>"
                f"<input type='hidden' name='density' value='{norm_density}'>"
                f"<input type='hidden' name='sort' value='{norm_sort}'>"
                + (f"<input type='hidden' name='q' value='{html.escape(norm_query, quote=True)}'>" if norm_query else "")
                + (f"<input type='hidden' name='limit' value='{norm_limit}'>" if norm_limit != DEFAULT_PAGE_LIMIT else "")
                + (f"<input type='hidden' name='offset' value='{norm_offset}'>" if norm_offset > 0 else "")
                + f"{err_html}"
                f"<div class='compose-field'>"
                f"<label class='compose-label' for='reply-to-{esc_sel}'>Reply to message ID (optional)</label>"
                f"<input id='reply-to-{esc_sel}' name='reply_to' type='text' class='compose-input' "
                f"value='{esc_freply}' autocomplete='off' maxlength='128' placeholder='Paste message ID'>"
                f"</div>"
                f"<div class='compose-field'>"
                f"<label class='compose-label' for='msg-body-{esc_sel}'>Message to {esc_sel}</label>"
                f"<textarea id='msg-body-{esc_sel}' name='body' class='compose-textarea' rows='3' "
                f"required maxlength='8192' placeholder='Write a reply...'>{esc_fbody}</textarea>"
                f"</div>"
                f"<div class='compose-actions'><button type='submit' class='compose-submit'>Send message</button></div>"
                f"</form>"
            )
        time_col_header = "Time / Age" if uses_relative_age else "Time (UTC)"
        rows_html = (
            f"<section aria-labelledby='room-heading'>"
            f"<h2 id='room-heading'>Room: <code class='id-chip'>{esc_sel}</code></h2>"
            f"{room_switcher_html}"
            f"{filter_html}"
            f"<div class='table-wrap' role='region' aria-label='Messages in room {esc_sel}' tabindex='0'><table>"
            f"<caption class='sr-only'>Messages in room {esc_sel}</caption>"
            "<thead><tr><th scope='col'>Message ID</th><th scope='col'>Sender</th>"
            f"<th scope='col'>Preview</th><th scope='col'>{time_col_header}</th>"
            "<th scope='col'>Status</th></tr></thead>"
            f"<tbody>{body_rows}</tbody></table></div>{pagination_html}{reply_form_html}</section>"
        )

    new_msg_html = ""
    if can_compose and new_msg_csrf_token:
        esc_nc = html.escape(new_msg_csrf_token, quote=True)
        room_choices = list(allowed_room_ids) if allowed_room_ids else [
            str(r.get("room_id", "")) for r in rooms if r.get("room_id")
        ]
        if room_choices:
            opts = "".join(
                f"<option value='{html.escape(rid, quote=True)}'"
                + (" selected" if (form_room_id == rid or (form_room_id is None and selected_room == rid)) else "")
                + f">{html.escape(rid, quote=True)}</option>"
                for rid in room_choices
            )
            room_input_html = (
                "<select id='new-room-id' name='room_id' class='compose-input' required>"
                f"{opts}</select>"
            )
        else:
            esc_default_r = html.escape(form_room_id or "", quote=True)
            room_input_html = (
                "<input id='new-room-id' name='room_id' type='text' class='compose-input' "
                f"value='{esc_default_r}' required maxlength='64' placeholder='e.g. pilot-room'>"
            )
        global_err_html = (
            f"<p class='form-error' role='alert'>{html.escape(form_error, quote=True)}</p>"
            if form_error and selected_room is None
            else ""
        )
        open_attr = " open" if (form_error and selected_room is None) else ""
        esc_nbody = html.escape(form_body if selected_room is None else "", quote=True)
        new_msg_html = (
            f"<details class='diag'{open_attr}>"
            "<summary>New room message</summary>"
            "<div class='diag-body'>"
            "<form method='POST' action='/inbox/messages' class='compose-form' aria-label='Send a new room message'>"
            f"<input type='hidden' name='csrf_token' value='{esc_nc}'>"
            f"<input type='hidden' name='density' value='{norm_density}'>"
            f"<input type='hidden' name='sort' value='{norm_sort}'>"
            f"{global_err_html}"
            "<div class='compose-field'>"
            "<label class='compose-label' for='new-room-id'>Room</label>"
            f"{room_input_html}"
            "</div>"
            "<div class='compose-field'>"
            "<label class='compose-label' for='new-msg-body'>Message</label>"
            f"<textarea id='new-msg-body' name='body' class='compose-textarea' rows='3' "
            f"required maxlength='8192' placeholder='Write a message...'>{esc_nbody}</textarea>"
            "</div>"
            "<div class='compose-actions'><button type='submit' class='compose-submit'>Post message</button></div>"
            "</form></div></details>"
        )

    unread_pill_cls = "badge badge-unread" if total_unread > 0 else "badge"
    refresh_href = _build_inbox_href(
        role,
        room_id=selected_room,
        q=norm_query,
        density=norm_density,
        sort=norm_sort,
        limit=norm_limit,
        offset=norm_offset,
    )
    last_activity_chip = ""
    if last_activity_raw is not None:
        la_utc = html.escape(format_utc_timestamp(last_activity_raw), quote=True)
        la_iso = html.escape(_format_iso_utc(last_activity_raw), quote=True)
        if la_utc and la_utc != "—":
            la_time = f"<time datetime='{la_iso}'>{la_utc}</time>" if la_iso else la_utc
            last_activity_chip = f"<span class='badge'>Last activity: {la_time}</span>"
    room_summary_unread_cls = "badge badge-unread" if total_unread > 0 else "badge"
    room_summary_strip = (
        "<div class='room-summary-strip' role='region' aria-label='Room overview'>"
        f"<span class='badge'>Rooms: {len(rooms)}</span>"
        f"<span class='badge'>Visible messages: {visible_messages_count}</span>"
        f"<span class='{room_summary_unread_cls}'>Unread: {total_unread}</span>"
        f"{last_activity_chip}"
        "</div>"
    )
    role_switcher_html = ""
    if available_roles:
        unique_roles: list[str] = []
        for _ar in available_roles:
            _ar_clean = str(_ar).strip()
            if _ar_clean and _SAFE_ID_RE.match(_ar_clean) and _ar_clean not in unique_roles:
                unique_roles.append(_ar_clean)
        if len(unique_roles) > 1:
            r_parts = []
            for _ar_clean in unique_roles:
                _r_cur = " aria-current='true'" if _ar_clean == role else ""
                _r_href = _build_inbox_href(_ar_clean, density=norm_density, sort=norm_sort, limit=norm_limit)
                r_parts.append(
                    f"<a class='filter-pill role-switcher-pill' href='{_r_href}'{_r_cur}>"
                    f"{html.escape(_ar_clean, quote=True)}</a>"
                )
            role_switcher_html = (
                "<nav class='role-switcher' aria-label='Switch role'>"
                "<span class='filter-label'>Role:</span>"
                + "".join(r_parts)
                + "</nav>"
            )
    time_chip = (
        f"<time datetime='{rendered_iso}'>{rendered_utc}</time>"
        if rendered_iso
        else rendered_utc
    )
    body = (
        f"{role_switcher_html}"
        "<div class='pill-row' role='status' aria-label='Inbox summary'>"
        f"<span class='badge'>Role: {esc_role}</span>"
        f"<span class='badge'><span class='{_status_dot_class(esc_presence)}' aria-hidden='true'></span>Presence: {esc_presence}</span>"
        f"<span class='badge'>Rooms: {len(rooms)}</span>"
        f"<span class='{unread_pill_cls}'><span class='{'status-dot status-dot-accent' if total_unread > 0 else 'status-dot status-dot-ok'}' aria-hidden='true'></span>Total unread: {total_unread}</span>"
        "<span class='badge'>Mode: poll-only</span>"
        f"<span class='badge'>Updated: {time_chip}</span>"
        f"<a class='filter-pill refresh-link' href='{refresh_href}'>&#8635; Refresh</a>"
        "</div>"
        "<details class='diag'>"
        "<summary>Diagnostics &amp; delivery guarantees</summary>"
        "<div class='diag-body'>"
        f"<p>Delivery note: {esc_notice}</p>"
        "<p>Allowance: <code>UNKNOWN</code> &middot; <code>wake_authority: NONE</code> &middot; "
        "Zero-JS strict CSP (no scripts, no external assets).</p>"
        "</div></details>"
        "<section aria-labelledby='rooms-heading'>"
        "<h2 id='rooms-heading'>Rooms</h2>"
        f"{room_summary_strip}"
        f"<ul class='rooms'>{rooms_html}</ul>"
        "</section>"
        f"{rows_html}"
        f"{new_msg_html}"
    )
    return _page_shell(
        title="LDW Relay Local Inbox (v0)",
        heading="LDW Relay Local Inbox (v0 — Poll-Only)",
        body_html=body,
        active_nav="inbox",
        role=role,
        body_class="density-compact" if norm_density == "compact" else "",
        density=norm_density,
        sort=norm_sort,
    )


def render_status_html(
    report: dict[str, Any],
    *,
    role: str | None = None,
    server_version: str | None = None,
) -> str:
    """Render a read-only, secret-redacted HTML operator status page."""
    safe_role = role if isinstance(role, str) and _SAFE_ID_RE.match(role) else None
    inbox_href = f"/?role={quote(safe_role, safe='')}" if safe_role else "/"
    ok = bool(report.get("ok"))
    status_label = html.escape(str(report.get("status", "UNKNOWN")), quote=True)
    badge_cls = "badge badge-ok" if ok else "badge badge-warn"
    doc = report.get("doctor", {})
    cfg = report.get("config", {})
    corr = html.escape(str(report.get("correlation_id", "")), quote=True)
    raw_gen_ts = report.get("generated_at")
    ts_str = html.escape(format_utc_timestamp(raw_gen_ts), quote=True)
    ts_iso = html.escape(_format_iso_utc(raw_gen_ts), quote=True)
    status_refresh_href = f"/status?role={quote(safe_role, safe='')}" if safe_role else "/status"
    status_time_chip = f"<time datetime='{ts_iso}'>{ts_str}</time>" if ts_iso else ts_str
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
    raw_ver = server_version if server_version is not None else report.get("server_version")
    ver_str = html.escape(str(raw_ver), quote=True) if raw_ver else ""
    rows = [
        ("Status", status_label),
        ("Correlation ID", f"<code class='id-chip'>{corr}</code>"),
    ]
    if ver_str:
        rows.append(("Server Version", f"<code class='id-chip'>{ver_str}</code>"))
    rows.extend([
        ("Generated (UTC)", ts_str),
        ("Core modules", f"{int(doc.get('loaded_modules', 0))}/{int(doc.get('total_modules', 0))}"),
        ("Registry bindings", str(int(doc.get("registry_bindings", 0)))),
        ("poll_only_ok", str(bool(doc.get("poll_only_ok")))),
        ("wake_none_ok", str(bool(doc.get("wake_none_ok")))),
        ("Config", cfg_note),
        ("wake_authority", html.escape(str(report.get("wake_authority", "NONE")), quote=True)),
        ("standing_listener_started", str(bool(report.get("standing_listener_started", False)))),
    ])
    backup_info = report.get("backup") if isinstance(report.get("backup"), dict) else doc.get("backup_dir")
    if isinstance(backup_info, dict):
        b_ok = bool(backup_info.get("ok"))
        b_cnt = backup_info.get("backup_count", backup_info.get("count", "n/a"))
        b_age = backup_info.get("latest_age_s")
        b_age_s = f"{float(b_age):.0f}s ago" if isinstance(b_age, (int, float)) and not isinstance(b_age, bool) and math.isfinite(float(b_age)) else "n/a"
        rows.append(("Backup", html.escape(f"ok={b_ok} count={b_cnt} latest_age={b_age_s}", quote=True)))
    manifest_info = doc.get("manifest") if isinstance(doc, dict) else None
    if isinstance(manifest_info, dict):
        m_ok = bool(manifest_info.get("ok"))
        m_err = manifest_info.get("error")
        m_txt = f"ok={m_ok} error={m_err}" if m_err else (
            f"ok={m_ok} missing={len(manifest_info.get('missing') or [])} "
            f"modified={len(manifest_info.get('modified') or [])}"
        )
        rows.append(("Manifest", html.escape(m_txt, quote=True)))
    tr_html = "\n".join(
        f"<tr><th scope='row'>{html.escape(k, quote=True)}</th><td>{v}</td></tr>"
        for k, v in rows
    )
    dot_cls = "status-dot status-dot-ok" if ok else "status-dot status-dot-warn"
    cfg_dot = "status-dot status-dot-ok" if cfg.get("ok") else "status-dot status-dot-err"
    loaded_mods = int(doc.get("loaded_modules", 0))
    total_mods = int(doc.get("total_modules", 0))
    bindings = int(doc.get("registry_bindings", 0))
    body = (
        "<div class='pill-row' role='status'>"
        f"<span class='{badge_cls}'><span class='{dot_cls}' aria-hidden='true'></span>{status_label}</span>"
        "<span class='badge'>wake_authority: NONE</span>"
        "<span class='badge'>Read-only snapshot</span>"
        f"<span class='badge'>Updated: {status_time_chip}</span>"
        f"<a class='filter-pill refresh-link' href='{status_refresh_href}'>&#8635; Refresh</a>"
        "</div>"
        "<div class='kpi-grid' role='region' aria-label='Health summary metrics'>"
        f"<div class='kpi-card'><span class='kpi-label'>Health</span><span class='kpi-value'><span class='{dot_cls}' aria-hidden='true'></span>{status_label}</span></div>"
        f"<div class='kpi-card'><span class='kpi-label'>Core modules</span><span class='kpi-value'>{loaded_mods}/{total_mods}</span></div>"
        f"<div class='kpi-card'><span class='kpi-label'>Bindings</span><span class='kpi-value'>{bindings}</span></div>"
        f"<div class='kpi-card'><span class='kpi-label'>Config</span><span class='kpi-value'><span class='{cfg_dot}' aria-hidden='true'></span>{cfg_note}</span></div>"
        "</div>"
        "<details class='diag' open>"
        "<summary id='diag-heading'>Preflight Summary</summary>"
        "<div class='diag-body'><div class='table-wrap' role='region' aria-label='Operator health checks' tabindex='0'><table>"
        "<caption class='sr-only'>LDW Relay operator health checks</caption>"
        f"<tbody>{tr_html}</tbody></table></div></div></details>"
        f"{warn_html}"
        "<p class='meta quick-links'>"
        f"Quick links: <a class='action-link' href='{inbox_href}'>Back to Inbox</a> &middot; "
        "<a class='action-link' href='/api/health'>JSON Health</a> &middot; "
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
        f"<p class='muted'><a class='action-link' href='{back_href}'>Return to Inbox</a></p>"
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
            raw = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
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
                has_more = False
                next_after_seq = None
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
                    if isinstance(room_page, dict):
                        rows = room_page.get("rows", [])
                        has_more = bool(room_page.get("has_more"))
                        next_after_seq = room_page.get("next_after_seq")
                    else:
                        rows = room_page
                else:
                    selected = None
                raw_q = query.get("q", [None])[0]
                raw_sender = query.get("sender", [None])[0]
                raw_density = query.get("density", [None])[0]
                raw_sort = query.get("sort", [None])[0]
                raw_limit = query.get("limit", [None])[0]
                raw_offset = query.get("offset", [None])[0]
                raw_page = query.get("page", [None])[0]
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
