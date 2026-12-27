"""Standalone zero-JS CrewStew Control Panel page (Python 3.11+ stdlib only).

Wraps ``control_panel_ux.py`` primitives with strict allowlist-only redacted
subsystem snapshots compatible with ``receiver_endpoint.py``, ``oauth_store.py``,
and ``receiver_correlation.py``.

Security & accessibility invariants:
- Strictly zero JavaScript, zero external assets, strict CSP
  (``default-src 'none'; style-src 'unsafe-inline'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'``).
- Strict allowlist rendering: never exposes tokens, secrets, verifiers,
  signatures, HMACs, hashes, or arbitrary unallowlisted keys.
- All rendered values are HTML-escaped with ``html.escape(..., quote=True)``.
- Read-only snapshot rendering (no state mutation).
- WCAG 2.2 AA landmarks, skip link, high-contrast ``:focus-visible`` outlines,
  ``prefers-reduced-motion`` / ``prefers-contrast``, mobile tap targets ``>=44px``,
  and zero horizontal overflow (``overflow-wrap: anywhere``).

1-line mount into ``web_inbox_v0.py`` ``render_status_html``:
    ``from control_panel_page import render_control_panel_section``
"""
from __future__ import annotations

import html
from typing import Any

from control_panel_ux import (
    CONTROL_PANEL_UX_CSS,
    CREWSTEW_APP_NAME,
    CREWSTEW_STATUS_HEADING,
    CREWSTEW_STATUS_TITLE,
    format_error_guidance,
    render_status_pill,
)

CONTROL_PANEL_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

RECOVERY_STATES: tuple[str, ...] = (
    "PRE_DISPATCH_ROLLBACK",
    "POST_DISPATCH_PENDING",
    "POST_DISPATCH_IN_FLIGHT",
    "POST_DISPATCH_TERMINAL",
    "TOMBSTONED_HOLD",
    "HORIZON_EXPIRED_HOLD",
    "HISTORY_EXHAUSTED_HOLD",
)

CONTROL_PANEL_PAGE_CSS = (
    ":root{color-scheme:light dark;--bg:#fafafa;--card:#ffffff;--fg:#09090b;--muted:#52525b;"
    "--line:#e4e4e7;--row-hover:#f4f4f5;--badge:#f4f4f5;--accent:#eef2ff;--accent-fg:#3730a3;"
    "--focus:#4f46e5;--ok:#ecfdf5;--ok-fg:#065f46;--ok-dot:#059669;"
    "--warn:#fffbeb;--warn-fg:#92400e;--warn-dot:#d97706;--radius-sm:6px;--radius-md:8px;"
    "--radius-pill:999px}"
    "@media (prefers-color-scheme:dark){:root{--bg:#09090b;--card:#18181b;--fg:#fafafa;"
    "--muted:#a1a1aa;--line:#27272a;--row-hover:#202024;--badge:#27272a;--accent:#1e1b4b;"
    "--accent-fg:#c7d2fe;--focus:#818cf8;--ok:#064e3b;--ok-fg:#a7f3d0;--ok-dot:#34d399;"
    "--warn:#451a03;--warn-fg:#fde68a;--warn-dot:#fbbf24}}"
    "*{box-sizing:border-box}"
    "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;"
    "margin:0 auto;padding:16px 16px 40px;background:var(--bg);color:var(--fg);line-height:1.45}"
    ".skip-link{position:absolute;top:-4rem;left:16px;padding:8px 12px;border-radius:var(--radius-sm);"
    "background:var(--card);color:var(--fg);border:2px solid var(--focus);z-index:20;"
    "text-decoration:none;font-weight:600;min-height:44px;display:inline-flex;align-items:center}"
    ".skip-link:focus{top:12px}"
    "h1{font-size:20px;margin:0 0 8px}h2{font-size:15px;margin:18px 0 8px}h3{font-size:14px;margin:0 0 8px}"
    "a{color:var(--accent-fg)}.action-link{display:inline-flex;align-items:center;min-height:44px;padding:4px 8px}"
    ":focus-visible{outline:2px solid var(--focus);outline-offset:2px}"
    ".badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:var(--radius-pill);"
    "background:var(--badge);font-variant-numeric:tabular-nums;font-size:12px;color:var(--fg);"
    "border:1px solid var(--line);overflow-wrap:anywhere}"
    ".status-dot{width:7px;height:7px;border-radius:50%;flex-shrink:0;background:var(--muted)}"
    ".status-dot-ok{background:var(--ok-dot)}.status-dot-warn{background:var(--warn-dot)}"
    ".status-dot-accent{background:var(--focus)}"
    ".pill-row{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 12px;align-items:center}"
    ".card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md);"
    "padding:12px 14px;overflow-wrap:anywhere;min-width:0}"
    ".muted{color:var(--muted);font-size:12.5px;overflow-wrap:anywhere}"
    ".crewstew-card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin:0 0 12px}"
    ".crewstew-kv{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:4px 0;"
    "font-size:12.5px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}"
    ".crewstew-kv:last-child{border-bottom:none}"
    ".crewstew-k{color:var(--muted)}"
    ".crewstew-v{font-weight:600;color:var(--fg);font-variant-numeric:tabular-nums;text-align:right;overflow-wrap:anywhere}"
    ".diag{margin:10px 0 12px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius-md)}"
    ".diag summary{cursor:pointer;padding:10px 12px;min-height:44px;display:flex;align-items:center;"
    "font-size:13px;font-weight:600;color:var(--fg);list-style-position:inside}"
    ".diag summary:hover{background:var(--row-hover);border-radius:7px}"
    ".diag-body{padding:10px 12px;border-top:1px solid var(--line);overflow-wrap:anywhere}"
    ".recovery-list{list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:8px}"
    ".recovery-row{display:flex;flex-direction:column;gap:3px;padding-bottom:8px;"
    "border-bottom:1px solid var(--line);overflow-wrap:anywhere}"
    ".recovery-row:last-child{padding-bottom:0;border-bottom:none}"
    ".recovery-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px}"
    "@media (max-width:520px){body{padding:10px 10px 28px}"
    ".crewstew-card-grid{grid-template-columns:1fr}}"
    "@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:0.01ms!important;"
    "transition-duration:0.01ms!important}}"
    "@media (prefers-contrast:more){:root{--line:#52525b;--focus:#312e81}"
    ".badge,.card,.diag{border-width:2px}}"
    "@media print{body{max-width:none;padding:0;background:#fff;color:#000}"
    ".skip-link{display:none!important}.card,.diag{break-inside:avoid;border-color:#999}}"
    + CONTROL_PANEL_UX_CSS
)


def _safe_nonneg_int(raw: Any) -> int | None:
    """Return a non-negative int (rejecting bool, float, negative, and str)."""
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    return raw if raw >= 0 else None


def _pick_nonneg_int(data: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        if key in data:
            val = _safe_nonneg_int(data.get(key))
            if val is not None:
                return val
    return None


def _kv_row(label: str, value_html: str) -> str:
    return (
        "<div class='crewstew-kv'>"
        f"<span class='crewstew-k'>{html.escape(label, quote=True)}</span>"
        f"<span class='crewstew-v'>{value_html}</span>"
        "</div>"
    )


def render_control_panel_section(
    *,
    receiver: dict[str, Any] | None = None,
    oauth: dict[str, Any] | None = None,
    recovery: dict[str, Any] | None = None,
    disclosure_open: bool = False,
) -> str:
    """Render redacted CrewStew receiver/OAuth/recovery HTML section (zero JS)."""
    recv_rows: list[str] = []
    if isinstance(receiver, dict):
        if "ok" in receiver:
            recv_rows.append(
                _kv_row("Status", render_status_pill("OK" if bool(receiver.get("ok")) else "DEGRADED"))
            )
        for label, key in (("Mode", "mode"), ("wake_authority", "wake_authority")):
            raw_val = receiver.get(key)
            if isinstance(raw_val, str) and raw_val.strip():
                recv_rows.append(_kv_row(label, html.escape(raw_val.strip(), quote=True)))
        for label, keys in (
            ("Accepted", ("accepted_count", "acceptedTotal")),
            ("Duplicates", ("duplicate_count", "duplicatesTotal")),
            ("Rejected", ("rejected_count", "rejectedTotal")),
            ("Pending", ("pending_count", "pendingCount")),
            ("In flight", ("in_flight_count", "inFlightCount")),
            ("Tombstoned", ("tombstoned_count", "tombstoneCount", "tombstone_count")),
        ):
            val = _pick_nonneg_int(receiver, *keys)
            if val is not None:
                recv_rows.append(_kv_row(label, str(val)))
        if "history_exhausted" in receiver:
            recv_rows.append(_kv_row("History exhausted", str(bool(receiver.get("history_exhausted")))))
        last_stage = receiver.get("last_stage")
        if isinstance(last_stage, str) and last_stage.strip():
            recv_rows.append(_kv_row("Last stage", render_status_pill(last_stage.strip())))
    recv_html = (
        "".join(recv_rows)
        if recv_rows
        else "<p class='muted'>Not reported (read-only snapshot).</p>"
    )

    oauth_rows: list[str] = []
    if isinstance(oauth, dict):
        if "enabled" in oauth:
            oauth_rows.append(_kv_row("Enabled", str(bool(oauth.get("enabled")))))
        if "pkce_s256_required" in oauth:
            oauth_rows.append(_kv_row("PKCE S256 required", str(bool(oauth.get("pkce_s256_required")))))
        storage_mode = oauth.get("storage_mode")
        if isinstance(storage_mode, str) and storage_mode.strip():
            oauth_rows.append(_kv_row("Storage mode", html.escape(storage_mode.strip(), quote=True)))
        for label, keys in (
            ("Active clients", ("active_client_count", "activeClients")),
            ("Active sessions", ("active_session_count", "activeSessions")),
            ("Reuse alerts", ("refresh_reuse_alerts", "refreshReuseAlerts")),
            ("Revoked", ("revoked_count", "revokedCount")),
        ):
            val = _pick_nonneg_int(oauth, *keys)
            if val is not None:
                oauth_rows.append(_kv_row(label, str(val)))
    oauth_html = (
        "".join(oauth_rows)
        if oauth_rows
        else "<p class='muted'>Not reported (read-only snapshot).</p>"
    )

    rec_rows: list[str] = []
    rec_counts: dict[str, int] = {}
    if isinstance(recovery, dict):
        active_state = recovery.get("active_state") or recovery.get("state")
        if isinstance(active_state, str) and active_state.strip():
            st_str = active_state.strip()
            rec_rows.append(_kv_row("Active state", render_status_pill(st_str)))
            g_txt = format_error_guidance(st_str)
            if g_txt:
                rec_rows.append(f"<p class='muted'>{html.escape(g_txt, quote=True)}</p>")
        raw_counts = recovery.get("counts")
        if isinstance(raw_counts, dict):
            for st in RECOVERY_STATES:
                cnt = _safe_nonneg_int(raw_counts.get(st))
                if cnt is not None:
                    rec_counts[st] = cnt
    if rec_counts:
        rec_rows.append(_kv_row("Tracked states", str(sum(rec_counts.values()))))
    rec_html = (
        "".join(rec_rows)
        if rec_rows
        else "<p class='muted'>No active recovery holds reported.</p>"
    )

    guide_items: list[str] = []
    for st in RECOVERY_STATES:
        cnt_badge = f"<span class='badge'>{rec_counts[st]}</span>" if st in rec_counts else ""
        g_txt = html.escape(format_error_guidance(st), quote=True)
        guide_items.append(
            "<li class='recovery-row'>"
            f"<div class='recovery-head'>{render_status_pill(st)}{cnt_badge}</div>"
            f"<span class='muted'>{g_txt}</span>"
            "</li>"
        )
    open_attr = " open" if disclosure_open else ""
    guidance_html = (
        f"<details class='diag'{open_attr}>"
        f"<summary id='crewstew-recovery-guide'>{html.escape(CREWSTEW_APP_NAME, quote=True)} Recovery State Guidance (7 states)</summary>"
        "<div class='diag-body'>"
        f"<ul class='recovery-list'>{''.join(guide_items)}</ul>"
        "</div></details>"
    )

    return (
        "<section aria-labelledby='crewstew-panel-heading'>"
        f"<h2 id='crewstew-panel-heading'>{html.escape(CREWSTEW_APP_NAME, quote=True)} Control Panel (Redacted)</h2>"
        "<div class='crewstew-card-grid' role='region' aria-label='CrewStew redacted subsystem status'>"
        f"<div class='card'><h3>Receiver</h3>{recv_html}</div>"
        f"<div class='card'><h3>OAuth 2.1 / PKCE</h3>{oauth_html}</div>"
        f"<div class='card'><h3>Recovery</h3>{rec_html}</div>"
        "</div>"
        f"{guidance_html}"
        "</section>"
    )


def render_control_panel_page(
    *,
    receiver: dict[str, Any] | None = None,
    oauth: dict[str, Any] | None = None,
    recovery: dict[str, Any] | None = None,
    title: str = CREWSTEW_STATUS_TITLE,
    heading: str = CREWSTEW_STATUS_HEADING,
    disclosure_open: bool = False,
) -> str:
    """Render a standalone zero-JS, strict-CSP CrewStew operator control panel HTML page."""
    esc_title = html.escape(str(title), quote=True)
    esc_heading = html.escape(str(heading), quote=True)
    section_html = render_control_panel_section(
        receiver=receiver,
        oauth=oauth,
        recovery=recovery,
        disclosure_open=disclosure_open,
    )
    return (
        "<!doctype html><html lang='en'><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{esc_title}</title>"
        f"<style>{CONTROL_PANEL_PAGE_CSS}</style>"
        "</head><body>"
        "<a class='skip-link' href='#main'>Skip to main content</a>"
        f"<header><h1>{esc_heading}</h1>"
        "<div class='pill-row' role='status'>"
        "<span class='badge'>Read-only snapshot</span>"
        "<span class='badge'>Zero JS</span>"
        "<span class='badge'>wake_authority: NONE</span>"
        "</div></header>"
        f"<main id='main' tabindex='-1'>{section_html}</main>"
        "<footer><p class='muted'>"
        f"{html.escape(CREWSTEW_APP_NAME, quote=True)} read-only operator view. "
        "No tokens, secrets, or hashes are rendered."
        "</p></footer></body></html>"
    )
