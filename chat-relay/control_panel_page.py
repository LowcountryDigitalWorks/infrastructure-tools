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
import math
import re
from typing import Any

from control_panel_ux import (
    CONTROL_PANEL_UX_CSS,
    CREWSTEW_APP_NAME,
    CREWSTEW_STATUS_HEADING,
    CREWSTEW_STATUS_TITLE,
    format_error_guidance,
    render_provenance_badge,
    render_status_pill,
    resolve_provenance_fields,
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
    "POST_DISPATCH_UNCERTAIN",
    "TOMBSTONED_HOLD",
    "HORIZON_EXPIRED_HOLD",
    "HISTORY_EXHAUSTED_HOLD",
)

_ALLOWED_STATUS_VALUES = frozenset({"OK", "DEGRADED", "NOT_READY", "UNKNOWN", "READY_READ_ONLY"})
_ALLOWED_MODES = frozenset({"loopback_only", "poll_only", "disabled"})
_ALLOWED_READINESS_MODES = frozenset({"executable", "receipt_only"})
_ALLOWED_WAKE_AUTHORITIES = frozenset({"NONE", "MANUAL", "WEBHOOK"})
_ALLOWED_STORAGE_MODES = frozenset({"hash_only", "sqlite_durable", "json_atomic", "memory_only"})
_ALLOWED_STAGES = frozenset({"RECEIVED", "ACK", "START", "TERMINAL", "REPLY"})
_ALLOWED_ORIGIN_LABELS = frozenset(
    {
        "gm-dot",
        "muse",
        "vesper",
        "grokbot",
        "codex",
        "gemini",
        "officepc",
        "raft-cindy",
        "operator",
        "webhook",
        "loopback",
        "unknown",
    }
)
_CANONICAL_ORIGIN_RE = re.compile(r"^(?:role:[a-z0-9-]{1,24}|key:[a-f0-9]{8,16})$")
_SAFE_EVENT_REF_RE = re.compile(r"^(?:[a-f0-9]{8,16}|evt_[A-Za-z0-9_-]{4,20})$")
_SAFE_ORIGIN_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,64}$")
_SAFE_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]{1,24}$")


def control_panel_headers() -> dict[str, str]:
    """Return strict HTTP response headers for any authenticated route mount."""
    return {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": CONTROL_PANEL_CSP,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }


def _safe_strict_bool(raw: Any) -> bool | None:
    return raw if type(raw) is bool else None


def _safe_enum(raw: Any, allowed: frozenset[str]) -> str | None:
    if isinstance(raw, str):
        val = raw.strip()
        if val in allowed:
            return val
    return None


def _safe_pattern(raw: Any, pattern: re.Pattern[str]) -> str | None:
    if isinstance(raw, str):
        val = raw.strip()
        if pattern.fullmatch(val):
            return val
    return None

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
    ".table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius-sm)}"
    ".replay-table{border-collapse:collapse;width:100%;font-size:12px}"
    ".replay-table th,.replay-table td{padding:6px 8px;text-align:left;"
    "border-bottom:1px solid var(--line);overflow-wrap:anywhere;font-variant-numeric:tabular-nums}"
    ".replay-table th{background:var(--badge);color:var(--muted);font-weight:600}"
    ".replay-table tr:last-child td{border-bottom:none}"
    ".sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}"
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


def _format_freshness_label(
    last_accepted_at: float,
    *,
    observed_at: float | None = None,
    stale_after_s: float = 3600.0,
) -> str:
    if not math.isfinite(last_accepted_at) or last_accepted_at < 0:
        return "UNKNOWN (invalid timestamp)"
    ts_str = f"{last_accepted_at:.0f}"
    if observed_at is None or not math.isfinite(observed_at):
        return f"{ts_str} (age unknown)"
    delta_s = observed_at - last_accepted_at
    if delta_s < 0:
        return f"{ts_str} (future timestamp, clock skew +{int(-delta_s)}s)"
    if delta_s <= stale_after_s:
        return f"{ts_str} (fresh, {int(delta_s)}s ago)"
    return f"{ts_str} (stale, {int(delta_s)}s ago)"


def render_control_panel_section(
    *,
    receiver: dict[str, Any] | None = None,
    oauth: dict[str, Any] | None = None,
    recovery: dict[str, Any] | None = None,
    disclosure_open: bool = False,
    observed_at: float | None = None,
    stale_after_s: float = 3600.0,
    recent_events: list[dict[str, Any]] | None = None,
) -> str:
    """Render redacted CrewStew receiver/OAuth/recovery HTML section (zero JS)."""
    recv_rows: list[str] = []
    if isinstance(receiver, dict):
        status_val = _safe_enum(receiver.get("status"), _ALLOWED_STATUS_VALUES)
        ready_val = _safe_strict_bool(receiver.get("ready"))
        enabled_val = _safe_strict_bool(receiver.get("enabled"))
        persisted_val = _safe_strict_bool(receiver.get("persisted"))
        lineage_bound_val = _safe_strict_bool(receiver.get("lineageBound"))
        contradiction = ready_val is True and (
            enabled_val is False
            or persisted_val is False
            or lineage_bound_val is False
            or status_val == "DEGRADED"
        )
        if status_val is not None and not contradiction:
            recv_rows.append(_kv_row("Status", render_status_pill(status_val)))
        else:
            recv_rows.append(_kv_row("Status", render_status_pill("UNKNOWN")))
        if contradiction:
            recv_rows.append(_kv_row("Ready", "UNKNOWN (contradiction)"))
        elif ready_val is not None:
            recv_rows.append(_kv_row("Ready", str(ready_val)))
        if enabled_val is not None:
            recv_rows.append(_kv_row("Enabled", str(enabled_val)))
        readiness_mode = _safe_enum(receiver.get("readinessMode"), _ALLOWED_READINESS_MODES)
        if readiness_mode is not None:
            recv_rows.append(_kv_row("Readiness mode", html.escape(readiness_mode, quote=True)))
        mode_val = _safe_enum(receiver.get("mode"), _ALLOWED_MODES)
        if mode_val is not None:
            recv_rows.append(_kv_row("Mode", html.escape(mode_val, quote=True)))
        wake_val = _safe_enum(receiver.get("wake_authority"), _ALLOWED_WAKE_AUTHORITIES)
        if wake_val is not None:
            recv_rows.append(_kv_row("wake_authority", html.escape(wake_val, quote=True)))
        cfg_scope_raw = receiver.get("configuredReconciliationKeyScope")
        if cfg_scope_raw is not None:
            cfg_scope, _, _, _ = resolve_provenance_fields({"reconciliationKeyScope": cfg_scope_raw})
            if cfg_scope is not None:
                recv_rows.append(
                    _kv_row(
                        "Configured key scope",
                        render_provenance_badge(cfg_scope, configured_only=True),
                    )
                )
        else:
            rec_scope, rec_ver, rec_leg, _ = resolve_provenance_fields(receiver)
            if rec_scope is not None:
                if rec_ver is None and not rec_leg:
                    # Scope alone without explicit verification boolean is treated as configured-only.
                    recv_rows.append(
                        _kv_row(
                            "Configured key scope",
                            render_provenance_badge(rec_scope, configured_only=True),
                        )
                    )
                else:
                    recv_rows.append(
                        _kv_row(
                            "Reconciliation key scope",
                            render_provenance_badge(
                                rec_scope,
                                verified=rec_ver,
                                unverified_legacy=rec_leg,
                            ),
                        )
                    )
        room_id_val = _safe_pattern(receiver.get("roomId"), _SAFE_ORIGIN_RE)
        if room_id_val is not None:
            recv_rows.append(_kv_row("Room", html.escape(room_id_val, quote=True)))
        lineage_epoch_val = _safe_pattern(receiver.get("lineageEpoch"), _SAFE_ORIGIN_RE)
        if lineage_epoch_val is not None:
            recv_rows.append(_kv_row("Lineage epoch", html.escape(lineage_epoch_val, quote=True)))
        ledger_prefix_val = _safe_pattern(receiver.get("ledgerIdPrefix"), _SAFE_PREFIX_RE)
        if ledger_prefix_val is not None:
            recv_rows.append(_kv_row("Ledger ID prefix", html.escape(ledger_prefix_val, quote=True)))

        # Read actual nested /status dicts emitted by receiver_endpoint.py
        counters = receiver.get("counters") if isinstance(receiver.get("counters"), dict) else {}
        correlation = receiver.get("correlation") if isinstance(receiver.get("correlation"), dict) else {}
        admission = receiver.get("admission") if isinstance(receiver.get("admission"), dict) else {}

        for label, source, keys in (
            ("Accepted", counters, ("acceptedTotal", "accepted_count")),
            ("Duplicates", counters, ("duplicatesTotal", "duplicate_count")),
            ("Rejected", counters, ("rejectedTotal", "rejected_count")),
            ("Errors", counters, ("errorsTotal", "errors_count")),
            ("Correlated", correlation, ("recordCount", "record_count")),
            ("Tombstoned", correlation, ("tombstoneCount", "tombstone_count", "tombstoned_count")),
            ("Total duplicates", correlation, ("totalDuplicates", "total_duplicates")),
            ("Admissions", admission, ("recordCount", "record_count")),
            ("Prepared", admission, ("preparedCount", "prepared_count")),
            ("Consumed", admission, ("consumedCount", "consumed_count")),
        ):
            val = _pick_nonneg_int(source, *keys)
            if val is not None:
                recv_rows.append(_kv_row(label, str(val)))

        history_exhausted = _safe_strict_bool(receiver.get("history_exhausted"))
        if history_exhausted is not None:
            recv_rows.append(_kv_row("History exhausted", str(history_exhausted)))
        last_stage = _safe_enum(receiver.get("last_stage"), _ALLOWED_STAGES)
        if last_stage is not None:
            recv_rows.append(_kv_row("Last stage", render_status_pill(last_stage)))
        snap_observed_raw = receiver.get("observedAt")
        snap_observed = (
            float(snap_observed_raw)
            if isinstance(snap_observed_raw, (int, float))
            and not isinstance(snap_observed_raw, bool)
            and math.isfinite(float(snap_observed_raw))
            else None
        )
        obs = observed_at if observed_at is not None else snap_observed
        if snap_observed is not None and observed_at is not None and math.isfinite(observed_at):
            snap_label = _format_freshness_label(
                snap_observed,
                observed_at=observed_at,
                stale_after_s=stale_after_s,
            )
            recv_rows.append(_kv_row("Snapshot age", html.escape(snap_label, quote=True)))
        last_accepted_at = receiver.get("lastAcceptedAt")
        if isinstance(last_accepted_at, (int, float)) and not isinstance(last_accepted_at, bool):
            fresh_label = _format_freshness_label(
                float(last_accepted_at),
                observed_at=obs,
                stale_after_s=stale_after_s,
            )
            recv_rows.append(_kv_row("Last accepted", html.escape(fresh_label, quote=True)))
    recv_html = (
        "".join(recv_rows)
        if recv_rows
        else "<p class='muted'>UNKNOWN (no receiver snapshot reported).</p>"
    )

    oauth_rows: list[str] = []
    if isinstance(oauth, dict):
        o_status = _safe_enum(oauth.get("status"), _ALLOWED_STATUS_VALUES)
        o_ready = _safe_strict_bool(oauth.get("ready"))
        o_enabled = _safe_strict_bool(oauth.get("enabled"))
        o_persisted = _safe_strict_bool(oauth.get("persisted"))
        o_lineage_bound = _safe_strict_bool(oauth.get("lineageBound"))
        o_contradiction = o_ready is True and (
            o_enabled is False
            or o_persisted is False
            or o_lineage_bound is False
            or o_status == "DEGRADED"
        )
        if o_status is not None and not o_contradiction:
            oauth_rows.append(_kv_row("Status", render_status_pill(o_status)))
        elif o_contradiction:
            oauth_rows.append(_kv_row("Status", render_status_pill("UNKNOWN")))
        if o_contradiction:
            oauth_rows.append(_kv_row("Ready", "UNKNOWN (contradiction)"))
        elif o_ready is not None:
            oauth_rows.append(_kv_row("Ready", str(o_ready)))
        if o_enabled is not None:
            oauth_rows.append(_kv_row("Enabled", str(o_enabled)))
        o_mode = _safe_enum(oauth.get("mode"), _ALLOWED_MODES)
        if o_mode is not None:
            oauth_rows.append(_kv_row("Mode", html.escape(o_mode, quote=True)))
        if o_persisted is not None:
            oauth_rows.append(_kv_row("Persisted", str(o_persisted)))
        o_pkce = _safe_strict_bool(oauth.get("pkce_s256_required"))
        if o_pkce is None and isinstance(oauth.get("pkceMethodRequired"), str):
            o_pkce = oauth.get("pkceMethodRequired").strip() == "S256"
        if o_pkce is not None:
            oauth_rows.append(_kv_row("PKCE S256 required", str(o_pkce)))
        storage_mode = _safe_enum(oauth.get("storage_mode"), _ALLOWED_STORAGE_MODES)
        if storage_mode is not None:
            oauth_rows.append(_kv_row("Storage mode", html.escape(storage_mode, quote=True)))
        o_index = oauth.get("indexStats") if isinstance(oauth.get("indexStats"), dict) else {}
        o_counters = oauth.get("counters") if isinstance(oauth.get("counters"), dict) else {}
        for label, primary, primary_keys, fallback, fallback_keys in (
            ("Registered clients", oauth, ("active_client_count", "activeClients"), o_index, ("registered_clients",)),
            ("Live sessions", oauth, ("active_session_count", "activeSessions"), o_index, ("live_sessions",)),
            ("Retained unrevoked families", o_index, ("retained_unrevoked_families",), o_index, ()),
            ("Revoked families", o_index, ("revoked_families",), o_index, ()),
            ("Retained families", o_index, ("total_families", "active_families"), o_index, ()),
            ("Active codes", o_index, ("active_codes",), o_index, ()),
            ("Tokens issued", o_counters, ("tokensIssuedTotal",), o_counters, ()),
            ("Tokens rotated", o_counters, ("tokensRotatedTotal",), o_counters, ()),
            ("Reuse alerts", oauth, ("refresh_reuse_alerts", "refreshReuseAlerts"), o_index, ("reuse_revoked_families",)),
            ("Revocations (process)", oauth, ("revoked_count", "revokedCount"), o_counters, ("revocationsTotal",)),
            ("Rejected", o_counters, ("rejectedTotal",), o_counters, ()),
        ):
            val = _pick_nonneg_int(primary, *primary_keys)
            if val is None and fallback_keys:
                val = _pick_nonneg_int(fallback, *fallback_keys)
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
        active_state = _safe_enum(
            recovery.get("active_state") if "active_state" in recovery else recovery.get("state"),
            frozenset(RECOVERY_STATES),
        )
        if active_state is not None:
            rec_rows.append(_kv_row("Active state", render_status_pill(active_state)))
            g_txt = format_error_guidance(active_state)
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
        else "<p class='muted'>UNKNOWN (no recovery snapshot reported).</p>"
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
        f"<summary id='crewstew-recovery-guide'>{html.escape(CREWSTEW_APP_NAME, quote=True)} Recovery State Guidance ({len(RECOVERY_STATES)} states)</summary>"
        "<div class='diag-body'>"
        f"<ul class='recovery-list'>{''.join(guide_items)}</ul>"
        "</div></details>"
    )

    replay_html = ""
    if isinstance(recent_events, list) and recent_events:
        ev_rows: list[str] = []
        for item in recent_events[:25]:
            if not isinstance(item, dict):
                continue
            raw_ref = item.get("eventRef") if "eventRef" in item else item.get("event_ref")
            ref_val = _safe_pattern(raw_ref, _SAFE_EVENT_REF_RE)
            ref_cell = html.escape(ref_val, quote=True) if ref_val is not None else "—"
            stage_val = _safe_enum(item.get("stage"), _ALLOWED_STAGES)
            stage_cell = (
                render_status_pill(stage_val)
                if stage_val is not None
                else render_status_pill("UNKNOWN")
            )
            ev_scope, ev_verified, ev_legacy, _ = resolve_provenance_fields(item)
            prov_cell = (
                render_provenance_badge(
                    ev_scope,
                    verified=ev_verified,
                    unverified_legacy=ev_legacy,
                )
                if ev_scope is not None
                else "<span class='muted'>—</span>"
            )
            dup_val = _pick_nonneg_int(item, "duplicateCount", "duplicate_count")
            dup_str = str(dup_val) if dup_val is not None else "—"
            replay_flag = _safe_strict_bool(
                item.get("idempotentReplay")
                if "idempotentReplay" in item
                else item.get("idempotent_replay")
            )
            if replay_flag is True:
                dup_str = f"{dup_str} (replay)"
            ts_raw = item.get("eventAt")
            if ts_raw is None:
                ts_raw = item.get("updatedAt", item.get("created_at"))
            if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool):
                ts_cell = html.escape(
                    _format_freshness_label(
                        float(ts_raw),
                        observed_at=observed_at,
                        stale_after_s=stale_after_s,
                    ),
                    quote=True,
                )
            else:
                ts_cell = "—"
            origin_raw = item.get("origin")
            if origin_raw is None:
                origin_raw = item.get("reconciledBy", item.get("reconciled_by"))
            origin_cell = "unverified"
            if isinstance(origin_raw, str):
                o_norm = origin_raw.strip().lower()
                if o_norm in _ALLOWED_ORIGIN_LABELS or _CANONICAL_ORIGIN_RE.fullmatch(o_norm):
                    origin_cell = html.escape(o_norm, quote=True)
            ev_rows.append(
                f"<tr><td>{ref_cell}</td>"
                f"<td>{stage_cell}</td>"
                f"<td>{prov_cell}</td>"
                f"<td>{html.escape(dup_str, quote=True)}</td>"
                f"<td>{ts_cell}</td>"
                f"<td>{origin_cell}</td></tr>"
            )
        if ev_rows:
            replay_html = (
                f"<details class='diag'{open_attr}>"
                f"<summary id='crewstew-replay-panel'>"
                f"Replay &amp; Provenance Preview — caller-supplied ({len(ev_rows)} events)"
                f"</summary>"
                "<div class='diag-body'>"
                "<p class='muted'>Preview only: rendered from caller-supplied snapshots, "
                "not a live authenticated server event projection.</p>"
                "<div class='table-wrap' role='region' aria-label='Preview of correlation and replay provenance' tabindex='0'>"
                "<table class='replay-table'>"
                "<caption class='sr-only'>Caller-supplied preview of correlation lifecycle and reconciliation provenance</caption>"
                "<thead><tr><th scope='col'>Event Ref</th><th scope='col'>Stage</th>"
                "<th scope='col'>Provenance</th><th scope='col'>Duplicates</th>"
                "<th scope='col'>Event Time</th><th scope='col'>Origin Label</th></tr></thead>"
                f"<tbody>{''.join(ev_rows)}</tbody>"
                "</table></div></div></details>"
            )
    else:
        replay_html = (
            f"<details class='diag'{open_attr}>"
            "<summary id='crewstew-replay-panel'>Replay &amp; Provenance Preview (no live projection)</summary>"
            "<div class='diag-body'>"
            "<p class='muted'>UNKNOWN — no authenticated server event projection is wired to this standalone view.</p>"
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
        f"{replay_html}"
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
    recent_events: list[dict[str, Any]] | None = None,
) -> str:
    """Render a standalone zero-JS, strict-CSP CrewStew operator control panel HTML page."""
    esc_title = html.escape(str(title), quote=True)
    esc_heading = html.escape(str(heading), quote=True)
    section_html = render_control_panel_section(
        receiver=receiver,
        oauth=oauth,
        recovery=recovery,
        disclosure_open=disclosure_open,
        recent_events=recent_events,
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
        "<span class='badge'>Scope: operator view</span>"
        "</div></header>"
        f"<main id='main' tabindex='-1'>{section_html}</main>"
        "<footer><p class='muted'>"
        f"{html.escape(CREWSTEW_APP_NAME, quote=True)} read-only operator view. "
        "No tokens, secrets, or hashes are rendered."
        "</p></footer></body></html>"
    )
