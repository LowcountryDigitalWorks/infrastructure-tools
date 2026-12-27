"""Accessible, zero-JS CrewStew Control Panel UX helpers (Python 3.11+ stdlib only).

Provides additive UI primitives matching the Design & UX Steward guidelines
(neutral zinc/slate surfaces, single indigo accent, text labels paired with
semantic status dots, strict CSP, zero JavaScript, zero external assets):
- Accessible CrewStew naming constants.
- Correlation stage and exact ``receiver_correlation.py`` recovery status pills
  (``RECEIVED``, ``ACK``, ``START``, ``TERMINAL``, ``REPLY``,
  ``PRE_DISPATCH_ROLLBACK``, ``POST_DISPATCH_PENDING``, ``POST_DISPATCH_IN_FLIGHT``,
  ``POST_DISPATCH_TERMINAL``, ``POST_DISPATCH_UNCERTAIN``, ``TOMBSTONED_HOLD``, ``HORIZON_EXPIRED_HOLD``,
  ``HISTORY_EXHAUSTED_HOLD``, plus ``POST_DISPATCH_RECOVERY`` alias).
- Plain-language error and rollback state guidance (never implying terminal success
  from stage alone).
- Strict local-path back-link sanitization in alert cards.
- Keyboard/focus CSS rules for scrollable regions and native disclosures.

Note: Standalone helper module; not yet wired into ``web_inbox_v0.py``. Browser,
keyboard, and contrast verification on live rendered HTML remains separate.
"""
from __future__ import annotations

import html
from urllib.parse import urlsplit

CREWSTEW_APP_NAME = "CrewStew"
CREWSTEW_INBOX_TITLE = "CrewStew Local Inbox"
CREWSTEW_INBOX_HEADING = "CrewStew Local Inbox (Poll-Only)"
CREWSTEW_STATUS_TITLE = "CrewStew Operator Status"
CREWSTEW_STATUS_HEADING = "CrewStew Operator Status (Read-Only)"
CREWSTEW_HEALTH_CAPTION = "CrewStew operator health checks"

CONTROL_PANEL_UX_CSS = (
    ".table-wrap:focus-visible,.diag summary:focus-visible{"
    "outline:2px solid var(--focus);outline-offset:2px}"
    ".badge-stage-received{background:var(--badge);color:var(--fg);"
    "border-color:var(--muted);font-weight:600}"
    ".badge-stage-ack,.badge-stage-start{background:var(--accent);"
    "color:var(--accent-fg);border-color:var(--focus);font-weight:600}"
    ".badge-stage-terminal,.badge-stage-reply{background:var(--ok);"
    "color:var(--ok-fg);border-color:var(--ok-fg);font-weight:600}"
    ".badge-stage-rollback{background:var(--warn);color:var(--warn-fg);"
    "border-color:var(--warn-fg);font-weight:600}"
)

_STAGE_PILL_STYLES: dict[str, tuple[str, str, str]] = {
    "RECEIVED": ("badge badge-stage-received", "status-dot", "Received"),
    "ACK": ("badge badge-stage-ack", "status-dot status-dot-accent", "Acknowledged"),
    "START": ("badge badge-stage-start", "status-dot status-dot-accent", "Started"),
    "TERMINAL": ("badge badge-stage-terminal", "status-dot status-dot-ok", "Terminal"),
    "REPLY": ("badge badge-stage-reply", "status-dot status-dot-ok", "Replied"),
    "PRE_DISPATCH_ROLLBACK": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Rolled back before dispatch",
    ),
    "POST_DISPATCH_PENDING": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Post-dispatch pending receipt reconciliation",
    ),
    "POST_DISPATCH_IN_FLIGHT": (
        "badge badge-stage-ack",
        "status-dot status-dot-accent",
        "Post-dispatch execution in flight",
    ),
    "POST_DISPATCH_TERMINAL": (
        "badge badge-stage-received",
        "status-dot",
        "Post-dispatch terminal recorded — verify outcome",
    ),
    "POST_DISPATCH_UNCERTAIN": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Post-dispatch outcome uncertain — authenticated reconciliation required",
    ),
    "POST_DISPATCH_RECOVERY": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Post-dispatch recovery required",
    ),
    "TOMBSTONED_HOLD": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Held: completed record tombstoned within replay window",
    ),
    "HORIZON_EXPIRED_HOLD": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Held: replay horizon expired",
    ),
    "HISTORY_EXHAUSTED_HOLD": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Held: history pruned; authoritative admission required",
    ),
}

ERROR_GUIDANCE: dict[str, str] = {
    "NOT_FOUND": "Check the room ID or URL and try again. No messages were changed.",
    "UNAUTHORIZED": "Provide a valid Authorization: Bearer token for this role to view or send messages.",
    "FORBIDDEN": "This role does not have permission for the requested room or action.",
    "RATE_LIMITED": "Too many requests in a short window. Wait briefly before retrying.",
    "REDIRECT_REFUSED": "Outbound redirects are blocked to protect tokens. Verify the configured endpoint URL.",
    "PRE_DISPATCH_ROLLBACK": "Action stopped safely before dispatch. No duplicate wake or message was sent.",
    "POST_DISPATCH_PENDING": (
        "Dispatch may have occurred, but receiver ACK/START has not been recorded yet. "
        "Reconcile the exact message ID before retrying or rolling back."
    ),
    "POST_DISPATCH_IN_FLIGHT": (
        "Receiver recorded ACK or START for this message ID. Wait for TERMINAL/REPLY; "
        "do not blind-retry or assume safe rollback."
    ),
    "POST_DISPATCH_TERMINAL": (
        "A terminal stage is recorded (outcome not implied as success). "
        "Verify the recorded status and REPLY before taking further action."
    ),
    "POST_DISPATCH_UNCERTAIN": (
        "Dispatch outcome is durably UNCERTAIN. Do not blind-retry or fabricate REPLY; "
        "reconcile via authenticated monotonic evidence bound to the ledger."
    ),
    "POST_DISPATCH_RECOVERY": "Dispatch may have started before the error. Reconcile the exact message ID before retrying.",
    "TOMBSTONED_HOLD": (
        "This event completed and moved to a tombstone within the replay window. "
        "Do not blind-retry or roll back."
    ),
    "HORIZON_EXPIRED_HOLD": (
        "The replay horizon for this tombstoned event has expired. "
        "Treat as held; do not assume it is safe to re-admit or roll back."
    ),
    "HISTORY_EXHAUSTED_HOLD": (
        "Earlier expired tombstones were pruned, so absence does not prove newness. "
        "Hold until authenticated durable admission authority confirms disposition."
    ),
}


def _sanitize_local_href(href: str) -> str:
    """Allow only same-origin relative paths starting with a single ``/``."""
    raw = str(href).strip()
    if not raw or not raw.startswith("/") or raw.startswith("//"):
        return "/"
    if "\\" in raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return "/"
    parsed = urlsplit(raw)
    if parsed.scheme or parsed.netloc:
        return "/"
    return raw


def render_status_pill(raw_status: str) -> str:
    """Render an accessible status pill with semantic dot and explicit text label."""
    norm = str(raw_status).strip().upper()
    esc_label = html.escape(str(raw_status), quote=True)
    style = _STAGE_PILL_STYLES.get(norm)
    if style is None:
        return f"<span class='badge'>{esc_label}</span>"
    badge_cls, dot_cls, title_text = style
    esc_title = html.escape(title_text, quote=True)
    return (
        f"<span class='{badge_cls}' title='{esc_title}'>"
        f"<span class='{dot_cls}' aria-hidden='true'></span>{esc_label}</span>"
    )


def format_error_guidance(code: str) -> str:
    """Return plain-language operator guidance for a known error or rollback code."""
    return ERROR_GUIDANCE.get(str(code).strip().upper(), "")


def render_error_alert_card(
    *,
    code: str,
    message: str,
    back_href: str = "/",
) -> str:
    """Render an XSS-escaped, accessible error/rollback alert card (zero JS)."""
    esc_code = html.escape(str(code), quote=True)
    esc_msg = html.escape(str(message), quote=True)
    safe_href = _sanitize_local_href(back_href)
    esc_href = html.escape(safe_href, quote=True)
    guidance = format_error_guidance(code)
    guidance_html = (
        f"<p class='muted'>{html.escape(guidance, quote=True)}</p>"
        if guidance
        else ""
    )
    return (
        "<div class='card' role='alert'>"
        f"<p><span class='badge badge-warn'>"
        f"<span class='status-dot status-dot-warn' aria-hidden='true'></span>"
        f"{esc_code}</span> {esc_msg}</p>"
        f"{guidance_html}"
        f"<p class='muted'><a class='action-link' href='{esc_href}'>Return to Inbox</a></p>"
        "</div>"
    )
