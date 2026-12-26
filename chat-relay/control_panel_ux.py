"""Accessible, zero-JS CrewStew Control Panel UX helpers (Python 3.11+ stdlib only).

Provides additive UI primitives matching the Design & UX Steward guidelines
(neutral zinc/slate surfaces, single indigo accent, text labels paired with
semantic status dots, strict CSP, zero JavaScript, zero external assets):
- Accessible CrewStew naming constants.
- Correlation stage status pills (``RECEIVED``, ``ACK``, ``START``,
  ``TERMINAL``, ``REPLY``, ``PRE_DISPATCH_ROLLBACK``, ``POST_DISPATCH_RECOVERY``).
- Plain-language error and rollback state guidance.
- Keyboard/focus CSS rules for scrollable regions and native disclosures.
"""
from __future__ import annotations

import html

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
    "POST_DISPATCH_RECOVERY": (
        "badge badge-stage-rollback",
        "status-dot status-dot-warn",
        "Post-dispatch recovery required",
    ),
}

ERROR_GUIDANCE: dict[str, str] = {
    "NOT_FOUND": "Check the room ID or URL and try again. No messages were changed.",
    "UNAUTHORIZED": "Provide a valid Authorization: Bearer token for this role to view or send messages.",
    "FORBIDDEN": "This role does not have permission for the requested room or action.",
    "RATE_LIMITED": "Too many requests in a short window. Wait briefly before retrying.",
    "REDIRECT_REFUSED": "Outbound redirects are blocked to protect tokens. Verify the configured endpoint URL.",
    "PRE_DISPATCH_ROLLBACK": "Action stopped safely before dispatch. No duplicate wake or message was sent.",
    "POST_DISPATCH_RECOVERY": "Dispatch may have started before the error. Reconcile the exact message ID before retrying.",
}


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
    esc_href = html.escape(str(back_href), quote=True)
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
