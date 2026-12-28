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
    ".badge-prov-verified{background:var(--ok);color:var(--ok-fg);"
    "border-color:var(--ok-fg);font-weight:600}"
    ".badge-prov-fallback{background:var(--accent);color:var(--accent-fg);"
    "border-color:var(--focus);font-weight:600}"
    ".badge-prov-configured{background:var(--badge);color:var(--fg);"
    "border-color:var(--muted);font-weight:600}"
    ".badge-prov-legacy,.badge-prov-unknown{background:var(--warn);color:var(--warn-fg);"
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

PROVENANCE_GUIDANCE: dict[str, str] = {
    "SEPARATE_SECRET": (
        "MAC verified with a dedicated reconciliation secret separate from the "
        "webhook delivery secret. Proves key scope only, not authenticated real "
        "operator or receiver execution."
    ),
    "DELIVERY_SECRET_FALLBACK": (
        "Reconciled using the internal delivery-secret fallback seam; "
        "not marked verified for independent operator provenance."
    ),
    "LEGACY_UNKNOWN": (
        "Legacy or ambiguous record lacking verified reconciliation_key_scope provenance. "
        "Original evidence is retained, but verification is downgraded to unverified."
    ),
    "UNCONFIGURED": (
        "No separate reconciliation secret configured; reconciliation fails closed "
        "with 403 RECONCILIATION_SECRET_REQUIRED unless internal fallback is enabled."
    ),
}

_PROVENANCE_PILL_STYLES: dict[str, tuple[str, str, str]] = {
    "SEPARATE_SECRET": (
        "badge badge-prov-verified",
        "status-dot status-dot-ok",
        PROVENANCE_GUIDANCE["SEPARATE_SECRET"],
    ),
    "DELIVERY_SECRET_FALLBACK": (
        "badge badge-prov-fallback",
        "status-dot status-dot-accent",
        PROVENANCE_GUIDANCE["DELIVERY_SECRET_FALLBACK"],
    ),
    "LEGACY_UNKNOWN": (
        "badge badge-prov-legacy",
        "status-dot status-dot-warn",
        PROVENANCE_GUIDANCE["LEGACY_UNKNOWN"],
    ),
    "UNCONFIGURED": (
        "badge badge-prov-unknown",
        "status-dot status-dot-warn",
        PROVENANCE_GUIDANCE["UNCONFIGURED"],
    ),
}

ALLOWED_PROVENANCE_SCOPES: frozenset[str] = frozenset(_PROVENANCE_PILL_STYLES.keys())


def resolve_provenance_fields(
    record: dict[str, object],
) -> tuple[str | None, bool | None, bool, bool]:
    """Resolve camelCase/snake_case provenance aliases fail-closed.

    Returns ``(scope, verified, unverified_legacy, conflict)``.
    If both camelCase and snake_case aliases are present with disagreeing values,
    ``conflict=True`` and verification is forced to ``False`` / ``LEGACY_UNKNOWN``.
    """
    conflict = False

    has_c_scope = "reconciliationKeyScope" in record and record.get("reconciliationKeyScope") is not None
    has_s_scope = "reconciliation_key_scope" in record and record.get("reconciliation_key_scope") is not None
    raw_scope: object = None
    if has_c_scope and has_s_scope:
        c_val = str(record.get("reconciliationKeyScope")).strip().upper()
        s_val = str(record.get("reconciliation_key_scope")).strip().upper()
        if c_val != s_val:
            conflict = True
            raw_scope = "LEGACY_UNKNOWN"
        else:
            raw_scope = c_val
    elif has_c_scope:
        raw_scope = record.get("reconciliationKeyScope")
    elif has_s_scope:
        raw_scope = record.get("reconciliation_key_scope")
    elif "provenance_scope" in record and record.get("provenance_scope") is not None:
        raw_scope = record.get("provenance_scope")

    scope: str | None = None
    if isinstance(raw_scope, str) and raw_scope.strip():
        norm = raw_scope.strip().upper()
        scope = norm if norm in ALLOWED_PROVENANCE_SCOPES else "UNKNOWN"

    has_c_ver = "reconciliationVerified" in record and record.get("reconciliationVerified") is not None
    has_s_ver = "reconciliation_verified" in record and record.get("reconciliation_verified") is not None
    verified: bool | None = None
    if has_c_ver and has_s_ver:
        cv = record.get("reconciliationVerified")
        sv = record.get("reconciliation_verified")
        if type(cv) is bool and type(sv) is bool and cv == sv:
            verified = cv
        else:
            conflict = True
            verified = False
    elif has_c_ver:
        cv = record.get("reconciliationVerified")
        verified = cv if type(cv) is bool else False
    elif has_s_ver:
        sv = record.get("reconciliation_verified")
        verified = sv if type(sv) is bool else False

    has_c_leg = (
        "reconciliationUnverifiedLegacy" in record
        and record.get("reconciliationUnverifiedLegacy") is not None
    )
    has_s_leg = (
        "reconciliation_unverified_legacy" in record
        and record.get("reconciliation_unverified_legacy") is not None
    )
    unverified_legacy = False
    if has_c_leg and has_s_leg:
        cl = record.get("reconciliationUnverifiedLegacy")
        sl = record.get("reconciliation_unverified_legacy")
        if type(cl) is bool and type(sl) is bool and cl == sl:
            unverified_legacy = cl
        else:
            conflict = True
            unverified_legacy = True
    elif has_c_leg:
        cl = record.get("reconciliationUnverifiedLegacy")
        unverified_legacy = cl if type(cl) is bool else True
    elif has_s_leg:
        sl = record.get("reconciliation_unverified_legacy")
        unverified_legacy = sl if type(sl) is bool else True

    if conflict:
        scope = "LEGACY_UNKNOWN"
        verified = False
        unverified_legacy = True

    return scope, verified, unverified_legacy, conflict


def render_provenance_badge(
    scope: str | None,
    *,
    verified: bool | None = None,
    unverified_legacy: bool = False,
    configured_only: bool = False,
) -> str:
    """Render a truthful, accessible provenance badge (zero JS).

    - When ``configured_only=True``, renders a neutral configuration label
      (never green verified).
    - For event evidence (``configured_only=False``), green verified is allowed
      ONLY when ``scope == 'SEPARATE_SECRET'`` AND ``verified is True`` AND
      ``not unverified_legacy``.
    """
    norm = str(scope).strip().upper() if isinstance(scope, str) and scope.strip() else "UNKNOWN"
    esc_norm = html.escape(norm, quote=True)

    if configured_only:
        cfg_title = (
            f"Configured reconciliation key scope: {norm}. "
            "Configuration only; does not prove any event was verified."
        )
        return (
            f"<span class='badge badge-prov-configured' title='{html.escape(cfg_title, quote=True)}'>"
            f"<span class='status-dot' aria-hidden='true'></span>{esc_norm} (configured)</span>"
        )

    effective_scope = norm
    if unverified_legacy and effective_scope == "SEPARATE_SECRET":
        effective_scope = "LEGACY_UNKNOWN"
    style = _PROVENANCE_PILL_STYLES.get(effective_scope)
    if style is None:
        return (
            f"<span class='badge badge-prov-unknown' title='Unknown provenance scope — unverified'>"
            f"<span class='status-dot status-dot-warn' aria-hidden='true'></span>"
            f"{html.escape(effective_scope, quote=True)}</span>"
        )
    badge_cls, dot_cls, title_text = style
    if effective_scope == "SEPARATE_SECRET" and verified is not True:
        badge_cls = "badge badge-prov-legacy"
        dot_cls = "status-dot status-dot-warn"
        if verified is False:
            title_text = "Dedicated key scope recorded, but reconciliation_verified is False."
        else:
            title_text = (
                "Dedicated key scope label present without explicit reconciliation_verified=True "
                "event evidence; treated as unverified."
            )
    esc_label = html.escape(effective_scope, quote=True)
    esc_title = html.escape(title_text, quote=True)
    return (
        f"<span class='{badge_cls}' title='{esc_title}'>"
        f"<span class='{dot_cls}' aria-hidden='true'></span>{esc_label}</span>"
    )
