"""Stage 3 v0 poll-only adapter harness (zero external dependencies).

Reuses Stage2Messenger and implements the invariants from
chat-relay/STAGE3_ADAPTER_CONTRACT.md:
- Distinct immutable principal IDs vs. display aliases.
- Explicit adapter_mode (poll_only vs. event_wake) and wake_authority.
- All current surfaces default to MANUAL_OR_TOOL_POLL_REQUIRED / wake_authority="NONE".
- Muse and Vesper #207 exclusion lifted by Eddie (2026-12-20); admitted strictly as poll-only / wake_authority="NONE".
- Deterministic envelope & wake-request validation: sender/target allowlists,
  idempotency/attempt ID ledger, duplicate suppression, conflict hold,
  recursive-wake suppression (self-echo, quoted/edited text, wake markers).
- Distinct lifecycle states from PERSISTED through STARTED (native_run_id) to
  TERMINAL_RESULT / NO_RESUME, CANCEL_REQUESTED vs. TERMINATED, and
  UNKNOWN_TIMEOUT (never blind retry).
- Optional keyed HMAC-SHA256 ledger snapshot seal (fail-closed DURABLE_TAMPER).

Synthetic/public data only. No standing listener. No secrets in chat bridges.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from threading import RLock

from durable_mailbox import STATUS_NOTICE, DurableRefused
from relay import RelayError, canonical_id, role_name
from stage2_messenger import Stage2Messenger

STAGE3_CONTRACT_VERSION = "v0"
_STAGE3_KEY_DOMAIN = b"LDW/chat-relay/stage3/v0/ledger-key"
_STAGE3_LEDGER_DOMAIN = "LDW/chat-relay/stage3/v0/ledger"

ADAPTER_MODES = frozenset({"poll_only", "event_wake"})
WAKE_AUTHORITIES = frozenset({"NONE", "ADMITTED"})
EXCLUDED_PRINCIPALS: frozenset[str] = frozenset()

WAKE_MARKERS = ("[wake]", "@wake", "/wake", "wake:")

# Explicit lifecycle states distinguishing transport persistence from execution.
STATE_PERSISTED = "PERSISTED"
STATE_DELIVERED = "DELIVERED"
STATE_RECIPIENT_ACK = "RECIPIENT_ACK"
STATE_ACCEPTED = "ACCEPTED"
STATE_QUEUED = "QUEUED"
STATE_STARTED = "STARTED"
STATE_TERMINAL_RESULT = "TERMINAL_RESULT"
STATE_CANCEL_REQUESTED = "CANCEL_REQUESTED"
STATE_TERMINATED = "TERMINATED"
STATE_NO_RESUME = "NO_RESUME"
STATE_UNKNOWN_TIMEOUT = "UNKNOWN_TIMEOUT"

LIFECYCLE_STATES = frozenset({
    STATE_PERSISTED,
    STATE_DELIVERED,
    STATE_RECIPIENT_ACK,
    STATE_ACCEPTED,
    STATE_QUEUED,
    STATE_STARTED,
    STATE_TERMINAL_RESULT,
    STATE_CANCEL_REQUESTED,
    STATE_TERMINATED,
    STATE_NO_RESUME,
    STATE_UNKNOWN_TIMEOUT,
})

_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    STATE_PERSISTED: frozenset({STATE_DELIVERED, STATE_UNKNOWN_TIMEOUT, STATE_CANCEL_REQUESTED}),
    STATE_DELIVERED: frozenset({STATE_RECIPIENT_ACK, STATE_UNKNOWN_TIMEOUT, STATE_CANCEL_REQUESTED}),
    STATE_RECIPIENT_ACK: frozenset({STATE_ACCEPTED, STATE_NO_RESUME, STATE_CANCEL_REQUESTED, STATE_UNKNOWN_TIMEOUT}),
    STATE_ACCEPTED: frozenset({STATE_QUEUED, STATE_NO_RESUME, STATE_CANCEL_REQUESTED, STATE_UNKNOWN_TIMEOUT}),
    STATE_QUEUED: frozenset({STATE_STARTED, STATE_NO_RESUME, STATE_CANCEL_REQUESTED, STATE_UNKNOWN_TIMEOUT}),
    STATE_STARTED: frozenset({STATE_TERMINAL_RESULT, STATE_NO_RESUME, STATE_CANCEL_REQUESTED, STATE_UNKNOWN_TIMEOUT}),
    STATE_CANCEL_REQUESTED: frozenset({STATE_TERMINATED, STATE_TERMINAL_RESULT, STATE_UNKNOWN_TIMEOUT}),
    STATE_TERMINAL_RESULT: frozenset(),
    STATE_TERMINATED: frozenset(),
    STATE_NO_RESUME: frozenset(),
    STATE_UNKNOWN_TIMEOUT: frozenset({STATE_CANCEL_REQUESTED, STATE_TERMINATED, STATE_NO_RESUME}),
}


@dataclass(frozen=True)
class PrincipalBinding:
    """Immutable identity binding separating principal_id from display alias."""

    principal_id: str
    display_alias: str
    adapter_mode: str = "poll_only"
    wake_authority: str = "NONE"
    delivery_status: str = STATUS_NOTICE
    excluded: bool = False
    surface_note: str = ""

    def __post_init__(self) -> None:
        pid = role_name(self.principal_id)
        if pid != self.principal_id:
            raise RelayError(400, "INVALID_PRINCIPAL_ID")
        if type(self.display_alias) is not str or not self.display_alias.strip():
            raise RelayError(400, "INVALID_DISPLAY_ALIAS")
        if self.adapter_mode not in ADAPTER_MODES:
            raise RelayError(400, "INVALID_ADAPTER_MODE")
        if self.wake_authority not in WAKE_AUTHORITIES:
            raise RelayError(400, "INVALID_WAKE_AUTHORITY")
        if self.excluded and self.wake_authority != "NONE":
            raise RelayError(403, "EXCLUDED_PRINCIPAL_CANNOT_WAKE")
        if self.adapter_mode == "poll_only" and self.wake_authority == "ADMITTED":
            raise RelayError(400, "POLL_ONLY_CANNOT_ADMIT_WAKE")


def default_participant_registry() -> dict[str, PrincipalBinding]:
    """Default #207 Stage 3 participant matrix (all poll-only / wake NONE)."""
    entries = (
        PrincipalBinding(
            principal_id="gm-dot",
            display_alias="GM Dot (Slack)",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Poll-only; Slack DM (D0CSVRFFMJ4), PR-only GH subs, hourly America/New_York cron; see SURFACE_SPECS.md.",
        ),
        PrincipalBinding(
            principal_id="grokbot",
            display_alias="GrokBot",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Poll-only; webhook wake (whsec_ HMAC vs Cursor Bearer) unconfirmed for live admission; see SURFACE_SPECS.md.",
        ),
        PrincipalBinding(
            principal_id="gemini",
            display_alias="Gemini",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Tool-invoked poll-only; no standing inbound relay wake.",
        ),
        PrincipalBinding(
            principal_id="officepc",
            display_alias="Codync / OfficePC",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Fallback Windows host only; no terminal injection from chat text.",
        ),
        PrincipalBinding(
            principal_id="raft-cindy",
            display_alias="Raft / Cindy",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Optional deferred bridge; not LDW canonical storage.",
        ),
        PrincipalBinding(
            principal_id="codex",
            display_alias="Codex",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="Poll-only; GH CI does not wake Codex; checkout not a queue; API/OIDC not $0-qualified; see SURFACE_SPECS.md.",
        ),
        PrincipalBinding(
            principal_id="muse",
            display_alias="Muse",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="#207 exclusion lifted (2026-12-20); poll-only under BO#458; 5m safe auth poll floor (1m cron / 5s unauth hook; free-plan quota caveat); needs front-door adapter for Gate A HMAC.",
        ),
        PrincipalBinding(
            principal_id="vesper",
            display_alias="Vesper",
            adapter_mode="poll_only",
            wake_authority="NONE",
            delivery_status=STATUS_NOTICE,
            excluded=False,
            surface_note="#207 exclusion lifted (2026-12-20); poll-only under BO#458; 5m safe auth poll floor (1m cron / 5s unauth hook; free-plan quota caveat); needs front-door adapter for Gate A HMAC.",
        ),
    )
    return {entry.principal_id: entry for entry in entries}


def _detect_recursive_wake_reason(
    *,
    sender: str,
    target: str,
    body: str,
    reply_to: str | None,
    is_edited: bool,
) -> str | None:
    """Return a deterministic suppression reason if auto-wake must be blocked."""
    if sender == target:
        return "SELF_ECHO"
    if is_edited:
        return "EDITED_MESSAGE"
    lines = body.splitlines()
    if any(line.lstrip().startswith(">") for line in lines):
        return "QUOTED_TEXT"
    folded = body.casefold()
    if reply_to is not None and any(marker in folded for marker in WAKE_MARKERS):
        return "WAKE_MARKER_IN_REPLY"
    if any(marker in folded for marker in WAKE_MARKERS):
        return "WAKE_MARKER_IN_BODY"
    return None


def _non_empty_id(value: object, error_code: str) -> str:
    if type(value) is not str:
        raise RelayError(400, error_code)
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 128 or not cleaned.isascii():
        raise RelayError(400, error_code)
    if any(ch.isspace() for ch in cleaned):
        raise RelayError(400, error_code)
    return cleaned


class Stage3AdapterHarness:
    """Poll-only Stage 3 adapter harness backed by Stage2Messenger."""

    def __init__(
        self,
        messenger: Stage2Messenger,
        *,
        registry: dict[str, PrincipalBinding] | None = None,
        sender_allowlist: frozenset[str] | set[str] | None = None,
        target_allowlist: frozenset[str] | set[str] | None = None,
        master_secret: bytes | None = None,
        clock=None,
    ):
        self._messenger = messenger
        self._registry = dict(registry if registry is not None else default_participant_registry())
        self._sender_allowlist = (
            frozenset(sender_allowlist)
            if sender_allowlist is not None
            else frozenset(pid for pid, b in self._registry.items() if not b.excluded)
        )
        self._target_allowlist = (
            frozenset(target_allowlist)
            if target_allowlist is not None
            else frozenset(pid for pid, b in self._registry.items() if not b.excluded)
        )
        secret = master_secret if master_secret is not None else b"stage3-v0-default-seal-key"
        self._mac_key = hmac.new(secret, _STAGE3_KEY_DOMAIN, hashlib.sha256).digest()
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._entries: dict[str, dict] = {}
        self._attempts: dict[str, str] = {}

    def get_binding(self, principal_id: str) -> PrincipalBinding:
        pid = role_name(principal_id)
        binding = self._registry.get(pid)
        if binding is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        return binding

    def list_bindings(self) -> list[dict]:
        return [
            {
                "principal_id": b.principal_id,
                "display_alias": b.display_alias,
                "adapter_mode": b.adapter_mode,
                "wake_authority": b.wake_authority,
                "delivery_status": b.delivery_status,
                "excluded": b.excluded,
                "surface_note": b.surface_note,
            }
            for _, b in sorted(self._registry.items())
        ]

    def submit_envelope(self, auth_token: str, envelope: dict) -> dict:
        """Validate an envelope/wake request, persist in Stage2Messenger, and track lifecycle."""
        if not isinstance(envelope, dict):
            raise RelayError(400, "INVALID_ENVELOPE")
        allowed_keys = {
            "message_id",
            "attempt_id",
            "room_id",
            "sender",
            "target",
            "body",
            "reply_to",
            "is_edited",
            "requested_wake",
        }
        required_keys = {"message_id", "attempt_id", "room_id", "sender", "target", "body"}
        if set(envelope) - allowed_keys or not (required_keys <= set(envelope)):
            raise RelayError(400, "INVALID_ENVELOPE")

        mid = canonical_id(envelope["message_id"])
        attempt_id = _non_empty_id(envelope["attempt_id"], "INVALID_ATTEMPT_ID")
        sender = role_name(envelope["sender"])
        target = role_name(envelope["target"])
        room_id = envelope["room_id"]
        body = envelope["body"]
        reply_to = envelope.get("reply_to")
        if reply_to is not None:
            reply_to = canonical_id(reply_to)
        is_edited = envelope.get("is_edited", False)
        requested_wake = envelope.get("requested_wake", False)
        if type(is_edited) is not bool or type(requested_wake) is not bool:
            raise RelayError(400, "INVALID_ENVELOPE")

        sender_binding = self._require_admitted_principal(sender, self._sender_allowlist, "SENDER_DENIED")
        target_binding = self._require_admitted_principal(target, self._target_allowlist, "TARGET_DENIED")

        # Authenticate logical identity outside model arguments / display aliases.
        self._messenger.authenticate(sender, auth_token)

        fingerprint = {
            "room_id": room_id,
            "sender": sender,
            "target": target,
            "body": body,
            "reply_to": reply_to,
            "is_edited": is_edited,
            "requested_wake": requested_wake,
        }

        with self._lock:
            existing_attempt_mid = self._attempts.get(attempt_id)
            if existing_attempt_mid is not None and existing_attempt_mid != mid:
                raise RelayError(409, "ATTEMPT_ID_CONFLICT")

            existing = self._entries.get(mid)
            if existing is not None:
                if existing["state"] == STATE_UNKNOWN_TIMEOUT:
                    raise RelayError(409, "UNKNOWN_TIMEOUT_HOLD")
                if existing["fingerprint"] != fingerprint:
                    raise RelayError(409, "MESSAGE_ID_CONFLICT")
                return {
                    **self._public_entry(existing),
                    "duplicate": True,
                }

            recursive_reason = _detect_recursive_wake_reason(
                sender=sender,
                target=target,
                body=body if type(body) is str else "",
                reply_to=reply_to,
                is_edited=is_edited,
            )

            if not requested_wake:
                wake_decision = "PASSIVE_NO_WAKE_REQUESTED"
            elif recursive_reason is not None:
                wake_decision = f"SUPPRESSED_{recursive_reason}"
            elif target_binding.adapter_mode != "event_wake" or target_binding.wake_authority != "ADMITTED":
                wake_decision = "SUPPRESSED_NO_WAKE_AUTHORITY"
            else:
                wake_decision = "ADMITTED_WAKE_ELIGIBLE"

            post_payload = {
                "message_id": mid,
                "room_id": room_id,
                "sender": sender,
                "body": body,
            }
            if reply_to is not None:
                post_payload["reply_to"] = reply_to
            posted = self._messenger.post_message(sender, post_payload)

            now = float(self._clock())
            entry = {
                "message_id": mid,
                "attempt_id": attempt_id,
                "room_id": room_id,
                "seq": posted["seq"],
                "thread_root_id": posted["thread_root_id"],
                "sender": sender,
                "sender_alias": sender_binding.display_alias,
                "target": target,
                "target_alias": target_binding.display_alias,
                "fingerprint": fingerprint,
                "state": STATE_PERSISTED,
                "transport_state": posted["state"],
                "poll_notice": STATUS_NOTICE,
                "wake_decision": wake_decision,
                "native_run_id": None,
                "cancel_reason": None,
                "termination_confirmation_id": None,
                "timeout_reason": None,
                "history": [{"state": STATE_PERSISTED, "actor": sender, "at": now}],
            }
            self._entries[mid] = entry
            self._attempts[attempt_id] = mid
            return {
                **self._public_entry(entry),
                "duplicate": bool(posted.get("duplicate", False)),
            }

    def record_delivered(self, actor: str, message_id: str) -> dict:
        return self._transition(actor, message_id, STATE_DELIVERED)

    def record_recipient_ack(self, actor: str, message_id: str) -> dict:
        return self._transition(actor, message_id, STATE_RECIPIENT_ACK, require_target=True)

    def record_accepted(self, actor: str, message_id: str) -> dict:
        return self._transition(actor, message_id, STATE_ACCEPTED, require_target=True)

    def record_queued(self, actor: str, message_id: str) -> dict:
        return self._transition(actor, message_id, STATE_QUEUED, require_target=True)

    def record_start(self, actor: str, message_id: str, native_run_id: str) -> dict:
        run_id = _non_empty_id(native_run_id, "INVALID_NATIVE_RUN_ID")
        return self._transition(
            actor,
            message_id,
            STATE_STARTED,
            require_target=True,
            updates={"native_run_id": run_id},
        )

    def record_terminal(
        self, actor: str, message_id: str, *, outcome: str = STATE_TERMINAL_RESULT
    ) -> dict:
        if outcome not in (STATE_TERMINAL_RESULT, STATE_NO_RESUME):
            raise RelayError(400, "INVALID_TERMINAL_STATE")
        return self._transition(actor, message_id, outcome, require_target=True)

    def request_cancel(self, actor: str, message_id: str, reason: str) -> dict:
        if type(reason) is not str or not reason.strip():
            raise RelayError(400, "INVALID_CANCEL_REASON")
        return self._transition(
            actor,
            message_id,
            STATE_CANCEL_REQUESTED,
            updates={"cancel_reason": reason.strip()[:200]},
        )

    def confirm_terminated(
        self, actor: str, message_id: str, confirmation_id: str
    ) -> dict:
        conf_id = _non_empty_id(confirmation_id, "INVALID_CONFIRMATION_ID")
        with self._lock:
            entry = self._require_entry(message_id)
            if entry["state"] != STATE_CANCEL_REQUESTED:
                raise RelayError(409, "CANCEL_NOT_REQUESTED")
        return self._transition(
            actor,
            message_id,
            STATE_TERMINATED,
            updates={"termination_confirmation_id": conf_id},
        )

    def record_timeout(self, actor: str, message_id: str, reason: str) -> dict:
        if type(reason) is not str or not reason.strip():
            raise RelayError(400, "INVALID_TIMEOUT_REASON")
        return self._transition(
            actor,
            message_id,
            STATE_UNKNOWN_TIMEOUT,
            updates={"timeout_reason": reason.strip()[:200]},
        )

    def get_entry(self, message_id: str) -> dict:
        mid = canonical_id(message_id)
        with self._lock:
            return self._public_entry(self._require_entry(mid))

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "contract_version": STAGE3_CONTRACT_VERSION,
                "entries": {k: self._public_entry(v) for k, v in sorted(self._entries.items())},
                "attempts": dict(sorted(self._attempts.items())),
            }

    def seal_ledger(self, snapshot_data: dict | None = None) -> str:
        """Compute keyed HMAC-SHA256 over the canonical ledger snapshot."""
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        payload = json.dumps(
            {
                "domain": _STAGE3_LEDGER_DOMAIN,
                "snapshot": data,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        return hmac.new(
            self._mac_key, payload.encode("ascii"), hashlib.sha256
        ).hexdigest()

    def verify_ledger(self, expected_mac: str, snapshot_data: dict | None = None) -> None:
        """Fail closed with DURABLE_TAMPER if the ledger snapshot does not match."""
        if type(expected_mac) is not str or not expected_mac:
            raise DurableRefused("DURABLE_TAMPER")
        actual = self.seal_ledger(snapshot_data)
        if not hmac.compare_digest(actual, expected_mac):
            raise DurableRefused("DURABLE_TAMPER")

    # --- Internals ---

    def _require_admitted_principal(
        self, pid: str, allowlist: frozenset[str], error_code: str
    ) -> PrincipalBinding:
        if pid in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        binding = self._registry.get(pid)
        if binding is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        if binding.excluded:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        if pid not in allowlist:
            raise RelayError(403, error_code)
        return binding

    def _require_entry(self, message_id: str) -> dict:
        mid = canonical_id(message_id)
        entry = self._entries.get(mid)
        if entry is None:
            raise RelayError(404, "MESSAGE_NOT_FOUND")
        return entry

    def _transition(
        self,
        actor: str,
        message_id: str,
        next_state: str,
        *,
        require_target: bool = False,
        updates: dict | None = None,
    ) -> dict:
        actor_id = role_name(actor)
        if actor_id in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        binding = self._registry.get(actor_id)
        if binding is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        if binding.excluded:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")

        mid = canonical_id(message_id)
        with self._lock:
            entry = self._require_entry(mid)
            if require_target and actor_id != entry["target"]:
                raise RelayError(403, "TARGET_MISMATCH")
            current = entry["state"]
            if next_state not in _ALLOWED_TRANSITIONS.get(current, frozenset()):
                raise RelayError(409, "INVALID_STATE_TRANSITION")
            entry["state"] = next_state
            if updates:
                entry.update(updates)
            entry["history"].append({"state": next_state, "actor": actor_id, "at": float(self._clock())})
            return self._public_entry(entry)

    @staticmethod
    def _public_entry(entry: dict) -> dict:
        return {
            "message_id": entry["message_id"],
            "attempt_id": entry["attempt_id"],
            "room_id": entry["room_id"],
            "seq": entry["seq"],
            "thread_root_id": entry["thread_root_id"],
            "sender": entry["sender"],
            "sender_alias": entry["sender_alias"],
            "target": entry["target"],
            "target_alias": entry["target_alias"],
            "state": entry["state"],
            "transport_state": entry["transport_state"],
            "poll_notice": entry["poll_notice"],
            "wake_decision": entry["wake_decision"],
            "native_run_id": entry["native_run_id"],
            "cancel_reason": entry["cancel_reason"],
            "termination_confirmation_id": entry["termination_confirmation_id"],
            "timeout_reason": entry["timeout_reason"],
            "history": [dict(item) for item in entry["history"]],
        }
