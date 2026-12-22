"""Opt-in payload-free monotonic event/poke signaler (zero external dependencies).

Designed to bring LDW Chat Relay as close to real-time notification as each
platform allows without violating governance gates:
- Minimal, zero-secret pokes: ONLY room_id, seq, changed_at, event_type (+ etag).
  NEVER carries message bodies, attachments, tokens, passwords, or cookies.
- Debounce / burst coalescing per (target_principal, room_id).
- Per-surface rate-limit / min-interval guards anchored to verified platform floors:
  - Muse / Vesper: 5 min safe auth poll floor, ~1 min agent cron floor,
    5s unauthenticated hook floor (free-plan weekly quota caveat).
  - Business Dot (gm-dot): Slack DM wake + hourly reconciliation (15m post-admission).
  - Regular ChatGPT Chat: supported connector events + 1 hr condition-watch floor.
  - GrokBot: Routine Webhook async 202 stub (whsec_ HMAC vs. Cursor Bearer).
  - Codex: GitHub push/repository_dispatch CI + 5 min cron floor (CI != Codex wake).
  - Gemini: tool-invoked poll-only.
- Atomic read-only friendly signal.json / ETag snapshot writer (temp file + os.replace)
  so unauthenticated >=5s hooks can check seq advancement before waking a full agent turn.

Preserves all LDW Relay invariants:
- wake != START, ACK != completion, capture-before-ACK.
- UNKNOWN_TIMEOUT holds emission until explicitly reconciled (never blind retry).
- Duplicate poke is a no-op; conflicting event_type at same (room_id, seq) fails 409.
- NO standing live listener started. Synthetic/public data only.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from pathlib import Path
from threading import RLock

from durable_mailbox import STATUS_NOTICE
from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay import RelayError, role_name

_ROOM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _normalize_room_id(value: object) -> str:
    if type(value) is not str:
        raise RelayError(400, "INVALID_ROOM_ID")
    cleaned = value.strip().lower()
    if not _ROOM_ID_RE.match(cleaned):
        raise RelayError(400, "INVALID_ROOM_ID")
    return cleaned

EVENT_SIGNAL_CONTRACT_VERSION = "v0"

SIGNAL_EVENT_TYPES = frozenset({
    "message_persisted",
    "delivery_updated",
    "ack_recorded",
    "handoff_ready",
    "manual_poke",
})

ALLOWED_POKE_KEYS = frozenset({"room_id", "seq", "changed_at", "event_type"})

DECISION_EMIT = "EMIT"
DECISION_COALESCED = "COALESCED"
DECISION_DEFERRED_RATE_LIMIT = "DEFERRED_RATE_LIMIT"
DECISION_DUPLICATE_NOOP = "DUPLICATE_NOOP"
DECISION_HOLD_UNKNOWN_TIMEOUT = "HOLD_UNKNOWN_TIMEOUT"


@dataclass(frozen=True)
class SurfaceSignalProfile:
    """Verified platform polling/trigger floors and burst-coalescing defaults."""

    principal_id: str
    min_poll_interval_s: int
    agent_cron_floor_s: int
    unauth_hook_floor_s: int | None
    burst_coalesce_window_s: int
    transport: str
    quota_note: str
    post_admission_interval_s: int | None = None


DEFAULT_SURFACE_SIGNAL_PROFILES: dict[str, SurfaceSignalProfile] = {
    "muse": SurfaceSignalProfile(
        principal_id="muse",
        min_poll_interval_s=300,
        agent_cron_floor_s=60,
        unauth_hook_floor_s=5,
        burst_coalesce_window_s=10,
        transport="unauth_hook_plus_auth_poll",
        quota_note="Free-plan weekly usage limit; prefer >=5s signal.json ETag hook before waking an agent turn; 5m safe auth poll floor (1m cron floor).",
    ),
    "vesper": SurfaceSignalProfile(
        principal_id="vesper",
        min_poll_interval_s=300,
        agent_cron_floor_s=60,
        unauth_hook_floor_s=5,
        burst_coalesce_window_s=10,
        transport="unauth_hook_plus_auth_poll",
        quota_note="Free-plan weekly usage limit; prefer >=5s signal.json ETag hook before waking an agent turn; 5m safe auth poll floor (1m cron floor).",
    ),
    "gm-dot": SurfaceSignalProfile(
        principal_id="gm-dot",
        min_poll_interval_s=3600,
        agent_cron_floor_s=3600,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="slack_dm_wake_plus_hourly_poll",
        quota_note="Hourly America/New_York cron verified; consider 15m only after admission and measurement.",
        post_admission_interval_s=900,
    ),
    "chatgpt-chat": SurfaceSignalProfile(
        principal_id="chatgpt-chat",
        min_poll_interval_s=3600,
        agent_cron_floor_s=3600,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="connector_event_plus_hourly_watch",
        quota_note="Condition-watch fallback minimum is 1 hr (America/New_York). Distinct from gm-dot.",
    ),
    "grokbot": SurfaceSignalProfile(
        principal_id="grokbot",
        min_poll_interval_s=900,
        agent_cron_floor_s=60,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=15,
        transport="routine_webhook_202_stub",
        quota_note="Webhook variant (whsec_ HMAC vs Cursor Bearer) must be confirmed before live wake admission.",
    ),
    "codex": SurfaceSignalProfile(
        principal_id="codex",
        min_poll_interval_s=300,
        agent_cron_floor_s=300,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="github_push_or_repo_dispatch_ci",
        quota_note="GH cron floor 5m; GH CI proof does not wake Codex; model auth not $0-qualified.",
    ),
    "gemini": SurfaceSignalProfile(
        principal_id="gemini",
        min_poll_interval_s=3600,
        agent_cron_floor_s=3600,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="tool_invoked_poll_only",
        quota_note="No standing inbound relay wake.",
    ),
    "officepc": SurfaceSignalProfile(
        principal_id="officepc",
        min_poll_interval_s=900,
        agent_cron_floor_s=300,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="fallback_poll_only",
        quota_note="Windows fallback host only; no terminal injection from chat text.",
    ),
    "raft-cindy": SurfaceSignalProfile(
        principal_id="raft-cindy",
        min_poll_interval_s=900,
        agent_cron_floor_s=300,
        unauth_hook_floor_s=None,
        burst_coalesce_window_s=30,
        transport="deferred_bridge_poll_only",
        quota_note="Optional deferred bridge; not canonical storage.",
    ),
}


def validate_poke(poke: dict) -> dict:
    """Validate and normalize a payload-free monotonic poke dict."""
    if not isinstance(poke, dict):
        raise RelayError(400, "INVALID_POKE")
    extra = set(poke) - ALLOWED_POKE_KEYS
    if extra:
        # Fail closed on any body/content/secret/token field or unknown key.
        raise RelayError(400, "POKE_PAYLOAD_FORBIDDEN")
    if not (ALLOWED_POKE_KEYS <= set(poke)):
        raise RelayError(400, "INVALID_POKE")

    room_id = _normalize_room_id(poke["room_id"])
    seq = poke["seq"]
    if type(seq) is not int or seq < 0:
        raise RelayError(400, "INVALID_SIGNAL_SEQ")
    changed_at = poke["changed_at"]
    if (
        isinstance(changed_at, bool)
        or not isinstance(changed_at, (int, float))
        or not math.isfinite(float(changed_at))
    ):
        raise RelayError(400, "INVALID_CHANGED_AT")
    event_type = poke["event_type"]
    if type(event_type) is not str or event_type not in SIGNAL_EVENT_TYPES:
        raise RelayError(400, "INVALID_SIGNAL_EVENT_TYPE")

    return {
        "room_id": room_id,
        "seq": seq,
        "changed_at": float(changed_at),
        "event_type": event_type,
    }


def compute_snapshot_etag(rooms_state: dict[str, dict]) -> str:
    """Compute a deterministic quoted SHA-256 ETag over canonical room signal state."""
    canonical = json.dumps(
        {
            "contract_version": EVENT_SIGNAL_CONTRACT_VERSION,
            "rooms": rooms_state,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()[:32]
    return f'"{digest}"'


def should_wake_from_signal(previous_seq: int, snapshot: dict, room_id: str) -> bool:
    """Return True iff snapshot reports a strictly newer monotonic seq for room_id.

    Intended for lightweight >=5s unauthenticated hooks (e.g., Muse) so a full
    agent turn is only woken when new data actually exists.
    """
    if type(previous_seq) is not int or previous_seq < 0:
        raise RelayError(400, "INVALID_SIGNAL_SEQ")
    if not isinstance(snapshot, dict):
        return False
    rooms = snapshot.get("rooms")
    if not isinstance(rooms, dict):
        return False
    rid = _normalize_room_id(room_id)
    room_entry = rooms.get(rid)
    if not isinstance(room_entry, dict):
        return False
    current_seq = room_entry.get("seq")
    if type(current_seq) is not int:
        return False
    return current_seq > previous_seq


class EventSignaler:
    """Zero-dependency, in-memory payload-free monotonic event/poke signaler."""

    def __init__(
        self,
        *,
        profiles: dict[str, SurfaceSignalProfile] | None = None,
        clock=None,
        default_poll_floor_s: int | None = None,
    ):
        self._profiles = dict(
            profiles if profiles is not None else DEFAULT_SURFACE_SIGNAL_PROFILES
        )
        self._clock = clock if clock is not None else time.time
        self._default_poll_floor_s = default_poll_floor_s
        self._lock = RLock()
        # room_id -> {"seq": int, "changed_at": float, "event_type": str}
        self._rooms: dict[str, dict] = {}
        # (target_principal, room_id) -> {"last_emit_at": float, "last_emitted_seq": int}
        self._target_state: dict[tuple[str, str], dict] = {}
        # (target_principal, room_id) -> bool
        self._timeout_holds: set[tuple[str, str]] = set()

    def get_profile(self, principal_id: str) -> SurfaceSignalProfile:
        pid = role_name(principal_id)
        profile = self._profiles.get(pid)
        if profile is None:
            raise RelayError(403, "ROLE_NOT_REGISTERED")
        return profile

    def mark_timeout_hold(self, target_principal: str, room_id: str) -> None:
        """Hold further pokes for (target_principal, room_id) after an ambiguous timeout."""
        pid = role_name(target_principal)
        rid = _normalize_room_id(room_id)
        with self._lock:
            self._timeout_holds.add((pid, rid))

    def clear_timeout_hold(self, target_principal: str, room_id: str) -> None:
        """Clear an UNKNOWN_TIMEOUT hold only after explicit read-back reconciliation."""
        pid = role_name(target_principal)
        rid = _normalize_room_id(room_id)
        with self._lock:
            self._timeout_holds.discard((pid, rid))

    def emit(
        self,
        target_principal: str,
        *,
        room_id: str,
        seq: int,
        event_type: str = "message_persisted",
        changed_at: float | None = None,
        min_interval_override_s: int | None = None,
    ) -> dict:
        """Record a monotonic poke and return a rate-limit / coalescing decision.

        Never drops monotonic seq advancement: even when decision is
        DEFERRED_RATE_LIMIT or COALESCED, room state advances so the next
        allowed poll or ETag check sees the latest seq.
        """
        profile = self.get_profile(target_principal)
        raw_now = self._clock()
        if (
            isinstance(raw_now, bool)
            or not isinstance(raw_now, (int, float))
            or not math.isfinite(float(raw_now))
        ):
            raise RelayError(400, "INVALID_CLOCK")
        now = float(raw_now)
        ts = now if changed_at is None else changed_at
        poke = validate_poke({
            "room_id": room_id,
            "seq": seq,
            "changed_at": ts,
            "event_type": event_type,
        })
        pid = profile.principal_id
        rid = poke["room_id"]
        key = (pid, rid)

        if min_interval_override_s is not None:
            if type(min_interval_override_s) is not int or min_interval_override_s < 0:
                raise RelayError(400, "INVALID_INTERVAL")
            min_interval_s = min_interval_override_s
        else:
            min_interval_s = profile.min_poll_interval_s

        with self._lock:
            existing_room = self._rooms.get(rid)
            duplicate = False
            if existing_room is not None:
                if poke["seq"] < existing_room["seq"]:
                    raise RelayError(409, "SIGNAL_SEQ_REGRESSION")
                if poke["seq"] == existing_room["seq"]:
                    if poke["event_type"] != existing_room["event_type"]:
                        raise RelayError(409, "SIGNAL_CONFLICT")
                    duplicate = True
                else:
                    self._rooms[rid] = {
                        "seq": poke["seq"],
                        "changed_at": poke["changed_at"],
                        "event_type": poke["event_type"],
                    }
            else:
                self._rooms[rid] = {
                    "seq": poke["seq"],
                    "changed_at": poke["changed_at"],
                    "event_type": poke["event_type"],
                }

            etag = compute_snapshot_etag(self._rooms)

            if key in self._timeout_holds:
                return self._build_result(
                    decision=DECISION_HOLD_UNKNOWN_TIMEOUT,
                    principal_id=pid,
                    poke=poke,
                    etag=etag,
                    duplicate=duplicate,
                    next_eligible_at=None,
                    transport=profile.transport,
                )

            if duplicate:
                return self._build_result(
                    decision=DECISION_DUPLICATE_NOOP,
                    principal_id=pid,
                    poke=poke,
                    etag=etag,
                    duplicate=True,
                    next_eligible_at=None,
                    transport=profile.transport,
                )

            state = self._target_state.get(key)
            if state is not None:
                elapsed = now - state["last_emit_at"]
                if elapsed < 0:
                    # Wall-clock stepped backward: clamp anchor to prevent permanent
                    # coalescing while deferring this poke for one min_interval_s.
                    state["last_emit_at"] = now
                    return self._build_result(
                        decision=DECISION_DEFERRED_RATE_LIMIT,
                        principal_id=pid,
                        poke=poke,
                        etag=etag,
                        duplicate=False,
                        next_eligible_at=now + min_interval_s,
                        transport=profile.transport,
                    )
                if elapsed < profile.burst_coalesce_window_s:
                    return self._build_result(
                        decision=DECISION_COALESCED,
                        principal_id=pid,
                        poke=poke,
                        etag=etag,
                        duplicate=False,
                        next_eligible_at=state["last_emit_at"] + min_interval_s,
                        transport=profile.transport,
                    )
                if elapsed < min_interval_s:
                    return self._build_result(
                        decision=DECISION_DEFERRED_RATE_LIMIT,
                        principal_id=pid,
                        poke=poke,
                        etag=etag,
                        duplicate=False,
                        next_eligible_at=state["last_emit_at"] + min_interval_s,
                        transport=profile.transport,
                    )

            self._target_state[key] = {
                "last_emit_at": now,
                "last_emitted_seq": poke["seq"],
            }
            return self._build_result(
                decision=DECISION_EMIT,
                principal_id=pid,
                poke=poke,
                etag=etag,
                duplicate=False,
                next_eligible_at=now + min_interval_s,
                transport=profile.transport,
            )

    def snapshot(self, *, room_id: str | None = None) -> dict:
        """Return a payload-free canonical signal snapshot with ETag."""
        with self._lock:
            if room_id is not None:
                rid = _normalize_room_id(room_id)
                rooms_copy = {rid: dict(self._rooms[rid])} if rid in self._rooms else {}
            else:
                rooms_copy = {k: dict(v) for k, v in sorted(self._rooms.items())}
            raw_now = self._clock()
            if (
                isinstance(raw_now, bool)
                or not isinstance(raw_now, (int, float))
                or not math.isfinite(float(raw_now))
            ):
                raise RelayError(400, "INVALID_CLOCK")
            return {
                "contract_version": EVENT_SIGNAL_CONTRACT_VERSION,
                "etag": compute_snapshot_etag(rooms_copy),
                "generated_at": float(raw_now),
                "wake_authority": "NONE",
                "delivery_status": STATUS_NOTICE,
                "rooms": rooms_copy,
            }

    def write_signal_snapshot(self, path: str | Path, *, room_id: str | None = None) -> dict:
        """Atomically write signal.json with symlink/TOCTOU resistance and dir fsync."""
        target = Path(path)
        snap = self.snapshot(room_id=room_id)
        encoded = (
            json.dumps(snap, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n"
        ).encode("ascii")
        lock_path = target.with_name(f"{target.name}.lock")
        with advisory_file_lock(lock_path):
            atomic_write_bytes(
                target,
                encoded,
                mode=0o644,
                refuse_symlink=True,
                fsync_dir_after=True,
            )
        return snap

    @staticmethod
    def _build_result(
        *,
        decision: str,
        principal_id: str,
        poke: dict,
        etag: str,
        duplicate: bool,
        next_eligible_at: float | None,
        transport: str,
    ) -> dict:
        return {
            "decision": decision,
            "principal_id": principal_id,
            "room_id": poke["room_id"],
            "seq": poke["seq"],
            "changed_at": poke["changed_at"],
            "event_type": poke["event_type"],
            "etag": etag,
            "duplicate": duplicate,
            "next_eligible_at": next_eligible_at,
            "transport": transport,
            "wake_authority": "NONE",
            "delivery_status": STATUS_NOTICE,
        }


def signal_poll_floor_from_config(config=None) -> int:
    """Return validated poll floor seconds from RelayConfig (default 300s)."""
    if config is None:
        from relay_config import load_relay_config
        config = load_relay_config(fail_closed=False)
    return int(config.poll_floor_s)
