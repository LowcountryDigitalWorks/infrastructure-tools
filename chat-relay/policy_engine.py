"""Zero-dependency deterministic policy & rate-limit engine for LDW Chat Relay.

Reuses `relay_common` helpers to enforce:
- Explicit Muse/Vesper exclusion (`403 PRINCIPAL_EXCLUDED`).
- Explicit capability and principal/room allowlists.
- Max payload size guards (`413 PAYLOAD_TOO_LARGE`).
- Per-principal and per-room sliding-window quotas + burst caps (`429 RATE_LIMITED`).
- `America/New_York` DST-aware quiet-hours policy returning `ALLOW` / `DEFER` / `DENY`.
- Domain-separated keyed HMAC-SHA256 snapshot seal (fail-closed `DURABLE_TAMPER`).
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from typing import Callable
from zoneinfo import ZoneInfo

from relay import RelayError
from relay_common import (
    assert_no_secret_markers,
    derive_mac_key,
    non_empty_id,
    seal_snapshot,
    verify_snapshot,
)
from stage3_adapters import EXCLUDED_PRINCIPALS

POLICY_SCHEMA = "v1"
_POLICY_KEY_DOMAIN = b"LDW/chat-relay/policy/v1/key"
_POLICY_SNAPSHOT_DOMAIN = "LDW/chat-relay/policy/v1/snapshot"

DECISION_ALLOW = "ALLOW"
DECISION_DEFER = "DEFER"
DECISION_DENY = "DENY"

DEFAULT_TZ = "America/New_York"


@dataclass(frozen=True)
class PolicyRule:
    """Deterministic rate-limit, payload, capability, and quiet-hours rule set."""

    window_seconds: int = 60
    max_per_principal: int = 20
    max_per_room: int = 40
    burst_window_seconds: int = 5
    max_burst_per_principal: int = 5
    max_payload_bytes: int = 8192
    tz_name: str = DEFAULT_TZ
    quiet_start_hour: int | None = None
    quiet_end_hour: int | None = None
    quiet_action: str = DECISION_DEFER
    allowlisted_principals: frozenset[str] | None = None
    allowlisted_rooms: frozenset[str] | None = None
    required_capabilities: dict[str, frozenset[str]] | None = None

    def __post_init__(self) -> None:
        if type(self.window_seconds) is not int or self.window_seconds < 1:
            raise RelayError(400, "INVALID_WINDOW")
        if type(self.burst_window_seconds) is not int or self.burst_window_seconds < 1:
            raise RelayError(400, "INVALID_BURST_WINDOW")
        if self.quiet_action not in (DECISION_DEFER, DECISION_DENY):
            raise RelayError(400, "INVALID_QUIET_ACTION")
        if self.quiet_start_hour is not None:
            if type(self.quiet_start_hour) is not int or not 0 <= self.quiet_start_hour <= 23:
                raise RelayError(400, "INVALID_QUIET_HOUR")
        if self.quiet_end_hour is not None:
            if type(self.quiet_end_hour) is not int or not 0 <= self.quiet_end_hour <= 23:
                raise RelayError(400, "INVALID_QUIET_HOUR")
        # Validate timezone eagerly
        ZoneInfo(self.tz_name)


def is_quiet_hour(epoch_seconds: float, rule: PolicyRule) -> bool:
    """Return True if `epoch_seconds` falls inside DST-aware local quiet hours."""
    if rule.quiet_start_hour is None or rule.quiet_end_hour is None:
        return False
    tz = ZoneInfo(rule.tz_name)
    local_dt = datetime.fromtimestamp(float(epoch_seconds), tz=timezone.utc).astimezone(tz)
    hour = local_dt.hour
    start = rule.quiet_start_hour
    end = rule.quiet_end_hour
    if start == end:
        return True
    if start < end:
        return start <= hour < end
    # Overnight window (e.g., 22 -> 07)
    return hour >= start or hour < end


class PolicyEngine:
    """Thread-safe deterministic policy & sliding-window rate-limit engine."""

    def __init__(
        self,
        rule: PolicyRule | None = None,
        *,
        master_secret: bytes | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self._rule = rule if rule is not None else PolicyRule()
        secret = master_secret if master_secret is not None else b"ldw-policy-v1-default-key"
        self._mac_key = derive_mac_key(secret, _POLICY_KEY_DOMAIN)
        self._clock = clock if clock is not None else time.time
        self._lock = RLock()
        self._principal_events: dict[str, deque[float]] = {}
        self._room_events: dict[str, deque[float]] = {}
        self._principal_caps: dict[str, frozenset[str]] = {}
        self._decisions_count: dict[str, int] = {
            DECISION_ALLOW: 0,
            DECISION_DEFER: 0,
            DECISION_DENY: 0,
        }

    def grant_capabilities(self, principal_id: str, capabilities: set[str] | frozenset[str]) -> None:
        pid = non_empty_id(principal_id, "INVALID_PRINCIPAL_ID")
        if pid.casefold() in EXCLUDED_PRINCIPALS:
            raise RelayError(403, "PRINCIPAL_EXCLUDED")
        clean = frozenset(non_empty_id(c, "INVALID_CAPABILITY") for c in capabilities)
        with self._lock:
            self._principal_caps[pid] = clean

    def evaluate(
        self,
        *,
        principal_id: str,
        room_id: str,
        payload_bytes: int | str,
        action: str = "send",
        urgent_bypass_quiet: bool = False,
    ) -> dict:
        """Evaluate policy and record allowed events in sliding windows."""
        pid = non_empty_id(principal_id, "INVALID_PRINCIPAL_ID")
        rid = non_empty_id(room_id, "INVALID_ROOM_ID")
        act = non_empty_id(action, "INVALID_ACTION")
        assert_no_secret_markers(act)

        if isinstance(payload_bytes, str):
            size = len(payload_bytes.encode("utf-8"))
        elif type(payload_bytes) is int and payload_bytes >= 0:
            size = payload_bytes
        else:
            raise RelayError(400, "INVALID_PAYLOAD_SIZE")

        with self._lock:
            now = float(self._clock())

            # 1) Hard exclusion: Muse / Vesper
            if pid.casefold() in EXCLUDED_PRINCIPALS:
                self._decisions_count[DECISION_DENY] += 1
                raise RelayError(403, "PRINCIPAL_EXCLUDED")

            # 2) Allowlists
            if (
                self._rule.allowlisted_principals is not None
                and pid not in self._rule.allowlisted_principals
            ):
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "PRINCIPAL_NOT_ALLOWLISTED", pid, rid, now)

            if self._rule.allowlisted_rooms is not None and rid not in self._rule.allowlisted_rooms:
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "ROOM_NOT_ALLOWLISTED", pid, rid, now)

            # 3) Capability check
            if self._rule.required_capabilities and act in self._rule.required_capabilities:
                needed = self._rule.required_capabilities[act]
                have = self._principal_caps.get(pid, frozenset())
                if not needed <= have:
                    self._decisions_count[DECISION_DENY] += 1
                    return self._result(DECISION_DENY, "CAPABILITY_MISSING", pid, rid, now)

            # 4) Payload guard
            if size > self._rule.max_payload_bytes:
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "PAYLOAD_TOO_LARGE", pid, rid, now)

            # 5) Sliding-window quotas & burst caps
            p_win = self._prune(self._principal_events.setdefault(pid, deque()), now, self._rule.window_seconds)
            r_win = self._prune(self._room_events.setdefault(rid, deque()), now, self._rule.window_seconds)
            burst_cutoff = now - self._rule.burst_window_seconds
            burst_count = sum(1 for ts in p_win if ts >= burst_cutoff)

            if burst_count >= self._rule.max_burst_per_principal:
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "BURST_LIMIT_EXCEEDED", pid, rid, now)
            if len(p_win) >= self._rule.max_per_principal:
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "PRINCIPAL_RATE_LIMITED", pid, rid, now)
            if len(r_win) >= self._rule.max_per_room:
                self._decisions_count[DECISION_DENY] += 1
                return self._result(DECISION_DENY, "ROOM_RATE_LIMITED", pid, rid, now)

            # 6) America/New_York DST-aware quiet hours
            if not urgent_bypass_quiet and is_quiet_hour(now, self._rule):
                decision = self._rule.quiet_action
                self._decisions_count[decision] += 1
                return self._result(decision, "QUIET_HOURS", pid, rid, now)

            p_win.append(now)
            r_win.append(now)
            self._decisions_count[DECISION_ALLOW] += 1
            return self._result(DECISION_ALLOW, "OK", pid, rid, now)

    def _prune(self, events: deque[float], now: float, window_seconds: int) -> deque[float]:
        cutoff = now - window_seconds
        while events and events[0] <= cutoff:
            events.popleft()
        return events

    def _result(
        self, decision: str, reason: str, principal_id: str, room_id: str, now: float
    ) -> dict:
        return {
            "decision": decision,
            "reason": reason,
            "principal_id": principal_id,
            "room_id": room_id,
            "evaluated_at": now,
            "tz": self._rule.tz_name,
        }

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "schema": POLICY_SCHEMA,
                "rule": {
                    "window_seconds": self._rule.window_seconds,
                    "max_per_principal": self._rule.max_per_principal,
                    "max_per_room": self._rule.max_per_room,
                    "burst_window_seconds": self._rule.burst_window_seconds,
                    "max_burst_per_principal": self._rule.max_burst_per_principal,
                    "max_payload_bytes": self._rule.max_payload_bytes,
                    "tz_name": self._rule.tz_name,
                    "quiet_start_hour": self._rule.quiet_start_hour,
                    "quiet_end_hour": self._rule.quiet_end_hour,
                    "quiet_action": self._rule.quiet_action,
                },
                "capabilities": {k: sorted(v) for k, v in sorted(self._principal_caps.items())},
                "decisions": dict(sorted(self._decisions_count.items())),
                "principal_window_counts": {k: len(v) for k, v in sorted(self._principal_events.items())},
                "room_window_counts": {k: len(v) for k, v in sorted(self._room_events.items())},
            }

    def seal_snapshot(self, snapshot_data: dict | None = None) -> str:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        return seal_snapshot(self._mac_key, _POLICY_SNAPSHOT_DOMAIN, data)

    def verify_snapshot(self, expected_mac: str, snapshot_data: dict | None = None) -> None:
        data = snapshot_data if snapshot_data is not None else self.snapshot()
        verify_snapshot(self._mac_key, _POLICY_SNAPSHOT_DOMAIN, expected_mac, data)
