"""Source-only bridge seam for the existing signed normal-user canary (#209).

No wire parser, listener, credentials, real host enrollment, or admin capability.
An exclusively owned, already-open disposable dispatcher is supplied by trusted
local setup. This adapter must not be installed as a network service.
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass
from threading import RLock
from uuid import UUID

from typed_local_tool_transport import TypedLocalToolDispatcher

OPERATION = "commander.synthetic.fixed_canary"
FIXED_OUTPUT = "LDW_LOCAL_PROCESS_PROOF"
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}", re.ASCII)


@dataclass(frozen=True)
class Request:
    protocol_version: str
    dispatch_id: str
    bridge_id: str
    operation: str
    issued_at: int
    expires_at: int
    idempotency_key: str
    correlation_id: str
    args: dict


@dataclass(frozen=True)
class Receipt:
    status: str
    reason: str
    dispatch_id: str = ""
    correlation_id: str = ""
    idempotency_key: str = ""
    output: str = ""


def _identifier(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _uuid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


class CanaryBridge:
    """Single disposable session; never reconstruct this adapter for recovery.

    Uses the existing dispatcher and signed grant verifier, rather than a new
    execution engine. The in-memory receipt map is NOT a durable journal.
    """

    def __init__(self, dispatcher: TypedLocalToolDispatcher, bridge_id: str,
                 *, clock=time.time):
        if not isinstance(dispatcher, TypedLocalToolDispatcher):
            raise ValueError("DISPATCHER_REQUIRED")
        if not _identifier(bridge_id) or not _uuid(dispatcher.session_id):
            raise ValueError("TRUSTED_OPEN_SESSION_REQUIRED")
        self._dispatcher = dispatcher
        self._session = dispatcher.session_id
        self._bridge = bridge_id
        self._clock = clock
        self._lock = RLock()
        self._records = {}
        self._keys = {}
        self._closed = False
        self._quarantined = False

    def close(self):
        with self._lock:
            self._closed = True

    def run(self, request: Request) -> Receipt:
        # No reflection of malformed/untrusted identifiers in error output.
        if (type(request) is not Request or
            request.protocol_version != "1.0" or
            not _uuid(request.dispatch_id) or
            not _identifier(request.bridge_id) or
            not _identifier(request.idempotency_key) or
            not _identifier(request.correlation_id) or
            type(request.args) is not dict or request.args or
            request.operation != OPERATION or
            type(request.issued_at) is not int or
            type(request.expires_at) is not int or
            not 0 < request.expires_at - request.issued_at <= 30):
            return Receipt("BLOCKED", "INVALID_REQUEST")
        def receipt(status, reason, output=""):
            return Receipt(status, reason, request.dispatch_id,
                           request.correlation_id, request.idempotency_key, output)
        with self._lock:
            if self._closed or request.bridge_id != self._bridge:
                return receipt("BLOCKED", "BINDING_UNAVAILABLE")
            try:
                now = self._clock()
                if (type(now) not in (int, float) or not math.isfinite(now) or
                    not request.issued_at <= now < request.expires_at):
                    return receipt("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID")
                with self._dispatcher.guard_session(self._session):
                    return self._run_guarded(request, receipt)
            except Exception:
                # Guard admission failures are not evidence of an effect.
                # The execution path below reserves and handles its own ambiguity.
                return receipt("BLOCKED", "SESSION_UNAVAILABLE")

    def _run_guarded(self, request, receipt):
        # Called only under both adapter and dispatcher session guards.
        # Recheck request time after waiting for the dispatcher lock.
        now = self._clock()
        if (type(now) not in (int, float) or not math.isfinite(now) or
            not request.issued_at <= now < request.expires_at):
            return receipt("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID")
        fingerprint = (request.protocol_version, request.bridge_id,
                       request.operation, request.issued_at, request.expires_at,
                       request.idempotency_key, request.correlation_id, self._session)
        previous = self._records.get(request.dispatch_id)
        if previous is not None:
            if previous[0] != fingerprint:
                return receipt("BLOCKED", "DISPATCH_CONFLICT")
            return previous[1]
        if self._quarantined:
            return receipt("BLOCKED", "AMBIGUOUS_SESSION_QUARANTINED")
        if request.idempotency_key in self._keys:
            return receipt("BLOCKED", "IDEMPOTENCY_CONFLICT")
        if len(self._records) >= 16:
            return receipt("BLOCKED", "CAPACITY")
        # Reserve before effect; any unexpected result remains ambiguous.
        terminal = receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
        self._records[request.dispatch_id] = (fingerprint, terminal)
        self._keys[request.idempotency_key] = request.dispatch_id
        # Quarantine before invoking the effect, including interruptions that
        # escape ordinary Exception handling. Only proven success clears it.
        self._quarantined = True
        try:
            result = self._dispatcher.dispatch(
                "run_fixed_canary", {"command_id": request.dispatch_id})
            if (result.get("state") == "LOCAL_USER_MODE_PROOF" and
                result.get("session_id") == self._session and
                result.get("command_id") == request.dispatch_id and
                result.get("op") == "fixed_process" and
                result.get("duplicate") is False and
                result.get("result") == {"exit_code": 0, "output": FIXED_OUTPUT}):
                terminal = receipt("PASS", "FIXED_CANARY_COMPLETE", FIXED_OUTPUT)
        except Exception:
            pass
        self._records[request.dispatch_id] = (fingerprint, terminal)
        if terminal.status == "PASS":
            self._quarantined = False
        return terminal
