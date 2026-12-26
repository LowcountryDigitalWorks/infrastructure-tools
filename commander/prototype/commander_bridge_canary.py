"""Source-only bridge seam for the existing signed normal-user canary (#209).

No wire parser, listener, credentials, real host enrollment, or admin capability.
An exclusively owned, already-open disposable dispatcher is supplied by trusted
local setup. This adapter must not be installed as a network service.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from dataclasses import dataclass
from threading import RLock
from uuid import UUID

from host_session_journal import HostSessionJournal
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
    """Disposable signed session using its existing host-session journal.

    No restored grant may be reopened after process loss. Unresolved receipts
    quarantine the journal. Snapshot rollback and OS protection remain open.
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
        self._closed = False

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
                with self._dispatcher.guard_session(self._session) as journal:
                    if not isinstance(journal, HostSessionJournal):
                        return receipt("BLOCKED", "HOST_JOURNAL_REQUIRED")
                    return self._run_guarded(request, receipt, journal)
            except Exception:
                # Guard admission failures are not evidence of an effect.
                # The execution path below reserves and handles its own ambiguity.
                return receipt("BLOCKED", "SESSION_UNAVAILABLE")

    def _run_guarded(self, request, receipt, journal):
        # Called only under both adapter and dispatcher session guards.
        # Recheck request time after waiting for the dispatcher lock.
        now = self._clock()
        if (type(now) not in (int, float) or not math.isfinite(now) or
            not request.issued_at <= now < request.expires_at):
            return receipt("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID")
        fingerprint = (request.protocol_version, request.bridge_id,
                       request.operation, request.issued_at, request.expires_at,
                       request.idempotency_key, request.correlation_id, self._session)
        digest = hashlib.sha256(json.dumps(fingerprint, separators=(",", ":")).encode("ascii")).hexdigest()
        def request_live():
            try:
                now = self._clock()
                return (type(now) in (int, float) and math.isfinite(now) and
                        request.issued_at <= now < request.expires_at)
            except Exception:
                return False

        def admit_new():
            # Called after BEGIN IMMEDIATE and receipt classification, while
            # the original dispatcher/probe guard is still held.
            if not request_live():
                return "REQUEST_EXPIRED_OR_NOT_YET_VALID"
            try:
                refusal = self._dispatcher._new_canary_refusal(
                    self._session, request.dispatch_id)
            except Exception:
                return "SESSION_UNAVAILABLE"
            if not request_live():
                return "REQUEST_EXPIRED_OR_NOT_YET_VALID"
            return refusal

        try:
            admission = journal.reserve_canary(self._session, request.dispatch_id,
                                                request.idempotency_key, digest,
                                                admit_new=admit_new)
        except Exception:
            return receipt("BLOCKED", "HOST_JOURNAL_UNAVAILABLE")
        # SQLite may wait; neither cached success nor a new effect may
        # cross the original signed session/request liveness boundary.
        if not request_live() or admission == "REQUEST_EXPIRED_OR_NOT_YET_VALID":
            if admission == "NEW":
                return receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
            return receipt("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID")
        try:
            self._dispatcher._verify_bound_session_live()
        except Exception:
            if admission == "NEW":
                # Preserve a committed reservation and quarantine.
                return receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
            return receipt("BLOCKED", "SESSION_UNAVAILABLE")
        if not request_live():
            if admission == "NEW":
                return receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
            return receipt("STALE", "REQUEST_EXPIRED_OR_NOT_YET_VALID")
        if admission == "PASS":
            return receipt("PASS", "FIXED_CANARY_COMPLETE", FIXED_OUTPUT)
        if admission == "AMBIGUOUS":
            return receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
        if admission != "NEW":
            return receipt("BLOCKED", admission)
        # Durable reservation is committed before any local effect.
        terminal = receipt("AMBIGUOUS", "EXECUTION_UNCERTAIN")
        try:
            result = self._dispatcher.dispatch(
                "run_fixed_canary", {"command_id": request.dispatch_id})
            if (result.get("state") == "LOCAL_USER_MODE_PROOF" and
                result.get("session_id") == self._session and
                result.get("command_id") == request.dispatch_id and
                result.get("op") == "fixed_process" and
                result.get("duplicate") is False and
                result.get("result") == {"exit_code": 0, "output": FIXED_OUTPUT}):
                journal.finalize_canary(self._session, request.dispatch_id, digest)
                terminal = receipt("PASS", "FIXED_CANARY_COMPLETE", FIXED_OUTPUT)
        except Exception:
            pass
        return terminal
