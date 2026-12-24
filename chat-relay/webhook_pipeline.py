"""Offline webhook verification + replay dedupe + monotonic signal pipeline.

Zero external dependencies, zero port binding, zero secret storage. Ties
together:
- ``webhook_verify.verify_standard_webhook()`` OR ``verify_bearer_webhook()``
- ``webhook_dedupe.WebhookDedupeStore`` (digest-only persisted replay cache)
- ``event_signal.EventSignaler`` (payload-free monotonic poke + optional snapshot)
- Optional ``relay_observability`` sink (redacted JSONL audit event)

Every return object preserves ``wake_authority == "NONE"`` and never includes
raw request payloads, tokens, signing secrets, or signature headers.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping

from event_signal import EventSignaler
from relay_common import RelayError
from relay_observability import new_correlation_id, redact_sensitive
from webhook_dedupe import WebhookDedupeStore
from webhook_verify import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_TOLERANCE_S,
    verify_bearer_webhook,
    verify_standard_webhook,
)


def _emit_audit(
    sink: Any | None,
    *,
    event_type: str,
    correlation_id: str,
    details: dict[str, Any],
) -> None:
    if sink is None:
        return
    sink.emit(
        event_type,
        correlation_id=correlation_id,
        component="webhook_pipeline",
        fields=redact_sensitive({"wake_authority": "NONE", **details}),
    )


def _handle_verified_event(
    *,
    scheme: str,
    event_id: str | None,
    duplicate: bool,
    body_sha256: str,
    target_principal: str,
    room_id: str,
    seq: int,
    signaler: EventSignaler | None,
    signal_path: str | Path | None,
    audit_sink: Any | None,
    correlation_id: str,
) -> dict[str, Any]:
    if duplicate:
        _emit_audit(
            audit_sink,
            event_type="webhook_duplicate_suppressed",
            correlation_id=correlation_id,
            details={"scheme": scheme, "room_id": room_id, "duplicate": True},
        )
        return {
            "accepted": True,
            "status_code": 200,
            "reason": "DUPLICATE_SUPPRESSED",
            "scheme": scheme,
            "event_id": event_id,
            "duplicate": True,
            "signal_emitted": False,
            "signal_decision": None,
            "signal_seq": None,
            "signal_etag": None,
            "body_sha256": body_sha256,
            "correlation_id": correlation_id,
            "wake_authority": "NONE",
        }

    signal_decision = None
    signal_seq = None
    signal_etag = None
    signal_emitted = False

    if signaler is not None:
        sig_result = signaler.emit(
            target_principal,
            room_id=room_id,
            seq=seq,
            event_type="message_persisted",
        )
        signal_decision = sig_result["decision"]
        signal_seq = sig_result["seq"]
        signal_etag = sig_result["etag"]
        signal_emitted = True
        if signal_path is not None:
            signaler.write_signal_snapshot(signal_path)

    _emit_audit(
        audit_sink,
        event_type="webhook_accepted",
        correlation_id=correlation_id,
        details={
            "scheme": scheme,
            "room_id": room_id,
            "duplicate": False,
            "signal_emitted": signal_emitted,
            "signal_decision": signal_decision,
            "signal_seq": signal_seq,
        },
    )
    return {
        "accepted": True,
        "status_code": 202,
        "reason": "ACCEPTED",
        "scheme": scheme,
        "event_id": event_id,
        "duplicate": False,
        "signal_emitted": signal_emitted,
        "signal_decision": signal_decision,
        "signal_seq": signal_seq,
        "signal_etag": signal_etag,
        "body_sha256": body_sha256,
        "correlation_id": correlation_id,
        "wake_authority": "NONE",
    }


def _handle_rejection(
    *,
    scheme: str,
    exc: RelayError,
    room_id: str,
    audit_sink: Any | None,
    correlation_id: str,
) -> dict[str, Any]:
    _emit_audit(
        audit_sink,
        event_type="webhook_rejected",
        correlation_id=correlation_id,
        details={
            "scheme": scheme,
            "room_id": room_id,
            "status_code": exc.status,
            "error_code": exc.code,
        },
    )
    return {
        "accepted": False,
        "status_code": exc.status,
        "reason": exc.code,
        "scheme": scheme,
        "event_id": None,
        "duplicate": False,
        "signal_emitted": False,
        "signal_decision": None,
        "signal_seq": None,
        "signal_etag": None,
        "body_sha256": None,
        "correlation_id": correlation_id,
        "wake_authority": "NONE",
    }


def process_standard_webhook(
    *,
    headers: Mapping[str, str],
    raw_body: bytes,
    secret: str,
    dedupe_store: WebhookDedupeStore | None = None,
    signaler: EventSignaler | None = None,
    target_principal: str = "grokbot",
    room_id: str = "webhook-ingress",
    seq: int = 1,
    signal_path: str | Path | None = None,
    audit_sink: Any | None = None,
    now: float | None = None,
    tolerance_s: int = DEFAULT_TOLERANCE_S,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Verify a Standard Webhooks v1 payload, dedupe, and emit a monotonic poke."""
    corr = correlation_id or new_correlation_id()
    try:
        verified = verify_standard_webhook(
            headers=headers,
            raw_body=raw_body,
            secret=secret,
            now=now,
            tolerance_s=tolerance_s,
            dedupe_check=dedupe_store,
        )
    except RelayError as exc:
        return _handle_rejection(
            scheme="v1",
            exc=exc,
            room_id=room_id,
            audit_sink=audit_sink,
            correlation_id=corr,
        )

    return _handle_verified_event(
        scheme=verified["scheme"],
        event_id=verified["webhook_id"],
        duplicate=verified["duplicate"],
        body_sha256=verified["body_sha256"],
        target_principal=target_principal,
        room_id=room_id,
        seq=seq,
        signaler=signaler,
        signal_path=signal_path,
        audit_sink=audit_sink,
        correlation_id=corr,
    )


def process_bearer_webhook(
    *,
    headers: Mapping[str, str],
    raw_body: bytes,
    expected_token_sha256s: Iterable[str],
    dedupe_store: WebhookDedupeStore | None = None,
    signaler: EventSignaler | None = None,
    target_principal: str = "grokbot",
    room_id: str = "webhook-ingress",
    seq: int = 1,
    signal_path: str | Path | None = None,
    audit_sink: Any | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    event_id_header: str = "x-event-id",
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Verify a Bearer-authenticated webhook payload, dedupe, and emit a poke."""
    corr = correlation_id or new_correlation_id()
    try:
        verified = verify_bearer_webhook(
            headers=headers,
            raw_body=raw_body,
            expected_token_sha256s=expected_token_sha256s,
            max_body_bytes=max_body_bytes,
            event_id_header=event_id_header,
            dedupe_check=dedupe_store,
        )
    except RelayError as exc:
        return _handle_rejection(
            scheme="bearer_sha256",
            exc=exc,
            room_id=room_id,
            audit_sink=audit_sink,
            correlation_id=corr,
        )

    return _handle_verified_event(
        scheme=verified["scheme"],
        event_id=verified["event_id"],
        duplicate=verified["duplicate"],
        body_sha256=verified["body_sha256"],
        target_principal=target_principal,
        room_id=room_id,
        seq=seq,
        signaler=signaler,
        signal_path=signal_path,
        audit_sink=audit_sink,
        correlation_id=corr,
    )
