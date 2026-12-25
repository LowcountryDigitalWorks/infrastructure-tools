"""SHA-256-verified JSON audit-receipt bundle exporter for #207 reconciliation.

Zero external dependencies. Reuses relay_common helpers and strictly verifies:
- Every section's HMAC-SHA256 seal before export (fail-closed DURABLE_TAMPER).
- External monotonic snapshot witness state (when provided).
- Zero secret/token markers inside any exported field.
- Deterministic bundle_sha256 over the canonical payload for #207 / GM Dot
  reconciliation.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable

from durable_mailbox import STATUS_NOTICE, DurableRefused
from relay import RelayError
from relay_common import (
    assert_no_secret_markers,
    canonical_json,
    non_empty_id,
    sha256_hex,
)
from snapshot_witness import MonotonicSnapshotWitness, WitnessCheckpoint

AUDIT_BUNDLE_SCHEMA = "ldw-relay-audit-bundle-v1"


@dataclass(frozen=True)
class AuditSection:
    """One HMAC-sealed section included in an audit export bundle."""

    name: str
    snapshot: dict[str, Any]
    mac: str
    verifier: Callable[[str, dict[str, Any]], None]


def export_audit_bundle(
    *,
    bundle_id: str,
    repo_commit: str,
    sections: list[AuditSection] | tuple[AuditSection, ...],
    witness: MonotonicSnapshotWitness | None = None,
    expected_witness_checkpoint: WitnessCheckpoint | None = None,
    extra_metadata: dict[str, Any] | None = None,
    forbidden_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Verify all seals/witness state and emit a SHA-256-verified JSON bundle."""
    bid = non_empty_id(bundle_id, "INVALID_BUNDLE_ID")
    commit = non_empty_id(repo_commit, "INVALID_COMMIT_SHA", max_len=64)
    if not sections:
        raise RelayError(400, "EMPTY_AUDIT_SECTIONS")

    # 1) Verify every section HMAC seal fail-closed before building output.
    verified_sections: dict[str, dict[str, Any]] = {}
    for section in sections:
        name = non_empty_id(section.name, "INVALID_SECTION_NAME")
        if name in verified_sections:
            raise RelayError(409, "DUPLICATE_AUDIT_SECTION")
        section.verifier(section.mac, section.snapshot)
        assert_no_secret_markers(section.snapshot)
        verified_sections[name] = {
            "snapshot": section.snapshot,
            "mac_sha256": sha256_hex(section.mac),
        }

    # 2) Verify optional external monotonic snapshot witness head.
    witness_summary: dict[str, Any] = {"present": False, "head": None}
    if witness is not None:
        if expected_witness_checkpoint is not None:
            witness.verify_head(expected_witness_checkpoint)
        head = witness.head()
        witness_summary = {
            "present": True,
            "head": head.to_dict() if head is not None else None,
        }

    meta = dict(extra_metadata) if extra_metadata is not None else {}
    assert_no_secret_markers(meta)

    payload = {
        "schema": AUDIT_BUNDLE_SCHEMA,
        "bundle_id": bid,
        "repo_commit": commit,
        "delivery_status": STATUS_NOTICE,
        "sections": verified_sections,
        "witness": witness_summary,
        "metadata": meta,
    }

    encoded = canonical_json(payload)
    # 3) Explicit caller-supplied secret check (e.g., master_secret / role tokens).
    folded = encoded.casefold()
    for secret in forbidden_secrets:
        if secret and secret.casefold() in folded:
            raise RelayError(400, "SECRET_LEAK_REFUSED")

    bundle_sha256 = sha256_hex(encoded)
    return {
        "payload": payload,
        "bundle_sha256": bundle_sha256,
    }


def verify_audit_bundle(bundle: dict[str, Any]) -> None:
    """Independently verify a previously exported audit bundle digest."""
    if not isinstance(bundle, dict) or set(bundle) != {"payload", "bundle_sha256"}:
        raise DurableRefused("DURABLE_TAMPER")
    payload = bundle["payload"]
    expected_sha = bundle["bundle_sha256"]
    if not isinstance(payload, dict) or payload.get("schema") != AUDIT_BUNDLE_SCHEMA:
        raise DurableRefused("DURABLE_TAMPER")
    if type(expected_sha) is not str or len(expected_sha) != 64:
        raise DurableRefused("DURABLE_TAMPER")
    actual_sha = sha256_hex(canonical_json(payload))
    if actual_sha != expected_sha:
        raise DurableRefused("DURABLE_TAMPER")


def dumps_audit_bundle(bundle: dict[str, Any]) -> str:
    """Serialize a verified audit bundle as canonical JSON text."""
    verify_audit_bundle(bundle)
    return canonical_json(bundle)


def compute_section_digests(bundle: dict[str, Any]) -> dict[str, str]:
    """Return deterministic SHA-256 digest per section for tamper localization."""
    verify_audit_bundle(bundle)
    sections = bundle["payload"]["sections"]
    return {
        name: sha256_hex(canonical_json(sec_data))
        for name, sec_data in sorted(sections.items())
    }


def export_audit_bundle_file(
    dest_path: str | Any,
    *,
    bundle_id: str,
    repo_commit: str,
    sections: list[AuditSection] | tuple[AuditSection, ...],
    witness: MonotonicSnapshotWitness | None = None,
    expected_witness_checkpoint: WitnessCheckpoint | None = None,
    extra_metadata: dict[str, Any] | None = None,
    forbidden_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Export a canonical SHA-256-verified audit bundle atomically at mode `0600`."""
    from pathlib import Path
    from posix_open_safe import atomic_write_bytes

    bundle = export_audit_bundle(
        bundle_id=bundle_id,
        repo_commit=repo_commit,
        sections=sections,
        witness=witness,
        expected_witness_checkpoint=expected_witness_checkpoint,
        extra_metadata=extra_metadata,
        forbidden_secrets=forbidden_secrets,
    )
    text = dumps_audit_bundle(bundle) + "\n"
    raw = text.encode("ascii")
    target = Path(dest_path)
    atomic_write_bytes(
        target,
        raw,
        mode=0o600,
        refuse_symlink=True,
        fsync_dir_after=True,
    )
    return {
        "path": str(target),
        "bytes": len(raw),
        "bundle_sha256": bundle["bundle_sha256"],
        "file_sha256": sha256_hex(text),
        "section_digests": compute_section_digests(bundle),
    }


def verify_audit_bundle_file(bundle_path: str | Any) -> dict[str, Any]:
    """Read and verify a saved audit bundle file (refuses symlinks/non-regular)."""
    import errno
    import os
    import stat
    from pathlib import Path

    target = Path(bundle_path)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError as exc:
        raise RelayError(404, "AUDIT_BUNDLE_NOT_FOUND") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            raise RelayError(403, "SYMLINK_OR_NON_REGULAR_BUNDLE_REFUSED") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RelayError(403, "SYMLINK_OR_NON_REGULAR_BUNDLE_REFUSED")
        with os.fdopen(fd, "r", encoding="ascii", closefd=False) as fh:
            raw_text = fh.read()
    except UnicodeDecodeError as exc:
        raise DurableRefused("DURABLE_TAMPER") from exc
    finally:
        os.close(fd)
    try:
        bundle = json.loads(raw_text, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, json.JSONDecodeError) as exc:
        raise DurableRefused("DURABLE_TAMPER") from exc
    verify_audit_bundle(bundle)
    return {
        "verified": True,
        "path": str(target),
        "bundle_id": bundle["payload"]["bundle_id"],
        "bundle_sha256": bundle["bundle_sha256"],
        "file_sha256": sha256_hex(raw_text),
        "section_digests": compute_section_digests(bundle),
    }
