"""Opt-in zero-dependency CLI for `UnifiedRelayStore` parity and integrity checks.

Subcommands:
  verify-parity     Compare legacy `journal.sqlite` and/or `stage2_messenger.sqlite`
                    row counts against an opt-in unified store (read-only; never
                    mutates or deletes legacy files).
  verify-integrity  Verify HMAC-SHA256 snapshot seal (and optional witness file).
  status            Print unified store sequence number and per-table counts.
  compact           Run VACUUM + integrity_check + sidecar/HMAC/witness checks.
  backup            Create a compacted 0600 backup via SQLite VACUUM INTO ?.
  backup-rotate     Create verified ISO-timestamped backup and prune old snapshots.
  verify-restore    Restore backup into isolated temp dir and verify integrity/seal.
  export-audit      Export HMAC-verified canonical 0600 SHA-256 audit bundle JSON.
  verify-audit      Verify a previously exported audit bundle JSON file.

Safety:
- Requires explicit `--opt-in LDW_UNIFIED_STORE_OPT_IN_V1`.
- Never prints master secrets.
- Always closes SQLite connections cleanly.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from audit_export import AuditSection, export_audit_bundle_file, verify_audit_bundle_file
from relay import RelayError
from relay_common import verify_snapshot
from relay_observability import new_correlation_id
from release_manifest import generate_manifest
from snapshot_witness import FileBackedSnapshotWitness
from unified_store import (
    _UNIFIED_SNAPSHOT_DOMAIN,
    UNIFIED_STORE_OPT_IN,
    UnifiedRelayStore,
    verify_backup_restore_drill,
    verify_legacy_parity,
)

_BACKUP_NAME_RE = re.compile(r"^relay-backup-[0-9]{8}T[0-9]{6}(?:-[0-9]+)?Z\.sqlite$")

_SYNTHETIC_DEV_KEY = b"ldw-unified-cli-synthetic-dev-only-key-32b"


def _resolve_secret(args: argparse.Namespace) -> bytes:
    env_val = os.environ.get("RELAY_MASTER_SECRET")
    if env_val:
        return env_val.encode("utf-8")
    if getattr(args, "synthetic_dev_key", False):
        return _SYNTHETIC_DEV_KEY
    raise SystemExit(
        "Set RELAY_MASTER_SECRET or pass --synthetic-dev-key for synthetic local runs."
    )


def _format_table(payload: dict[str, Any]) -> str:
    ok = bool(payload.get("ok"))
    tag = "[OK]" if ok else "[ERR]"
    rows: list[tuple[str, str]] = [
        ("Status", f"{tag} {'PASS' if ok else 'FAIL'}"),
        ("Correlation ID", str(payload.get("correlation_id", ""))),
    ]
    if "command" in payload:
        rows.append(("Command", str(payload["command"])))
    if "schema_version" in payload:
        rows.append(("Schema Version", str(payload["schema_version"])))
    if "seq" in payload:
        rows.append(("Sequence", str(payload["seq"])))
    if "total_records" in payload:
        rows.append(("Total Records", str(payload["total_records"])))
    if isinstance(payload.get("table_counts"), dict):
        counts_str = ", ".join(f"{k}={v}" for k, v in sorted(payload["table_counts"].items()))
        rows.append(("Table Counts", counts_str or "none"))
    if isinstance(payload.get("report"), dict):
        rep = payload["report"]
        rows.append(("Parity OK", str(bool(rep.get("parity_ok")))))
    if isinstance(payload.get("integrity"), dict):
        ig = payload["integrity"]
        rows.append(("Verified", str(bool(ig.get("verified")))))
    if isinstance(payload.get("compact"), dict):
        cp = payload["compact"]
        rows.append(("Integrity OK", str(bool(cp.get("integrity_ok")))))
        rows.append(("Verified", str(bool(cp.get("verified")))))
    if isinstance(payload.get("backup"), dict):
        bk = payload["backup"]
        rows.append(("Integrity OK", str(bool(bk.get("integrity_ok")))))
        if bk.get("mode_octal"):
            rows.append(("Backup Mode", str(bk["mode_octal"])))
    if isinstance(payload.get("restore_drill"), dict):
        rd = payload["restore_drill"]
        rows.append(("Restore OK", str(bool(rd.get("ok")))))
        if "dedupe_verified" in rd:
            rows.append(("Dedupe Verified", str(bool(rd["dedupe_verified"]))))
    if isinstance(payload.get("rotation"), dict):
        rot = payload["rotation"]
        rows.append(("Created", str(rot.get("created_name", ""))))
        rows.append(("Quick Check", str(rot.get("quick_check", ""))))
        rows.append(("Retained", str(len(rot.get("retained", [])))))
        rows.append(("Pruned", str(len(rot.get("pruned", [])))))
    if isinstance(payload.get("audit"), dict):
        au = payload["audit"]
        if "bundle_sha256" in au:
            rows.append(("Bundle SHA256", str(au["bundle_sha256"])[:16] + "..."))
        if "verified" in au:
            rows.append(("Audit Verified", str(bool(au["verified"]))))
        if "bytes" in au:
            rows.append(("Bytes", str(au["bytes"])))
        if "manifest_sha256" in au:
            rows.append(("Manifest SHA256", str(au["manifest_sha256"])[:16] + "..."))
    width = max(len(k) for k, _ in rows)
    lines = ["LDW Relay Unified Store CLI", *[f"  {k:<{width}} : {v}" for k, v in rows]]
    if not ok:
        lines.append("  Hint: Re-run with --format json for full redacted diagnostics.")
    return "\n".join(lines)


def _emit(
    payload: dict[str, Any],
    correlation_id: str | None = None,
    *,
    use_json: bool = True,
) -> None:
    out = dict(payload)
    out.setdefault("correlation_id", correlation_id or new_correlation_id())
    if use_json:
        print(json.dumps(out, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_table(out))


def _open_store(args: argparse.Namespace) -> UnifiedRelayStore:
    secret = _resolve_secret(args)
    witness = FileBackedSnapshotWitness(Path(args.witness_file)) if args.witness_file else None
    return UnifiedRelayStore(
        Path(args.unified_dir),
        secret,
        opt_in=args.opt_in,
        filename=args.filename,
        witness=witness,
    )


def _cmd_verify_parity(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        report = verify_legacy_parity(
            legacy_journal_path=Path(args.legacy_journal) if args.legacy_journal else None,
            legacy_stage2_path=Path(args.legacy_stage2) if args.legacy_stage2 else None,
            unified_store=store,
        )
    finally:
        store.close()
    _emit({"ok": bool(report["parity_ok"]), "command": "verify-parity", "report": report}, use_json=_use_json(args))
    return 0 if report["parity_ok"] else 1


def _cmd_verify_integrity(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        result = store.verify_integrity()
    finally:
        store.close()
    _emit({"ok": bool(result["verified"]), "command": "verify-integrity", "integrity": result}, use_json=_use_json(args))
    return 0 if result["verified"] else 1


def _cmd_status(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        snap = store.snapshot()
        counts = {tbl: len(rows) for tbl, rows in sorted(snap["tables"].items())}
    finally:
        store.close()
    _emit(
        {
            "ok": True,
            "command": "status",
            "schema_version": snap["schema_version"],
            "seq": snap["seq"],
            "table_counts": counts,
            "total_records": sum(counts.values()),
        },
        use_json=_use_json(args),
    )
    return 0




def _cmd_compact(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        result = store.compact_and_verify()
    finally:
        store.close()
    _emit({"ok": bool(result["integrity_ok"] and result["verified"]), "command": "compact", "compact": result}, use_json=_use_json(args))
    return 0 if result["integrity_ok"] and result["verified"] else 1


def _cmd_backup(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        result = store.backup_to(Path(args.dest))
    finally:
        store.close()
    _emit({"ok": bool(result["integrity_ok"]), "command": "backup", "backup": result}, use_json=_use_json(args))
    return 0 if result["integrity_ok"] else 1



def _cmd_verify_restore(args: argparse.Namespace) -> int:
    secret = _resolve_secret(args)
    result = verify_backup_restore_drill(
        Path(args.backup),
        secret,
        opt_in=args.opt_in,
        witness_path=Path(args.witness_file) if args.witness_file else None,
        dedupe_state_path=Path(args.dedupe_state) if args.dedupe_state else None,
    )
    _emit({"ok": bool(result["ok"]), "command": "verify-restore", "restore_drill": result}, use_json=_use_json(args))
    return 0 if result["ok"] else 1


def _quick_check_readonly(sqlite_path: Path) -> str:
    if sqlite_path.is_symlink():
        raise RelayError(403, "SYMLINK_BACKUP_REFUSED")
    uri = f"file:{quote(str(sqlite_path.resolve()))}?mode=ro&cache=private"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        conn.execute("PRAGMA query_only=ON;")
        row = conn.execute("PRAGMA quick_check;").fetchone()
        return str(row[0]) if row else "unknown"
    finally:
        conn.close()


def _cmd_backup_rotate(args: argparse.Namespace) -> int:
    keep = int(args.keep)
    if keep < 1:
        raise RelayError(400, "INVALID_KEEP_COUNT")
    backup_dir = Path(args.backup_dir)
    if backup_dir.is_symlink():
        raise RelayError(403, "SYMLINK_BACKUP_DIR_REFUSED")
    backup_dir.mkdir(parents=True, exist_ok=True)
    if backup_dir.is_symlink() or not backup_dir.is_dir():
        raise RelayError(403, "SYMLINK_BACKUP_DIR_REFUSED")
    if os.name == "posix":
        os.chmod(backup_dir, 0o700)

    stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%S")
    dest = backup_dir / f"relay-backup-{stamp}Z.sqlite"
    suffix = 1
    while dest.exists() or dest.is_symlink():
        dest = backup_dir / f"relay-backup-{stamp}-{suffix}Z.sqlite"
        suffix += 1

    store = _open_store(args)
    try:
        bk = store.backup_to(dest)
    finally:
        store.close()

    quick_check = _quick_check_readonly(dest)
    verified = bool(bk.get("integrity_ok")) and quick_check == "ok"
    pruned: list[str] = []
    candidates = sorted(
        (
            p for p in backup_dir.iterdir()
            if p.is_file() and not p.is_symlink() and _BACKUP_NAME_RE.match(p.name)
        ),
        key=lambda p: p.name,
    )
    retained = [p.name for p in candidates]
    if verified and len(candidates) > keep:
        to_prune = candidates[:-keep]
        for old_file in to_prune:
            old_file.unlink()
            pruned.append(old_file.name)
        retained = [p.name for p in candidates[-keep:]]

    _emit(
        {
            "ok": verified,
            "command": "backup-rotate",
            "rotation": {
                "created_name": dest.name,
                "created_path": str(dest),
                "mode_octal": bk.get("mode_octal"),
                "quick_check": quick_check,
                "keep": keep,
                "retained": retained,
                "pruned": pruned,
            },
        },
        use_json=_use_json(args),
    )
    return 0 if verified else 1


def _cmd_export_audit(args: argparse.Namespace) -> int:
    store = _open_store(args)
    witness = FileBackedSnapshotWitness(Path(args.witness_file)) if args.witness_file else None
    try:
        snap = store.snapshot()
        mac = store.snapshot_mac()
        mac_key = store._mac_key
    finally:
        store.close()
    secret = _resolve_secret(args)
    section = AuditSection(
        name="unified_store",
        snapshot=snap,
        mac=mac,
        verifier=lambda m, s: verify_snapshot(mac_key, _UNIFIED_SNAPSHOT_DOMAIN, m, s),
    )
    extra_meta: dict[str, Any] | None = None
    manifest_summary: dict[str, Any] | None = None
    if getattr(args, "include_manifest", False):
        manifest_root = Path(args.manifest_root) if args.manifest_root else Path(__file__).resolve().parent
        manifest = generate_manifest(manifest_root)
        manifest_summary = {
            "schema": manifest["schema"],
            "file_count": manifest["file_count"],
            "total_bytes": manifest["total_bytes"],
            "manifest_sha256": manifest["manifest_sha256"],
        }
        extra_meta = {"release_manifest": manifest_summary}
    result = export_audit_bundle_file(
        Path(args.dest),
        bundle_id=args.bundle_id,
        repo_commit=args.repo_commit,
        sections=[section],
        witness=witness,
        extra_metadata=extra_meta,
        forbidden_secrets=(secret.decode("utf-8", errors="ignore"),),
    )
    if manifest_summary is not None:
        result["manifest_sha256"] = manifest_summary["manifest_sha256"]
        result["manifest_file_count"] = manifest_summary["file_count"]
    _emit(
        {"ok": True, "command": "export-audit", "audit": result},
        use_json=_use_json(args),
    )
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    result = verify_audit_bundle_file(Path(args.bundle))
    _emit(
        {"ok": bool(result.get("verified")), "command": "verify-audit", "audit": result},
        use_json=_use_json(args),
    )
    return 0 if result.get("verified") else 1


def _use_json(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "json", False)) or getattr(args, "format", "json") == "json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unified_store_cli",
        description="Opt-in read-only parity and integrity CLI for UnifiedRelayStore.",
        epilog=(
            "Exit codes: 0=verified/ok, 1=check failed, 2=usage error.\n"
            "Examples:\n"
            "  python3 unified_store_cli.py --opt-in LDW_UNIFIED_STORE_OPT_IN_V1 --unified-dir ./u --synthetic-dev-key status\n"
            "  python3 unified_store_cli.py --format table --opt-in LDW_UNIFIED_STORE_OPT_IN_V1 --unified-dir ./u --synthetic-dev-key verify-integrity"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--opt-in", default="", help=f"Must equal {UNIFIED_STORE_OPT_IN}.")
    parser.add_argument("--synthetic-dev-key", action="store_true")
    parser.add_argument("--unified-dir", required=True)
    parser.add_argument("--filename", default="unified_relay.sqlite")
    parser.add_argument("--witness-file", default=None)
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")

    sub = parser.add_subparsers(dest="command", required=True)

    p_parity = sub.add_parser("verify-parity", help="Read-only parity check vs legacy SQLite files")
    p_parity.add_argument("--legacy-journal", default=None)
    p_parity.add_argument("--legacy-stage2", default=None)
    p_parity.set_defaults(func=_cmd_verify_parity)

    p_int = sub.add_parser("verify-integrity", help="Verify HMAC snapshot seal (and optional witness)")
    p_int.set_defaults(func=_cmd_verify_integrity)

    p_stat = sub.add_parser("status", help="Show schema version, seq, and per-table record counts")
    p_stat.set_defaults(func=_cmd_status)

    p_compact = sub.add_parser("compact", help="Compact and verify UnifiedRelayStore")
    p_compact.set_defaults(func=_cmd_compact)

    p_backup = sub.add_parser("backup", help="Create compacted 0600 backup via VACUUM INTO")
    p_backup.add_argument("--dest", required=True)
    p_backup.set_defaults(func=_cmd_backup)


    p_rot = sub.add_parser("backup-rotate", help="Create verified ISO-timestamped backup and prune old snapshots")
    p_rot.add_argument("--backup-dir", required=True)
    p_rot.add_argument("--keep", type=int, default=7, help="Number of newest verified snapshots to keep (default: 7).")
    p_rot.set_defaults(func=_cmd_backup_rotate)

    p_restore = sub.add_parser("verify-restore", help="Isolated backup restore verification drill")
    p_restore.add_argument("--backup", required=True)
    p_restore.add_argument("--dedupe-state", default=None)
    p_restore.set_defaults(func=_cmd_verify_restore)

    p_exp = sub.add_parser("export-audit", help="Export HMAC-verified canonical 0600 SHA-256 audit bundle JSON")
    p_exp.add_argument("--dest", required=True)
    p_exp.add_argument("--bundle-id", required=True)
    p_exp.add_argument("--repo-commit", required=True)
    p_exp.add_argument(
        "--include-manifest",
        action="store_true",
        help="Embed SHA-256 release manifest summary in bundle metadata.",
    )
    p_exp.add_argument(
        "--manifest-root",
        default=None,
        help="Directory to hash when --include-manifest is set (default: chat-relay/).",
    )
    p_exp.set_defaults(func=_cmd_export_audit)

    p_vaud = sub.add_parser("verify-audit", help="Verify a saved audit bundle JSON file")
    p_vaud.add_argument("--bundle", required=True)
    p_vaud.set_defaults(func=_cmd_verify_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
