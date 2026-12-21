"""Opt-in zero-dependency CLI for `UnifiedRelayStore` parity and integrity checks.

Subcommands:
  verify-parity     Compare legacy `journal.sqlite` and/or `stage2_messenger.sqlite`
                    row counts against an opt-in unified store (read-only; never
                    mutates or deletes legacy files).
  verify-integrity  Verify HMAC-SHA256 snapshot seal (and optional witness file).
  status            Print unified store sequence number and per-table counts.
  compact           Run VACUUM + integrity_check + sidecar/HMAC/witness checks.
  backup            Create a compacted 0600 backup via SQLite VACUUM INTO ?.
  verify-restore    Restore backup into isolated temp dir and verify integrity/seal.

Safety:
- Requires explicit `--opt-in LDW_UNIFIED_STORE_OPT_IN_V1`.
- Never prints master secrets.
- Always closes SQLite connections cleanly.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from relay_observability import new_correlation_id
from snapshot_witness import FileBackedSnapshotWitness
from unified_store import (
    UNIFIED_STORE_OPT_IN,
    UnifiedRelayStore,
    verify_backup_restore_drill,
    verify_legacy_parity,
)

_SYNTHETIC_DEV_KEY = b"ldw-unified-cli-synthetic-dev-only-key-32b"


def _resolve_secret(args: argparse.Namespace) -> bytes:
    env_val = os.environ.get("LDW_RELAY_MASTER_SECRET")
    if env_val:
        return env_val.encode("utf-8")
    if getattr(args, "synthetic_dev_key", False):
        return _SYNTHETIC_DEV_KEY
    raise SystemExit(
        "Set LDW_RELAY_MASTER_SECRET or pass --synthetic-dev-key for synthetic local runs."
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
        print(json.dumps(out, sort_keys=True, ensure_ascii=True))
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


    p_restore = sub.add_parser("verify-restore", help="Isolated backup restore verification drill")
    p_restore.add_argument("--backup", required=True)
    p_restore.add_argument("--dedupe-state", default=None)
    p_restore.set_defaults(func=_cmd_verify_restore)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
