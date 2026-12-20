"""Opt-in zero-dependency CLI for `UnifiedRelayStore` parity and integrity checks.

Subcommands:
  verify-parity     Compare legacy `journal.sqlite` and/or `stage2_messenger.sqlite`
                    row counts against an opt-in unified store (read-only; never
                    mutates or deletes legacy files).
  verify-integrity  Verify HMAC-SHA256 snapshot seal (and optional witness file).
  status            Print unified store sequence number and per-table counts.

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

from snapshot_witness import FileBackedSnapshotWitness
from unified_store import (
    UNIFIED_STORE_OPT_IN,
    UnifiedRelayStore,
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


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True, ensure_ascii=True))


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
    _emit({"ok": bool(report["parity_ok"]), "report": report})
    return 0 if report["parity_ok"] else 1


def _cmd_verify_integrity(args: argparse.Namespace) -> int:
    store = _open_store(args)
    try:
        result = store.verify_integrity()
    finally:
        store.close()
    _emit({"ok": bool(result["verified"]), "integrity": result})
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
            "schema_version": snap["schema_version"],
            "seq": snap["seq"],
            "table_counts": counts,
            "total_records": sum(counts.values()),
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unified_store_cli",
        description="Opt-in read-only parity and integrity CLI for UnifiedRelayStore.",
    )
    parser.add_argument("--opt-in", default="", help=f"Must equal {UNIFIED_STORE_OPT_IN}.")
    parser.add_argument("--synthetic-dev-key", action="store_true")
    parser.add_argument("--unified-dir", required=True)
    parser.add_argument("--filename", default="unified_relay.sqlite")
    parser.add_argument("--witness-file", default=None)

    sub = parser.add_subparsers(dest="command", required=True)

    p_parity = sub.add_parser("verify-parity", help="Read-only parity check vs legacy SQLite files")
    p_parity.add_argument("--legacy-journal", default=None)
    p_parity.add_argument("--legacy-stage2", default=None)
    p_parity.set_defaults(func=_cmd_verify_parity)

    p_int = sub.add_parser("verify-integrity", help="Verify HMAC snapshot seal (and optional witness)")
    p_int.set_defaults(func=_cmd_verify_integrity)

    p_stat = sub.add_parser("status", help="Show schema version, seq, and per-table record counts")
    p_stat.set_defaults(func=_cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
