"""Read-only redacted operator health report combining key LDW Relay checks.

Combines into a single JSON or compact human-readable table (zero external deps,
zero secrets, no standing listener):
- ``relay_doctor.run_doctor()`` (runtime, module imports, registry, optional store/manifest)
- ``relay_config.load_relay_config().to_safe_dict()``
- Optional ``WebhookDedupeStore.summary()`` (counts only, never IDs or payloads)
- Optional ``DeadLetterQueue.quarantine_summary()``
- Full recursive redaction via ``relay_observability.redact_sensitive()``

Exit codes:
  0  Healthy (and warning-free when --strict is set)
  1  Degraded (or warnings present when --strict is set)
  2  Invalid CLI usage / arguments
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from dead_letter import DeadLetterQueue
from relay_config import ConfigError, load_relay_config
from relay_doctor import run_doctor
from relay_observability import new_correlation_id, redact_sensitive
from webhook_dedupe import WebhookDedupeStore


def build_health_report(
    *,
    store_dir: str | Path | None = None,
    manifest_path: str | Path | None = None,
    manifest_root: str | Path | None = None,
    backup_dir: str | Path | None = None,
    webhook_dedupe_path: str | Path | None = None,
    dlq: DeadLetterQueue | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Assemble a read-only, secret-redacted operator health snapshot."""
    doctor = run_doctor(
        store_dir=Path(store_dir) if store_dir else None,
        manifest_path=Path(manifest_path) if manifest_path else None,
        manifest_root=Path(manifest_root) if manifest_root else None,
        backup_dir=Path(backup_dir) if backup_dir else None,
    )
    correlation_id = doctor.get("correlation_id") or new_correlation_id()

    cfg_status: dict[str, Any]
    try:
        cfg = load_relay_config(env)
        cfg_status = {"ok": True, "values": cfg.to_safe_dict(), "error": None}
    except ConfigError as exc:
        cfg_status = {"ok": False, "values": None, "error": str(exc)}

    dedupe_summary: dict[str, Any] | None = None
    if webhook_dedupe_path is not None:
        dp = Path(webhook_dedupe_path)
        if dp.is_symlink():
            dedupe_summary = {"ok": False, "error": "SYMLINK_REFUSED"}
        elif dp.exists():
            try:
                ds = WebhookDedupeStore(dp)
                dedupe_summary = {"ok": True, **ds.summary()}
            except Exception as exc:  # noqa: BLE001
                dedupe_summary = {"ok": False, "error": type(exc).__name__}
        else:
            dedupe_summary = {"ok": True, "exists": False, "entry_count": 0}

    dlq_summary = dlq.quarantine_summary() if dlq is not None else None

    overall_ok = bool(doctor["ok"]) and bool(cfg_status["ok"])
    if dedupe_summary is not None and not dedupe_summary["ok"]:
        overall_ok = False

    report: dict[str, Any] = {
        "schema_version": "ldw-relay-health-v1",
        "ok": overall_ok,
        "strict_ok": overall_ok and bool(doctor["strict_ok"]),
        "status": "READY_READ_ONLY" if overall_ok else "DEGRADED",
        "generated_at": float(time.time()),
        "correlation_id": correlation_id,
        "wake_authority": "NONE",
        "standing_listener_started": False,
        "doctor": {
            "ok": doctor["ok"],
            "strict_ok": doctor["strict_ok"],
            "loaded_modules": doctor["imports"]["loaded_count"],
            "total_modules": doctor["imports"]["total_count"],
            "registry_bindings": doctor["registry"]["participant_count"],
            "poll_only_ok": not doctor["registry"]["non_poll_only"],
            "wake_none_ok": not doctor["registry"]["wake_enabled"],
            "warnings": doctor["warnings"],
            "store_dir": doctor["store_dir"],
            "manifest": doctor["manifest"],
            "backup_dir": doctor["backup_dir"],
        },
        "config": cfg_status,
        "webhook_dedupe": dedupe_summary,
        "dead_letter": dlq_summary,
    }
    return redact_sensitive(report)


def _format_human(report: dict[str, Any]) -> str:
    doc = report["doctor"]
    cfg = report["config"]
    tag = "[OK]" if report["ok"] else "[ERR]"
    rows: list[tuple[str, str]] = [
        ("Status", f"{tag} {report['status']}"),
        ("Correlation ID", str(report["correlation_id"])),
        (
            "Core Modules",
            f"{doc['loaded_modules']}/{doc['total_modules']} loaded",
        ),
        (
            "Registry",
            f"{doc['registry_bindings']} bindings (poll_only_ok={doc['poll_only_ok']}, wake_none_ok={doc['wake_none_ok']})",
        ),
        (
            "Config",
            "OK" if cfg["ok"] else f"ERROR: {cfg['error']}",
        ),
        ("Wake Authority", str(report["wake_authority"])),
        ("Standing Listener", str(report["standing_listener_started"])),
    ]
    if doc.get("store_dir") is not None:
        sd = doc["store_dir"]
        rows.append(
            (
                "Store Dir",
                f"ok={sd.get('ok')} exists={sd.get('exists')} sqlite={len(sd.get('sqlite_files') or [])} symlinks={len(sd.get('symlinks') or [])}",
            )
        )
    if doc.get("manifest") is not None:
        mf = doc["manifest"]
        if mf.get("error"):
            mf_summary = f"ok={mf.get('ok')} error={mf['error']}"
        else:
            mf_summary = (
                f"ok={mf.get('ok')} missing={len(mf.get('missing') or [])} "
                f"modified={len(mf.get('modified') or [])} "
                f"unexpected={len(mf.get('unexpected') or [])} "
                f"symlinks={len(mf.get('symlinks') or [])}"
            )
        rows.append(("Manifest", mf_summary))
    if doc.get("backup_dir") is not None:
        bd = doc["backup_dir"]
        age = bd.get("latest_age_s")
        age_str = (
            f"{int(age)}s ago"
            if isinstance(age, (int, float)) and not isinstance(age, bool)
            else "n/a"
        )
        bd_summary = (
            f"ok={bd.get('ok')} count={bd.get('backup_count', 0)} "
            f"latest_age={age_str} symlinks={len(bd.get('symlinks') or [])}"
        )
        if bd.get("error"):
            bd_summary += f" error={bd['error']}"
        rows.append(("Backup Dir", bd_summary))
    if report["webhook_dedupe"] is not None:
        wd = report["webhook_dedupe"]
        if wd.get("error"):
            wd_summary = f"ok={wd['ok']} error={wd['error']}"
        else:
            wd_summary = f"ok={wd['ok']} entries={wd.get('entry_count', 'n/a')}"
        rows.append(("Webhook Dedupe", wd_summary))
    if report["dead_letter"] is not None:
        dl = report["dead_letter"]
        counts = dl.get("counts", {})
        rows.append(
            (
                "Dead Letter",
                f"total={counts.get('total', 0)} dead_lettered={counts.get('DEAD_LETTERED', 0)}",
            )
        )

    width = max(len(k) for k, _ in rows)
    lines = ["LDW Relay Health Report", *[f"  {k:<{width}} : {v}" for k, v in rows]]
    for w in doc["warnings"]:
        lines.append(f"  [WARN] {w}")
    if not report["ok"]:
        lines.append("  Hint: Re-run with --format json for full redacted diagnostics.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="health_report",
        description="Read-only redacted operator health report for LDW Chat Relay.",
        epilog=(
            "Exit codes: 0=healthy, 1=degraded (or warnings with --strict), 2=usage error.\n"
            "Examples:\n"
            "  python3 health_report.py --strict\n"
            "  python3 health_report.py --format json --store-dir ./journal"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--store-dir", default=None, help="Optional directory to inspect read-only.")
    parser.add_argument("--manifest", default=None, help="Optional release manifest JSON to verify.")
    parser.add_argument("--manifest-root", default=None, help="Optional root dir for --manifest.")
    parser.add_argument("--check-backup-dir", default=None, help="Optional backup directory to inspect read-only.")
    parser.add_argument("--webhook-dedupe", default=None, help="Optional webhook dedupe JSON path.")
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Emit redacted JSON output (alias for --format json).")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero on warnings.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = build_health_report(
        store_dir=args.store_dir,
        manifest_path=args.manifest,
        manifest_root=args.manifest_root,
        backup_dir=args.check_backup_dir,
        webhook_dedupe_path=args.webhook_dedupe,
    )
    use_json = bool(args.json) or args.format == "json"
    if use_json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_human(report))
    if args.strict:
        return 0 if report["strict_ok"] else 1
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
