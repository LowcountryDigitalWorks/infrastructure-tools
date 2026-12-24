"""Read-only zero-dependency diagnostics (`doctor`) CLI for LDW Chat Relay.

Checks runtime health without mutating state, printing secrets, or starting
any standing listener:
- Python & SQLite runtime versions and hardening PRAGMA support.
- POSIX `O_NOFOLLOW` / `open_safe_dir` availability.
- Import integrity of all core `chat-relay` stdlib modules (`29/29`).
- Strict `LDW_RELAY_*` config validation (`relay_config.load_relay_config()`).
- Stage 3 registry guardrails (all admitted participants `poll_only` /
  `wake_authority == "NONE"`, including lifted `muse`/`vesper` and `codex`).
- Optional `--store-dir` read-only inventory (permissions, symlinks, SQLite
  files and journal/WAL/SHM sidecars, persistent `.lock` files, `signal.json`
  mode, and read-only `PRAGMA quick_check;`).

Usage:
    python3 chat-relay/relay_doctor.py [--store-dir DIR] [--json] [--strict]
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import sqlite3
import stat
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from posix_open_safe import supports_posix_nofollow
from relay_config import ConfigError, load_relay_config
from relay_observability import new_correlation_id, redact_sensitive
from release_manifest import ManifestError, load_manifest_file, verify_manifest
from stage3_adapters import EXCLUDED_PRINCIPALS, default_participant_registry

CORE_MODULES = (
    "relay",
    "relay_common",
    "durable_mailbox",
    "stage2_messenger",
    "stage3_adapters",
    "stage4_triggers",
    "stage5_continuity",
    "snapshot_witness",
    "audit_export",
    "dead_letter",
    "policy_engine",
    "surface_contracts",
    "posix_open_safe",
    "unified_store",
    "relay_cli",
    "web_inbox_v0",
    "event_signal",
    "frontdoor_bearer",
    "relay_observability",
    "webhook_verify",
    "relay_config",
    "release_manifest",
    "webhook_dedupe",
    "webhook_pipeline",
    "bench_hot_paths",
    "health_report",
    "cf_signal_client",
    "relay_server",
    "relay_tokens",
)

SQLITE_DB_SUFFIXES = (".sqlite", ".sqlite3", ".db")
SQLITE_SIDECAR_SUFFIXES = SQLITE_DB_SUFFIXES + ("-journal", "-wal", "-shm")


def check_runtime() -> dict[str, Any]:
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 11)
    pragmas: dict[str, Any] = {}
    sqlite_ok = True
    conn = sqlite3.connect(":memory:")
    try:
        jmode = conn.execute("PRAGMA journal_mode=DELETE;").fetchone()
        pragmas["journal_mode_delete"] = jmode[0] if jmode else None
        conn.execute("PRAGMA trusted_schema=OFF;")
        pragmas["trusted_schema_off"] = True
        conn.execute("PRAGMA foreign_keys=ON;")
        pragmas["foreign_keys_on"] = True
    except sqlite3.Error as exc:
        sqlite_ok = False
        pragmas["error"] = str(exc)
    finally:
        conn.close()

    return {
        "ok": py_ok and sqlite_ok,
        "python_version": py_ver,
        "python_supported": py_ok,
        "python_314_resource_warning_strict": sys.version_info >= (3, 14),
        "sqlite_version": sqlite3.sqlite_version,
        "sqlite_pragmas": pragmas,
        "os_name": os.name,
        "posix_nofollow_supported": supports_posix_nofollow(),
        "posix_dir_fsync_available": supports_posix_nofollow(),
    }


def check_config() -> dict[str, Any]:
    try:
        cfg = load_relay_config()
    except ConfigError as exc:
        return {"ok": False, "error": str(exc), "effective": None}
    return {"ok": True, "error": None, "effective": cfg.to_safe_dict()}


def check_imports(modules: tuple[str, ...] = CORE_MODULES) -> dict[str, Any]:
    failures: dict[str, str] = {}
    loaded: list[str] = []
    for mod in modules:
        try:
            importlib.import_module(mod)
            loaded.append(mod)
        except Exception as exc:  # pragma: no cover - exercised by unit test mock
            failures[mod] = f"{type(exc).__name__}: {exc}"
    return {
        "ok": len(failures) == 0,
        "loaded_count": len(loaded),
        "total_count": len(modules),
        "failures": failures,
    }


def check_registry() -> dict[str, Any]:
    reg = default_participant_registry()
    non_poll_only: list[str] = []
    wake_enabled: list[str] = []
    excluded_present: list[str] = []
    for pid, binding in sorted(reg.items()):
        if binding.excluded:
            excluded_present.append(pid)
            continue
        if binding.adapter_mode != "poll_only":
            non_poll_only.append(pid)
        if binding.wake_authority != "NONE":
            wake_enabled.append(pid)
    ok = not non_poll_only and not wake_enabled
    return {
        "ok": ok,
        "participant_count": len(reg),
        "non_poll_only": non_poll_only,
        "wake_enabled": wake_enabled,
        "excluded_principals": sorted(EXCLUDED_PRINCIPALS),
        "excluded_records_in_registry": excluded_present,
    }


def _quick_check_sqlite_ro(path: Path) -> str:
    try:
        uri = f"file:{quote(str(path.resolve()))}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    except (OSError, sqlite3.Error) as exc:
        return f"error:{type(exc).__name__}"
    try:
        row = conn.execute("PRAGMA quick_check;").fetchone()
        return str(row[0]) if row else "empty"
    except sqlite3.Error as exc:
        return f"error:{type(exc).__name__}"
    finally:
        conn.close()


def inspect_store_dir(store_dir: Path) -> dict[str, Any]:
    warnings: list[str] = []
    if store_dir.is_symlink() and not store_dir.exists():
        return {
            "ok": False,
            "exists": False,
            "path": str(store_dir),
            "warnings": ["store_dir is a broken symlink"],
            "sqlite_files": [],
            "sqlite_quick_check": {},
            "lock_files": [],
            "signal_mode_octal": None,
            "symlinks": [store_dir.name],
            "mode_octal": None,
        }
    if not store_dir.exists():
        return {
            "ok": False,
            "exists": False,
            "path": str(store_dir),
            "warnings": ["store_dir does not exist"],
            "sqlite_files": [],
            "sqlite_quick_check": {},
            "lock_files": [],
            "signal_mode_octal": None,
            "symlinks": [],
            "mode_octal": None,
        }
    if store_dir.is_symlink():
        warnings.append("store_dir itself is a symlink")
    if not store_dir.is_dir():
        return {
            "ok": False,
            "exists": True,
            "path": str(store_dir),
            "warnings": ["store_dir is not a directory"],
            "sqlite_files": [],
            "sqlite_quick_check": {},
            "lock_files": [],
            "signal_mode_octal": None,
            "symlinks": [],
            "mode_octal": None,
        }
    mode_octal: str | None = None
    if os.name == "posix":
        st = os.lstat(store_dir)
        perms = stat.S_IMODE(st.st_mode)
        mode_octal = oct(perms)
        if perms & (stat.S_IRWXG | stat.S_IRWXO):
            warnings.append(f"store_dir permissions {mode_octal} allow group/other access (recommend 0o700)")
    sqlite_files: list[str] = []
    sqlite_quick_check: dict[str, str] = {}
    lock_files: list[str] = []
    signal_mode_octal: str | None = None
    symlinks: list[str] = []
    for entry in sorted(store_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            symlinks.append(entry.name)
            warnings.append(f"symlink present inside store_dir: {entry.name}")
            continue
        if entry.name.endswith(".lock"):
            lock_files.append(entry.name)
        if entry.name == "signal.json" and os.name == "posix":
            sst = os.lstat(entry)
            sperms = stat.S_IMODE(sst.st_mode)
            signal_mode_octal = oct(sperms)
            if sperms & stat.S_IWOTH:
                warnings.append(f"signal.json permissions {signal_mode_octal} are world-writable")
        if any(entry.name.endswith(sfx) for sfx in SQLITE_SIDECAR_SUFFIXES):
            sqlite_files.append(entry.name)
            if entry.name.endswith(("-wal", "-shm", "-journal")):
                warnings.append(f"SQLite sidecar present: {entry.name}")
            elif any(entry.name.endswith(sfx) for sfx in SQLITE_DB_SUFFIXES):
                est = entry.lstat()
                if stat.S_ISREG(est.st_mode) and est.st_size > 0:
                    res = _quick_check_sqlite_ro(entry)
                    sqlite_quick_check[entry.name] = res
                    if res != "ok":
                        warnings.append(f"SQLite quick_check failed for {entry.name}: {res}")
    ok = not symlinks and not any("quick_check failed" in w for w in warnings) and (not warnings if os.name == "posix" else True)
    return {
        "ok": ok,
        "exists": True,
        "path": str(store_dir),
        "mode_octal": mode_octal,
        "sqlite_files": sqlite_files,
        "sqlite_quick_check": sqlite_quick_check,
        "lock_files": lock_files,
        "signal_mode_octal": signal_mode_octal,
        "symlinks": symlinks,
        "warnings": warnings,
    }


def check_manifest(manifest_path: Path, *, manifest_root: Path | None = None) -> dict[str, Any]:
    target_root = manifest_root if manifest_root is not None else Path(__file__).resolve().parent
    try:
        manifest = load_manifest_file(manifest_path)
        res = verify_manifest(target_root, manifest)
    except (ManifestError, OSError, ValueError) as exc:
        return {"ok": False, "path": str(manifest_path), "root": str(target_root), "error": str(exc)}
    return {
        "ok": bool(res.get("ok")),
        "path": str(manifest_path),
        "root": str(target_root),
        "error": None,
        "missing": res.get("missing", []),
        "modified": res.get("modified", []),
        "unexpected": res.get("unexpected", []),
        "symlinks": res.get("symlinks", []),
    }


def inspect_backup_dir(backup_dir: Path, *, now: float | None = None) -> dict[str, Any]:
    """Read-only inspection of a backup directory (rejects symlinks and non-dirs)."""
    warnings: list[str] = []
    if backup_dir.is_symlink():
        return {
            "ok": False,
            "exists": backup_dir.exists(),
            "path": str(backup_dir),
            "error": "SYMLINK_REFUSED",
            "backup_count": 0,
            "latest_file": None,
            "latest_age_s": None,
            "latest_size_bytes": None,
            "total_size_bytes": 0,
            "symlinks": [backup_dir.name],
            "warnings": ["backup_dir is a symlink (refused)"],
        }
    if not backup_dir.exists():
        return {
            "ok": False,
            "exists": False,
            "path": str(backup_dir),
            "error": "MISSING",
            "backup_count": 0,
            "latest_file": None,
            "latest_age_s": None,
            "latest_size_bytes": None,
            "total_size_bytes": 0,
            "symlinks": [],
            "warnings": ["backup_dir does not exist"],
        }
    if not backup_dir.is_dir():
        return {
            "ok": False,
            "exists": True,
            "path": str(backup_dir),
            "error": "NOT_A_DIRECTORY",
            "backup_count": 0,
            "latest_file": None,
            "latest_age_s": None,
            "latest_size_bytes": None,
            "total_size_bytes": 0,
            "symlinks": [],
            "warnings": ["backup_dir is not a directory"],
        }
    ref_now = time.time() if now is None else float(now)
    symlinks: list[str] = []
    backup_count = 0
    total_size = 0
    latest_mtime: float | None = None
    latest_file: str | None = None
    latest_size: int | None = None
    for entry in sorted(backup_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            symlinks.append(entry.name)
            warnings.append(f"symlink present inside backup_dir: {entry.name}")
            continue
        est = entry.lstat()
        if not stat.S_ISREG(est.st_mode):
            continue
        backup_count += 1
        total_size += int(est.st_size)
        if latest_mtime is None or est.st_mtime > latest_mtime:
            latest_mtime = float(est.st_mtime)
            latest_file = entry.name
            latest_size = int(est.st_size)
    if backup_count == 0:
        warnings.append("backup_dir contains no backup files")
    latest_age_s = round(max(0.0, ref_now - latest_mtime), 3) if latest_mtime is not None else None
    ok = not symlinks
    return {
        "ok": ok,
        "exists": True,
        "path": str(backup_dir),
        "error": "SYMLINK_IN_BACKUP_DIR" if symlinks else None,
        "backup_count": backup_count,
        "latest_file": latest_file,
        "latest_age_s": latest_age_s,
        "latest_size_bytes": latest_size,
        "total_size_bytes": total_size,
        "symlinks": symlinks,
        "warnings": warnings,
    }


def run_doctor(
    *,
    store_dir: Path | None = None,
    manifest_path: Path | None = None,
    manifest_root: Path | None = None,
    backup_dir: Path | None = None,
) -> dict[str, Any]:
    correlation_id = new_correlation_id()
    runtime = check_runtime()
    imports = check_imports()
    config = check_config()
    registry = check_registry()
    store = inspect_store_dir(store_dir) if store_dir is not None else None
    manifest = (
        check_manifest(manifest_path, manifest_root=manifest_root)
        if manifest_path is not None
        else None
    )
    backup = inspect_backup_dir(backup_dir) if backup_dir is not None else None
    checks_ok = runtime["ok"] and imports["ok"] and config["ok"] and registry["ok"]
    warnings: list[str] = []
    if store is not None:
        warnings.extend(store["warnings"])
        if not store["exists"]:
            checks_ok = False
        elif store["symlinks"]:
            checks_ok = False
        elif any("quick_check failed" in w or "not a directory" in w for w in store["warnings"]):
            checks_ok = False
    if manifest is not None and not manifest["ok"]:
        checks_ok = False
    if backup is not None:
        warnings.extend(backup["warnings"])
        if not backup["ok"]:
            checks_ok = False
    return {
        "ok": checks_ok,
        "strict_ok": checks_ok and not warnings,
        "correlation_id": correlation_id,
        "mode": "read_only_doctor",
        "standing_listener_started": False,
        "warnings": warnings,
        "runtime": runtime,
        "imports": imports,
        "config": config,
        "registry": registry,
        "store_dir": store,
        "manifest": manifest,
        "backup_dir": backup,
    }


def _format_human(report: dict[str, Any]) -> str:
    rt = report["runtime"]
    imp = report["imports"]
    cfg = report["config"]
    reg = report["registry"]
    tag = "[OK]" if report["ok"] else "[ERR]"
    rows: list[tuple[str, str]] = [
        ("Status", f"{tag} {'OK' if report['ok'] else 'FAIL'} (read-only, no listener started)"),
        ("Correlation ID", str(report["correlation_id"])),
        (
            "Runtime",
            f"Python {rt['python_version']} | SQLite {rt['sqlite_version']} | O_NOFOLLOW={rt['posix_nofollow_supported']}",
        ),
        ("Imports", f"{imp['loaded_count']}/{imp['total_count']} core modules loaded"),
        ("Config", "OK" if cfg["ok"] else f"ERROR: {cfg['error']}"),
        (
            "Registry",
            f"{reg['participant_count']} bindings | poll_only_ok={not reg['non_poll_only']} | wake_none_ok={not reg['wake_enabled']}",
        ),
    ]
    if report["store_dir"] is not None:
        sd = report["store_dir"]
        rows.append(
            (
                "Store Dir",
                f"exists={sd['exists']} mode={sd['mode_octal']} "
                f"sqlite_files={len(sd['sqlite_files'])} locks={len(sd['lock_files'])} "
                f"signal_mode={sd['signal_mode_octal']} symlinks={len(sd['symlinks'])}",
            )
        )
    if report.get("manifest") is not None:
        mf = report["manifest"]
        rows.append(
            (
                "Manifest",
                f"ok={mf['ok']} path={mf['path']}"
                + (f" ({mf['error']})" if mf.get("error") else ""),
            )
        )
    if report.get("backup_dir") is not None:
        bd = report["backup_dir"]
        age_s = f"{bd['latest_age_s']:.1f}s" if bd.get("latest_age_s") is not None else "n/a"
        size_b = f"{bd['latest_size_bytes']}B" if bd.get("latest_size_bytes") is not None else "n/a"
        rows.append(
            (
                "Backup Dir",
                f"ok={bd['ok']} count={bd['backup_count']} latest_age={age_s} "
                f"latest_size={size_b} total={bd['total_size_bytes']}B"
                + (f" ({bd['error']})" if bd.get("error") else ""),
            )
        )
    width = max(len(k) for k, _ in rows)
    lines = ["LDW Relay Doctor", *[f"  {k:<{width}} : {v}" for k, v in rows]]
    for w in report["warnings"]:
        lines.append(f"  [WARN] {w}")
    for mod, err in sorted(imp["failures"].items()):
        lines.append(f"  [ERR] import {mod}: {err}")
    if not report["ok"] or report["warnings"]:
        lines.append("  Hint: Re-run with --format json for full redacted diagnostics.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay_doctor",
        description="Read-only diagnostics for LDW Chat Relay (no secrets, no listener).",
        epilog=(
            "Exit codes: 0=healthy, 1=degraded (or warnings with --strict), 2=usage error.\n"
            "Examples:\n"
            "  python3 relay_doctor.py --strict\n"
            "  python3 relay_doctor.py --format json --store-dir ./journal"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--store-dir", default=None, help="Optional directory to inspect read-only.")
    parser.add_argument("--manifest", default=None, help="Optional release manifest JSON to verify read-only.")
    parser.add_argument("--manifest-root", default=None, help="Optional root directory for --manifest verification.")
    parser.add_argument("--check-backup-dir", default=None, help="Optional backup directory to inspect read-only (rejects symlinks).")
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Emit redacted JSON output (alias for --format json).")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any warnings exist.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    sdir = Path(args.store_dir) if args.store_dir else None
    mpath = Path(args.manifest) if args.manifest else None
    mroot = Path(args.manifest_root) if args.manifest_root else None
    bdir = Path(args.check_backup_dir) if args.check_backup_dir else None
    report = run_doctor(store_dir=sdir, manifest_path=mpath, manifest_root=mroot, backup_dir=bdir)
    use_json = bool(args.json) or args.format == "json"
    if use_json:
        safe_report = redact_sensitive(report)
        print(json.dumps(safe_report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_human(report))
    if args.strict:
        return 0 if report["strict_ok"] else 1
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
