"""Zero-secret token digest management & rotation CLI for LDW Chat Relay.

Manages a private (`0600`) SHA-256 digest-only `tokens.json` file compatible
with `relay_server.py` (`schema_version: "ldw-relay-tokens-v1"`):
- Stores ONLY lowercase 64-hex SHA-256 digests (`token_sha256`); never writes
  plaintext bearer tokens into `tokens.json`, stderr, or default stdout.
- Serializes every mutation via POSIX symlink-safe `advisory_file_lock()` and
  commits atomically via `atomic_write_bytes(..., mode=0o600)`.
- Supports zero-downtime rotation with configurable overlap/grace expiry
  (`previous_tokens`), automatic pruning of expired grace digests, and
  immediate `revoke` clearing active and grace digests.
- Uniform `--format table|json` (default `table`, `--json` alias preserved),
  `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, exit codes `0`/`1`/`2`.

Subcommands:
    issue   Create a new role binding (fails closed if role exists unless --force)
    rotate  Issue a new digest and retain previous digest during --grace-seconds
    revoke  Immediately deactivate a role binding and clear grace digests
    list    Display digest prefixes, status, rooms, and grace counts

Exit codes:
    0  Success
    1  Runtime / state error
    2  Invalid arguments, symlink/schema refusal, or duplicate/missing role
"""
from __future__ import annotations

import argparse
import json
import errno
import os
import re
import secrets
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from frontdoor_bearer import _ALLOWED_ACTIONS as DEFAULT_ALLOWED_ACTIONS, digest_bearer_token
from posix_open_safe import advisory_file_lock, atomic_write_bytes
from relay import RelayError, role_name

SCHEMA_VERSION = "ldw-relay-tokens-v1"
DEFAULT_GRACE_SECONDS = 3600
MAX_GRACE_SECONDS = 7 * 86400
MAX_PREVIOUS_TOKENS = 4
_ROOM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_KEYS = frozenset({"token", "bearer", "secret"})


def _utc_iso(ts: float | None = None) -> str:
    value = time.time() if ts is None else ts
    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lock_path_for(tokens_path: Path) -> Path:
    return tokens_path.with_name(f"{tokens_path.name}.lock")


def _validate_room_id(room_id: str) -> str:
    cleaned = room_id.strip()
    if not _ROOM_ID_RE.match(cleaned):
        raise RelayError(400, "INVALID_ROOM_ID")
    return cleaned


def _validate_digest(value: object) -> str:
    if type(value) is not str or not _HEX64_RE.match(value):
        raise RelayError(400, "INVALID_TOKEN_DIGEST")
    return value


def _validate_role(role: str) -> str:
    return role_name(role)


def _load_doc_unlocked(tokens_path: Path) -> dict[str, Any]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(tokens_path), flags)
    except FileNotFoundError:
        return {"schema_version": SCHEMA_VERSION, "bindings": []}
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RelayError(400, "TOKENS_SYMLINK_REFUSED") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RelayError(400, "TOKENS_NOT_REGULAR_FILE")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
            raw = fh.read()
    finally:
        os.close(fd)
    try:
        parsed = json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except (ValueError, json.JSONDecodeError) as exc:
        raise RelayError(400, "INVALID_TOKENS_JSON") from exc

    if isinstance(parsed, list):
        entries = parsed
    elif isinstance(parsed, dict) and isinstance(parsed.get("bindings"), list):
        entries = parsed["bindings"]
    else:
        raise RelayError(400, "INVALID_TOKENS_SCHEMA")

    for item in entries:
        if not isinstance(item, dict):
            raise RelayError(400, "INVALID_TOKENS_SCHEMA")
        if _FORBIDDEN_KEYS & set(item.keys()):
            raise RelayError(400, "PLAINTEXT_TOKEN_FORBIDDEN")
        _validate_digest(item.get("token_sha256"))
    return {"schema_version": SCHEMA_VERSION, "bindings": list(entries)}


def _save_doc_unlocked(tokens_path: Path, doc: dict[str, Any]) -> None:
    payload = (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    atomic_write_bytes(tokens_path, payload, mode=0o600, refuse_symlink=True)


def _write_secret_file(out_path: Path, entries: list[tuple[str, str]], *, append: bool = False) -> None:
    if out_path.is_symlink():
        raise RelayError(400, "SECRET_OUT_SYMLINK_REFUSED")
    lines = [f"{role}={tok}\n" for role, tok in entries]
    if append and out_path.exists():
        if not out_path.is_file():
            raise RelayError(400, "SECRET_OUT_NOT_REGULAR_FILE")
        existing = out_path.read_text(encoding="utf-8")
        replacing = {role for role, _ in entries}
        kept = [
            ln for ln in existing.splitlines(keepends=True)
            if "=" not in ln or ln.split("=", 1)[0].strip() not in replacing
        ]
        data = ("".join(kept) + "".join(lines)).encode("utf-8")
    else:
        header = (
            "# Move these into your password manager and delete this file.\n"
            "# NEVER commit or paste into chat/GitHub.\n"
        )
        data = (header + "".join(lines)).encode("utf-8")
    atomic_write_bytes(out_path, data, mode=0o600, refuse_symlink=True)


def _prune_previous(previous: object, *, now: float) -> list[dict[str, Any]]:
    if not isinstance(previous, list):
        return []
    kept: list[dict[str, Any]] = []
    for item in previous:
        if not isinstance(item, dict):
            continue
        digest = item.get("token_sha256")
        exp = item.get("expires_at")
        if type(digest) is not str or not _HEX64_RE.match(digest):
            continue
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            continue
        if float(exp) <= now:
            continue
        kept.append(
            {
                "token_sha256": digest,
                "expires_at": float(exp),
                "rotated_at": item.get("rotated_at", _utc_iso(now)),
            }
        )
    kept.sort(key=lambda e: e["expires_at"], reverse=True)
    return kept[:MAX_PREVIOUS_TOKENS]


def _public_entry_summary(entry: dict[str, Any], *, now: float) -> dict[str, Any]:
    prev = _prune_previous(entry.get("previous_tokens"), now=now)
    digest = str(entry.get("token_sha256", ""))
    return {
        "role": entry.get("role"),
        "principal_id": entry.get("principal_id", entry.get("role")),
        "digest_prefix": digest[:12],
        "active": bool(entry.get("active", True)),
        "allowed_rooms": list(entry.get("allowed_rooms", [])),
        "allowed_actions": list(entry.get("allowed_actions", sorted(DEFAULT_ALLOWED_ACTIONS))),
        "expires_at": entry.get("expires_at"),
        "grace_tokens_active": len(prev),
        "rotated_at": entry.get("rotated_at"),
        "revoked_at": entry.get("revoked_at"),
    }


def issue_token(
    tokens_path: str | Path,
    *,
    role: str,
    rooms: list[str],
    principal_id: str | None = None,
    actions: list[str] | None = None,
    expires_at: float | None = None,
    force: bool = False,
    now: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Generate a CSPRNG bearer token, persist ONLY its SHA-256 digest (0600)."""
    target = Path(tokens_path)
    clean_role = _validate_role(role)
    clean_principal = _validate_role(principal_id) if principal_id else clean_role
    if not rooms:
        raise RelayError(400, "EMPTY_ROOM_ALLOWLIST")
    clean_rooms = sorted({_validate_room_id(r) for r in rooms})
    clean_actions = sorted(set(actions)) if actions else sorted(DEFAULT_ALLOWED_ACTIONS)
    if not clean_actions:
        raise RelayError(400, "INVALID_ACTION_ALLOWLIST")
    ts = time.time() if now is None else float(now)

    raw_token = secrets.token_urlsafe(32)
    digest = digest_bearer_token(raw_token)

    new_entry: dict[str, Any] = {
        "role": clean_role,
        "principal_id": clean_principal,
        "token_sha256": digest,
        "allowed_rooms": clean_rooms,
        "allowed_actions": clean_actions,
        "active": True,
        "expires_at": float(expires_at) if expires_at is not None else None,
        "issued_at": _utc_iso(ts),
    }

    with advisory_file_lock(_lock_path_for(target)):
        doc = _load_doc_unlocked(target)
        bindings = doc["bindings"]
        idx = next((i for i, b in enumerate(bindings) if b.get("role") == clean_role), None)
        if idx is not None and not force:
            raise RelayError(409, "ROLE_ALREADY_EXISTS")
        if idx is not None:
            bindings[idx] = new_entry
        else:
            bindings.append(new_entry)
        bindings.sort(key=lambda b: str(b.get("role", "")))
        _save_doc_unlocked(target, doc)

    return raw_token, _public_entry_summary(new_entry, now=ts)


def rotate_token(
    tokens_path: str | Path,
    *,
    role: str,
    grace_seconds: int = DEFAULT_GRACE_SECONDS,
    now: float | None = None,
) -> tuple[str, dict[str, Any]]:
    """Rotate a role's token digest with optional zero-downtime grace overlap."""
    if type(grace_seconds) is not int or not (0 <= grace_seconds <= MAX_GRACE_SECONDS):
        raise RelayError(400, "INVALID_GRACE_SECONDS")
    target = Path(tokens_path)
    clean_role = _validate_role(role)
    ts = time.time() if now is None else float(now)
    raw_token = secrets.token_urlsafe(32)
    new_digest = digest_bearer_token(raw_token)

    with advisory_file_lock(_lock_path_for(target)):
        doc = _load_doc_unlocked(target)
        entry = next((b for b in doc["bindings"] if b.get("role") == clean_role), None)
        if entry is None:
            raise RelayError(404, "ROLE_NOT_FOUND")
        prev = _prune_previous(entry.get("previous_tokens"), now=ts)
        old_digest = entry.get("token_sha256")
        if (
            grace_seconds > 0
            and entry.get("active", True)
            and isinstance(old_digest, str)
            and _HEX64_RE.match(old_digest)
            and (entry.get("expires_at") is None or float(entry["expires_at"]) > ts)
        ):
            prev.insert(
                0,
                {
                    "token_sha256": old_digest,
                    "expires_at": ts + float(grace_seconds),
                    "rotated_at": _utc_iso(ts),
                },
            )
            prev = prev[:MAX_PREVIOUS_TOKENS]
        entry["token_sha256"] = new_digest
        entry["active"] = True
        entry["rotated_at"] = _utc_iso(ts)
        entry.pop("revoked_at", None)
        if prev:
            entry["previous_tokens"] = prev
        else:
            entry.pop("previous_tokens", None)
        _save_doc_unlocked(target, doc)

    return raw_token, _public_entry_summary(entry, now=ts)


def revoke_token(
    tokens_path: str | Path,
    *,
    role: str,
    now: float | None = None,
) -> dict[str, Any]:
    """Immediately revoke a role binding and clear all grace-period digests."""
    target = Path(tokens_path)
    clean_role = _validate_role(role)
    ts = time.time() if now is None else float(now)

    with advisory_file_lock(_lock_path_for(target)):
        doc = _load_doc_unlocked(target)
        entry = next((b for b in doc["bindings"] if b.get("role") == clean_role), None)
        if entry is None:
            raise RelayError(404, "ROLE_NOT_FOUND")
        entry["active"] = False
        entry["revoked_at"] = _utc_iso(ts)
        entry.pop("previous_tokens", None)
        _save_doc_unlocked(target, doc)

    return _public_entry_summary(entry, now=ts)


def list_tokens(tokens_path: str | Path, *, now: float | None = None) -> list[dict[str, Any]]:
    """Return safe, digest-prefix summaries for all bindings."""
    target = Path(tokens_path)
    ts = time.time() if now is None else float(now)
    doc = _load_doc_unlocked(target)
    return [_public_entry_summary(b, now=ts) for b in doc["bindings"]]


def _format_table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "[OK] No token bindings found."
    header = f"{'ROLE':<12} {'DIGEST':<14} {'STATE':<9} {'GRACE':<6} {'ROOMS'}"
    lines = [header, "-" * len(header)]
    for r in rows:
        state = "active" if r["active"] else "revoked"
        rooms = ",".join(r["allowed_rooms"])
        lines.append(f"{r['role']:<12} {r['digest_prefix'] + '..':<14} {state:<9} {r['grace_tokens_active']:<6} {rooms}")
    return "\n".join(lines)


def _use_json(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "json", False)) or getattr(args, "format", "table") == "json"


def _add_format_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay_tokens.py",
        description="Zero-secret SHA-256 token digest management & rotation CLI for LDW Chat Relay.",
        epilog="Exit codes: 0=OK, 1=runtime error, 2=invalid args/symlink/schema/role.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_issue = sub.add_parser("issue", help="Issue a new role token digest (0600).")
    p_issue.add_argument("--tokens-file", required=True, help="Path to 0600 digest-only tokens.json.")
    p_issue.add_argument("--role", required=True, help="Role identifier (e.g., gm-dot, gemini, muse, vesper).")
    p_issue.add_argument("--principal-id", default=None, help="Optional principal_id (defaults to --role).")
    p_issue.add_argument("--room", action="append", required=True, dest="rooms", help="Allowed room_id (repeatable).")
    p_issue.add_argument("--action", action="append", default=None, dest="actions", help="Allowed action (repeatable).")
    p_issue.add_argument("--force", action="store_true", help="Replace existing role binding.")
    p_issue.add_argument("--out-secret-file", default=None, help="Optional 0600 file to write role=<token> once.")
    p_issue.add_argument("--append-secret", action="store_true", help="Merge into --out-secret-file instead of overwriting.")
    p_issue.add_argument("--emit-secret", action="store_true", help="Explicitly emit plaintext token once to stdout.")
    _add_format_args(p_issue)

    p_rotate = sub.add_parser("rotate", help="Rotate an existing role token digest with optional grace overlap.")
    p_rotate.add_argument("--tokens-file", required=True, help="Path to 0600 digest-only tokens.json.")
    p_rotate.add_argument("--role", required=True, help="Role identifier to rotate.")
    p_rotate.add_argument(
        "--grace-seconds",
        type=int,
        default=DEFAULT_GRACE_SECONDS,
        help=f"Overlap window for previous digest in seconds (0=immediate cutoff, default={DEFAULT_GRACE_SECONDS}).",
    )
    p_rotate.add_argument("--out-secret-file", default=None, help="Optional 0600 file to write role=<token> once.")
    p_rotate.add_argument("--append-secret", action="store_true", help="Merge into --out-secret-file instead of overwriting.")
    p_rotate.add_argument("--emit-secret", action="store_true", help="Explicitly emit plaintext token once to stdout.")
    _add_format_args(p_rotate)

    p_revoke = sub.add_parser("revoke", help="Immediately revoke a role binding and clear grace digests.")
    p_revoke.add_argument("--tokens-file", required=True, help="Path to 0600 digest-only tokens.json.")
    p_revoke.add_argument("--role", required=True, help="Role identifier to revoke.")
    _add_format_args(p_revoke)

    p_list = sub.add_parser("list", help="List token bindings (digest prefixes only).")
    p_list.add_argument("--tokens-file", required=True, help="Path to 0600 digest-only tokens.json.")
    _add_format_args(p_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    as_json = _use_json(args)

    try:
        if args.command == "issue":
            raw_token, summary = issue_token(
                args.tokens_file,
                role=args.role,
                rooms=args.rooms,
                principal_id=args.principal_id,
                actions=args.actions,
                force=args.force,
            )
            if args.out_secret_file:
                _write_secret_file(Path(args.out_secret_file), [(summary["role"], raw_token)], append=args.append_secret)
            if as_json:
                out: dict[str, Any] = {"ok": True, "action": "issue", "binding": summary}
                if args.emit_secret:
                    out["secret"] = raw_token
                print(json.dumps(out, sort_keys=True, allow_nan=False))
            else:
                print(f"[OK] Issued digest {summary['digest_prefix']}.. for role={summary['role']} rooms={','.join(summary['allowed_rooms'])}")
                if args.out_secret_file:
                    print(f"[OK] Wrote one-time secret handoff file (0600): {args.out_secret_file}")
                elif args.emit_secret:
                    print(f"{summary['role']}={raw_token}")
            return 0

        if args.command == "rotate":
            raw_token, summary = rotate_token(
                args.tokens_file,
                role=args.role,
                grace_seconds=args.grace_seconds,
            )
            if args.out_secret_file:
                _write_secret_file(Path(args.out_secret_file), [(summary["role"], raw_token)], append=args.append_secret)
            if as_json:
                out = {"ok": True, "action": "rotate", "binding": summary, "grace_seconds": args.grace_seconds}
                if args.emit_secret:
                    out["secret"] = raw_token
                print(json.dumps(out, sort_keys=True, allow_nan=False))
            else:
                print(
                    f"[OK] Rotated role={summary['role']} new_digest={summary['digest_prefix']}.. "
                    f"grace_active={summary['grace_tokens_active']} grace_s={args.grace_seconds}"
                )
                if args.out_secret_file:
                    print(f"[OK] Wrote one-time secret handoff file (0600): {args.out_secret_file}")
                elif args.emit_secret:
                    print(f"{summary['role']}={raw_token}")
            return 0

        if args.command == "revoke":
            summary = revoke_token(args.tokens_file, role=args.role)
            if as_json:
                print(json.dumps({"ok": True, "action": "revoke", "binding": summary}, sort_keys=True, allow_nan=False))
            else:
                print(f"[OK] Revoked role={summary['role']} (grace digests cleared)")
            return 0

        if args.command == "list":
            rows = list_tokens(args.tokens_file)
            if as_json:
                print(json.dumps({"ok": True, "schema_version": SCHEMA_VERSION, "bindings": rows}, sort_keys=True, allow_nan=False))
            else:
                print(_format_table(rows))
            return 0

    except RelayError as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": exc.code}, sort_keys=True, allow_nan=False), file=sys.stderr)
        else:
            print(f"[ERR] {exc.code}", file=sys.stderr)
        return 2
    except OSError as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": type(exc).__name__}, sort_keys=True, allow_nan=False), file=sys.stderr)
        else:
            print(f"[ERR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
