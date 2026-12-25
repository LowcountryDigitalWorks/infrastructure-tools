"""Unified zero-dependency CLI wiring LDW Relay Stages 1-5, witness, audit export, and DLQ.

Commands:
  init            Initialize a private (0700) synthetic journal directory
  send-dm         Send a synthetic durable direct message (Stage 1)
  room            Create/post/read a Stage 2 persistent room message
  poll            Inspect Stage 3 poll-only adapter registry / exclusions
  handoff         Run a synthetic Stage 5 continuity handoff check
  export-audit    Emit a SHA-256-verified JSON audit bundle (no secrets)
  verify-witness  Verify/initialize a FileBackedSnapshotWitness checkpoint
  dead-letter     Record/inspect/approve synthetic DeadLetterQueue items
  signal-emit     Emit a payload-free atomic signal.json poke (no daemon)
  signal-check    Check signal.json + ETag to gate lightweight poll hooks
  config-show     Display validated, secret-free LDW_RELAY_* configuration

Exit codes:
  0  Success
  1  Runtime or validation failure
  2  Invalid CLI usage / arguments

All operations are local/synthetic by default, never start a standing listener,
and never print master secrets or role tokens. Pass `--format table` for aligned
human-readable output (default remains `--format json` for script compatibility).
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from audit_export import AuditSection, dumps_audit_bundle, export_audit_bundle
from dead_letter import DeadLetterQueue
from event_signal import EventSignaler, should_wake_from_signal
from relay_config import load_relay_config
from relay_observability import new_correlation_id
from durable_mailbox import OPT_IN as STAGE1_OPT_IN, DurableMailbox
from snapshot_witness import FileBackedSnapshotWitness, WitnessCheckpoint, digest_state_mac
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger
from stage3_adapters import EXCLUDED_PRINCIPALS, default_participant_registry
from stage5_continuity import STATE_TERMINATED, Stage5ContinuityCoordinator

_SYNTHETIC_DEV_KEY = b"ldw-relay-cli-synthetic-dev-only-key"


def _resolve_secret(args: argparse.Namespace) -> bytes:
    env_val = os.environ.get("RELAY_MASTER_SECRET")
    if env_val:
        return env_val.encode("utf-8")
    if getattr(args, "synthetic_dev_key", False):
        return _SYNTHETIC_DEV_KEY
    raise SystemExit(
        "Set RELAY_MASTER_SECRET or pass --synthetic-dev-key for synthetic local runs."
    )


def _ensure_private_dir(path_str: str) -> Path:
    path = Path(path_str)
    if path.is_symlink():
        raise SystemExit(f"Refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise SystemExit(f"Refusing non-directory or symlink path: {path}")
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _format_table_output(payload: dict[str, Any]) -> str:
    """Render a compact, NO_COLOR-safe human-readable summary for CLI dicts."""
    if "bindings" in payload and isinstance(payload["bindings"], dict):
        lines = [
            f"LDW Relay Poll-Only Registry (default_mode={payload.get('default_mode', 'poll_only')})",
            f"  {'PRINCIPAL':<14} {'MODE':<11} {'WAKE':<6} {'EXCLUDED':<9} DELIVERY",
        ]
        for pid, info in payload["bindings"].items():
            lines.append(
                f"  {pid:<14} {str(info.get('adapter_mode', '')):<11} "
                f"{str(info.get('wake_authority', '')):<6} "
                f"{str(info.get('excluded', '')):<9} {info.get('delivery_status', '')}"
            )
        return "\n".join(lines)

    if "config" in payload and isinstance(payload["config"], dict):
        cfg = payload["config"]
        width = max((len(str(k)) for k in cfg), default=8)
        lines = [
            f"LDW Relay Config (corr={payload.get('correlation_id', '')})",
            *[f"  {str(k):<{width}} : {v}" for k, v in sorted(cfg.items())],
        ]
        return "\n".join(lines)

    tag = "[OK]" if payload.get("ok", True) else "[ERR]"
    items = [(str(k), v) for k, v in sorted(payload.items()) if k != "ok"]
    if not items:
        return tag
    width = max(len(k) for k, _ in items)
    return "\n".join([f"{tag} Result", *[f"  {k:<{width}} : {v}" for k, v in items]])


def _emit(payload: dict[str, Any], *, output_format: str = "json") -> None:
    if output_format == "table":
        print(_format_table_output(payload))
        return
    print(json.dumps(payload, sort_keys=True, ensure_ascii=True, allow_nan=False))


def _fmt(args: argparse.Namespace) -> str:
    return str(getattr(args, "format", "json") or "json")


def _cmd_init(args: argparse.Namespace) -> int:
    jdir = _ensure_private_dir(args.journal_dir)
    secret = _resolve_secret(args)
    messenger = Stage2Messenger(
        secret, jdir, opt_in=STAGE2_OPT_IN, allowed_roles=("codex", "gemini")
    )
    messenger.close()
    _emit(
        {"ok": True, "journal_dir": str(jdir), "mode": "synthetic_poll_only"},
        output_format=_fmt(args),
    )
    return 0


def _cmd_send_dm(args: argparse.Namespace) -> int:
    jdir = _ensure_private_dir(args.journal_dir)
    secret = _resolve_secret(args)
    box = DurableMailbox(
        secret,
        jdir,
        opt_in=STAGE1_OPT_IN,
        allowed_roles=(args.sender, args.recipient),
    )
    try:
        res = box.send(
            args.sender,
            {
                "message_id": args.message_id,
                "sender": args.sender,
                "recipient": args.recipient,
                "body": args.body,
            },
        )
        _emit(
            {"ok": True, "message_id": res["message_id"], "status": "IN_MAILBOX"},
            output_format=_fmt(args),
        )
    finally:
        box.close()
    return 0


def _cmd_room(args: argparse.Namespace) -> int:
    jdir = _ensure_private_dir(args.journal_dir)
    secret = _resolve_secret(args)
    members = [m.strip() for m in args.members.split(",") if m.strip()]
    roles = tuple(sorted(set(members + [args.actor])))
    messenger = Stage2Messenger(
        secret, jdir, opt_in=STAGE2_OPT_IN, allowed_roles=roles
    )
    try:
        if args.action == "create":
            res = messenger.create_room(args.actor, args.room_id, args.kind, args.title, members)
            _emit({"ok": True, "room": res}, output_format=_fmt(args))
        elif args.action == "post":
            res = messenger.post_message(
                args.actor,
                {
                    "message_id": args.message_id,
                    "room_id": args.room_id,
                    "sender": args.actor,
                    "body": args.body,
                },
            )
            signal_info = None
            if getattr(args, "signal_file", None):
                signaler = EventSignaler()
                sig_res = signaler.emit(
                    args.actor,
                    room_id=args.room_id,
                    seq=int(res["seq"]),
                    event_type="message_persisted",
                    min_interval_override_s=0,
                )
                snap = signaler.write_signal_snapshot(args.signal_file, room_id=args.room_id)
                signal_info = {
                    "decision": sig_res["decision"],
                    "etag": snap["etag"],
                    "signal_file": args.signal_file,
                }
            _emit(
                {"ok": True, "posted": res, **({"signal": signal_info} if signal_info else {})},
                output_format=_fmt(args),
            )
        elif args.action == "read":
            page = messenger.read_room_page(args.actor, args.room_id)
            _emit({"ok": True, "page": page}, output_format=_fmt(args))
        else:
            raise SystemExit(f"Unsupported room action: {args.action}")
    finally:
        messenger.close()
    return 0


def _cmd_poll(args: argparse.Namespace) -> int:
    reg = default_participant_registry()
    bindings = {
        pid: {
            "adapter_mode": b.adapter_mode,
            "wake_authority": b.wake_authority,
            "excluded": b.excluded,
            "delivery_status": b.delivery_status,
        }
        for pid, b in sorted(reg.items())
    }
    _emit(
        {
            "ok": True,
            "default_mode": "poll_only",
            "excluded": sorted(EXCLUDED_PRINCIPALS),
            "bindings": bindings,
        },
        output_format=_fmt(args),
    )
    return 0


def _cmd_handoff(args: argparse.Namespace) -> int:
    secret = _resolve_secret(args)
    coord = Stage5ContinuityCoordinator(master_secret=secret)
    coord.open_task(args.task_id, args.candidate_id, args.scope_digest, args.primary)
    coord.mark_primary_blocked(args.task_id, args.reason)
    coord.verify_predecessor_released(args.task_id, STATE_TERMINATED)
    handoff = coord.admit_handoff(
        args.task_id,
        args.alternate,
        candidate_id=args.candidate_id,
        scope_digest=args.scope_digest,
    )
    _emit({"ok": True, "task": handoff}, output_format=_fmt(args))
    return 0


def _cmd_export_audit(args: argparse.Namespace) -> int:
    secret = _resolve_secret(args)
    dlq = DeadLetterQueue(master_secret=secret)
    snap = dlq.snapshot()
    mac = dlq.seal_snapshot(snap)
    bundle = export_audit_bundle(
        bundle_id=args.bundle_id,
        repo_commit=args.repo_commit,
        sections=[
            AuditSection(
                name="dead_letter",
                snapshot=snap,
                mac=mac,
                verifier=dlq.verify_snapshot,
            )
        ],
        extra_metadata={"source": "relay_cli"},
    )
    print(dumps_audit_bundle(bundle))
    return 0


def _cmd_verify_witness(args: argparse.Namespace) -> int:
    wpath = Path(args.witness_file)
    if wpath.is_symlink():
        raise SystemExit(f"Refusing symlink witness file: {wpath}")
    witness = FileBackedSnapshotWitness(wpath)
    head = witness.head()
    if args.init_mac:
        cp = WitnessCheckpoint(
            epoch=1,
            seq=(head.seq + 1) if head is not None else 1,
            state_mac_digest=digest_state_mac(args.init_mac),
            wall_high_ms=args.wall_high_ms,
        )
        witness.commit(head.seq if head is not None else None, cp)
        head = witness.head()
    _emit(
        {"ok": True, "head": head.to_dict() if head is not None else None},
        output_format=_fmt(args),
    )
    return 0


def _cmd_dead_letter(args: argparse.Namespace) -> int:
    secret = _resolve_secret(args)
    dlq = DeadLetterQueue(master_secret=secret, max_retries=args.max_retries)
    item = dlq.record_failure(args.message_id, args.target, args.reason)
    if args.approve_by:
        while item["state"] == "RETRY_WAIT":
            item = dlq.record_failure(args.message_id, args.target, args.reason)
        item = dlq.approve_manual_replay(args.message_id, args.approve_by)
    _emit({"ok": True, "item": item, "counts": dlq.counts()}, output_format=_fmt(args))
    return 0


def _cmd_signal_emit(args: argparse.Namespace) -> int:
    signaler = EventSignaler()
    res = signaler.emit(
        args.principal,
        room_id=args.room_id,
        seq=args.seq,
        event_type=args.event_type,
        min_interval_override_s=0,
    )
    snap = signaler.write_signal_snapshot(args.signal_file, room_id=args.room_id)
    _emit(
        {
            "ok": True,
            "signal_file": args.signal_file,
            "decision": res["decision"],
            "etag": snap["etag"],
            "room_id": args.room_id,
            "seq": args.seq,
            "wake_authority": "NONE",
        },
        output_format=_fmt(args),
    )
    return 0


def _read_regular_json_object(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    if path.is_symlink():
        raise SystemExit(f"Refusing symlink signal file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise SystemExit(f"Unable to open signal file safely: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"Refusing non-regular signal file: {path}")
        raw = os.read(fd, 1_048_576)
    finally:
        os.close(fd)

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-finite JSON constant refused: {tok}")

    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_const)
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Invalid signal JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit("Invalid signal JSON: expected object")
    return data


def _cmd_signal_check(args: argparse.Namespace) -> int:
    snap = _read_regular_json_object(args.signal_file)
    etag_changed = (args.last_seen_etag is None) or (snap.get("etag") != args.last_seen_etag)
    should_poll = should_wake_from_signal(args.last_seen_seq, snap, args.room_id) and etag_changed
    _emit(
        {
            "ok": True,
            "room_id": args.room_id,
            "etag": snap.get("etag"),
            "should_poll": should_poll,
            "wake_authority": "NONE",
        },
        output_format=_fmt(args),
    )
    return 0


def _cmd_config_show(args: argparse.Namespace) -> int:
    cfg = load_relay_config(fail_closed=True)
    _emit(
        {
            "ok": True,
            "correlation_id": new_correlation_id(),
            "config": cfg.to_safe_dict(),
        },
        output_format=_fmt(args),
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay_cli",
        description="Unified LDW Chat Relay CLI (Stages 1-5, witness, audit export, DLQ)",
        epilog=(
            "Exit codes: 0=ok, 1=error, 2=usage error.\n"
            "Examples:\n"
            "  python3 relay_cli.py --format table poll\n"
            "  python3 relay_cli.py --format table config-show"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--synthetic-dev-key", action="store_true")
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: json for scripts; use table for readable summaries).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a private synthetic journal directory")
    p_init.add_argument("--journal-dir", required=True)
    p_init.set_defaults(func=_cmd_init)

    p_dm = sub.add_parser("send-dm", help="Send a synthetic durable direct message")
    p_dm.add_argument("--journal-dir", required=True)
    p_dm.add_argument("--sender", default="codex")
    p_dm.add_argument("--recipient", default="gemini")
    p_dm.add_argument("--message-id", required=True)
    p_dm.add_argument("--body", required=True)
    p_dm.set_defaults(func=_cmd_send_dm)

    p_room = sub.add_parser("room", help="Create/post/read a Stage 2 persistent room")
    p_room.add_argument("action", choices=("create", "post", "read"))
    p_room.add_argument("--journal-dir", required=True)
    p_room.add_argument("--actor", default="codex")
    p_room.add_argument("--room-id", required=True)
    p_room.add_argument("--kind", default="room")
    p_room.add_argument("--title", default="Synthetic Room")
    p_room.add_argument("--members", default="codex,gemini")
    p_room.add_argument("--message-id", default="room-msg-1")
    p_room.add_argument("--body", default="synthetic message")
    p_room.add_argument("--signal-file", default=None, help="Optional path to write atomic payload-free signal.json")
    p_room.set_defaults(func=_cmd_room)

    p_poll = sub.add_parser("poll", help="Inspect Stage 3 poll-only registry and exclusions")
    p_poll.set_defaults(func=_cmd_poll)

    p_handoff = sub.add_parser("handoff", help="Run a synthetic Stage 5 continuity handoff")
    p_handoff.add_argument("--task-id", required=True)
    p_handoff.add_argument("--candidate-id", default="cand-1")
    p_handoff.add_argument("--scope-digest", default="a" * 64)
    p_handoff.add_argument("--primary", default="gm-dot")
    p_handoff.add_argument("--alternate", default="gemini")
    p_handoff.add_argument("--reason", default="primary_blocked")
    p_handoff.set_defaults(func=_cmd_handoff)

    p_audit = sub.add_parser("export-audit", help="Export SHA-256-verified JSON audit bundle")
    p_audit.add_argument("--bundle-id", required=True)
    p_audit.add_argument("--repo-commit", required=True)
    p_audit.set_defaults(func=_cmd_export_audit)

    p_wit = sub.add_parser("verify-witness", help="Verify/advance FileBackedSnapshotWitness")
    p_wit.add_argument("--witness-file", required=True)
    p_wit.add_argument("--init-mac", default=None)
    p_wit.add_argument("--wall-high-ms", type=int, default=1000)
    p_wit.set_defaults(func=_cmd_verify_witness)

    p_dlq = sub.add_parser("dead-letter", help="Record/approve synthetic dead-letter queue item")
    p_dlq.add_argument("--message-id", required=True)
    p_dlq.add_argument("--target", default="gemini")
    p_dlq.add_argument("--reason", default="timeout")
    p_dlq.add_argument("--max-retries", type=int, default=2)
    p_dlq.add_argument("--approve-by", default=None)
    p_dlq.set_defaults(func=_cmd_dead_letter)

    p_sig_emit = sub.add_parser("signal-emit", help="Emit payload-free atomic signal.json poke")
    p_sig_emit.add_argument("--signal-file", required=True)
    p_sig_emit.add_argument("--principal", default="codex")
    p_sig_emit.add_argument("--room-id", required=True)
    p_sig_emit.add_argument("--seq", type=int, required=True)
    p_sig_emit.add_argument("--event-type", default="message_persisted")
    p_sig_emit.set_defaults(func=_cmd_signal_emit)

    p_sig_check = sub.add_parser("signal-check", help="Check signal.json + ETag to gate poll hooks")
    p_sig_check.add_argument("--signal-file", required=True)
    p_sig_check.add_argument("--room-id", required=True)
    p_sig_check.add_argument("--last-seen-seq", type=int, default=0)
    p_sig_check.add_argument("--last-seen-etag", default=None)
    p_sig_check.set_defaults(func=_cmd_signal_check)

    p_cfg = sub.add_parser("config-show", help="Show validated secret-free LDW_RELAY_* config")
    p_cfg.set_defaults(func=_cmd_config_show)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
