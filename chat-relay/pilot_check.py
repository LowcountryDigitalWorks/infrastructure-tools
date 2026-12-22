"""Read-only zero-network Stage 3/4/5 pilot verification CLI for LDW Relay.

Verifies contract invariants for the initial pilot lane (`gm-dot` on Slack DM
`D0CSVRFFMJ4` and `gemini` tool-invoked poll) using synthetic/public payloads
only:
- Stage 3 dry-run surface contracts via `surface_contracts`.
- Stage 4 single trigger-owner conflict refusal (`409 TRIGGER_OWNER_CONFLICT`)
  and `America/New_York` DST resolution (`SPRING_FORWARD_SHIFTED`,
  `FALL_BACK_FIRST_FOLD`).
- Stage 5 continuity handoff gating (refuses unverified predecessor, admits
  after `STATE_TERMINATED`).

Zero network calls. Zero secrets. No standing listener started.

Usage:
    python3 chat-relay/pilot_check.py [--surface gm-dot|gemini|all] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from typing import Any

from relay import RelayError
from stage4_triggers import Stage4TriggerCoordinator, resolve_local_schedule_instant
from stage5_continuity import STATE_TERMINATED, Stage5ContinuityCoordinator
from event_signal import EventSignaler, should_wake_from_signal
from frontdoor_bearer import BearerRoleBinding, FrontDoorBearerAdapter, digest_bearer_token
from surface_contracts import DEFAULT_SURFACE_SPECS, run_surface_dry_run_contract

PILOT_SURFACES = ("gm-dot", "gemini")


def run_stage4_pilot_smoke() -> dict[str, Any]:
    coord = Stage4TriggerCoordinator(master_secret=b"synthetic-pilot-s4-secret-000001")
    checks: dict[str, bool] = {}

    first = coord.claim_owner("pilot-digest", "gm-dot", reason="pilot_owner")
    checks["claim_primary_ok"] = first["owner_principal_id"] == "gm-dot" and first["active"]

    try:
        coord.claim_owner("pilot-digest", "gemini", reason="competing_claim")
        checks["conflict_refused"] = False
    except RelayError as exc:
        checks["conflict_refused"] = exc.status == 409 and exc.code == "TRIGGER_OWNER_CONFLICT"

    released = coord.release_owner("pilot-digest", "gm-dot", reason="pilot_complete")
    checks["release_ok"] = not released["active"]

    # America/New_York DST transition dates (2026)
    _, sf_tag = resolve_local_schedule_instant(date(2026, 3, 8), 2, 30, "America/New_York")
    _, fb_tag = resolve_local_schedule_instant(date(2026, 11, 1), 1, 30, "America/New_York")
    checks["dst_spring_forward_handled"] = sf_tag == "SPRING_FORWARD_SHIFTED"
    checks["dst_fall_back_handled"] = fb_tag == "FALL_BACK_FIRST_FOLD"

    return {"ok": all(checks.values()), "checks": checks}


def run_stage5_pilot_smoke() -> dict[str, Any]:
    coord = Stage5ContinuityCoordinator(master_secret=b"synthetic-pilot-s5-secret-000001")
    checks: dict[str, bool] = {}
    scope_digest = "b" * 64

    coord.open_task("pilot-task-1", "cand-1", scope_digest, "gm-dot")
    coord.mark_primary_blocked("pilot-task-1", "rate_limited")

    try:
        coord.admit_handoff("pilot-task-1", "gemini", candidate_id="cand-1", scope_digest=scope_digest)
        checks["blocks_before_release"] = False
    except RelayError:
        checks["blocks_before_release"] = True

    coord.verify_predecessor_released("pilot-task-1", STATE_TERMINATED)
    handed = coord.admit_handoff(
        "pilot-task-1", "gemini", candidate_id="cand-1", scope_digest=scope_digest
    )
    checks["admits_after_terminated"] = (
        handed.get("active_writer") == "gemini"
        and handed.get("continuity_state") == "HANDED_OFF"
    )

    return {"ok": all(checks.values()), "checks": checks}



def run_signal_and_frontdoor_smoke() -> dict[str, Any]:
    checks: dict[str, bool] = {}

    signaler = EventSignaler()
    signaler.emit("gm-dot", room_id="pilot-room", seq=1, event_type="message_persisted", min_interval_override_s=0)
    snap = signaler.snapshot(room_id="pilot-room")
    checks["signal_advances_wake_gate"] = should_wake_from_signal(0, snap, "pilot-room")
    checks["signal_unchanged_skips_wake"] = not should_wake_from_signal(1, snap, "pilot-room")

    synth_tok = "synthetic-pilot-placeholder-token"
    adapter = FrontDoorBearerAdapter([
        BearerRoleBinding(
            role="muse",
            principal_id="muse",
            token_sha256=digest_bearer_token(synth_tok),
            allowed_rooms=frozenset({"pilot-room"}),
        )
    ])
    env = adapter.verify_and_authorize(
        claimed_role="muse",
        authorization_header=f"Bearer {synth_tok}",
        raw_json_bytes=json.dumps({"action": "read_room", "room_id": "pilot-room"}).encode("utf-8"),
    )
    checks["frontdoor_preserves_wake_none"] = env["wake_authority"] == "NONE" and env["adapter_mode"] == "poll_only"

    try:
        adapter.verify_and_authorize(
            claimed_role="muse",
            authorization_header="Bearer wrong-token",
            raw_json_bytes=json.dumps({"action": "read_room", "room_id": "pilot-room"}).encode("utf-8"),
        )
        checks["frontdoor_rejects_bad_token"] = False
    except RelayError as exc:
        checks["frontdoor_rejects_bad_token"] = exc.status == 401

    return {"ok": all(checks.values()), "checks": checks}



def run_hardening_smoke() -> dict[str, Any]:
    """Synthetic offline smoke check for Release P/Q hardening primitives."""
    import base64
    import tempfile
    from pathlib import Path
    from audit_export import AuditSection, export_audit_bundle_file, verify_audit_bundle_file
    from posix_open_safe import advisory_file_lock
    from unified_store import UNIFIED_STORE_OPT_IN, UnifiedRelayStore, verify_backup_restore_drill
    from webhook_verify import sign_standard_webhook, verify_bearer_webhook, verify_standard_webhook

    checks: dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="ldw-pilot-hardening-") as tmp:
        root = Path(tmp)

        # 1. advisory_file_lock contention returns 423 LOCK_TIMEOUT
        lock_file = root / "contention.lock"
        with advisory_file_lock(lock_file, timeout_s=1.0) as outer:
            if outer.get("locked"):
                try:
                    with advisory_file_lock(lock_file, timeout_s=0.05, poll_interval_s=0.01):
                        checks["advisory_lock_timeout"] = False
                except RelayError as exc:
                    checks["advisory_lock_timeout"] = exc.status == 423
            else:
                checks["advisory_lock_timeout"] = True

        # 2. Standard Webhooks v1 offline verification (valid, rotated, expired, tampered)
        secret = "whsec_" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
        body = b'{"event":"ping","seq":1}'
        ts = "1700000000"
        sig = sign_standard_webhook(webhook_id="msg_pilot_1", webhook_timestamp=ts, raw_body=body, secret=secret)
        ok_res = verify_standard_webhook(
            headers={"webhook-id": "msg_pilot_1", "webhook-timestamp": ts, "webhook-signature": f"v1,bad {sig}"},
            raw_body=body,
            secret=secret,
            now=1700000010,
        )
        checks["webhook_verify_rotated"] = ok_res["verified"] and ok_res["wake_authority"] == "NONE"

        try:
            verify_standard_webhook(
                headers={"webhook-id": "msg_pilot_1", "webhook-timestamp": ts, "webhook-signature": sig},
                raw_body=body,
                secret=secret,
                now=1700000900,
            )
            checks["webhook_rejects_stale"] = False
        except RelayError as exc:
            checks["webhook_rejects_stale"] = exc.status == 401

        try:
            verify_standard_webhook(
                headers={"webhook-id": "msg_pilot_1", "webhook-timestamp": ts, "webhook-signature": sig},
                raw_body=b'{"event":"tampered"}',
                secret=secret,
                now=1700000010,
            )
            checks["webhook_rejects_tamper"] = False
        except RelayError as exc:
            checks["webhook_rejects_tamper"] = exc.status == 401

        # 3. Isolated SQLite backup + restore drill + sealed audit bundle round-trip
        import hmac as _hmac
        store_dir = root / "store"
        master_secret = b"s" * 32
        store = UnifiedRelayStore(store_dir, master_secret, opt_in=UNIFIED_STORE_OPT_IN)
        try:
            snap = store.snapshot()
            mac = store.snapshot_mac()

            def _verify_mac(expected_mac: str, _snap: dict[str, Any]) -> None:
                if not _hmac.compare_digest(expected_mac, mac):
                    raise RelayError(409, "DURABLE_TAMPER")

            bundle_path = root / "audit_bundle.json"
            export_audit_bundle_file(
                bundle_path,
                bundle_id="pilot-hardening-check",
                repo_commit="0" * 40,
                sections=[
                    AuditSection(
                        name="unified_store",
                        snapshot=snap,
                        mac=mac,
                        verifier=_verify_mac,
                    )
                ],
            )
            verified = verify_audit_bundle_file(bundle_path)
            checks["audit_bundle_roundtrip"] = verified["bundle_id"] == "pilot-hardening-check"

            # 3b. Cursor-hosted Bearer webhook verifier (rotated digest + wrong token 401)
            import hashlib as _hashlib
            old_b_dig = _hashlib.sha256(b"old-pilot-token").hexdigest()
            new_b_dig = _hashlib.sha256(b"new-pilot-token").hexdigest()
            br = verify_bearer_webhook(
                headers={"Authorization": "Bearer new-pilot-token", "X-Event-Id": "evt_pilot"},
                raw_body=body,
                expected_token_sha256s=[old_b_dig, new_b_dig],
            )
            checks["bearer_webhook_valid_rotated"] = br["verified"] is True and br["wake_authority"] == "NONE"
            try:
                verify_bearer_webhook(
                    headers={"Authorization": "Bearer bad-pilot-token"},
                    raw_body=body,
                    expected_token_sha256s=[new_b_dig],
                )
                checks["bearer_webhook_rejects_wrong"] = False
            except RelayError as exc:
                checks["bearer_webhook_rejects_wrong"] = exc.status == 401

            # 3c. UnifiedRelayStore composite index EXPLAIN QUERY PLAN check
            plans = store.explain_query_plans()
            checks["unified_store_index_plan_ok"] = bool(plans) and all(
                any("USING INDEX" in step for step in steps)
                and not any("TEMP B-TREE FOR ORDER BY" in step for step in steps)
                for steps in plans.values()
            )

            # 4. Isolated SQLite backup + restore drill
            backup_path = root / "backup.sqlite"
            store.backup_to(backup_path)
        finally:
            store.close()
        drill = verify_backup_restore_drill(
            backup_path,
            master_secret,
            opt_in=UNIFIED_STORE_OPT_IN,
        )
        checks["backup_restore_drill"] = drill["ok"] is True

    return {"ok": all(checks.values()), "checks": checks}

def run_pilot_check(surface: str = "pilot") -> dict[str, Any]:
    if surface == "pilot":
        targets = list(PILOT_SURFACES)
    elif surface == "all":
        targets = sorted(DEFAULT_SURFACE_SPECS.keys())
    elif surface in DEFAULT_SURFACE_SPECS:
        targets = [surface]
    else:
        raise RelayError(404, "UNKNOWN_SURFACE")

    surface_results = {pid: run_surface_dry_run_contract(pid) for pid in targets}
    s4 = run_stage4_pilot_smoke()
    s5 = run_stage5_pilot_smoke()
    sf = run_signal_and_frontdoor_smoke()
    hd = run_hardening_smoke()
    all_surfaces_ok = all(r["all_passed"] for r in surface_results.values())
    ok = all_surfaces_ok and s4["ok"] and s5["ok"] and sf["ok"] and hd["ok"]
    return {
        "ok": ok,
        "mode": "dry_run_synthetic_no_network",
        "surfaces_checked": targets,
        "surface_results": surface_results,
        "stage4_smoke": s4,
        "stage5_smoke": s5,
        "signal_frontdoor_smoke": sf,
        "hardening_smoke": hd,
    }


def _format_human(report: dict[str, Any]) -> str:
    tag = "[OK]" if report["ok"] else "[ERR]"
    rows: list[tuple[str, str]] = [
        ("Status", f"{tag} {'PASS' if report['ok'] else 'FAIL'} (synthetic, zero network)"),
    ]
    for pid, res in sorted(report["surface_results"].items()):
        passed = sum(1 for v in res["checks"].values() if v)
        total = len(res["checks"])
        st = "[OK]" if res["all_passed"] else "[ERR]"
        rows.append((f"Surface {pid}", f"{st} {passed}/{total} ({res['channel_ref']})"))
    for label, key in (
        ("Stage 4 Smoke", "stage4_smoke"),
        ("Stage 5 Smoke", "stage5_smoke"),
        ("Signal + FrontDoor", "signal_frontdoor_smoke"),
        ("Hardening Smoke", "hardening_smoke"),
    ):
        sec = report[key]
        st = "[OK]" if sec["ok"] else "[ERR]"
        rows.append((label, f"{st} {sum(sec['checks'].values())}/{len(sec['checks'])}"))
    width = max(len(k) for k, _ in rows)
    lines = ["LDW Relay Pilot Check", *[f"  {k:<{width}} : {v}" for k, v in rows]]
    if not report["ok"]:
        lines.append("  Hint: Re-run with --format json for full check-level details.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pilot_check",
        description="Synthetic dry-run Stage 3/4/5 pilot verifier (no network, no secrets).",
        epilog=(
            "Exit codes: 0=all checks passed, 1=one or more checks failed, 2=usage error.\n"
            "Examples:\n"
            "  python3 pilot_check.py --surface all\n"
            "  python3 pilot_check.py --format json --surface gm-dot"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--surface",
        default="pilot",
        help="Target surface: pilot (gm-dot + gemini), all, or a single principal_id.",
    )
    parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output (alias for --format json).")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    use_json = bool(args.json) or args.format == "json"
    try:
        report = run_pilot_check(args.surface)
    except RelayError as exc:
        if use_json:
            print(
                json.dumps(
                    {"ok": False, "error": exc.code, "status": exc.status},
                    sort_keys=True,
                    ensure_ascii=True,
                    allow_nan=False,
                )
            )
        else:
            print(f"[ERR] {exc.code} (surface={args.surface})", file=sys.stderr)
        return 2
    if use_json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False))
    else:
        print(_format_human(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
