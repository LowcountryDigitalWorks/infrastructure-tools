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
    all_surfaces_ok = all(r["all_passed"] for r in surface_results.values())
    ok = all_surfaces_ok and s4["ok"] and s5["ok"] and sf["ok"]
    return {
        "ok": ok,
        "mode": "dry_run_synthetic_no_network",
        "surfaces_checked": targets,
        "surface_results": surface_results,
        "stage4_smoke": s4,
        "stage5_smoke": s5,
        "signal_frontdoor_smoke": sf,
    }


def _format_human(report: dict[str, Any]) -> str:
    lines = [
        f"LDW Relay Pilot Check: {'PASS' if report['ok'] else 'FAIL'} (synthetic, zero network)",
    ]
    for pid, res in sorted(report["surface_results"].items()):
        passed = sum(1 for v in res["checks"].values() if v)
        total = len(res["checks"])
        lines.append(f"  Surface {pid} ({res['channel_ref']}): {passed}/{total} checks PASS")
    s4 = report["stage4_smoke"]
    s5 = report["stage5_smoke"]
    lines.append(f"  Stage 4 smoke: {'PASS' if s4['ok'] else 'FAIL'} ({sum(s4['checks'].values())}/{len(s4['checks'])})")
    lines.append(f"  Stage 5 smoke: {'PASS' if s5['ok'] else 'FAIL'} ({sum(s5['checks'].values())}/{len(s5['checks'])})")
    sf = report["signal_frontdoor_smoke"]
    lines.append(f"  Signal + FrontDoor smoke: {'PASS' if sf['ok'] else 'FAIL'} ({sum(sf['checks'].values())}/{len(sf['checks'])})")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pilot_check",
        description="Synthetic dry-run Stage 3/4/5 pilot verifier (no network, no secrets).",
    )
    parser.add_argument(
        "--surface",
        default="pilot",
        help="Target surface: pilot (gm-dot + gemini), all, or a single principal_id.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_pilot_check(args.surface)
    if args.json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True))
    else:
        print(_format_human(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
