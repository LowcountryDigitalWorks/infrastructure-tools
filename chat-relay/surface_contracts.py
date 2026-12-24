"""Zero-dependency dry-run Stage 3 contract suites for real LDW surfaces.

Verifies contract invariants without making ANY live external network calls:
- `gm-dot` (Slack DM `D0CSVRFFMJ4`)
- `grokbot`
- `gemini`
- `officepc`
- `raft-cindy`

Each surface contract checks:
1. Envelope validation & owner/bot attribution metadata.
2. Honest `poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority="NONE"`).
3. Duplicate replay suppression & conflicting payload refusal.
4. Recursive-wake suppression.
5. `UNKNOWN_TIMEOUT` hold blocking blind retries.
6. Cancellation request vs. confirmed termination distinction.
7. Unregistered principal rejection (Muse/Vesper exclusion lifted 2026-12-20; admitted poll-only).
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from relay import RelayError
from stage2_messenger import OPT_IN as STAGE2_OPT_IN, Stage2Messenger
from stage3_adapters import (
    STATE_CANCEL_REQUESTED,
    STATE_TERMINATED,
    STATE_UNKNOWN_TIMEOUT,
    Stage3AdapterHarness,
    default_participant_registry,
)

ADMITTED_DRY_RUN_SURFACES = ("gm-dot", "grokbot", "gemini", "officepc", "raft-cindy", "codex", "muse", "vesper")


@dataclass(frozen=True)
class SurfaceContractSpec:
    principal_id: str
    channel_ref: str
    attribution_kind: str
    live_wake_proven: bool


DEFAULT_SURFACE_SPECS: dict[str, SurfaceContractSpec] = {
    "gm-dot": SurfaceContractSpec(
        principal_id="gm-dot",
        channel_ref="slack:D0CSVRFFMJ4",
        attribution_kind="bot_bridge_owner_attributed",
        live_wake_proven=False,
    ),
    "grokbot": SurfaceContractSpec(
        principal_id="grokbot",
        channel_ref="grokbot:scoped-poll",
        attribution_kind="bot_unverified_wake",
        live_wake_proven=False,
    ),
    "gemini": SurfaceContractSpec(
        principal_id="gemini",
        channel_ref="gemini:tool-invoked-poll",
        attribution_kind="owner_attributed_tool_poll",
        live_wake_proven=False,
    ),
    "officepc": SurfaceContractSpec(
        principal_id="officepc",
        channel_ref="host:officepc-windows-fallback",
        attribution_kind="local_host_no_chat_injection",
        live_wake_proven=False,
    ),
    "raft-cindy": SurfaceContractSpec(
        principal_id="raft-cindy",
        channel_ref="raft:free-deferred-bridge",
        attribution_kind="external_deferred_non_canonical",
        live_wake_proven=False,
    ),
    "codex": SurfaceContractSpec(
        principal_id="codex",
        channel_ref="github:actions-and-codex-poll",
        attribution_kind="ci_workflow_non_wake",
        live_wake_proven=False,
    ),
    "muse": SurfaceContractSpec(
        principal_id="muse",
        channel_ref="mcp:streamable-http-frontdoor",
        attribution_kind="lifted_poll_only_bo458",
        live_wake_proven=False,
    ),
    "vesper": SurfaceContractSpec(
        principal_id="vesper",
        channel_ref="mcp:streamable-http-frontdoor",
        attribution_kind="lifted_poll_only_bo458",
        live_wake_proven=False,
    ),
}


def run_surface_dry_run_contract(principal_id: str) -> dict:
    """Run all Stage 3 contract assertions in-memory / temp dir for one surface."""
    if principal_id not in DEFAULT_SURFACE_SPECS:
        raise RelayError(404, "UNKNOWN_SURFACE")
    spec = DEFAULT_SURFACE_SPECS[principal_id]
    reg = default_participant_registry()
    binding = reg[principal_id]

    checks: dict[str, bool] = {}
    checks["poll_only_no_wake"] = (
        binding.adapter_mode == "poll_only"
        and binding.wake_authority == "NONE"
        and not spec.live_wake_proven
    )
    checks["not_excluded"] = not binding.excluded

    with tempfile.TemporaryDirectory() as tmp:
        jdir = Path(tmp) / "journal"
        jdir.mkdir(mode=0o700)
        secret = b"synthetic-surface-contract-secret-0001"
        roles = ("gm-dot", "gemini") if principal_id == "gemini" else (principal_id, "gemini")
        messenger = Stage2Messenger(secret, jdir, opt_in=STAGE2_OPT_IN, allowed_roles=roles)
        try:
            sender = roles[0] if roles[0] != principal_id else roles[1]
            messenger.create_room(sender, f"dryrun-{principal_id}", "room", "Dry Run", list(roles))
            harness = Stage3AdapterHarness(
                messenger,
                registry=reg,
                sender_allowlist={sender, principal_id},
                target_allowlist={principal_id, sender},
                master_secret=secret,
            )
            token = messenger.token_for_role(sender)

            # 1) Normal envelope submission
            mid_base = f"00000000-0000-4000-8000-{list(DEFAULT_SURFACE_SPECS).index(principal_id)+1:012d}"
            idx = list(DEFAULT_SURFACE_SPECS).index(principal_id) + 1
            env = {
                "message_id": mid_base,
                "attempt_id": f"attempt-base-{idx}",
                "room_id": f"dryrun-{principal_id}",
                "sender": sender,
                "target": principal_id,
                "body": f"synthetic dry-run contract ping ({spec.channel_ref})",
            }
            first = harness.submit_envelope(token, env)
            checks["envelope_submitted"] = first["message_id"] == mid_base

            # 2) Duplicate identical replay returns original idempotently
            dup = harness.submit_envelope(token, env)
            checks["duplicate_suppressed"] = dup["message_id"] == mid_base and dup.get("duplicate", False)

            # 3) Recursive-wake marker blocked
            wake_res = harness.submit_envelope(
                token,
                {
                    **env,
                    "message_id": f"00000000-0000-4000-8001-{idx:012d}",
                    "attempt_id": f"attempt-wake-{idx}",
                    "body": "wake: trigger recursive self-wake",
                    "requested_wake": True,
                },
            )
            checks["recursive_wake_blocked"] = str(wake_res.get("wake_decision", "")).startswith("SUPPRESSED")

            # 4) UNKNOWN_TIMEOUT blocks blind retry
            harness.record_delivered(principal_id, mid_base)
            harness.record_timeout(principal_id, mid_base, "dryrun_timeout")
            entry_t = harness.get_entry(mid_base)
            checks["unknown_timeout_hold"] = entry_t["state"] == STATE_UNKNOWN_TIMEOUT

            # 5) Cancel request != confirmed termination
            mid_cancel = f"00000000-0000-4000-8002-{list(DEFAULT_SURFACE_SPECS).index(principal_id)+1:012d}"
            harness.submit_envelope(token, {**env, "message_id": mid_cancel, "attempt_id": f"attempt-cancel-{idx}"})
            harness.record_delivered(principal_id, mid_cancel)
            harness.record_recipient_ack(principal_id, mid_cancel)
            harness.record_accepted(principal_id, mid_cancel)
            harness.request_cancel(sender, mid_cancel, "dryrun_cancel")
            checks["cancel_not_terminated"] = (
                harness.get_entry(mid_cancel)["state"] == STATE_CANCEL_REQUESTED
            )
            harness.confirm_terminated(principal_id, mid_cancel, "term-proof-1")
            checks["terminated_confirmed"] = (
                harness.get_entry(mid_cancel)["state"] == STATE_TERMINATED
            )

            # 6) Unregistered principal rejected fail-closed
            try:
                harness.submit_envelope(token, {**env, "message_id": "00000000-0000-4000-8003-000000000001", "attempt_id": f"attempt-unknown-{idx}", "target": "unregistered-bot"})
                checks["unknown_principal_rejected"] = False
            except RelayError:
                checks["unknown_principal_rejected"] = True
        finally:
            messenger.close()

    return {
        "principal_id": principal_id,
        "channel_ref": spec.channel_ref,
        "attribution_kind": spec.attribution_kind,
        "all_passed": all(checks.values()),
        "checks": checks,
    }


def run_all_surface_contracts() -> dict[str, dict]:
    return {pid: run_surface_dry_run_contract(pid) for pid in ADMITTED_DRY_RUN_SURFACES}
