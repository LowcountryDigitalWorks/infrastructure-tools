# LDW Chat Relay — Release Roadmap

Last updated: 2026-12-20
Repository: `LowcountryDigitalWorks/infrastructure-tools` (`chat-relay/`)
Tracking issue: `#207`

## Merged Baseline (`main`)

All 16 PRs merged sequentially with green CI and zero conflicts:

| Order | PR | Scope | Merge Commit SHA |
|---:|---|---|---|
| 1 | `#307` | Stage 1 durable journal remediation (`synchronous=EXTRA`, proof script, Stage 2/3 design docs) | `1fc84741e4649b2f52ea832184e732dc2303ce74` |
| 2 | `#353` | `run_stage1_proof.sh` `PYTHONPATH` fix | `cb8b276ff2c8a05f7fc8b7c07daadd01cdd74d35` |
| 3 | `#356` | Stage 1 cursor pagination + Stage 2 v0 messenger foundation + `chat-relay-beats01-proof.yml` | `ad31da0e820fc18850c08db9f65c96b14bab7c85` |
| 4 | `#357` | Stage 3 v0 poll-only adapter harness (`stage3_adapters.py`) | `57c72bdf73d3472f42b3eb5f4d8968b4d90fbcf3` |
| 5 | `#358` | Stage 4 v0 single trigger owner (`stage4_triggers.py`) + Stage 5 v0 continuity handoff (`stage5_continuity.py`) | `3ba52e5487e64b619bbf7d4952ce2006a01fa178` |
| 6 | `#359` | E2E Stages 1–5 integration test (`test_e2e_relay_flow.py`), monotonic snapshot witness (`snapshot_witness.py`), initial `ROADMAP.md` | `35bff20ff988594933c535e31f9111d2244dd66b` |
| 7 | `#360` | **Release A**: `relay_common.py`, `audit_export.py`, `dead_letter.py` + tests | `b6ed48f7ad3233bcb150315435cceec95cf1eb46` |
| 8 | `#361` | **Release B**: `posix_open_safe.py`, `relay_cli.py`, `web_inbox_v0.py`, disabled `deploy/` `systemd --user` template + tests | `c713447fdb903a4055bb4a497774322b13820942` |
| 9 | `#362` | **Release C**: `ROADMAP.md` baseline refresh | `0acd5ba5d3c794768f2fa3802949244ae3b27d21` |
| 10 | `#363` | **Release D**: `policy_engine.py` (quotas/burst/DST quiet hours/HMAC seal) & `surface_contracts.py` (5 dry-run contracts) + tests | `8039d425a0c0eaa8172c39f58303776d59095a2d` |
| 11 | `#364` | **Release E**: opt-in `unified_store.py` (single SQLite + `DELETE`/`EXTRA` + witness hook) & read-only parity verifier | `07db39320f358585bc2f26e9797959f7e8b6e51d` |
| 12 | `#365` | **Release F**: `ROADMAP.md` refresh + SQLite design rationale | `c43e8bee89b1c909ecf556639ad59fb6fbb89747` |
| 13 | `#366` | Unattended `push` trigger on `main` (path-filtered to `chat-relay/**` + workflow file, `contents: read`, zero secrets) | `635a2081cd4e4adc911518caab07c9c85ffe07a4` |
| 14 | `#367` | Fix unclosed `sqlite3.Connection` `ResourceWarning` on init/PRAGMA errors in `unified_store.py` + regression spy | `3132bde48454d9436b41239e836d2546f90c33d6` |
| 15 | `#368` | **Release G**: read-only `relay_doctor.py` CLI & opt-in `unified_store_cli.py` + tests | `73a4fa26b4a312ea2353bb1fa92f127e177b0062` |
| 16 | `#369` | **Release H**: synthetic `pilot_check.py` CLI (`gm-dot`/`gemini` + Stage 4/5 smoke) & `web_inbox_v0.py` readability polish | `13489c18ff47ac8f29dbc75606259688b7b1033e` |

- **Merged code `main` HEAD**: `13489c18ff47ac8f29dbc75606259688b7b1033e`
- **Local unit test suite**: **191/191 OK** in 4.576s (`env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py'`), 0 warnings, 0 leftover SQLite files.
- **Automated `ldw-beats-01` host proof**: Verified at `#367` merge `3132bde4` (job `156297113513`, `#207` comment `7890646630`): **232 discovery tests + 1 explicit Stage 1 test PASS**, cleanup confirmed, **zero SQLite `ResourceWarning` lines** (down from 1 warning on `#366`). Note: automated CI host proof only, not an agent wake or deployment; Stage 1 wrapper still marks `DurableMailbox` cursor recovery unproved.
- **Guardrails**: `$0` incremental spend, zero external dependencies, synthetic/public data only, zero secrets, no standing live listener started, Muse/Vesper excluded from `#207`.

## Operator CLI Quick Reference (All Zero-Dep / Read-Only by Default)

```bash
# 1. Read-only diagnostics (runtime, imports, registry guardrails, store dir perms/sidecars)
env -u PYTHONPATH python3 chat-relay/relay_doctor.py --json --strict

# 2. Synthetic Stage 3/4/5 pilot check (gm-dot + gemini by default, or --surface all)
env -u PYTHONPATH python3 chat-relay/pilot_check.py --surface all

# 3. Opt-in UnifiedRelayStore status / integrity / non-mutating legacy parity check
env -u PYTHONPATH python3 chat-relay/unified_store_cli.py \
  --opt-in LDW_UNIFIED_STORE_OPT_IN_V1 --synthetic-dev-key \
  --unified-dir /path/to/unified verify-parity \
  --legacy-stage2 /path/to/stage2_messenger.sqlite
```

## Eddie-Gated Live Steps

1. Optional loopback web inbox smoke test via `chat-relay/deploy/README.md` (disabled by default; `127.0.0.1` only).
2. Decide whether to keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).
3. Admit first real-surface Stage 3 pilot (sanitized GM Dot / Slack DM bridge `D0CSVRFFMJ4`, poll-only, zero secrets/attachments).
4. Runner isolation and author-excluded release review remain separate governance gates.

## Honest Provider Wake Constraints

- **Default mode across all current participants is `poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority: "NONE"`)**.
- **GM Dot (Slack)**: Notifications only; inbound authenticated relay wake is **unproven**.
- **GrokBot**: No live wake qualified (**not admitted**).
- **Gemini**: Tool-invoked poll-only; no standing inbound relay wake (**unestablished**).
- **Codync / OfficePC**: Fallback Windows host only; no terminal injection from chat text (**not admitted**).
- **Raft / Cindy**: Optional deferred bridge; not LDW canonical storage (**not admitted**).
- **Muse / Vesper**: Explicitly excluded from `#207`.

Delivery into `IN_MAILBOX` is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion without an explicit recipient `START` receipt carrying a `native_run_id`.
