# LDW Chat Relay — Release Roadmap

Last updated: 2026-12-20
Repository: `LowcountryDigitalWorks/infrastructure-tools` (`chat-relay/`)
Tracking issue: `#207`

## Merged Baseline (`main`)

All five stacked draft PRs merged cleanly in exact order with **5/5 green CI** on every PR and **zero conflicts**:

| Order | PR | Scope | Head SHA | Merge Commit SHA |
|---:|---|---|---|---|
| 1 | `#307` | Stage 1 durable journal remediation (`synchronous=EXTRA`, proof script, Stage 2/3 design docs) | `122915078968d0c5d3579efc6280146ad659762a` | `1fc84741e4649b2f52ea832184e732dc2303ce74` |
| 2 | `#353` | `run_stage1_proof.sh` `PYTHONPATH` fix | `d4c13085a76f3006cb1a2a96b6be116f13a0785e` | `cb8b276ff2c8a05f7fc8b7c07daadd01cdd74d35` |
| 3 | `#356` | Stage 1 cursor pagination + Stage 2 v0 messenger foundation + `chat-relay-beats01-proof.yml` | `bbd74607174694cff3169037e4b91ce94948ff8e` | `ad31da0e820fc18850c08db9f65c96b14bab7c85` |
| 4 | `#357` | Stage 3 v0 poll-only adapter harness (`stage3_adapters.py`) | `f8112920628918c7aa76c8c00eae7f40a7a30c70` | `57c72bdf73d3472f42b3eb5f4d8968b4d90fbcf3` |
| 5 | `#358` | Stage 4 v0 single trigger owner (`stage4_triggers.py`) + Stage 5 v0 continuity handoff (`stage5_continuity.py`) | `b524d5fc26d48c773fa6563d03f55c5d3b124457` | `3ba52e5487e64b619bbf7d4952ce2006a01fa178` |

- **Merged `main` HEAD**: `3ba52e5487e64b619bbf7d4952ce2006a01fa178`
- **Host proof (`ldw-beats-01`)**: `LDW-RELAY-BEATS01-PR358-RESULT: PASS` (Ubuntu 26.04.1 LTS, Python 3.14.4, SQLite 3.46.1, non-root `ldwadmin`, 32/32 blob-verified files, **158 tests OK**, 0 warnings, 0 leftover SQLite files, log SHA-256 `2c7b9f582f48867d1040cc032405b4f00c6836564ff76c900e19f2ca49fbd1e4`, `#207` comment `7885440741`).
- **Manual-dispatch workflow**: `.github/workflows/chat-relay-beats01-proof.yml` is now live on `main` (blob SHA `a84689fd9485d69fa0f671c0c5e8e6ad7ffd3c61`).
- **Guardrails**: `$0` incremental spend, zero external dependencies, synthetic/public data only, zero secrets, no standing listener, Muse/Vesper excluded from `#207`.

## Post-Merge Integration & Hardening (this pass)

- `chat-relay/test_e2e_relay_flow.py`: End-to-end Stages 1–5 integration test exercising DST-aware Stage 4 occurrence → Stage 2 persistent room/cursor/restart → Stage 3 poll-only delivery/ACK/`UNKNOWN_TIMEOUT` → Stage 5 `PRIMARY_BLOCKED` / `NO_RESUME` / alternate handoff / single terminal writer → external monotonic witness rollback detection.
- `chat-relay/snapshot_witness.py` + `chat-relay/test_snapshot_witness.py`: Minimal stdlib external monotonic snapshot-rollback witness (`MonotonicSnapshotWitness`, `FileBackedSnapshotWitness`) implementing the `DURABLE_MAILBOX.md` witness contract.
- **Intentionally kept unchanged**: Existing accepted modules (`relay.py`, `durable_mailbox.py`, `stage2_messenger.py`, `stage3_adapters.py`, `stage4_triggers.py`, `stage5_continuity.py`, and `run_stage1_proof.sh`) were left unrefactored to preserve exact reviewed contracts and avoid introducing churn into proven green code. Minor helper duplication (`_non_empty_id` / `_non_empty_token`, `seal_snapshot` / `verify_snapshot`) can be consolidated in a future minor cleanup if warranted.

## Near-Term Releases

1. **Dispatch `workflow_dispatch` on `ldw-beats-01`**: Trigger `.github/workflows/chat-relay-beats01-proof.yml` from GitHub Actions UI or `gh workflow run chat-relay-beats01-proof.yml` now that it is on `main`.
2. **Unified local CLI / loopback wiring**: Add a thin opt-in CLI wrapper exposing `Stage2Messenger`, `Stage3AdapterHarness`, `Stage4TriggerCoordinator`, and `Stage5ContinuityCoordinator` on loopback only (no standing listener by default).
3. **Unify SQLite storage path (optional future decision)**: Consolidate `journal.sqlite` and `stage2_messenger.sqlite` if owner/A&A decides to merge into one physical database file (flagged on `#207` comment `7884330329`).
4. **Stage 3 real-surface pilots (one at a time)**:
   - First pilot: sanitized GM Dot / Slack DM bridge (`D0CSVRFFMJ4`) with strict poll-only semantics and zero secret/attachment transit.
   - Second pilot: GrokBot lane with distinct scoped `principal_id`.
5. **M3 POSIX `O_NOFOLLOW` / VFS hardening on Ubuntu**: Move beyond trusted-local-directory assumptions using descriptor-relative `openat(..., O_NOFOLLOW | O_CLOEXEC)` (and Windows `FILE_FLAG_OPEN_REPARSE_POINT` if OfficePC fallback is activated).

## Medium-Term Releases

1. **Authenticated human web inbox**: Upgrade read-only `Stage2RoomBoardProjection` into an authenticated local inbox UI showing rooms, threads, unread counts, presence, and allowance separately (`UNKNOWN` when unobserved).
2. **Activepieces / single-trigger-owner wiring**: Connect admitted synthetic webhook/email triggers through `Stage4TriggerCoordinator` with explicit `America/New_York` DST handling and single-owner enforcement.
3. **External witness separation**: Host `FileBackedSnapshotWitness` (or equivalent CAS endpoint) in a separate restore/admin domain from the SQLite database.
4. **Stage 6 readiness gate**: Formalize optional external-offer / deployment criteria once Stages 1–5 real-surface pilots are proven.

## Honest Provider Wake Constraints

- **Default mode across all current participants is `poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority: "NONE"`)**.
- **GM Dot (Slack)**: Slack API delivers notifications only; inbound authenticated relay wake is **unproven**.
- **GrokBot**: No live wake qualified (**not admitted**).
- **Gemini**: Tool-invoked poll-only; no standing inbound relay wake (**unestablished**).
- **Codync / OfficePC**: Fallback Windows host only; no terminal injection from chat text (**not admitted**).
- **Raft / Cindy**: Optional deferred bridge; not LDW canonical storage (**not admitted**).
- **Muse / Vesper**: Explicitly excluded from `#207`.

Delivery into `IN_MAILBOX` is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion without an explicit recipient `START` receipt carrying a `native_run_id`.
