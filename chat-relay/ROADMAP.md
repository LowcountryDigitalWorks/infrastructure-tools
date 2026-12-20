# LDW Chat Relay — Release Roadmap

Last updated: 2026-12-20
Repository: `LowcountryDigitalWorks/infrastructure-tools` (`chat-relay/`)
Tracking issue: `#207`

## Merged Baseline (`main`)

All eleven PRs merged cleanly in exact order with **5/5 green CI** on every PR and **zero conflicts**:

| Order | PR | Scope | Head SHA | Merge Commit SHA |
|---:|---|---|---|---|
| 1 | `#307` | Stage 1 durable journal remediation (`synchronous=EXTRA`, proof script, Stage 2/3 design docs) | `122915078968d0c5d3579efc6280146ad659762a` | `1fc84741e4649b2f52ea832184e732dc2303ce74` |
| 2 | `#353` | `run_stage1_proof.sh` `PYTHONPATH` fix | `d4c13085a76f3006cb1a2a96b6be116f13a0785e` | `cb8b276ff2c8a05f7fc8b7c07daadd01cdd74d35` |
| 3 | `#356` | Stage 1 cursor pagination + Stage 2 v0 messenger foundation + `chat-relay-beats01-proof.yml` | `bbd74607174694cff3169037e4b91ce94948ff8e` | `ad31da0e820fc18850c08db9f65c96b14bab7c85` |
| 4 | `#357` | Stage 3 v0 poll-only adapter harness (`stage3_adapters.py`) | `f8112920628918c7aa76c8c00eae7f40a7a30c70` | `57c72bdf73d3472f42b3eb5f4d8968b4d90fbcf3` |
| 5 | `#358` | Stage 4 v0 single trigger owner (`stage4_triggers.py`) + Stage 5 v0 continuity handoff (`stage5_continuity.py`) | `b524d5fc26d48c773fa6563d03f55c5d3b124457` | `3ba52e5487e64b619bbf7d4952ce2006a01fa178` |
| 6 | `#359` | E2E Stages 1–5 integration test (`test_e2e_relay_flow.py`), monotonic snapshot witness (`snapshot_witness.py`), and initial `ROADMAP.md` | `5e7cb0475b744c56c0e3ccb1d8c27b579a1d197a` | `35bff20ff988594933c535e31f9111d2244dd66b` |
| 7 | `#360` | **Release A**: shared helpers (`relay_common.py`), SHA-256-verified audit exporter (`audit_export.py`), bounded HMAC-sealed dead-letter queue (`dead_letter.py`) + tests | `b3227b2062d09df8892984caada53d82254be64a` | `b6ed48f7ad3233bcb150315435cceec95cf1eb46` |
| 8 | `#361` | **Release B**: POSIX `O_NOFOLLOW` + `dir_fd` helper (`posix_open_safe.py`), unified CLI (`relay_cli.py`), loopback web inbox v0 (`web_inbox_v0.py`), and disabled-by-default `systemd --user` template (`deploy/`) + tests | `b15a478f61d2ee83a040d4834153bd5d444a12f0` | `c713447fdb903a4055bb4a497774322b13820942` |
| 9 | `#362` | **Release C**: roadmap refresh for Releases A/B baseline | `a34327eec9704e63af725431f7ad9accfe6166d0` | `0acd5ba5d3c794768f2fa3802949244ae3b27d21` |
| 10 | `#363` | **Release D**: deterministic policy/rate-limit engine (`policy_engine.py`) and dry-run Stage 3 surface contracts (`surface_contracts.py`) + tests | `427a5ca9a76d84cc40cf491847684894525014f2` | `8039d425a0c0eaa8172c39f58303776d59095a2d` |
| 11 | `#364` | **Release E**: strictly opt-in single-SQLite unified store (`unified_store.py`) + read-only legacy parity verifier + tests | `54d5e3134502ef2a11808b5dd6cf25116131cf17` | `07db39320f358585bc2f26e9797959f7e8b6e51d` |

- **Merged code `main` HEAD**: `07db39320f358585bc2f26e9797959f7e8b6e51d`
- **Local unit test suite**: **181/181 OK** in 4.586s (`env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py'`), 0 warnings, 0 leftover SQLite files.
- **Host proof (`ldw-beats-01`)**: `LDW-RELAY-BEATS01-PR358-RESULT: PASS` (Ubuntu 26.04.1 LTS, Python 3.14.4, SQLite 3.46.1, non-root `ldwadmin`, 32/32 blob-verified files, **158 tests OK**, 0 warnings, 0 leftover SQLite files, log SHA-256 `2c7b9f582f48867d1040cc032405b4f00c6836564ff76c900e19f2ca49fbd1e4`, `#207` comment `7885440741`).
- **Manual-dispatch workflow**: `.github/workflows/chat-relay-beats01-proof.yml` is live on `main` (blob SHA `a84689fd9485d69fa0f671c0c5e8e6ad7ffd3c61`).
- **Guardrails**: `$0` incremental spend, zero external dependencies, synthetic/public data only, zero secrets, no standing live listener started, Muse/Vesper excluded from `#207`.

## Design Rationale (Releases D & E)

1. **Rollback journal (`DELETE`) + `synchronous=EXTRA` over `WAL` (`unified_store.py`)**: Per SQLite official docs, `synchronous=EXTRA` extends `FULL` by syncing the parent directory after unlinking the rollback journal, preventing committed transactions from disappearing on power loss. Combined with single-writer Relay workloads and zero `-wal`/`-shm` sidecar drift, `DELETE` + `EXTRA` simplifies backup, hash-sealing, and clean-directory assertions.
2. **Defense-in-depth read-only legacy parity URI (`_read_sqlite_readonly`)**: Legacy `journal.sqlite` and `stage2_messenger.sqlite` checks use percent-encoded `file:<path>?mode=ro&cache=private` URIs (per `sqlite.org/uri.html` so `?`/`#` in paths cannot alter query parsing) paired with `PRAGMA query_only=ON;` and `PRAGMA trusted_schema=OFF;` so parity inspection cannot mutate or execute untrusted schema code.
3. **Strict opt-in consolidation gate**: `UnifiedRelayStore` refuses initialization without `opt_in="LDW_UNIFIED_STORE_OPT_IN_V1"` and never alters or deletes legacy database files. Existing `Stage2Messenger` (`rooms`, `room_messages`) and `DurableMailbox` (`messages`) remain authoritative until Eddie explicitly opts in.
4. **Deterministic policy engine (`policy_engine.py`)**: Zero-dependency sliding-window quotas, burst caps, payload guards, capability checks, `America/New_York` DST-aware quiet hours (`ALLOW`/`DEFER`/`DENY`), hard Muse/Vesper exclusion (`403 PRINCIPAL_EXCLUDED`), and domain-separated HMAC-SHA256 snapshot sealing (`DURABLE_TAMPER`).
5. **Surface dry-run contracts (`surface_contracts.py`)**: Verifies all 5 admitted participants (`gm-dot`, `grokbot`, `gemini`, `officepc`, `raft-cindy`) with zero live network calls, asserting `poll_only` / `wake_authority="NONE"`, duplicate suppression, recursive-wake suppression (`SUPPRESSED_*`), `UNKNOWN_TIMEOUT` hold, cancel-vs-terminated distinction, and Muse/Vesper exclusion.

## Autonomous `ldw-beats-01` Access Boundary (Verified Honest State)

- GitHub MCP does **not** expose `workflow_dispatch`.
- The cloud execution sandbox has no persistent Tailscale/SSH route to `ldw-beats-01`.
- No unapproved credentials or public ports were created, and `.github/workflows/**` was not modified.
- **Exact Eddie-gated step to run the fresh proof on `ldw-beats-01`**:
  ```bash
  gh workflow run chat-relay-beats01-proof.yml
  ```

## Next Autonomous Candidates (Zero Spend / Synthetic Only)

1. **Unified store read-only CLI integration (`relay_cli.py`)**: Add `parity-check` subcommand wrapping `verify_legacy_parity()` for one-shot operator diagnostics.
2. **Stage 2/3 SQLite persistence bridge for `audit_export.py`**: Export real `Stage2Messenger` room snapshots and `Stage3AdapterHarness` ledger snapshots alongside `DeadLetterQueue` and `FileBackedSnapshotWitness`.
3. **M3 integration tests**: Exercise `posix_open_safe.open_safe_relative` against synthetic rotated journal/witness directories and document Windows `OfficePC` fallback tests.
4. **Stage 6 readiness checklist (docs only)**: Capture explicit license, tenant isolation, support, privacy, and cost gates without assuming commercialization.

## Eddie-Gated Live Steps (Require Explicit Owner Action)

1. **Run `ldw-beats-01` CI proof on updated `main`**: `gh workflow run chat-relay-beats01-proof.yml`
2. **Optional loopback web inbox smoke test**: Follow `chat-relay/deploy/README.md` to copy `ldw-relay-beats01.service.template` to `~/.config/systemd/user/` and start manually (remains disabled by default).
3. **Optional SQLite storage consolidation decision**: Choose whether to keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after parity verification (`#207` comment `7884330329`).
4. **First real-surface Stage 3 pilot**: Sanitized GM Dot / Slack DM bridge (`D0CSVRFFMJ4`) with strict poll-only semantics and zero secret/attachment transit; second pilot: GrokBot lane with distinct scoped `principal_id`.

## Honest Provider Wake Constraints

- **Default mode across all current participants is `poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority: "NONE"`)**.
- **GM Dot (Slack)**: Slack API delivers notifications only; inbound authenticated relay wake is **unproven**.
- **GrokBot**: No live wake qualified (**not admitted**).
- **Gemini**: Tool-invoked poll-only; no standing inbound relay wake (**unestablished**).
- **Codync / OfficePC**: Fallback Windows host only; no terminal injection from chat text (**not admitted**).
- **Raft / Cindy**: Optional deferred bridge; not LDW canonical storage (**not admitted**).
- **Muse / Vesper**: Explicitly excluded from `#207`.

Delivery into `IN_MAILBOX` is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion without an explicit recipient `START` receipt carrying a `native_run_id`.
