# LDW Chat Relay — Release Roadmap

Last updated: 2026-12-20
Repository: `LowcountryDigitalWorks/infrastructure-tools` (`chat-relay/`)
Tracking issue: `#207`

## Merged Baseline (`main`)

All eight PRs merged cleanly in exact order with **5/5 green CI** on every PR and **zero conflicts**:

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

- **Merged code `main` HEAD**: `c713447fdb903a4055bb4a497774322b13820942`
- **Local unit test suite**: **173/173 OK** in 4.469s (`env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -v`), 0 warnings, 0 leftover SQLite files.
- **Host proof (`ldw-beats-01`)**: `LDW-RELAY-BEATS01-PR358-RESULT: PASS` (Ubuntu 26.04.1 LTS, Python 3.14.4, SQLite 3.46.1, non-root `ldwadmin`, 32/32 blob-verified files, **158 tests OK**, 0 warnings, 0 leftover SQLite files, log SHA-256 `2c7b9f582f48867d1040cc032405b4f00c6836564ff76c900e19f2ca49fbd1e4`, `#207` comment `7885440741`).
- **Manual-dispatch workflow**: `.github/workflows/chat-relay-beats01-proof.yml` is live on `main` (blob SHA `a84689fd9485d69fa0f671c0c5e8e6ad7ffd3c61`).
- **Guardrails**: `$0` incremental spend, zero external dependencies, synthetic/public data only, zero secrets, no standing live listener started, Muse/Vesper exclusion lifted (Dec 20, 2026) under poll-only / `BO#458` gates.

## Autonomous `ldw-beats-01` Access Boundary (Verified Honest State)

- GitHub MCP does **not** expose `workflow_dispatch`.
- The cloud execution sandbox has no persistent Tailscale/SSH route to `ldw-beats-01`.
- No unapproved credentials or public ports were created, and `.github/workflows/**` was not modified.
- **Exact Eddie-gated step to run the fresh proof on `ldw-beats-01`**:
  ```bash
  gh workflow run chat-relay-beats01-proof.yml
  ```

## Next Autonomous Candidates (Zero Spend / Synthetic Only)

1. **Stage 2/3 SQLite persistence bridge for `audit_export.py`**: Add a thin helper exporting real `Stage2Messenger` room snapshots and `Stage3AdapterHarness` ledger snapshots alongside `DeadLetterQueue` and `FileBackedSnapshotWitness`.
2. **CLI subcommand expansion (`relay_cli.py`)**: Add `schedule` (Stage 4 DST-aware `America/New_York` occurrence preview) and `inbox-check` (read-only `Stage2RoomBoardProjection` JSON summary).
3. **M3 integration tests**: Exercise `posix_open_safe.open_safe_relative` against synthetic rotated journal/witness directories and document Windows `OfficePC` fallback tests.
4. **Stage 6 readiness checklist (docs only)**: Capture explicit license, tenant isolation, support, privacy, and cost gates without assuming commercialization.

## Eddie-Gated Live Steps (Require Explicit Owner Action)

1. **Run `ldw-beats-01` CI proof on updated `main`**: `gh workflow run chat-relay-beats01-proof.yml`
2. **Optional loopback web inbox smoke test**: Follow `chat-relay/deploy/README.md` to copy `ldw-relay-beats01.service.template` to `~/.config/systemd/user/` and start manually (remains disabled by default).
3. **Optional SQLite storage consolidation**: Decide whether to merge `journal.sqlite` and `stage2_messenger.sqlite` into one physical database file (flagged on `#207` comment `7884330329`).
4. **First real-surface Stage 3 pilot**: Sanitized GM Dot / Slack DM bridge (`D0CSVRFFMJ4`) with strict poll-only semantics and zero secret/attachment transit; second pilot: GrokBot lane with distinct scoped `principal_id`.

## Honest Provider Wake Constraints

- **Default mode across all current participants is `poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority: "NONE"`)**.
- **GM Dot (Slack)**: Slack API delivers notifications only; inbound authenticated relay wake is **unproven**.
- **GrokBot**: No live wake qualified (**not admitted**).
- **Gemini**: Tool-invoked poll-only; no standing inbound relay wake (**unestablished**).
- **Codync / OfficePC**: Fallback Windows host only; no terminal injection from chat text (**not admitted**).
- **Raft / Cindy**: Optional deferred bridge; not LDW canonical storage (**not admitted**).
- **Muse / Vesper**: `#207` exclusion lifted by Eddie (Dec 20, 2026) — admitted strictly `poll_only` / `wake_authority: "NONE"` under `BO#458`; needs front-door adapter for Gate A HMAC. See `chat-relay/SURFACE_SPECS.md`.
- **Codex**: `poll_only` / `wake_authority: "NONE"`; GitHub CI does not wake Codex; checkout is not a queue; API/OIDC auth not `$0`-qualified. See `chat-relay/SURFACE_SPECS.md`.

Delivery into `IN_MAILBOX` is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion without an explicit recipient `START` receipt carrying a `native_run_id`.

## Release K — Near-Real-Time Event Signaler & Trigger Matrix (2026-12-20)

- **`chat-relay/event_signal.py` (+ `test_event_signal.py`):** Zero-dependency, opt-in, **payload-free monotonic event/poke signaler** emitting only `room_id`, `seq`, `changed_at`, `event_type`, and deterministic `etag` (never message bodies or credentials).
  - Burst coalescing / debounce windows and per-surface rate-limit floors (`DEFAULT_SURFACE_SIGNAL_PROFILES`).
  - Muse / Vesper recommended polling metadata updated in `stage3_adapters.py` and `stage4_triggers.py` (`RECOMMENDED_POLL_FLOORS_S`) to the **5 min safe auth poll floor** (documenting **~1 min** cron floor and **5s** unauth hook floor with free-plan quota caveat).
  - Atomic `signal.json` + ETag snapshot writer (temp file + `os.replace()`) and `should_wake_from_signal()` helper so lightweight `>=5s` hooks only wake a full agent turn when `seq` advances.
  - Preserves all invariants: `wake != START`, `ACK != completion`, `UNKNOWN_TIMEOUT` hold, duplicate no-op, conflict `409`, sequence regression `409`, zero standing listener, zero external deps, synthetic/public data only.
- **Cross-Platform Near-Real-Time Trigger Matrix:** See `chat-relay/SURFACE_SPECS.md` Section 6 (including copy-ready instruction for Eddie to lower Muse's live Agent Relay Cloud poll from 15 min to 5 min, and future opt-in `$0` Cloudflare Worker/Durable Object or `ldw-beats-01` local `signal.json` transports).

## Release L — Cursor Recovery Proof, CLI Signal Wiring & Front-Door Bearer v0 (2026-12-20)

- **`chat-relay/test_cursor_recovery.py`:** Dedicated crash/restart cursor recovery regression suite covering **both** `DurableMailbox` (`expires_ms:message_id` cursor, save-after-capture only, exact duplicate no-op, `409 MESSAGE_ID_CONFLICT`, bounded page resumption across close/reopen) and `UnifiedRelayStore` (`s2_cursors` `next_after_seq` persistence/replay, duplicate no-op, conflict hold, bounded page resumption across close/reopen).
- **`chat-relay/frontdoor_bearer.py` (+ `test_frontdoor_bearer.py`):** Stdlib-only, offline/unit-tested v0 front-door per-role bearer adapter contract for surfaces without per-request HMAC signing (e.g., Muse/Vesper custom connectors). Stores/compares only SHA-256 digests (`hmac.compare_digest`), enforces role→principal→room/action allowlists and expiry (`401`/`403`), enforces `8 KiB` body / `16 KiB` JSON / unknown-field rejection, rejects secret markers, and emits Stage 2/3 envelopes preserving `wake_authority="NONE"` and capture-before-ACK. Zero real tokens, zero port binding, no standing listener.
- **End-to-end `event_signal.py` wiring:** Added `signal-emit`, `signal-check`, and optional `room post --signal-file` in `relay_cli.py`, plus `evaluate_signal_hook_hint()` in `stage4_triggers.py` (no standing daemon).
- **Doctor & Pilot checks:** Registered `event_signal` and `frontdoor_bearer` in `relay_doctor.py` (`CORE_MODULES` = 18) and added `run_signal_and_frontdoor_smoke()` in `pilot_check.py`.

## Release M — Deep-Dive Hardening, Conditional HTTP Polling & Retry Backoff (2026-12-20)

### Verified Research Findings & Trade-Offs
- **SQLite durability (`DELETE` + `EXTRA` vs `WAL`):** Retaining `journal_mode=DELETE` + `synchronous=EXTRA` (POSIX) avoids lingering `-wal`/`-shm` sidecars and guarantees single-file commit durability across power loss (`WAL` + `NORMAL` can silently roll back the most recent committed transaction). Added `PRAGMA secure_delete=ON` (zeroes freed B-tree/overflow pages), `PRAGMA temp_store=MEMORY` (keeps temp tables off disk), and `PRAGMA fullfsync=ON` on Darwin hosts.
- **RFC 9110 Conditional Polling (`ETag` / `If-None-Match` → `304`):** `web_inbox_v0.py` now computes SHA-256 ETags on `/api/rooms` and `/api/rooms/<room_id>`, supports weak/strong `If-None-Match` matching returning `304 Not Modified` with empty body + preserved `ETag` + `Cache-Control: private, no-cache`, sets `timeout = 10`, `daemon_threads = True`, `request_queue_size = 16`, and adds `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cross-Origin-Resource-Policy: same-origin`. Still strictly loopback-only and disabled by default.
- **`systemd --user` sandboxing (`deploy/ldw-relay-beats01.service.template`):** Added low-breakage least-privilege directives (`PrivateDevices`, `LockPersonality`, `RestrictSUIDSGID`, `RestrictRealtime`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `ProtectControlGroups`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `SystemCallArchitectures=native`, `MemoryMax=256M`, `TasksMax=32`, `LimitNOFILE=1024`). Still disabled by default; never enabled/started without Eddie's approval. Updated stale `deploy/README.md` line to reflect lifted Muse/Vesper `#207` exclusion under `BO#458`.
- **Multi-agent retry backoff with jitter (`dead_letter.py`):** Added `compute_backoff_delay_s()` (exponential backoff capped at `300s`, bounded CSPRNG jitter via `secrets.randbelow`) and `last_backoff_s` / `next_retry_at` metadata on `RETRY_WAIT` items to prevent synchronized retry storms across agents.

### Next Concrete Owner Gates
1. **Grokbot webhook variant confirmation (Eddie):** Confirm whether the target Routine Webhook uses `whsec_` base64 HMAC-SHA256 or Cursor-hosted `Authorization: Bearer` before admitting live wakes.
2. **Stage 3 real-surface pilot admission:** First real pilot candidate remains `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads only.
3. **Optional `$0` Cloudflare Worker / Durable Object poke layer:** Evaluated as lowest-latency future off-host transport for payload-free `signal.json` / ETag pokes if cross-network real-time triggers are approved later.
4. **Optional SQLite consolidation decision:** Keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).

## Release N — Atomic Write Hardening, SQLite Compaction & Structured Observability (2026-12-20)

### Deep-Dive Research Findings & Trade-Offs
- **POSIX atomic file-write safety (`O_NOFOLLOW`, `dir_fd`, `fsync`):** Static `lstat()` checks leave a TOCTOU symlink race window (as seen in `GHSA-w853-jp5j-5j7f`). `O_NOFOLLOW` protects only the leaf component, so anchoring parent directory traversal via `open_safe_dir()` (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), using CSPRNG temp names with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, calling `os.fchmod()` on the open fd instead of path-based `chmod()`, replacing via `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`, and `fsync`ing the parent directory fd closes both leaf-symlink races and post-rename power-loss entry loss.
- **SQLite compaction & `VACUUM INTO` backup:** Because `UnifiedRelayStore` retains `journal_mode=DELETE` + `synchronous=EXTRA`, `VACUUM` rebuilds the single file without leaving `-wal`/`-shm` sidecars (unlike WAL mode where a trailing `wal_checkpoint(TRUNCATE)` is mandatory or disk usage doubles). Adding explicit `compact_and_verify()` (`VACUUM` + `PRAGMA integrity_check` + sidecar refusal + HMAC seal + witness check) and `backup_to()` (`VACUUM INTO ?` refusing existing/symlink targets, `0600` mode, read-only integrity check) keeps snapshots compact and idempotent.
- **Zero-dep structured JSONL observability:** `relay_observability.py` standardizes single-line JSONL events (`ldw-relay-event-v1`) using `json.dumps` to block newline log injection, propagates 32-hex CSPRNG `correlation_id` values, recursively redacts sensitive key names and token prefixes (`Bearer`, `ghp_`, `github_pat_`, `xox*`, `whsec_`, `sk-`), preserves `wake_authority="NONE"`, and keeps in-memory buffers bounded (`JsonlEventSink`).
- **Multi-agent polling & poison-message hygiene:** Combines existing RFC 9110 `ETag`/`If-None-Match` (`304`) conditional reads (`web_inbox_v0.py`), payload-free monotonic `signal.json` hooks (`event_signal.py`), restart-verified cursor recovery (`test_cursor_recovery.py`), and bounded exponential backoff with CSPRNG jitter (`dead_letter.py`).

### Changes Landed in Release N
- **`chat-relay/posix_open_safe.py`:** Added `fsync_directory()` and `atomic_write_bytes()` (CSPRNG temp name, `O_NOFOLLOW | O_CLOEXEC`, `os.fchmod`, `os.replace` with `dir_fd`, parent dir `os.fsync`, symlink/non-regular target refusal).
- **`chat-relay/event_signal.py` & `chat-relay/snapshot_witness.py`:** Switched `write_signal_snapshot()` (`0644`) and `FileBackedSnapshotWitness._persist()` (`0600`) to `atomic_write_bytes()`.
- **`chat-relay/unified_store.py`:** Added `compact_and_verify()` and `backup_to(dest_path)` (`VACUUM INTO ?`, read-only `integrity_check`, sidecar refusal).
- **`chat-relay/relay_observability.py`:** New stdlib-only JSONL observability helper (`new_correlation_id`, `redact_sensitive`, `format_event_jsonl`, bounded `JsonlEventSink`).
- **`chat-relay/relay_doctor.py`:** Registered `relay_observability` in `CORE_MODULES` (`19/19`) and added `posix_dir_fsync_available` runtime check.
- **Tests:** Added `test_relay_observability.py` and targeted regression tests in `test_posix_open_safe.py`, `test_event_signal.py`, `test_snapshot_witness.py`, and `test_unified_store.py` (**269/269 discovery tests OK** under `-W error::ResourceWarning`).

### Next Concrete Owner Gates (Post-Release N)
1. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` base64 HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` before admitting live wakes.
2. **Stage 3 real-surface pilot admission:** First real pilot candidate remains `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads only; Muse-Vesper stays at 5-min `poll_only` under `BO#458` admission hold.
3. **Optional `$0` Cloudflare Worker / Durable Object poke layer:** Evaluated as future off-host transport for payload-free `signal.json` / ETag pokes if cross-network triggers are admitted later.
4. **Optional SQLite consolidation decision:** Keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).
5. **Independent release review & live listener gate:** Source merges and BEATS CI proofs do not authorize enabling the disabled `systemd --user` template or standing listener; Rerun & Tailscale ACL remain deferred.


## Release O — Persisted Dedupe Cache, Rotating JSONL Sink, DLQ Triage & Store CLI (2026-12-20)

### Deep-Dive Research Findings & Trade-Offs
- **Idempotency key TTL & bounded storage:** Keeping idempotency records forever grows memory/disk unbounded, while pruning too early opens replay windows (`sqliteforum.com`, `nageshdhope.me`). Persisting **digest-only** SHA-256 event fingerprints (`stage4-dedupe-v1`) via `atomic_write_bytes(..., mode=0o600)` preserves `409 EVENT_ID_CONFLICT` protection across restarts with zero message bodies on disk, paired with explicit `event_ttl_s` expiry pruning and `max_events` bounded eviction.
- **Poison-message quarantine & safe replay:** Dead-letter queues replace immediate silent loss with delayed silent loss unless operators can inspect oldest items and reclaim resolved slots (`dlthub.com`, `kestra.io`). Added FIFO `list_items()`, `quarantine_summary()` (utilization + oldest dead-letter age), and `prune_resolved()` that strictly refuses to drop `RETRY_WAIT`, `DEAD_LETTERED`, or `REPLAY_APPROVED` items.
- **Bounded, symlink-safe rotating JSONL logs:** Stdlib `RotatingFileHandler` alone does not enforce `O_NOFOLLOW` or `0600` fd-based permissions (`docs.python.org`). `RotatingJsonlFileSink` combines `open_safe_dir()`, `O_NOFOLLOW | O_APPEND | O_CLOEXEC`, `os.fchmod(fd, 0o600)`, `os.fsync(fd)`, parent-dir `fsync`, and size-capped rollover (`backup_count` bounded 1–20).
- **Operator compaction & backup CLI:** Exposed Release N's `compact_and_verify()` and `backup_to()` (`VACUUM INTO ?`) directly through `unified_store_cli.py` with `correlation_id` tracking on every JSON response.

### Changes Landed in Release O
- **`chat-relay/stage4_triggers.py`:** Added optional `event_ttl_s`, `max_events`, `prune_expired_events()`, `save_dedupe_state()`, and `load_dedupe_state()` (digest-only, `0600`, atomic write, symlink refusal).
- **`chat-relay/relay_observability.py`:** Added bounded, symlink-safe `RotatingJsonlFileSink` (`O_NOFOLLOW | O_APPEND | O_CLOEXEC`, `0600`, `fsync`, bounded rotation).
- **`chat-relay/dead_letter.py`:** Added `list_items()`, `prune_resolved()` (never prunes active/dead-lettered items), and `quarantine_summary()`.
- **`chat-relay/unified_store_cli.py`:** Added `compact` and `backup --dest <path>` subcommands plus `correlation_id` in structured JSON output.
- **Tests:** Added regression tests in `test_relay_observability.py`, `test_dead_letter.py`, `test_stage4_triggers.py`, and `test_unified_store_cli.py`.

### Next Concrete Owner Gates (Post-Release O)
1. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` base64 HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` before admitting live wakes.
2. **Stage 3 real-surface pilot admission:** First real pilot candidate remains `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads only; Muse-Vesper stays at 5-min `poll_only` under `BO#458` admission hold.
3. **Optional `$0` Cloudflare Worker / Durable Object poke layer:** Evaluated as future off-host transport for payload-free `signal.json` / ETag pokes if cross-network triggers are admitted later.
4. **Optional SQLite consolidation decision:** Keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).
5. **Independent release review & live listener gate:** Source merges and BEATS CI proofs do not authorize enabling the disabled `systemd --user` template or standing listener; Rerun & Tailscale ACL remain deferred.


## Release P — Backup Restore Drill, Symlink-Safe File Locking & Tamper-Evident Audit Bundles (2026-12-20)

### Deep-Dive Research Findings & Trade-Offs
- **Symlink-safe POSIX advisory locking (`fcntl.flock`):** Standard lockfile patterns that open with `O_TRUNC` or without `O_NOFOLLOW` are vulnerable to TOCTOU symlink truncation races (`GHSA-w853-jp5j-5j7f`, `CVE-2026-22701`). `advisory_file_lock()` opens lockfiles via `open_safe_dir()` + `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC` (without `O_TRUNC`), enforces `os.fchmod(fd, 0o600)`, uses `fcntl.flock(fd, LOCK_EX | LOCK_NB)` with bounded timeout, and never unlinks the lockfile on release so concurrent processes never race on inode replacement.
- **Isolated SQLite backup-and-restore drills:** Creating a `VACUUM INTO ?` snapshot proves only half of recoverability (`oneuptime.com`, `dejaos.feocey.com`). `verify_backup_restore_drill()` copies the backup into a fresh `0700` temp dir, runs read-only `PRAGMA integrity_check`, verifies zero sidecars, validates HMAC seal + optional monotonic witness head + optional per-table counts (`s2_cursors`, `s2_messages`, etc.) + optional `stage4-dedupe-v1` dedupe state, and verifies the original backup file SHA-256 is unchanged.
- **Tamper-evident canonical JSON audit bundles:** Inspired by stdlib-only canonical SHA-256 bundle verifiers (`AIVS` draft-stone-aivs-01, `veriker`), `audit_export.py` now writes bundles atomically at `0600` (`export_audit_bundle_file()`), verifies on-disk bundles refusing symlinks (`verify_audit_bundle_file()`), and exposes per-section SHA-256 digests (`compute_section_digests()`) for tamper localization.

### Changes Landed in Release P
- **`chat-relay/posix_open_safe.py`:** Added `advisory_file_lock()` (symlink/TOCTOU-safe `fcntl.flock` with bounded timeout, no `O_TRUNC`, no unlink-on-release, clean non-POSIX fallback).
- **`chat-relay/unified_store.py`:** Added `verify_backup_restore_drill()` (isolated temp restore, read-only integrity check, HMAC + witness + table counts + optional Stage 4 dedupe state, immutable source backup check).
- **`chat-relay/audit_export.py`:** Added `compute_section_digests()`, `export_audit_bundle_file()` (`0600` atomic write), and `verify_audit_bundle_file()` (symlink refusal + `DURABLE_TAMPER` detection).
- **`chat-relay/unified_store_cli.py`:** Added `verify-restore --backup <path> [--dedupe-state <path>]` subcommand emitting structured JSON with `correlation_id`.
- **Tests:** Added regression tests in `test_posix_open_safe.py`, `test_unified_store.py`, `test_audit_export.py`, and `test_unified_store_cli.py`.

### Next Concrete Owner Gates (Post-Release P)
1. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` base64 HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` before admitting live wakes.
2. **Stage 3 real-surface pilot admission:** First real pilot candidate remains `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads only; Muse-Vesper stays at 5-min `poll_only` under `BO#458` admission hold.
3. **Optional `$0` Cloudflare Worker / Durable Object poke layer:** Evaluated as future off-host transport for payload-free `signal.json` / ETag pokes if cross-network triggers are admitted later.
4. **Optional SQLite consolidation decision:** Keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).
5. **Independent release review & live listener gate:** Source merges and BEATS CI proofs do not authorize enabling the disabled `systemd --user` template or standing listener; Rerun & Tailscale ACL remain deferred.


## Release Q — Lock-Serialized Writers, Standard Webhooks Verifier & Hardening Smoke (2026-12-20)

### BEATS Proof Receipt Update
- **Release N (`#376`, merge `32a865d0088e39079d6423a9cb26da045e7d1073`):** All 4 PR-head checks AND all 4 exact merge-commit push checks (BEATS proof, Secret Scan, CodeQL JS, CodeQL C#) reached terminal `success` (`#207` comment `7892651908`). Copilot left non-blocking `COMMENTED` review notes only.

### Deep-Dive Research Findings & Trade-Offs
- **Cross-process writer serialization:** Wiring Release P's `advisory_file_lock()` (`open_safe_dir()` + `O_NOFOLLOW | O_CLOEXEC`, no `O_TRUNC`, no unlink-on-release) into `event_signal.write_signal_snapshot()`, `RotatingJsonlFileSink.emit()`, and `Stage4TriggerCoordinator.save_dedupe_state()` ensures concurrent `ldw-beats-01` invocations serialize cleanly on a stable `.lock` sidecar inode and never race on rotation or temp-replace ordering.
- **Standard Webhooks v1 (`whsec_` HMAC-SHA256) offline contract:** Per the Standard Webhooks specification (`webhook-id`, `webhook-timestamp`, space-delimited `v1,<base64>` `webhook-signature`), verification must operate strictly on exact raw request bytes `{webhook-id}.{webhook-timestamp}.{raw_body}`, enforce a `+/- 300s` replay window, compare candidates in constant time (`hmac.compare_digest`), strip `whsec_` before base64-decoding, and never log secrets or full signature headers. Building this strictly offline (`webhook_verify.py`, zero ports bound) keeps us ready for whichever variant Eddie confirms for Grokbot.
- **Integrated operator hardening smoke:** `pilot_check.py` now validates `advisory_file_lock()` contention (`423 LOCK_TIMEOUT`), `webhook_verify` (valid, rotated, stale, tampered), `export_audit_bundle_file()` / `verify_audit_bundle_file()` round-trips, and `verify_backup_restore_drill()` in one isolated, zero-network synthetic command.

### Changes Landed in Release Q
- **`chat-relay/event_signal.py`:** Wrapped `atomic_write_bytes()` in `write_signal_snapshot()` with `advisory_file_lock(target.with_name(f"{target.name}.lock"))`.
- **`chat-relay/relay_observability.py`:** Wrapped `RotatingJsonlFileSink.emit()` size check, rotation, append, and `fsync` with `advisory_file_lock(self._path.with_name(f"{self._path.name}.lock"))`.
- **`chat-relay/stage4_triggers.py`:** Wrapped `atomic_write_bytes()` in `save_dedupe_state()` with `advisory_file_lock(target.with_name(f"{target.name}.lock"))`.
- **`chat-relay/webhook_verify.py` (new):** Pure stdlib offline Standard Webhooks v1 verifier (`parse_whsec_key`, `sign_standard_webhook`, `verify_standard_webhook`) with key rotation, 300s skew guard, constant-time compare, optional `dedupe_check` hook, and zero port binding.
- **`chat-relay/relay_doctor.py`:** Registered `webhook_verify` in `CORE_MODULES` (`20/20`).
- **`chat-relay/pilot_check.py`:** Added `run_hardening_smoke()` covering lock contention, Standard Webhooks verification, tamper-evident audit bundle round-trip, and isolated SQLite backup-restore drill.
- **Tests:** Added `chat-relay/test_webhook_verify.py`.

### Next Concrete Owner Gates (Post-Release Q)
1. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` base64 HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` before admitting live wakes.
2. **Stage 3 real-surface pilot admission:** First real pilot candidate remains `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads only; Muse-Vesper stays at 5-min `poll_only` under `BO#458` admission hold.
3. **Optional `$0` Cloudflare Worker / Durable Object poke layer:** Evaluated as future off-host transport for payload-free `signal.json` / ETag pokes if cross-network triggers are admitted later.
4. **Optional SQLite consolidation decision:** Keep separate `journal.sqlite` + `stage2_messenger.sqlite` or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification (`#207` comment `7884330329`).
5. **Independent release review & live listener gate:** Source merges and BEATS CI proofs do not authorize enabling the disabled `systemd --user` template or standing listener; Rerun & Tailscale ACL remain deferred.


## Release R — Dual Webhook Verifiers, SQLite Composite Indexes & Operator Readiness (2026-12-20)

### BEATS Runner Status Update (`#207` Comment `7893180905`)
- **Runner blocker (14:35 ET read-only):** GitHub's repository runner API reports the registered `ldw-beats-01` runner **offline / not busy**. Post-merge push jobs for **Release O** (`50666930754`), **Release P** (`50668926888`), and **Release Q** (`50670253978`) are queued with no runner assigned (O waited >30 min). This is separate from PR-head CI (all 5/5 green) and local sandbox test suites. Existing BEATS/HW and CI owners should reconcile the registered runner service before dispatching new self-hosted runs.

### Deep-Dive Research Findings & Trade-Offs
- **SQLite `EXPLAIN QUERY PLAN` audit:** Inspecting `UnifiedRelayStore` (`unified_store.py`) revealed that all 9 record tables (`dm_messages`, `s2_rooms`, `s2_messages`, `s2_cursors`, `s2_presence`, `s3_lifecycle`, `s4_triggers`, `s5_handoffs`, `dead_letters`) had only `record_id` primary keys, forcing `SCAN <table>` + `USE TEMP B-TREE FOR ORDER BY` on `updated_at`-ordered bounded queries. Adding additive `CREATE INDEX IF NOT EXISTS idx_<table>_updated_at ON <table>(updated_at, record_id)` eliminates full table scans and temp B-trees without altering row HMAC seals or breaking existing DBs.
- **Bearer webhook verifier alongside Standard Webhooks v1:** Per OWASP, Hookdeck, and WebhookRelay guidance, `Authorization: Bearer` tokens authenticate the sender but do not provide body integrity or replay protection alone. `verify_bearer_webhook()` pairs constant-time SHA-256 digest compare (`hmac.compare_digest` over rotated digest lists) with payload size caps (`16 KiB`), `body_sha256` output, generic `401` errors (zero secret leakage), and an optional `dedupe_check(event_id)` hook. Both Grokbot candidate variants are now verified offline with zero ports bound.

### Changes Landed in Release R
- **`chat-relay/webhook_verify.py` (+ `test_webhook_verify.py`):** Added `verify_bearer_webhook()` alongside `verify_standard_webhook()` for full offline readiness across both Grokbot webhook variants.
- **`chat-relay/unified_store.py`:** Added composite `(updated_at, record_id)` indexes across all 9 record tables and read-only `explain_query_plans()`.
- **`chat-relay/pilot_check.py`:** Extended `run_hardening_smoke()` with `bearer_webhook_valid_rotated`, `bearer_webhook_rejects_wrong`, and `unified_store_index_plan_ok` checks (`9/9`).
- **`chat-relay/README.md`:** Added concise module map (20 core modules), operator CLI quick reference, and active governance holds.

### Next Concrete Owner Gates (Post-Release R)
1. **Reconcile `ldw-beats-01` runner (BEATS/HW & CI owners):** Investigate offline status blocking queued push proofs for Releases O/P/Q (`50666930754`, `50668926888`, `50670253978`).
2. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` (both offline verifiers now ready in `webhook_verify.py`).
3. **Stage 3 real-surface pilot admission:** `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads; Muse-Vesper remains 5-min `poll_only` under `BO#458` admission hold.
4. **Optional SQLite consolidation decision:** Keep separate legacy DBs or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification.
5. **Independent release review & live listener gate:** `systemd --user` template remains disabled by default; Rerun & Tailscale ACL remain deferred.


## Release S — Strict Config Loader, Preflight Doctor Bundle & DST/Soak Stress Tests (2026-12-20)

### BEATS Proof Receipt Update (`#207` Comment `7894074729`, 15:34 ET)
- **Runner recovered — all four previously queued exact-merge host proofs are now terminal `success` (no redispatch):**
  - **Release O** (`dfe00e22bfc99beadf6057286fc7ccb5d67e229b`): [run `50666930754`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/actions/runs/50666930754) — `success`
  - **Release P** (`c3e34da4abde5658eff89514ccd74fe22ff68f04`): [run `50668926888`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/actions/runs/50668926888) — `success`
  - **Release Q** (`db814c13de8805bae5c8916f42dfbae8b171d2b2`): [run `50670253978`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/actions/runs/50670253978) — `success`
  - **Release R** (`02cc96d043973196baf00ef7ed7b29cd0c2aa898`): [run `50671795994`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/actions/runs/50671795994) — `success`
- Each exact merge also retains terminal `success` Secret Scan, JavaScript CodeQL, and C# CodeQL. Per `#207` comment `7894074729`, this closes the offline-runner ambiguity only — it does **not** supply the missing author-excluded approving review for Q/R or authorize a standing listener / production acceptance.

### Deep-Dive Research Findings & Trade-Offs
- **Fail-closed env/config loader (`relay_config.py`):** Per Python typed-config and env-var security best practices, runtime config should validate early against an explicit allowlist, bound numeric ranges, avoid logging raw values, and refuse secret-bearing keys in non-secret config loaders. `LDW_RELAY_*` parsing uses strict regex/type validation, `ZoneInfo` verification, path-traversal refusal (`..`, NUL bytes), secret-key rejection (`TOKEN`, `SECRET`, `API_KEY`, `PASSWORD`, `AUTH`, etc.) without echoing values, and hard-blocks `LDW_RELAY_STANDING_LISTENER_ENABLED=true` while the live-listener gate remains held.
- **`America/New_York` DST boundary hygiene:** Using Python `zoneinfo` (PEP 615) and `fold` (PEP 495), spring-forward gap times (`2026-03-08 02:30`) fail UTC round-trip equality while fall-back overlaps (`2026-11-01 01:30`, `fold=0` EDT vs. `fold=1` EST) are exactly `3600s` apart in UTC. Always computing TTL/expiry in monotonic UTC epoch seconds prevents duplicate-suppression bugs across both transitions.
- **Concurrent advisory-lock soak testing:** Single passing runs hide race conditions. A 10-thread barrier-synchronized stress test (`100` operations across `EventSignaler.write_signal_snapshot()`, `RotatingJsonlFileSink.emit()`, and `Stage4TriggerCoordinator.save_dedupe_state()`) proves zero torn JSON, zero leftover `.tmp` files, and clean rotation under `advisory_file_lock()`.
- **Unified redacted preflight bundle (`relay_doctor.py`):** Extending `relay_doctor.py` with `check_config()`, `correlation_id`, `redact_sensitive()` JSON output, `signal.json` world-writable checks, `.lock` sidecar inventory, and read-only `PRAGMA quick_check;` (`mode=ro` URI, zero mutation, symlinks skipped) gives operators one safe, single-command diagnostic bundle.

### Changes Landed in Release S
- **`chat-relay/relay_config.py` (new) + `test_relay_config.py`:** Strict, zero-dep `LDW_RELAY_*` loader with fail-closed allowlist, secret rejection, bounds checking, timezone/path validation, standing-listener hold enforcement, and `to_safe_dict()`.
- **`chat-relay/test_soak_dst.py` (new):** `America/New_York` 2026 spring-forward/fall-back UTC monotonicity tests + 10-thread concurrent lock-serialized writer soak test.
- **`chat-relay/relay_doctor.py` + `test_relay_doctor.py`:** Registered `relay_config` (`21/21` core modules), added `check_config()`, `correlation_id`, `redact_sensitive()` JSON output, `signal.json` permission warning, `.lock` sidecar inventory, and read-only SQLite `PRAGMA quick_check;`.
- **`chat-relay/README.md` & `chat-relay/ROADMAP.md`:** Updated module map (`21` core modules), Release S summary, and O/P/Q/R terminal BEATS receipts.

### Next Concrete Owner Gates (Post-Release S)
1. **Author-excluded review disposition for Q/R/S (`#379`, `#380`, Release S PR):** Obtain independent human/reviewer approval where required before standing use (Copilot quota notices are not approvals).
2. **Grokbot webhook variant confirmation (Eddie):** Confirm `whsec_` HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` (both offline verifiers ready in `webhook_verify.py`).
3. **Stage 3 real-surface pilot admission:** `gm-dot` (Slack DM `D0CSVRFFMJ4`) + `gemini` poll-only with synthetic/public payloads; Muse-Vesper remains 5-min `poll_only` under `BO#458` admission hold.
4. **Optional SQLite consolidation decision:** Keep separate legacy DBs or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after read-only parity verification.
5. **Independent release review & live listener gate:** `systemd --user` template remains disabled by default; Rerun & Tailscale ACL remain deferred.

## Release T (Dec 20, 2026) — Reproducible Manifest Verifier, Real Multi-Process Soak & Operator Runbook

### Status & Upstream Proof Baseline
- **Prior `main` HEAD:** `eb198974a9c74d212e60f575faf1e7039abdcc65` (28 PRs merged: `#307`, `#353`, `#356`–`#381`).
- **BEATS proof check on `#207`:** Releases O (`50666930754`), P (`50668926888`), Q (`50670253978`), and R (`50671795994`) are confirmed **terminal `success`** (`#207` comment `7894074729`, `15:34 ET`). No separate Release S (`eb198974`) receipt comment has been posted on `#207` yet; it runs automatically via the `#366` `main` push workflow.

### Deep-Dive Research Findings (Zero External Dependencies, `$0` Spend)
1. **Deterministic SHA-256 directory manifest & exact membership closure:**
   - Hashing regular files in sorted POSIX relative path order with `hashlib.file_digest` (Python 3.11+ with chunked fallback) plus `O_NOFOLLOW` produces reproducible manifests that catch accidental or malicious drift (`missing`, `modified`, `unexpected`, `symlinks`) — closing the omitted-entry/extra-file gap documented in `#207` comment `7300903132`.
2. **Safe tar archive extraction (`PEP 706`):**
   - Python's `tarfile.extract(..., filter="data")` prevents path traversal, absolute paths, unsafe links, and device entries (referencing `CVE-2007-4559` / `CVE-2026-11940`). `release_manifest.py` layers pre-flight member inspection (no symlinks/hardlinks/devices/FIFOs, bounded file count & byte size) and uses `filter="data"` when supported, with an explicit resolved-root containment check and atomic `0600` writes for pre-PEP-706 Python 3.11.2 environments.
3. **Real OS subprocess contention testing (`fcntl.flock` & SQLite):**
   - Because POSIX `fcntl.flock` is scoped per open file description across processes, multi-threaded tests alone cannot prove cross-process mutual exclusion. `test_multiprocess_soak.py` spawns separate OS Python subprocesses synchronized on a shared start instant; it also surfaced a real mid-transaction `verify_integrity()` window when opening `UnifiedRelayStore` outside `advisory_file_lock()`, confirming lock-around-open+commit+close serialization for `DELETE` + `EXTRA` mode.

### Changes Landed in Release T
- `release_manifest.py` + `test_release_manifest.py`: deterministic `ldw-relay-release-manifest-v1` generator, duplicate-key & traversal-refusing loader, exact-closure verifier, atomic `0600` writer, and safe tar inspector/extractor with CLI (`generate` / `verify`).
- `test_multiprocess_soak.py`: 4-worker OS subprocess stress tests for `advisory_file_lock()` mutual exclusion, `EventSignaler` + `RotatingJsonlFileSink` concurrent writes, and `UnifiedRelayStore` serialized cross-process commits.
- `relay_config.py` wiring (100% backward compatible, zero listeners started):
  - `relay_cli.py`: added read-only `config-show` subcommand emitting `load_relay_config().to_safe_dict()` + `correlation_id`.
  - `web_inbox_v0.py`: added optional `config=` parameter on `make_inbox_handler()` and `create_loopback_server()` for validated `http_timeout_s`.
  - `event_signal.py`: added optional `default_poll_floor_s` and `signal_poll_floor_from_config()`.
- `OPERATOR_RUNBOOK.md`: concise pre-admission checklist covering local/CI preflight, manifest verification, backup/restore drill, Grokbot webhook variant decision, Cloudflare Worker poke option, `BO#458` hold, and rollback rules.
- `relay_doctor.py` + `README.md`: registered `release_manifest` (**22/22** core modules).

### Verification
- `env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q` (**302/302 OK**, 0 warnings).
- `PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --strict` (**OK**, `22/22` core modules, `Config: ok=True`).
- `PYTHONPATH=chat-relay python3 chat-relay/pilot_check.py --surface all` (**PASS**, `8/8` surfaces, Hardening `9/9`).
- `PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py config-show` (**OK**, secret-free validated JSON).

### Remaining Owner Gates
1. **Author-excluded review disposition** for Releases Q/R/S/T (`#379`–`#381`, Release T PR) before any production-acceptance claim.
2. **Grokbot webhook variant confirmation (Eddie):** `whsec_` base64 HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer` (both offline verifiers ready in `webhook_verify.py`).
3. **Stage 3 real-surface pilot admission:** `gm-dot` + `gemini` poll-only with synthetic/public payloads; `muse`/`vesper` remains 5-min `poll_only` under `BO#458` admission hold.
4. **Optional SQLite consolidation decision:** Keep separate legacy DBs or opt into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`) after parity verification.
5. **Standing listener gate:** `systemd --user` template stays disabled; Rerun & Tailscale ACL remain deferred.
