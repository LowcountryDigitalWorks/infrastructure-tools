# LDW Chat Relay — Roadmap (`#207`)

**Status:** Internal development — Stages 1–5 + Releases A–Z (`#307`–`#388`). No standing listener; not production-approved.  
**Last updated:** 2026-12-20  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (numbered copy-paste checklist, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `systemd --user` template disabled · CF Worker signal package ready-to-deploy (NOT deployed live) · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed logs of earlier releases (A–T) live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<12 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | `ldw-beats-01` Proof |
|---|---|---|---|
| `#307` | Stage 1 durable journal remediation (`synchronous=EXTRA`) | `1fc84741` | legacy Stage 1 |
| `#353` | `run_stage1_proof.sh` `PYTHONPATH` fix | `cb8b276f` | legacy Stage 1 |
| `#356` | Stage 1 cursor pagination + Stage 2 v0 + proof workflow | `ad31da0e` | legacy |
| `#357` | Stage 3 v0 poll-only adapters (`stage3_adapters.py`) | `57c72bdf` | legacy |
| `#358` | Stage 4 single trigger owner + Stage 5 continuity | `3ba52e54` | legacy |
| `#359` | E2E flow test, monotonic snapshot witness, initial roadmap | `35bff20f` | legacy |
| `#360` | Release A: `relay_common`, `audit_export`, `dead_letter` | `b6ed48f7` | legacy |
| `#361` | Release B: `posix_open_safe`, `relay_cli`, `web_inbox_v0`, `deploy/` | `c713447f` | legacy |
| `#362` | Release C: roadmap refresh | `0acd5ba5` | legacy |
| `#363` | Release D: `policy_engine`, `surface_contracts` | `8039d425` | legacy |
| `#364` | Release E: opt-in `unified_store.py` + parity verifier | `07db3932` | legacy |
| `#365` | Release F: roadmap + SQLite rationale | `c43e8bee` | legacy |
| `#366` | Unattended `main` push proof workflow (`contents: read`) | `635a2081` | active |
| `#367` | Fix unclosed `sqlite3.Connection` `ResourceWarning` | `3132bde4` | `success` |
| `#368` | Release G: `relay_doctor.py`, `unified_store_cli.py` | `73a4fa26` | green |
| `#369` | Release H: `pilot_check.py`, `web_inbox_v0.py` polish | `13489c18` | green |
| `#370` | Release I: roadmap refresh + CLI quick ref | `18ad4ca7` | `success` (`7890960437`) |
| `#371` | Release J: `SURFACE_SPECS.md`, 8 bindings (`poll_only`) | `aae3f4e0` | green |
| `#372` | Release K: monotonic `event_signal.py` + trigger matrix | `1a02ba76` | green |
| `#373` | Docs: Muse-Vesper verified 5-min polling status | `b67811da` | green |
| `#374` | Release L: `test_cursor_recovery.py`, `frontdoor_bearer.py` | `cd20519d` | `success` (`7892262311`) |
| `#375` | Release M: SQLite hygiene, ETag `304`, systemd sandbox, DLQ jitter | `7cc26ffc` | `success` (`7892220523`) |
| `#376` | Release N: `atomic_write_bytes`, `compact`/`backup`, observability | `32a865d0` | `success` (`7892651908`) |
| `#377` | Release O: Stage 4 digest dedupe, rotating JSONL sink, DLQ triage | `dfe00e22` | `success` (`50666930754`) |
| `#378` | Release P: `advisory_file_lock`, restore drill, audit bundle files | `c3e34da4` | `success` (`50668926888`) |
| `#379` | Release Q: lock-serialized writers, `webhook_verify.py` (Standard) | `db814c13` | `success` (`50670253978`) |
| `#380` | Release R: bearer webhook verifier, composite SQLite indexes | `02cc96d0` | `success` (`50671795994`) |
| `#381` | Release S: fail-closed `relay_config.py`, DST/thread soak tests | `eb198974` | `success` (`50679164220`) |
| `#382` | Release T: `release_manifest.py` (PEP 706), OS subprocess soak, runbook | `845680ff` | `success` (`50687262045`) |
| `#383` | Release U: `webhook_dedupe.py`, fault matrix, doctor `23/23` + `--manifest`, CF blueprint | `eafde9b6` | `success` (`50693485140`) |
| `#384` | Release V: `webhook_pipeline.py`, `bench_hot_paths.py`, `health_report.py`, doctor `26/26` | `5fb5d99c` | `success` (`50701713015`) |
| `#385` | Release W: WCAG 2.2 zero-JS web inbox UX + `/status`, CLI `--format table\|json` | `51ec47f5` | `success` (`50713348737`) |
| `#386` | Release X: Uniform `--format json\|table` across 4 CLIs + print CSS | `5f3e68fe` | `50714994422` `success` (3/4; C# CodeQL `in_progress` at `21:35 ET`) |
| `#387` | Release Y: Hybrid `ldw-beats-01` + CF Worker signal package (NOT deployed), contract tests | `b5179360` | automatic post-merge |
| `#388` | Release Z: `cf_signal_client.py` (stdlib, zero-retry HOLD), `OWNER_STEPS.md`, doctor `27/27` | *in PR* | automatic post-merge |

## Confirmed `ldw-beats-01` Exact-Merge Proofs (O–W All Terminal `success`)

- **O–V:** `50666930754`, `50668926888`, `50670253978`, `50671795994`, `50679164220`, `50687262045`, `50693485140`, `50701713015` (all terminal `success`, `#207` comments `7894074729`, `7894524257`, `7895831948`, `7896782955`, `7898235087`).
- **W** (`51ec47f5`): BEATS `50713348737`, Secret Scan `50713349096`, JS CodeQL `50713349059`, C# CodeQL `50713348708` — all terminal `success` (`#207` comment `7899744459`).
- **X** (`5f3e68fe`): BEATS `50714994422` (`success`), Secret Scan `50714994837` (`success`), JS CodeQL `50714994772` (`success`), C# CodeQL `50714994468` (`in_progress` at `21:35 ET`; no newer comment on `#207` as of Release Z).
- **Y** (`b5179360`): No post-merge proof comment posted on `#207` yet as of Release Z.

Automated CI host proofs do **not** supply missing author-excluded approving reviews or authorize a standing listener / production acceptance.

## Release Z Summary (CF Signal Client, Owner Quickstart & Doctor `27/27`)

- **`cf_signal_client.py` + `test_cf_signal_client.py`:** Zero-dependency `urllib.request` client for `deploy/cf-signal-worker/worker.js` — no hardcoded URLs/tokens, never logs secrets, enforces `https://` unless strict loopback, validates `event_signal.py` v0 payload allowlist, supports `If-None-Match` → `304`, bounded `10s` timeout, and returns `HOLD_UNKNOWN_TIMEOUT` with zero blind retries on timeout/network failure. Includes `--format table|json` CLI (`health` / `get`).
- **`OWNER_STEPS.md`:** Numbered, copy-paste owner quickstart covering optional CF Worker deploy, Muse-Vesper `>=5s` hook prompt, Grokbot webhook variant check, local read-only checks, and review disposition.
- **`relay_doctor.py` (`27/27`):** Registered `cf_signal_client` in `CORE_MODULES`; refreshed `OPERATOR_RUNBOOK.md` and `README.md` to link straight to `OWNER_STEPS.md`.

## Open Owner Gates

See [`OWNER_STEPS.md`](OWNER_STEPS.md) for copy-paste steps on all 5 gates:
1. Optional CF Worker deploy (`deploy/cf-signal-worker/`).
2. Optional Muse-Vesper `>=5s` ETag hook pointing at `/signal/<room>`.
3. Grokbot webhook variant confirmation (`whsec_` vs. Bearer).
4. Optional local health check / `UnifiedRelayStore` restore drill.
5. Author-excluded review disposition for Releases Q–Z (`#379`–`#388`).
