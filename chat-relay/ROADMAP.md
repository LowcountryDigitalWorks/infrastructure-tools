# LDW Chat Relay — Roadmap (`#207`)

**Status:** Internal development — Stages 1–5 + Releases A–AB + BEATS read-only checks (`#307`–`#391` + Release AB). No standing listener; not production-approved.  
**Last updated:** 2026-12-20  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (numbered copy-paste checklist, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `systemd --user` template disabled · CF Worker signal package ready-to-deploy (NOT deployed live) · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed logs of earlier releases (A–T) live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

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
| `#386` | Release X: Uniform `--format json\|table` across 4 CLIs + print CSS | `5f3e68fe` | `success` (`50714994422`, 4/4 green) |
| `#387` | Release Y: Hybrid `ldw-beats-01` + CF Worker signal package (NOT deployed), contract tests | `b5179360` | `success` (`50716289729`, 4/4 green) |
| `#388` | Release Z: `cf_signal_client.py` (stdlib, zero-retry HOLD), `OWNER_STEPS.md`, doctor `27/27` | `1c36a980` | `50717321960` `queued` at `22:27 ET` (3/4 green) |
| `#389` | CI: Read-only `relay_doctor`, `health_report`, `pilot_check` on `ldw-beats-01` | `d0647c9e` | `50720264570` `queued` at `22:27 ET` (3/4 green) |
| `#390` | Docs: `OWNER_STEPS.md` Step 4 + `ROADMAP.md` sync | `5c8880e8` | `50720721931` `queued` at `22:27 ET` (3/4 green) |
| `#391` | Release AA: `bench_hot_paths.py` `--format table\|json` (8/8 CLIs), WCAG 2.2 reflow, `404`/`403` HTML, `/status` hint | `edfd3a12` | automatic post-merge |
| AB | Release AB: `health_report.py` table parity (`Store Dir`/`Manifest`), `cf_signal_client.py` `isfinite` timeout guard, `web_inbox_v0.py` `?role=` nav + `/api/health` ETag `304`, docs audit | *in PR* | automatic post-merge |

## Confirmed `ldw-beats-01` Exact-Merge Proofs (O–Y All Terminal `success`)

- **O–V:** `50666930754`, `50668926888`, `50670253978`, `50671795994`, `50679164220`, `50687262045`, `50693485140`, `50701713015` (all terminal `success`, `#207` comments `7894074729`, `7894524257`, `7895831948`, `7896782955`, `7898235087`).
- **W** (`51ec47f5`): BEATS `50713348737`, Secret Scan `50713349096`, JS CodeQL `50713349059`, C# CodeQL `50713348708` — all terminal `success` (`#207` comment `7899744459`).
- **X** (`5f3e68fe`): BEATS `50714994422`, Secret Scan `50714994837`, JS CodeQL `50714994772`, C# CodeQL `50714994468` — all terminal `success` (`#207` comment `7900080770`, `21:57 ET`).
- **Y** (`b5179360`): BEATS `50716289729`, Secret Scan `50716290086`, JS CodeQL `50716290090`, C# CodeQL `50716289888` — all terminal `success` (`#207` comment `7900080770`, `21:57 ET`).
- **Z** (`1c36a980`), **`#389`** (`d0647c9e`), **`#390`** (`5c8880e8`): Secret Scan & JS/C# CodeQL `success`; BEATS `50717321960`, `50720264570`, `50720721931` `queued` at `22:27 ET` (`#207` comment `7900582005`). **`#391`** (`edfd3a12`): triggered post-merge.

Automated CI host proofs do **not** supply missing author-excluded approving reviews or authorize a standing listener / production acceptance.

## Automated `ldw-beats-01` Read-Only Checks (`#389`)

`.github/workflows/chat-relay-beats01-proof.yml` preserves `contents: read`, zero secrets, zero `pull_request` triggers, `workflow_dispatch` + `push` on `main` (path-filtered to `chat-relay/**` and the workflow), and the 10-minute timeout. It now runs:
- `env -u PYTHONPATH bash chat-relay/run_stage1_proof.sh`
- `env -u PYTHONPATH python3 chat-relay/relay_doctor.py --format table --strict`
- `env -u PYTHONPATH python3 chat-relay/health_report.py --format table --strict`
- `env -u PYTHONPATH python3 chat-relay/pilot_check.py --format table --surface all`

## Open Owner Gates

See [`OWNER_STEPS.md`](OWNER_STEPS.md) for copy-paste steps on all 5 gates:
1. Optional CF Worker deploy (`deploy/cf-signal-worker/`).
2. Optional Muse-Vesper `>=5s` ETag hook pointing at `/signal/<room>`.
3. Grokbot webhook variant confirmation (`whsec_` vs. Bearer).
4. Optional manual local health check / `UnifiedRelayStore` restore drill (read-only checks now automatic on `ldw-beats-01` via `#389`).
5. Author-excluded review disposition for Releases Q–AB (`#379`–`#391` + Release AB).
