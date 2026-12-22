# LDW Chat Relay — Roadmap (`#207`)

**Status:** Internal development — Stages 1–5 + Releases A–AE (`#307`–`#394` + Release AE). Turnkey server & CF Worker scripts ready; not auto-started or live-deployed.  
**Last updated:** 2026-12-21  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (two 1-command turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `systemd --user` service NOT auto-started · CF Worker NOT deployed from sandbox · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed logs of earlier releases (A–T) live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | `ldw-beats-01` Proof |
|---|---|---|---|
| `#307`–`#365` | Stages 1–5 + Releases A–F (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`) | through `c43e8bee` | legacy |
| `#366` | Unattended `main` push proof workflow (`contents: read`) | `635a2081` | active |
| `#367` | Fix unclosed `sqlite3.Connection` `ResourceWarning` | `3132bde4` | `success` |
| `#368`–`#373` | Releases G–K + Muse-Vesper 5m poll (`relay_doctor`, `pilot_check`, `SURFACE_SPECS`, `event_signal`) | through `b67811da` | `success` |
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
| `#388` | Release Z: `cf_signal_client.py` (stdlib, zero-retry HOLD), `OWNER_STEPS.md`, doctor `27/27` | `1c36a980` | `50717321960` `queued` (`22:59 ET`) |
| `#389` | CI: Read-only `relay_doctor`, `health_report`, `pilot_check` on `ldw-beats-01` | `d0647c9e` | `50720264570` `queued` (`22:59 ET`) |
| `#390` | Docs: `OWNER_STEPS.md` Step 4 + `ROADMAP.md` sync | `5c8880e8` | `50720721931` `queued` (`22:59 ET`) |
| `#391` | Release AA: `bench_hot_paths.py` `--format table\|json` (8/8 CLIs), WCAG 2.2 reflow, `404`/`403` HTML | `edfd3a12` | `50721927333` `queued` (`22:59 ET`) |
| `#392` | Release AB: `health_report.py` table parity, `cf_signal_client.py` timeout guard, `?role=` nav + ETag `304`, docs audit | `72d48da7` | `50724553300` `queued` (`22:59 ET`) |
| `#393` | Release AC: `relay_server.py` (`28/28`), `test_relay_server.py`, turnkey `setup_cf_worker.sh` & `setup_relay_server.sh`, simplified `OWNER_STEPS.md` | `83b2fdd6` | automatic post-merge |
| `#394` | Release AD: wired `web_inbox_v0` HTML (`GET /`, `/inbox`, `?q=` search), `render_error_html` fix, `--local-readonly-inbox` loopback flag, concurrent/fault tests | `11a827e6` | automatic post-merge |
| AE | Release AE: `relay_tokens.py` (`29/29`), `previous_tokens` grace-window auth in `relay_server.py`, `setup_relay_server.sh` & docs audit | *in PR* | automatic post-merge |

## Confirmed `ldw-beats-01` Exact-Merge Proofs (`22:59 ET`, `#207` comment `7901087129`)

- **O–Y:** All **4/4 terminal `success`** (BEATS `50666930754`–`50716289729`).
- **Backlog (nonterminal, no redispatch):**
  - **Z** (`1c36a980`): BEATS `50717321960` `queued` (Secret Scan + JS/C# CodeQL `success`).
  - **`#389`** (`d0647c9e`): BEATS `50720264570` `queued` (Secret Scan + JS/C# CodeQL `success`).
  - **`#390`** (`5c8880e8`): BEATS `50720721931` `queued` (Secret Scan + JS/C# CodeQL `success`).
  - **AA (`#391`, `edfd3a12`):** BEATS `50721927333` `queued` (Secret Scan `50721927826`, JS/C# CodeQL `50721927610`/`50721927359` `success`).
  - **AB (`#392`, `72d48da7`):** BEATS `50724553300` `queued`, C# CodeQL `50724553128` `in_progress` (Secret Scan `50724553904`, JS CodeQL `50724553748` `success`).

Automated CI host proofs do **not** supply missing author-excluded approving reviews or authorize production acceptance.

## Automated `ldw-beats-01` Read-Only Checks (`#389`)

`.github/workflows/chat-relay-beats01-proof.yml` preserves `contents: read`, zero secrets, zero `pull_request` triggers, `workflow_dispatch` + `push` on `main` (path-filtered to `chat-relay/**` and the workflow), and runs:
- `env -u PYTHONPATH bash chat-relay/run_stage1_proof.sh`
- `env -u PYTHONPATH python3 chat-relay/relay_doctor.py --format table --strict`
- `env -u PYTHONPATH python3 chat-relay/health_report.py --format table --strict`
- `env -u PYTHONPATH python3 chat-relay/pilot_check.py --format table --surface all`

## Open Owner Gates

See [`OWNER_STEPS.md`](OWNER_STEPS.md) for the two 1-command blocks:
1. Run `bash chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh` to deploy the `$0` CF Worker.
2. Run `bash chat-relay/deploy/setup_relay_server.sh [--start]` on `ldw-beats-01` to install/start `ldw-relay-server.service`.
3. Paste Muse-Vesper `>=5s` ETag hook prompt (`BO#458` 5-min `poll_only` floor remains active).
4. Confirm Grokbot webhook variant (`whsec_` HMAC vs. Cursor Bearer).
5. Author-excluded review disposition for Releases **Q–AE** (`#379`–`#394` + Release AE).
