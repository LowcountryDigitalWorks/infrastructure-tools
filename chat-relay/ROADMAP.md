# LDW Chat Relay — Roadmap (`#207`)

**Status:** Internal development — Stages 1–5 + Releases A–AF (`#307`–`#395` + Release AF). Turnkey server & CF Worker scripts ready; not auto-started or live-deployed.  
**Last updated:** 2026-12-21  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (two 1-command turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `systemd --user` service NOT auto-started · CF Worker NOT deployed from sandbox · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed logs of earlier releases live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | `ldw-beats-01` Proof |
|---|---|---|---|
| `#307`–`#365` | Stages 1–5 + Releases A–F (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`) | through `c43e8bee` | legacy |
| `#366` | Unattended `main` push proof workflow (`contents: read`) | `635a2081` | active |
| `#367`–`#376` | Fix `ResourceWarning` + Releases G–N (`relay_doctor`, `pilot_check`, `frontdoor_bearer`, `atomic_write_bytes`) | through `32a865d0` | `success` |
| `#377`–`#383` | Releases O–U (Stage 4 dedupe, `advisory_file_lock`, `webhook_verify`, `relay_config`, `release_manifest`, `webhook_dedupe`) | through `eafde9b6` | `success` (`50666930754`–`50693485140`) |
| `#384` | Release V: `webhook_pipeline.py`, `bench_hot_paths.py`, `health_report.py`, doctor `26/26` | `5fb5d99c` | `success` (`50701713015`) |
| `#385` | Release W: WCAG 2.2 zero-JS web inbox UX + `/status`, CLI `--format table\|json` | `51ec47f5` | `success` (`50713348737`) |
| `#386` | Release X: Uniform `--format json\|table` across 4 CLIs + print CSS | `5f3e68fe` | `success` (`50714994422`, 4/4) |
| `#387` | Release Y: Hybrid `ldw-beats-01` + CF Worker signal package (NOT deployed) | `b5179360` | `success` (`50716289729`, 4/4) |
| `#388` | Release Z: `cf_signal_client.py` (stdlib, zero-retry HOLD), `OWNER_STEPS.md`, doctor `27/27` | `1c36a980` | `success` (`50717321960`) |
| `#389` | CI: Read-only `relay_doctor`, `health_report`, `pilot_check` on `ldw-beats-01` | `d0647c9e` | `cancelled` (`50720264570`, mid-proof) |
| `#390` | Docs: `OWNER_STEPS.md` Step 4 + `ROADMAP.md` sync | `5c8880e8` | `cancelled` (`50720721931`, anomalous step) |
| `#391` | Release AA: `bench_hot_paths.py` `--format table\|json` (8/8 CLIs), WCAG 2.2 reflow | `edfd3a12` | `failure` (`50721927333`, checkout) |
| `#392` | Release AB: `health_report.py` table parity, timeout guard, `?role=` nav + ETag `304` | `72d48da7` | `success` (`50724553300`) |
| `#393` | Release AC: `relay_server.py` (`28/28`), turnkey `setup_cf_worker.sh` & `setup_relay_server.sh` | `83b2fdd6` | `success` (`50731094467`) |
| `#394` | Release AD: wired zero-JS HTML inbox (`GET /`, `/inbox`, `?q=` search), fault/concurrency tests | `11a827e6` | `success` (`50734741248`) |
| `#395` | Release AE: `relay_tokens.py` (`29/29`), `previous_tokens` grace-window auth, docs audit | `b95bfe23` | automatic post-merge |
| AF | Release AF: `unified_store_cli.py` `backup-rotate`, `export-audit`, `verify-audit` + v2 Roadmap | *in PR* | automatic post-merge |

## Confirmed `ldw-beats-01` Proofs (`05:06 ET Dec 21`, `#207` comment `7908597097`)

- **Accepted `completed/success`:** **O–Y** (`50666930754`–`50716289729`), **Z** (`50717321960`), **AB** (`50724553300`), **AC** (`50731094467`), **AD** (`50734741248`).
- **Non-accepting (preserved, not retried):** `#389` (`50720264570` cancelled mid-proof during `health_report`), `#390` (`50720721931` cancelled with anomalous checkout step), **AA** (`50721927333` checkout failure, checks skipped).
- Automated CI host proofs do **not** supply missing author-excluded approving reviews or authorize production acceptance.

## v2 Next-Phase Roadmap (`$0`, Zero External Deps)

1. **Signal Transport Decision (Locked for v2):** Keep payload-free **`signal.json` + Cloudflare Worker `ETag`/`304` poke** rather than SSE or HTTP long-polling. With Python's `ThreadingHTTPServer` (`timeout=10`, `TasksMax=32`), open SSE/long-poll sockets tie up worker threads and risk proxy buffering; edge-cached `304` pokes hold zero server threads on `ldw-beats-01` and stay well inside `$0` free-tier limits (`~17%` at 5s polling for 1 room).
2. **SQLite Backup & Retention Policy:** Use `unified_store_cli.py backup-rotate --keep 7` (daily) + weekly archival snapshot; older snapshots are pruned **only after** `PRAGMA quick_check == 'ok'` passes on the newly created snapshot. Next step: optional `systemd --user` timer template (disabled by default) invoking `backup-rotate` + `export-audit`.
3. **Audit Export Ergonomics:** `unified_store_cli.py export-audit` / `verify-audit` wraps `audit_export.py` into operator-friendly `0600` canonical SHA-256 bundles for `#207` / GM Dot reconciliation. Next step: optional `--include-manifest` section linking `release_manifest.py` digests.
4. **Cross-Surface Delivery Guarantees:** Maintain strict `IN_MAILBOX / NOT_AUTO_WOKEN` separation across all 8 bindings (`BO#458` admission hold). When Grokbot's webhook variant is confirmed, add an opt-in dry-run replay harness against `webhook_pipeline.py` (offline only).
5. **Reconcile Non-Accepting BEATS Proofs:** After Eddie/CI owner reviews `#389`/`#390`/AA checkout cancellations, confirm whether the passing AB/AC/AD proofs supersede those three non-accepting receipts.

## Open Owner Gates

See [`OWNER_STEPS.md`](OWNER_STEPS.md) for the two 1-command blocks:
1. Run `bash chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh` to deploy the `$0` CF Worker.
2. Run `bash chat-relay/deploy/setup_relay_server.sh [--start]` on `ldw-beats-01` to install/start `ldw-relay-server.service`.
3. Paste Muse-Vesper `>=5s` ETag hook prompt (`BO#458` 5-min `poll_only` floor remains active).
4. Confirm Grokbot webhook variant (`whsec_` HMAC vs. Cursor Bearer).
5. Author-excluded review disposition for Releases **Q–AF** (`#379`–`#395` + Release AF).
