# LDW Chat Relay — Roadmap (`#207`)

**Status:** Internal development — Stages 1–5 + Releases A–X (`#307`–`#386`). No standing listener; not production-approved.  
**Last updated:** 2026-12-20  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `systemd --user` template disabled · Cloudflare signal blueprint static only (not deployed) · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

For detailed narrative logs of earlier releases (A–T), see GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207` closeout comments; this roadmap stays concise (<25 KB) so every PR updates it cleanly.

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
| `#383` | Release U: `webhook_dedupe.py`, fault matrix, doctor `23/23` + `--manifest`, CF blueprint (NOT deployed) | `eafde9b6` | `success` (`50693485140`) |
| `#384` | Release V: `webhook_pipeline.py`, `bench_hot_paths.py`, `health_report.py`, doctor `26/26`, concise roadmap | `5fb5d99c` | `success` (`50701713015`) |
| `#385` | Release W: WCAG 2.2 zero-JS web inbox UX + `/status`, CLI `--format table\|json` & exit-code help | `51ec47f5` | pending / not yet posted on `#207` |
| `#386` | Release X: Uniform `--format json\|table` across 4 more CLIs + web inbox print CSS & `/status` quick-links | *in PR* | automatic post-merge |

## Confirmed `ldw-beats-01` Exact-Merge Proofs (O–V All Terminal `success`)

- **O** (`dfe00e22`): run `50666930754` (`#207` comment `7894074729`)
- **P** (`c3e34da4`): run `50668926888` (`#207` comment `7894074729`)
- **Q** (`db814c13`): run `50670253978` (`#207` comment `7894074729`)
- **R** (`02cc96d0`): run `50671795994` (`#207` comment `7894074729`)
- **S** (`eb198974`): run `50679164220` (`#207` comment `7894524257`)
- **T** (`845680ff`): run `50687262045` (`#207` comment `7895831948`)
- **U** (`eafde9b6`): run `50693485140` (`#207` comment `7896782955`)
- **V** (`5fb5d99c`): run `50701713015` (`#207` comment `7898235087`)

All eight exact-merge runs (plus Secret Scan, JS CodeQL, and C# CodeQL) reached terminal `success` without redispatch. Note: automated CI host proofs do **not** supply missing author-excluded approving reviews or authorize a standing listener / production acceptance.

## Release W Summary (Zero-JS UX, Accessibility & CLI Ergonomics)

- **Research grounding:** Applied WCAG 2.2 (skip link 2.4.1, semantic landmarks, `:focus-visible` 2.4.7, `aria-current='page'`, minimum target sizes 2.5.8, native HTML over redundant ARIA) and `clig.dev` CLI ergonomics (`--format json|table`, `NO_COLOR`-safe ASCII markers, explicit exit codes `0`/`1`/`2`, actionable error hints).
- **Loopback web inbox (`web_inbox_v0.py` + `test_web_inbox_v0.py`):** Zero-JS, strict CSP (`default-src 'none'`), loopback-only (still disabled by default). Added skip link (`#main` `tabindex='-1'`), `<header>`/`<nav>`/`<main>`/`<footer>`, clickable room links, total-unread summary badge, copy-friendly `.id-chip` (`user-select: all`), UTC timestamp formatting (`format_utc_timestamp()`), styled unauthenticated landing page, and read-only HTML `/status` view backed by `health_report.build_health_report()`.
- **CLI ergonomics (`relay_cli.py`, `health_report.py`, `test_health_report.py`):** Added `--format json|table` (default `json` in `relay_cli.py` for script compatibility; default `table` in `health_report.py` with `--json` alias preserved), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, aligned registry/config tables, exit-code epilogs, and degraded diagnostic hints.

## Release X Summary (CLI Consistency & Web Inbox Polish)

- **CLI consistency (`unified_store_cli.py`, `pilot_check.py`, `relay_doctor.py`, `release_manifest.py`):** Added uniform `--format json|table` (keeping existing defaults and `--json` aliases 100% backward compatible: `json` default for `unified_store_cli.py` and `release_manifest.py`; `table` default for `pilot_check.py` and `relay_doctor.py`), `NO_COLOR`-safe `[OK]`/`[WARN]`/`[ERR]` tags, aligned key/value summary tables, exit-code epilogs (`0`/`1`/`2`), and actionable degraded diagnostic hints.
- **Loopback web inbox polish (`web_inbox_v0.py`):** Added `@media print` CSS (hides skip-link/nav/quick-links, clean black-on-white cards/tables), `/status` quick-links back to Inbox (`/`) and JSON Health (`/api/health`), and clearer empty-state room messaging. Strict CSP (`default-src 'none'`), zero JS, loopback-only, still disabled by default.
- **Verification:** 332/332 local tests OK under `-W error::ResourceWarning`; `relay_doctor.py --format table --strict` (`26/26` core modules, `8` bindings) and `pilot_check.py --format table` (`9/9` surfaces + all smoke checks) PASS.

## Open Owner Gates

1. **Author-excluded review disposition** for Releases Q–X (`#379`–`#386`) prior to any production-acceptance claim.
2. **Grokbot webhook variant confirmation** (`whsec_` HMAC-SHA256 vs. Cursor-hosted `Authorization: Bearer`) — both verifiers + dedupe pipeline ready offline.
3. **Optional loopback inbox smoke test** (`chat-relay/deploy/README.md`; disabled by default, `127.0.0.1` only).
4. **Unified SQLite store decision** (keep separate DBs vs. opt into `LDW_UNIFIED_STORE_OPT_IN_V1` after read-only parity verification).
5. **Preserve holds:** `BO#458` admission hold (`muse`/`vesper` 5-min `poll_only`), no Cloudflare deployment, Rerun & Tailscale ACL deferred.
