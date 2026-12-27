# CrewStew — Roadmap v6 (`#207`)

**Working name (locked 2026-12-25):** **CrewStew** *(formerly CrewSwitchboard / LDW Relay / `chat-relay/` — capital C, capital S; initial home planned as a section/page on `lowcountrydigitalworks.com` rather than a standalone domain)*.  
**Status:** Stages 1–5 + Releases A–AF + live `ldw-beats-01` (`73bb192d`, PR `#441`, `GROKBOT_WEBHOOK_ENABLED=true`, `active`, `ok: true`, `127.0.0.1:8788`, `READY_READ_ONLY`, `29/29` modules, `8` bindings) & CF Signal Worker (`ldw-relay-signal`, `200 OK` `/health`) + live proof `LDW-CREWSTEW-73BB192D-LIVEPROOF-DEC26-01` (sender + receiver delivery **PASS**; retirement **HOLD** pending durable correlation, restart-persistent recovery proof, and fresh author-excluded IR).  
**Last updated:** 2026-12-26  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies (Python 3.11+ stdlib) · synthetic/public data only · zero secrets · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed release logs live in GitBook (`TJYWvAvxCyquoBTc5kVY`, synced via GM Dot when GitBook MCP is unmounted) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | Proof |
|---|---|---|---|
| `#307`–`#383` | Stages 1–5 + Releases A–U (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`, `relay_doctor`, `pilot_check`, `relay_config`, `release_manifest`, `webhook_verify`/`dedupe`) | through `eafde9b6` | `success` |
| `#384`–`#406` | Releases V–AF, port `8788`, `systemd --user`, `wrangler`, `RELAY_MASTER_SECRET`, CF Signal Worker, Hardening Passes 2–4, UX Steward Passes 5–6 | through `6744c35f` | `success` (5/5) |
| `#407`–`#416` | Zero-JS compose/reply (HMAC CSRF, PRG `303`), Tailscale serve, inbox UX, backup parity, `test_ux_a11y_audit.py` | through `b93178d5` | `success` (5/5) |
| `#417`–`#424` | Disabled-by-default `grokbot_webhook.py`, strict RFC 8259 JSON enforcement, inbox data-contract parity | through `90b75399` | `success` (5/5) |
| `#439` | Strict JSON tail (`stage2/3/5`), `grokbot_webhook.py` no-follow/size/clock hardening | `d5e1eebb` | `success` (5/5) |
| `#440` | CrewStew doc rename alignment, CF Signal `GET /signal/<room_id>` contract (`User-Agent` guard, `poll_room_once()`) | `8ef0276f` | `success` (5/5) |
| `#441` | TR HOLD (`8085246976`) fixes: monotonic `(seq, etag)` checkpoint, `_NoRedirectHandler`, synthetic wake correlation e2e test | `73bb192d` | `success` (5/5, `501/501`) |
| `#442`–`#449` | Durable `receiver_correlation.py`, OAuth 2.1/PKCE (`oauth_pkce.py`), family purge & rollback hardening | through `19f06857` | `success` (5/5) |
| `#450` | Durable atomic `oauth_store.py` & HMAC `admission_authority.py` seam (`540/540`) | `0adfb21a` | `success` (5/5) |
| `#451` | Exact-match `rollout_verifier.py` + 31 unit tests (`571/571`) | `b8ebb89b` | `success` (5/5) |
| `#452` | Closed both `#450` TR findings in `admission_authority.py` & `oauth_store.py` v2 | `3ec6e192` | `success` (5/5) |
| `#454` | Wire `rollout_verifier.py` into `docs/plex-pc-rollout.md` + cross-module E2E suite (`test_crewstew_integration_e2e.py`) | `9516817d` | `success` (5/5, `582/582`) |
| `#455` | Stdlib HTTP loopback `receiver_endpoint.py` adapter + `test_receiver_endpoint.py` + `ROADMAP.md` `#454` fix | `62e972f0` | `success` (5/5, `592/592`) |
| `#456` | Standalone zero-JS `control_panel_page.py` + `test_control_panel_page.py` (redacted receiver/OAuth/recovery cards, strict CSP, `>=44px` mobile) | `b787f38a` | `success` (5/5, `596/596`) |
| `#457` | Disabled/loopback-only stdlib HTTP OAuth 2.1/PKCE adapter (`oauth_endpoint.py` + `test_oauth_endpoint.py`) wrapping `oauth_store.py` v2 | `0ab32833` | `success` (5/5, `604/604`) |
| `#458` | Consolidated TR remediation closing findings from `#451`/`#452`/`#454`/`#455`/`#456` | `f8701783` | `success` (5/5, `602/602`) |
| `#459` | Full-stack localhost HTTP E2E suite (`test_crewstew_http_e2e.py`) + `control_panel_page.py` live `/oauth/status` schema alignment | `bcf4257e` | `success` (5/5, `612/612`) |
| *(this PR)* | Cohesive TR remediation for `#457`/`#458`/`#459`: RFC 7009 revocation/readiness/headers, redacted argv & `PASS_PARTIAL`, pre-receipt `ledger_id` persistence, honest `STAGE_TERMINAL`/uncertain dispatch, accurate OAuth UI labels, lost-response pusher recovery test | *pending* | `unittest` OK |

## A. Production Cutover & Agent Relay Retirement Gate

- **Live proof `LDW-CREWSTEW-73BB192D-LIVEPROOF-DEC26-01` (`73bb192d`):** Sender HTTP `200`, `NOOP_UNCHANGED` replay suppression, pre-dispatch rollback, and GrokBot receiver delivery readback (`262474024877555712`) all **PASS** (`BO#470#issuecomment-8087238506`).
- **Open retirement gates (Agent Relay & `BO#458` `poll_only` stay intact until cleared):**
  1. Durable receiver `RECEIVED -> ACK -> START -> TERMINAL -> REPLY` + `duplicate_count` correlation contract (implemented in `receiver_correlation.py`; live receiver wiring pending).
  2. Persistent dedupe / pre-dispatch rollback vs. post-dispatch recovery & restart-persistent replay suppression proof (verified offline in `test_wake_correlation_e2e.py`; live host confirmation pending).
  3. Fresh author-/influence-excluded independent review (IR).

## B. Plex PC Rollout & Verification Checklist (Post-Production)

1. Confirm production cutover gate (Section A) clears and `main` SHA is pinned.
2. Clone/pull `infrastructure-tools` on Plex PC (read-only/minimal scope, zero secrets in repo).
3. Verify Python `3.11+` stdlib test suite (`-W error::ResourceWarning`) passes locally on Plex PC.
4. Configure local env/token hashes (`tokens.json`, `0600` perms, no plaintext tokens logged) and validate `relay_doctor.py`.
5. Run synthetic dry-run signal poll (`GET /signal/<room_id>` `200` -> `304`) and loopback `/health` check (`READY_READ_ONLY`).
6. Document host-specific startup/monitoring receipt in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`.

## C. OAuth 2.1 / PKCE + Control Panel & User App UX

- **OAuth 2.1 / PKCE (`docs/oauth21-pkce-contract.md`):** Core (`oauth_pkce.py`), durable store (`oauth_store.py` v2), and disabled/loopback-only HTTP adapter (`oauth_endpoint.py`) implemented with mandatory `S256`, server-derived `ClientPolicy`, digest-only persistence, and refresh-token reuse revocation. Live enablement follows production cutover behind explicit opt-in flags.
- **Control panel / user app UX improvements:** Unified zero-JS control panel views for room health, redacted correlation/duplicate-count status, token lifecycle summary, and keyboard-first WCAG 2.2 AA polish across desktop and mobile (`>=44px` targets, `@media print`).

## D. Smart Collaboration Layer

- **AI-to-AI routing:** Deterministic role-to-role handoffs, explicit `ACK`/`START`/`TERMINAL`/`REPLY` status cards, and bounded retry/fallback rules preventing duplicate execution.
- **AI-to-human collaboration:** Escalation digests, decision-needed queues, owner-gate checklists, and correlation-linked receipts without spamming chat threads.

## E. `lowcountrydigitalworks.com` Home

- Planned initial public/product home as a dedicated section/page on `lowcountrydigitalworks.com` rather than a separate standalone domain (architecture, live status summary, and documentation links; zero internal endpoints or secrets exposed).

## F. Next Optimization Wave

- Hot-path micro-benchmarks (`bench_hot_paths.py`), bounded log/state compaction, incremental index caching for larger room histories, automated backup restore drills, and optional read-only ecosystem connectors (Cloudflare Workers/KV MCP, Tailscale read-only API, GitBook MCP).

## Non-Accepting Proofs & Standing Holds

- **Non-accepting BEATS proofs (preserved):** `#389` (`50720264570`), `#390` (`50720721931`), AA (`50721927333`).
- **Untouched boundaries:** `.github/workflows/*`, `BO#458` `poll_only`, Agent Relay, DeskPilot (`#354`/`#352`/`#396`/`#425`/`#431`–`#434`/`#436`–`#438`/`ldw-beats-01:8787`), durable-workflows `#427`, Formaloo `#421`/`#422`/`#429`, CI `#430`, Tailscale SSH ACL tightening, Rerun MCP, Bot Fight ON, `t0ggles` Full Sync OFF.
