# CrewStew — Roadmap v5 (`#207`)

**Working name (locked 2026-12-25):** **CrewStew** *(formerly CrewSwitchboard / LDW Relay / `chat-relay/` — capital C, capital S; likely starting on `lowcountrydigitalworks.com` rather than its own domain)*.  
**Status:** Stages 1–5 + Releases A–AF + live `ldw-beats-01` (`8ef0276`, `GROKBOT_WEBHOOK_ENABLED=true`, `active`, `ok: true`, `127.0.0.1:8788`, `READY_READ_ONLY`, `29/29` modules, `8` bindings, verified 2026-12-26 00:20 ET) & CF Signal Worker (`ldw-relay-signal`, `200 OK` `/health`) + PRs `#307`–`#440` (`8ef0276f`) + TR-fix PR (`LDW-CREWSTEW-8EF0276F-TR-DEC26-ONE`).  
**Last updated:** 2026-12-25  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies (Python 3.11+ stdlib) · synthetic/public data only · zero secrets · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed release logs live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | Proof |
|---|---|---|---|
| `#307`–`#383` | Stages 1–5 + Releases A–U (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`, `relay_doctor`, `pilot_check`, `relay_config`, `release_manifest`, `webhook_verify`/`dedupe`) | through `eafde9b6` | `success` |
| `#384`–`#392` | Releases V–AB (`webhook_pipeline`, `health_report`, WCAG 2.2 zero-JS inbox + `/status`, `--format json\|table`, CF Signal package, `cf_signal_client`, ETag `304`) | through `72d48da7` | `success` (`#389`/`#390`/AA non-accepting) |
| `#393`–`#397` | Releases AC–AF (`relay_server.py`, turnkey deploy scripts, inbox `?q=` search, `relay_tokens`, `unified_store_cli` `backup-rotate`/`export-audit`/`verify-audit`) | through `b95bfe23`+ | `success` |
| `#398`–`#406` | Port `8788`, `systemd --user`, `wrangler`, `RELAY_MASTER_SECRET`, `wire_cf_signal.sh`, `EventSignaler.emit`, Hardening Passes 2–4, UX Steward Passes 5–6 | through `6744c35f` | `success` (5/5) |
| `#407`–`#412` | Zero-JS compose/reply (HMAC CSRF, PRG `303`), `enable_tailscale_serve.sh`, Roadmap v3, `?density=compact`, `?sort=`, pagination, `test_backup_audit_e2e.py`, `test_relay_server_e2e.py` | through `a9e00986` | `success` (5/5) |
| `#413`–`#416` | Room switcher, safe `<mark>` highlight, `--check-backup-dir` parity (`relay_doctor`/`health_report`/`/status`), Roadmap v4, `test_ux_a11y_audit.py`, deterministic signal-log test | through `b93178d5` | `success` (5/5) |
| `#417` | Disabled-by-default GrokBot inbound webhook pusher (`grokbot_webhook.py`, `deploy/grokbot-webhook.env.example`, systemd template) | `fd47c487` | `success` (5/5) |
| `#419`–`#420` | Strict RFC 8259 JSON (`allow_nan=False` / `parse_constant`) in `relay_common.py`, `audit_export.py`, `snapshot_witness.py`, `webhook_dedupe.py` + `test_relay_common.py` | through `9801afbc` | `success` (5/5) |
| `#423` | Strict JSON enforcement in `mcp_local.py`, `relay_tokens.py`, `cf_signal_client.py`, `audit_export.py`, `grokbot_webhook.py`, `relay_server.py` + `test_strict_json.py` | `9164157a` | `success` (5/5) |
| `#424` | Inbox data-contract parity & residual strict-JSON enforcement | `90b75399` | `success` (5/5) |
| `#439` | Strict JSON tail (`stage2_messenger`, `stage3_adapters`, `stage5_continuity`), `grokbot_webhook.py` no-follow/size/clock hardening, prior doc rename alignment | `d5e1eebb` | `success` (5/5) |
| `#440` | CrewStew doc rename alignment, verified CF Signal `GET /signal/<room_id>` contract (`User-Agent` guard, nested `rooms[room_id]["seq"]`, `poll_room_once()`) & tests | `8ef0276f` | `success` (5/5) |
| Next | TR HOLD (`8085246976`) fixes: monotonic `(seq, etag)` checkpoint, no-redirect transport (`_NoRedirectHandler`), synthetic wake correlation/replay e2e test, retirement path docs | current PR | pending CI |

## Production-Readiness Checklist

- **Core transport & storage (`chat-relay/`):** `29/29` modules, `8` bindings, zero external deps, strict RFC 8259 JSON across HMAC-sealed snapshots and CLI/HTTP paths, symlink/TOCTOU refusal, `ResourceWarning`-clean stdlib test suite.
- **Live deployment (`ldw-beats-01`, verified 2026-12-26 00:20 ET):** `8ef0276` (`#440`), `GROKBOT_WEBHOOK_ENABLED=true`, service `active`, `ok: true`, `127.0.0.1:8788` `READY_READ_ONLY`, `29/29` modules, `8` bindings, `ldw-wifi-watchdog.timer` and `ldw-relay-autoupdate.timer` active.
- **Signal & agent wake paths:** CF Signal Worker (`ldw-relay-signal`) live (`200 OK` `/health`; unauthenticated `GET /signal/<room_id>` `200 OK` → `304`, requires non-default `User-Agent` to avoid Cloudflare `403`, nested `rooms[room_id]["seq"]`). Muse-Vesper 5s ETag/`304` poller live; AGY CrewStew `304` poller verified end-to-end (`[ADVANCE] seq=1 etag_present=True` → `[IDLE] seq=1`). GM role shifting from ChatGPT to **Grokbot** via Agent Relay until CrewStew is ready; retirement of Agent Relay `get_event` depends on the verified receiver-side CrewStew webhook/API path (with fresh author-excluded IR and receiver proof) rather than being assumed silently.
- **Ordinary browser compose qualification (`#407`):** Verified via authenticated HTTP header fixture only; live browser compose through approved authenticated transport remains unverified.
- **Standing holds (untouched):** `BO#458` admission hold (`muse`/`vesper` `poll_only`), Tailscale SSH ACL tightening deferred, Rerun MCP deferred, GrokBot live enablement hold, Bot Fight ON, `t0ggles` Full Sync OFF, and DeskPilot (`#354`, `#352`, `#396`, `ldw-beats-01:8787`).

## Roadmap v5 Pillars (`$0`, Zero External Deps)

1. **Zero-JS Messaging Ergonomics:** Shared HTML/CSS across `web_inbox_v0.py` and `relay_server.py` (strict CSP `default-src 'none'; style-src 'unsafe-inline'`, `form-action 'self'` on compose only), WCAG 2.2 AA light/dark/high-contrast, `>=44px` mobile targets, `@media print`.
2. **Observability & Diagnostics Parity:** `/status` KPI strip, redacted correlation IDs, `allow_nan=False` across all JSON surfaces, `--format table|json` parity tests.
3. **Resilience & Input Hardening:** Fail-closed `O_NOFOLLOW | O_CLOEXEC` + `S_ISREG` + size-capped file reads across env, token, state, payload, and audit paths; finite/non-bool clock guards.
4. **Operator Backup & Recovery:** `unified_store_cli.py backup-rotate --keep 7`, `verify-restore`, `export-audit --include-manifest`, `relay_doctor.py --check-backup-dir`, disabled-by-default `systemd --user` backup timer templates.
5. **Post-Admission & Live Pilot Loop (`BO#458` gated):** Payload-free `signal.json` + CF Worker `ETag`/`304`, GrokBot webhook live pilot once owner approves, independent reviews for production cutover.

## Non-Accepting Proofs & Optional Ecosystem Tools

- **Non-accepting BEATS proofs (preserved):** `#389` (`50720264570`), `#390` (`50720721931`), AA (`50721927333`).
- **Helpful optional MCPs/plugins (not dependencies in `chat-relay/`):** Cloudflare Workers/KV MCP, Tailscale API/MCP (read-only), GitBook MCP, and systemd/journald read-only diagnostics.
