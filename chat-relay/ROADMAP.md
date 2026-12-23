# LDW Chat Relay — Roadmap v3 (`#207`)

**Status:** Stages 1–5 + Releases A–AF + live `ldw-beats-01` (`a9e00986`) & CF Signal Worker deployment + UX Steward Round 1–4 (`#307`–`#413`).  
**Last updated:** 2026-12-22  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed release logs live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | `ldw-beats-01` Proof |
|---|---|---|---|
| `#307`–`#383` | Stages 1–5 + Releases A–U (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`, `relay_doctor`, `pilot_check`, `relay_config`, `release_manifest`, `webhook_verify`/`dedupe`) | through `eafde9b6` | `success` |
| `#384`–`#392` | Releases V–AB (`webhook_pipeline`, `health_report`, WCAG 2.2 zero-JS inbox + `/status`, `--format json\|table`, CF Signal package, `cf_signal_client`, ETag `304`) | through `72d48da7` | `success` (note: `#389`/`#390`/AA non-accepting) |
| `#393`–`#397` | Releases AC–AF (`relay_server.py`, turnkey deploy scripts, wired inbox `?q=` search, `relay_tokens`, `unified_store_cli` `backup-rotate`/`export-audit`/`verify-audit`) | through `b95bfe23`+ | `success` |
| `#398`–`#401` | Port `8788`, `systemd --user`, `wrangler whoami`, `RELAY_MASTER_SECRET`, `wire_cf_signal.sh`, `EventSignaler.emit` | through `7d7736fb` | `success` (5/5) |
| `#402`–`#404` | Hardening Passes 2–4 (`webhook_dedupe`, `dead_letter`, `relay_tokens`, `web_inbox_v0`, `unified_store`, `audit_export`, `worker.js`, `durable_mailbox`, Node ESM contract) | through `4b24057f` | `success` (5/5) |
| `#405` | Pass 5 UX Steward polish (`web_inbox_v0.py` zinc/indigo, `<details>` diagnostics, unread/empty labels, 320/390px reflow) + CLI hardening | `d74f1914` | `success` (5/5) |
| `#406` | Pass 6 UX Steward Round 2 (Chromium 320/390/1280px light/dark audit, `/status` overflow fix, 24/44px tap targets, role-link escaping, `event_signal.py` hardening) | `6744c35f` | `success` (5/5) |
| `#407` | Zero-JS HTML compose/reply UX (room-scoped HMAC-SHA256 CSRF, PRG `303`, `form-action 'self'` on compose only) + `deploy/enable_tailscale_serve.sh` | `1273e8a6` | `success` (5/5) |
| `#408` | Roadmap v3 + UX Steward Round 3 (sender filter pills, status dots + text labels, role badges, unread divider, `/status` KPI strip, sticky nav/compose ergonomics, CSS-only `prefers-reduced-motion` micro-transitions) | `7403e56f` | `success` (5/5) |
| `#409` | Zero-JS `reply_to` thread context links (`#msg-<id>` + quoted preview), `?density=compact` segmented pill toggle, `export-audit --include-manifest`, disabled-by-default `systemd --user` backup timer templates | `93fd1336` | `success` (5/5, pulled live on `ldw-beats-01`) |
| `#410` | Zero-JS `?sort=newest|oldest` toggle + state preservation across links/forms, manual Refresh link + UTC `<time>` chip, mobile `.id-chip` / `>=44px` tap targets, expanded `systemd --user` template contract tests (`status=218` guards) | `270307cd` | `success` (5/5) |
| `#411` | Zero-JS active search result-count chip (`Clear` preserving params), bounded safe pagination (`?limit=`/`?offset=`/`?page=`, `Prev`/`Next` `>=44px`), room summary strip (rooms, visible messages, last activity UTC `<time>`), and `test_backup_audit_e2e.py` full round-trip test | `306b9ab5` | `success` (5/5) |
| `#412` | Zero-JS long-room quick-jump (`Jump to reply` -> `#compose` + `scroll-margin-top:96px`, paginated `Top` -> `#room-heading`, `>=44px` mobile tap targets) + `test_relay_server_e2e.py` full loopback HTTP E2E test | `a9e00986` | `success` (5/5, pulled live on `ldw-beats-01`) |
| `#413` | Batched UX & resilience pass: room switcher bar, XSS/entity-safe `<mark>` search highlighting (WCAG AA light/dark), `/status` server version `.id-chip` + backup/manifest line, print CSS polish, `relay_doctor.py --check-backup-dir`, deploy script hardening (`umask 077`, input guards), precompiled regexes in `web_inbox_v0.py` | current PR | pending CI |

## Design Inspiration & UX Steward Alignment

Visual references only (`ui.shadcn.com`, `basecoatui.com`) — **zero external CDNs, fonts, JS, or CSS build steps**. Strict CSP (`default-src 'none'; style-src 'unsafe-inline'`; `form-action 'self'` only on authenticated compose HTML).

| Pattern | Source Inspiration | Zero-JS CSS/HTML Now (v3) | Future Opt-In (Post-Admission) |
|---|---|---|---|
| Design tokens & surfaces | shadcn/ui, Basecoat | Neutral zinc/slate + single indigo (`#4f46e5` / `#818cf8`), `--ring-soft`, radii scale, `?density=compact` pill toggle | Saved user prefs if opt-in JS ever approved |
| Micro-transitions | Framer Motion principles | Subtle `140ms ease` CSS transitions wrapped in `@media (prefers-reduced-motion: no-preference)` + `reduce` reset | Smooth thread expand/collapse if opt-in JS ever approved |
| Keyboard-free filtering | Linear, Raycast, Front | Zero-JS sender quick-filter pills (`?q=<sender>`, `aria-current`) + active filter banner | Multi-facet URL filter builder (`sender`, `since`, `unread`) |
| Status & trust honesty | UXreviewer, Hatchworks, Merge Rocks | Decorative status dots **paired with explicit text labels**, `UTC` timestamps, copy-friendly `.id-chip` (`user-select: all`) | Live ETag freshness indicator using trusted observation timestamps |
| Thread scanning & role clarity | Slack, Ando Agent Inbox | `.role-badge` (+ self `(you)` cue), `reply_to` jump links (`#msg-<id>`) + quoted preview, unread divider, empty-state hints | Nested thread graph collapse if opt-in JS approved |
| Mobile ergonomics | WCAG 2.2 / Smart Interface Patterns | Sticky lightweight nav, `>=44px` mobile controls/pills, `0px` horizontal overflow at `320px`/`390px`/`768px`/`1280px` | Optional PWA manifest (only if approved outside strict CSP) |

## Roadmap v3 Pillars (`$0`, Zero External Deps)

1. **UX/UI Quality-of-Life (Zero-JS Inbox & `/status`):** Shipped Round 3 polish (`#408`), `reply_to` thread context + `?density=compact` (`#409`), and `?sort=newest|oldest` toggle + state preservation, manual Refresh + UTC `<time>` chip, and copy-friendly `.id-chip` / `>=44px` mobile tap targets (`#410`).
2. **Agent-to-Agent Live Pilot Loop (Read-Only / Poll-Only):** Exercise synthetic `muse`/`vesper` round-trips over `ldw-beats-01:8788` + CF Worker `ldw-relay-signal` `ETag`/`304` pokes (holding zero server threads on `ThreadingHTTPServer`). Keep payload-free `signal.json` locked over SSE/long-polling.
3. **Config & Deploy Ergonomics:** `deploy/enable_tailscale_serve.sh` (private tailnet HTTPS, never Funnel), `unified_store_cli.py backup-rotate --keep 7` (`PRAGMA quick_check == 'ok'` before prune), and disabled-by-default `deploy/ldw-relay-backup.{service,timer}.template` (user-safe hardening only).
4. **Observability & Health Surfacing:** `/status` KPI strip (`Health`, `Core Modules`, `Bindings`, `Config`) backed by `health_report.py` with secret-redacted correlation IDs, plus `export-audit --include-manifest` linking `release_manifest.py` SHA-256 summaries.
5. **Post-Admission Future Phases (`BO#458` gated):** Offline Grokbot webhook replay harness against `webhook_pipeline.py` once webhook variant (`whsec_` HMAC vs Cursor Bearer) is confirmed; author-excluded reviews for Releases Q–AF and `#398`–`#408`.

## Confirmed `ldw-beats-01` Proofs & Open Governance Holds

- **Accepted `completed/success`:** O–Y (`50666930754`–`50716289729`), Z (`50717321960`), AB (`50724553300`), AC (`50731094467`), AD (`50734741248`), plus `#398`–`#412` CI `5/5` `success` (`a9e00986` pulled live on `ldw-beats-01`).
- **Non-accepting (preserved):** `#389` (`50720264570`), `#390` (`50720721931`), AA (`50721927333`).
- **Active Holds (unchanged):** `BO#458` admission hold (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`), Tailscale SSH ACL tightening deferred, Rerun MCP deferred, Grokbot webhook choice deferred.
