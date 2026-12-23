# LDW Chat Relay — Roadmap v4 (`#207`)

**Status:** Stages 1–5 + Releases A–AF + live `ldw-beats-01` (`a9e00986`) & CF Signal Worker (`e278224f`) + UX Steward Rounds 1–5 (`#307`–`#416`).  
**Last updated:** 2026-12-22  
**Quickstart for Eddie:** [`OWNER_STEPS.md`](OWNER_STEPS.md) (turnkey blocks, zero secrets).  
**Governance:** `$0` incremental spend · zero external dependencies · synthetic/public data only · zero secrets · `BO#458` admission hold active (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`).

Detailed release logs live in GitBook (`TJYWvAvxCyquoBTc5kVY`) and `#207`; this roadmap stays `<10 KB`.

## Merged Baseline Table (`main`)

| PR | Scope | Merge SHA | Proof |
|---|---|---|---|
| `#307`–`#383` | Stages 1–5 + Releases A–U (`relay`, `durable_mailbox`, `stage2–5`, `policy_engine`, `unified_store`, `relay_doctor`, `pilot_check`, `relay_config`, `release_manifest`, `webhook_verify`/`dedupe`) | through `eafde9b6` | `success` |
| `#384`–`#392` | Releases V–AB (`webhook_pipeline`, `health_report`, WCAG 2.2 zero-JS inbox + `/status`, `--format json\|table`, CF Signal package, `cf_signal_client`, ETag `304`) | through `72d48da7` | `success` (`#389`/`#390`/AA non-accepting) |
| `#393`–`#397` | Releases AC–AF (`relay_server.py`, turnkey deploy scripts, inbox `?q=` search, `relay_tokens`, `unified_store_cli` `backup-rotate`/`export-audit`/`verify-audit`) | through `b95bfe23`+ | `success` |
| `#398`–`#404` | Port `8788`, `systemd --user`, `wrangler`, `RELAY_MASTER_SECRET`, `wire_cf_signal.sh`, `EventSignaler.emit`, Hardening Passes 2–4 (`worker.js` edge fixes, `durable_mailbox`, Node ESM contract) | through `4b24057f` | `success` (5/5) |
| `#405`–`#406` | UX Steward Passes 5–6 (zinc/indigo tokens, `<details>` diagnostics, Chromium 320/390/1280px audit, `/status` overflow fix, 24/44px tap targets, `event_signal.py` hardening) | through `6744c35f` | `success` (5/5) |
| `#407` | Zero-JS HTML compose/reply UX (room-scoped HMAC-SHA256 CSRF, PRG `303`, `form-action 'self'` on compose only) + `deploy/enable_tailscale_serve.sh` | `1273e8a6` | `success` (5/5) |
| `#408`–`#410` | Roadmap v3 + sender filter pills, status dots + text labels, `.role-badge`, unread divider, `/status` KPI strip, `reply_to` jump links, `?density=compact`, `?sort=newest\|oldest`, Refresh + UTC `<time>`, `.id-chip`, disabled-by-default backup timer templates + `status=218` tests | through `270307cd` | `success` (5/5) |
| `#411`–`#412` | Active `?q=` search chip + `Clear`, bounded safe pagination (`?limit=`/`?offset=`/`?page=`, `Prev`/`Next`), `.room-summary-strip`, `Jump to reply` / `Top` anchors, `test_backup_audit_e2e.py`, `test_relay_server_e2e.py` | through `a9e00986` | `success` (5/5, live on `ldw-beats-01`) |
| `#413` | Room switcher bar, XSS/entity-safe `<mark>` search highlight (WCAG AA light/dark), `/status` server version `.id-chip` + backup/manifest rows, `@media print`, `relay_doctor.py --check-backup-dir`, deploy script hardening (`umask 077`, input guards), precompiled regexes | `57a4cd17` | `success` (5/5) |
| `#414` | **Roadmap v4** + zero-JS UX Round 5 (structured empty/first-run guidance, unread/total badges, `.msg-cell-reply`, keyboard table regions, `?role=` switcher gated to `--local-readonly-inbox`, `prefers-contrast: more`), `allow_nan=False` & `--store-dir` symlink hardening, `lru_cache` regex, parity tests, backup checklist | `22f755bb` | `success` (5/5) |
| `#415` | `health_report.py --check-backup-dir` parity with `relay_doctor.py` & `/status` + standalone zero-JS UX/CSS/ARIA/XSS contract audit suite (`test_ux_a11y_audit.py`) + runbook/roadmap refresh | `51160a96` | `success` (5/5) |
| `#416` | Deterministic `test_relay_server.py` signal-log wait (fixes `called.set()` flake), `health_report.py` `backup_dir` error-tag parity & edge tests, expanded zero-JS UX/a11y/XSS audit, `ldw-beats-01` pull/timer runbook clarity | current PR | pending CI |

## Design Inspiration & Zero-JS UX Patterns

Visual references only ([shadcn/ui](https://ui.shadcn.com/), [Basecoat](https://basecoatui.com/), [Linear Filters](https://linear.app/docs/filters)) — **zero external CDNs, fonts, JS, or CSS build steps**. Strict CSP (`default-src 'none'; style-src 'unsafe-inline'`; `form-action 'self'` only on authenticated compose HTML).

| Pattern | Source Inspiration | Zero-JS CSS/HTML Now (v4) | Future Opt-In (Post-Admission) |
|---|---|---|---|
| Tokens & contrast | shadcn/ui, Basecoat, WCAG 2.2 | Zinc/slate + indigo (`#4f46e5`/`#818cf8`), light/dark, `@media (prefers-contrast: more)` borders & outlines, `?density=compact` toggle | Saved user prefs if opt-in JS approved |
| Motion | Framer Motion principles | Pure-CSS `140ms ease` transitions gated by `prefers-reduced-motion: no-preference` + `reduce` reset | Smooth thread expand/collapse |
| Keyboard-free navigation | Linear, Raycast, Front | `?q=` sender filter pills, room switcher + unread pills, `?role=` quick-switcher (local read-only only), `Jump to reply`/`Top` anchors | Multi-facet URL filter builder |
| Status & trust honesty | UXreviewer, Hatchworks, Merge Rocks | Status dots **paired with explicit text labels**, UTC `<time>` chips, `.id-chip` (`user-select: all`), `/status` version/backup/manifest rows | Live ETag freshness badge |
| Thread scanning & empty states | Slack, Ando Agent Inbox | `.role-badge` + `(you)`, `reply_to` jump links + `.msg-cell-reply` left border, unread divider, structured `.empty-state` first-run guidance | Collapsible nested thread graph |
| Mobile & keyboard a11y | WCAG 2.2 AA | Sticky nav, `>=44px` mobile targets, `0px` overflow (`320`–`1280px`), `<caption class='sr-only'>`, `tabindex='0'` scrollable table regions, `@media print` | Optional PWA manifest (outside strict CSP) |

## Roadmap v4 Pillars (`$0`, Zero External Deps)

1. **Pilot-Ready Agent Messaging Ergonomics:** Zero-JS inbox & room views share identical HTML/CSS across `web_inbox_v0.py` and `relay_server.py`: structured empty/first-run guidance, unread/total badges, thread nesting indicators, safe `<mark>` search highlight, bounded pagination, and `--local-readonly-inbox`-only role switcher.
2. **Observability & Diagnostics Parity:** `/status` KPI strip (`Health`, `Core Modules`, `Bindings`, `Config`, `Server Version`, `Backup`, `Manifest`), redacted correlation IDs, `allow_nan=False` enforced across HTTP JSON endpoints, and CLI `--format table|json` consistency tests in `pilot_check.py` & `health_report.py`.
3. **Resilience & Input Hardening:** Fail-closed symlink refusal on `--store-dir`, `--tokens-file`, and `--webhook-dedupe`; `umask 077` and strict arg validation on deploy scripts; zero-warning `ResourceWarning` hygiene across the full stdlib test suite.
4. **Operator Backup & Recovery Workflows:** `unified_store_cli.py backup-rotate --keep 7` (SQLite Online Backup API / `VACUUM INTO`, never raw `cp`/`rsync`), `verify-restore`, `export-audit --include-manifest`, `relay_doctor.py --check-backup-dir`, disabled-by-default `systemd --user` backup timer templates, and the [`OPERATOR_RUNBOOK.md`](OPERATOR_RUNBOOK.md) verification checklist.
5. **Post-Admission & Live Pilot Loop (`BO#458` gated):** Maintain payload-free `signal.json` + CF Worker `ETag`/`304` poke (`ldw-relay-signal-pilot` 5s hook live; 5-min `poll_only` floor intact). Offline Grokbot webhook replay once variant (`whsec_` HMAC vs Cursor Bearer) is confirmed; author-excluded reviews for Releases Q–AF and `#398`–`#414`.

## Open Governance Holds & Recommended Ecosystem Tools

- **Unchanged holds:** `BO#458` admission hold (`muse`/`vesper` 5-min `poll_only`, `wake_authority="NONE"`), Tailscale SSH ACL tightening deferred, Rerun MCP deferred, Grokbot webhook choice deferred.
- **Non-accepting BEATS proofs (preserved):** `#389` (`50720264570`), `#390` (`50720721931`), AA (`50721927333`).
- **Helpful optional MCPs/plugins (not dependencies in `chat-relay/`):** Cloudflare Workers/KV MCP (for direct `ldw-relay-signal` deploy/log/quota inspection without manual SSH), Tailscale API/MCP (for tailnet Serve/ACL verification when un-deferred), and systemd/journald read-only diagnostics on `ldw-beats-01`.
