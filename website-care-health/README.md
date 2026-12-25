# Website Care & Domain/SEO Health Monitor

Deterministic, offline Website Care pipeline for Lowcountry Digital Works.
It ingests already-collected snapshots, classifies health with a policy engine,
and emits client-ready artifacts. The execution loop makes **zero LLM calls**
and **zero network calls**.

This module is self-contained on `main`. It does not modify `durable-workflows/`
or Draft PR [#422](https://github.com/LowcountryDigitalWorks/infrastructure-tools/pull/422).

## What it evaluates

Normalized JSON inputs cover:

- HTTP uptime/status and latency probes
- TLS/SSL certificate expiry
- DNS record snapshots (`A`/`AAAA`/`CNAME`/`MX`/`TXT`/`SPF`/`DMARC`)
- DomScan domain/security scan JSON exports
- ZeroRank keyword/SEO rank snapshot JSON exports

Default policy:

| Check | WARN | CRITICAL |
| --- | --- | --- |
| TLS expiry | `<= 21` days | `<= 7` days or expired |
| HTTP status | `3xx` | `4xx`/`5xx`/probe error |
| HTTP latency | `>= 2000` ms or `1.5x` baseline | `>= 5000` ms or `3.0x` baseline |
| DNS drift | any tracked record change | configurable |
| Missing SPF/DMARC | missing | — |
| DomScan score | score `< 70` or drop `>= 5` | score `< 50` or drop `>= 15` |
| ZeroRank top keyword | drop `>= 3` positions | drop `>= 10` or fell out of top 10 |

Repeated runs reuse SHA-256 alert dedupe keys so the same finding does not
re-emit.

## Artifacts

Each run writes:

- `health-report.json` — structured report with SHA-256 digest and timestamp
- `health-summary.md` — weekly or monthly client summary
- `health-event.json` — webhook/event payload for Cloudflare Cron or GitHub Actions
- `next-alert-keys.json` — keys to feed into the next run as `previous_alert_keys`

## CLI

```bash
cd website-care-health
PYTHONPATH=. python3 -m website_care_health \
  --input fixtures/healthy.json \
  --out-dir /tmp/website-care-health
```

## Tests

```bash
cd website-care-health
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

Fixtures under `fixtures/` are synthetic. Do not commit customer domains,
scan exports, or credentials.
