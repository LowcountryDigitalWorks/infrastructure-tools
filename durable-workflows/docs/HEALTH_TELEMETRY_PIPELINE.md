# Client health and proof-of-value telemetry pipeline

`$0` offline pipeline that collects client-site health signals and feeds Draft PR `#433`'s monthly proof-of-value generator. It does **not** replace LDW's in-house WQT tool. WQT quality scores enter through a JSON/artifact importer.

Canonical wait-event: **`eddie-approval`**. Proactive health alerts and monthly report handoffs pause there. `ready_to_send` becomes true only after Eddie approves. `email_sent` and `message_sent` stay `false`. Nothing is auto-sent.

This module lives in `src/health-telemetry/` so it can rebase beside sibling billing PR `#432` and `src/client-ops/`.

## Signals

| Collector | What it records | Test seam |
| --- | --- | --- |
| `parseWqtArtifact` | Score, previous score, delta, top issues from a WQT JSON artifact | Pure parser |
| `probeHttpsAvailability` | HTTPS status, latency, downtime | Injectable `fetchImpl` or `https_fixture` |
| `inspectSslExpiry` | Certificate expiry; warning at `<14` days, critical at `<7` days | Injectable TLS probe or `ssl_fixture` |
| `evaluateReputationDelta` | Review-count and average-rating deltas from structured snapshots | Pure function |

Unit tests never open live network sockets. CLI runs stay offline unless an operator passes `--live-probes`.

## Collect health

```bash
cd durable-workflows
npm run cli -- collect-health --input ./health.json --out-dir ./data/health-telemetry
```

`health.json`:

```json
{
  "operation_ref": "op_health_2026_12",
  "client_name": "Harbor Light Bakery",
  "domain": "harborlightbakery.example",
  "billing_period": "2026-12",
  "now": "2026-12-25T00:00:00.000Z",
  "wqt_artifact": {
    "score": 82,
    "previous_score": 94,
    "top_issues": ["Missing image alt text", "Slow LCP on the homepage"]
  },
  "reputation_previous": {
    "review_count": 46,
    "average_rating": 4.8,
    "captured_at": "2026-11-30T00:00:00.000Z"
  },
  "reputation_current": {
    "review_count": 48,
    "average_rating": 4.7,
    "captured_at": "2026-12-25T00:00:00.000Z"
  },
  "https_fixture": {
    "status_code": 200,
    "latency_ms": 42
  },
  "ssl_fixture": {
    "expires_at": "2027-03-01T00:00:00.000Z",
    "issuer": "Example CA"
  },
  "https_samples": [true, true, true, true, false],
  "completed_care_tasks": ["Rotated plugin updates", "Verified backup restore"],
  "next_month_priorities": ["Renew TLS certificate", "Repair homepage LCP"]
}
```

Writes:

- `data/health-telemetry/<operation_ref>/health-snapshot.json`
- `data/health-telemetry/<operation_ref>/health-alert.md`
- `data/health-telemetry/<operation_ref>/health-alert.html`
- `data/health-telemetry/<operation_ref>/health-alert.status.json`

If any threshold fires, the alert draft stays `waiting` on `eddie-approval` with `ready_to_send: false`. Thresholds:

- HTTPS downtime
- Uptime below 99.5% (warning) or 98% (critical)
- TLS expiry `<14` days (warning) or `<7` days (critical)
- WQT score drop of `>=10` points
- Average rating drop

`--approve-local` is local/offline only and still does not send anything.

## Build a monthly proof-of-value report from telemetry

```bash
npm run cli -- build-pov-from-telemetry --input ./health.json --out-dir ./data/health-telemetry
```

The bridge maps collected telemetry plus completed care-task logs into `#433`'s `MonthlyProofOfValueInput`, then runs `proofOfValueReportGenerator`. The report pauses on `eddie-approval` through the existing client-ops proof-of-value workflow.

Equivalent entry points:

```bash
npm run collect:health -- --input ./health.json --out-dir ./data/health-telemetry
npm run build:pov-from-telemetry -- --input ./health.json --out-dir ./data/health-telemetry
```

Live HTTPS/TLS probes (operator machines only; never in unit tests):

```bash
npm run cli -- collect-health --input ./health-live.json --out-dir ./data/health-telemetry --live-probes
```

Omit `https_fixture` and `ssl_fixture` when using `--live-probes`.

## Guardrails

- `$0` spend. No paid APIs, no Cloudflare deploy, no outbound email.
- Tests inject fetch/TLS fakes and fixture probes. They make no live network calls.
- No secrets. WQT artifacts are local JSON files.
- HTML interpolations are escaped. Print CSS is inline.
- Do not deploy or auto-send from this draft.
