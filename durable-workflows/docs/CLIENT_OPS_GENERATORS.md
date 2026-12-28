# Client onboarding packet and monthly proof-of-value generators

Offline generators for Lowcountry Digital Works client deliverables. They render Markdown and self-contained print-ready HTML. They do **not** send email or messages.

Canonical wait-event: **`eddie-approval`**. Every packet and report pauses there. `ready_to_send` becomes true only after Eddie approves. `email_sent` and `message_sent` stay `false` in this draft.

This module lives in `src/client-ops/` and does not import `src/billing/`. Billing rails are labels only (`stripe` | `mercury_ach`).

## Package SKUs

| SKU | Kind | Commercial terms shown on the packet |
| --- | --- | --- |
| `founding-customer-50` | special | `$50/mo` |
| `friends-and-family` | special | As agreed with Eddie |
| `website-care` | retainer | Standard retainer (quoted separately) |
| `reputation-essentials` | retainer | Standard retainer (quoted separately) |
| `astro-site-build` | project | Project fee (quoted separately) |

Public location line: Port Royal, SC / Beaufort, SC area.

## Generate an onboarding packet

```bash
cd durable-workflows
npm run cli -- generate-onboarding --input ./onboarding.json --out-dir ./data/client-ops
```

`onboarding.json`:

```json
{
  "operation_ref": "op_onboard_001",
  "client_name": "Harbor Light Bakery",
  "contact_name": "Maya Chen",
  "package_sku": "founding-customer-50",
  "billing_rail": "stripe",
  "start_date": "2027-01-06",
  "target_launch_date": "2027-02-03",
  "custom_notes": "Prefers weekday kickoff calls."
}
```

The command writes:

- `data/client-ops/op_onboard_001/onboarding-packet.md`
- `data/client-ops/op_onboard_001/onboarding-packet.html`
- `data/client-ops/op_onboard_001/onboarding-packet.status.json`

Default status is `waiting` with `ready_to_send: false`. Local offline approval (never with Cloudflare credentials):

```bash
npm run cli -- generate-onboarding --input ./onboarding.json --out-dir ./data/client-ops --approve-local
```

`--approve-local` marks the artifact `ready_to_send`. It still does not send anything.

## Generate a monthly proof-of-value report

```bash
npm run cli -- generate-pov-report --input ./pov.json --out-dir ./data/client-ops
```

`pov.json`:

```json
{
  "operation_ref": "op_pov_2026_12",
  "client_name": "Harbor Light Bakery",
  "domain": "harborlightbakery.example",
  "billing_period": "2026-12",
  "uptime_pct": 99.95,
  "wqt_quality_score": 92,
  "wqt_quality_delta": 3,
  "ssl_security_summary": "TLS certificate valid; no mixed-content findings.",
  "review_count": 48,
  "rating_delta": 0.1,
  "completed_care_tasks": ["Rotated plugin updates", "Verified backup restore"],
  "next_month_priorities": ["Refresh holiday hours", "Review Core Web Vitals"]
}
```

Writes `pov-report.md`, `pov-report.html`, and `pov-report.status.json` under `data/client-ops/<operation_ref>/`.

Equivalent entry points:

```bash
npm run generate:onboarding -- --input ./onboarding.json --out-dir ./data/client-ops
npm run generate:pov-report -- --input ./pov.json --out-dir ./data/client-ops
```

## Guardrails

- `$0` spend. Generators are local string rendering only.
- Tests make no network calls.
- HTML interpolations are escaped. Print CSS is inline. No CDN assets.
- Repeat runs with the same `operation_ref` replay a terminal artifact instead of sending a second copy.
- Do not deploy or auto-send from this draft.
