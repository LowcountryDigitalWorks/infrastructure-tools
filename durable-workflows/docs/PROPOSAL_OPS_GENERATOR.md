# Intake-to-proposal and SOW generator

Offline generator for Lowcountry Digital Works deal packets. It maps a Formaloo intake submission or structured JSON into a validated proposal request, then renders:

- Markdown **Proposal**
- Markdown **Statement of Work (SOW)** draft with a `[REVIEW BEFORE SIGNATURE]` banner
- Self-contained, print-ready **HTML** of the proposal and SOW

It does **not** send email or messages, charge a card, or create a live invoice.

Canonical wait-event: **`eddie-approval`**. Every packet pauses there. `ready_to_send` becomes true only after Eddie approves. `email_sent` and `message_sent` stay `false` in this draft.

This module lives in `src/proposal-ops/` and does not import `src/billing/` or `src/client-ops/`. Payment rails are labels and instructions only (`stripe` | `mercury_ach`).

Public location: Port Royal, SC / Beaufort, SC area. Founder: Edwin (Eddie) Gugino, CISSP, Lowcountry Digital Works LLC.

## Package SKUs and pricing

Never hardcode unapproved standard LDW prices.

| SKU | Kind | Commercial terms shown on the packet |
| --- | --- | --- |
| `founding-customer-50` | special | `$50/mo` (Early Founding Customer) |
| `friends-and-family` | special | Special tier — exact rate/discount confirmed by Eddie |
| `website-care` | retainer | `Pricing requires current LDW commercial confirmation` unless `eddie_approved_quote` is supplied |
| `reputation-essentials` | retainer | same confirmation rule |
| `ai-workflow-readiness` | project | same confirmation rule |
| `astro-site-build` | project | same confirmation rule |
| `custom-engagement` | project | same confirmation rule |

If `eddie_approved_quote` is present, the packet shows that amount and labels it as an Eddie-approved quote (or Eddie-confirmed friends-and-family terms).

## Payment rails

| Rail | Cost | Used for |
| --- | --- | --- |
| Stripe | `$0/mo` pay-as-you-go | Cards, deposits, recurring subscriptions, and one-off invoices under `$1,500` |
| Mercury Free | `$0` ACH/wire | Large one-off invoices of `$1,500` or more |

If a one-off amount is still unconfirmed, the draft stays on Stripe until Eddie confirms an amount of `$1,500` or more.

## Formaloo mapping

`intakeMapper.ts` accepts:

1. Structured JSON with canonical aliases `operation_ref`, `client_name`, `contact_name`, `package_sku`, `scope_summary`, and either ISO `start_date`/`target_date` or live `target_timeline`. Optional canonical fields include `budget_range`, `website_url`, and `target_timeline`.
2. A Formaloo webhook-shaped payload for workspace `rznrlPYZ` / form `piAiLYG1`, including admin-only field `Shq0yQ48` (`operation_ref`). Live LAB `data` may use a bare slug or a legacy `field_` prefix. `rendered_data[]` aliases and `readable_data` titles are also accepted.
3. The live `$0` commercial intake form `avkWEpSV` (`https://eddie-lowcountry.formaloo.me/o1whk7`) with aliases `contact_name`, `email`, `client_name`, `website_url`, `scope_summary`, `target_timeline`, `service_needed`, and `budget_band`.

Live `service_needed` choices map to `package_sku`:

| Live choice | `package_sku` |
| --- | --- |
| `Custom Website Build` | `astro-site-build` |
| `Website Care & Security Monitoring` | `website-care` |
| `Early Founding Customer ($50/mo)` | `founding-customer-50` |
| `Digital & AI Workflow Consulting` | `ai-workflow-readiness` |
| `Other / Not Sure Yet` | `custom-engagement` |

Live `budget_band` choices map to canonical `budget_range` values (`under_1000`, `1000_3000`, `3000_7500`, `7500_plus`, `monthly_retainer_or_unsure`). A client budget band is intake context only. It is never treated as an Eddie-approved quote.

## Generate a proposal packet

```bash
cd durable-workflows
npm run cli -- generate-proposal --input ./proposal.json --out-dir ./data/proposal-ops
```

`proposal.json`:

```json
{
  "operation_ref": "op_proposal_001",
  "client_name": "Harbor Light Bakery",
  "contact_name": "Maya Chen",
  "email": "maya@example.invalid",
  "package_sku": "astro-site-build",
  "scope_summary": "Replace the current brochure site with a five-page Astro build.",
  "start_date": "2027-01-06",
  "target_date": "2027-02-03",
  "deliverables": ["Five-page Astro site", "Launch checklist"],
  "eddie_approved_quote": 1800,
  "payment_kind": "one_off_invoice"
}
```

The command writes:

- `data/proposal-ops/op_proposal_001/proposal.md`
- `data/proposal-ops/op_proposal_001/sow.md`
- `data/proposal-ops/op_proposal_001/proposal-sow.html`
- `data/proposal-ops/op_proposal_001/proposal-sow.status.json`

Default status is `waiting` with `ready_to_send: false`. Local offline approval (never with Cloudflare credentials):

```bash
npm run cli -- generate-proposal --input ./proposal.json --out-dir ./data/proposal-ops --approve-local
```

`--approve-local` marks the artifact `ready_to_send`. It still does not send anything.

Equivalent entry point:

```bash
npm run generate:proposal -- --input ./proposal.json --out-dir ./data/proposal-ops
```

## Guardrails

- `$0` spend. Generators are local string rendering only.
- Tests make no network calls.
- HTML interpolations are escaped. Print CSS is inline. No CDN assets.
- Repeat runs with the same `operation_ref` replay a terminal artifact instead of sending a second copy.
- Do not deploy or auto-send from this draft.
