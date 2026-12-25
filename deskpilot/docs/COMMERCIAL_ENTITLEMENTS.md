# DeskPilot commercial plan entitlements

This note explains how Stripe subscription events map onto DeskPilot workspace
tiers. It does **not** create Stripe products, charge a card, or deploy the
pilot. Standard commercial list prices stay quote-configured. The only
owner-confirmed example tier referenced here is `founding-customer-50` at
`$50/mo`.

Keep this Draft stacked on `#431`. Do not merge or deploy from this branch.

## Deployment modes

| Mode | Flag | Behavior |
| --- | --- | --- |
| `self-hosted` | `DESKPILOT_DEPLOYMENT_MODE=self-hosted` (default) | Local single-operator bypass. `ldw-beats-01` and OfficePC keep working without Stripe. |
| `commercial` | `DESKPILOT_DEPLOYMENT_MODE=commercial` | Fail-closed entitlement gate for hosted workspaces. |

Self-hosted mode still loads the plan catalog so operators can dry-run checks.
It does not require `DESKPILOT_STRIPE_WEBHOOK_SECRET`.

## Plan tiers

Quotas live in `config/plans.example.json` and are config-driven:

| Plan | SKU | Quotas enforced |
| --- | --- | --- |
| `free` | `deskpilot-free` | connected targets, concurrent sessions, OIDC SSO, audit retention |
| `founding` | `founding-customer-50` | same; example price `$50/mo` |
| `pro` | `deskpilot-pro` | same; price is quote-configured |
| `team` | `deskpilot-team` | same; price is quote-configured |

A workspace (`workspace_id`, typically the tenant id) needs an entitlement
record. Missing, expired, `unpaid`, `incomplete`, `past_due`, or `canceled`
records fail closed after the configurable grace window
(`grace_period_seconds` / `DESKPILOT_ENTITLEMENT_GRACE_SECONDS`). `past_due`
and `canceled` may continue during that grace window.

## Stripe webhook mapping

`POST /v1/billing/stripe/webhook` verifies the `Stripe-Signature` HMAC with
`DESKPILOT_STRIPE_WEBHOOK_SECRET` or `DESKPILOT_BILLING_WEBHOOK_SECRET`.
Tests sign payloads locally and never call Stripe.

Supported events:

| Event | Entitlement result |
| --- | --- |
| `checkout.session.completed` | Activate the mapped plan for `workspace_id` |
| `customer.subscription.created` | Upsert plan + Stripe status |
| `customer.subscription.updated` | Compare-and-set status / period end |
| `customer.subscription.deleted` | Mark `canceled` and start grace |
| `invoice.payment_failed` | Mark `past_due` and start grace |

Workspace mapping uses Checkout / Subscription metadata:

- `workspace_id` — DeskPilot tenant / workspace
- `ldw_sku` — plan SKU (`founding-customer-50`, `deskpilot-pro`, …)

Price `lookup_key` is accepted when it matches a configured SKU. Duplicate
event ids are ignored. Older `created` timestamps cannot overwrite a newer
applied event.

## Customer Portal

`POST /v1/billing/portal` returns a typed Stripe Customer Portal session
request (`POST https://api.stripe.com/v1/billing_portal/sessions`). The helper
does not send the request and does not embed a secret key.

## Operator dry-run

```bash
python -m deskpilot entitlements-check \
  --mode commercial \
  --workspace-id tenant-a \
  --connected-targets 1 \
  --concurrent-sessions 1
```

The command is read-only. Exit `0` means allowed, `3` means fail-closed or
over quota, `2` means config/input error.

## HTTP surface added by this gate

| Path | Auth | Purpose |
| --- | --- | --- |
| `GET /v1/entitlements` | session | Current workspace decision and quotas |
| `POST /v1/billing/portal` | session | Build a Customer Portal request |
| `POST /v1/billing/stripe/webhook` | Stripe signature | Sync subscription state |

`GET /v1/billing/status` still requires a session. Existing Hub OAuth, target
agents, crawler SSRF checks, and tenant isolation stay in force.
