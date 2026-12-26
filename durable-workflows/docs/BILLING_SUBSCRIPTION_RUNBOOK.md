# Billing and subscription adapter runbook

This runbook covers the provider-agnostic billing adapter in `durable-workflows/`. Stripe is the primary card and subscription processor. Mercury Free is the ACH/wire deposit source used only for read-only reconciliation.

Stay on the **`$0`** path:

- Stripe pay-as-you-go has a `$0/mo` platform fee. Card processing fees apply only when a live charge succeeds. This draft never creates live charges.
- Mercury personal/business checking used here is the free ACH/wire account path. This package never initiates transfers.
- Do not upgrade Cloudflare, Stripe Billing add-ons, or Mercury paid treasury products from this draft.
- Tests and local verification make **no live Stripe or Mercury network calls**.

Canonical wait-event: **`eddie-approval`**.

Do not deploy from an agent. Do not commit secret values.

## Split of duties

| System | Role |
| --- | --- |
| Stripe | Payment Links, subscriptions, Customer Portal, Hosted Invoice Page, webhook events |
| Mercury | ACH/wire deposits already received; reconciliation only |
| Durable Workflows | Normalize events, start onboarding, pause dunning/quotes/credits on `eddie-approval` |

Customer-facing dunning, custom quotes, and credits stay drafts until Eddie approves. The adapter never auto-sends email.

## Commercial packages

Package IDs are first-class. Standard retainer amounts are **not** hardcoded.

| Package ID | Notes |
| --- | --- |
| `founding-customer-50` | Owner-confirmed Early Founding Customer package, `$50/mo` as of Dec 25, 2026. Checkout still needs `STRIPE_PRICE_FOUNDING_CUSTOMER_50`. |
| `friends-and-family` | Owner-confirmed special package. Amount/discount comes from `STRIPE_PRICE_FRIENDS_AND_FAMILY` and/or `STRIPE_COUPON_FRIENDS_AND_FAMILY` at runtime. |
| `website-care` | Monthly retainer. Price ID: `STRIPE_PRICE_WEBSITE_CARE`. |
| `reputation-essentials` | Monthly retainer. Price ID: `STRIPE_PRICE_REPUTATION_ESSENTIALS`. |
| `ai-workflow-readiness` | Monthly retainer. Price ID: `STRIPE_PRICE_AI_WORKFLOW_READINESS`. |
| `one-time-project` | One-time invoice/checkout. Price ID: `STRIPE_PRICE_ONE_TIME_PROJECT`. Custom quotes pause on `eddie-approval`. |

## Environment variable names

Set values locally or with `wrangler secret put`. Never paste values into git.

| Name | Purpose |
| --- | --- |
| `STRIPE_SECRET_KEY` | Stripe API key for a later operator checkout step. Unused by offline tests. |
| `STRIPE_WEBHOOK_SECRET` | HMAC secret for `Stripe-Signature` verification. |
| `STRIPE_PUBLISHABLE_KEY` | Browser publishable key, if a later UI needs it. |
| `STRIPE_PRICE_FOUNDING_CUSTOMER_50` | Stripe Price ID for the `$50/mo` founding package. |
| `STRIPE_PRICE_FRIENDS_AND_FAMILY` | Optional Stripe Price ID for friends-and-family. |
| `STRIPE_COUPON_FRIENDS_AND_FAMILY` | Optional Stripe Coupon ID for friends-and-family. |
| `STRIPE_PRICE_WEBSITE_CARE` | Website Care retainer Price ID. |
| `STRIPE_PRICE_REPUTATION_ESSENTIALS` | Reputation Essentials retainer Price ID. |
| `STRIPE_PRICE_AI_WORKFLOW_READINESS` | AI Workflow Readiness retainer Price ID. |
| `STRIPE_PRICE_ONE_TIME_PROJECT` | One-time project Price ID. |
| `MERCURY_API_TOKEN` | Read-only Mercury token for a later operator export. Offline tests use fixtures. |
| `APPROVAL_HMAC_SECRET` | Existing approval-token secret. Unchanged. |

Google sign-in on the Stripe or Mercury dashboard is an operator login choice. This package does not implement OAuth and does not accept paid plan terms.

## Stripe webhook setup (operator, after merge)

1. In the Stripe dashboard, stay on the standard pay-as-you-go account. Do not enable paid Billing Scale or Sigma products for this draft.
2. Create a webhook endpoint pointing at `https://<worker-host>/webhooks/stripe`.
3. Subscribe at least to:
   - `invoice.paid`
   - `invoice.payment_failed`
   - `customer.subscription.created`
   - `customer.subscription.updated`
   - `customer.subscription.deleted`
   - `payment_method.attached`
   - `payment_method.detached`
4. Copy the endpoint signing secret into `STRIPE_WEBHOOK_SECRET`.
5. Put `operation_ref` (and `package_id` when known) on Checkout Session / Subscription / Invoice metadata.

The Worker verifies `Stripe-Signature` (`t=...,v1=...`) with HMAC-SHA256, a timestamp tolerance, and a timing-safe compare. Replays dedupe on `stripe:{event_id}:{operation_ref}`.

## Event routing

| Normalized event | Workflow action |
| --- | --- |
| `invoice.paid` | Start or advance client onboarding keyed by `operation_ref`. Onboarding still pauses on `eddie-approval` before customer communication. |
| `subscription.created` | Same onboarding trigger. |
| `subscription.updated` | Record and compare-and-set billing state. Older events cannot downgrade a newer state. |
| `subscription.canceled` | Record terminal canceled state. Later non-final events cannot revive it. |
| `payment_method.attached` | Record the attached payment method. |
| `payment_method.detached` | Clear the payment method when the IDs match. |
| `invoice.payment_failed` | Create a dunning notice **draft** paused on `eddie-approval`. Never auto-sends. |
| metadata `review_kind=custom_quote` or `credit` | Pause on `eddie-approval`. |

Outbound Stripe writes use a deterministic idempotency key `ldw:{operation_ref}:{action}` for Checkout Sessions, Payment Links, Customer Portal configurations, and Customer Portal sessions.

Onboarding still requires the existing commercial `WON`/`ACTIVE` gate from Milestone 3.

## Mercury reconciliation

`reconcileMercuryDeposits()` is read-only. Feed it normalized `invoice.paid` events plus Mercury transaction records exported by an operator.

Match order:

1. `operation_ref` + exact amount
2. invoice number + exact amount
3. exact amount + posted/occurred date window (default 3 days)

Unmatched incoming deposits are flagged `unmatched_deposit` for review. The matcher never writes to Mercury and never moves money.

## Local verification (no credentials)

```bash
cd durable-workflows
npm ci
npm run typecheck
npm test
npm run build
npm run verify:offline
npm run proof:sandbox
```

These commands compile the Worker with `wrangler deploy --dry-run`. They do not upload, charge, or call Stripe/Mercury.

## Operator checkout payload (offline)

```ts
import { catalogFromEnv } from "./src/billing/billingProvider.js";
import { buildStripeCheckoutIntent } from "./src/billing/stripeAdapter.js";

const intent = buildStripeCheckoutIntent(
  {
    package_id: "founding-customer-50",
    operation_ref: "op_founding_001",
    success_url: "https://example.invalid/success",
    cancel_url: "https://example.invalid/cancel",
  },
  catalogFromEnv(process.env),
);
```

Creating the live Checkout Session is a later operator step that needs `STRIPE_SECRET_KEY`. This draft only builds the payload.

## Customer Portal payloads (offline)

```ts
import {
  buildBillingPortalConfigurationRequest,
  buildBillingPortalSessionRequest,
} from "./src/billing/stripePortal.js";

const configuration = buildBillingPortalConfigurationRequest({
  operation_ref: "op_founding_001",
});
const session = buildBillingPortalSessionRequest({
  operation_ref: "op_founding_001",
  customer_id: "cus_test_founding",
  return_url: "https://example.invalid/account",
});
```

The configuration enables invoice history, payment method update, and subscription cancel. These helpers never call Stripe.
