# Durable Workflows Billing Preflight Checklist (PR #432)

Strictly read-only, zero-secret readiness checklist for [Draft PR #432](https://github.com/LowcountryDigitalWorks/infrastructure-tools/pull/432) (Stripe billing adapter and Mercury ACH reconciliation). Stay on pay-as-you-go accounts with **$0 incremental spend** and do not run live deploys until Eddie approves.

## One-Command Preflight

```bash
# Strict check against current environment / optional local .dev.vars (values are NEVER printed)
node durable-workflows/scripts/check-billing-preflight.mjs --env-file durable-workflows/.dev.vars

# Machine-readable JSON summary
node durable-workflows/scripts/check-billing-preflight.mjs --env-file durable-workflows/.dev.vars --json

# Offline binding check while D1 IDs are still all-zero placeholders
node durable-workflows/scripts/check-billing-preflight.mjs --allow-placeholders
```

## Owner-Gated Placeholders (Required Before Live Activation)

### 1. Cloudflare D1 Database IDs
Replace `00000000-0000-0000-0000-000000000000` only after creating dedicated databases:
- `durable-workflows/wrangler.toml`: production D1 ID (`wrangler d1 create ldw-durable-workflows`).
- `durable-workflows/wrangler.sandbox.toml`: dedicated LAB/sandbox D1 ID.

### 2. Required Worker Secrets (set via `wrangler secret put`; never commit)
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `MERCURY_API_TOKEN` (read-only export token)
- `ADMIN_BEARER_TOKEN`
- `WEBHOOK_HMAC_SECRET`
- `FORMALOO_WEBHOOK_SECRET`
- `APPROVAL_HMAC_SECRET`
- `FORMALOO_API_KEY`
- `FORMALOO_API_TOKEN`

### 3. Stripe Price / Coupon IDs (Pay-As-You-Go Only)
- `STRIPE_PRICE_FOUNDING_CUSTOMER_50` (`$50/mo` founding package)
- `STRIPE_PRICE_WEBSITE_CARE`
- `STRIPE_PRICE_REPUTATION_ESSENTIALS`
- `STRIPE_PRICE_AI_WORKFLOW_READINESS`
- `STRIPE_PRICE_ONE_TIME_PROJECT`
- Optional: `STRIPE_PUBLISHABLE_KEY`, `STRIPE_PRICE_FRIENDS_AND_FAMILY`, `STRIPE_COUPON_FRIENDS_AND_FAMILY`

### 4. Stripe Webhook Endpoint
- Point endpoint at `https://<worker-host>/webhooks/stripe` and store the signing secret in `STRIPE_WEBHOOK_SECRET`.

## Clean Rebase Scope (PR #432 vs `main`)
Keep `main`'s already-merged `src/client-ops/`, `src/health-telemetry/`, `src/proposal-ops/`, and `.github/workflows/durable-workflows-validation.yml` intact when rebasing the 11 net-new billing files:
- `durable-workflows/docs/BILLING_SUBSCRIPTION_RUNBOOK.md`
- `durable-workflows/src/billing/{billingProvider,billingState,billingWorkflowBridge,mercuryReconciler,stripeAdapter,stripePortal,stripeWebhookHandler}.ts`
- `durable-workflows/test/billingAdapter.test.ts`
- `durable-workflows/test/fixtures/{mercuryBilling,stripeBilling}.ts`
