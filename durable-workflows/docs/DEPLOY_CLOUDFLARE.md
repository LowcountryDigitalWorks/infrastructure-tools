# Cloudflare Free-tier deploy (operators)

This draft must not be deployed from CI or from an agent. Commands below are operator documentation only. Stay on the Workers Free plan (`$0`). Do not add paid products.

## Prerequisites

- Wrangler authenticated to the LDW Cloudflare account
- Formaloo LDW LAB workspace `rznrlPYZ` and form `piAiLYG1`
- Secrets ready to paste into `wrangler secret put` (never commit values)

## Create D1 and apply schema

```bash
cd durable-workflows
npx wrangler d1 create ldw-durable-workflows
```

Copy the returned `database_id` into `wrangler.toml`, replacing the all-zero placeholder.

```bash
npx wrangler d1 migrations apply ldw-durable-workflows --local
# npx wrangler d1 migrations apply ldw-durable-workflows --remote
```

Migrations: `migrations/0001_init.sql`, `migrations/0002_commercial.sql`, `migrations/0003_milestone3.sql`.

## Secrets (names only)

```bash
npx wrangler secret put WEBHOOK_HMAC_SECRET
npx wrangler secret put FORMALOO_WEBHOOK_SECRET
npx wrangler secret put APPROVAL_HMAC_SECRET
npx wrangler secret put FORMALOO_API_KEY
npx wrangler secret put FORMALOO_API_TOKEN
npx wrangler secret put ADMIN_BEARER_TOKEN
```

`ADMIN_BEARER_TOKEN` protects `GET /admin/held`, `GET /admin/reconcile/latest`, and `GET /admin/ui`. Optional `CF_ACCESS_ALLOWED_EMAILS` accepts Cloudflare Access headers for the same read-only admin routes. If neither check succeeds, those routes fail closed with HTTP 401. An Access email outside the allowlist returns HTTP 403.

## Offline verification (no credentials)

```bash
npm run build
npm run verify:offline
```

`npm run build` runs `wrangler deploy --dry-run` and does not upload. `npm run verify:offline` also applies both D1 migrations locally and checks schema integrity. Do not pass `--remote`.

## Deploy

```bash
# npx wrangler deploy
```

Do not run deploy from this draft.

## Formaloo webhook

Point the LDW LAB form webhook at `https://<worker-host>/webhooks/formaloo`. Formaloo sends `X-Formaloo-Token`. The Worker verifies that token, reads the row back with `GET /v3.0/rows/{rowSlug}/`, and returns HTTP 200 with an empty body.

Approval review UI: `GET /approvals/review?token=...` (strict CSP, `/static/app.css`).
