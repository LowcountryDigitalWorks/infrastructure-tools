# Formaloo LAB sandbox cutover and verification

This runbook is for Eddie after Draft PR `#422` and Draft PR `#427` merge. It stays on the **`$0`** path: Workers Free, local SQLite, and in-memory Formaloo. Do not deploy from an agent. Do not change Formaloo or Rerun permissions. Do not commit secrets.

Canonical wait-event: **`eddie-approval`**.

LAB identifiers (non-secret):

| Item | Value |
| --- | --- |
| Workspace | `LDW LAB` (`rznrlPYZ`) |
| Pilot form | `piAiLYG1` |
| `operation_ref` field | `Shq0yQ48` |

## 0. Guardrails

- Stay on Cloudflare Workers Free. Do not add paid products.
- Offline proof first: `npm run proof:sandbox` never calls live Formaloo or Cloudflare.
- Live Formaloo webhook cutover is a later operator step, after merge and after the offline proof is green.
- Secret **names** only. Put values with `wrangler secret put` or local env vars. Never paste values into git.

## 1. Check out the merged tree

```bash
cd infrastructure-tools
git fetch origin main
git checkout main
git pull origin main
cd durable-workflows
npm ci
```

## 2. Offline verification (no credentials)

```bash
cd durable-workflows
npm run typecheck
npm test
npm run build
npm run verify:offline
npm run proof:sandbox
```

`npm run proof:sandbox` starts a loopback server, injects an in-memory Formaloo client, and runs:

1. Formaloo LAB `form_submit` ingest (`rznrlPYZ` / `piAiLYG1` / `Shq0yQ48`)
2. Idempotent webhook replay (`duplicate-ignored`)
3. Pause on `eddie-approval`
4. Simulated Eddie approval, Formaloo write + read-back, `COMPLETED` receipt
5. Same `operation_ref` on a second row: dispatch reservation replay, no second create
6. Proposal dead-letter capture, dry-run, qualify, replay, resume
7. Intake receipt JSON + operator audit export JSON

Artifacts land in `durable-workflows/data/sandbox-proof/` (gitignored):

- `intake-receipt.json`
- `audit-export.json`
- `sandbox-proof-receipt.json`

The command exits `0` only when every step prints `PASS`.

Unset live credentials before the proof:

```bash
unset CLOUDFLARE_API_TOKEN CF_API_TOKEN FORMALOO_API_KEY FORMALOO_API_TOKEN
```

## 3. Local sandbox server (still `$0`, still offline Formaloo)

```bash
cd durable-workflows
export WEBHOOK_HMAC_SECRET=local-webhook-hmac
export FORMALOO_WEBHOOK_SECRET=local-formaloo-webhook
export APPROVAL_HMAC_SECRET=local-approval-hmac
export ADMIN_BEARER_TOKEN=local-admin
export SQLITE_PATH=data/durable-workflows.sqlite
# Leave FORMALOO_API_KEY and FORMALOO_API_TOKEN unset to keep the in-memory client.
npm run start:local
```

In a second terminal:

```bash
curl -sS http://127.0.0.1:8790/healthz
npm run cli -- status
npm run cli -- export-audit data/sandbox-proof/manual-audit-export.json
```

## 4. Cloudflare sandbox config dry-run (no upload)

`wrangler.sandbox.toml` is a preview template. Bindings match production names' roles (`DB`, `INTAKE_WORKFLOW`, `PROPOSAL_WORKFLOW`, `ONBOARDING_WORKFLOW`, `CARE_WORKFLOW`) with sandbox resource names. `database_id` is the all-zero placeholder.

```bash
cd durable-workflows
npx wrangler deploy --dry-run --config wrangler.sandbox.toml --outdir dist-sandbox
```

Do **not** run `wrangler deploy` from this draft.

## 5. After merge: optional Workers Free sandbox (operator only)

Run these only after `#422` and `#427` are merged, the offline proof is green, and you intend to operate a sandbox Worker. This draft does not perform them.

```bash
cd durable-workflows
npx wrangler d1 create ldw-durable-workflows-sandbox
```

Copy the returned `database_id` into `wrangler.sandbox.toml`, replacing the all-zero placeholder.

```bash
npx wrangler d1 migrations apply ldw-durable-workflows-sandbox --local --config wrangler.sandbox.toml
# npx wrangler d1 migrations apply ldw-durable-workflows-sandbox --remote --config wrangler.sandbox.toml
```

Put secrets (values stay in the terminal / Cloudflare, never in git):

```bash
npx wrangler secret put WEBHOOK_HMAC_SECRET --config wrangler.sandbox.toml
npx wrangler secret put FORMALOO_WEBHOOK_SECRET --config wrangler.sandbox.toml
npx wrangler secret put APPROVAL_HMAC_SECRET --config wrangler.sandbox.toml
npx wrangler secret put FORMALOO_API_KEY --config wrangler.sandbox.toml
npx wrangler secret put FORMALOO_API_TOKEN --config wrangler.sandbox.toml
npx wrangler secret put ADMIN_BEARER_TOKEN --config wrangler.sandbox.toml
```

Deploy only after review:

```bash
# npx wrangler deploy --config wrangler.sandbox.toml
```

## 6. Formaloo LAB webhook (operator only, after a reviewed sandbox deploy)

Do not change Formaloo workspace or form permissions. Point the existing **LDW LAB** form `piAiLYG1` webhook at the sandbox Worker when you are ready:

```
https://<sandbox-worker-host>/webhooks/formaloo
```

Dashboard path: Profile → Apps & Integrations → Webhooks. Formaloo sends the webhook secret as `X-Formaloo-Token`. Success is HTTP 200 with an empty body.

API equivalent (do not run from this draft):

```
POST https://api.formaloo.net/v1.0/forms/piAiLYG1/webhooks/
{
  "url": "https://<sandbox-worker-host>/webhooks/formaloo",
  "secret": "<formaloo-webhook-secret>",
  "form_submit_events": true,
  "row_update_events": false,
  "send_rendered_data": true,
  "send_raw_data": true
}
```

Keep `Shq0yQ48` (`operation_ref`) as the duplicate/replay drill field. The write gatekeeper still enforces it because Formaloo disallows admin-only + required.

## 7. Sandbox verification checklist

- [ ] `npm run proof:sandbox` prints `PASS` for every step
- [ ] Intake receipt status is `COMPLETED` and `readback_verified` is true
- [ ] Replay of the same Formaloo payload returns `duplicate-ignored`
- [ ] Workflow pauses with receipt `AWAITING_APPROVAL` until `eddie-approval`
- [ ] Audit export JSON contains replayed dead-letter rows
- [ ] `npx wrangler deploy --dry-run --config wrangler.sandbox.toml` succeeds
- [ ] No secret values are in git, logs, or the proof receipt
- [ ] Formaloo / Rerun permissions were left unchanged
