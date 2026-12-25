# LDW durable workflows

Portable TypeScript workflow core for Lowcountry Digital Works intake, plus a thin Cloudflare Workers + Workflows + D1 adapter. Business logic lives in `src/core/` and talks only to injected `WorkflowStore` and `FormalooClient` interfaces. The same core can run on Cloudflare Workflows + D1 today, or on DBOS (MIT) + Postgres later, without rewriting the workflow steps.

This package is designed for the **Cloudflare Workers Free** plan (`$0`). It has no paid third-party runtime dependencies. Tests mock HTTP and D1; they never call live Formaloo or Cloudflare APIs.

**Do not deploy from this draft.** Setup commands below are operator documentation only.

## Layout

```
durable-workflows/
  src/core/                 Portable business logic
  src/core/workflowContract.ts  Canonical wait-event and LAB form IDs
  src/adapters/             D1, in-memory, and Formaloo HTTP adapters
  src/worker.ts             Thin Cloudflare Worker + IntakeWorkflow
  migrations/0001_init.sql  Permanent D1 audit schema
  migrations/0002_commercial.sql
  migrations/0003_milestone3.sql  Proposal, onboarding, care, DLQ, audit
  src/cli/operator.ts       Local operator CLI
  src/client-ops/           Onboarding packet and monthly proof-of-value generators
  src/proposal-ops/         Intake-to-proposal and SOW generator
  src/health-telemetry/     $0 client health and proof-of-value telemetry pipeline
  scripts/verify-offline.mjs  Offline wrangler dry-run + migration checks
  scripts/sandbox-proof.ts  $0 Formaloo LAB sandbox proof harness
  wrangler.sandbox.toml     Sandbox/preview Worker template (placeholders only)
  test/                     Vitest suite (npm test)
```

Permanent D1 tables (`processed_events`, `workflow_receipts`, `approval_requests`, `reconciliation_runs`, `formaloo_dispatches`) outlive Cloudflare Workflows Free retention (3 days for finished instances). Formaloo `event_id` is stored as metadata only. Ingress dedupes on `(form_slug, row_slug, event_type, updated_at)` plus the payload SHA-256 digest.

## Local development

```bash
cd durable-workflows
npm ci
npm run typecheck
npm test
npm run build
npm run verify:offline
npm run proof:sandbox
npm run start:local
npm run reconcile:local
npm run cli -- status
```

`npm run build` is `wrangler deploy --dry-run` only. It compiles the Worker and checks `wrangler.toml` without uploading. `npm run verify:offline` repeats that dry-run, then applies `0001_init.sql` and `0002_commercial.sql` to a fresh SQLite database and to local Wrangler D1, and asserts schema integrity plus re-apply idempotency. `npm run proof:sandbox` runs the offline Formaloo LAB → `eddie-approval` → resume → audit export harness. None of these commands need Cloudflare credentials or live Formaloo access.

See [docs/DEPLOY_CLOUDFLARE.md](docs/DEPLOY_CLOUDFLARE.md), [docs/DEPLOY_LOCAL_AND_DBOS.md](docs/DEPLOY_LOCAL_AND_DBOS.md), and [docs/FORMALOO_LAB_SANDBOX_RUNBOOK.md](docs/FORMALOO_LAB_SANDBOX_RUNBOOK.md).

Client onboarding packets and monthly proof-of-value reports: [docs/CLIENT_OPS_GENERATORS.md](docs/CLIENT_OPS_GENERATORS.md).

Intake-to-proposal and SOW packets: [docs/PROPOSAL_OPS_GENERATOR.md](docs/PROPOSAL_OPS_GENERATOR.md).
Client health telemetry, WQT artifact import, and proof-of-value bridging: [docs/HEALTH_TELEMETRY_PIPELINE.md](docs/HEALTH_TELEMETRY_PIPELINE.md).

## Cloudflare Free-tier setup (operators)

Use a Workers Free account. Do not upgrade as part of this package.

1. Create the D1 database:

```bash
cd durable-workflows
npx wrangler d1 create ldw-durable-workflows
```

2. Copy the returned `database_id` into `wrangler.toml`, replacing the all-zero placeholder.

3. Apply migrations locally, then remotely when you are ready to operate (not part of this draft):

```bash
npx wrangler d1 migrations apply ldw-durable-workflows --local
# npx wrangler d1 migrations apply ldw-durable-workflows --remote
```

4. Put secrets. Never commit secret values:

```bash
npx wrangler secret put WEBHOOK_HMAC_SECRET
npx wrangler secret put FORMALOO_WEBHOOK_SECRET
npx wrangler secret put APPROVAL_HMAC_SECRET
npx wrangler secret put FORMALOO_API_KEY
npx wrangler secret put FORMALOO_API_TOKEN
```

5. Deploy only after review. This draft must not be deployed from CI or from an agent:

```bash
# npx wrangler deploy
```

### Worker routes

| Route | Behavior |
| --- | --- |
| `POST /webhooks/formaloo` | Verify `X-Formaloo-Token` (Formaloo events) or LDW HMAC (signed envelopes), confirm the row with `GET /v3.0/rows/{rowSlug}/`, record the inbound event as `start_pending`, then start `IntakeWorkflow`. The ledger is marked `started` only after create succeeds or the instance already exists. A create failure returns HTTP 500 so Formaloo can retry; redelivery retries start instead of treating the inbound row as confirmed execution. Success and confirmed replay return HTTP 200 with an empty body. |
| `POST /approvals/:token` | Verify the HMAC token against the stored approve/reject hash and workflow id before any mutation. Record the decision as `accepted`, then `sendEvent('eddie-approval')`. Delivery failure leaves `dispatch_unknown` so the same token can retry; a second decision is rejected. Canonical wait-event name: `eddie-approval`. |
| `GET /healthz` | Non-secret health and schema status. |
| `GET /admin/ui` | Read-only operator inspection UI (HTML or JSON). Requires admin bearer auth or Cloudflare Access allowlisted email. |
| Cron `0 6 * * *` | Retry `start_pending` intake workflows, mark approvals applied when the receipt shows the decision landed, then run D1-vs-Formaloo drift reconciliation. |

### IntakeWorkflow steps

1. Validate and normalize the intake payload.
2. `waitForEvent('eddie-approval', { timeout: '30 days' })`. The canonical event type is `eddie-approval` (`APPROVAL_EVENT_TYPE` in `src/core/workflowContract.ts`).
3. Reserve `DISPATCHING` in D1, Formaloo gatekeeper write + mandatory read-back. The step sets `retries.limit = 0`. Uncertain writes become `HELD` and are never blindly retried.
4. Persist a permanent D1 receipt.

## Formaloo `LDW LAB` webhook setup

Workspace: **LDW LAB** (`rznrlPYZ`).

Recommended lab form for webhook qualification: **LDW LAB — Webhook Update Qualification v0.1** (`piAiLYG1`). That form already has unique admin-only field `Shq0yQ48` (`operation_ref`) for duplicate/replay drills. Formaloo disallows admin-only + required, so the write gatekeeper enforces `operation_ref` itself. The pinned offline contract lives in `test/fixtures/piAiLYG1Schema.ts` and `test/piAiLYG1.schemaContract.test.ts`.

Formaloo native webhooks:

- POST JSON to the configured URL.
- Optionally send the webhook secret verbatim as `X-Formaloo-Token` (not an HMAC).
- Treat success as HTTP 200 with an **empty body**. Failed deliveries are retried by Formaloo.

LDW `/webhooks/formaloo` verifies Formaloo's native `X-Formaloo-Token` in constant time, then **always** confirms the row with `GET /v3.0/rows/{rowSlug}/`. The webhook payload alone is never trusted. `submit_code` is never logged.

Accepted events: `form_submit`, `row_update`, `row_payment`. Live LAB `data` is keyed by bare field slug (`Shq0yQ48`); a legacy `field_` prefix is stripped. `rendered_data[]` includes `alias`.

Point the **LDW LAB** form webhook at:

```
https://<worker-host>/webhooks/formaloo
```

Dashboard path: Profile → Apps & Integrations → Webhooks. Enable form submit, row update, and row payment as needed. Set the webhook secret; Formaloo sends it as `X-Formaloo-Token`.

LDW-signed envelopes (no `event_type`) still use HMAC-SHA256 with `X-LDW-Timestamp` / `X-LDW-Signature` and a replay window.

API equivalent (do not run from this draft):

```
POST https://api.formaloo.net/v1.0/forms/piAiLYG1/webhooks/
{
  "url": "https://<signer-or-worker>/webhooks/formaloo",
  "secret": "<formaloo-webhook-secret>",
  "form_submit_events": true,
  "row_update_events": false,
  "send_rendered_data": true,
  "send_raw_data": true
}
```

Example LDW event contract:

```json
{
  "event_id": "evt_synth_001",
  "idempotency_key": "idem_synth_001",
  "source": "formaloo",
  "workspace_id": "rznrlPYZ",
  "form_id": "piAiLYG1",
  "revision": 1,
  "payload": {
    "intake_kind": "synthetic",
    "client_name": "Ada Lovelace",
    "email": "ada@example.invalid",
    "project_type": "automation",
    "summary": "Synthetic intake for durable workflow tests.",
    "operation_ref": "op_synth_001"
  }
}
```

`event_id` must match Cloudflare Workflow instance ID rules: `^[a-zA-Z0-9_][a-zA-Z0-9-_]*$`, max 100 characters.

## HMAC signing example (tests / relay)

```ts
import { signWebhookBody } from "./src/core/signature.js";

const rawBody = JSON.stringify(event);
const signed = await signWebhookBody(process.env.WEBHOOK_HMAC_SECRET!, rawBody, Math.floor(Date.now() / 1000));
// headers: x-ldw-timestamp, x-ldw-signature
```

Approval URLs are `POST /approvals/<token>`. Tokens expire (default 30 days, matching `waitForEvent`) and are single-use in D1.

## Workflow wait-event contract

Canonical approval wait-event name: **`eddie-approval`**.

| Item | Value |
| --- | --- |
| Constant | `APPROVAL_EVENT_TYPE` in `src/core/workflowContract.ts` |
| Cloudflare | `step.waitForEvent('eddie-approval', { type: 'eddie-approval', timeout: '30 days' })` |
| Local runner | `LocalWorkflowEngine.sendEvent({ type: 'eddie-approval', ... })` |
| DBOS exit path | `DBOS.recv('eddie-approval', ...)` |
| Timeout | `30 days` (`APPROVAL_WAIT_TIMEOUT`) |

`business-operations#798` drafted this wait as `qualification-decision`. That name is **not** accepted at runtime. Sync `#798` to `eddie-approval` so the registry and this package stay unambiguous.

## Milestone 3 workflows

These stay offline in this draft: no customer email, no portal invite, no live Formaloo/Cloudflare mutation.

| Workflow | Idempotency key | Gate |
| --- | --- | --- |
| 3 Proposal & scope approval | `proposal:{engagement_ref}:{source_revision}` | `eddie-approval` before pricing commit; never auto-sends customer email |
| 4 Client onboarding kickoff | `onboard:{account_ref}:{service_ref}` | `eddie-approval` before any customer-facing communication |
| 5 Recurring website care check-in | `report:{client_ref}:{period_id}` | `eddie-approval` before client delivery; records `next_cycle_cursor` |

Local operator CLI (`npm run cli -- ...`): `status`, `inspect <runId>`, `dead-letters`, `replay-dlq <id> --dry-run|--apply`, `export-audit <path>`, `approve-local <runId>` (local/offline only), `generate-onboarding`, `generate-pov-report`, `generate-proposal`. Client-ops and proposal-ops generators pause on `eddie-approval` and never send email. See [docs/CLIENT_OPS_GENERATORS.md](docs/CLIENT_OPS_GENERATORS.md) and [docs/PROPOSAL_OPS_GENERATOR.md](docs/PROPOSAL_OPS_GENERATOR.md).
Local operator CLI (`npm run cli -- ...`): `status`, `inspect <runId>`, `dead-letters`, `replay-dlq <id> --dry-run|--apply`, `export-audit <path>`, `approve-local <runId>` (local/offline only), `generate-onboarding`, `generate-pov-report`, `collect-health`, `build-pov-from-telemetry`. Client-ops generators and health telemetry handoffs pause on `eddie-approval` and never send email. See [docs/CLIENT_OPS_GENERATORS.md](docs/CLIENT_OPS_GENERATORS.md) and [docs/HEALTH_TELEMETRY_PIPELINE.md](docs/HEALTH_TELEMETRY_PIPELINE.md).

## Formaloo write gatekeeper

Formaloo creates can half-succeed and updates can bypass validation. `formalooGatekeeper` therefore:

1. Performs exactly one write.
2. Immediately reads the record back.
3. Compares expected fields to the live record.
4. On timeout, 5xx, missing read-back, or field mismatch, records `HELD` and stops. It does not retry the write.

Create uses `POST /v3.0/forms/{formSlug}/rows/` with answers keyed by bare field slug. Read-back uses `GET /v3.0/rows/{rowSlug}/` (`data.row.data` / `item.data`). Updates use `PATCH /v3.0/rows/{rowSlug}/` and skip the patch when the live row already matches.

Canonical operation key: `LDW-OP-V1-` + 64 uppercase hex chars (SHA-256 over `LDW-FORMALOO-CREATE-V1` + NUL + u32-BE length-prefixed `workspace`, `form`, `operationKind`, `logicalIdentity`). The gatekeeper writes that key into admin-only unique field `Shq0yQ48` (`operation_ref`) and enforces identity itself because Formaloo disallows admin-only + required.

Lifecycle: `LEAD -> QUALIFIED -> PROPOSED -> WON -> ACTIVE -> RENEWAL_DUE -> ENDED`, plus `LOST`. Replay is a no-op; stale or cross-scope transitions are `HOLD`.

## DBOS (MIT) exit path

`src/core/` has no Cloudflare imports. To leave Workers:

1. Implement `WorkflowStore` against Postgres or SQLite (same methods as `D1WorkflowStore`).
2. Keep `FormalooClient` (HTTP or a DBOS-side mock).
3. Replace `IntakeWorkflow` / `waitForEvent` with a DBOS workflow that calls `runIntakeWorkflow()` and waits on a DBOS notification or human signal instead of Cloudflare `waitForEvent`.
4. Keep receipt, approval, gatekeeper, and reconciliation functions unchanged.

Illustrative DBOS adapter (not installed here; `@dbos-inc/dbos-sdk` is MIT and currently Postgres-backed in TypeScript):

```ts
import { DBOS } from "@dbos-inc/dbos-sdk";
import { runIntakeWorkflow } from "./src/core/intakeWorkflow.js";

async function intakeWorkflow(params: IntakeWorkflowParams) {
  return runIntakeWorkflow(deps, {
    doStep: (name, fn) => DBOS.runStep(fn, { name }),
    waitForApproval: async () => {
      // Wait for Eddie's decision via DBOS notification / recv, 30 days.
      return DBOS.recv("eddie-approval", 30 * 24 * 3600);
    },
  }, params);
}

DBOS.registerWorkflow(intakeWorkflow);
```

SQLite support in DBOS TypeScript is still landing; until then use Postgres for a DBOS production exit, or keep the in-memory / D1 stores for tests and Cloudflare.

## Free-tier budget notes

- Workers Free: 100,000 requests/day shared with Workflows.
- Workflows Free: 1,024 steps per instance; this intake uses a handful of steps.
- Waiting instances (`waitForEvent`) do not count toward running concurrency.
- D1 Free: 500 MB per database, 5 million rows read/day, 100,000 rows written/day.
- Finished Workflow instance state expires after 3 days on Free; D1 remains the source of truth.
