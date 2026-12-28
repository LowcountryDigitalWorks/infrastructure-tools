# Local Node + SQLite runner and DBOS exit path

The portable core (`intake`, `formalooGatekeeper`, `approvals`, `reconcile`, `lifecycle`, `commercialWorkflow`) runs unchanged behind `src/localServer.ts`. Persistence is a local SQLite file using the same migrations as D1.

## Local server

```bash
cd durable-workflows
npm ci
export WEBHOOK_HMAC_SECRET=...
export FORMALOO_WEBHOOK_SECRET=...
export APPROVAL_HMAC_SECRET=...
export ADMIN_BEARER_TOKEN=...
export SQLITE_PATH=data/durable-workflows.sqlite
npm run start:local
```

Defaults: `127.0.0.1:8790`. Override with `LOCAL_HOST` and `LOCAL_PORT`.

Reconciliation:

```bash
npm run reconcile:local
npm run cli -- status
npm run cli -- inspect <runId>
```

If Formaloo API secrets are unset, the local runner uses an in-memory Formaloo client so a host can boot without live credentials. Production-like local runs should set `FORMALOO_API_KEY` and `FORMALOO_API_TOKEN`.

## ldw-beats-01 systemd unit template

```ini
[Unit]
Description=LDW durable workflows local runner
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/ldw/durable-workflows
Environment=LOCAL_HOST=127.0.0.1
Environment=LOCAL_PORT=8790
Environment=SQLITE_PATH=/var/lib/ldw/durable-workflows.sqlite
EnvironmentFile=/etc/ldw/durable-workflows.env
ExecStart=/usr/bin/npm run start:local
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Keep `/etc/ldw/durable-workflows.env` mode `0600`. Do not put secret values in the unit file.

## DBOS (MIT) + Postgres exit path

`src/core/` has no Cloudflare or SQLite imports. To leave Workers or the local runner:

1. Implement `WorkflowStore` against Postgres.
2. Keep `FormalooClient`.
3. Replace Cloudflare `waitForEvent` / local `LocalWorkflowEngine` with a DBOS workflow that calls `runIntakeWorkflow()` and waits on `DBOS.recv('eddie-approval')`. The canonical event name is `eddie-approval`, not the `#798` draft alias `qualification-decision`.
4. Keep gatekeeper reservation (`DISPATCHING` before create), `HELD` on ambiguous writes, and commercial transitions unchanged.

`@dbos-inc/dbos-sdk` is MIT and Postgres-backed in TypeScript. Do not add it to this `$0` Cloudflare/local package until an explicit exit is approved.
