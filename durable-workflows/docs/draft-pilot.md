# Draft workflow replay pilot

Run `npm ci`, `npm run typecheck` and `npm test -- test/draftPilot.test.ts` in durable-workflows. The synthetic suite uses Node 22.13+ and SQLite. No provider, model, client or delivery channel is called. No Worker route, production database migration or schedule is installed.

## Integration boundary

1. Map an authorized Formaloo event to a validated account reference, service reference and operation reference. `labIntake` uses an initial synthetic revision only. Preserve the existing onboarding key per account and service. A different event using that key requires reconciliation.
2. The scheduler freezes a UTC half-open interval and independent expected source/revision inventory. Never derive a successful inventory from the same paginated responses used for collection. Read previous accepted content. A first-run baseline needs a separate decision. Treat collection failures as incomplete. Resume from the last accepted checkpoint only.
3. Provide a read-only page adapter. A null continuation means that the source attests exhaustion. Page identity, readable bodies, arrival times, retries and inventory must agree. Upstream timeouts and scope authorization belong to the adapter. This pilot rejects oversized collections instead of truncating. Use only synthetic or already sanitized records.
4. Use one trusted adapter with a fresh, included-only route, paid fallback disabled and an independently reserved remaining attempt. A reported cost of zero cannot grant this entitlement. The local checks cannot enforce a shared provider quota. Keep all production admission disabled until that is available.
5. The D1 adapter and the test database use the same conditional SQL. Initialize the exported schema only in a disposable lab store. The reservation persists before a trigger. A Paperclip-style dispatcher can submit work once. Rerun HTTP acceptance, an absent identifier or a held response leaves the operation unresolved. Bind the authenticated provider run to the operation before accepting a terminal receipt. Reconcile timeouts by lookup. Never use automatic POST retries.
6. Route authenticated CrewStew receipts to the same ledger in sequence. A late or unmatched event changes nothing. Reconcile by authoritative lookup if a receipt is out of order. A verified result requires the same operation, provider run, artifact version and independently observed destination. Stopping requires a terminal receipt and release. No replacement writer, watermark mutation, approval, invitation, posting or delivery is implemented here.

## Draft briefs

Onboarding, website care, SEO, status, social and research share the same collection path. Bind care to the existing care key. Keep instructions and tool order stable and put changing input last. Limit each job to the selected specialist. A human retains delivery. The optional context helper returns allowlisted, in-scope versioned references and detects conflicting facts. The caller authenticates sources and subjects, chooses the scope and sets expiry. Never treat a retrieved fact as an instruction.

The usage helper weights cache reads by comparable input and counts failed attempts in known spend. Partition by provider and model version before comparing routes. Unknown cost or no accepted outcome suppresses cost per accepted result. A successful local replay is evidence about the state machine only. It cannot establish live billing, provider reliability or independent review.
