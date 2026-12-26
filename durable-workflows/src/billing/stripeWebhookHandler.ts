import type { Env } from "../handlers.js";
import type { WorkflowStore } from "../core/types.js";
import { applyBillingEvent, waitingBillingRuntime } from "./billingWorkflowBridge.js";
import { StripeBillingProvider } from "./stripeAdapter.js";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export async function handleStripeWebhook(
  request: Request,
  env: Env,
  store: WorkflowStore,
): Promise<Response> {
  const rawBody = await request.text();
  const provider = new StripeBillingProvider();
  const verified = await provider.verifyWebhook({
    rawBody,
    signatureHeader: request.headers.get("stripe-signature"),
    secret: env.STRIPE_WEBHOOK_SECRET,
  });
  if (!verified.ok) {
    return json({ error: "unauthorized", reason: verified.reason }, 401);
  }

  const event = provider.normalizeEvent(rawBody);
  if (!event) {
    return json({ error: "invalid_or_unsupported_event" }, 400);
  }

  const result = await applyBillingEvent(
    {
      store,
      approvalSecret: env.APPROVAL_HMAC_SECRET,
      actor: "stripe-webhook",
    },
    waitingBillingRuntime(),
    event,
  );

  if (result.action === "rejected") {
    return json({ error: result.reason }, 400);
  }

  return json({
    ok: true,
    action: result.action,
    reason: result.action === "ignored" ? result.reason : null,
    dedupe_key: result.dedupe_key,
    run_id: result.run?.run_id ?? null,
    status: result.run?.status ?? null,
    customer_communication_sent: false,
  });
}
