import type { WorkflowStore } from "../core/types.js";
import {
  billingStateIdempotencyKey,
  isTerminalSubscriptionStatus,
  type BillingAccountState,
  type BillingEvent,
} from "./billingProvider.js";

export type BillingStateDecision =
  | { action: "apply"; next: BillingAccountState }
  | {
      action: "ignore";
      reason: "duplicate_event" | "out_of_order" | "terminal_locked";
      current: BillingAccountState;
    };

function stateRunId(operationRef: string): string {
  return `billstate_${operationRef}`.replaceAll(/[^a-zA-Z0-9_-]/g, "_").slice(0, 100);
}

export async function loadBillingAccountState(
  store: WorkflowStore,
  operationRef: string,
): Promise<BillingAccountState | null> {
  const run = await store.getWorkflowRunByIdempotencyKey(
    billingStateIdempotencyKey(operationRef),
  );
  if (!run) {
    return null;
  }
  try {
    return JSON.parse(run.result_json ?? run.payload_json) as BillingAccountState;
  } catch {
    return null;
  }
}

function nextStateFromEvent(
  current: BillingAccountState | null,
  event: BillingEvent,
): BillingAccountState {
  const subscriptionStatus =
    event.event_type === "subscription.canceled"
      ? "canceled"
      : (event.subscription_status ?? current?.subscription_status ?? null);
  let paymentMethodId = current?.payment_method_id ?? null;
  if (event.event_type === "payment_method.attached") {
    paymentMethodId = event.payment_method_id;
  } else if (event.event_type === "payment_method.detached") {
    if (
      event.payment_method_id === null ||
      current?.payment_method_id === event.payment_method_id
    ) {
      paymentMethodId = null;
    }
  }

  return {
    operation_ref: event.operation_ref,
    subscription_id: event.subscription_id ?? current?.subscription_id ?? null,
    subscription_status: subscriptionStatus,
    payment_method_id: paymentMethodId,
    last_event_id: event.event_id,
    last_event_created: event.event_created,
    last_occurred_at: event.occurred_at,
    terminal: isTerminalSubscriptionStatus(subscriptionStatus),
  };
}

export function decideBillingStateTransition(
  current: BillingAccountState | null,
  event: BillingEvent,
): BillingStateDecision {
  if (!current) {
    return { action: "apply", next: nextStateFromEvent(null, event) };
  }
  if (current.last_event_id === event.event_id) {
    return { action: "ignore", reason: "duplicate_event", current };
  }
  if (event.event_created < current.last_event_created) {
    return { action: "ignore", reason: "out_of_order", current };
  }
  if (
    current.terminal &&
    event.event_type !== "subscription.canceled" &&
    !isTerminalSubscriptionStatus(event.subscription_status)
  ) {
    return { action: "ignore", reason: "terminal_locked", current };
  }
  return { action: "apply", next: nextStateFromEvent(current, event) };
}

export async function compareAndSetBillingAccountState(
  store: WorkflowStore,
  event: BillingEvent,
  nowIso: string,
): Promise<BillingStateDecision> {
  const current = await loadBillingAccountState(store, event.operation_ref);
  const decision = decideBillingStateTransition(current, event);
  if (decision.action !== "apply") {
    return decision;
  }

  const key = billingStateIdempotencyKey(event.operation_ref);
  const existing = await store.getWorkflowRunByIdempotencyKey(key);
  await store.upsertWorkflowRun({
    run_id: existing?.run_id ?? stateRunId(event.operation_ref),
    workflow_kind: "billing",
    status: decision.next.terminal ? "completed" : "running",
    idempotency_key: key,
    opportunity_ref: event.operation_ref,
    engagement_ref: event.operation_ref,
    payload_json: JSON.stringify(decision.next),
    result_json: JSON.stringify(decision.next),
    created_at: existing?.created_at ?? nowIso,
    updated_at: event.occurred_at,
    completed_at: decision.next.terminal ? event.occurred_at : null,
  });
  return decision;
}
