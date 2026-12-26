import { sha256Hex } from "../core/crypto.js";
import type { WorkflowRuntime } from "../core/intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
  type OnboardingProviders,
} from "../core/onboardingWorkflow.js";
import {
  ensureApprovalWait,
  loadOrCreateRun,
  persistRun,
  recordStep,
  writeAudit,
  type OperatorWorkflowDeps,
} from "../core/operatorRuntime.js";
import type { WorkflowRunRecord, WorkflowStore } from "../core/types.js";
import {
  compareAndSetBillingAccountState,
} from "./billingState.js";
import {
  billingDedupeKey,
  type BillingEvent,
  type BillingReviewKind,
} from "./billingProvider.js";

export interface BillingBridgeDeps extends OperatorWorkflowDeps {
  providers?: OnboardingProviders;
  workspaceId?: string;
  formId?: string;
}

export interface BillingReviewWorkflowInput {
  run_id: string;
  review_kind: BillingReviewKind;
  operation_ref: string;
  event_id: string;
  customer_email: string | null;
  amount_cents: number | null;
  invoice_number: string | null;
}

export type BillingBridgeResult =
  | {
      action: "duplicate";
      dedupe_key: string;
      run: WorkflowRunRecord | null;
    }
  | {
      action: "onboarding";
      dedupe_key: string;
      run: WorkflowRunRecord;
      replay: boolean;
    }
  | {
      action: "review";
      dedupe_key: string;
      run: WorkflowRunRecord;
      replay: boolean;
      customer_communication_sent: false;
    }
  | {
      action: "recorded";
      dedupe_key: string;
      run: WorkflowRunRecord | null;
    }
  | {
      action: "ignored";
      reason: "out_of_order" | "terminal_locked" | "duplicate_event";
      dedupe_key: string;
      run: WorkflowRunRecord | null;
    }
  | {
      action: "rejected";
      reason: "missing_operation_ref" | "unsupported_event";
    };

export function waitingBillingRuntime(): WorkflowRuntime {
  return {
    async doStep(_name, fn) {
      return fn();
    },
    async waitForApproval() {
      throw new Error("waiting_for_approval");
    },
  };
}

function billingRunId(prefix: string, operationRef: string, eventId: string): string {
  const compact = `${prefix}_${operationRef}_${eventId}`.replaceAll(
    /[^a-zA-Z0-9_-]/g,
    "_",
  );
  return compact.slice(0, 100);
}

async function recordProcessedBillingEvent(
  store: WorkflowStore,
  event: BillingEvent,
  workflowId: string,
  status: string,
): Promise<"inserted" | "duplicate"> {
  const payloadJson = JSON.stringify(event);
  const dedupeKey = billingDedupeKey(
    event.provider,
    event.event_id,
    event.operation_ref,
  );
  return store.insertProcessedEvent({
    dedupe_key: dedupeKey,
    event_id: event.event_id,
    idempotency_key: dedupeKey,
    payload_sha256: await sha256Hex(payloadJson),
    source: event.provider,
    workspace_id: "billing",
    form_id: event.provider,
    row_slug: event.operation_ref,
    event_type: event.event_type,
    source_updated_at: event.occurred_at,
    revision: 1,
    payload_json: payloadJson,
    received_at: event.occurred_at,
    workflow_id: workflowId,
    status,
  });
}

export async function runBillingReviewWorkflow(
  deps: BillingBridgeDeps,
  runtime: WorkflowRuntime,
  input: BillingReviewWorkflowInput,
): Promise<{ run: WorkflowRunRecord; replay: boolean }> {
  const idempotencyKey = `billing:${input.review_kind}:${input.operation_ref}:${input.event_id}`;
  const loaded = await loadOrCreateRun(deps, {
    runId: input.run_id,
    kind: "billing",
    idempotencyKey,
    opportunityRef: input.operation_ref,
    engagementRef: input.operation_ref,
    payload: input,
  });
  if (loaded.replay) {
    return { run: loaded.run, replay: true };
  }

  const run = loaded.run;
  await recordStep(deps, run.run_id, "draft-notice", "completed", {
    review_kind: input.review_kind,
    customer_communication_sent: false,
    auto_send: false,
  });

  let approval;
  try {
    approval = await ensureApprovalWait(deps, runtime, run);
  } catch (error) {
    if (error instanceof Error && error.message === "waiting_for_approval") {
      const waiting = await persistRun(
        deps,
        run,
        "waiting",
        {
          review_kind: input.review_kind,
          draft: true,
          customer_communication_sent: false,
          auto_send: false,
        },
        false,
      );
      return { run: waiting, replay: false };
    }
    const timedOut = await persistRun(
      deps,
      run,
      "held",
      {
        reason: "approval_timeout",
        customer_communication_sent: false,
        auto_send: false,
      },
      true,
    );
    return { run: timedOut, replay: false };
  }

  if (approval.decision === "rejected") {
    const rejected = await persistRun(
      deps,
      run,
      "rejected",
      {
        decision: "rejected",
        customer_communication_sent: false,
        auto_send: false,
      },
      true,
    );
    await writeAudit(deps, run.run_id, "billing_review_rejected", {
      approval_id: approval.approval_id,
      review_kind: input.review_kind,
    });
    return { run: rejected, replay: false };
  }

  const completed = await persistRun(
    deps,
    run,
    "completed",
    {
      decision: "approved",
      review_kind: input.review_kind,
      customer_communication_authorized: true,
      customer_communication_sent: false,
      auto_send: false,
    },
    true,
  );
  await writeAudit(deps, run.run_id, "billing_review_approved", {
    approval_id: approval.approval_id,
    review_kind: input.review_kind,
    customer_communication_sent: false,
  });
  return { run: completed, replay: false };
}

async function startOnboardingFromBilling(
  deps: BillingBridgeDeps,
  runtime: WorkflowRuntime,
  event: BillingEvent,
): Promise<{ run: WorkflowRunRecord; replay: boolean }> {
  const accountRef = event.account_ref ?? event.operation_ref;
  const serviceRef = event.service_ref ?? event.operation_ref;
  const opportunityRef =
    event.opportunity_ref ?? `${deps.workspaceId ?? "rznrlPYZ"}/${deps.formId ?? "piAiLYG1"}`;
  return runOnboardingWorkflow(
    {
      store: deps.store,
      approvalSecret: deps.approvalSecret,
      providers: deps.providers ?? new MemoryOnboardingProviders(),
      ...(deps.nowIso ? { nowIso: deps.nowIso } : {}),
      ...(deps.nowSeconds ? { nowSeconds: deps.nowSeconds } : {}),
      ...(deps.actor ? { actor: deps.actor } : {}),
      ...(deps.onApprovalTokens ? { onApprovalTokens: deps.onApprovalTokens } : {}),
    },
    runtime,
    {
      run_id: billingRunId("onboard", event.operation_ref, event.event_id),
      engagement_ref: event.engagement_ref ?? event.operation_ref,
      account_ref: accountRef,
      service_ref: serviceRef,
      workspace_id: deps.workspaceId ?? "rznrlPYZ",
      form_id: deps.formId ?? "piAiLYG1",
      opportunity_ref: opportunityRef,
    },
  );
}

export async function applyBillingEvent(
  deps: BillingBridgeDeps,
  runtime: WorkflowRuntime,
  event: BillingEvent,
): Promise<BillingBridgeResult> {
  if (!event.operation_ref) {
    return { action: "rejected", reason: "missing_operation_ref" };
  }

  const dedupeKey = billingDedupeKey(
    event.provider,
    event.event_id,
    event.operation_ref,
  );
  const existing = await deps.store.getProcessedEventByDedupeKey(dedupeKey);
  if (existing) {
    const run = await deps.store.getWorkflowRun(existing.workflow_id);
    return { action: "duplicate", dedupe_key: dedupeKey, run };
  }

  const stateDecision = await compareAndSetBillingAccountState(
    deps.store,
    event,
    deps.nowIso?.() ?? event.occurred_at,
  );
  if (stateDecision.action === "ignore") {
    await recordProcessedBillingEvent(
      deps.store,
      event,
      billingRunId("bill", event.operation_ref, event.event_id),
      stateDecision.reason,
    );
    await writeAudit(deps, null, "billing_event_ignored", {
      event_id: event.event_id,
      event_type: event.event_type,
      operation_ref: event.operation_ref,
      reason: stateDecision.reason,
      last_event_id: stateDecision.current.last_event_id,
      subscription_status: stateDecision.current.subscription_status,
    });
    return {
      action: "ignored",
      reason: stateDecision.reason,
      dedupe_key: dedupeKey,
      run: null,
    };
  }

  if (event.review_kind === "custom_quote" || event.review_kind === "credit") {
    const review = await runBillingReviewWorkflow(deps, runtime, {
      run_id: billingRunId("bill", event.operation_ref, event.event_id),
      review_kind: event.review_kind,
      operation_ref: event.operation_ref,
      event_id: event.event_id,
      customer_email: event.customer_email,
      amount_cents: event.amount_cents,
      invoice_number: event.invoice_number,
    });
    await recordProcessedBillingEvent(
      deps.store,
      event,
      review.run.run_id,
      review.run.status,
    );
    return {
      action: "review",
      dedupe_key: dedupeKey,
      run: review.run,
      replay: review.replay,
      customer_communication_sent: false,
    };
  }

  switch (event.event_type) {
    case "invoice.paid":
    case "subscription.created": {
      const started = await startOnboardingFromBilling(deps, runtime, event);
      await recordProcessedBillingEvent(
        deps.store,
        event,
        started.run.run_id,
        started.run.status,
      );
      await writeAudit(deps, started.run.run_id, "billing_onboarding_triggered", {
        event_id: event.event_id,
        event_type: event.event_type,
        operation_ref: event.operation_ref,
        dedupe_key: dedupeKey,
      });
      return {
        action: "onboarding",
        dedupe_key: dedupeKey,
        run: started.run,
        replay: started.replay,
      };
    }
    case "invoice.payment_failed": {
      const review = await runBillingReviewWorkflow(deps, runtime, {
        run_id: billingRunId("dun", event.operation_ref, event.event_id),
        review_kind: "dunning",
        operation_ref: event.operation_ref,
        event_id: event.event_id,
        customer_email: event.customer_email,
        amount_cents: event.amount_cents,
        invoice_number: event.invoice_number,
      });
      await recordProcessedBillingEvent(
        deps.store,
        event,
        review.run.run_id,
        review.run.status,
      );
      return {
        action: "review",
        dedupe_key: dedupeKey,
        run: review.run,
        replay: review.replay,
        customer_communication_sent: false,
      };
    }
    case "subscription.updated":
    case "subscription.canceled":
    case "payment_method.attached":
    case "payment_method.detached": {
      const workflowId = billingRunId("bill", event.operation_ref, event.event_id);
      await recordProcessedBillingEvent(deps.store, event, workflowId, "recorded");
      await writeAudit(deps, null, "billing_subscription_recorded", {
        event_id: event.event_id,
        event_type: event.event_type,
        operation_ref: event.operation_ref,
        subscription_status: event.subscription_status,
        payment_method_id: event.payment_method_id,
      });
      return { action: "recorded", dedupe_key: dedupeKey, run: null };
    }
    default: {
      const exhaustive: never = event.event_type;
      return exhaustive;
    }
  }
}
