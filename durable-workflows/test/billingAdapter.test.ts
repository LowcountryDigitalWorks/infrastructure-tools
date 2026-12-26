import { describe, expect, it } from "vitest";
import { InMemoryWorkflowStore } from "../src/adapters/inMemoryStore.js";
import {
  applyBillingEvent,
  waitingBillingRuntime,
} from "../src/billing/billingWorkflowBridge.js";
import {
  billingDedupeKey,
  catalogFromEnv,
  FOUNDING_CUSTOMER_50_AMOUNT_CENTS,
  stripeIdempotencyKey,
} from "../src/billing/billingProvider.js";
import { loadBillingAccountState } from "../src/billing/billingState.js";
import {
  buildBillingPortalConfigurationRequest,
  buildBillingPortalSessionRequest,
} from "../src/billing/stripePortal.js";
import { reconcileMercuryDeposits } from "../src/billing/mercuryReconciler.js";
import {
  buildStripeCheckoutIntent,
  buildStripeCheckoutWriteRequest,
  buildStripePaymentLinkWriteRequest,
  normalizeStripeEvent,
  signStripeWebhookBody,
  StripeBillingProvider,
  verifyStripeWebhookSignature,
} from "../src/billing/stripeAdapter.js";
import { handleStripeWebhook } from "../src/billing/stripeWebhookHandler.js";
import {
  applyCommercialTransition,
  commercialScopeKey,
  ensureCommercialLead,
} from "../src/core/commercialWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "../src/core/workflowContract.js";
import type { Env, WorkflowBindingLike } from "../src/handlers.js";
import {
  MERCURY_TXN_AMOUNT_DATE,
  MERCURY_TXN_FOUNDING_ACH,
  MERCURY_TXN_INVOICE_ONLY,
  MERCURY_TXN_UNMATCHED,
} from "./fixtures/mercuryBilling.js";
import {
  STRIPE_CREDIT_REVIEW,
  STRIPE_CUSTOM_QUOTE,
  STRIPE_FRIENDS_AND_FAMILY_PAID,
  STRIPE_INVOICE_PAID_FOUNDING,
  STRIPE_INVOICE_PAYMENT_FAILED,
  STRIPE_PAYMENT_METHOD_ATTACHED,
  STRIPE_PAYMENT_METHOD_DETACHED,
  STRIPE_SUBSCRIPTION_CANCELED,
  STRIPE_SUBSCRIPTION_CANCELED_NEWER,
  STRIPE_SUBSCRIPTION_CREATED_FOUNDING,
  STRIPE_SUBSCRIPTION_UPDATED,
  STRIPE_SUBSCRIPTION_UPDATED_NEWER,
  STRIPE_SUBSCRIPTION_UPDATED_OLDER_ACTIVE,
  TEST_BILLING_CATALOG,
  TEST_STRIPE_NOW,
  TEST_STRIPE_WEBHOOK_SECRET,
} from "./fixtures/stripeBilling.js";
import { TEST_APPROVAL_SECRET } from "./helpers.js";

async function seedWon(store: InMemoryWorkflowStore): Promise<void> {
  await ensureCommercialLead(store, "rznrlPYZ", "piAiLYG1");
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "QUALIFIED",
    requestedRevision: 2,
  });
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "PROPOSED",
    requestedRevision: 3,
    draftRef: "draft_001",
    sourceRevision: "src_9",
  });
  await applyCommercialTransition(store, {
    workspaceId: "rznrlPYZ",
    formId: "piAiLYG1",
    requestedStage: "WON",
    requestedRevision: 4,
    eddieApproved: true,
    contractRef: "contract_1",
    serviceRef: "svc_founding_001",
  });
}

function unusedWorkflow(): WorkflowBindingLike {
  return {
    async create(options) {
      return { id: options.id };
    },
    async get() {
      throw new Error("unused");
    },
  };
}

function billingEnv(): Env {
  return {
    DB: {
      prepare() {
        throw new Error("D1 should not be used when a store is injected");
      },
    },
    INTAKE_WORKFLOW: unusedWorkflow(),
    WEBHOOK_HMAC_SECRET: "unused",
    FORMALOO_WEBHOOK_SECRET: "unused",
    APPROVAL_HMAC_SECRET: TEST_APPROVAL_SECRET,
    FORMALOO_API_KEY: "test-key",
    FORMALOO_API_TOKEN: "test-token",
    FORMALOO_WORKSPACE_ID: "rznrlPYZ",
    FORMALOO_FORM_ID: "piAiLYG1",
    STRIPE_WEBHOOK_SECRET: TEST_STRIPE_WEBHOOK_SECRET,
  };
}

describe("stripe billing adapter", () => {
  it("accepts a valid Stripe-Signature HMAC inside the tolerance window", async () => {
    const rawBody = JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING);
    const header = await signStripeWebhookBody(
      TEST_STRIPE_WEBHOOK_SECRET,
      rawBody,
      TEST_STRIPE_NOW,
    );
    const result = await verifyStripeWebhookSignature({
      rawBody,
      signatureHeader: header,
      secret: TEST_STRIPE_WEBHOOK_SECRET,
      nowSeconds: TEST_STRIPE_NOW,
    });
    expect(result).toEqual({ ok: true, timestamp: TEST_STRIPE_NOW });
  });

  it("fails closed on an invalid HMAC signature", async () => {
    const rawBody = JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING);
    const result = await verifyStripeWebhookSignature({
      rawBody,
      signatureHeader: `t=${TEST_STRIPE_NOW},v1=${"ab".repeat(32)}`,
      secret: TEST_STRIPE_WEBHOOK_SECRET,
      nowSeconds: TEST_STRIPE_NOW,
    });
    expect(result).toEqual({ ok: false, reason: "invalid_signature" });
  });

  it("rejects stale Stripe timestamps outside the tolerance window", async () => {
    const rawBody = JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING);
    const header = await signStripeWebhookBody(
      TEST_STRIPE_WEBHOOK_SECRET,
      rawBody,
      TEST_STRIPE_NOW - 301,
    );
    const result = await verifyStripeWebhookSignature({
      rawBody,
      signatureHeader: header,
      secret: TEST_STRIPE_WEBHOOK_SECRET,
      nowSeconds: TEST_STRIPE_NOW,
      toleranceSeconds: 300,
    });
    expect(result).toEqual({ ok: false, reason: "stale_timestamp" });
  });

  it("normalizes invoice and subscription events onto the billing contract", () => {
    expect(normalizeStripeEvent(JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING))?.event_type).toBe(
      "invoice.paid",
    );
    expect(
      normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_CREATED_FOUNDING))?.event_type,
    ).toBe("subscription.created");
    expect(normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_UPDATED))?.event_type).toBe(
      "subscription.updated",
    );
    expect(normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_CANCELED))?.event_type).toBe(
      "subscription.canceled",
    );
    expect(
      normalizeStripeEvent(JSON.stringify(STRIPE_INVOICE_PAYMENT_FAILED))?.event_type,
    ).toBe("invoice.payment_failed");
  });

  it("builds founding-customer-50 and friends-and-family checkout intents from runtime catalog IDs", () => {
    const founding = buildStripeCheckoutIntent(
      {
        package_id: "founding-customer-50",
        operation_ref: "op_founding_001",
        customer_email: "founding@example.invalid",
        success_url: "https://example.invalid/success",
        cancel_url: "https://example.invalid/cancel",
      },
      TEST_BILLING_CATALOG,
    );
    expect(founding.amount_cents).toBe(FOUNDING_CUSTOMER_50_AMOUNT_CENTS);
    expect(founding.price_id).toBe("price_test_founding_customer_50");
    expect(founding.metadata.package_id).toBe("founding-customer-50");
    expect(founding.mode).toBe("subscription");

    const friends = buildStripeCheckoutIntent(
      {
        package_id: "friends-and-family",
        operation_ref: "op_friends_001",
        success_url: "https://example.invalid/success",
        cancel_url: "https://example.invalid/cancel",
      },
      TEST_BILLING_CATALOG,
    );
    expect(friends.amount_cents).toBeNull();
    expect(friends.coupon_id).toBe("coupon_test_friends_and_family");
    expect(friends.price_id).toBe("price_test_friends_and_family");
    expect(friends.payment_link_payload.discounts).toEqual([
      { coupon: "coupon_test_friends_and_family" },
    ]);
  });

  it("resolves standard retainer price IDs from env without hardcoded amounts", () => {
    const catalog = catalogFromEnv({
      STRIPE_PRICE_WEBSITE_CARE: "price_env_website_care",
      STRIPE_PRICE_REPUTATION_ESSENTIALS: "price_env_reputation",
      STRIPE_PRICE_AI_WORKFLOW_READINESS: "price_env_ai",
    });
    const care = buildStripeCheckoutIntent(
      {
        package_id: "website-care",
        operation_ref: "op_care_001",
        success_url: "https://example.invalid/success",
        cancel_url: "https://example.invalid/cancel",
      },
      catalog,
    );
    expect(care.price_id).toBe("price_env_website_care");
    expect(care.amount_cents).toBeNull();
  });

  it("builds stable Stripe idempotency keys from operation_ref and action", () => {
    const first = stripeIdempotencyKey("op_founding_001", "checkout_session.create");
    const second = stripeIdempotencyKey("op_founding_001", "checkout_session.create");
    expect(first).toBe("ldw:op_founding_001:checkout_session.create");
    expect(second).toBe(first);
    expect(stripeIdempotencyKey("op_founding_001", "payment_link.create")).not.toBe(
      first,
    );

    const checkout = buildStripeCheckoutWriteRequest(
      {
        package_id: "founding-customer-50",
        operation_ref: "op_founding_001",
        success_url: "https://example.invalid/success",
        cancel_url: "https://example.invalid/cancel",
      },
      TEST_BILLING_CATALOG,
    );
    const paymentLink = buildStripePaymentLinkWriteRequest(
      {
        package_id: "founding-customer-50",
        operation_ref: "op_founding_001",
        success_url: "https://example.invalid/success",
        cancel_url: "https://example.invalid/cancel",
      },
      TEST_BILLING_CATALOG,
    );
    expect(checkout.idempotency_key).toBe(first);
    expect(paymentLink.idempotency_key).toBe(
      "ldw:op_founding_001:payment_link.create",
    );
    expect(checkout.method).toBe("POST");
    expect(paymentLink.path).toBe("/v1/payment_links");
  });
});

describe("stripe customer portal adapter", () => {
  it("builds portal configuration and session write requests with invoice history, payment method update, and cancel", () => {
    const configuration = buildBillingPortalConfigurationRequest({
      operation_ref: "op_founding_001",
    });
    expect(configuration.path).toBe("/v1/billing_portal/configurations");
    expect(configuration.idempotency_key).toBe(
      "ldw:op_founding_001:billing_portal.configuration.create",
    );
    expect(configuration.body.features).toEqual({
      invoice_history: { enabled: true },
      payment_method_update: { enabled: true },
      subscription_cancel: { enabled: true, mode: "at_period_end" },
    });

    const session = buildBillingPortalSessionRequest({
      operation_ref: "op_founding_001",
      customer_id: "cus_test_founding",
      return_url: "https://example.invalid/account",
      configuration_id: "bpc_test_default",
    });
    expect(session.path).toBe("/v1/billing_portal/sessions");
    expect(session.idempotency_key).toBe(
      "ldw:op_founding_001:billing_portal.session.create",
    );
    expect(session.body).toEqual({
      customer: "cus_test_founding",
      return_url: "https://example.invalid/account",
      configuration: "bpc_test_default",
    });
  });

  it("normalizes Customer Portal subscription and payment method webhooks", () => {
    expect(
      normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_UPDATED))?.event_type,
    ).toBe("subscription.updated");
    expect(
      normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_CANCELED))?.event_type,
    ).toBe("subscription.canceled");
    const attached = normalizeStripeEvent(
      JSON.stringify(STRIPE_PAYMENT_METHOD_ATTACHED),
    );
    const detached = normalizeStripeEvent(
      JSON.stringify(STRIPE_PAYMENT_METHOD_DETACHED),
    );
    expect(attached?.event_type).toBe("payment_method.attached");
    expect(attached?.payment_method_id).toBe("pm_test_founding_card");
    expect(detached?.event_type).toBe("payment_method.detached");
    expect(detached?.operation_ref).toBe("op_founding_001");
  });
});

describe("billing workflow bridge", () => {
  it("starts onboarding from invoice.paid and ignores replayed Stripe events", async () => {
    const store = new InMemoryWorkflowStore();
    await seedWon(store);
    const event = normalizeStripeEvent(JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING));
    expect(event).not.toBeNull();
    if (!event) {
      return;
    }
    const deps = { store, approvalSecret: TEST_APPROVAL_SECRET };
    const first = await applyBillingEvent(deps, waitingBillingRuntime(), event);
    expect(first.action).toBe("onboarding");
    if (first.action !== "onboarding") {
      return;
    }
    expect(first.run.status).toBe("waiting");
    expect(first.dedupe_key).toBe(
      billingDedupeKey("stripe", event.event_id, event.operation_ref),
    );
    const steps = await store.listWorkflowSteps(first.run.run_id);
    expect(steps.map((step) => step.step_name)).toContain("wait-eddie-approval");
    expect(APPROVAL_EVENT_TYPE).toBe("eddie-approval");

    const replay = await applyBillingEvent(deps, waitingBillingRuntime(), event);
    expect(replay.action).toBe("duplicate");
  });

  it("treats duplicate Stripe webhooks as no-ops after the first apply", async () => {
    const store = new InMemoryWorkflowStore();
    const event = normalizeStripeEvent(JSON.stringify(STRIPE_SUBSCRIPTION_UPDATED));
    expect(event).not.toBeNull();
    if (!event) {
      return;
    }
    const deps = { store, approvalSecret: TEST_APPROVAL_SECRET };
    const first = await applyBillingEvent(deps, waitingBillingRuntime(), event);
    expect(first.action).toBe("recorded");
    const second = await applyBillingEvent(deps, waitingBillingRuntime(), event);
    expect(second.action).toBe("duplicate");
    const state = await loadBillingAccountState(store, event.operation_ref);
    expect(state?.last_event_id).toBe(event.event_id);
    expect(state?.subscription_status).toBe("active");
  });

  it("ignores out-of-order and terminal-downgrade subscription webhooks", async () => {
    const store = new InMemoryWorkflowStore();
    const deps = { store, approvalSecret: TEST_APPROVAL_SECRET };
    const newer = normalizeStripeEvent(
      JSON.stringify(STRIPE_SUBSCRIPTION_UPDATED_NEWER),
    );
    const canceled = normalizeStripeEvent(
      JSON.stringify(STRIPE_SUBSCRIPTION_CANCELED_NEWER),
    );
    const olderActive = normalizeStripeEvent(
      JSON.stringify(STRIPE_SUBSCRIPTION_UPDATED_OLDER_ACTIVE),
    );
    expect(newer && canceled && olderActive).toBeTruthy();
    if (!newer || !canceled || !olderActive) {
      return;
    }

    const updated = await applyBillingEvent(deps, waitingBillingRuntime(), newer);
    expect(updated.action).toBe("recorded");
    const stale = await applyBillingEvent(
      deps,
      waitingBillingRuntime(),
      olderActive,
    );
    expect(stale.action).toBe("ignored");
    if (stale.action === "ignored") {
      expect(stale.reason).toBe("out_of_order");
    }
    let state = await loadBillingAccountState(store, newer.operation_ref);
    expect(state?.subscription_status).toBe("past_due");
    expect(state?.last_event_id).toBe(newer.event_id);

    const terminal = await applyBillingEvent(
      deps,
      waitingBillingRuntime(),
      canceled,
    );
    expect(terminal.action).toBe("recorded");
    const revive = await applyBillingEvent(deps, waitingBillingRuntime(), {
      ...olderActive,
      event_id: "evt_test_subscription_revive_after_cancel",
      event_created: canceled.event_created + 5,
      occurred_at: "2026-12-25T00:01:00.000Z",
    });
    expect(revive.action).toBe("ignored");
    if (revive.action === "ignored") {
      expect(revive.reason).toBe("terminal_locked");
    }
    state = await loadBillingAccountState(store, newer.operation_ref);
    expect(state?.subscription_status).toBe("canceled");
    expect(state?.terminal).toBe(true);
  });

  it("records payment method attach and detach without downgrading a later detach", async () => {
    const store = new InMemoryWorkflowStore();
    const deps = { store, approvalSecret: TEST_APPROVAL_SECRET };
    const attached = normalizeStripeEvent(
      JSON.stringify(STRIPE_PAYMENT_METHOD_ATTACHED),
    );
    const detached = normalizeStripeEvent(
      JSON.stringify(STRIPE_PAYMENT_METHOD_DETACHED),
    );
    expect(attached && detached).toBeTruthy();
    if (!attached || !detached) {
      return;
    }
    await applyBillingEvent(deps, waitingBillingRuntime(), attached);
    await applyBillingEvent(deps, waitingBillingRuntime(), detached);
    const replayAttach = await applyBillingEvent(deps, waitingBillingRuntime(), {
      ...attached,
      event_id: "evt_test_payment_method_attached_late",
    });
    expect(replayAttach.action).toBe("ignored");
    const state = await loadBillingAccountState(store, attached.operation_ref);
    expect(state?.payment_method_id).toBeNull();
  });

  it("starts onboarding from subscription.created", async () => {
    const store = new InMemoryWorkflowStore();
    await seedWon(store);
    const event = normalizeStripeEvent(
      JSON.stringify(STRIPE_SUBSCRIPTION_CREATED_FOUNDING),
    );
    expect(event).not.toBeNull();
    if (!event) {
      return;
    }
    const result = await applyBillingEvent(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      waitingBillingRuntime(),
      event,
    );
    expect(result.action).toBe("onboarding");
    if (result.action === "onboarding") {
      expect(result.run.workflow_kind).toBe("onboarding");
      expect(result.run.status).toBe("waiting");
    }
  });

  it("creates a dunning draft paused on eddie-approval and never auto-sends", async () => {
    const store = new InMemoryWorkflowStore();
    const event = normalizeStripeEvent(JSON.stringify(STRIPE_INVOICE_PAYMENT_FAILED));
    expect(event).not.toBeNull();
    if (!event) {
      return;
    }
    const result = await applyBillingEvent(
      { store, approvalSecret: TEST_APPROVAL_SECRET },
      waitingBillingRuntime(),
      event,
    );
    expect(result.action).toBe("review");
    if (result.action !== "review") {
      return;
    }
    expect(result.run.workflow_kind).toBe("billing");
    expect(result.run.status).toBe("waiting");
    expect(result.customer_communication_sent).toBe(false);
    const payload = JSON.parse(result.run.result_json ?? "{}") as {
      customer_communication_sent: boolean;
      auto_send: boolean;
      review_kind: string;
    };
    expect(payload.customer_communication_sent).toBe(false);
    expect(payload.auto_send).toBe(false);
    expect(payload.review_kind).toBe("dunning");
    const steps = await store.listWorkflowSteps(result.run.run_id);
    expect(steps.map((step) => step.step_name)).toContain("wait-eddie-approval");
  });

  it("pauses custom quotes and credits on eddie-approval", async () => {
    const store = new InMemoryWorkflowStore();
    for (const fixture of [STRIPE_CUSTOM_QUOTE, STRIPE_CREDIT_REVIEW]) {
      const event = normalizeStripeEvent(JSON.stringify(fixture));
      expect(event).not.toBeNull();
      if (!event) {
        continue;
      }
      const result = await applyBillingEvent(
        { store, approvalSecret: TEST_APPROVAL_SECRET },
        waitingBillingRuntime(),
        event,
      );
      expect(result.action).toBe("review");
      if (result.action === "review") {
        expect(result.run.status).toBe("waiting");
        expect(result.customer_communication_sent).toBe(false);
      }
    }
  });

  it("accepts a signed Stripe webhook over HTTP and rejects a bad signature", async () => {
    const store = new InMemoryWorkflowStore();
    await seedWon(store);
    const rawBody = JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING);
    const header = await signStripeWebhookBody(
      TEST_STRIPE_WEBHOOK_SECRET,
      rawBody,
      Math.floor(Date.now() / 1000),
    );
    const ok = await handleStripeWebhook(
      new Request("https://example.invalid/webhooks/stripe", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "stripe-signature": header,
        },
        body: rawBody,
      }),
      billingEnv(),
      store,
    );
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { action: string; status: string };
    expect(body.action).toBe("onboarding");
    expect(body.status).toBe("waiting");

    const denied = await handleStripeWebhook(
      new Request("https://example.invalid/webhooks/stripe", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "stripe-signature": `t=${Math.floor(Date.now() / 1000)},v1=${"cd".repeat(32)}`,
        },
        body: rawBody,
      }),
      billingEnv(),
      store,
    );
    expect(denied.status).toBe(401);
  });
});

describe("mercury reconciliation", () => {
  it("matches paid invoices by operation_ref, invoice number, or amount+date and flags unmatched deposits", () => {
    const founding = normalizeStripeEvent(JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING));
    const friends = normalizeStripeEvent(JSON.stringify(STRIPE_FRIENDS_AND_FAMILY_PAID));
    expect(founding).not.toBeNull();
    expect(friends).not.toBeNull();
    if (!founding || !friends) {
      return;
    }
    const amountDateInvoice = {
      ...founding,
      event_id: "evt_test_amount_date_invoice",
      operation_ref: "op_amount_date",
      invoice_number: "LDW-AMT-1",
      amount_cents: 9900,
      occurred_at: "2026-12-25T00:00:00.000Z",
    };

    const report = reconcileMercuryDeposits({
      paidInvoices: [founding, friends, amountDateInvoice],
      transactions: [
        MERCURY_TXN_FOUNDING_ACH,
        MERCURY_TXN_INVOICE_ONLY,
        MERCURY_TXN_AMOUNT_DATE,
        MERCURY_TXN_UNMATCHED,
      ],
    });

    expect(report.matches).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          mercury_transaction_id: "txn_test_founding_ach",
          match_basis: "operation_ref",
        }),
        expect.objectContaining({
          mercury_transaction_id: "txn_test_invoice_only",
          match_basis: "invoice_number",
        }),
        expect.objectContaining({
          mercury_transaction_id: "txn_test_amount_date",
          match_basis: "amount_and_date",
        }),
      ]),
    );
    expect(report.unmatched_deposits).toEqual([
      expect.objectContaining({
        mercury_transaction_id: "txn_test_unmatched",
        reason: "unmatched_deposit",
      }),
    ]);
    expect(report.unmatched_invoices).toEqual([]);
  });
});

describe("stripe provider class", () => {
  it("exposes the provider-agnostic BillingProvider surface", async () => {
    const provider = new StripeBillingProvider();
    expect(provider.id).toBe("stripe");
    const rawBody = JSON.stringify(STRIPE_INVOICE_PAID_FOUNDING);
    const header = await signStripeWebhookBody(
      TEST_STRIPE_WEBHOOK_SECRET,
      rawBody,
      TEST_STRIPE_NOW,
    );
    await expect(
      provider.verifyWebhook({
        rawBody,
        signatureHeader: header,
        secret: TEST_STRIPE_WEBHOOK_SECRET,
        nowSeconds: TEST_STRIPE_NOW,
      }),
    ).resolves.toEqual({ ok: true, timestamp: TEST_STRIPE_NOW });
    expect(provider.normalizeEvent(rawBody)?.operation_ref).toBe("op_founding_001");
  });
});
