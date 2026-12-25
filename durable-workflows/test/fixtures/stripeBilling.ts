export const TEST_STRIPE_WEBHOOK_SECRET = "test-stripe-webhook-hmac-secret";
export const TEST_STRIPE_NOW = 1_798_156_800; // 2026-12-25T00:00:00.000Z

export const TEST_BILLING_CATALOG = {
  foundingCustomer50PriceId: "price_test_founding_customer_50",
  friendsAndFamilyPriceId: "price_test_friends_and_family",
  friendsAndFamilyCouponId: "coupon_test_friends_and_family",
  websiteCarePriceId: "price_test_website_care",
  reputationEssentialsPriceId: "price_test_reputation_essentials",
  aiWorkflowReadinessPriceId: "price_test_ai_workflow_readiness",
  oneTimeProjectPriceId: "price_test_one_time_project",
} as const;

function stripeEvent(input: {
  id: string;
  type: string;
  object: Record<string, unknown>;
  created?: number;
}): Record<string, unknown> {
  return {
    id: input.id,
    object: "event",
    api_version: "2026-12-15",
    created: input.created ?? TEST_STRIPE_NOW,
    livemode: false,
    type: input.type,
    data: { object: input.object },
  };
}

const foundingMetadata = {
  operation_ref: "op_founding_001",
  package_id: "founding-customer-50",
  account_ref: "acct_founding_001",
  service_ref: "svc_founding_001",
  opportunity_ref: "rznrlPYZ/piAiLYG1",
  engagement_ref: "eng_founding_001",
  customer_email: "founding@example.invalid",
};

export const STRIPE_INVOICE_PAID_FOUNDING = stripeEvent({
  id: "evt_test_invoice_paid_founding",
  type: "invoice.paid",
  object: {
    id: "in_test_founding_001",
    object: "invoice",
    number: "LDW-1001",
    amount_paid: 5000,
    amount_due: 5000,
    currency: "usd",
    customer: "cus_test_founding",
    customer_email: "founding@example.invalid",
    subscription: "sub_test_founding",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_CREATED_FOUNDING = stripeEvent({
  id: "evt_test_subscription_created_founding",
  type: "customer.subscription.created",
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "active",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_UPDATED = stripeEvent({
  id: "evt_test_subscription_updated",
  type: "customer.subscription.updated",
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "active",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_CANCELED = stripeEvent({
  id: "evt_test_subscription_canceled",
  type: "customer.subscription.deleted",
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "canceled",
    metadata: foundingMetadata,
  },
});

export const STRIPE_INVOICE_PAYMENT_FAILED = stripeEvent({
  id: "evt_test_invoice_payment_failed",
  type: "invoice.payment_failed",
  object: {
    id: "in_test_founding_fail",
    object: "invoice",
    number: "LDW-1002",
    amount_due: 5000,
    amount_paid: 0,
    currency: "usd",
    customer: "cus_test_founding",
    customer_email: "founding@example.invalid",
    subscription: "sub_test_founding",
    metadata: foundingMetadata,
  },
});

export const STRIPE_CUSTOM_QUOTE = stripeEvent({
  id: "evt_test_custom_quote",
  type: "invoice.paid",
  object: {
    id: "in_test_quote_001",
    object: "invoice",
    number: "LDW-QUOTE-1",
    amount_paid: 125000,
    currency: "usd",
    customer: "cus_test_quote",
    customer_email: "quote@example.invalid",
    metadata: {
      operation_ref: "op_quote_001",
      review_kind: "custom_quote",
      customer_email: "quote@example.invalid",
    },
  },
});

export const STRIPE_CREDIT_REVIEW = stripeEvent({
  id: "evt_test_credit_review",
  type: "invoice.paid",
  object: {
    id: "in_test_credit_001",
    object: "invoice",
    number: "LDW-CREDIT-1",
    amount_paid: 2500,
    currency: "usd",
    customer: "cus_test_credit",
    metadata: {
      operation_ref: "op_credit_001",
      review_kind: "credit",
    },
  },
});

export const STRIPE_PAYMENT_METHOD_ATTACHED = stripeEvent({
  id: "evt_test_payment_method_attached",
  type: "payment_method.attached",
  object: {
    id: "pm_test_founding_card",
    object: "payment_method",
    customer: "cus_test_founding",
    type: "card",
    metadata: foundingMetadata,
  },
});

export const STRIPE_PAYMENT_METHOD_DETACHED = stripeEvent({
  id: "evt_test_payment_method_detached",
  type: "payment_method.detached",
  created: TEST_STRIPE_NOW + 30,
  object: {
    id: "pm_test_founding_card",
    object: "payment_method",
    customer: "cus_test_founding",
    type: "card",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_UPDATED_NEWER = stripeEvent({
  id: "evt_test_subscription_updated_newer",
  type: "customer.subscription.updated",
  created: TEST_STRIPE_NOW + 20,
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "past_due",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_CANCELED_NEWER = stripeEvent({
  id: "evt_test_subscription_canceled_newer",
  type: "customer.subscription.deleted",
  created: TEST_STRIPE_NOW + 40,
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "canceled",
    metadata: foundingMetadata,
  },
});

export const STRIPE_SUBSCRIPTION_UPDATED_OLDER_ACTIVE = stripeEvent({
  id: "evt_test_subscription_updated_older_active",
  type: "customer.subscription.updated",
  created: TEST_STRIPE_NOW + 10,
  object: {
    id: "sub_test_founding",
    object: "subscription",
    customer: "cus_test_founding",
    status: "active",
    metadata: foundingMetadata,
  },
});

export const STRIPE_FRIENDS_AND_FAMILY_PAID = stripeEvent({
  id: "evt_test_invoice_paid_friends",
  type: "invoice.paid",
  object: {
    id: "in_test_friends_001",
    object: "invoice",
    number: "LDW-FF-1",
    amount_paid: 3500,
    currency: "usd",
    customer: "cus_test_friends",
    metadata: {
      operation_ref: "op_friends_001",
      package_id: "friends-and-family",
      account_ref: "acct_friends_001",
      service_ref: "svc_friends_001",
      opportunity_ref: "rznrlPYZ/piAiLYG1",
    },
  },
});
