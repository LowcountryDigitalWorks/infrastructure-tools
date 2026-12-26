/**
 * Provider-agnostic billing contracts.
 *
 * Stripe is the primary card/subscription processor. Mercury is a read-only
 * ACH/wire reconciliation source. This module never performs network I/O.
 */

export const BILLING_EVENT_TYPES = [
  "invoice.paid",
  "subscription.created",
  "subscription.updated",
  "subscription.canceled",
  "invoice.payment_failed",
  "payment_method.attached",
  "payment_method.detached",
] as const;
export type BillingEventType = (typeof BILLING_EVENT_TYPES)[number];

export const BILLING_SUBSCRIPTION_STATUSES = [
  "incomplete",
  "incomplete_expired",
  "trialing",
  "active",
  "past_due",
  "canceled",
  "unpaid",
  "paused",
] as const;
export type BillingSubscriptionStatus =
  (typeof BILLING_SUBSCRIPTION_STATUSES)[number];

export const TERMINAL_SUBSCRIPTION_STATUSES = [
  "canceled",
  "incomplete_expired",
] as const;

export const STRIPE_WRITE_ACTIONS = [
  "checkout_session.create",
  "payment_link.create",
  "billing_portal.configuration.create",
  "billing_portal.session.create",
] as const;
export type StripeWriteAction = (typeof STRIPE_WRITE_ACTIONS)[number];

export const BILLING_PROVIDERS = ["stripe", "mercury"] as const;
export type BillingProviderId = (typeof BILLING_PROVIDERS)[number];

export const BILLING_PACKAGE_IDS = [
  "founding-customer-50",
  "friends-and-family",
  "website-care",
  "reputation-essentials",
  "ai-workflow-readiness",
  "one-time-project",
] as const;
export type BillingPackageId = (typeof BILLING_PACKAGE_IDS)[number];

export const BILLING_REVIEW_KINDS = [
  "dunning",
  "custom_quote",
  "credit",
] as const;
export type BillingReviewKind = (typeof BILLING_REVIEW_KINDS)[number];

/** Owner-confirmed Early Founding Customer package amount. */
export const FOUNDING_CUSTOMER_50_AMOUNT_CENTS = 5000;
export const FOUNDING_CUSTOMER_50_CURRENCY = "usd";

export const STRIPE_ENV = {
  secretKey: "STRIPE_SECRET_KEY",
  webhookSecret: "STRIPE_WEBHOOK_SECRET",
  publishableKey: "STRIPE_PUBLISHABLE_KEY",
  priceFoundingCustomer50: "STRIPE_PRICE_FOUNDING_CUSTOMER_50",
  priceFriendsAndFamily: "STRIPE_PRICE_FRIENDS_AND_FAMILY",
  couponFriendsAndFamily: "STRIPE_COUPON_FRIENDS_AND_FAMILY",
  priceWebsiteCare: "STRIPE_PRICE_WEBSITE_CARE",
  priceReputationEssentials: "STRIPE_PRICE_REPUTATION_ESSENTIALS",
  priceAiWorkflowReadiness: "STRIPE_PRICE_AI_WORKFLOW_READINESS",
  priceOneTimeProject: "STRIPE_PRICE_ONE_TIME_PROJECT",
} as const;

export const MERCURY_ENV = {
  apiToken: "MERCURY_API_TOKEN",
} as const;

export interface BillingCatalogConfig {
  foundingCustomer50PriceId?: string;
  friendsAndFamilyPriceId?: string;
  friendsAndFamilyCouponId?: string;
  websiteCarePriceId?: string;
  reputationEssentialsPriceId?: string;
  aiWorkflowReadinessPriceId?: string;
  oneTimeProjectPriceId?: string;
}

export interface BillingEvent {
  provider: BillingProviderId;
  event_id: string;
  event_type: BillingEventType;
  operation_ref: string;
  occurred_at: string;
  amount_cents: number | null;
  currency: string | null;
  invoice_id: string | null;
  invoice_number: string | null;
  subscription_id: string | null;
  customer_id: string | null;
  customer_email: string | null;
  package_id: BillingPackageId | null;
  account_ref: string | null;
  service_ref: string | null;
  opportunity_ref: string | null;
  engagement_ref: string | null;
  review_kind: BillingReviewKind | null;
  raw_type: string;
  event_created: number;
  subscription_status: BillingSubscriptionStatus | null;
  payment_method_id: string | null;
}

export interface CheckoutIntentInput {
  package_id: BillingPackageId;
  operation_ref: string;
  customer_email?: string;
  success_url: string;
  cancel_url: string;
  account_ref?: string;
  service_ref?: string;
}

export interface CheckoutIntent {
  provider: "stripe";
  package_id: BillingPackageId;
  operation_ref: string;
  mode: "subscription" | "payment";
  price_id: string | null;
  coupon_id: string | null;
  amount_cents: number | null;
  currency: string;
  customer_email: string | null;
  success_url: string;
  cancel_url: string;
  metadata: Record<string, string>;
  payment_link_payload: Record<string, unknown>;
  idempotency_key: string;
}

export interface StripeWriteRequest {
  method: "POST";
  path: string;
  idempotency_key: string;
  body: Record<string, unknown>;
}

export interface BillingAccountState {
  operation_ref: string;
  subscription_id: string | null;
  subscription_status: BillingSubscriptionStatus | null;
  payment_method_id: string | null;
  last_event_id: string;
  last_event_created: number;
  last_occurred_at: string;
  terminal: boolean;
}

export interface MercuryTransactionRecord {
  id: string;
  amount_cents: number;
  posted_at: string;
  memo: string | null;
  invoice_number: string | null;
  operation_ref: string | null;
  counterparty: string | null;
}

export type MercuryMatchBasis =
  | "operation_ref"
  | "invoice_number"
  | "amount_and_date";

export interface MercuryReconciliationMatch {
  invoice_event_id: string;
  operation_ref: string;
  invoice_number: string | null;
  amount_cents: number;
  mercury_transaction_id: string;
  match_basis: MercuryMatchBasis;
}

export interface MercuryUnmatchedDeposit {
  mercury_transaction_id: string;
  amount_cents: number;
  posted_at: string;
  memo: string | null;
  reason: "unmatched_deposit";
}

export interface MercuryReconciliationReport {
  matches: MercuryReconciliationMatch[];
  unmatched_deposits: MercuryUnmatchedDeposit[];
  unmatched_invoices: Array<{
    event_id: string;
    operation_ref: string;
    invoice_number: string | null;
    amount_cents: number | null;
  }>;
}

export interface BillingWebhookVerificationInput {
  rawBody: string;
  signatureHeader: string | null;
  secret: string | null | undefined;
  nowSeconds?: number;
  toleranceSeconds?: number;
}

export type BillingWebhookFailureReason =
  | "missing_secret"
  | "missing_signature"
  | "invalid_signature_header"
  | "invalid_timestamp"
  | "stale_timestamp"
  | "invalid_signature"
  | "invalid_payload"
  | "unsupported_event"
  | "missing_operation_ref";

export type BillingWebhookVerificationResult =
  | { ok: true; timestamp: number }
  | { ok: false; reason: BillingWebhookFailureReason };

export interface BillingProvider {
  readonly id: BillingProviderId;
  verifyWebhook(
    input: BillingWebhookVerificationInput,
  ): Promise<BillingWebhookVerificationResult>;
  normalizeEvent(rawBody: string): BillingEvent | null;
  buildCheckoutIntent(
    input: CheckoutIntentInput,
    catalog: BillingCatalogConfig,
  ): CheckoutIntent;
}

export function isBillingEventType(value: unknown): value is BillingEventType {
  return (
    typeof value === "string" &&
    (BILLING_EVENT_TYPES as readonly string[]).includes(value)
  );
}

export function isBillingPackageId(value: unknown): value is BillingPackageId {
  return (
    typeof value === "string" &&
    (BILLING_PACKAGE_IDS as readonly string[]).includes(value)
  );
}

export function billingDedupeKey(
  provider: BillingProviderId,
  eventId: string,
  operationRef: string,
): string {
  return `${provider}:${eventId}:${operationRef}`;
}

export function stripeIdempotencyKey(
  operationRef: string,
  action: StripeWriteAction,
): string {
  return `ldw:${operationRef}:${action}`;
}

export function billingStateIdempotencyKey(operationRef: string): string {
  return `billing-state:${operationRef}`;
}

export function isBillingSubscriptionStatus(
  value: unknown,
): value is BillingSubscriptionStatus {
  return (
    typeof value === "string" &&
    (BILLING_SUBSCRIPTION_STATUSES as readonly string[]).includes(value)
  );
}

export function isTerminalSubscriptionStatus(
  status: BillingSubscriptionStatus | null,
): boolean {
  return status === "canceled" || status === "incomplete_expired";
}

export function catalogFromEnv(
  env: Record<string, string | undefined>,
): BillingCatalogConfig {
  const catalog: BillingCatalogConfig = {};
  const founding = env[STRIPE_ENV.priceFoundingCustomer50];
  if (founding) {
    catalog.foundingCustomer50PriceId = founding;
  }
  const friendsPrice = env[STRIPE_ENV.priceFriendsAndFamily];
  if (friendsPrice) {
    catalog.friendsAndFamilyPriceId = friendsPrice;
  }
  const friendsCoupon = env[STRIPE_ENV.couponFriendsAndFamily];
  if (friendsCoupon) {
    catalog.friendsAndFamilyCouponId = friendsCoupon;
  }
  const websiteCare = env[STRIPE_ENV.priceWebsiteCare];
  if (websiteCare) {
    catalog.websiteCarePriceId = websiteCare;
  }
  const reputation = env[STRIPE_ENV.priceReputationEssentials];
  if (reputation) {
    catalog.reputationEssentialsPriceId = reputation;
  }
  const aiReady = env[STRIPE_ENV.priceAiWorkflowReadiness];
  if (aiReady) {
    catalog.aiWorkflowReadinessPriceId = aiReady;
  }
  const oneTime = env[STRIPE_ENV.priceOneTimeProject];
  if (oneTime) {
    catalog.oneTimeProjectPriceId = oneTime;
  }
  return catalog;
}
