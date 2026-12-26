import { hmacSha256Hex, timingSafeEqualHex } from "../core/crypto.js";
import {
  FOUNDING_CUSTOMER_50_AMOUNT_CENTS,
  FOUNDING_CUSTOMER_50_CURRENCY,
  isBillingPackageId,
  isBillingSubscriptionStatus,
  stripeIdempotencyKey,
  type BillingCatalogConfig,
  type BillingEvent,
  type BillingEventType,
  type BillingPackageId,
  type BillingProvider,
  type BillingReviewKind,
  type BillingSubscriptionStatus,
  type BillingWebhookVerificationInput,
  type BillingWebhookVerificationResult,
  type CheckoutIntent,
  type CheckoutIntentInput,
  type StripeWriteRequest,
} from "./billingProvider.js";

export const STRIPE_SIGNATURE_HEADER = "stripe-signature";
export const DEFAULT_STRIPE_TOLERANCE_SECONDS = 300;

const STRIPE_EVENT_MAP: Record<string, BillingEventType> = {
  "invoice.paid": "invoice.paid",
  "invoice.payment_succeeded": "invoice.paid",
  "customer.subscription.created": "subscription.created",
  "customer.subscription.updated": "subscription.updated",
  "customer.subscription.deleted": "subscription.canceled",
  "invoice.payment_failed": "invoice.payment_failed",
  "payment_method.attached": "payment_method.attached",
  "payment_method.detached": "payment_method.detached",
};

export interface StripeSignatureParts {
  timestamp: number;
  signatures: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

function readNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function parseStripeSignatureHeader(
  header: string,
): StripeSignatureParts | null {
  const timestampParts: string[] = [];
  const signatures: string[] = [];
  for (const item of header.split(",")) {
    const trimmed = item.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eq);
    const value = trimmed.slice(eq + 1);
    if (key === "t") {
      timestampParts.push(value);
    } else if (key === "v1" && /^[0-9a-fA-F]{64}$/.test(value)) {
      signatures.push(value.toLowerCase());
    }
  }
  if (timestampParts.length !== 1 || signatures.length === 0) {
    return null;
  }
  const rawTimestamp = timestampParts[0];
  if (rawTimestamp === undefined || !/^[0-9]+$/.test(rawTimestamp)) {
    return null;
  }
  const timestamp = Number.parseInt(rawTimestamp, 10);
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0) {
    return null;
  }
  return { timestamp, signatures };
}

export async function signStripeWebhookBody(
  secret: string,
  rawBody: string,
  timestampSeconds: number,
): Promise<string> {
  const signature = await hmacSha256Hex(secret, `${timestampSeconds}.${rawBody}`);
  return `t=${timestampSeconds},v1=${signature}`;
}

export async function verifyStripeWebhookSignature(
  input: BillingWebhookVerificationInput,
): Promise<BillingWebhookVerificationResult> {
  if (!input.secret) {
    return { ok: false, reason: "missing_secret" };
  }
  if (input.signatureHeader === null || input.signatureHeader.trim() === "") {
    return { ok: false, reason: "missing_signature" };
  }
  const parsed = parseStripeSignatureHeader(input.signatureHeader);
  if (parsed === null) {
    if (!/(?:^|,)\s*t=/.test(input.signatureHeader)) {
      return { ok: false, reason: "invalid_signature_header" };
    }
    if (!/(?:^|,)\s*v1=/.test(input.signatureHeader)) {
      return { ok: false, reason: "invalid_signature_header" };
    }
    return { ok: false, reason: "invalid_timestamp" };
  }

  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance = input.toleranceSeconds ?? DEFAULT_STRIPE_TOLERANCE_SECONDS;
  if (Math.abs(nowSeconds - parsed.timestamp) > tolerance) {
    return { ok: false, reason: "stale_timestamp" };
  }

  const expected = await hmacSha256Hex(
    input.secret,
    `${parsed.timestamp}.${input.rawBody}`,
  );
  let matched = false;
  for (const candidate of parsed.signatures) {
    if (timingSafeEqualHex(candidate, expected)) {
      matched = true;
    }
  }
  if (!matched) {
    return { ok: false, reason: "invalid_signature" };
  }
  return { ok: true, timestamp: parsed.timestamp };
}

function metadataOf(object: Record<string, unknown>): Record<string, unknown> {
  return isRecord(object.metadata) ? object.metadata : {};
}

function nestedMetadata(object: Record<string, unknown>): Record<string, unknown> {
  const direct = metadataOf(object);
  if (readString(direct.operation_ref)) {
    return direct;
  }
  const parent = object.parent;
  if (isRecord(parent) && isRecord(parent.subscription_details)) {
    const nested = parent.subscription_details.metadata;
    if (isRecord(nested)) {
      return nested;
    }
  }
  const subscriptionDetails = object.subscription_details;
  if (isRecord(subscriptionDetails) && isRecord(subscriptionDetails.metadata)) {
    return subscriptionDetails.metadata;
  }
  return direct;
}

function reviewKindFromMetadata(
  metadata: Record<string, unknown>,
): BillingReviewKind | null {
  const value = readString(metadata.review_kind) ?? readString(metadata.billing_review);
  if (value === "dunning" || value === "custom_quote" || value === "credit") {
    return value;
  }
  if (value === "quote") {
    return "custom_quote";
  }
  return null;
}

function packageIdFromMetadata(
  metadata: Record<string, unknown>,
): BillingPackageId | null {
  const value = readString(metadata.package_id) ?? readString(metadata.tier);
  return isBillingPackageId(value) ? value : null;
}

function occurredAt(created: unknown, fallbackIso: string): string {
  const seconds = readNumber(created);
  if (seconds === null) {
    return fallbackIso;
  }
  return new Date(seconds * 1000).toISOString();
}

function eventCreatedSeconds(created: unknown): number {
  const seconds = readNumber(created);
  return seconds ?? 0;
}

function subscriptionStatusOf(
  rawType: string,
  object: Record<string, unknown>,
): BillingSubscriptionStatus | null {
  if (rawType === "customer.subscription.deleted") {
    return "canceled";
  }
  const status = readString(object.status);
  return isBillingSubscriptionStatus(status) ? status : null;
}

export function normalizeStripeEvent(
  rawBody: string,
  receivedAt = "1970-01-01T00:00:00.000Z",
): BillingEvent | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody) as unknown;
  } catch {
    return null;
  }
  if (!isRecord(parsed)) {
    return null;
  }
  const eventId = readString(parsed.id);
  const rawType = readString(parsed.type);
  if (!eventId || !rawType) {
    return null;
  }
  const eventType = STRIPE_EVENT_MAP[rawType];
  if (!eventType) {
    return null;
  }
  const data = isRecord(parsed.data) ? parsed.data : null;
  const object = data && isRecord(data.object) ? data.object : null;
  if (!object) {
    return null;
  }

  const metadata = nestedMetadata(object);
  const operationRef =
    readString(metadata.operation_ref) ??
    readString(object.client_reference_id);
  if (!operationRef) {
    return null;
  }

  const amountPaid = readNumber(object.amount_paid);
  const amountDue = readNumber(object.amount_due);
  const amount =
    amountPaid ??
    amountDue ??
    readNumber(object.amount) ??
    null;

  return {
    provider: "stripe",
    event_id: eventId,
    event_type: eventType,
    operation_ref: operationRef,
    occurred_at: occurredAt(parsed.created, receivedAt),
    amount_cents: amount,
    currency: readString(object.currency),
    invoice_id: rawType.startsWith("invoice.") ? readString(object.id) : readString(object.latest_invoice),
    invoice_number: readString(object.number),
    subscription_id:
      readString(object.subscription) ??
      (rawType.startsWith("customer.subscription.") ? readString(object.id) : null),
    customer_id: readString(object.customer),
    customer_email:
      readString(object.customer_email) ?? readString(metadata.customer_email),
    package_id: packageIdFromMetadata(metadata),
    account_ref: readString(metadata.account_ref) ?? operationRef,
    service_ref: readString(metadata.service_ref) ?? operationRef,
    opportunity_ref: readString(metadata.opportunity_ref),
    engagement_ref: readString(metadata.engagement_ref) ?? operationRef,
    review_kind: reviewKindFromMetadata(metadata),
    raw_type: rawType,
    event_created: eventCreatedSeconds(parsed.created),
    subscription_status: subscriptionStatusOf(rawType, object),
    payment_method_id: rawType.startsWith("payment_method.")
      ? readString(object.id)
      : readString(object.payment_method) ??
        readString(object.default_payment_method),
  };
}

function priceIdForPackage(
  packageId: BillingPackageId,
  catalog: BillingCatalogConfig,
): string | null {
  switch (packageId) {
    case "founding-customer-50":
      return catalog.foundingCustomer50PriceId ?? null;
    case "friends-and-family":
      return catalog.friendsAndFamilyPriceId ?? null;
    case "website-care":
      return catalog.websiteCarePriceId ?? null;
    case "reputation-essentials":
      return catalog.reputationEssentialsPriceId ?? null;
    case "ai-workflow-readiness":
      return catalog.aiWorkflowReadinessPriceId ?? null;
    case "one-time-project":
      return catalog.oneTimeProjectPriceId ?? null;
    default: {
      const exhaustive: never = packageId;
      return exhaustive;
    }
  }
}

export function buildStripeCheckoutIntent(
  input: CheckoutIntentInput,
  catalog: BillingCatalogConfig,
): CheckoutIntent {
  const priceId = priceIdForPackage(input.package_id, catalog);
  const couponId =
    input.package_id === "friends-and-family"
      ? (catalog.friendsAndFamilyCouponId ?? null)
      : null;

  if (input.package_id === "friends-and-family" && !priceId && !couponId) {
    throw new Error("friends_and_family_requires_runtime_price_or_coupon");
  }
  if (input.package_id !== "friends-and-family" && !priceId) {
    throw new Error(`missing_price_id:${input.package_id}`);
  }

  const mode = input.package_id === "one-time-project" ? "payment" : "subscription";
  const amountCents =
    input.package_id === "founding-customer-50"
      ? FOUNDING_CUSTOMER_50_AMOUNT_CENTS
      : null;
  const metadata: Record<string, string> = {
    package_id: input.package_id,
    operation_ref: input.operation_ref,
  };
  if (input.account_ref) {
    metadata.account_ref = input.account_ref;
  }
  if (input.service_ref) {
    metadata.service_ref = input.service_ref;
  }

  const paymentLinkPayload: Record<string, unknown> = {
    mode,
    success_url: input.success_url,
    cancel_url: input.cancel_url,
    client_reference_id: input.operation_ref,
    metadata,
    line_items: priceId ? [{ price: priceId, quantity: 1 }] : [],
  };
  if (input.customer_email) {
    paymentLinkPayload.customer_email = input.customer_email;
  }
  if (couponId) {
    paymentLinkPayload.discounts = [{ coupon: couponId }];
  }

  return {
    provider: "stripe",
    package_id: input.package_id,
    operation_ref: input.operation_ref,
    mode,
    price_id: priceId,
    coupon_id: couponId,
    amount_cents: amountCents,
    currency: FOUNDING_CUSTOMER_50_CURRENCY,
    customer_email: input.customer_email ?? null,
    success_url: input.success_url,
    cancel_url: input.cancel_url,
    metadata,
    payment_link_payload: paymentLinkPayload,
    idempotency_key: stripeIdempotencyKey(
      input.operation_ref,
      "payment_link.create",
    ),
  };
}

export function buildStripeCheckoutWriteRequest(
  input: CheckoutIntentInput,
  catalog: BillingCatalogConfig,
): StripeWriteRequest {
  const intent = buildStripeCheckoutIntent(input, catalog);
  return {
    method: "POST",
    path: "/v1/checkout/sessions",
    idempotency_key: stripeIdempotencyKey(
      input.operation_ref,
      "checkout_session.create",
    ),
    body: intent.payment_link_payload,
  };
}

export function buildStripePaymentLinkWriteRequest(
  input: CheckoutIntentInput,
  catalog: BillingCatalogConfig,
): StripeWriteRequest {
  const intent = buildStripeCheckoutIntent(input, catalog);
  return {
    method: "POST",
    path: "/v1/payment_links",
    idempotency_key: intent.idempotency_key,
    body: intent.payment_link_payload,
  };
}

export class StripeBillingProvider implements BillingProvider {
  readonly id = "stripe" as const;

  async verifyWebhook(
    input: BillingWebhookVerificationInput,
  ): Promise<BillingWebhookVerificationResult> {
    return verifyStripeWebhookSignature(input);
  }

  normalizeEvent(rawBody: string): BillingEvent | null {
    return normalizeStripeEvent(rawBody);
  }

  buildCheckoutIntent(
    input: CheckoutIntentInput,
    catalog: BillingCatalogConfig,
  ): CheckoutIntent {
    return buildStripeCheckoutIntent(input, catalog);
  }
}
