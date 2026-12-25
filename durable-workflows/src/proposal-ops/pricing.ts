import {
  FOUNDING_CUSTOMER_MONTHLY_USD,
  MERCURY_ONE_OFF_THRESHOLD_USD,
  STANDARD_PRICING_HOLD,
  packageDefinition,
  type PackageSku,
  type PaymentKind,
  type PaymentRail,
} from "./packages.js";

export interface PricingDecision {
  sku: PackageSku;
  price_label: string;
  amount_usd: number | null;
  amount_source: "owner_confirmed" | "eddie_approved_quote" | "unconfirmed";
  payment_kind: PaymentKind;
  payment_rail: PaymentRail;
  rail_reason: string;
}

export function formatUsd(amount: number): string {
  const rounded = Math.round(amount * 100) / 100;
  if (Number.isInteger(rounded)) {
    return `$${rounded.toLocaleString("en-US")}`;
  }
  return `$${rounded.toLocaleString("en-US", {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  })}`;
}

export function resolveKnownAmountUsd(
  sku: PackageSku,
  eddieApprovedQuote: number | undefined,
): { amount_usd: number | null; amount_source: PricingDecision["amount_source"] } {
  if (sku === "founding-customer-50") {
    return {
      amount_usd: FOUNDING_CUSTOMER_MONTHLY_USD,
      amount_source: "owner_confirmed",
    };
  }
  if (eddieApprovedQuote !== undefined) {
    return {
      amount_usd: eddieApprovedQuote,
      amount_source: "eddie_approved_quote",
    };
  }
  return { amount_usd: null, amount_source: "unconfirmed" };
}

export function resolvePriceLabel(
  sku: PackageSku,
  eddieApprovedQuote: number | undefined,
): string {
  if (sku === "founding-customer-50") {
    return "$50/mo";
  }
  if (eddieApprovedQuote !== undefined) {
    if (sku === "friends-and-family") {
      return `${formatUsd(eddieApprovedQuote)} (Eddie-confirmed friends-and-family terms)`;
    }
    return `${formatUsd(eddieApprovedQuote)} (Eddie-approved quote)`;
  }
  if (sku === "friends-and-family") {
    return "Special tier — exact rate/discount confirmed by Eddie";
  }
  return STANDARD_PRICING_HOLD;
}

export function resolvePaymentKind(
  sku: PackageSku,
  requested: PaymentKind | undefined,
): PaymentKind {
  if (requested !== undefined) {
    return requested;
  }
  return packageDefinition(sku).default_payment_kind;
}

export function resolvePaymentRail(
  paymentKind: PaymentKind,
  amountUsd: number | null,
): { payment_rail: PaymentRail; rail_reason: string } {
  switch (paymentKind) {
    case "card":
      return {
        payment_rail: "stripe",
        rail_reason:
          "Stripe ($0/mo pay-as-you-go) collects card payments for Lowcountry Digital Works.",
      };
    case "deposit":
      return {
        payment_rail: "stripe",
        rail_reason:
          "Stripe ($0/mo pay-as-you-go) collects deposits for Lowcountry Digital Works.",
      };
    case "recurring":
      return {
        payment_rail: "stripe",
        rail_reason:
          "Stripe ($0/mo pay-as-you-go) bills recurring subscriptions for Lowcountry Digital Works.",
      };
    case "one_off_invoice":
      if (amountUsd !== null && amountUsd >= MERCURY_ONE_OFF_THRESHOLD_USD) {
        return {
          payment_rail: "mercury_ach",
          rail_reason:
            "Mercury Free ($0 ACH/wire) is the rail for large one-off invoices of $1,500 or more.",
        };
      }
      if (amountUsd !== null) {
        return {
          payment_rail: "stripe",
          rail_reason:
            "Stripe ($0/mo pay-as-you-go) collects one-off invoices under $1,500.",
        };
      }
      return {
        payment_rail: "stripe",
        rail_reason:
          "Amount is unconfirmed, so this draft stays on Stripe until Eddie confirms a one-off invoice of $1,500 or more, which then routes to Mercury Free ACH/wire.",
      };
    default: {
      const exhaustive: never = paymentKind;
      throw new Error(`unsupported_payment_kind:${exhaustive}`);
    }
  }
}

export function decidePricing(input: {
  sku: PackageSku;
  eddie_approved_quote?: number;
  payment_kind?: PaymentKind;
}): PricingDecision {
  const paymentKind = resolvePaymentKind(input.sku, input.payment_kind);
  const known = resolveKnownAmountUsd(input.sku, input.eddie_approved_quote);
  const rail = resolvePaymentRail(paymentKind, known.amount_usd);
  return {
    sku: input.sku,
    price_label: resolvePriceLabel(input.sku, input.eddie_approved_quote),
    amount_usd: known.amount_usd,
    amount_source: known.amount_source,
    payment_kind: paymentKind,
    payment_rail: rail.payment_rail,
    rail_reason: rail.rail_reason,
  };
}

export function paymentInstructions(decision: PricingDecision): string[] {
  const shared = [
    "This packet does not charge a card, send an invoice, or move money.",
    "Eddie reviews the packet and approves delivery before any payment request goes out.",
  ];
  switch (decision.payment_rail) {
    case "stripe":
      return [
        ...shared,
        decision.rail_reason,
        "After Eddie approves, card, deposit, and recurring collection uses Stripe. No live Stripe keys are stored in this generator.",
      ];
    case "mercury_ach":
      return [
        ...shared,
        decision.rail_reason,
        "After Eddie approves, the one-off invoice is collected by Mercury Free ACH or wire. No live Mercury credentials are stored in this generator.",
      ];
    default: {
      const exhaustive: never = decision.payment_rail;
      throw new Error(`unsupported_payment_rail:${exhaustive}`);
    }
  }
}
