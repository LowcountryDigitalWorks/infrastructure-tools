/**
 * LDW package catalog for client-facing onboarding packets.
 * Display-only: this module does not charge, invoice, or talk to billing rails.
 */

export const PACKAGE_SKUS = [
  "founding-customer-50",
  "friends-and-family",
  "website-care",
  "reputation-essentials",
  "astro-site-build",
] as const;

export type PackageSku = (typeof PACKAGE_SKUS)[number];

export const BILLING_RAILS = ["stripe", "mercury_ach"] as const;
export type BillingRail = (typeof BILLING_RAILS)[number];

export interface PackageDefinition {
  sku: PackageSku;
  name: string;
  kind: "special" | "retainer" | "project";
  price_label: string;
  summary: string;
  next_steps: readonly string[];
}

export const PACKAGE_CATALOG: Record<PackageSku, PackageDefinition> = {
  "founding-customer-50": {
    sku: "founding-customer-50",
    name: "Founding Customer",
    kind: "special",
    price_label: "$50/mo",
    summary:
      "Confirmed founding-customer retainer at $50 per month. Scope stays the agreed founding package until Eddie revises it in writing.",
    next_steps: [
      "Confirm the $50/mo founding retainer and start date.",
      "Collect DNS, Cloudflare, analytics, and brand-kit access.",
      "Stand up the first care cycle after launch or takeover.",
    ],
  },
  "friends-and-family": {
    sku: "friends-and-family",
    name: "Friends & Family",
    kind: "special",
    price_label: "As agreed with Eddie",
    summary:
      "Confirmed friends-and-family engagement. Commercial terms stay as agreed with Eddie; this packet does not invent a public rate.",
    next_steps: [
      "Confirm the agreed friends-and-family terms with Eddie.",
      "Collect DNS, Cloudflare, analytics, and brand-kit access.",
      "Schedule kickoff against the target launch date.",
    ],
  },
  "website-care": {
    sku: "website-care",
    name: "Website Care",
    kind: "retainer",
    price_label: "Standard retainer (quoted separately)",
    summary:
      "Ongoing website care: uptime watch, SSL/security checks, content and plugin hygiene, and a monthly proof-of-value report.",
    next_steps: [
      "Confirm the care retainer start date.",
      "Collect hosting, DNS, Cloudflare, and analytics access.",
      "Baseline uptime, SSL, and quality scores for the first monthly report.",
    ],
  },
  "reputation-essentials": {
    sku: "reputation-essentials",
    name: "Reputation Essentials",
    kind: "retainer",
    price_label: "Standard retainer (quoted separately)",
    summary:
      "Review monitoring, rating trend tracking, and a monthly reputation snapshot alongside website care signals.",
    next_steps: [
      "Confirm the reputation retainer start date.",
      "Share Google Business Profile and review-platform access.",
      "Baseline review count and rating for the first monthly report.",
    ],
  },
  "astro-site-build": {
    sku: "astro-site-build",
    name: "Astro Site Build",
    kind: "project",
    price_label: "Project fee (quoted separately)",
    summary:
      "Fixed-scope Astro website build for a Lowcountry business, from kickoff through launch and handoff.",
    next_steps: [
      "Confirm kickoff, content owners, and the target launch date.",
      "Collect brand kit, DNS, Cloudflare, and analytics access.",
      "Review the milestone schedule and launch checklist with Eddie.",
    ],
  },
};

export const BILLING_RAIL_LABELS: Record<BillingRail, string> = {
  stripe: "Stripe",
  mercury_ach: "Mercury ACH",
};

export const LDW_SUPPORT = {
  business_name: "Lowcountry Digital Works",
  region: "Port Royal, SC / Beaufort, SC area",
  contact_line:
    "Reply to Eddie at Lowcountry Digital Works. This packet is a draft until Eddie approves delivery.",
} as const;

export function isPackageSku(value: string): value is PackageSku {
  return (PACKAGE_SKUS as readonly string[]).includes(value);
}

export function isBillingRail(value: string): value is BillingRail {
  return (BILLING_RAILS as readonly string[]).includes(value);
}

export function packageDefinition(sku: PackageSku): PackageDefinition {
  return PACKAGE_CATALOG[sku];
}
