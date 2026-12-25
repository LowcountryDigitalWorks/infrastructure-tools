/**
 * LDW proposal package catalog.
 * Display-only commercial labels. Standard package amounts are never hardcoded.
 */

export const PACKAGE_SKUS = [
  "founding-customer-50",
  "friends-and-family",
  "website-care",
  "reputation-essentials",
  "ai-workflow-readiness",
  "astro-site-build",
  "custom-engagement",
] as const;

export type PackageSku = (typeof PACKAGE_SKUS)[number];

export const PAYMENT_KINDS = [
  "card",
  "deposit",
  "recurring",
  "one_off_invoice",
] as const;
export type PaymentKind = (typeof PAYMENT_KINDS)[number];

export const PAYMENT_RAILS = ["stripe", "mercury_ach"] as const;
export type PaymentRail = (typeof PAYMENT_RAILS)[number];

export const STANDARD_PRICING_HOLD =
  "Pricing requires current LDW commercial confirmation";

export const FOUNDING_CUSTOMER_MONTHLY_USD = 50;
export const MERCURY_ONE_OFF_THRESHOLD_USD = 1500;

export interface PackageDefinition {
  sku: PackageSku;
  name: string;
  kind: "special" | "retainer" | "project";
  default_payment_kind: PaymentKind;
  summary: string;
  default_deliverables: readonly string[];
}

export const PACKAGE_CATALOG: Record<PackageSku, PackageDefinition> = {
  "founding-customer-50": {
    sku: "founding-customer-50",
    name: "Early Founding Customer",
    kind: "special",
    default_payment_kind: "recurring",
    summary:
      "Owner-confirmed Early Founding Customer retainer at $50 per month. Scope stays the agreed founding package until Eddie revises it in writing.",
    default_deliverables: [
      "Founding-customer website care cycle",
      "Monthly status notes after Eddie approves delivery",
      "Access checklist for DNS, Cloudflare, analytics, and brand kit",
    ],
  },
  "friends-and-family": {
    sku: "friends-and-family",
    name: "Friends & Family",
    kind: "special",
    default_payment_kind: "recurring",
    summary:
      "Owner-confirmed friends-and-family engagement. Exact rate or discount is confirmed by Eddie; this packet does not invent a public rate.",
    default_deliverables: [
      "Scoped work as agreed with Eddie",
      "Kickoff checklist and access collection",
      "Draft deliverables held for Eddie's review before send",
    ],
  },
  "website-care": {
    sku: "website-care",
    name: "Website Care",
    kind: "retainer",
    default_payment_kind: "recurring",
    summary:
      "Ongoing website care: uptime watch, SSL/security checks, content and plugin hygiene, and a monthly proof-of-value report.",
    default_deliverables: [
      "Uptime and SSL watch",
      "Content and plugin hygiene",
      "Monthly proof-of-value report draft",
    ],
  },
  "reputation-essentials": {
    sku: "reputation-essentials",
    name: "Reputation Essentials",
    kind: "retainer",
    default_payment_kind: "recurring",
    summary:
      "Review monitoring, rating trend tracking, and a monthly reputation snapshot alongside website care signals.",
    default_deliverables: [
      "Review monitoring setup",
      "Rating trend snapshot",
      "Monthly reputation notes",
    ],
  },
  "ai-workflow-readiness": {
    sku: "ai-workflow-readiness",
    name: "AI Workflow Readiness",
    kind: "project",
    default_payment_kind: "one_off_invoice",
    summary:
      "Readiness review of current operations, intake, and follow-up so a Lowcountry business can adopt practical AI workflows.",
    default_deliverables: [
      "Current-state workflow map",
      "Readiness findings and recommended next steps",
      "Handoff notes for Eddie's review",
    ],
  },
  "astro-site-build": {
    sku: "astro-site-build",
    name: "Astro Site Build",
    kind: "project",
    default_payment_kind: "one_off_invoice",
    summary:
      "Fixed-scope Astro website build for a Lowcountry business, from kickoff through launch and handoff.",
    default_deliverables: [
      "Astro site implementation against the agreed sitemap",
      "Launch checklist and DNS/Cloudflare handoff",
      "Post-launch punch list",
    ],
  },
  "custom-engagement": {
    sku: "custom-engagement",
    name: "Custom Engagement",
    kind: "project",
    default_payment_kind: "one_off_invoice",
    summary:
      "Custom scoped engagement. Deliverables and commercial terms stay as Eddie confirms them in writing.",
    default_deliverables: [
      "Scoped discovery notes",
      "Agreed custom deliverables",
      "Acceptance review with Eddie",
    ],
  },
};

export const LDW_IDENTITY = {
  business_name: "Lowcountry Digital Works LLC",
  short_name: "Lowcountry Digital Works",
  founder: "Edwin (Eddie) Gugino, CISSP",
  region: "Port Royal, SC / Beaufort, SC area",
  contact_line:
    "Reply to Eddie at Lowcountry Digital Works. This packet is a draft until Eddie approves delivery.",
} as const;

export function isPackageSku(value: string): value is PackageSku {
  return (PACKAGE_SKUS as readonly string[]).includes(value);
}

export function isPaymentKind(value: string): value is PaymentKind {
  return (PAYMENT_KINDS as readonly string[]).includes(value);
}

export function isPaymentRail(value: string): value is PaymentRail {
  return (PAYMENT_RAILS as readonly string[]).includes(value);
}

export function packageDefinition(sku: PackageSku): PackageDefinition {
  return PACKAGE_CATALOG[sku];
}
