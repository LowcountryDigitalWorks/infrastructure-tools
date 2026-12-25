import { describe, expect, it } from "vitest";
import { generateProposalSowPacket } from "../src/proposal-ops/proposalSowGenerator.js";
import { STANDARD_PRICING_HOLD } from "../src/proposal-ops/packages.js";
import { decidePricing } from "../src/proposal-ops/pricing.js";

const XSS = `<script>alert("xss")</script>`;

function request(overrides: Record<string, unknown> = {}) {
  return {
    operation_ref: "op_proposal_gen",
    client_name: "Harbor Light Bakery",
    contact_name: "Maya Chen",
    package_sku: "website-care",
    scope_summary: "Stand up monthly website care after takeover.",
    start_date: "2027-01-06",
    target_date: "2027-02-03",
    ...overrides,
  };
}

describe("proposal-ops generators", () => {
  it("holds standard package pricing until Eddie confirms a quote", () => {
    for (const sku of [
      "website-care",
      "reputation-essentials",
      "ai-workflow-readiness",
      "astro-site-build",
      "custom-engagement",
    ]) {
      const result = generateProposalSowPacket(request({ package_sku: sku }));
      expect(result.ok).toBe(true);
      if (!result.ok) {
        throw new Error("expected generated packet");
      }
      expect(result.value.proposal_markdown).toContain(STANDARD_PRICING_HOLD);
      expect(result.value.sow_markdown).toContain(STANDARD_PRICING_HOLD);
      expect(result.value.proposal_markdown).toContain(
        `| Commercial terms | ${STANDARD_PRICING_HOLD} |`,
      );
      expect(result.value.proposal_markdown).not.toContain("$50/mo");
      expect(result.value.html).toContain(STANDARD_PRICING_HOLD);
    }
  });

  it("carries live intake website, timeline, and budget band without treating the band as a quote", () => {
    const result = generateProposalSowPacket({
      operation_ref: "op_live_packet",
      client_name: "Harbor Light Bakery",
      contact_name: "Maya Chen",
      service_needed: "Early Founding Customer ($50/mo)",
      budget_band: "$7,500+",
      website_url: "https://harborlightbakery.example",
      scope_summary: "Founding customer care after launch.",
      target_timeline: "Start this month",
    });
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected live packet");
    }
    expect(result.value.proposal_markdown).toContain("$50/mo");
    expect(result.value.proposal_markdown).toContain("https://harborlightbakery.example");
    expect(result.value.proposal_markdown).toContain("Start this month");
    expect(result.value.proposal_markdown).toContain("7500_plus");
    expect(result.value.proposal_markdown).toContain("| Commercial terms | $50/mo |");
    expect(result.value.proposal_markdown).not.toContain("$7,500");
    expect(result.value.html).toContain("https://harborlightbakery.example");
  });

  it("renders owner-confirmed founding-customer-50 and friends-and-family terms", () => {
    const founding = generateProposalSowPacket(
      request({ package_sku: "founding-customer-50" }),
    );
    const friends = generateProposalSowPacket(
      request({ package_sku: "friends-and-family" }),
    );
    expect(founding.ok && founding.value.proposal_markdown).toContain("$50/mo");
    expect(founding.ok && founding.value.pricing.payment_rail).toBe("stripe");
    expect(friends.ok && friends.value.proposal_markdown).toContain(
      "exact rate/discount confirmed by Eddie",
    );
    expect(friends.ok && friends.value.proposal_markdown).not.toContain("$50/mo");
  });

  it("uses an explicit eddie_approved_quote for standard packages", () => {
    const result = generateProposalSowPacket(
      request({
        package_sku: "astro-site-build",
        eddie_approved_quote: 1800,
        payment_kind: "one_off_invoice",
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected quoted packet");
    }
    expect(result.value.proposal_markdown).toContain("$1,800");
    expect(result.value.proposal_markdown).toContain("Eddie-approved quote");
    expect(result.value.proposal_markdown).not.toContain(STANDARD_PRICING_HOLD);
  });

  it("routes Stripe vs Mercury ACH at the $1,500 one-off threshold", () => {
    const under = decidePricing({
      sku: "astro-site-build",
      eddie_approved_quote: 1499,
      payment_kind: "one_off_invoice",
    });
    const atThreshold = decidePricing({
      sku: "astro-site-build",
      eddie_approved_quote: 1500,
      payment_kind: "one_off_invoice",
    });
    const recurringLarge = decidePricing({
      sku: "website-care",
      eddie_approved_quote: 1800,
      payment_kind: "recurring",
    });
    const deposit = decidePricing({
      sku: "custom-engagement",
      eddie_approved_quote: 2000,
      payment_kind: "deposit",
    });
    expect(under.payment_rail).toBe("stripe");
    expect(atThreshold.payment_rail).toBe("mercury_ach");
    expect(recurringLarge.payment_rail).toBe("stripe");
    expect(deposit.payment_rail).toBe("stripe");

    const mercuryPacket = generateProposalSowPacket(
      request({
        package_sku: "custom-engagement",
        eddie_approved_quote: 1500,
        payment_kind: "one_off_invoice",
      }),
    );
    expect(mercuryPacket.ok && mercuryPacket.value.proposal_markdown).toContain(
      "Mercury Free",
    );
    expect(mercuryPacket.ok && mercuryPacket.value.html).toContain("Mercury Free");
  });

  it("renders the SOW review banner, milestones, change-order clause, and acceptance block", () => {
    const result = generateProposalSowPacket(request());
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected SOW");
    }
    expect(result.value.sow_markdown).toContain("[REVIEW BEFORE SIGNATURE]");
    expect(result.value.sow_markdown).toContain("Milestone schedule");
    expect(result.value.sow_markdown).toContain("Change-order clause");
    expect(result.value.sow_markdown).toContain("Acceptance block");
    expect(result.value.proposal_markdown).toContain("Executive summary");
    expect(result.value.proposal_markdown).toContain("Port Royal, SC / Beaufort, SC area");
    expect(result.value.proposal_markdown).toContain("Edwin (Eddie) Gugino, CISSP");
    expect(result.value.html).toContain("<!doctype html>");
    expect(result.value.html).toContain("[REVIEW BEFORE SIGNATURE]");
    expect(result.value.html).toContain("eddie-approval");
    expect(result.value.html).not.toContain("cdn.");
    expect(result.value.html).not.toContain("https://");
  });

  it("escapes HTML in proposal, SOW, and print artifacts", () => {
    const result = generateProposalSowPacket(
      request({
        client_name: `Bakery ${XSS}`,
        contact_name: `Maya ${XSS}`,
        scope_summary: XSS,
        custom_notes: `"><img src=x onerror=alert(1)>`,
        deliverables: [XSS],
      }),
    );
    expect(result.ok).toBe(true);
    if (!result.ok) {
      throw new Error("expected escaped packet");
    }
    expect(result.value.html).not.toContain("<script>alert");
    expect(result.value.html).not.toContain("<img src=x");
    expect(result.value.html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    expect(result.value.html).toContain("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;");
  });
});
