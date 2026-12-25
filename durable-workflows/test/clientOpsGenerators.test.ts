import { describe, expect, it } from "vitest";
import { generateOnboardingPacket } from "../src/client-ops/onboardingPacketGenerator.js";
import { generateProofOfValueReport } from "../src/client-ops/proofOfValueReportGenerator.js";
import { PACKAGE_SKUS } from "../src/client-ops/packages.js";

const XSS = `<script>alert("xss")</script>`;

function onboarding(overrides: Record<string, unknown> = {}) {
  return {
    operation_ref: "op_onboard_001",
    client_name: "Harbor Light Bakery",
    contact_name: "Maya Chen",
    package_sku: "website-care",
    billing_rail: "stripe",
    start_date: "2027-01-06",
    target_launch_date: "2027-02-03",
    custom_notes: "Prefers weekday kickoff calls.",
    ...overrides,
  };
}

function pov(overrides: Record<string, unknown> = {}) {
  return {
    operation_ref: "op_pov_2026_12",
    client_name: "Harbor Light Bakery",
    domain: "harborlightbakery.example",
    billing_period: "2026-12",
    uptime_pct: 99.95,
    wqt_quality_score: 92,
    wqt_quality_delta: 3,
    ssl_security_summary: "TLS certificate valid; no mixed-content findings.",
    review_count: 48,
    rating_delta: 0.1,
    completed_care_tasks: ["Rotated plugin updates", "Verified backup restore"],
    next_month_priorities: ["Refresh holiday hours"],
    ...overrides,
  };
}

describe("client-ops generators", () => {
  it("renders onboarding markdown and print HTML for every confirmed package tier", () => {
    for (const sku of PACKAGE_SKUS) {
      const result = generateOnboardingPacket(onboarding({ package_sku: sku }));
      expect(result.ok).toBe(true);
      if (!result.ok) {
        throw new Error("expected valid onboarding packet");
      }
      expect(result.value.markdown).toContain("Welcome, Maya Chen");
      expect(result.value.markdown).toContain("What happens next");
      expect(result.value.markdown).toContain("DNS / Cloudflare / Analytics / Brand-kit asset checklist");
      expect(result.value.markdown).toContain("Milestone schedule");
      expect(result.value.markdown).toContain("Support contact");
      expect(result.value.markdown).toContain("Port Royal, SC / Beaufort, SC area");
      expect(result.value.markdown).toContain(sku);
      expect(result.value.html).toContain("<!doctype html>");
      expect(result.value.html).toContain("eddie-approval");
      expect(result.value.html).not.toContain("cdn.");
      expect(result.value.html).not.toContain("https://");
    }
  });

  it("shows founding-customer-50 at $50/mo and friends-and-family as agreed", () => {
    const founding = generateOnboardingPacket(
      onboarding({ package_sku: "founding-customer-50" }),
    );
    const friends = generateOnboardingPacket(
      onboarding({ package_sku: "friends-and-family", billing_rail: "mercury_ach" }),
    );
    expect(founding.ok && founding.value.markdown).toContain("$50/mo");
    expect(friends.ok && friends.value.markdown).toContain("As agreed with Eddie");
    expect(friends.ok && friends.value.markdown).toContain("Mercury ACH");
  });

  it("escapes HTML in onboarding and proof-of-value artifacts", () => {
    const packet = generateOnboardingPacket(
      onboarding({
        client_name: `Bakery ${XSS}`,
        contact_name: `Maya ${XSS}`,
        custom_notes: XSS,
      }),
    );
    const report = generateProofOfValueReport(
      pov({
        client_name: `Bakery ${XSS}`,
        ssl_security_summary: XSS,
        completed_care_tasks: [XSS],
        next_month_priorities: [`"><img src=x onerror=alert(1)>`],
      }),
    );
    expect(packet.ok).toBe(true);
    expect(report.ok).toBe(true);
    if (!packet.ok || !report.ok) {
      throw new Error("expected escaped artifacts");
    }
    for (const html of [packet.value.html, report.value.html]) {
      expect(html).not.toContain("<script>alert");
      expect(html).not.toContain("<img src=x");
      expect(html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    }
    expect(report.value.html).toContain("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;");
  });

  it("rejects missing onboarding and proof-of-value fields", () => {
    const missingOnboarding = generateOnboardingPacket({
      operation_ref: "op_onboard_001",
    });
    expect(missingOnboarding.ok).toBe(false);
    if (missingOnboarding.ok) {
      throw new Error("expected validation failure");
    }
    expect(missingOnboarding.reasons).toEqual(
      expect.arrayContaining([
        "missing_client_name",
        "missing_contact_name",
        "missing_package_sku",
        "missing_billing_rail",
        "missing_start_date",
        "missing_target_launch_date",
      ]),
    );

    const missingPov = generateProofOfValueReport({
      operation_ref: "op_pov_2026_12",
    });
    expect(missingPov.ok).toBe(false);
    if (missingPov.ok) {
      throw new Error("expected validation failure");
    }
    expect(missingPov.reasons).toEqual(
      expect.arrayContaining([
        "missing_client_name",
        "missing_domain",
        "missing_billing_period",
        "missing_uptime_pct",
        "missing_wqt_quality_score",
        "missing_ssl_security_summary",
        "missing_review_count",
      ]),
    );
  });

  it("renders a deterministic monthly proof-of-value report", () => {
    const first = generateProofOfValueReport(pov());
    const second = generateProofOfValueReport(pov());
    expect(first.ok && second.ok).toBe(true);
    if (!first.ok || !second.ok) {
      throw new Error("expected valid reports");
    }
    expect(first.value.markdown).toBe(second.value.markdown);
    expect(first.value.html).toBe(second.value.html);
    expect(first.value.markdown).toContain("99.95%");
    expect(first.value.markdown).toContain("WQT quality score");
    expect(first.value.html).toContain("@media print");
  });
});
