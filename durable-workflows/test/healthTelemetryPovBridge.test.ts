import { describe, expect, it } from "vitest";
import { collectClientHealth } from "../src/health-telemetry/collect.js";
import { buildPovFromTelemetry } from "../src/health-telemetry/povBridge.js";
import { validateCollectHealthInput } from "../src/health-telemetry/validate.js";
import { generateProofOfValueReport } from "../src/client-ops/proofOfValueReportGenerator.js";

const payload = {
  operation_ref: "op_health_2026_12",
  client_name: "Harbor Light Bakery",
  domain: "harborlightbakery.example",
  billing_period: "2026-12",
  now: "2026-12-25T00:00:00.000Z",
  wqt_artifact: {
    score: 92,
    previous_score: 89,
    top_issues: ["Keep monitoring LCP"],
  },
  reputation_previous: {
    review_count: 46,
    average_rating: 4.7,
    captured_at: "2026-11-30T00:00:00.000Z",
  },
  reputation_current: {
    review_count: 48,
    average_rating: 4.8,
    captured_at: "2026-12-25T00:00:00.000Z",
  },
  https_fixture: { status_code: 200, latency_ms: 42 },
  ssl_fixture: {
    expires_at: "2027-03-01T00:00:00.000Z",
    issuer: "Example CA",
  },
  https_samples: [true, true, true, true, true],
  completed_care_tasks: ["Rotated plugin updates", "Verified backup restore"],
  next_month_priorities: ["Refresh holiday hours"],
};

describe("health telemetry proof-of-value bridge", () => {
  it("maps collected telemetry into #433 MonthlyProofOfValueInput and renders the report", async () => {
    const validated = validateCollectHealthInput(payload);
    expect(validated.ok).toBe(true);
    if (!validated.ok) {
      throw new Error("expected valid collect input");
    }
    const collected = await collectClientHealth(validated.value);
    expect(collected.ok).toBe(true);
    if (!collected.ok) {
      throw new Error("expected collected health");
    }

    const built = buildPovFromTelemetry(collected.value, "2026-12", validated.value.care);
    expect(built.ok).toBe(true);
    if (!built.ok) {
      throw new Error("expected proof-of-value report");
    }

    expect(built.value.input.uptime_pct).toBe(100);
    expect(built.value.input.wqt_quality_score).toBe(92);
    expect(built.value.input.wqt_quality_delta).toBe(3);
    expect(built.value.input.review_count).toBe(48);
    expect(built.value.input.rating_delta).toBe(0.1);
    expect(built.value.input.ssl_security_summary).toContain("TLS certificate valid");
    expect(built.value.markdown).toContain("Monthly proof of value");
    expect(built.value.markdown).toContain("WQT quality score");
    expect(built.value.html).toContain("eddie-approval");
    expect(built.value.html).toContain("harborlightbakery.example");

    const regenerated = generateProofOfValueReport(built.value.input);
    expect(regenerated.ok && regenerated.value.markdown).toBe(built.value.markdown);
  });
});
