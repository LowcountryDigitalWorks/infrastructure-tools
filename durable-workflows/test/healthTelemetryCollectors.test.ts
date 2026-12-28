import { describe, expect, it } from "vitest";
import {
  evaluateReputationDelta,
  inspectSslExpiry,
  parseWqtArtifact,
  probeHttpsAvailability,
} from "../src/health-telemetry/collectors.js";
import { evaluateHealthThresholds } from "../src/health-telemetry/evaluate.js";

describe("health telemetry collectors", () => {
  it("imports WQT JSON artifacts and computes score deltas", () => {
    const parsed = parseWqtArtifact({
      score: 82,
      previous_score: 94,
      top_issues: ["Missing image alt text", { title: "Slow LCP on the homepage" }],
    });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) {
      throw new Error("expected WQT snapshot");
    }
    expect(parsed.value.score).toBe(82);
    expect(parsed.value.previous_score).toBe(94);
    expect(parsed.value.delta).toBe(-12);
    expect(parsed.value.top_issues).toEqual([
      "Missing image alt text",
      "Slow LCP on the homepage",
    ]);
    expect(parsed.value.source).toBe("wqt_artifact");

    const nested = parseWqtArtifact(
      JSON.stringify({
        quality: { score: 90, previousScore: 88 },
        issues: [{ message: "Contrast warning" }],
      }),
    );
    expect(nested.ok && nested.value.delta).toBe(2);
    expect(nested.ok && nested.value.top_issues).toEqual(["Contrast warning"]);
  });

  it("rejects WQT artifacts without a usable score", () => {
    expect(parseWqtArtifact({ previous_score: 90 }).ok).toBe(false);
    expect(parseWqtArtifact("not-json").ok).toBe(false);
    expect(parseWqtArtifact({ score: 140 }).ok).toBe(false);
  });

  it("detects HTTPS availability and downtime with an injected fetch", async () => {
    const up = await probeHttpsAvailability("https://harborlightbakery.example/", {
      fetchImpl: async () => ({ status: 200 }),
      now: (() => {
        let tick = 1_000;
        return () => {
          tick += 25;
          return tick;
        };
      })(),
      probedAt: "2026-12-25T00:00:00.000Z",
    });
    expect(up.ok).toBe(true);
    expect(up.status_code).toBe(200);
    expect(up.latency_ms).toBe(25);

    const down = await probeHttpsAvailability("https://harborlightbakery.example/", {
      fetchImpl: async () => ({ status: 503 }),
      probedAt: "2026-12-25T00:00:00.000Z",
    });
    expect(down.ok).toBe(false);
    expect(down.status_code).toBe(503);

    const failed = await probeHttpsAvailability("https://harborlightbakery.example/", {
      fetchImpl: async () => {
        throw new Error("connect_failed");
      },
      probedAt: "2026-12-25T00:00:00.000Z",
    });
    expect(failed.ok).toBe(false);
    expect(failed.error).toBe("connect_failed");
  });

  it("flags SSL warning under 14 days and critical under 7 days", async () => {
    const now = "2026-12-25T00:00:00.000Z";
    const ok = await inspectSslExpiry("harborlightbakery.example", {
      now,
      tlsProbe: async () => ({
        expires_at: "2027-03-01T00:00:00.000Z",
        issuer: "Example CA",
      }),
    });
    expect(ok.severity).toBe("ok");
    expect(ok.valid).toBe(true);

    const warning = await inspectSslExpiry("harborlightbakery.example", {
      now,
      tlsProbe: async () => ({
        expires_at: "2027-01-05T00:00:00.000Z",
        issuer: "Example CA",
      }),
    });
    expect(warning.days_remaining).toBe(11);
    expect(warning.severity).toBe("warning");

    const critical = await inspectSslExpiry("harborlightbakery.example", {
      now,
      tlsProbe: async () => ({
        expires_at: "2026-12-30T00:00:00.000Z",
        issuer: "Example CA",
      }),
    });
    expect(critical.days_remaining).toBe(5);
    expect(critical.severity).toBe("critical");
  });

  it("computes reputation review-count and rating deltas", () => {
    const delta = evaluateReputationDelta(
      {
        review_count: 48,
        average_rating: 4.7,
        captured_at: "2026-12-25T00:00:00.000Z",
      },
      {
        review_count: 46,
        average_rating: 4.8,
        captured_at: "2026-11-30T00:00:00.000Z",
      },
    );
    expect(delta.review_count_delta).toBe(2);
    expect(delta.rating_delta).toBe(-0.1);
  });

  it("emits threshold alerts for downtime, SSL, WQT drop, and rating drop", () => {
    const alerts = evaluateHealthThresholds({
      https: {
        url: "https://harborlightbakery.example/",
        ok: false,
        status_code: 503,
        latency_ms: 12,
        error: null,
        probed_at: "2026-12-25T00:00:00.000Z",
      },
      ssl: {
        domain: "harborlightbakery.example",
        valid: true,
        expires_at: "2026-12-30T00:00:00.000Z",
        days_remaining: 5,
        severity: "critical",
        issuer: "Example CA",
        error: null,
      },
      wqt: {
        score: 82,
        previous_score: 94,
        delta: -12,
        top_issues: ["Slow LCP"],
        source: "wqt_artifact",
      },
      reputation: {
        previous: {
          review_count: 46,
          average_rating: 4.8,
          captured_at: "2026-11-30T00:00:00.000Z",
        },
        current: {
          review_count: 48,
          average_rating: 4.7,
          captured_at: "2026-12-25T00:00:00.000Z",
        },
        review_count_delta: 2,
        rating_delta: -0.1,
      },
      uptime_pct: 0,
    });
    expect(alerts.map((alert) => alert.code)).toEqual([
      "https_downtime",
      "ssl_expiry_critical",
      "wqt_score_drop",
      "rating_drop",
    ]);
  });
});
