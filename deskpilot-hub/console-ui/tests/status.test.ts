import { describe, expect, it } from "vitest";
import { displayStatus, formatLatency, needsAttention, statusLabel, type TargetRow } from "../src/status";

const base: TargetRow = {
  name: "ldw-beats-01",
  tailscale_host: "ldw-beats-01",
  enabled: true,
  capabilities: ["health"],
  write_enabled: false,
  reachable: true,
  status: "online",
  platform: "linux",
  host: "ldw-beats-01",
  version: "0.4.0",
  arch: "x86_64",
  allowed_read_roots: ["/srv"],
  latency_ms: 3,
  last_seen: 1,
  leases: 0,
  version_skew: false,
};

describe("fleet status vocabulary", () => {
  it("uses icon+text labels for every status", () => {
    expect(statusLabel("online")).toBe("Online");
    expect(statusLabel("offline")).toBe("Offline");
    expect(statusLabel("disabled")).toBe("Disabled");
    expect(statusLabel("unauthorized")).toBe("Unauthorized");
    expect(statusLabel("token_insecure")).toBe("Token insecure");
    expect(statusLabel("degraded")).toBe("Degraded");
    expect(statusLabel("unknown")).toBe("Unknown");
  });

  it("marks slow or skewed targets as degraded", () => {
    expect(displayStatus(base)).toBe("online");
    expect(displayStatus({ ...base, latency_ms: 1200 })).toBe("degraded");
    expect(displayStatus({ ...base, version_skew: true })).toBe("degraded");
    expect(needsAttention({ ...base, status: "offline", reachable: false })).toBe(true);
  });

  it("renders missing latency as an em dash", () => {
    expect(formatLatency(null)).toBe("—");
    expect(formatLatency(12)).toBe("12 ms");
  });
});
