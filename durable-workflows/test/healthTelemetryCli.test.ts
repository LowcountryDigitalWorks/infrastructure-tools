import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runOperatorCli } from "../src/cli/operator.js";

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

const healthInput = {
  operation_ref: "op_cli_health",
  client_name: "Harbor Light Bakery",
  domain: "harborlightbakery.example",
  billing_period: "2026-12",
  now: "2026-12-25T00:00:00.000Z",
  wqt_artifact: {
    wqt_quality_score: 88,
    previous_score: 86,
    issues: ["Keep image compression on"],
  },
  reputation_previous: {
    review_count: 20,
    average_rating: 4.6,
    captured_at: "2026-11-30T00:00:00.000Z",
  },
  reputation_current: {
    review_count: 21,
    average_rating: 4.8,
    captured_at: "2026-12-25T00:00:00.000Z",
  },
  https_fixture: { status_code: 200, latency_ms: 33 },
  ssl_fixture: { expires_at: "2027-04-01T00:00:00.000Z", issuer: "Example CA" },
  completed_care_tasks: ["Published care notes"],
  next_month_priorities: ["Collect new photos"],
};

describe("health telemetry CLI", () => {
  it("round-trips collect-health and build-pov-from-telemetry without live probes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-health-telemetry-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "health.json");
    writeFileSync(inputPath, JSON.stringify(healthInput));

    expect(
      await runOperatorCli([
        "collect-health",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(0);

    const snapshot = JSON.parse(
      readFileSync(join(dir, "op_cli_health", "health-snapshot.json"), "utf8"),
    ) as { uptime_pct: number; wqt: { score: number; delta: number } };
    expect(snapshot.uptime_pct).toBe(100);
    expect(snapshot.wqt.score).toBe(88);
    expect(snapshot.wqt.delta).toBe(2);

    const alertStatus = JSON.parse(
      readFileSync(join(dir, "op_cli_health", "health-alert.status.json"), "utf8"),
    ) as {
      status: string;
      ready_to_send: boolean;
      email_sent: boolean;
      approval_event_type: string;
    };
    expect(alertStatus.status).toBe("no_alert");
    expect(alertStatus.ready_to_send).toBe(false);
    expect(alertStatus.email_sent).toBe(false);
    expect(alertStatus.approval_event_type).toBe("eddie-approval");

    expect(
      await runOperatorCli([
        "build-pov-from-telemetry",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(0);

    const reportMd = readFileSync(join(dir, "op_cli_health", "pov-report.md"), "utf8");
    const reportHtml = readFileSync(join(dir, "op_cli_health", "pov-report.html"), "utf8");
    const reportStatus = JSON.parse(
      readFileSync(join(dir, "op_cli_health", "pov-report.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; message_sent: boolean };
    expect(reportMd).toContain("100.00%");
    expect(reportMd).toContain("WQT quality score");
    expect(reportHtml).toContain("harborlightbakery.example");
    expect(reportStatus.status).toBe("waiting");
    expect(reportStatus.ready_to_send).toBe(false);
    expect(reportStatus.message_sent).toBe(false);

    expect(
      await runOperatorCli([
        "build-pov-from-telemetry",
        "--input",
        inputPath,
        "--out-dir",
        dir,
        "--approve-local",
      ]),
    ).toBe(0);
    const approved = JSON.parse(
      readFileSync(join(dir, "op_cli_health", "pov-report.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; email_sent: boolean };
    expect(approved.status).toBe("ready_to_send");
    expect(approved.ready_to_send).toBe(true);
    expect(approved.email_sent).toBe(false);
  });

  it("returns a non-zero exit when health input is missing required fields", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-health-bad-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "bad.json");
    writeFileSync(inputPath, JSON.stringify({ operation_ref: "op_cli_bad" }));
    expect(
      await runOperatorCli([
        "collect-health",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(1);
  });
});
