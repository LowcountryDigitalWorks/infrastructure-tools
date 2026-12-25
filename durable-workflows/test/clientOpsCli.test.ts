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

describe("client-ops CLI", () => {
  it("round-trips onboarding and proof-of-value JSON into markdown and HTML artifacts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-client-ops-"));
    tempDirs.push(dir);
    const onboardingPath = join(dir, "onboarding.json");
    const povPath = join(dir, "pov.json");
    writeFileSync(
      onboardingPath,
      JSON.stringify({
        operation_ref: "op_cli_onboard",
        client_name: "Harbor Light Bakery",
        contact_name: "Maya Chen",
        package_sku: "reputation-essentials",
        billing_rail: "stripe",
        start_date: "2027-01-06",
        target_launch_date: "2027-02-03",
      }),
    );
    writeFileSync(
      povPath,
      JSON.stringify({
        operation_ref: "op_cli_pov",
        client_name: "Harbor Light Bakery",
        domain: "harborlightbakery.example",
        billing_period: "2026-12",
        uptime_pct: 99.91,
        wqt_quality_score: 88,
        wqt_quality_delta: 2,
        ssl_security_summary: "TLS certificate valid.",
        review_count: 21,
        rating_delta: 0.2,
        completed_care_tasks: ["Published care notes"],
        next_month_priorities: ["Collect new photos"],
      }),
    );

    expect(
      await runOperatorCli([
        "generate-onboarding",
        "--input",
        onboardingPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(0);
    expect(
      await runOperatorCli([
        "generate-pov-report",
        "--input",
        povPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(0);

    const packetMd = readFileSync(
      join(dir, "op_cli_onboard", "onboarding-packet.md"),
      "utf8",
    );
    const packetHtml = readFileSync(
      join(dir, "op_cli_onboard", "onboarding-packet.html"),
      "utf8",
    );
    const packetStatus = JSON.parse(
      readFileSync(join(dir, "op_cli_onboard", "onboarding-packet.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; email_sent: boolean };
    expect(packetMd).toContain("Reputation Essentials");
    expect(packetHtml).toContain("Maya Chen");
    expect(packetStatus.status).toBe("waiting");
    expect(packetStatus.ready_to_send).toBe(false);
    expect(packetStatus.email_sent).toBe(false);

    const reportMd = readFileSync(join(dir, "op_cli_pov", "pov-report.md"), "utf8");
    const reportHtml = readFileSync(join(dir, "op_cli_pov", "pov-report.html"), "utf8");
    const reportStatus = JSON.parse(
      readFileSync(join(dir, "op_cli_pov", "pov-report.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; message_sent: boolean };
    expect(reportMd).toContain("99.91%");
    expect(reportHtml).toContain("harborlightbakery.example");
    expect(reportStatus.status).toBe("waiting");
    expect(reportStatus.ready_to_send).toBe(false);
    expect(reportStatus.message_sent).toBe(false);

    expect(
      await runOperatorCli([
        "generate-onboarding",
        "--input",
        onboardingPath,
        "--out-dir",
        dir,
        "--approve-local",
      ]),
    ).toBe(0);
    const approved = JSON.parse(
      readFileSync(join(dir, "op_cli_onboard", "onboarding-packet.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; email_sent: boolean };
    expect(approved.status).toBe("ready_to_send");
    expect(approved.ready_to_send).toBe(true);
    expect(approved.email_sent).toBe(false);
  });

  it("returns a non-zero exit when required CLI input fields are missing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-client-ops-bad-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "bad.json");
    writeFileSync(inputPath, JSON.stringify({ operation_ref: "op_cli_bad" }));
    expect(
      await runOperatorCli([
        "generate-onboarding",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(1);
  });
});
