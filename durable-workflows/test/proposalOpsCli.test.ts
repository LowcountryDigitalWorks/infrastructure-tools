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

describe("proposal-ops CLI", () => {
  it("round-trips Formaloo/JSON input into proposal markdown, SOW markdown, and print HTML", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-proposal-ops-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "proposal.json");
    writeFileSync(
      inputPath,
      JSON.stringify({
        event_type: "form_submit",
        slug: "row_cli_proposal",
        data: { Shq0yQ48: "op_cli_proposal" },
        readable_data: {
          "Client name": "Harbor Light Bakery",
          "Contact name": "Maya Chen",
          Package: "reputation-essentials",
          Summary: "Stand up review monitoring.",
          "Start date": "2027-01-06",
          "Target date": "2027-02-03",
        },
      }),
    );

    expect(
      await runOperatorCli([
        "generate-proposal",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(0);

    const proposalMd = readFileSync(join(dir, "op_cli_proposal", "proposal.md"), "utf8");
    const sowMd = readFileSync(join(dir, "op_cli_proposal", "sow.md"), "utf8");
    const html = readFileSync(join(dir, "op_cli_proposal", "proposal-sow.html"), "utf8");
    const status = JSON.parse(
      readFileSync(join(dir, "op_cli_proposal", "proposal-sow.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; email_sent: boolean };
    expect(proposalMd).toContain("Reputation Essentials");
    expect(proposalMd).toContain("Pricing requires current LDW commercial confirmation");
    expect(sowMd).toContain("[REVIEW BEFORE SIGNATURE]");
    expect(html).toContain("Maya Chen");
    expect(status.status).toBe("waiting");
    expect(status.ready_to_send).toBe(false);
    expect(status.email_sent).toBe(false);

    expect(
      await runOperatorCli([
        "generate-proposal",
        "--input",
        inputPath,
        "--out-dir",
        dir,
        "--approve-local",
      ]),
    ).toBe(0);
    const approved = JSON.parse(
      readFileSync(join(dir, "op_cli_proposal", "proposal-sow.status.json"), "utf8"),
    ) as { status: string; ready_to_send: boolean; email_sent: boolean };
    expect(approved.status).toBe("ready_to_send");
    expect(approved.ready_to_send).toBe(true);
    expect(approved.email_sent).toBe(false);
  });

  it("returns a non-zero exit when required CLI input fields are missing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ldw-proposal-ops-bad-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "bad.json");
    writeFileSync(inputPath, JSON.stringify({ operation_ref: "op_cli_bad" }));
    expect(
      await runOperatorCli([
        "generate-proposal",
        "--input",
        inputPath,
        "--out-dir",
        dir,
      ]),
    ).toBe(1);
  });
});
