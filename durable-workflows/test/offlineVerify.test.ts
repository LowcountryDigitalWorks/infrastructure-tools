import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("offline verification script", () => {
  it("runs wrangler dry-run and local D1/SQLite migration checks without credentials", () => {
    const result = spawnSync("node", ["scripts/verify-offline.mjs"], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        CLOUDFLARE_API_TOKEN: "",
        CF_API_TOKEN: "",
        CLOUDFLARE_ACCOUNT_ID: "",
        WRANGLER_SEND_METRICS: "false",
      },
    });
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain(
      "verify-offline: wrangler dry-run and D1/SQLite migrations passed",
    );
  }, 60_000);
});
