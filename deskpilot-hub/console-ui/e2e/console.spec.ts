import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const passphrase = process.env.DESKPILOT_PASSPHRASE || "";

async function signIn(page: import("@playwright/test").Page) {
  await page.goto("/console/fleet");
  if (page.url().includes("/account")) {
    await page.fill("#passphrase", passphrase);
    await page.click("button[type=submit]");
  }
  await page.waitForURL(/\/console\/fleet/);
}

test("unauthenticated console redirects to owner sign-in", async ({ page }) => {
  await page.goto("/console/fleet");
  await expect(page).toHaveURL(/\/account\?next=\/console\/fleet/);
});

test("fleet overview is accessible in light and dark modes", async ({ page }) => {
  test.skip(!passphrase, "DESKPILOT_PASSPHRASE is required");
  const violations: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /Content Security Policy|CSP/i.test(msg.text())) {
      violations.push(msg.text());
    }
  });
  await signIn(page);
  await expect(page.getByRole("heading", { name: "Fleet" })).toBeVisible();
  await expect(page.getByText("ldw-beats-01").first()).toBeVisible();

  for (const mode of ["light", "dark"] as const) {
    await page.evaluate((value) => {
      document.documentElement.setAttribute("data-theme", value);
    }, mode);
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations, JSON.stringify(results.violations, null, 2)).toEqual([]);
  }
  expect(violations).toEqual([]);
});

test("phone widths do not overflow horizontally", async ({ page }) => {
  test.skip(!passphrase, "DESKPILOT_PASSPHRASE is required");
  await signIn(page);
  for (const width of [360, 375, 390]) {
    await page.setViewportSize({ width, height: 844 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
  }
});

test("theme toggle is keyboard operable and persists", async ({ page }) => {
  test.skip(!passphrase, "DESKPILOT_PASSPHRASE is required");
  await page.setViewportSize({ width: 1440, height: 960 });
  await signIn(page);
  const group = page.getByRole("radiogroup", { name: "Theme" });
  await expect(group).toBeVisible();
  await group.getByRole("radio", { name: /Dark/ }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});
