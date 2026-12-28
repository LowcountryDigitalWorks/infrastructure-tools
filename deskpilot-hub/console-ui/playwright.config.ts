import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 60000,
  use: {
    baseURL: process.env.DESKPILOT_BASE_URL || "http://127.0.0.1:8787",
    trace: "off",
    launchOptions: {
      args: ["--unsafely-treat-insecure-origin-as-secure=http://127.0.0.1:8787"],
    },
  },
});
