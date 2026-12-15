import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end test of the full stack (lab + collector + dashboard).
 * Start the stack first (docker compose up, or the local dev commands of the README),
 * then: E2E_BASE_URL=http://127.0.0.1:8080 E2E_PASSWORD=... npm run e2e
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://127.0.0.1:4173",
    viewport: { width: 1280, height: 860 },
    trace: "retain-on-failure",
    video: process.env.E2E_VIDEO ? "on" : "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 860 } } }],
});
