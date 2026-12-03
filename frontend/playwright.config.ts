import { defineConfig } from "@playwright/test";
import { ADMIN_PASSWORD, ADMIN_USERNAME, PANEL_ORIGIN, PANEL_PATH } from "./e2e/constants";

const baseURL = `${PANEL_ORIGIN}${PANEL_PATH}/`;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? "github" : "list",
  timeout: 30_000,
  expect: {
    timeout: 10_000,
  },
  use: {
    baseURL,
    browserName: "chromium",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  webServer: {
    command: "python e2e/test_server.py",
    url: baseURL,
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
    env: {
      E2E_PANEL_BASE_PATH: PANEL_PATH,
      E2E_PANEL_PORT: "4173",
      E2E_ADMIN_USERNAME: ADMIN_USERNAME,
      E2E_ADMIN_PASSWORD: ADMIN_PASSWORD,
    },
  },
});
