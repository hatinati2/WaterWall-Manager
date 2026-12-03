import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { ADMIN_PASSWORD, ADMIN_USERNAME, PANEL_PATH } from "./constants";

const browserErrors = new WeakMap<Page, string[]>();

test.beforeEach(async ({ page }) => {
  const errors: string[] = [];
  browserErrors.set(page, errors);
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(`console: ${message.text()}`);
  });
  page.on("pageerror", (error) => errors.push(`uncaught: ${error.message}`));
  await page.goto("/");
});

test.afterEach(async ({ page }) => {
  const errors = browserErrors.get(page) ?? [];
  expect(errors, `Browser console/runtime errors:\n${errors.join("\n")}`).toEqual([]);
});

async function signIn(page: Page): Promise<void> {
  await page.getByLabel("Username").fill(ADMIN_USERNAME);
  await page.getByLabel("Password").fill(ADMIN_PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

test("installer-provisioned login, session and CSRF protection, and logout", async ({ page }) => {
  await expect(
    page.getByText("Sign in with the administrator account created during installation."),
  ).toBeVisible();

  const protectedBeforeLogin = await page.evaluate(async (panelPath) => {
    const response = await fetch(`${panelPath}/api/catalog/nodes?page_size=10`, {
      credentials: "same-origin",
    });
    return response.status;
  }, PANEL_PATH);
  expect(protectedBeforeLogin).toBe(401);

  await signIn(page);
  await expect(page.getByText("Online", { exact: true })).toBeVisible();

  const mutationWithoutCsrf = await page.evaluate(async (panelPath) => {
    const response = await fetch(`${panelPath}/api/validate/config`, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nodes: [] }),
    });
    return response.status;
  }, PANEL_PATH);
  expect(mutationWithoutCsrf).toBe(403);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();

  const authState = await page.evaluate(async (panelPath) => {
    const response = await fetch(`${panelPath}/api/auth/status`, {
      credentials: "same-origin",
    });
    return response.json();
  }, PANEL_PATH);
  expect(authState).toMatchObject({ configured: true, authenticated: false });

  const protectedAfterLogout = await page.evaluate(async (panelPath) => {
    const response = await fetch(`${panelPath}/api/catalog/nodes?page_size=10`, {
      credentials: "same-origin",
    });
    return response.status;
  }, PANEL_PATH);
  expect(protectedAfterLogout).toBe(401);
});

test("production SPA loads below a panel path, searches catalog, validates config, and navigates", async ({
  page,
}) => {
  await signIn(page);

  await page.getByRole("button", { name: "Node Catalog" }).click();
  const schemaCard = page.locator(".node-card").filter({
    has: page.locator(".schema-open-button"),
  }).first();
  await expect(schemaCard).toBeVisible();

  const nodeName = await schemaCard.locator(".node-card-top strong").innerText();
  await page.getByLabel("Search node catalog").fill(nodeName);
  await expect(page.locator(".node-card").filter({ hasText: nodeName }).first()).toBeVisible();
  await page.locator(".node-card").filter({ hasText: nodeName }).first()
    .getByRole("button", { name: "Inspect fields and JSON" }).click();
  await expect(page.locator(".node-schema-workbench h2")).toHaveText(nodeName);

  await page.getByRole("button", { name: "Tunnel Builder" }).click();
  await expect(page.getByLabel("WaterWall config graph editor")).toBeVisible();
  await page.getByRole("button", { name: "Validate graph" }).click();
  await expect(page.locator(".validation-state").first()).toBeVisible();

  const views = [
    ["Dashboard", "Overview"],
    ["Servers", "Servers"],
    ["Core Settings", "Core Settings"],
    ["Monitoring & Logs", "Monitoring & Logs"],
    ["Backups", "Backups"],
  ] as const;
  for (const [navigationLabel, heading] of views) {
    await page.getByRole("button", { name: navigationLabel }).click();
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  }
});

test("Agent registry renders local fixture data without enabling remote transport", async ({ page }) => {
  await signIn(page);

  await page.route("**/api/agents", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        agents: [
          {
            agent_id: "browser-smoke-agent",
            manager_id: "browser-smoke-manager",
            fingerprint: "sha256:0123456789abcdef0123456789abcdef",
            display_name: "Browser Smoke Agent",
            status: "pending_approval",
            created_at: Math.floor(Date.now() / 1000),
            approved_at: null,
            revoked_at: null,
          },
        ],
      }),
    });
  });

  await page.getByRole("button", { name: "Servers" }).click();
  await expect(page.getByText("Browser Smoke Agent", { exact: true })).toBeVisible();
  await expect(page.locator(".agent-card .agent-status")).toHaveText("Pending approval");
  await expect(page.locator(".agent-transport-note").getByText("Transport not enabled.", { exact: true })).toBeVisible();

  const invitationRequest = page.waitForRequest(
    (request) =>
      request.method() === "POST" && request.url().endsWith("/api/agents/pairing-invitations"),
  );
  await page.getByRole("button", { name: "Create invitation" }).click();
  const request = await invitationRequest;
  expect(request.headers()["x-csrf-token"]).toBeTruthy();
  await expect(page.getByLabel("One-time pairing token")).toHaveValue(/\S+/);
});
