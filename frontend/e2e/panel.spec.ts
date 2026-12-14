import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { ADMIN_PASSWORD, ADMIN_USERNAME, PANEL_ORIGIN, PANEL_PATH } from "./constants";

const browserErrors = new WeakMap<Page, string[]>();
const expectedHttpFailures = new WeakMap<Page, Set<string>>();

test.beforeEach(async ({ page }) => {
  const errors: string[] = [];
  browserErrors.set(page, errors);
  expectedHttpFailures.set(page, new Set());
  await page.route("**/api/runtime/network-metrics/sample", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "unavailable",
        available: false,
        host_configuration_changed: false,
        history_persisted: false,
        sampled_at: 1800000000,
        interfaces: [],
        history: [],
        history_count: 0,
        history_limit: 60,
        retention_seconds: 86400,
        warnings: ["No network counter table in this test fixture."],
      },
    });
  });
  await page.route("**/api/core/tunnels", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        mode: "empty",
        items: [],
        total: 0,
        previous_generation_available: false,
      },
    });
  });
  page.on("console", (message) => {
    // Chromium also emits this generic console line for non-2xx HTTP responses.
    // HTTP failures are asserted through the response event below instead.
    if (
      message.type() === "error" &&
      !message.text().startsWith("Failed to load resource:")
    ) {
      errors.push(`console: ${message.text()}`);
    }
  });
  page.on("pageerror", (error) => errors.push(`uncaught: ${error.message}`));
  page.on("requestfailed", (request) => {
    errors.push(`request failed: ${request.method()} ${request.url()} (${request.failure()?.errorText ?? "unknown"})`);
  });
  page.on("response", (response) => {
    if (response.status() < 400) return;
    const url = new URL(response.url());
    const allowed = [...(expectedHttpFailures.get(page) ?? [])].some((entry) => {
      const separator = entry.lastIndexOf(":");
      const expectedPath = entry.slice(0, separator);
      const expectedStatus = Number(entry.slice(separator + 1));
      if (expectedStatus !== response.status()) return false;
      const wildcard = expectedPath.indexOf("*");
      if (wildcard < 0) return expectedPath === url.pathname;
      return (
        url.pathname.startsWith(expectedPath.slice(0, wildcard)) &&
        url.pathname.endsWith(expectedPath.slice(wildcard + 1))
      );
    });
    if (!allowed) {
      errors.push(`unexpected HTTP ${response.status()}: ${url.pathname}`);
    }
  });
  await page.goto("./");
});

function allowExpectedHttpFailure(page: Page, apiPath: string, status: number): void {
  expectedHttpFailures.get(page)?.add(`${PANEL_PATH}${apiPath}:${status}`);
}

test.afterEach(async ({ page }) => {
  const errors = browserErrors.get(page) ?? [];
  expect(errors, `Browser console/runtime errors:\n${errors.join("\n")}`).toEqual([]);
});

async function navigate(page: Page, label: string): Promise<void> {
  await page.locator("nav").getByRole("button", { name: label, exact: true }).click();
}

async function openTcpTunnelFamily(page: Page): Promise<void> {
  await page.getByRole("button", { name: /TCP service forwarding/ }).click();
  await expect(page.locator(".modular-builder")).toBeVisible();
}

async function openAdvancedTunnelTools(page: Page): Promise<void> {
  await page.getByRole("button", { name: /Custom graph/ }).click();
  const section = page.locator("details.advanced-tunnel-tools");
  await expect(section).toHaveAttribute("open", "");
}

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

  const protectedBeforeLogin = await page.request.get(
    `${PANEL_ORIGIN}${PANEL_PATH}/api/catalog/nodes?page_size=10`,
  );
  expect(protectedBeforeLogin.status()).toBe(401);

  await signIn(page);
  await expect(page.getByText("Online", { exact: true })).toBeVisible();

  const mutationWithoutCsrf = await page.request.post(
    `${PANEL_ORIGIN}${PANEL_PATH}/api/validate/config`,
    { data: { nodes: [] } },
  );
  expect(mutationWithoutCsrf.status()).toBe(403);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();

  const authStateResponse = await page.request.get(`${PANEL_ORIGIN}${PANEL_PATH}/api/auth/status`);
  expect(await authStateResponse.json()).toMatchObject({ configured: true, authenticated: false });

  const protectedAfterLogout = await page.request.get(
    `${PANEL_ORIGIN}${PANEL_PATH}/api/catalog/nodes?page_size=10`,
  );
  expect(protectedAfterLogout.status()).toBe(401);
});

test("production SPA loads below a panel path, searches catalog, validates config, and navigates", async ({
  page,
}) => {
  await signIn(page);

  await navigate(page, "Node Catalog");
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

  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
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
    await navigate(page, navigationLabel);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  }
});

test("Tunnel Builder starts with a plain-language family choice and opens the matching local proxy template", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");

  await expect(page.getByRole("heading", { name: "What do you want to connect?" })).toBeVisible();
  await expect(page.locator(".modular-builder")).toHaveCount(0);
  await expect(page.locator(".local-proxy-builder")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Quick encrypted TCP tunnel" })).toHaveCount(0);

  await page.getByRole("button", { name: /Application proxy/ }).click();
  await expect(page.locator(".tunnel-family-selection")).toContainText("Local application proxy selected.");
  await expect(page.locator(".local-proxy-builder")).toBeVisible();
  await expect(page.locator(".advanced-tunnel-tools")).not.toHaveAttribute("open", "");
  await expect(page.locator(".modular-builder")).toHaveCount(0);

  await page.getByRole("button", { name: /TCP service forwarding/ }).click();
  await expect(page.locator(".modular-builder")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Quick encrypted TCP tunnel" })).toBeVisible();
});

test("Local proxy templates generate only schema-valid loopback SOCKS5 and HTTP graphs", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/config", async (route) => {
    submitted.push(route.request().postDataJSON() as Record<string, unknown>);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        valid: true,
        errors: [],
        warnings: [],
        schema_nodes_checked: 3,
        runtime_validation_required: true,
      }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();

  const proxy = page.locator(".local-proxy-builder");
  await expect(proxy.getByLabel("Local proxy type")).toHaveValue("socks5");
  await expect(proxy.getByLabel("Local proxy port")).toHaveValue("1080");
  await proxy.getByRole("button", { name: "Validate and generate config" }).click();
  await expect(proxy.getByText("Config graph is valid")).toBeVisible();
  const socksDownload = page.waitForEvent("download");
  await proxy.getByRole("button", { name: "Download SOCKS5 config" }).click();
  expect((await socksDownload).suggestedFilename()).toBe("waterwall-local-socks5.json");

  const socks = submitted[0] as { nodes?: Array<Record<string, unknown>> };
  expect(socks.nodes?.map((node) => node.type)).toEqual(["TcpUdpListener", "Socks5Server", "TcpUdpConnector"]);
  expect(socks.nodes?.[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 },
    next: "socks5-server",
  });
  expect(socks.nodes?.[1]).toMatchObject({
    settings: { "no-auth": true, connect: true, udp: true, ipv4: "127.0.0.1" },
    next: "direct-out",
  });
  expect(socks.nodes?.[2]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port" },
  });

  await proxy.getByLabel("Local proxy type").selectOption("http");
  await expect(proxy.getByLabel("Local proxy port")).toHaveValue("8080");
  await proxy.getByRole("button", { name: "Validate and generate config" }).click();
  await expect(proxy.getByText("Config graph is valid")).toBeVisible();
  const http = submitted[1] as { nodes?: Array<Record<string, unknown>> };
  expect(http.nodes?.map((node) => node.type)).toEqual(["TcpListener", "HttpProxyServer", "TcpConnector"]);
  expect(http.nodes?.[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8080 },
    next: "http-proxy-server",
  });
  expect(http.nodes?.[1]).toMatchObject({ settings: { "no-auth": true }, next: "direct-out" });
  expect(http.nodes?.[2]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port" },
  });
});

test("Remote VLESS over TLS builds a SOCKS5 TCP/UDP exit with paired Client and Server configs", async ({ page }) => {
  const submitted: Array<{
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as typeof submitted[number];
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 2,
        pair_checks: [
          {
            client_node: "vless",
            server_node: "vless",
            checks: [
              "VlessClient UUID membership in VlessServer local authentication entries",
              "VlessClient command selection versus VlessServer connect/udp flags",
            ],
          },
          {
            client_node: "tls",
            server_node: "tls",
            checks: [
              "TlsClient SNI matches TlsServer SNI filter",
              "TlsClient certificate verification enabled",
            ],
          },
        ],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the VLESS/TLS peer relationships passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();
  await page.getByRole("button", { name: "Show remote VLESS / TLS setup" }).click();

  const builder = page.locator(".vless-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "VLESS remote exit over TLS" })).toBeVisible();
  await expect(builder.getByLabel("Server TCP/TLS port")).toHaveValue("443");
  await expect(builder.getByLabel("Local SOCKS5 port")).toHaveValue("1080");
  await expect(builder).toContainText("does not encrypt traffic");
  await expect(builder).toContainText("fixed to 127.0.0.1");

  const uuidField = builder.getByLabel("Shared VLESS UUID");
  const generatedUuid = await uuidField.inputValue();
  expect(generatedUuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);

  await builder.getByLabel("Remote VLESS Server address").fill("198.51.100.20");
  await builder.getByLabel("TLS SNI / certificate hostname").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both VLESS endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("VlessClient command selection versus VlessServer connect/udp flags");
  await expect(builder).toContainText("TlsClient certificate verification enabled");

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "vless", server_node: "vless" },
    { client_node: "tls", server_node: "tls" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpUdpListener", "Socks5Server", "VlessClient", "TlsClient", "TcpConnector",
  ]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 },
    next: "socks",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { "no-auth": true, connect: true, udp: true, ipv4: "127.0.0.1" },
    next: "vless",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: {
      uuid: generatedUuid,
      address: "dest_context->address",
      port: "dest_context->port",
      protocol: "dest_context->protocol",
      "dns-behaviour": { resolve: false },
    },
    next: "tls",
  });
  expect(request.client_config.nodes[3]).toMatchObject({
    settings: { sni: "tunnel.example.test", verify: true },
    next: "server",
  });
  expect(request.client_config.nodes[4]).toMatchObject({
    settings: { address: "198.51.100.20", port: 443 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "VlessServer", "TcpUdpConnector",
  ]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 443 },
    next: "tls",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: {
      "cert-file": "/etc/waterwall/fullchain.pem",
      "key-file": "/etc/waterwall/privkey.pem",
    },
    next: "vless",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { uuid: generatedUuid, connect: true, udp: true },
    next: "outbound",
  });
  expect(request.server_config.nodes[3]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port" },
  });
  expect(JSON.stringify(request.client_config)).not.toContain("/etc/waterwall/privkey.pem");

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-vless-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-vless-server.json");
});

test("guided VLESS template creates and imports a Client-only code without Core mutation", async ({ page }) => {
  const savedDesigns: Array<Record<string, unknown>> = [];
  const code = "WWM-TEMPLATE1:mock-guided-vless-client-code";
  const importedConfig = {
    name: "received-vless-client",
    author: "waterwall-manager",
    "config-version": 1,
    nodes: [
      { name: "local-entry", type: "TcpUdpListener", settings: { address: "127.0.0.1", port: 1080 }, next: "socks" },
      { name: "socks", type: "Socks5Server", settings: { "no-auth": true, connect: true, udp: true }, next: "vless" },
      { name: "vless", type: "VlessClient", settings: { uuid: "00000000-0000-4000-8000-000000000001" }, next: "tls" },
      { name: "tls", type: "TlsClient", settings: { sni: "tunnel.example.test", verify: true }, next: "server" },
      { name: "server", type: "TcpConnector", settings: { address: "198.51.100.20", port: 443 } },
    ],
  };
  const coreMutations: string[] = [];
  page.on("request", (request) => {
    if (/\/api\/(core\/|core\?|deploy|deployment|tunnel\/register)/i.test(new URL(request.url()).pathname)) {
      if (!["GET", "HEAD"].includes(request.method())) coreMutations.push(request.url());
    }
  });
  await page.route("**/api/tunnels", async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: { items: [], total: 0 },
      });
      return;
    }
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    savedDesigns.push(body);
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      json: {
        saved: true,
        tunnel: {
          tunnel_id: "00000000-0000-4000-8000-000000000901",
          name: "Remote VLESS over TLS",
          local_role: "server",
          status: "draft",
        },
      },
    });
  });
  await page.route("**/api/tunnel-bundle/template/export", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ draft_id: "00000000-0000-4000-8000-000000000901" });
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        code,
        expires_in_seconds: 300,
        message: "Client-only endpoint code created.",
        security_note: "Base64URL is not encryption; the declared expiry is not tamper-proof.",
      },
    });
  });
  await page.route("**/api/tunnel-bundle/template/import", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ code });
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      json: {
        imported: true,
        endpoint_draft: {
          endpoint_id: "00000000-0000-4000-8000-000000000902",
          name: "Received VLESS endpoint",
          local_role: "client",
          status: "draft",
        },
        message: "Only the Client endpoint was stored as a local draft.",
      },
    });
  });
  await page.route("**/api/tunnel-endpoints/00000000-0000-4000-8000-000000000902", async (route) => {
    expect(route.request().method()).toBe("GET");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        endpoint_id: "00000000-0000-4000-8000-000000000902",
        name: "Received VLESS endpoint",
        local_role: "client",
        status: "draft",
        config: importedConfig,
      },
    });
  });
  await page.route("**/api/validate/pair", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 2,
        pair_checks: [],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both VLESS endpoint graphs passed static pair validation.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();
  await page.getByRole("button", { name: "Show remote VLESS / TLS setup" }).click();
  const builder = page.locator(".vless-builder");
  const importField = builder.getByLabel("WWM-TEMPLATE1 import code");
  await expect(importField).toBeVisible();
  await expect(builder.getByRole("button", { name: "Create Client-only code" })).toBeDisabled();

  await builder.getByLabel("Remote VLESS Server address").fill("198.51.100.20");
  await builder.getByLabel("TLS SNI / certificate hostname").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both VLESS endpoint graphs are valid")).toBeVisible();
  await builder.getByRole("button", { name: "Create Client-only code" }).click();
  await expect(builder.getByLabel("Generated WWM-TEMPLATE1 code")).toHaveValue(code);
  expect(savedDesigns).toHaveLength(1);
  expect(savedDesigns[0]).toMatchObject({ name: "Remote VLESS over TLS", local_role: "server" });
  expect(savedDesigns[0]).toHaveProperty("design.client_config.nodes");
  expect(savedDesigns[0]).toHaveProperty("design.server_config.nodes");
  await expect(builder).toContainText("declared expiry is not tamper-proof");

  await importField.fill(code);
  await builder.getByRole("button", { name: "Validate and import Client endpoint" }).click();
  await expect(builder).toContainText("Imported local Client draft: Received VLESS endpoint (5 nodes)");
  const importedDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download imported Client config" }).click();
  expect((await importedDownload).suggestedFilename()).toBe("waterwall-received-vless-endpoint-client.json");
  expect(coreMutations).toEqual([]);
});



test("Remote VMess over TLS builds a SOCKS5 TCP/UDP exit with paired Client and Server configs", async ({ page }) => {
  const submitted: Array<{
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as typeof submitted[number]);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 2,
        pair_checks: [
          { client_node: "vmess", server_node: "vmess", checks: [
            "VMess client UUIDv5/UUID identity is present in local server credentials",
            "VmessClient TCP/UDP command selection versus VmessServer connect/udp flags",
            "VMess client body-security mode is allowed by the server",
          ] },
          { client_node: "tls", server_node: "tls", checks: [
            "TlsServer accepts any Client SNI",
            "TLS ALPN intersection includes http/1.1",
          ] },
        ],
        errors: [],
        warnings: [{ path: "pairs[0].client.next", message: "TLS preserves the VMess byte-stream carrier." }],
        runtime_validation_required: true,
        message: "Both config graphs and the VMess/TLS peer relationships passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();
  await page.getByRole("button", { name: "Show remote VMess / TLS setup" }).click();

  const builder = page.locator(".vmess-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "VMess remote exit over TLS" })).toBeVisible();
  await expect(builder.getByLabel("Server TCP/TLS port")).toHaveValue("443");
  await expect(builder.getByLabel("Local SOCKS5 port")).toHaveValue("1080");
  await expect(builder).toContainText("AES-128-GCM");
  await expect(builder).toContainText("clocks synchronized");
  await expect(builder).toContainText("fixed to 127.0.0.1");

  const uuidField = builder.getByLabel("Shared VMess UUID");
  const generatedUuid = await uuidField.inputValue();
  expect(generatedUuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);

  await builder.getByLabel("Remote VMess Server address").fill("198.51.100.20");
  await builder.getByLabel("TLS SNI / certificate hostname").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both VMess endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("VMess client body-security mode is allowed by the server");

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "vmess", server_node: "vmess" },
    { client_node: "tls", server_node: "tls" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpUdpListener", "Socks5Server", "VmessClient", "TlsClient", "TcpConnector",
  ]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 }, next: "socks",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { "no-auth": true, connect: true, udp: true, ipv4: "127.0.0.1" }, next: "vmess",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: {
      uuid: generatedUuid, address: "dest_context->address", port: "dest_context->port",
      protocol: "dest_context->protocol", security: "aes-128-gcm",
      "dns-behaviour": { resolve: false },
    },
    next: "tls",
  });
  expect(request.client_config.nodes[3]).toMatchObject({
    settings: { sni: "tunnel.example.test", verify: true }, next: "server",
  });
  expect(request.client_config.nodes[4]).toMatchObject({
    settings: { address: "198.51.100.20", port: 443 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "VmessServer", "TcpUdpConnector",
  ]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 443 }, next: "tls",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: {
      "cert-file": "/etc/waterwall/fullchain.pem", "key-file": "/etc/waterwall/privkey.pem",
    },
    next: "vmess",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { uuid: generatedUuid, connect: true, udp: true }, next: "outbound",
  });
  expect(request.server_config.nodes[3]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port" },
  });
  expect(JSON.stringify(request.client_config)).not.toContain("/etc/waterwall/privkey.pem");

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-vmess-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-vmess-server.json");
});


test("Remote Trojan over TLS builds a SOCKS5 TCP/UDP exit with paired Client and Server configs", async ({ page }) => {
  const submitted: Array<{
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as typeof submitted[number]);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 2,
        pair_checks: [
          { client_node: "trojan", server_node: "trojan", checks: [
            "TrojanClient SHA224 password membership in TrojanServer local password entries",
            "TrojanClient command selection versus TrojanServer connect/udp flags",
          ] },
          { client_node: "tls", server_node: "tls", checks: [
            "TlsServer accepts any Client SNI",
            "TLS ALPN intersection includes http/1.1",
          ] },
        ],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the Trojan/TLS peer relationships passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();
  await page.getByRole("button", { name: "Show remote Trojan / TLS setup" }).click();

  const builder = page.locator(".trojan-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "Trojan remote exit over TLS" })).toBeVisible();
  await expect(builder.getByLabel("Server TCP/TLS port")).toHaveValue("443");
  await expect(builder.getByLabel("Local SOCKS5 port")).toHaveValue("1080");
  await expect(builder).toContainText("Trojan does not encrypt traffic by itself");
  await expect(builder).toContainText("fixed to 127.0.0.1");

  const passwordField = builder.getByLabel("Shared Trojan password");
  const generatedPassword = await passwordField.inputValue();
  expect(generatedPassword).toMatch(/^[0-9a-f]{64}$/);

  await builder.getByLabel("Remote Trojan Server address").fill("198.51.100.20");
  await builder.getByLabel("TLS SNI / certificate hostname").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both Trojan endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("TrojanClient SHA224 password membership in TrojanServer local password entries");

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "trojan", server_node: "trojan" },
    { client_node: "tls", server_node: "tls" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpUdpListener", "Socks5Server", "TrojanClient", "TlsClient", "TcpConnector",
  ]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 }, next: "socks",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { "no-auth": true, connect: true, udp: true, ipv4: "127.0.0.1" }, next: "trojan",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: {
      password: generatedPassword, address: "dest_context->address", port: "dest_context->port",
      protocol: "dest_context->protocol", "dns-behaviour": { resolve: false },
    },
    next: "tls",
  });
  expect(request.client_config.nodes[3]).toMatchObject({
    settings: { sni: "tunnel.example.test", verify: true }, next: "server",
  });
  expect(request.client_config.nodes[4]).toMatchObject({
    settings: { address: "198.51.100.20", port: 443, nodelay: true },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "TrojanServer", "TcpUdpConnector",
  ]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 443, nodelay: true }, next: "tls",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: {
      "cert-file": "/etc/waterwall/fullchain.pem", "key-file": "/etc/waterwall/privkey.pem",
    }, next: "trojan",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { password: generatedPassword, connect: true, udp: true }, next: "outbound",
  });
  expect(request.server_config.nodes[3]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port", nodelay: true },
  });
  expect(JSON.stringify(request.client_config)).not.toContain("/etc/waterwall/privkey.pem");

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-trojan-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-trojan-server.json");
});

test("Datagram family provides a pair-validated QUIC-over-UDP template", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 1,
        pair_checks: [{
          client_node: "quic",
          server_node: "quic",
          checks: ["shared QUIC ALPN protocol matches (h3)"],
        }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the implemented node-pair checks passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /UDP \/ datagram traffic/ }).click();

  const builder = page.locator(".datagram-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "QUIC over UDP" })).toBeVisible();
  await expect(page.locator(".advanced-tunnel-tools")).not.toHaveAttribute("open", "");
  await expect(builder.getByLabel("Server UDP port")).toHaveValue("4433");
  await expect(builder.getByLabel("Client local TCP port")).toHaveValue("1080");

  await builder.getByLabel("Server hostname or IP").fill("edge.example.test");
  await builder.getByLabel("TLS SNI / certificate DNS name").fill("edge.example.test");
  await builder.getByLabel("Server-side destination port").fill("8443");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both QUIC endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("shared QUIC ALPN protocol matches (h3)");

  const request = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(request.pairs).toEqual([{ client_node: "quic", server_node: "quic" }]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "QuicClient", "UdpConnector"]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 },
    next: "quic",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { sni: "edge.example.test", verify: true, "ca-file": "server.crt", protocol: "h3" },
    next: "carrier",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: { address: "edge.example.test", port: 4433 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["UdpListener", "QuicServer", "TcpConnector"]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 4433 },
    next: "quic",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: { "cert-file": "server.crt", "key-file": "server.key", protocol: "h3" },
    next: "application",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8443 },
  });
  expect(JSON.stringify(request.client_config)).not.toContain("server.key");

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-quic-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-quic-server.json");
});

test("Datagram family provides a pair-validated KCP-over-UDP template with matching FEC", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 1,
        pair_checks: [{
          client_node: "kcp",
          server_node: "kcp",
          checks: [
            "shared KCP FEC data/parity shard counts match",
            "KCP peers negotiate the smaller close-drain interval (30000 ms)",
          ],
        }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the implemented node-pair checks passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /UDP \/ datagram traffic/ }).click();

  const selector = page.getByRole("group", { name: "Choose UDP transport" });
  await expect(selector).toBeVisible();
  await selector.getByRole("button", { name: "KCP over UDP" }).click();

  const builder = page.locator(".kcp-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "KCP over UDP" })).toBeVisible();
  await expect(builder).toContainText("KCP is not encryption or authentication.");
  await builder.getByLabel("Server hostname or IP").fill("edge.example.test");
  await builder.getByLabel("Server-side destination port").fill("8443");
  await builder.getByLabel("Enable KCP FEC").check();
  await expect(builder.getByLabel("FEC data shards")).toHaveValue("10");
  await expect(builder.getByLabel("FEC parity shards")).toHaveValue("3");

  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both KCP endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("shared KCP FEC data/parity shard counts match");

  const request = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(request.pairs).toEqual([{ client_node: "kcp", server_node: "kcp" }]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "KcpClient", "UdpConnector"]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 },
    next: "kcp",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { fec: true, "fec-data-shards": 10, "fec-parity-shards": 3 },
    next: "carrier",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: { address: "edge.example.test", port: 4433 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["UdpListener", "KcpServer", "TcpConnector"]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 4433 },
    next: "kcp",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: { fec: true, "fec-data-shards": 10, "fec-parity-shards": 3 },
    next: "application",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8443 },
  });

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-kcp-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-kcp-server.json");
});

test("Datagram family provides a pair-validated UDP-over-TCP template", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 1,
        pair_checks: [{
          client_node: "udp-over-tcp",
          server_node: "udp-over-tcp",
          checks: ["fixed 2-byte big-endian UDP datagram length framing"],
        }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the implemented node-pair checks passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /UDP \/ datagram traffic/ }).click();

  const selector = page.getByRole("group", { name: "Choose UDP transport" });
  await expect(selector).toBeVisible();
  await selector.getByRole("button", { name: "UDP-over-TCP" }).click();

  const builder = page.locator(".udp-over-tcp-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "UDP-over-TCP" })).toBeVisible();
  await expect(builder).toContainText("does not encrypt or authenticate");
  await expect(builder.getByLabel("Client local UDP port")).toHaveValue("5353");
  await expect(builder.getByLabel("Server TCP listener port")).toHaveValue("4433");

  await builder.getByLabel("Server hostname or IP").fill("edge.example.test");
  await builder.getByLabel("Server-side UDP destination port").fill("53");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both UDP-over-TCP endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("fixed 2-byte big-endian UDP datagram length framing");

  const request = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(request.pairs).toEqual([{ client_node: "udp-over-tcp", server_node: "udp-over-tcp" }]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["UdpListener", "UdpOverTcpClient", "TcpConnector"]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 5353 },
    next: "udp-over-tcp",
  });
  expect(request.client_config.nodes[1]).toMatchObject({ next: "tcp-carrier" });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: { address: "edge.example.test", port: 4433 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "UdpOverTcpServer", "UdpConnector"]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 4433 },
    next: "udp-over-tcp",
  });
  expect(request.server_config.nodes[1]).toMatchObject({ next: "udp-destination" });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { address: "127.0.0.1", port: 53 },
  });

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-udp-over-tcp-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-udp-over-tcp-server.json");
});

test("Datagram family provides a pair-validated ENet-over-UDP template", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 1,
        pair_checks: [{
          client_node: "enet",
          server_node: "enet",
          checks: [
            "EnetClient/EnetServer use the native ENet 1.3.18 reliable ordered channel-0 protocol",
            "each application stream uses one ENet connection over a datagram-preserving carrier",
          ],
        }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the implemented node-pair checks passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /UDP \/ datagram traffic/ }).click();

  const selector = page.getByRole("group", { name: "Choose UDP transport" });
  await expect(selector).toBeVisible();
  await selector.getByRole("button", { name: "ENet over UDP" }).click();

  const builder = page.locator(".enet-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "ENet over UDP" })).toBeVisible();
  await expect(builder).toContainText("does not encrypt or authenticate peers");
  await expect(builder.getByLabel("Server UDP port")).toHaveValue("9000");
  await expect(builder.getByLabel("Client local TCP port")).toHaveValue("8080");

  await builder.getByLabel("Server hostname or IP").fill("edge.example.test");
  await builder.getByLabel("Server-side TCP destination port").fill("8443");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both ENet endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("reliable ordered channel-0");

  const request = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(request.pairs).toEqual([{ client_node: "enet", server_node: "enet" }]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "EnetClient", "UdpConnector"]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8080 },
    next: "enet",
  });
  expect(request.client_config.nodes[1]).toMatchObject({ settings: {}, next: "carrier" });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: { address: "edge.example.test", port: 9000 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["UdpListener", "EnetServer", "TcpConnector"]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 9000 },
    next: "enet",
  });
  expect(request.server_config.nodes[1]).toMatchObject({ settings: {}, next: "application" });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8443 },
  });

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-enet-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-enet-server.json");
});

test("Datagram family provides a pair-validated GNS-over-UDP template", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 1,
        pair_checks: [{
          client_node: "gns",
          server_node: "gns",
          checks: [
            "GnsClient/GnsServer use the native GameNetworkingSockets reliable-message protocol",
            "each application stream uses one GNS connection over a datagram-preserving carrier",
            "GameNetworkingSockets does not negotiate WaterWall node settings between peers",
          ],
        }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the implemented node-pair checks passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /UDP \/ datagram traffic/ }).click();

  const selector = page.getByRole("group", { name: "Choose UDP transport" });
  await expect(selector).toBeVisible();
  await selector.getByRole("button", { name: "GNS over UDP" }).click();

  const builder = page.locator(".gns-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "GNS over UDP" })).toBeVisible();
  await expect(builder).toContainText("encrypts traffic but does not authenticate peer identity");
  await expect(builder.getByLabel("Server UDP port")).toHaveValue("9001");
  await expect(builder.getByLabel("Client local TCP port")).toHaveValue("8081");
  await expect(builder.getByLabel("Client send MTU (bytes)")).toHaveValue("1400");
  await expect(builder.getByLabel("Server send MTU (bytes)")).toHaveValue("1400");
  await expect(builder.getByLabel("Client send rate (bytes/s)")).toHaveValue("262144");
  await expect(builder.getByLabel("Server send rate (bytes/s)")).toHaveValue("262144");

  await builder.getByLabel("Server hostname or IP").fill("edge.example.test");
  await builder.getByLabel("Server-side TCP destination port").fill("8443");
  await builder.getByLabel("Client send MTU (bytes)").fill("1360");
  await builder.getByLabel("Server send MTU (bytes)").fill("1400");
  await builder.getByLabel("Client send rate (bytes/s)").fill("1048576");
  await builder.getByLabel("Server send rate (bytes/s)").fill("4194304");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both GNS endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("does not negotiate WaterWall node settings");

  const request = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(request.pairs).toEqual([{ client_node: "gns", server_node: "gns" }]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "GnsClient", "UdpConnector"]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8081 },
    next: "gns",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { "send-mtu": 1360, "send-rate": 1048576 },
    next: "carrier",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: { address: "edge.example.test", port: 9001 },
  });
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["UdpListener", "GnsServer", "TcpConnector"]);
  expect(request.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 9001 },
    next: "gns",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: { "send-mtu": 1400, "send-rate": 4194304 },
    next: "application",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { address: "127.0.0.1", port: 8443 },
  });

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-gns-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-gns-server.json");
});

test("TCP family provides pair-validated RTMP and verified RTMPS templates", async ({ page }) => {
  const submitted: Array<Record<string, unknown>> = [];
  await page.route("**/api/validate/pair", async (route) => {
    const body = route.request().postDataJSON() as {
      client_config: { nodes: Array<Record<string, unknown>> };
      server_config: { nodes: Array<Record<string, unknown>> };
      pairs: Array<Record<string, unknown>>;
    };
    submitted.push(body);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: body.pairs.length,
        pair_checks: body.pairs.map((pair) => ({
          client_node: pair.client_node,
          server_node: pair.server_node,
          checks: pair.client_node === "rtmp"
            ? ["shared RTMP application name", "shared RTMP stream name"]
            : ["TlsClient certificate verification enabled", "RTMPS TLS peer pair"],
        })),
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both config graphs and the requested RTMP/TLS peer relationships passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openTcpTunnelFamily(page);
  await page.getByRole("button", { name: "Show RTMP / RTMPS setup" }).click();

  const builder = page.locator(".rtmp-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "RTMP / RTMPS transport" })).toBeVisible();
  await expect(builder.getByRole("button", { name: "RTMPS · verified TLS" })).toHaveAttribute("aria-pressed", "true");
  await expect(builder.getByLabel("Server TCP carrier port")).toHaveValue("443");
  await expect(builder.getByLabel("RTMP URL port")).toHaveValue("443");
  await expect(builder.getByLabel("Client local TCP port")).toHaveValue("8080");
  await expect(builder.getByLabel("RTMP application name")).toHaveValue("waterwall");
  await expect(builder.getByLabel("RTMP stream name")).toHaveValue("tunnel");

  await builder.getByLabel("Server TCP carrier address").fill("203.0.113.20");
  await builder.getByLabel("RTMP URL hostname").fill("tunnel.example.test");
  await builder.getByLabel("TLS SNI / certificate hostname").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both RTMPS endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("TlsClient certificate verification enabled");
  await expect(builder).toContainText("rtmps://tunnel.example.test:443/waterwall");

  const secureRequest = submitted[0] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(secureRequest.pairs).toEqual([
    { client_node: "rtmp", server_node: "rtmp" },
    { client_node: "tls", server_node: "tls" },
  ]);
  expect(secureRequest.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "RtmpClient", "TlsClient", "TcpConnector",
  ]);
  expect(secureRequest.client_config.nodes[1]).toMatchObject({
    settings: {
      "tc-url": "rtmps://tunnel.example.test:443/waterwall",
      app: "waterwall",
      stream: "tunnel",
    },
    next: "tls",
  });
  expect(secureRequest.client_config.nodes[2]).toMatchObject({
    settings: { sni: "tunnel.example.test", verify: true, alpns: [] },
    next: "carrier",
  });
  expect(secureRequest.client_config.nodes[3]).toMatchObject({
    settings: { address: "203.0.113.20", port: 443 },
  });
  expect(secureRequest.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "RtmpServer", "TcpConnector",
  ]);
  expect(secureRequest.server_config.nodes[0]).toMatchObject({
    settings: { address: "0.0.0.0", port: 443 },
    next: "tls",
  });
  expect(secureRequest.server_config.nodes[1]).toMatchObject({
    settings: {
      "cert-file": "/etc/waterwall/fullchain.pem",
      "key-file": "/etc/waterwall/privkey.pem",
      "select-alpns": [],
    },
    next: "rtmp",
  });
  expect(secureRequest.server_config.nodes[2]).toMatchObject({
    settings: { app: "waterwall", stream: "tunnel" },
    next: "application",
  });
  const secureClientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await secureClientDownload).suggestedFilename()).toBe("waterwall-rtmps-client.json");

  await builder.getByRole("button", { name: "RTMP · plain TCP" }).click();
  await expect(builder.getByLabel("Server TCP carrier port")).toHaveValue("1935");
  await expect(builder.getByLabel("RTMP URL port")).toHaveValue("1935");
  await expect(builder).toContainText("Plain RTMP is not encrypted");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both RTMP endpoint graphs are valid")).toBeVisible();

  const plainRequest = submitted[1] as {
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  };
  expect(plainRequest.pairs).toEqual([{ client_node: "rtmp", server_node: "rtmp" }]);
  expect(plainRequest.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "RtmpClient", "TcpConnector",
  ]);
  expect(plainRequest.client_config.nodes[1]).toMatchObject({
    settings: { "tc-url": "rtmp://tunnel.example.test:1935/waterwall", app: "waterwall", stream: "tunnel" },
    next: "carrier",
  });
  expect(plainRequest.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "RtmpServer", "TcpConnector",
  ]);
  const plainServerDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await plainServerDownload).suggestedFilename()).toBe("waterwall-rtmp-server.json");
});

test("Modular Tunnel Builder generates one shared password for both Encryption nodes", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openTcpTunnelFamily(page);

  const builder = page.locator(".modular-builder");
  await expect(builder.getByRole("heading", { name: "Guided tunnel builder" })).toBeVisible();
  await builder.locator(".modular-add-control select").selectOption("EncryptionClient");
  await builder.getByRole("button", { name: "Add module" }).click();

  const encryptionCard = builder.locator(".modular-module-card").filter({ hasText: "EncryptionClient" });
  const panels = encryptionCard.locator(".modular-peer-panel");
  await expect(panels).toHaveCount(2);
  await expect(panels.nth(0).locator('input[type="checkbox"]')).toHaveCount(0);
  const clientPassword = panels.nth(0).locator('input[type="password"]');
  const serverPassword = panels.nth(1).locator('input[type="password"]');

  await encryptionCard.getByRole("button", { name: "Generate shared password" }).click();
  await expect(clientPassword).toHaveValue(/^[a-f0-9]{32}$/);
  await expect(serverPassword).toHaveValue(await clientPassword.inputValue());
});

test("Modular Tunnel Builder saves the compiled pair as a role-scoped private draft", async ({ page }) => {
  const moduleSchema = {
    type: "object",
    properties: {
      settings: {
        type: "object",
        properties: {
          password: { type: "string", minLength: 1 },
          "packet-mode": { type: "boolean", default: false },
          algorithm: { type: "string", enum: ["chacha20-poly1305"], "x-waterwall-defaults": { normal_lines: "chacha20-poly1305" } },
          salt: { type: "string", default: "waterwall-encryption" },
          "kdf-iterations": { type: "integer", default: 12000 },
          "max-frame-size": { type: "integer", default: 16356 },
        },
        required: ["password"],
      },
    },
  };
  await page.route("**/api/builder/modules", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        catalog_documentation_version: 154,
        catalog_node_count: 96,
        module_pair_count: 32,
        easy_module_count: 4,
        advanced_stream_module_count: 2,
        runtime_validation_required: true,
        scope: "linear TCP streams",
        items: [{
          client_type: "EncryptionClient",
          server_type: "EncryptionServer",
          family: "Encryption",
          description: "Authenticated encrypted stream.",
          common_placement: "Between the listener and connector.",
          documentation_url: "https://example.test/encryption",
          client_schema: moduleSchema,
          server_schema: moduleSchema,
          client_schema_status: "reference-extracted",
          server_schema_status: "reference-extracted",
          runtime_support: "must-probe-installed-build",
          composition: "easy-tcp-stream",
          composition_message: "Paired stream nodes.",
        }],
      },
    });
  });
  let compiledRequest: Record<string, unknown> | null = null;
  await page.route("**/api/build/modular", async (route) => {
    compiledRequest = route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        built: true,
        compiled: true,
        modular: true,
        message: "Both endpoint configs compiled.",
        errors: [],
        warnings: [],
        pair_manifest: [{
          client_node: "encrypt-client",
          server_node: "encrypt-server",
          client_type: "EncryptionClient",
          server_type: "EncryptionServer",
        }],
        artifacts: {
          client: {
            file_name: "waterwall-client-edge-a.json",
            config: {
              name: "client-config",
              author: "waterwall-manager",
              "config-version": 1,
              nodes: [{ name: "encrypt-client", type: "EncryptionClient", settings: { password: "same-secret" } }],
            },
          },
          server: {
            file_name: "waterwall-server-edge-b.json",
            config: {
              name: "server-config",
              author: "waterwall-manager",
              "config-version": 1,
              nodes: [{ name: "encrypt-server", type: "EncryptionServer", settings: { password: "same-secret" } }],
            },
          },
        },
        topology: { client_flow: ["TcpListener", "EncryptionClient", "TcpConnector"], server_flow: ["TcpListener", "EncryptionServer", "TcpConnector"] },
      },
    });
  });
  const expectedFingerprint = "b".repeat(64);
  let savedDraftBody: Record<string, unknown> | null = null;
  await page.route("**/api/tunnels", async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: {
          items: savedDraftBody ? [{
            tunnel_id: "00000000-0000-4000-8000-000000000123",
            name: "telegram-proxy",
            local_role: "client",
            status: "draft",
            design_sha256: expectedFingerprint,
          }] : [],
          total: savedDraftBody ? 1 : 0,
        },
      });
      return;
    }
    expect(route.request().method()).toBe("POST");
    savedDraftBody = route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      json: {
        saved: true,
        tunnel: {
          tunnel_id: "00000000-0000-4000-8000-000000000123",
          name: "telegram-proxy",
          local_role: "client",
          status: "draft",
        },
        message: "Draft saved locally. No Core configuration or service was changed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openTcpTunnelFamily(page);
  const builder = page.locator(".modular-builder");
  await builder.getByRole("button", { name: "Add module" }).click();
  const moduleCard = builder.locator(".modular-module-card").filter({ hasText: "EncryptionClient" });
  await moduleCard.getByRole("button", { name: "Generate shared password" }).click();
  const password = await moduleCard.locator(".modular-peer-panel").nth(0).locator('input[type="password"]').inputValue();
  await builder.getByLabel("Server public address").fill("91.107.144.214");
  await builder.getByRole("button", { name: "Build and validate both configs" }).click();
  await expect(builder.getByText("Both endpoint configs compiled", { exact: true })).toBeVisible();

  const buildBody = compiledRequest as { modules?: Array<{ client_settings?: Record<string, unknown>; server_settings?: Record<string, unknown> }> } | null;
  expect(buildBody?.modules?.[0]?.client_settings?.password).toBe(password);
  expect(buildBody?.modules?.[0]?.server_settings?.password).toBe(password);

  await expect(builder.getByRole("heading", { name: "Save this pair to the private tunnel library" })).toBeVisible();
  await builder.getByRole("button", { name: "Save as private draft" }).click();
  await expect(builder.getByRole("status")).toContainText(expectedFingerprint);

  const draftBody = savedDraftBody as { name?: string; local_role?: string; design?: Record<string, unknown> } | null;
  expect(draftBody?.name).toBe("telegram-proxy");
  expect(draftBody?.local_role).toBe("client");
  expect(draftBody?.design?.format).toBe("WWM-ADVANCED-GRAPH");
  expect(draftBody?.design?.version).toBe(1);
  expect(draftBody?.design?.pairs).toEqual([{ client_node: "encrypt-client", server_node: "encrypt-server" }]);
  expect(draftBody?.design?.client_config).toEqual({
    name: "client-config",
    author: "waterwall-manager",
    "config-version": 1,
    nodes: [{ name: "encrypt-client", type: "EncryptionClient", settings: { password: "same-secret" } }],
  });
});

test("Dashboard CTA opens the implemented Tunnel Builder", async ({ page }) => {
  await signIn(page);
  await expect(page.getByRole("button", { name: "Open Tunnel Builder" })).toBeVisible();
  await expect(page.locator(".module-card .planned")).toHaveCount(0);
  await page.getByRole("button", { name: "Open Tunnel Builder" }).click();
  await expect(page.getByRole("heading", { name: "What do you want to connect?" })).toBeVisible();
  await page.getByRole("button", { name: /TCP service forwarding/ }).click();
  await expect(page.getByRole("heading", { name: "Quick encrypted TCP tunnel" })).toBeVisible();
  const advancedTools = page.locator("details.advanced-tunnel-tools");
  await expect(advancedTools).toBeVisible();
  await expect(advancedTools).not.toHaveAttribute("open", "");
  await expect(page.getByRole("heading", { name: "High-level tunnel topology" })).not.toBeVisible();
});

test("Tunnel Builder explains incompatible packet and stream connections", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const editor = page.getByLabel("WaterWall config graph editor");
  await editor.fill(JSON.stringify({
    name: "typed-layer-mismatch",
    nodes: [
      {
        name: "tcp-input",
        type: "TcpListener",
        settings: { address: "127.0.0.1", port: 18080 },
        next: "packet-output",
      },
      {
        name: "packet-output",
        type: "TunDevice",
        settings: {},
      },
    ],
  }));

  await page.getByRole("button", { name: "Validate graph" }).click();
  const connection = page.locator(".graph-connection-check").filter({
    hasText: "StreamToPackets",
  });
  await expect(connection).toBeVisible();
  await expect(connection).toContainText("Incompatible");
  await expect(connection).toContainText("TcpListener outputs L4 connection (stream)");
  await expect(connection).toContainText("Recommended intermediary: StreamToPackets");
});

test("Tunnel Builder imports and exports WaterWall JSON without rewriting its text", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const original = "\uFEFF" + [
    "{",
    '  "name" : "lossless-round-trip-🧪",',
    '  "config-version": 1,',
    '  "nodes": [',
    '    {"name":"entry","type":"TcpListener","settings":{"port":8080,"address":"127.0.0.1"},"next":"tail"},',
    '    {"name":"tail","type":"TcpConnector","settings":{"address":"example.com","port":80}}',
    "  ]",
    "}",
    "",
  ].join("\n");
  const editor = page.getByLabel("WaterWall config graph editor");
  await editor.fill(original);

  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export config JSON" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("waterwall-config.json");
  const downloadPath = await download.path();
  expect(downloadPath).not.toBeNull();
  expect(await readFile(downloadPath!, "utf8")).toBe(original);

  const fileChooserPromise = page.waitForEvent("filechooser");
  await page.locator(".graph-import-control").click();
  const fileChooser = await fileChooserPromise;
  await fileChooser.setFiles({
    name: "round-trip.json",
    mimeType: "application/json",
    buffer: Buffer.from(original, "utf8"),
  });
  await expect(editor).toHaveValue(original);
  await expect(page.locator(".graph-io-status")).toContainText(
    "JSON formatting and key order were preserved.",
  );
});

test("Tunnel Builder rejects invalid imports without replacing the current draft", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const editor = page.getByLabel("WaterWall config graph editor");
  const originalDraft = await editor.inputValue();
  const fileChooserPromise = page.waitForEvent("filechooser");
  await page.locator(".graph-import-control").click();
  const fileChooser = await fileChooserPromise;
  await fileChooser.setFiles({
    name: "invalid.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"name":"broken","nodes":', "utf8"),
  });

  await expect(page.getByRole("alert")).toContainText("JSON");
  await expect(editor).toHaveValue(originalDraft);
});

test("Agent registry exposes quick one-time pairing and advanced recovery", async ({ page }) => {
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
  const invitationBundle = {
    format: "waterwall-manager-invitation",
    version: 1,
    manager_id: "browser-smoke-manager",
    token: "wwm1." + "A".repeat(43),
    created_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 600,
    listener: { host: "198.51.100.10", port: 24786, server_name: "198.51.100.10" },
    endpoint_role: "server",
  };
  await page.route("**/api/agents/pairing/connect", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({
      code: "WWM1.browser-smoke-one-time-code",
      display_name: "joining-manager",
    });
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        status: "connected",
        endpoint_role: "server",
        remote_manager_id: "browser-smoke-manager",
      }),
    });
  });
  await page.route("**/api/agents/pairing-invitations", async (route) => {
    const body = route.request().postDataJSON();
    expect(body.ttl_seconds).toBeGreaterThanOrEqual(300);
    expect(body.ttl_seconds).toBeLessThanOrEqual(600);
    expect(body.listener).toMatchObject({
      listen_host: "0.0.0.0",
      listen_port: 24786,
      endpoint_role: "server",
    });
    expect(body.listener.advertised_host).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        token: invitationBundle.token,
        manager_id: invitationBundle.manager_id,
        created_at: invitationBundle.created_at,
        expires_at: invitationBundle.expires_at,
        bundle: invitationBundle,
        code: "WWM1.browser-smoke-one-time-code",
        listener: invitationBundle.listener,
        listener_active: true,
      }),
    });
  });

  await navigate(page, "Servers");
  await expect(page.getByText("Browser Smoke Agent", { exact: true })).toBeVisible();
  await expect(page.locator(".agent-card .agent-status")).toHaveText("Pending approval");

  await page.getByLabel("Public address the other Manager can reach").fill("198.51.100.10");
  const quickCodeRequest = page.waitForRequest(
    (request) =>
      request.method() === "POST" && request.url().endsWith("/api/agents/pairing-invitations"),
  );
  await page.getByRole("button", { name: "Create one-time code" }).click();
  const quickRequest = await quickCodeRequest;
  expect(quickRequest.headers()["x-csrf-token"]).toBeTruthy();
  await expect(page.getByText("Copy this code to the other Manager")).toBeVisible();
  await expect(page.locator(".agent-quick-wizard .agent-bundle-output textarea")).toHaveValue("WWM1.browser-smoke-one-time-code");

  await page.getByLabel("This server's display name").fill("joining-manager");
  await page.getByLabel("One-time connection code").fill("WWM1.browser-smoke-one-time-code");
  const connectRequest = page.waitForRequest(
    (request) =>
      request.method() === "POST" && request.url().endsWith("/api/agents/pairing/connect"),
  );
  await page.getByRole("button", { name: "Connect securely" }).click();
  const connection = await connectRequest;
  expect(connection.headers()["x-csrf-token"]).toBeTruthy();
  await expect(page.getByRole("status")).toContainText("Secure connection established");
  await expect(page.getByRole("status")).toContainText("Server role was detected automatically");

  await page.locator("details.agent-manual-pairing > summary").click();
  const protectedTransportNote = page.locator("div.agent-transport-note");
  await expect(protectedTransportNote.getByText("Protected Agent transport.", { exact: true })).toBeVisible();
  await expect(protectedTransportNote).toContainText("Agent private keys remain local");

  const manualInvitationRequest = page.waitForRequest(
    (request) =>
      request.method() === "POST" && request.url().endsWith("/api/agents/pairing-invitations"),
  );
  await page.getByRole("button", { name: "Prepare listener and create invitation" }).click();
  const manualRequest = await manualInvitationRequest;
  expect(manualRequest.headers()["x-csrf-token"]).toBeTruthy();
  await expect(page.getByText("Copy this invitation bundle to the other Manager")).toBeVisible();
  await expect(page.locator("details.agent-manual-pairing .agent-bundle-output textarea")).toContainText("waterwall-manager-invitation");
});

test("WaterWall Core installs the latest Manager-owned binary with a simple flow", async ({ page }) => {
  let installed = false;
  let logRequests = 0;
  const statusPayload = () => ({
    installed,
    ownership: installed ? "manager_owned" : "not_installed",
    architecture: "amd64",
    version: installed ? "v1.6.2" : null,
    install_path: installed ? "/opt/waterwall-manager-core/current/Waterwall" : null,
    service: {
      unit: "waterwall-manager-core.service",
      load_state: installed ? "loaded" : "not-found",
      active_state: "inactive",
      sub_state: "dead",
      enabled: installed,
      config_ready: false,
      config_id: null,
      config_role: null,
      previous_config_available: false,
      previous_config_role: null,
      restart_required: false,
      main_pid_available: false,
    },
  });
  await page.route("**/api/core/status", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(statusPayload()),
    });
  });
  const expectedBuildSha = "a".repeat(64);
  let probeRequests = 0;
  await page.route("**/api/runtime/probe", async (route) => {
    probeRequests += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        status: "ready",
        platform: { system: "Linux", machine: "x86_64", python_platform: "linux" },
        binary: { sha256: expectedBuildSha },
        probe: { status: "success", version: "1.46.96" },
        build_fingerprint: {
          algorithm: "sha256",
          sha256: expectedBuildSha,
          version: "1.46.96",
          platform: { system: "Linux", machine: "x86_64", python_platform: "linux" },
        },
      }),
    });
  });
  await page.route("**/api/core/logs**", async (route) => {
    logRequests += 1;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ available: installed, lines: ["Core log fixture: credential=[REDACTED]"], message: null }),
    });
  });
  await page.route("**/api/core/install", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    expect(await route.request().postDataJSON()).toEqual({ version: "latest" });
    installed = true;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(statusPayload()),
    });
  });

  await signIn(page);
  await navigate(page, "WaterWall Core");
  await expect(page.getByRole("heading", { name: "موتور اجرای تونل" })).toBeVisible();
  await expect(page.getByText("Core هنوز نصب نشده است")).toBeVisible();
  await page.getByRole("button", { name: "نصب خودکار Core" }).click();
  await expect(page.getByRole("status")).toContainText("نصب شد");
  await expect(page.locator(".core-runtime-summary").getByText("v1.6.2", { exact: true })).toBeVisible();
  await expect(page.getByLabel("WaterWall Core binary SHA-256")).toHaveText(expectedBuildSha);
  const buildFingerprintCard = page.getByRole("region", { name: "WaterWall Core build fingerprint" });
  await expect(buildFingerprintCard).toContainText("نسخه: 1.46.96");
  await expect(buildFingerprintCard).toContainText("پشتیبانی مستقل هر Node");
  expect(probeRequests).toBe(1);
  await expect(page.getByText("Core نصب شده است، اما مسیر کامل ساخت و استقرار تونل در پنل هنوز آماده نیست.")).toBeVisible();
  await expect(page.locator(".core-runtime-actions")).toHaveCount(0);
  expect(logRequests).toBe(0);
  await page.getByRole("button", { name: "نمایش گزارش‌های Core" }).click();
  await expect(page.getByLabel("WaterWall Core service logs")).toContainText("credential=[REDACTED]");
  expect(logRequests).toBe(1);
});

test("WaterWall Core offers a bounded recovery action when its Manager-owned binary pointer is missing", async ({ page }) => {
  allowExpectedHttpFailure(page, "/api/core/status", 409);
  let installed = false;
  let serviceActionRequests = 0;
  const statusPayload = () => ({
    installed: true,
    ownership: "manager_owned",
    architecture: "amd64",
    version: "v1.6.2",
    install_path: "/opt/waterwall-manager-core/current/Waterwall",
    service: {
      unit: "waterwall-manager-core.service",
      load_state: "loaded",
      active_state: "inactive",
      sub_state: "dead",
      enabled: true,
      config_ready: false,
      config_id: null,
      config_role: null,
      previous_config_available: false,
      previous_config_role: null,
      restart_required: false,
      main_pid_available: false,
    },
  });
  await page.route("**/api/core/status", async (route) => {
    if (!installed) {
      await route.fulfill({
        status: 409,
        contentType: "application/json",
        json: { detail: "The Manager-owned Core binary pointer or unit is unavailable." },
      });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", json: statusPayload() });
  });
  await page.route("**/api/core/install", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    expect(await route.request().postDataJSON()).toEqual({ version: "latest" });
    installed = true;
    await route.fulfill({ status: 200, contentType: "application/json", json: statusPayload() });
  });
  await page.route("**/api/runtime/probe", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "ready",
        platform: { system: "Linux", machine: "x86_64", python_platform: "linux" },
        binary: { sha256: "a".repeat(64) },
        probe: { status: "success", version: "1.46.96" },
      },
    });
  });
  await page.route("**/api/core/service/**", async (route) => {
    serviceActionRequests += 1;
    await route.fulfill({ status: 500, contentType: "application/json", json: { detail: "Unexpected service action." } });
  });

  await signIn(page);
  await navigate(page, "WaterWall Core");
  await expect(page.getByText("وضعیت نصب قابل بررسی نیست")).toBeVisible();
  const repairButton = page.getByRole("button", { name: "بازیابی Core اختصاصی Manager" });
  await expect(repairButton).toBeVisible();
  page.once("dialog", (dialog) => {
    expect(dialog.message()).toContain("The dedicated service will be enabled but will not be started.");
    void dialog.accept();
  });
  await repairButton.click();
  await expect(page.locator(".core-runtime-summary").getByText("v1.6.2", { exact: true })).toBeVisible();
  await expect(page.locator(".core-runtime-config-gate")).toBeVisible();
  expect(serviceActionRequests).toBe(0);
});

test("invalid installer credentials show a recoverable sign-in error", async ({ page }) => {
  allowExpectedHttpFailure(page, "/api/auth/login", 401);
  await page.getByLabel("Username").fill(ADMIN_USERNAME);
  await page.getByLabel("Password").fill("incorrect-browser-smoke-password");
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByText("Invalid username or password", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
  await expect(page.getByLabel("Username")).toHaveValue(ADMIN_USERNAME);
});

test("catalog and graph validation API failures are rendered as recoverable UI errors", async ({
  page,
}) => {
  allowExpectedHttpFailure(page, "/api/catalog/nodes", 503);
  allowExpectedHttpFailure(page, "/api/validate/config", 503);
  await page.route("**/api/catalog/nodes**", async (route) => {
    await route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Catalog unavailable in browser smoke fixture." }),
    });
  });
  await page.route("**/api/validate/config", async (route) => {
    await route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Validator unavailable in browser smoke fixture." }),
    });
  });

  await signIn(page);
  await navigate(page, "Node Catalog");
  await expect(
    page.getByText("Catalog API unavailable: Catalog API returned 503", { exact: true }),
  ).toBeVisible();

  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  await page.getByRole("button", { name: "Validate graph" }).click();
  await expect(page.locator(".validation-error").getByText("Could not validate")).toBeVisible();
  await expect(page.locator(".validation-error")).toContainText("Structure validator returned 503");
});

test("Two-panel tunnel wizard exports a Server code and imports it on the independent Client panel", async ({ page }) => {
  const clientConfig = {
    name: "waterwall-topology-client",
    author: "waterwall-manager",
    "config-version": 1,
    "core-minimum-version": 0,
    nodes: [
      {
        name: "local-entry",
        type: "TcpListener",
        settings: { address: "127.0.0.1", port: 1080, nodelay: true },
        next: "encrypt-out",
      },
      {
        name: "encrypt-out",
        type: "EncryptionClient",
        settings: {
          algorithm: "chacha20-poly1305",
          password: "A".repeat(32),
          salt: "test-salt",
          "kdf-iterations": 12000,
          "packet-mode": false,
          "max-frame-size": 16356,
        },
        next: "remote-transport",
      },
      {
        name: "remote-transport",
        type: "TcpConnector",
        settings: { address: "203.0.113.20", port: 24787, nodelay: true },
      },
    ],
  };
  const serverConfig = {
    name: "waterwall-topology-server",
    author: "waterwall-manager",
    "config-version": 1,
    "core-minimum-version": 0,
    nodes: [
      {
        name: "remote-entry",
        type: "TcpListener",
        settings: { address: "0.0.0.0", port: 24787, nodelay: true },
        next: "decrypt-in",
      },
      {
        name: "decrypt-in",
        type: "EncryptionServer",
        settings: {
          algorithm: "chacha20-poly1305",
          password: "A".repeat(32),
          salt: "test-salt",
          "kdf-iterations": 12000,
          "packet-mode": false,
          "max-frame-size": 16356,
        },
        next: "local-service",
      },
      {
        name: "local-service",
        type: "TcpConnector",
        settings: { address: "127.0.0.1", port: 7589, nodelay: true },
      },
    ],
  };
  const shareCode = "WWM1:eyJmb3JtYXQiOiJ3YXRl";

  await page.route("**/api/build/topology", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        built: true,
        compiled: true,
        template: "tcp-encrypted",
        artifacts: {
          client: {
            endpoint_id: "client-endpoint",
            endpoint_label: "Client",
            file_name: "client.json",
            sha256: "a".repeat(64),
            config: clientConfig,
          },
          server: {
            endpoint_id: "server-endpoint",
            endpoint_label: "Server",
            file_name: "server.json",
            sha256: "b".repeat(64),
            config: serverConfig,
          },
        },
        pair_manifest: [{ client_node: "encrypt-out", server_node: "decrypt-in" }],
        topology: { client_flow: ["TcpListener", "EncryptionClient", "TcpConnector"], server_flow: ["TcpListener", "EncryptionServer", "TcpConnector"] },
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both tunnel endpoint configs passed compile validation.",
      }),
    });
  });

  await page.route("**/api/tunnel-bundle/export", async (route) => {
    const body = route.request().postDataJSON();
    expect(body.client_config).toEqual(clientConfig);
    expect(body.server_config).toEqual(serverConfig);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        code: shareCode,
        security_note: "Base64 is not encryption.",
      }),
    });
  });

  await page.route("**/api/core/config/register", async (route) => {
    const body = route.request().postDataJSON();
    expect(body.role).toBe("server");
    expect(body.skip_runtime_validation).toBe(true);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ registered: true, config_id: "server-local-config" }),
    });
  });

  let coreStarts = 0;
  await page.route("**/api/core/service/start", async (route) => {
    coreStarts += 1;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ service: { active_state: "active" } }),
    });
  });

  let importedBody: Record<string, unknown> | null = null;
  await page.route("**/api/core/config/import-client-bundle", async (route) => {
    importedBody = route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        imported: true,
        role: "client",
        server: { address: "203.0.113.20", port: 24787 },
        config_id: "client-local-config",
      }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openTcpTunnelFamily(page);

  await expect(page.getByRole("heading", { name: "Quick encrypted TCP tunnel" })).toBeVisible();
  await page.getByLabel("Public IP address or domain of this Server").fill("203.0.113.20");
  await page.getByRole("button", { name: "Create & start Server, generate Client code" }).click();

  await expect(page.getByLabel("Client WWM1 share code")).toHaveValue(shareCode);
  await expect(page.getByText("START REQUEST OK")).toBeVisible();
  expect(coreStarts).toBe(1);

  await page.getByRole("button", { name: "This panel is the Client (Iran)" }).click();
  await page.getByLabel("Paste Client WWM1 code").fill(shareCode);
  await page.getByRole("button", { name: "Import code & start Client" }).click();

  await expect.poll(() => importedBody).not.toBeNull();
  expect(importedBody).toEqual({
    code: shareCode,
    listen_address: "127.0.0.1",
    listen_port: 1080,
  });
  await expect(page.getByText(/Client config registered and the local Core start request succeeded/)).toBeVisible();
  expect(coreStarts).toBe(2);
});

test("Agent registry error exposes Retry and recovers after the local fixture returns", async ({
  page,
}) => {
  allowExpectedHttpFailure(page, "/api/agents", 503);
  let attempts = 0;
  await page.route("**/api/agents", async (route) => {
    attempts += 1;
    if (attempts === 1) {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Agent registry temporarily unavailable." }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ agents: [] }),
    });
  });

  await signIn(page);
  await navigate(page, "Servers");
  await expect(page.locator(".agent-error")).toContainText(
    "Agent registry temporarily unavailable.",
  );
  await page.locator(".agent-error").getByRole("button", { name: "Retry" }).click();
  await expect(page.locator(".agent-empty-state strong")).toHaveText("No Agents registered yet");
  expect(attempts).toBe(2);
});

test("Backups view creates and verifies private Manager-only archives", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Backups");

  await expect(page.getByRole("heading", { name: "Manager state backups" })).toBeVisible();
  await expect(page.getByText("These archives are not encrypted", { exact: true })).toBeVisible();
  await expect(page.getByText("Restore stays outside the web service", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Create backup" }).click();
  const backupItem = page.locator(".backup-item").first();
  await expect(backupItem).toBeVisible();
  await expect(backupItem).toContainText(/manager-\d{8}T\d{6}Z-[a-f0-9]{12}\.tar\.gz/);
  await expect(backupItem).toContainText("Not yet verified");
  await expect(backupItem.getByRole("button", { name: "Prepare restore instructions" })).toHaveCount(0);
  await expect(page.getByRole("status")).toContainText("Private backup created");

  await backupItem.getByRole("button", { name: "Verify archive" }).click();
  await expect(backupItem).toContainText("Integrity verified");
  await expect(page.getByRole("status")).toContainText("Integrity verification passed");
  await expect(backupItem.getByRole("button", { name: "Prepare restore instructions" })).toBeVisible();

  const backupId = await backupItem.locator(".backup-item-details strong").innerText();
  await backupItem.getByRole("button", { name: "Prepare restore instructions" }).click();
  const restoreGuide = page.getByRole("region", { name: "Restore instructions" });
  await expect(restoreGuide).toBeVisible();
  await expect(restoreGuide).toContainText(backupId);
  await expect(restoreGuide).toContainText("exactly inactive");
  await expect(restoreGuide.locator("pre")).toContainText(
    `/var/lib/waterwall-manager-backups/${backupId}`,
  );
  await expect(restoreGuide.locator("pre")).toContainText("--pre-restore-backup");
  await expect(restoreGuide.locator("pre")).toContainText("systemctl stop waterwall-manager.service");
  await expect(restoreGuide.locator("pre")).toContainText("systemctl start waterwall-manager.service");
  await expect(restoreGuide.getByRole("button", { name: "Run restore now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Restore", exact: true })).toHaveCount(0);
  await expect(backupItem).not.toContainText("/var/lib/");
});

test("Backups view presents create failures without hiding the page", async ({ page }) => {
  allowExpectedHttpFailure(page, "/api/backups", 503);
  await page.route("**/api/backups", async (route) => {
    if (route.request().method() === "POST") {
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Backup storage unavailable in test fixture." }),
      });
      return;
    }
    await route.continue();
  });

  await signIn(page);
  await navigate(page, "Backups");
  await page.getByRole("button", { name: "Create backup" }).click();

  await expect(page.getByRole("alert")).toContainText("Backup storage unavailable in test fixture.");
  await expect(page.getByRole("heading", { name: "Manager state backups" })).toBeVisible();
});

test("Backups view reports verification failures for an existing archive", async ({ page }) => {
  await page.route("**/api/backups/*/verify", async (route) => {
    await route.fulfill({
      status: 422,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Archive failed integrity verification in test fixture." }),
    });
  });

  await signIn(page);
  await navigate(page, "Backups");
  await page.getByRole("button", { name: "Create backup" }).click();
  const backupItem = page.locator(".backup-item").first();
  await expect(backupItem).toBeVisible();
  allowExpectedHttpFailure(page, "/api/backups/*/verify", 422);
  await backupItem.getByRole("button", { name: "Verify archive" }).click();

  await expect(page.getByRole("alert")).toContainText("Archive failed integrity verification in test fixture.");
  await expect(backupItem).toContainText("Not yet verified");
});

test("Advanced Graph Editor loads the full palette and adds nodes to both endpoint graphs", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  await expect(page.getByRole("heading", { name: "Advanced Graph Editor" })).toBeVisible();
  await expect(page.locator(".advanced-graph-count")).toContainText("96");
  await page.getByLabel("Add node").selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await expect(page.locator(".advanced-graph-node-card").first()).toContainText("TcpListener");
  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("TcpConnector");
  await page.getByRole("button", { name: "Add to Server" }).click();
  await expect(page.locator(".advanced-graph-node-card").first()).toContainText("TcpConnector");
  await page.getByRole("button", { name: /TCP service forwarding/ }).click();
  await page.locator(".modular-builder").getByRole("button", { name: "Expert settings" }).click();
  await expect(page.locator(".modular-runtime-deferred")).toContainText("archived procedures are available at the runtime-validation archive");
  const runtimeNotes = page.locator(".modular-runtime-deferred");
  await runtimeNotes.locator(":scope > summary").click();
  const archiveLink = runtimeNotes.getByRole("link", { name: "the runtime-validation archive" });
  await expect(archiveLink).toHaveAttribute("href", /\/archive\/deferred-runtime-validation-2026-12-11$/);
});


test("Advanced Graph Editor evaluates nested DomainResolver schema conditions without dropping existing values", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByRole("tab", { name: /Server graph/ }).click();
  const schemaResponse = await page.request.get(
    `${PANEL_ORIGIN}${PANEL_PATH}/api/catalog/schemas/DomainResolver`,
  );
  expect(schemaResponse.ok()).toBeTruthy();
  const schema = await schemaResponse.json() as {
    properties?: { settings?: { properties?: Record<string, unknown> } };
  };
  expect(schema.properties?.settings?.properties?.resolve).toBeDefined();

  await page.getByLabel("Add node").selectOption("DomainResolver");
  await page.getByRole("button", { name: "Add to Server" }).click();
  const domainNode = page.locator(".advanced-graph-node-card").filter({ hasText: "DomainResolver" }).last();
  await expect(domainNode).toBeVisible();
  await domainNode.click();
  await expect(domainNode).toHaveClass(/selected/);
  const nodeEditor = page.locator(".advanced-graph-node-editor");
  await expect(nodeEditor.locator(".advanced-graph-editor-head span")).toHaveText("DomainResolver");
  await expect(nodeEditor).toContainText("Reference schema loaded.");
  const settingsGrid = nodeEditor.locator(".advanced-graph-fields-grid");
  await expect(settingsGrid).toBeVisible();

  const resolve = settingsGrid.getByRole("checkbox", { name: /resolve/ });
  const mode = settingsGrid.getByRole("combobox", { name: /mode/ });
  await expect(resolve).toBeChecked();
  await expect(mode).toHaveValue('"native"');

  await mode.selectOption('"chain"');
  const servers = page.getByRole("group", { name: "servers items" });
  await expect(servers).toBeVisible();
  await expect(servers).toContainText("servers *");
  const dnsNext = settingsGrid.getByRole("textbox", { name: /dns-next/ });
  await expect(dnsNext).toBeVisible();
  await dnsNext.fill("dns-branch");

  await mode.selectOption('"direct"');
  const dnsConflict = page.getByRole("alert").filter({ hasText: "dns-next is not allowed for the selected settings" });
  await expect(dnsConflict).toBeVisible();
  await dnsConflict.getByRole("button", { name: "Remove conflicting dns-next" }).click();
  await expect(dnsConflict).toHaveCount(0);

  await resolve.uncheck();
  await expect(page.getByRole("alert").filter({ hasText: "mode is not allowed for the selected settings" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "strategy is not allowed for the selected settings" })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: "verbose is not allowed for the selected settings" })).toBeVisible();
});

test("Advanced Graph Editor renders nested arrays of objects as schema-backed peer forms", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("WireGuardServer");
  await page.getByRole("button", { name: "Add to Server" }).click();

  const peers = page.getByRole("group", { name: "peers items" });
  await expect(peers).toBeVisible();
  await peers.getByRole("button", { name: "Add item to peers" }).click();

  const firstPeer = peers.getByRole("group", { name: "peers item 1 object" });
  await expect(firstPeer.getByLabel("publickey")).toBeVisible();
  await expect(firstPeer.getByLabel("allowedips")).toBeVisible();
  await firstPeer.getByLabel("publickey").fill("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  await firstPeer.getByLabel("allowedips").fill("10.0.0.2/32");
  await expect(firstPeer.getByLabel("publickey")).toHaveValue("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  await expect(firstPeer.getByLabel("allowedips")).toHaveValue("10.0.0.2/32");

  await peers.getByRole("button", { name: "Remove item 1 from peers" }).click();
  await expect(peers.getByRole("group", { name: "peers item 1 object" })).toHaveCount(0);
});

test("Advanced Graph Editor renders oneOf presets and custom string formats", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("TlsServer");
  await page.getByRole("button", { name: "Add to Server" }).click();

  const cacheFormat = page.getByLabel("session-cache format");
  await expect(cacheFormat).toBeVisible();
  await expect(cacheFormat.locator("option")).toContainText(["Preset value", "Custom value"]);
  await cacheFormat.selectOption("1");
  const customCache = page.getByLabel("session-cache custom value");
  await customCache.fill("builtin:4096");
  await expect(customCache).toHaveValue("builtin:4096");

  await cacheFormat.selectOption("0");
  const cachePreset = page.getByLabel("session-cache preset");
  await cachePreset.selectOption(JSON.stringify("builtin"));
  await expect(cachePreset).toHaveValue(JSON.stringify("builtin"));
});

test("Advanced Graph Editor renders nested DNS oneOf object branches and preserves values across explicit variant changes", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("ConnectionToPackets");
  await page.getByRole("button", { name: "Add to Server" }).click();

  const nodeEditor = page.locator(".advanced-graph-node-editor");
  const dns = nodeEditor.getByRole("group", { name: "dns-behaviour object alternatives" });
  await expect(dns).toBeVisible();
  const format = dns.getByLabel("dns-behaviour format");
  await expect(format.locator("option")).toContainText(["resolve: false", "resolve: true"]);

  await format.selectOption("1");
  await dns.getByRole("button", { name: "Add object dns-behaviour" }).click();

  const resolve = dns.getByRole("combobox", { name: /resolve/ });
  await expect(resolve).toHaveValue("true");
  const mode = dns.getByRole("combobox", { name: /^mode/ });
  await expect(mode).toHaveValue(JSON.stringify("native"));
  await mode.selectOption(JSON.stringify("chain"));

  const servers = dns.getByRole("group", { name: "servers items" });
  await expect(servers).toBeVisible();
  await servers.getByRole("button", { name: "Add item to servers" }).click();
  await servers.getByRole("textbox", { name: /servers item 1/ }).fill("1.1.1.1:53");

  const dnsNext = dns.getByRole("textbox", { name: /dns-next/ });
  await dnsNext.fill("dns-branch");
  await mode.selectOption(JSON.stringify("direct"));
  await expect(dns.getByRole("alert").filter({ hasText: "dns-next is not allowed for the selected settings" })).toBeVisible();
  await expect(dns.getByRole("alert").filter({ hasText: "existing value is preserved" })).toBeVisible();
  await dns.getByRole("button", { name: "Remove conflicting dns-next" }).click();

  await format.selectOption("0");
  const modeConflict = dns.getByRole("alert").filter({ hasText: "mode is not allowed in the selected dns-behaviour form" });
  await expect(modeConflict).toBeVisible();
  await expect(modeConflict).toContainText("existing value is preserved");
  await modeConflict.getByRole("button", { name: "Remove conflicting mode" }).click();
  await expect(modeConflict).toHaveCount(0);

  const resolveConflict = dns.getByRole("alert").filter({ hasText: "resolve must be false for the selected settings" });
  await expect(resolveConflict).toBeVisible();
  await resolveConflict.getByRole("button", { name: "Set resolve to false" }).click();
  await expect(format).toHaveValue("0");
});

test("Advanced Graph Editor switches numeric oneOf values to a two-bound range form", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("TlsServer");
  await page.getByRole("button", { name: "Add to Server" }).click();

  const shaping = page.getByRole("group", { name: "tls13-record-shaping object" });
  await shaping.getByRole("button", { name: "Add object tls13-record-shaping" }).click();
  const outcomes = shaping.getByRole("group", { name: "outcomes items" });
  await outcomes.getByRole("button", { name: "Add item to outcomes" }).click();

  const outcome = outcomes.getByRole("group", { name: "outcomes item 1 object" });
  const format = outcome.getByLabel("padding-bytes format");
  await format.selectOption("1");
  const lower = outcome.getByLabel("padding-bytes range start");
  const upper = outcome.getByLabel("padding-bytes range end");
  await lower.fill("32");
  await upper.fill("128");
  await expect(lower).toHaveValue("32");
  await expect(upper).toHaveValue("128");
});


test("Advanced Graph Editor applies MuxClient mode-specific required settings", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByLabel("Add node").selectOption("MuxClient");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const nodeEditor = page.locator(".advanced-graph-node-editor");
  const mode = nodeEditor.getByLabel("mode");
  await mode.selectOption(JSON.stringify("timer"));
  await expect(page.getByText("connection-duration-ms *", { exact: true })).toBeVisible();
  await expect(page.getByText("Required when mode = timer.", { exact: true })).toBeVisible();

  await mode.selectOption(JSON.stringify("counter"));
  await expect(page.getByText("connection-capacity *", { exact: true })).toBeVisible();
  await expect(page.getByText("Required when mode = counter.", { exact: true })).toBeVisible();

  await mode.selectOption(JSON.stringify("fixed-connections-count"));
  await expect(page.getByText("per-worker-connections-count *", { exact: true })).toBeVisible();
  await expect(page.getByText("Required when mode = fixed-connections-count.", { exact: true })).toBeVisible();
});

test("Advanced Graph Editor applies HeaderClient conditional fields without silently deleting stale values", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByLabel("Add node").selectOption("HeaderClient");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const dataFormat = page.getByLabel("data format");
  await dataFormat.selectOption("1");
  const data = page.getByLabel("data preset");
  await data.selectOption(JSON.stringify("proxy-protocol"));
  await expect(page.getByText("frontend-ipv4 *", { exact: true })).toBeVisible();
  await expect(page.getByText("Required when data is proxy-protocol or proxy-protocol-v1 or proxy-protocol-v2.", { exact: true })).toBeVisible();

  await data.selectOption(JSON.stringify("line-mark"));
  const mark = page.getByLabel("mark");
  await expect(mark).toBeVisible();
  await mark.fill("a".repeat(32));

  await data.selectOption(JSON.stringify("src_context->port"));
  await expect(page.getByRole("alert")).toContainText("mark is not allowed for the selected settings");
  const removeMark = page.getByRole("button", { name: "Remove conflicting mark" });
  await expect(removeMark).toBeVisible();
  await removeMark.click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByLabel("mark")).toHaveCount(0);
});

test("Advanced Graph Editor applies nested TLS fragment mode and flag conditions", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByLabel("Add node").selectOption("TlsClient");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const fragment = page.getByRole("group", { name: "fragment object" });
  await fragment.getByRole("button", { name: "Add object fragment" }).click();
  const mode = fragment.getByLabel("mode");
  await mode.selectOption(JSON.stringify("counter"));
  await expect(fragment.getByText("count *", { exact: true })).toBeVisible();
  await expect(fragment.getByText("Required when mode = counter.", { exact: true })).toBeVisible();
  await expect(fragment.getByLabel("duration-ms")).toHaveCount(0);
  const count = fragment.getByRole("spinbutton", { name: /^count/ });
  await count.fill("12");

  await mode.selectOption(JSON.stringify("timed"));
  await expect(fragment.getByText("duration-ms *", { exact: true })).toBeVisible();
  await expect(fragment.getByRole("alert")).toContainText("count is not allowed for the selected settings");
  await fragment.getByRole("button", { name: "Remove conflicting count" }).click();
  await expect(fragment.getByRole("spinbutton", { name: /^count/ })).toHaveCount(0);

  const helloFragment = fragment.getByLabel("tls-hello-fragment");
  await helloFragment.check();
  await expect(fragment.getByLabel("tls-hello-timeout-ms")).toBeVisible();
  await fragment.getByLabel("tls-hello-timeout-ms").fill("2000");
  await helloFragment.uncheck();
  await expect(fragment.getByRole("alert")).toContainText("tls-hello-timeout-ms is not allowed for the selected settings");
  await fragment.getByRole("button", { name: "Remove conflicting tls-hello-timeout-ms" }).click();
  await expect(fragment.getByLabel("tls-hello-timeout-ms")).toHaveCount(0);
});


test("Advanced Graph Editor shows SOCKS5 alternative targets and credential alias conditions", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByLabel("Add node").selectOption("Socks5Client");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const nodeEditor = page.locator(".advanced-graph-node-editor");
  const settings = nodeEditor.locator(".advanced-graph-settings");
  const alternative = settings.getByRole("note");
  await expect(alternative).toContainText("Provide one of: address OR target-address OR target");
  await expect(alternative).toContainText("No alternative is selected yet.");

  await nodeEditor.getByLabel("address", { exact: true }).fill("127.0.0.1");
  await expect(alternative).toContainText("Satisfied by: address.");

  const user = nodeEditor.getByLabel("user", { exact: true });
  const pass = nodeEditor.locator("label.advanced-graph-field")
    .filter({ hasText: /^pass \\*/ })
    .locator('input[type="password"]');
  await user.fill("legacy-user");
  await expect(nodeEditor.getByText("Required when user is set.", { exact: true })).toBeVisible();
  await expect(pass).toHaveAttribute("type", "password");

  await nodeEditor.getByLabel("username", { exact: true }).fill("second-user");
  const aliasConflicts = nodeEditor.locator(".advanced-graph-conditional-conflict");
  await expect(aliasConflicts).toHaveCount(2);
  await expect(aliasConflicts.first()).toContainText("Only one of user and username may be set at a time");
  await expect(aliasConflicts.nth(1)).toContainText("Only one of user and username may be set at a time");
  await nodeEditor.getByRole("button", { name: "Remove conflicting username" }).click();
  await expect(aliasConflicts).toHaveCount(0);
  await expect(user).toHaveValue("legacy-user");
  await expect(pass).toBeVisible();
});

test("Advanced Graph Editor applies HTTP Proxy body-mode, content-length and HEAD constraints", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  await page.getByLabel("Add node").selectOption("HttpProxyClient");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const nodeEditor = page.locator(".advanced-graph-node-editor");
  const mode = nodeEditor.getByLabel(/^mode/);
  await mode.selectOption(JSON.stringify("http"));
  await expect(nodeEditor.getByText("Required when mode = http.", { exact: true })).toBeVisible();

  const bodyMode = nodeEditor.getByLabel(/^body-mode/);
  await bodyMode.selectOption(JSON.stringify("fixed"));
  await expect(nodeEditor.getByText("Required when body-mode = fixed.", { exact: true })).toBeVisible();
  const contentLength = nodeEditor.getByLabel(/^content-length/);
  await contentLength.fill("512");

  await bodyMode.selectOption(JSON.stringify("none"));
  await expect(nodeEditor.getByRole("alert")).toContainText("content-length is not allowed for the selected settings");
  await nodeEditor.getByRole("button", { name: "Remove conflicting content-length" }).click();
  await expect(nodeEditor.getByLabel(/^content-length/)).toHaveCount(0);

  await bodyMode.selectOption(JSON.stringify("chunked"));
  await nodeEditor.getByLabel(/^method/).selectOption(JSON.stringify("HEAD"));
  await expect(nodeEditor.getByRole("alert")).toContainText("body-mode must be none for the selected settings");
  await nodeEditor.getByRole("button", { name: "Set body-mode to none" }).click();
  await expect(bodyMode).toHaveValue(JSON.stringify("none"));
  await expect(bodyMode.getByRole("option", { name: "none", exact: true })).toHaveCount(1);
  await expect(bodyMode.getByRole("option", { name: "chunked", exact: true })).toHaveCount(0);
});

test("Advanced Graph Editor provides dedicated Router branch target and match controls", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  await palette.selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await expect(page.locator(".advanced-graph-node-card").first()).toContainText("TcpListener");

  await palette.selectOption("Router");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await palette.selectOption("TcpConnector");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const cards = page.locator(".advanced-graph-node-card");
  await cards.nth(1).click();
  await expect(page.getByRole("heading", { name: "Router branches" })).toBeVisible();
  await page.getByRole("button", { name: "Add rule" }).click();
  const target = page.getByLabel("Router rule 1 target");
  const handle = page.getByRole("button", { name: "Connect branch from router Router rule 1" });
  await handle.click();
  await cards.nth(2).click();
  await expect(target).toHaveValue("tcp-connector");

  await page.locator(".advanced-graph-condition-editor summary").click();
  const criteria = page.locator(".advanced-graph-condition-editor textarea");
  await criteria.fill(JSON.stringify({ network: ["tcp"] }));
  await page.locator(".advanced-graph-condition-editor").getByRole("button", { name: "Apply JSON value" }).click();
  await expect(target).toHaveValue("tcp-connector");
});

test("Advanced Graph Editor connects SniffRouter routes with the correct target key", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  for (const type of ["TcpListener", "SniffRouter", "TcpConnector"]) {
    await palette.selectOption(type);
    await page.getByRole("button", { name: "Add to Client" }).click();
  }

  const cards = page.locator(".advanced-graph-node-card");
  await cards.nth(1).click();
  await page.getByRole("button", { name: "Add route" }).click();
  const target = page.getByLabel("SniffRouter route 1 target");
  await page.getByRole("button", { name: "Connect branch from sniff-router SniffRouter route 1" }).click();
  await cards.nth(2).click();
  await expect(target).toHaveValue("tcp-connector");
});


test("Advanced Graph Editor exposes PacketSplitStream upload and return branches as separate targets", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  for (const type of ["TcpListener", "TcpConnector", "BlackHole", "PacketSplitStream"]) {
    await palette.selectOption(type);
    await page.getByRole("button", { name: "Add to Client" }).click();
  }

  await expect(page.getByRole("heading", { name: "PacketSplitStream branches" })).toBeVisible();
  const cards = page.locator(".advanced-graph-node-card");
  const up = page.getByLabel("Upload / upstream branch (up)");
  const down = page.getByLabel("Return / downstream branch (down)");
  await page.getByRole("button", { name: "Connect branch from packet-split-stream PacketSplitStream upload (up)" }).click();
  await cards.nth(0).click();
  await page.getByRole("button", { name: "Connect branch from packet-split-stream PacketSplitStream return (down)" }).click();
  await cards.nth(1).click();
  await expect(up).toHaveValue("tcp-listener");
  await expect(down).toHaveValue("tcp-connector");
});

test("Advanced Graph Editor only offers another Bridge as a Bridge pair", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  await palette.selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await palette.selectOption("Bridge");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await page.getByRole("button", { name: "Add to Client" }).click();

  await expect(page.getByRole("heading", { name: "Bridge pair" })).toBeVisible();
  const paired = page.getByLabel("Paired Bridge node");
  await expect(paired.locator("option")).toHaveCount(2);
  await expect(paired.locator("option").nth(1)).toContainText("bridge");
  await page.getByRole("button", { name: "Connect branch from bridge-2 Bridge pair" }).click();
  await page.locator(".advanced-graph-node-card").nth(1).click();
  await expect(paired).toHaveValue("bridge");
});


test("Advanced Graph Editor connects ordinary next edges by dragging a Link handle", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  await palette.selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await palette.selectOption("TcpConnector");
  await page.getByRole("button", { name: "Add to Client" }).click();

  const cards = page.locator(".advanced-graph-node-card");
  await expect(cards).toHaveCount(2);
  const sourceCard = cards.nth(0);
  const targetCard = cards.nth(1);
  const linkHandle = page.getByRole("button", { name: "Drag connection from tcp-listener" });

  await linkHandle.dragTo(targetCard);

  await expect(sourceCard.locator(".advanced-graph-node-edge")).toContainText("tcp-connector");
  await expect(page.getByLabel("Next node")).toHaveValue("tcp-connector");
});


test("Advanced Graph Editor transfers a complete two-endpoint design with a pasteable code", async ({ page }) => {
  const shareCode = "WWM-ADVANCED1:mock-transfer-code";
  const importedDesign = {
    format: "WWM-ADVANCED-GRAPH",
    version: 1,
    endpoints: {
      client: { id: "imported-client", label: "Imported Client" },
      server: { id: "imported-server", label: "Imported Server" },
    },
    client_config: {
      name: "imported-client-graph",
      author: "waterwall-manager",
      "config-version": 1,
      "core-minimum-version": 0,
      nodes: [{ name: "client-entry", type: "TcpListener", settings: { address: "127.0.0.1", port: 1080 } }],
    },
    server_config: {
      name: "imported-server-graph",
      author: "waterwall-manager",
      "config-version": 1,
      "core-minimum-version": 0,
      nodes: [{ name: "server-entry", type: "TcpListener", settings: { address: "0.0.0.0", port: 24787 } }],
    },
    pairs: [],
  };
  let exportedDesign: Record<string, unknown> | null = null;
  await page.route("**/api/tunnel-bundle/advanced/export", async (route) => {
    const body = route.request().postDataJSON() as { design?: Record<string, unknown> };
    exportedDesign = body.design ?? null;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ code: shareCode }),
    });
  });
  await page.route("**/api/tunnel-bundle/advanced/import", async (route) => {
    const body = route.request().postDataJSON() as { code?: string };
    expect(body.code).toBe(shareCode);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ imported: true, design: importedDesign }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  await expect(page.getByRole("heading", { name: "Advanced Graph Editor" })).toBeVisible();

  await page.getByRole("button", { name: "Generate full design code" }).click();
  const codeField = page.getByLabel("Advanced tunnel transfer code");
  await expect(codeField).toHaveValue(shareCode);
  await expect.poll(() => exportedDesign).not.toBeNull();
  expect(exportedDesign?.format).toBe("WWM-ADVANCED-GRAPH");
  expect(exportedDesign?.version).toBe(1);

  await page.getByRole("button", { name: "Validate and load code" }).click();
  const endpointPanels = page.locator(".advanced-graph-endpoints .advanced-graph-panel");
  await expect(endpointPanels.nth(0).getByLabel("ID")).toHaveValue("imported-client");
  await expect(endpointPanels.nth(1).getByLabel("ID")).toHaveValue("imported-server");
  await expect(page.locator(".advanced-graph-transfer [role='status']")).toContainText("Both endpoint graphs and pair mappings were validated");
  await expect(page.locator(".advanced-graph-transfer")).toContainText("Base64, not encryption");
});


test("Advanced Graph Editor reports compatible, ambiguous, unknown and incompatible endpoint connections", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const palette = page.getByLabel("Add node");
  for (const type of ["TcpListener", "TunDevice"]) {
    await palette.selectOption(type);
    await page.getByRole("button", { name: "Add to Client" }).click();
  }
  await page.getByRole("tab", { name: /Server graph/ }).click();
  for (const type of ["TcpListener", "TcpConnector"]) {
    await palette.selectOption(type);
    await page.getByRole("button", { name: "Add to Server" }).click();
  }

  await page.route("**/api/compile/pair", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        compiled: false,
        message: "Compilation stopped because one endpoint contains an incompatible connection.",
        errors: [{
          path: "client_config.nodes[0].next",
          message: "The submitted graph contains an incompatible layer connection.",
        }],
        warnings: [],
        artifacts: null,
        pair_manifest: [],
        validation: {
          valid: false,
          client_graph: {
            node_count: 3,
            connections_checked: 3,
            connection_checks: [
              {
                status: "compatible",
                kind: "edge",
                from_node: "client-input",
                to_node: "client-stream",
                from_type: "TcpListener",
                to_type: "TcpConnector",
                from_output: "L4 connection (stream)",
                to_input: "L4 connection (stream)",
                message: "TcpListener and TcpConnector have matching stream connection contracts.",
                paths: ["nodes[0].next"],
              },
              {
                status: "unknown",
                kind: "registered-layer-relation",
                from_node: "client-bridge-a",
                to_node: "client-bridge-b",
                from_type: "Bridge",
                to_type: "Bridge",
                left_edge: "client-listener → client-bridge-a",
                right_edge: "client-bridge-b → client-connector",
                relation: "same",
                reason: "Bridge pairing",
                paths: ["nodes[1].settings.pair"],
                message: "The Bridge relation needs review because one neighboring edge cannot be resolved.",
              },
              {
                status: "ambiguous",
                kind: "relative-layer-relation",
                from_node: "client-entry",
                through_node: "client-proxy",
                to_node: "client-exit",
                from_type: "TcpListener",
                through_type: "TransparentProxy",
                to_type: "TcpConnector",
                reason: "relative layer constraint",
                paths: ["nodes[1]"],
                message: "The available layer domains allow more than one interpretation of the relative relation.",
              },
            ],
          },
          server_graph: {
            node_count: 2,
            connections_checked: 1,
            connection_checks: [{
              status: "incompatible",
              kind: "edge",
              from_node: "server-listener",
              to_node: "server-stream",
              from_type: "UdpListener",
              to_type: "TcpConnector",
              from_output: "L4 connection (datagram)",
              to_input: "L4 connection (stream)",
              recommended_bridges: ["StreamToPackets"],
              message: "UdpListener outputs L4 datagram, but TcpConnector accepts L4 stream. Recommended intermediary: StreamToPackets.",
              paths: ["nodes[0].next"],
            }],
          },
        },
        runtime_validation_required: true,
      }),
    });
  });

  await page.getByRole("button", { name: "Validate and compile both graphs" }).click();

  const clientDiagnostics = page.getByRole("region", { name: "Client graph connection diagnostics" });
  await expect(clientDiagnostics).toBeVisible();
  await expect(clientDiagnostics).toContainText("3 checked · 1 compatible · 0 incompatible · 2 need review");
  await expect(clientDiagnostics).toContainText("Compatible");
  await expect(clientDiagnostics).toContainText("Needs review");
  await expect(clientDiagnostics).toContainText("Ambiguous");
  await expect(clientDiagnostics).toContainText("client-input (TcpListener) → client-stream (TcpConnector)");
  await expect(clientDiagnostics).toContainText("Required relation: same");
  await expect(clientDiagnostics).toContainText("nodes[1].settings.pair");

  const serverDiagnostics = page.getByRole("region", { name: "Server graph connection diagnostics" });
  await expect(serverDiagnostics).toBeVisible();
  await expect(serverDiagnostics).toContainText("Incompatible");
  await expect(serverDiagnostics).toContainText("Output");
  await expect(serverDiagnostics).toContainText("Input");
  await expect(serverDiagnostics).toContainText("Suggested bridge nodes");
  await expect(serverDiagnostics).toContainText("StreamToPackets");
});

test("Advanced Graph Editor reports compile-time capabilities without runtime sandbox validation", async ({ page }) => {
  let runtimeRequests = 0;
  let capabilityRequests = 0;
  let capabilityPayload: Record<string, unknown> | null = null;

  await page.route("**/api/compile/pair", async (route) => {
    expect(route.request().method()).toBe("POST");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        compiled: true,
        message: "Both graphs passed structural and pair validation.",
        errors: [],
        warnings: [],
        artifacts: null,
        pair_manifest: [],
        validation: { valid: true, client: { node_count: 1 }, server: { node_count: 1 } },
      }),
    });
  });
  await page.route("**/api/core/capabilities/report", async (route) => {
    capabilityRequests += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    capabilityPayload = await route.request().postDataJSON() as Record<string, unknown>;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        capability_report: {
          status: "supported",
          reason: null,
          build: {
            version: "v1.6.3",
            architecture: "amd64",
            asset: "Waterwall-linux-clang-x64.zip",
            archive_sha256: "a".repeat(64),
            binary_sha256: "c".repeat(64),
          },
          profile_id: "waterwall-v1.6.3-linux-clang-x64",
          source_repository: "radkesvat/WaterWall",
          release_tag: "v1.6.3",
          configure_preset: "linux-clang-x64",
          source_commit: "68c1046a994925e2dd80c6b7c481aa53867e3316",
          build_recipe_sha256: "e".repeat(64),
          requested_node_types: ["TcpConnector", "TcpListener"],
          supported_node_types: ["TcpConnector", "TcpListener"],
          unsupported_node_types: [],
          unsupported_reasons: {},
          unknown_node_types: [],
        },
        operational_validation_performed: false,
        message: "Compile-time inclusion only; no runtime validation performed.",
      }),
    });
  });
  await page.route("**/api/runtime/validate-pair", async (route) => {
    runtimeRequests += 1;
    await route.fulfill({
      status: 410,
      contentType: "application/json",
      body: JSON.stringify({ detail: "Runtime sandbox validation is disabled." }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  await page.getByLabel("Add node").selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Client" }).click();
  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("TcpConnector");
  await page.getByRole("button", { name: "Add to Server" }).click();

  await page.getByRole("button", { name: "Validate and compile both graphs" }).click();
  await expect(page.getByText("Both graphs passed structural and pair validation", { exact: true })).toBeVisible();

  const notice = page.getByLabel("Installed WaterWall Core capability report");
  await expect(notice).toBeVisible();
  await expect(notice).toContainText("waterwall-v1.6.3-linux-clang-x64");
  await expect(notice).toContainText("v1.6.3");
  await expect(notice).toContainText("linux-clang-x64");
  await expect(notice).toContainText("Compile-time");
  expect(capabilityRequests).toBe(1);
  expect(runtimeRequests).toBe(0);

  expect(Object.keys(capabilityPayload ?? {}).sort()).toEqual(["node_types"]);
  expect(capabilityPayload?.node_types).toEqual(["TcpConnector", "TcpListener"]);
  expect(JSON.stringify(capabilityPayload)).not.toContain("settings");
  expect(JSON.stringify(capabilityPayload)).not.toContain("private");
});

test("Advanced Graph Editor stores multiple independent tunnel drafts locally", async ({ page }) => {
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const library = page.locator(".advanced-graph-library");
  await expect(library.getByRole("heading", { name: "Saved tunnel library" })).toBeVisible();

  const name = page.getByLabel("Saved tunnel name");
  const role = page.getByLabel("Saved tunnel local role");
  const selector = page.getByLabel("Load saved tunnel draft");

  await name.fill("Telegram draft");
  await role.selectOption("server");
  await expect(library.getByRole("button", { name: "Save as new draft" })).toBeEnabled();
  await library.getByRole("button", { name: "Save as new draft" }).click();
  await expect(selector.locator("option").filter({ hasText: "Telegram draft" })).toHaveCount(1);

  const firstOption = selector.locator("option").filter({ hasText: "Telegram draft" });
  const firstId = await firstOption.getAttribute("value");
  expect(firstId).toBeTruthy();

  await name.fill("Web draft");
  await role.selectOption("client");
  await library.getByRole("button", { name: "Save as new draft" }).click();
  await expect(selector.locator("option").filter({ hasText: "Web draft" })).toHaveCount(1);
  await expect(selector.locator("option")).toHaveCount(3);

  await selector.selectOption(firstId!);
  await expect(name).toHaveValue("Telegram draft");
  await expect(role).toHaveValue("server");

  await name.fill("Telegram updated");
  await role.selectOption("client");
  await expect(library.getByRole("button", { name: "Save changes" })).toBeEnabled();
  await library.getByRole("button", { name: "Save changes" }).click();
  await expect(selector.locator("option").filter({ hasText: "Telegram updated" })).toHaveCount(1);

  page.once("dialog", (dialog) => dialog.accept());
  await expect(library.getByRole("button", { name: "Delete selected draft" })).toBeEnabled();
  await library.getByRole("button", { name: "Delete selected draft" }).click();
  await expect(selector.locator("option").filter({ hasText: "Telegram updated" })).toHaveCount(0);
  await expect(selector.locator("option")).toHaveCount(2);
  await expect(library).toContainText("Saved draft deleted");
});


test("Advanced Graph Editor registers, edits, removes and rolls back only local Core tunnel generations", async ({ page }) => {
  const tunnelId = "00000000-0000-4000-8000-000000000123";
  let registered: Array<{
    tunnel_id: string; name: string; role: "client" | "server"; node_count: number;
    status: "registered";
  }> = [];

  await page.route("**/api/core/tunnels", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        mode: registered.length > 0 ? "multi" : "empty",
        generation_id: "00000000-0000-4000-8000-000000000999",
        items: registered,
        total: registered.length,
        previous_generation_available: true,
      },
    });
  });
  await page.route("**/api/core/tunnels/register", async (route) => {
    const body = route.request().postDataJSON() as { draft_id: string };
    expect(body.draft_id).toBeTruthy();
    registered = [{
      tunnel_id: tunnelId,
      name: "Local Core draft",
      role: "client",
      node_count: 2,
      status: "registered",
    }];
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { registered: true, draft_id: tunnelId, message: "Selected tunnel registered. Core remains stopped." },
    });
  });
  const registeredGraph = {
    name: "waterwall-topology-client",
    author: "waterwall-manager",
    "config-version": 1,
    "core-minimum-version": 0,
    nodes: [
      { name: "local-entry", type: "TcpListener", settings: { address: "localhost", port: 18081, nodelay: true }, next: "remote-transport" },
      { name: "remote-transport", type: "TcpConnector", settings: { address: "manager.example.test", port: 18082, nodelay: true } },
    ],
  };
  await page.route("**/api/core/tunnels/" + tunnelId, async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: { tunnel: registered[0], config: registeredGraph },
      });
      return;
    }
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { name: string; config: typeof registeredGraph };
      expect(body.config.nodes).toHaveLength(2);
      const current = registered.find((item) => item.tunnel_id === tunnelId);
      expect(current).toBeTruthy();
      if (!current) throw new Error("The registered tunnel fixture disappeared before update.");
      registered = [{ ...current, name: body.name }];
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: { updated: true, tunnel: registered[0], service_state: "stopped", message: "Only the selected Manager-owned tunnel was updated. Core remains stopped." },
      });
      return;
    }
    expect(route.request().method()).toBe("DELETE");
    registered = [];
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { removed: true, tunnel_id: tunnelId, active_tunnel_count: 0, service_state: "stopped", message: "Only the selected tunnel was removed. Core remains stopped." },
    });
  });
  await page.route("**/api/core/tunnels/rollback", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { restored: true, service_state: "stopped", message: "Previous full generation restored. Core remains stopped." },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const library = page.locator(".advanced-graph-library");
  await page.getByLabel("Saved tunnel name").fill("Local Core draft");
  await library.getByRole("button", { name: "Save as new draft" }).click();
  await expect(library.getByRole("button", { name: "Register selected draft on this Core" })).toBeEnabled();

  page.once("dialog", (dialog) => dialog.accept());
  await library.getByRole("button", { name: "Register selected draft on this Core" }).click();
  await expect(library.locator(".advanced-graph-registered-row")).toHaveCount(1);
  await expect(library).toContainText("Selected tunnel registered");

  const registeredRow = library.locator(".advanced-graph-registered-row").first();
  await registeredRow.getByRole("button", { name: "Edit" }).click();
  await expect(library.getByLabel("Registered Core tunnel graph JSON")).toBeVisible();
  await expect(library.getByLabel("Registered tunnel name")).toHaveValue("Local Core draft");
  await library.getByLabel("Registered tunnel name").fill("Updated local Core draft");
  page.once("dialog", (dialog) => dialog.accept());
  await library.getByRole("button", { name: "Update this Core tunnel" }).click();
  await expect(library).toContainText("Only the selected Manager-owned tunnel was updated");
  await expect(library.locator(".advanced-graph-registered-row")).toContainText("Updated local Core draft");

  page.once("dialog", (dialog) => dialog.accept());
  await library.locator(".advanced-graph-registered-row").getByRole("button", { name: "Remove" }).click();
  await expect(library.locator(".advanced-graph-registered-row")).toHaveCount(0);
  await expect(library).toContainText("Only the selected tunnel was removed");

  page.once("dialog", (dialog) => dialog.accept());
  await library.getByRole("button", { name: "Rollback previous generation" }).click();
  await expect(library).toContainText("Previous full generation restored");
});


test("Monitoring & Logs shows read-only host and Manager-owned Core resource snapshots", async ({ page }) => {
  const requests: string[] = [];
  await page.route("**/api/runtime/network-metrics/sample", async (route) => {
    expect(route.request().method()).toBe("POST");
    requests.push("network");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "complete",
        available: true,
        history_persisted: true,
        sampled_at: 1800000000,
        previous_sampled_at: 1799999985,
        sample_interval_seconds: 15,
        interfaces: [{
          name: "eth0",
          rx_bytes: 4096000,
          tx_bytes: 2048000,
          rx_bytes_per_second: 102400,
          tx_bytes_per_second: 51200,
          rate_status: "ready",
        }],
        history: [
          {
            sampled_at: 1799999985,
            interfaces: [{ name: "eth0", rx_bytes: 2560000, tx_bytes: 1280000 }],
          },
          {
            sampled_at: 1800000000,
            interfaces: [{ name: "eth0", rx_bytes: 4096000, tx_bytes: 2048000 }],
          },
        ],
        history_count: 12,
        history_limit: 60,
        history_max_samples: 4096,
        retention_seconds: 86400,
        truncated: false,
        warnings: ["Host-wide interface counters; not Core-specific."],
      },
    });
  });
  await page.route("**/api/runtime/host-metrics", async (route) => {
    expect(route.request().method()).toBe("GET");
    requests.push("host");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "complete",
        available: true,
        read_only: true,
        host: {
          cpu_logical_count: 4,
          load_average_1m_5m_15m: [0.5, 0.3, 0.2],
          uptime_seconds: 90061,
          memory_total_bytes: 17179869184,
          memory_available_bytes: 6442450944,
          memory_used_bytes: 10737418240,
          memory_used_percent: 62.5,
        },
        cgroup: {
          available: true,
          version: "v2",
          cpu_quota_available: true,
          cpu_quota_cores: 2,
          effective_cpu_cores: 2,
          cpu_period_us: 100000,
          memory_metrics_available: true,
          memory_limit_bytes: 2147483648,
          memory_current_bytes: 536870912,
          memory_usage_percent: 25,
        },
        manager_process: {
          available: true,
          vmrss_bytes: 268435456,
          vmsize_bytes: 536870912,
          threads: 5,
          open_file_descriptors: 35,
          open_file_limit: 4096,
          open_file_limit_unlimited: false,
        },
        limitations: ["Point-in-time snapshot"],
      },
    });
  });
  await page.route("**/api/runtime/services", async (route) => {
    expect(route.request().method()).toBe("GET");
    requests.push("discovery");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "found",
        available: true,
        read_only: true,
        scope: "manager_owned_only",
        services: [{
          unit: "waterwall-manager-core.service",
          description: "WaterWall Core managed by WaterWall Manager",
          active_state: "active",
          sub_state: "running",
          unit_file_state: "enabled",
          inspection_status: "read",
          restart_policy: { mode: "on-failure", delay: "5s" },
          last_exit: { result: "success", status: 0 },
        }],
        total: 1,
      },
    });
  });
  await page.route("**/api/runtime/services/ports**", async (route) => {
    expect(route.request().method()).toBe("GET");
    requests.push("ports");
    expect(new URL(route.request().url()).searchParams.get("unit")).toBe("waterwall-manager-core.service");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        unit: "waterwall-manager-core.service",
        status: "complete",
        available: true,
        read_only: true,
        owner_attribution: "not_attempted",
        listeners: [{
          node_index: 1,
          node_type: "TcpListener",
          protocol: "tcp",
          bind_addresses: ["0.0.0.0"],
          port_field: "port",
          port_kind: "single",
          configured_port: 8443,
          configured_ports: null,
          configured_range: null,
          configured_port_count: 1,
          presence: "present",
          observed_port_count: 1,
          observed_ports: [8443],
          socket_table_status: "complete",
          socket_table_families: { ipv4: true, ipv6: true },
          established_connections: {
            status: "complete",
            observed_count: 3,
            complete: true,
            scope: "network_namespace_local_port",
            owner_attribution: "not_attempted",
          },
        }],
        summary: {
          listeners_checked: 1,
          listeners_with_observed_ports: 1,
          listeners_without_observed_ports: 0,
          listeners_partial: 0,
          listeners_unavailable: 0,
        },
        socket_tables: {
          tcp: { status: "complete", families: { ipv4: true, ipv6: true } },
          udp: { status: "complete", families: { ipv4: true, ipv6: true } },
        },
        config_complete: true,
        truncated: false,
        warnings: ["Namespace-wide local-port match; owner attribution not attempted."],
      },
    });
  });
  await page.route("**/api/runtime/services/metrics**", async (route) => {
    expect(route.request().method()).toBe("GET");
    requests.push("cgroup");
    expect(new URL(route.request().url()).searchParams.get("unit")).toBe("waterwall-manager-core.service");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "complete",
        available: true,
        read_only: true,
        cgroup_version: "v2",
        cpu: {
          available: true, quota_available: true, quota_cores: 2, period_us: 100000,
          usage_usec: 6300000, user_usec: 5000000, system_usec: 1300000,
          nr_periods: 120, nr_throttled: 2, throttled_usec: 30000,
        },
        memory: {
          available: true, limit_available: true, limit_bytes: 1073741824,
          current_bytes: 536870912, peak_bytes: 671088640, usage_percent: 50, events: {},
        },
        processes: { available: true, limit_available: true, current: 3, limit: 64, limit_unlimited: false },
        limitations: ["Cumulative counters"],
      },
    });
  });
  await page.route("**/api/runtime/services/process-metrics**", async (route) => {
    expect(route.request().method()).toBe("GET");
    requests.push("process");
    expect(new URL(route.request().url()).searchParams.get("unit")).toBe("waterwall-manager-core.service");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "partial",
        available: true,
        read_only: true,
        scope: "systemd MainPID only",
        cpu: { available: true, user_seconds: 30, system_seconds: 7.5, total_seconds: 37.5 },
        memory: { available: true, rss_bytes: 268435456, peak_rss_bytes: 293601280, virtual_bytes: 536870912 },
        threads: { available: true, current: 5 },
        io: {
          available: true, read_bytes: 1073741824, write_bytes: 268435456,
          read_chars: 2048, write_chars: 1024, read_calls: 20, write_calls: 12,
        },
        limitations: ["MainPID only", "Cumulative"],
      },
    });
  });
  await page.route("**/api/audit?limit=100", async (route) => {
    expect(route.request().method()).toBe("GET");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { items: [], total: 0, retention_days: 90 },
    });
  });

  await page.route("**/api/runtime/operations/sample", async (route) => {
    expect(route.request().method()).toBe("POST");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "available",
        sample_count: 2,
        sample_limit: 60,
        retention_days: 7,
        items: [{
          sampled_at: 1800000000,
          host_uptime_seconds: 90061,
          host_memory_used_percent: 92,
          core_active_state: "active",
          core_restart_count: 4,
          core_cpu_cores_used: 0.5,
          core_cpu_quota_percent: 25,
          core_memory_usage_percent: 34,
          core_memory_current_bytes: 536870912,
        }],
        events: [{
          event_id: 1,
          occurred_at: 1800000000,
          code: "core_restart_observed",
          severity: "warning",
          message: "A Core service restart was observed between monitoring samples.",
          numeric_value: 1,
        }],
        alerts: [{
          code: "host_memory_high",
          severity: "warning",
          message: "Host memory usage is at or above the 90% warning threshold.",
          first_seen: 1799999985,
          last_seen: 1800000000,
          active: true,
          numeric_value: 92,
        }],
        latest_sample_at: 1800000000,
        previous_sample_at: 1799999985,
        cpu_metric_note: "CPU cores used is derived from consecutive Manager-owned Core cgroup CPU counters.",
        sampling_note: "History records only while the authenticated Monitoring & Logs page requests a sample.",
      },
    });
  });
  await page.route("**/api/core/tunnels", async (route) => {
    expect(route.request().method()).toBe("GET");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        mode: "multi",
        generation_id: "00000000-0000-4000-8000-000000000001",
        items: [{
          tunnel_id: "00000000-0000-4000-8000-000000000002",
          name: "Staging tunnel",
          role: "server",
          node_count: 3,
          status: "registered",
        }],
        total: 1,
        history: [{
          generation_id: "00000000-0000-4000-8000-000000000001",
          mode: "multi",
          created_at: 1800000000,
          current: true,
          tunnels: [{
            tunnel_id: "00000000-0000-4000-8000-000000000002",
            name: "Staging tunnel",
            role: "server",
            node_count: 3,
          }],
          diff_from_previous: {
            added_tunnel_ids: [],
            removed_tunnel_ids: [],
            changed_tunnel_ids: [],
            added_count: 0,
            removed_count: 0,
            changed_count: 0,
          },
          tunnel_count: 1,
          node_count: 3,
        }],
      },
    });
  });
  await page.route("**/api/diagnostics/bundle", async (route) => {
    expect(route.request().method()).toBe("GET");
    await route.fulfill({
      status: 200,
      contentType: "application/zip",
      headers: { "content-disposition": 'attachment; filename="waterwall-manager-diagnostics.zip"' },
      body: "sanitized-test-zip",
    });
  });

  await signIn(page);
  await navigate(page, "Monitoring & Logs");

  const monitoring = page.locator(".monitoring-runtime-view");
  await expect(monitoring.getByRole("heading", { name: "Host and WaterWall Core resources" })).toBeVisible();
  await expect(monitoring).toContainText("Load average · 1 / 5 / 15 min");
  await expect(monitoring).toContainText("0.50 / 0.30 / 0.20");
  await expect(monitoring).toContainText("1d 1h 1m");
  await expect(monitoring).toContainText("62.5%");
  await expect(monitoring).toContainText("Manager process RSS");
  await expect(monitoring).toContainText("Core cgroup memory");
  await expect(monitoring).toContainText("Core cgroup processes");
  await expect(monitoring).toContainText("Core MainPID CPU time");
  await expect(monitoring).toContainText("Core MainPID I/O · cumulative");
  await expect(monitoring).toContainText("Network interface traffic");
  await expect(monitoring).toContainText("eth0");
  await expect(monitoring).toContainText("100.0 KiB/s");
  await expect(monitoring).toContainText("50.0 KiB/s");
  await expect(monitoring).toContainText("Stored samples:");
  await expect(monitoring).toContainText("Established TCP connections");
  await expect(monitoring).toContainText("TcpListener · port 8443");
  await expect(monitoring).toContainText("3");
  await expect(monitoring).toContainText("Restart policy:");
  await expect(monitoring).toContainText("CPU time and process/cgroup I/O bytes are cumulative counters");
  await expect(monitoring.getByRole("heading", { name: "Operations history and alerts" })).toBeVisible();
  await expect(monitoring).toContainText("Host memory usage is at or above the 90% warning threshold.");
  await expect(monitoring).toContainText("Core restart counter");
  await expect(monitoring).toContainText("0.50 cores");
  await expect(monitoring.getByRole("heading", { name: "Configuration generation history" })).toBeVisible();
  await expect(monitoring).toContainText("Staging tunnel · server · 3 nodes");
  await expect(monitoring).toContainText("Samples retained:");
  const diagnosticsDownload = page.waitForEvent("download");
  await monitoring.getByRole("button", { name: "Download diagnostic bundle" }).click();
  const diagnostics = await diagnosticsDownload;
  expect(diagnostics.suggestedFilename()).toBe("waterwall-manager-diagnostics.zip");
  expect(requests.sort()).toEqual(["cgroup", "discovery", "host", "network", "ports", "process"]);
});

test("Monitoring & Logs does not query Core process metrics when no Manager-owned Core is discovered", async ({ page }) => {
  let processMetricsRequested = false;
  await page.route("**/api/runtime/network-metrics/sample", async (route) => {
    expect(route.request().method()).toBe("POST");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "complete", available: true, history_persisted: true,
        sampled_at: 1800000000, sample_interval_seconds: null,
        interfaces: [{
          name: "lo", rx_bytes: 10, tx_bytes: 20,
          rx_bytes_per_second: null, tx_bytes_per_second: null,
          rate_status: "warming_up",
        }],
        history: [{ sampled_at: 1800000000, interfaces: [{ name: "lo", rx_bytes: 10, tx_bytes: 20 }] }],
        history_count: 1, history_limit: 60, history_max_samples: 4096,
        retention_seconds: 86400, warnings: [],
      },
    });
  });
  await page.route("**/api/runtime/host-metrics", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        status: "partial", available: true, read_only: true,
        host: {
          cpu_logical_count: 2, load_average_1m_5m_15m: [0.1, 0.2, 0.3],
          uptime_seconds: 60, memory_total_bytes: 1024, memory_available_bytes: 512,
          memory_used_bytes: 512, memory_used_percent: 50,
        },
      },
    });
  });
  await page.route("**/api/runtime/services", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { status: "available", available: true, read_only: true, services: [], total: 0 },
    });
  });
  await page.route("**/api/runtime/services/process-metrics**", async (route) => {
    processMetricsRequested = true;
    await route.fulfill({ status: 500, contentType: "application/json", json: { detail: "unexpected" } });
  });
  await page.route("**/api/runtime/services/metrics**", async (route) => {
    await route.fulfill({ status: 500, contentType: "application/json", json: { detail: "unexpected" } });
  });
  await page.route("**/api/audit?limit=100", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", json: { items: [], total: 0, retention_days: 90 } });
  });

  await signIn(page);
  await navigate(page, "Monitoring & Logs");

  const monitoring = page.locator(".monitoring-runtime-view");
  await expect(monitoring).toContainText("No verified Manager-owned Core service was discovered.");
  await expect(monitoring).toContainText("Unmanaged services are intentionally not inspected.");
  await expect(monitoring).toContainText("Network interface traffic");
  await expect(monitoring).toContainText("lo");
  expect(processMetricsRequested).toBe(false);
});


const MULTI_TUNNEL_DRAFT_ID = "00000000-0000-4000-8000-000000000101";
const MULTI_TUNNEL_PROFILE_ID = "00000000-0000-4000-8000-000000000102";
const MULTI_TUNNEL_DEPLOYMENT_ID = "00000000-0000-4000-8000-000000000103";
const MULTI_TUNNEL_DESIGN_HASH = "a".repeat(64);
const MULTI_TUNNEL_MANIFEST_HASH = "b".repeat(64);

function multiTunnelPeer(peerType: "local" | "remote", role: "client" | "server", state: string) {
  return {
    peer_type: peerType,
    profile_id: peerType === "remote" ? MULTI_TUNNEL_PROFILE_ID : null,
    manager_id: peerType === "local"
      ? "00000000-0000-4000-8000-000000000201"
      : "00000000-0000-4000-8000-000000000202",
    local_role: role,
    state,
    commit_attempted: state !== "prepared",
    rollback_state: null,
    lifecycle: {},
    receipt: {
      candidate_id: peerType === "local"
        ? "00000000-0000-4000-8000-000000000301"
        : "00000000-0000-4000-8000-000000000302",
      generation_id: peerType === "local"
        ? "00000000-0000-4000-8000-000000000401"
        : "00000000-0000-4000-8000-000000000402",
      local_role: role,
      tunnel_count: 1,
      waterwall_version: "1.46.96",
      waterwall_binary_sha256: "c".repeat(64),
      manifest_sha256: MULTI_TUNNEL_MANIFEST_HASH,
      generation_sha256: "d".repeat(64),
      expires_at: Math.floor(Date.now() / 1000) + 300,
    },
    error_code: null,
  };
}

function multiTunnelRecord(state: string, peerState: string = "prepared") {
  return {
    deployment_protocol_version: 2,
    deployment_id: MULTI_TUNNEL_DEPLOYMENT_ID,
    local_manager_id: "00000000-0000-4000-8000-000000000201",
    local_role: "client" as const,
    state,
    phase: state === "active" ? "complete" : state === "rolled_back" ? "rollback" : "prepare",
    manifest_sha256: MULTI_TUNNEL_MANIFEST_HASH,
    tunnel_count: 1,
    created_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 300,
    activated_at: state === "active" ? Math.floor(Date.now() / 1000) : null,
    failure_phase: state === "rollback_required" ? "health" : null,
    failure_code: state === "rollback_required" ? "health_failed" : null,
    peers: [
      multiTunnelPeer("local", "client", peerState),
      multiTunnelPeer("remote", "server", peerState),
    ],
    pair_error: null,
    cleanup_required: false,
    commit_performed: state !== "prepared",
    rollback_complete: state === "rolled_back" ? true : state === "rollback_required" ? false : null,
    rollback_required: state === "rollback_required",
    runtime_validation_required: true,
    runtime_validation_performed: state === "active",
    runtime_validation_scope: state === "active"
      ? "Manager-owned Core service state and configured TCP listener/connector reachability; no application payload sent."
      : null,
    unknown_peer_outcomes: [],
    note: null,
  };
}

async function installMultiTunnelUiFixtures(page: Page, deployResult: "active" | "rollback_required") {
  await page.route("**/api/tunnels", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        items: [{
          tunnel_id: MULTI_TUNNEL_DRAFT_ID,
          name: "Telegram design",
          local_role: "client",
          status: "draft",
          client_node_count: 5,
          server_node_count: 5,
          design_sha256: MULTI_TUNNEL_DESIGN_HASH,
          created_at: Math.floor(Date.now() / 1000) - 60,
          updated_at: Math.floor(Date.now() / 1000),
        }],
        total: 1,
        limit: 100,
      },
    });
  });
  await page.route("**/api/agents/outbound-peers", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        profiles: [{
          profile_id: MULTI_TUNNEL_PROFILE_ID,
          remote_manager_id: "00000000-0000-4000-8000-000000000202",
          remote_agent_id: "00000000-0000-4000-8000-000000000203",
          remote_role: "server",
          host: "manager.example.test",
          port: 7443,
          server_hostname: "manager.example.test",
          trust_mode: "paired-ca",
        }],
      },
    });
  });
  await page.route("**/api/core/tunnels/resolve", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    const body = route.request().postDataJSON() as {
      manifest: { manifest_version: number; tunnels: Array<{ name: string; design_sha256: string }> };
      local_role: string;
    };
    expect(body.local_role).toBe("client");
    expect(body.manifest).toEqual({
      manifest_version: 1,
      tunnels: [{ name: "Telegram design", design_sha256: MULTI_TUNNEL_DESIGN_HASH }],
    });
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        resolved: true,
        local_role: "client",
        manifest_sha256: MULTI_TUNNEL_MANIFEST_HASH,
        generation_sha256: "e".repeat(64),
        tunnel_count: 1,
        tunnels: [{
          name: "Telegram design",
          design_sha256: MULTI_TUNNEL_DESIGN_HASH,
          config_sha256: "f".repeat(64),
          node_count: 5,
        }],
        core_files_written: false,
        core_service_changed: false,
        peer_contacted: false,
        runtime_validation_required: true,
        runtime_validation_performed: false,
      },
    });
  });
  await page.route("**/api/core/multi-tunnel/deployment/prepare", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    const body = route.request().postDataJSON() as {
      deployment_id: string;
      manifest: { manifest_version: number; tunnels: unknown[] };
      local_role: string;
      remote_profile_id: string;
    };
    expect(body.deployment_id).toMatch(/^[0-9a-f-]{36}$/);
    expect(body.local_role).toBe("client");
    expect(body.remote_profile_id).toBe(MULTI_TUNNEL_PROFILE_ID);
    expect(body.manifest.manifest_version).toBe(1);
    expect(body.manifest.tunnels).toHaveLength(1);
    expect(JSON.stringify(body)).not.toContain("prepare_token");
    const prepared = multiTunnelRecord("prepared");
    prepared.deployment_id = body.deployment_id;
    await route.fulfill({ status: 200, contentType: "application/json", json: prepared });
  });
  await page.route("**/api/core/multi-tunnel/deployments/*/deploy", async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    const deploymentId = new URL(route.request().url()).pathname.split("/").filter(Boolean).slice(-2)[0];
    const result = multiTunnelRecord(deployResult, deployResult === "active" ? "healthy" : "rollback_required");
    result.deployment_id = deploymentId;
    if (deployResult === "active") {
      result.phase = "complete";
      result.peers = [
        { ...multiTunnelPeer("local", "client", "healthy"), lifecycle: { health: { status: "healthy" } } },
        { ...multiTunnelPeer("remote", "server", "healthy"), lifecycle: { health: { status: "healthy" } } },
      ];
    } else {
      result.phase = "rollback";
      result.peers = [
        { ...multiTunnelPeer("local", "client", "rollback_required"), rollback_state: "rollback_required" },
        { ...multiTunnelPeer("remote", "server", "rollback_required"), rollback_state: "rollback_required" },
      ];
    }
    await route.fulfill({
      status: deployResult === "active" ? 200 : 503,
      contentType: "application/json",
      json: result,
    });
  });
  await page.route("**/api/core/multi-tunnel/deployments/*/rollback", async (route) => {
    expect(route.request().method()).toBe("POST");
    const deploymentId = new URL(route.request().url()).pathname.split("/").filter(Boolean).slice(-2)[0];
    const result = multiTunnelRecord("rolled_back", "rolled_back");
    result.deployment_id = deploymentId;
    result.commit_performed = true;
    result.rollback_complete = true;
    result.peers = [
      { ...multiTunnelPeer("local", "client", "rolled_back"), rollback_state: "rolled_back" },
      { ...multiTunnelPeer("remote", "server", "rolled_back"), rollback_state: "rolled_back" },
    ];
    await route.fulfill({ status: 200, contentType: "application/json", json: result });
  });
  await page.route("**/api/core/multi-tunnel/deployments/*/cancel", async (route) => {
    expect(route.request().method()).toBe("POST");
    const deploymentId = new URL(route.request().url()).pathname.split("/").filter(Boolean).slice(-2)[0];
    const result = multiTunnelRecord("cancelled", "cancelled");
    result.deployment_id = deploymentId;
    result.commit_performed = false;
    result.rollback_complete = null;
    result.peers = [
      { ...multiTunnelPeer("local", "client", "cancelled"), rollback_state: "cancelled" },
      { ...multiTunnelPeer("remote", "server", "cancelled"), rollback_state: "cancelled" },
    ];
    await route.fulfill({ status: 200, contentType: "application/json", json: result });
  });

}

test("Multi-Tunnel v2 validates, prepares both endpoints, deploys Server-first, and supports exact rollback", async ({ page }) => {
  await installMultiTunnelUiFixtures(page, "active");
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const panel = page.locator(".multi-tunnel-deployment");
  await expect(panel.getByRole("heading", { name: "Multi-Tunnel Deployment" })).toBeVisible();
  await panel.locator(".multi-tunnel-draft-row").filter({ hasText: "Telegram design" }).locator("input").check();
  await expect(panel.getByRole("button", { name: "Validate local selection" })).toBeEnabled();

  await panel.getByRole("button", { name: "Validate local selection" }).click();
  await expect(panel).toContainText("Local manifest resolved");
  await expect(panel).toContainText("No Core files written, no service changed, no peer contacted");

  await panel.getByRole("button", { name: "Prepare both endpoints" }).click();
  await expect(panel).toContainText("Both Manager endpoints prepared matching, hash-bound generations");
  await expect(panel).toContainText("Deployment status:");
  await expect(panel).toContainText("prepared");
  await expect(panel).toContainText("WaterWall Core");
  await expect(panel.getByRole("button", { name: "Confirm live Deploy" })).toBeVisible();

  page.once("dialog", (dialog) => dialog.accept());
  await panel.getByRole("button", { name: "Confirm live Deploy" }).click();
  await expect(panel).toContainText("Deployment completed. Server was activated before Client");
  await expect(panel).toContainText("active");
  await expect(panel).toContainText("not an application-level Telegram test");

  page.once("dialog", (dialog) => dialog.accept());
  await panel.getByRole("button", { name: "Rollback this generation" }).click();
  await expect(panel).toContainText("Exact-generation rollback is confirmed on both endpoint Managers");
  await expect(panel).toContainText("rolled back");
});

test("Multi-Tunnel v2 keeps incomplete rollback visible and offers an exact-generation retry", async ({ page }) => {
  allowExpectedHttpFailure(page, "/api/core/multi-tunnel/deployments/*/deploy", 503);
  await installMultiTunnelUiFixtures(page, "rollback_required");
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const panel = page.locator(".multi-tunnel-deployment");
  await panel.locator(".multi-tunnel-draft-row").filter({ hasText: "Telegram design" }).locator("input").check();
  await panel.getByRole("button", { name: "Prepare both endpoints" }).click();
  await expect(panel).toContainText("Both Manager endpoints prepared matching, hash-bound generations");

  page.once("dialog", (dialog) => dialog.accept());
  await panel.getByRole("button", { name: "Confirm live Deploy" }).click();
  await expect(panel).toContainText("Retry exact rollback");
  await expect(panel).toContainText("rollback required");

  page.once("dialog", (dialog) => dialog.accept());
  await panel.getByRole("button", { name: "Retry exact rollback" }).click();
  await expect(panel).toContainText("Exact-generation rollback is confirmed on both endpoint Managers");
  await expect(panel).toContainText("rolled back");
});


test("Multi-Tunnel v2 lets the operator cancel prepared candidates without a live cutover", async ({ page }) => {
  await installMultiTunnelUiFixtures(page, "active");
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);

  const panel = page.locator(".multi-tunnel-deployment");
  await panel.locator(".multi-tunnel-draft-row").filter({ hasText: "Telegram design" }).locator("input").check();
  await panel.getByRole("button", { name: "Prepare both endpoints" }).click();
  await expect(panel).toContainText("Both Manager endpoints prepared matching, hash-bound generations");
  await expect(panel.getByRole("button", { name: "Cancel prepared candidates" })).toBeVisible();

  page.once("dialog", (dialog) => dialog.accept());
  await panel.getByRole("button", { name: "Cancel prepared candidates" }).click();
  await expect(panel).toContainText("Prepared candidates were cancelled or safely expired");
  await expect(panel).toContainText("cancelled");
  await expect(panel.getByRole("button", { name: "Confirm live Deploy" })).toHaveCount(0);
});

test("Remote VMess over WebSocket and TLS builds a SOCKS5 TCP/UDP exit with paired configs", async ({ page }) => {
  const submitted: Array<{
    client_config: { nodes: Array<Record<string, unknown>> };
    server_config: { nodes: Array<Record<string, unknown>> };
    pairs: Array<Record<string, unknown>>;
  }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as typeof submitted[number]);
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["x-csrf-token"]).toBeTruthy();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 3,
        pair_checks: [
          { client_node: "vmess", server_node: "vmess", checks: [
            "VMess client UUIDv5/UUID identity is present in local server credentials",
            "VmessClient TCP/UDP command selection versus VmessServer connect/udp flags",
            "VMess client body-security mode is allowed by the server",
          ] },
          { client_node: "websocket", server_node: "websocket", checks: [
            "HTTP wire-version capability intersection",
            "HTTP Host/authority match",
            "HTTP request path match",
            "WebSocket mode and handshake expectations",
            "HTTP request/response transport pairing",
          ] },
          { client_node: "tls", server_node: "tls", checks: [
            "TlsServer accepts any Client SNI",
            "TLS ALPN intersection includes http/1.1",
          ] },
        ],
        errors: [],
        warnings: [{
          path: "pairs[0].client.next",
          message: "VmessClient next is not a direct TCP connector; verify the complete byte-stream path through HttpClient.",
        }],
        runtime_validation_required: true,
        message: "Both config graphs and the VMess/WebSocket/TLS peer relationships passed.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Application proxy/ }).click();
  await page.getByRole("button", { name: "Show remote VMess over WebSocket / TLS setup" }).click();

  const builder = page.locator(".websocket-builder");
  await expect(builder).toBeVisible();
  await expect(builder.getByRole("heading", { name: "VMess over WebSocket and TLS remote exit" })).toBeVisible();
  await expect(builder.getByLabel("Server TCP/TLS port")).toHaveValue("443");
  await expect(builder.getByLabel("Local SOCKS5 port")).toHaveValue("1080");
  await expect(builder.getByLabel("WebSocket request path")).toHaveValue("/vmess");
  await expect(builder).toContainText("HTTP/1.1 WebSocket");
  await expect(builder).toContainText("fixed to 127.0.0.1");

  const uuidField = builder.getByLabel("Shared VMess UUID");
  const generatedUuid = await uuidField.inputValue();
  expect(generatedUuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);

  await builder.getByLabel("Remote WebSocket Server address").fill("198.51.100.20");
  await builder.getByLabel("WebSocket Host / TLS SNI").fill("tunnel.example.test");
  await builder.getByLabel("Server certificate-chain path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both VMess WebSocket endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("TLS ALPN intersection includes http/1.1");

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "vmess", server_node: "vmess" },
    { client_node: "websocket", server_node: "websocket" },
    { client_node: "tls", server_node: "tls" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpUdpListener", "Socks5Server", "VmessClient", "HttpClient", "TlsClient", "TcpConnector",
  ]);
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "HttpServer", "VmessServer", "TcpUdpConnector",
  ]);
  expect(request.client_config.nodes[0]).toMatchObject({
    settings: { address: "127.0.0.1", port: 1080 }, next: "socks",
  });
  expect(request.client_config.nodes[1]).toMatchObject({
    settings: { "no-auth": true, connect: true, udp: true, ipv4: "127.0.0.1" }, next: "vmess",
  });
  expect(request.client_config.nodes[2]).toMatchObject({
    settings: {
      uuid: generatedUuid, address: "dest_context->address", port: "dest_context->port",
      protocol: "dest_context->protocol", security: "aes-128-gcm",
      "dns-behaviour": { resolve: false },
    },
    next: "websocket",
  });
  expect(request.client_config.nodes[3]).toMatchObject({
    settings: { "http-version": 1, websocket: true, host: "tunnel.example.test", path: "/vmess" },
    next: "tls",
  });
  expect(request.client_config.nodes[4]).toMatchObject({
    settings: { sni: "tunnel.example.test", verify: true, alpns: ["http/1.1"] },
    next: "server",
  });
  expect(request.server_config.nodes[1]).toMatchObject({
    settings: {
      "cert-file": "/etc/waterwall/fullchain.pem",
      "key-file": "/etc/waterwall/privkey.pem",
      "select-alpns": ["http/1.1"],
    },
    next: "websocket",
  });
  expect(request.server_config.nodes[2]).toMatchObject({
    settings: { "http-version": 1, websocket: true, host: "tunnel.example.test", path: "/vmess" },
    next: "vmess",
  });
  expect(request.server_config.nodes[3]).toMatchObject({
    settings: { uuid: generatedUuid, connect: true, udp: true },
    next: "outbound",
  });
  expect(request.server_config.nodes[4]).toMatchObject({
    settings: { address: "dest_context->address", port: "dest_context->port", nodelay: true },
  });
  expect(JSON.stringify(request.client_config)).not.toContain("privkey.pem");

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-vmess-websocket-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-vmess-websocket-server.json");
});


test("guided TCP Reverse generates a Reality V2 peer carrier with a separate cover visitor branch", async ({ page }) => {
  type TestNode = {
    name: string;
    type: string;
    next?: string;
    settings?: Record<string, unknown>;
  };
  const submitted: Array<{
    client_config: { nodes: TestNode[] };
    server_config: { nodes: TestNode[] };
    pairs: Array<Record<string, unknown>>;
  }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as typeof submitted[number]);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 3,
        pair_checks: [
          { client_node: "reverse-client", server_node: "reverse-server", checks: ["shared reverse-secret-length"] },
          { client_node: "peer-carrier", server_node: "reverse-peer-inbound", checks: ["TCP peer carrier pair"] },
          { client_node: "reality-peer-client", server_node: "reality-peer-server", checks: [
            "shared Reality password matches",
            "shared Reality algorithm matches",
            "shared Reality salt matches",
            "shared Reality KDF iteration count matches",
            "RealityServer visitor destination reference exists",
            "Reality visitor TCP target host matches Client SNI",
          ] },
        ],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both Reverse endpoint graphs and the Reality V2 settings passed static validation.",
      },
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();

  const panel = page.locator(".reverse-builder-panel");
  await panel.getByRole("button", { name: "Show TCP Reverse setup" }).click();
  const builder = panel.locator(".reverse-builder");
  await expect(builder).toBeVisible();

  await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
  await builder.getByLabel("Peer carrier protection").selectOption("reality");
  await builder.getByLabel("Reality cover-site DNS name (SNI)").fill("www.example.net");
  await expect(builder.getByLabel("Server certificate-chain PEM path")).toHaveCount(0);
  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");

  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both Reverse endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("Reality visitor branch");
  await expect(builder).toContainText("Reality V2 uses the same generated Reality password");

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "reverse-client", server_node: "reverse-server" },
    { client_node: "peer-carrier", server_node: "reverse-peer-inbound" },
    { client_node: "reality-peer-client", server_node: "reality-peer-server" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "Bridge", "TcpConnector", "Bridge", "ReverseClient", "RealityClient", "TcpConnector",
  ]);
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "Bridge", "Bridge", "RealityServer", "ReverseServer", "TcpListener", "TcpConnector",
  ]);

  const clientByName = Object.fromEntries(request.client_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  const serverByName = Object.fromEntries(request.server_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  expect(clientByName["bridge-reverse"].next).toBe("reverse-client");
  expect(clientByName["reverse-client"].next).toBe("reality-peer-client");
  expect(clientByName["reality-peer-client"].next).toBe("peer-carrier");
  expect(clientByName["reality-peer-client"].settings).toMatchObject({
    sni: "www.example.net",
    verify: true,
    algorithm: "chacha20-poly1305",
    salt: "waterwall-reality",
    "kdf-iterations": 12000,
  });
  const generatedRealityPassword = clientByName["reality-peer-client"].settings.password;
  expect(generatedRealityPassword).toMatch(/^[A-Za-z0-9_-]{32}$/);
  expect(serverByName["reverse-peer-inbound"].next).toBe("reality-peer-server");
  expect(serverByName["reality-peer-server"].next).toBe("reverse-server");
  expect(serverByName["reality-peer-server"].settings).toMatchObject({
    destination: "reality-visitor-site",
    password: generatedRealityPassword,
    algorithm: "chacha20-poly1305",
    salt: "waterwall-reality",
    "kdf-iterations": 12000,
  });
  expect(serverByName["reality-visitor-site"].settings).toEqual({
    address: "www.example.net", port: 443, nodelay: true,
  });
  expect(
    clientByName["reverse-client"].settings["reverse-secret"],
  ).toBe(serverByName["reverse-server"].settings["reverse-secret"]);

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-reverse-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-reverse-server.json");
});


const reverseMuxCarriers = [
  { mode: "tls", wrapper: "tls-peer-client", serverWrapper: "tls-peer-server", label: "TLS" },
  { mode: "reality", wrapper: "reality-peer-client", serverWrapper: "reality-peer-server", label: "Reality" },
  { mode: "plain", wrapper: null, serverWrapper: null, label: "plain TCP" },
] as const;

for (const carrierCase of reverseMuxCarriers) {
  test(`guided TCP Reverse keeps Mux between Reverse and the ${carrierCase.label} parent carrier`, async ({ page }) => {
    type TestNode = {
      name: string;
      type: string;
      next?: string;
      settings?: Record<string, unknown>;
    };
    const submitted: Array<{
      client_config: { nodes: TestNode[] };
      server_config: { nodes: TestNode[] };
      pairs: Array<Record<string, unknown>>;
    }> = [];
    await page.route("**/api/validate/pair", async (route) => {
      submitted.push(route.request().postDataJSON() as typeof submitted[number]);
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        json: {
          valid: true,
          pair_count: carrierCase.mode === "plain" ? 3 : 4,
          pair_checks: [
            { client_node: "reverse-client", server_node: "reverse-server", checks: ["shared reverse-secret-length"] },
            { client_node: "peer-carrier", server_node: "reverse-peer-inbound", checks: ["TCP peer carrier pair"] },
            { client_node: "mux-peer-client", server_node: "mux-peer-server", checks: [
              "MuxClient Ping probes have a MuxServer Pong responder",
              "MuxClient per-parent child cap does not exceed MuxServer cap",
              "ReverseClient feeds MuxClient directly",
              "MuxServer feeds ReverseServer directly and ReverseServer retains direct Bridge adjacency",
              "Mux parent transport is a paired ordered TCP/TLS/Reality byte stream",
            ] },
            ...(carrierCase.mode === "tls" ? [{ client_node: "tls-peer-client", server_node: "tls-peer-server", checks: ["TlsClient certificate verification enabled"] }] : []),
            ...(carrierCase.mode === "reality" ? [{ client_node: "reality-peer-client", server_node: "reality-peer-server", checks: ["shared Reality password matches"] }] : []),
          ],
          errors: [],
          warnings: [],
          runtime_validation_required: true,
          message: "Both Reverse graphs and the Mux parent stream topology passed static validation.",
        },
      });
    });

    await signIn(page);
    await navigate(page, "Tunnel Builder");
    await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();

    const panel = page.locator(".reverse-builder-panel");
    await panel.getByRole("button", { name: "Show TCP Reverse setup" }).click();
    const builder = panel.locator(".reverse-builder");
    await expect(builder).toBeVisible();

    await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
    await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");
    await builder.getByLabel("Peer carrier protection").selectOption(carrierCase.mode);
    if (carrierCase.mode === "tls") {
      await builder.getByLabel("Server TLS name (SNI)").fill("tunnel.example.net");
      await builder.getByLabel("Server certificate-chain PEM path").fill("/etc/waterwall/fullchain.pem");
      await builder.getByLabel("Server private-key PEM path").fill("/etc/waterwall/privkey.pem");
    } else if (carrierCase.mode === "reality") {
      await builder.getByLabel("Reality cover-site DNS name (SNI)").fill("www.example.net");
    }

    await builder.getByLabel("Multiplex Reverse links with MuxClient / MuxServer").check();
    await expect(builder.getByLabel("Mux parent rotation mode")).toHaveValue("counter");
    await expect(builder.getByLabel("Mux child streams per parent connection")).toHaveValue("128");
    await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
    await expect(builder.getByText("Both Reverse endpoint graphs are valid")).toBeVisible();

    const request = submitted[0];
    const clientByName = Object.fromEntries(request.client_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
    const serverByName = Object.fromEntries(request.server_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
    expect(clientByName["reverse-client"].next).toBe("mux-peer-client");
    expect(clientByName["mux-peer-client"].settings).toMatchObject({
      mode: "counter",
      "connection-capacity": 128,
      keepalive: true,
      "max-children": 10000,
    });
    expect(clientByName["mux-peer-client"].next).toBe(carrierCase.wrapper ?? "peer-carrier");
    expect(serverByName["mux-peer-server"].settings).toMatchObject({
      keepalive: true,
      "max-children": 10000,
    });
    expect(serverByName["mux-peer-server"].next).toBe("reverse-server");
    expect(serverByName["reverse-server"].next).toBe("bridge-reverse");
    expect(serverByName["reverse-peer-inbound"].next).toBe(carrierCase.serverWrapper ?? "mux-peer-server");

    if (carrierCase.mode === "tls") {
      expect(clientByName["tls-peer-client"].next).toBe("peer-carrier");
      expect(serverByName["tls-peer-server"].next).toBe("mux-peer-server");
      expect(request.pairs).toContainEqual({ client_node: "tls-peer-client", server_node: "tls-peer-server" });
    } else if (carrierCase.mode === "reality") {
      expect(clientByName["reality-peer-client"].next).toBe("peer-carrier");
      expect(serverByName["reality-peer-server"].next).toBe("mux-peer-server");
      expect(serverByName["reality-peer-server"].settings?.destination).toBe("reality-visitor-site");
      expect(serverByName["reality-visitor-site"].settings).toEqual({
        address: "www.example.net", port: 443, nodelay: true,
      });
      expect(request.pairs).toContainEqual({ client_node: "reality-peer-client", server_node: "reality-peer-server" });
    }

    expect(request.pairs).toContainEqual({ client_node: "mux-peer-client", server_node: "mux-peer-server" });
    expect(request.client_config.nodes.map((node) => node.type)).toContain("MuxClient");
    expect(request.server_config.nodes.map((node) => node.type)).toContain("MuxServer");
    await expect(builder).toContainText("Mux only combines multiple reverse child streams");
  });
}

test("guided TCP Reverse generates each documented Mux parent rotation mode", async ({ page }) => {
  const submitted: Array<{ client_config: { nodes: Array<Record<string, unknown>> } }> = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as typeof submitted[number]);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: {
        valid: true,
        pair_count: 3,
        pair_checks: [{ checks: ["MuxClient parent rotation mode is client-only"] }],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
      },
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const panel = page.locator(".reverse-builder-panel");
  await panel.getByRole("button", { name: "Show TCP Reverse setup" }).click();
  const builder = panel.locator(".reverse-builder");
  await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");
  await builder.getByLabel("Peer carrier protection").selectOption("tls");
  await builder.getByLabel("Server TLS name (SNI)").fill("tunnel.example.net");
  await builder.getByLabel("Server certificate-chain PEM path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key PEM path").fill("/etc/waterwall/privkey.pem");
  await builder.getByLabel("Multiplex Reverse links with MuxClient / MuxServer").check();

  const cases = [
    { mode: "counter", field: "Mux child streams per parent connection", value: 128, key: "connection-capacity" },
    { mode: "timer", field: "Mux parent rotation interval (milliseconds)", value: 30000, key: "connection-duration-ms" },
    { mode: "fixed-connections-count", field: "Mux parent connections per worker", value: 2, key: "per-worker-connections-count" },
  ] as const;
  for (const [index, item] of cases.entries()) {
    await builder.getByLabel("Mux parent rotation mode").selectOption(item.mode);
    await expect(builder.getByLabel(item.field)).toHaveValue(String(item.value));
    await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
    await expect(builder.getByText("Both Reverse endpoint graphs are valid")).toBeVisible();
    const mux = submitted[index].client_config.nodes.find((node) => node.type === "MuxClient");
    expect(mux?.settings).toMatchObject({ mode: item.mode, [item.key]: item.value });
  }
});


test("network family provides a pair-validated TLS Multi-Path TCP template", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = {
    client_config: { nodes: TestNode[] };
    server_config: { nodes: TestNode[] };
    pairs: Array<{ client_node: string; server_node: string }>;
  };
  const submitted: RequestBody[] = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        valid: true, pair_count: 3,
        pair_checks: [
          { client_node: "stripe-client", server_node: "stripe-server", checks: ["client connection count does not exceed server max-connections", "receive windows and other tuning settings remain endpoint-local"] },
          { client_node: "peer-carrier", server_node: "peer-listener", checks: ["TCP peer carrier pair"] },
          { client_node: "tls-client", server_node: "tls-server", checks: ["TlsClient certificate verification enabled"] },
        ],
        errors: [], warnings: [], runtime_validation_required: true,
        message: "Both Multi-Path endpoint graphs passed static schema, graph and pair validation.",
      }),
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const panel = page.locator(".multipath-builder-panel");
  await panel.getByRole("button", { name: "Show Multi-Path TCP setup" }).click();
  const builder = panel.locator(".multipath-builder");
  await expect(builder).toBeVisible();
  await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");
  await builder.getByLabel("Server TLS name (SNI)").fill("tunnel.example.net");
  await builder.getByLabel("Server certificate-chain PEM path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key PEM path").fill("/etc/waterwall/privkey.pem");
  await builder.getByLabel("Striped TCP connections per application stream").fill("8");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both Multi-Path endpoint graphs are valid")).toBeVisible();
  await expect(builder).toContainText("Striping can help only when the path has unused aggregate capacity");
  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "stripe-client", server_node: "stripe-server" },
    { client_node: "peer-carrier", server_node: "peer-listener" },
    { client_node: "tls-client", server_node: "tls-server" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "ConnectionStripeClient", "TlsClient", "TcpConnector"]);
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "TlsServer", "ConnectionStripeServer", "TcpConnector"]);
  const clientByName = Object.fromEntries(request.client_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  const serverByName = Object.fromEntries(request.server_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  expect(clientByName["stripe-client"].settings).toMatchObject({
    connections: 8, "receive-window-bytes": 1048576, "max-buffered-bytes": 4194304,
  });
  expect(clientByName["stripe-client"].next).toBe("tls-client");
  expect(clientByName["tls-client"].settings).toMatchObject({ sni: "tunnel.example.net", verify: true });
  expect(serverByName["peer-listener"].settings).toMatchObject({
    address: "0.0.0.0", port: 9443, whitelist: ["198.51.100.20/32"],
  });
  expect(serverByName["tls-server"].next).toBe("stripe-server");
  expect(serverByName["stripe-server"].settings).toMatchObject({
    "max-connections": 32, "receive-window-bytes": 1048576, "max-buffered-bytes": 4194304,
  });
  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-multipath-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-multipath-server.json");
});

test("Multi-Path template keeps plain TCP separate and rejects member counts outside 1–32", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = {
    client_config: { nodes: TestNode[] };
    server_config: { nodes: TestNode[] };
    pairs: Array<{ client_node: string; server_node: string }>;
  };
  const submitted: RequestBody[] = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200, contentType: "application/json",
      body: JSON.stringify({
        valid: true, pair_count: 2,
        pair_checks: [
          { client_node: "stripe-client", server_node: "stripe-server", checks: ["client connection count does not exceed server max-connections"] },
          { client_node: "peer-carrier", server_node: "peer-listener", checks: ["TCP peer carrier pair"] },
        ],
        errors: [], warnings: [], runtime_validation_required: true,
        message: "Both plain TCP Multi-Path endpoint graphs passed static validation.",
      }),
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const panel = page.locator(".multipath-builder-panel");
  await panel.getByRole("button", { name: "Show Multi-Path TCP setup" }).click();
  const builder = panel.locator(".multipath-builder");
  await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");
  await builder.getByLabel("Peer carrier protection").selectOption("plain");
  await builder.getByLabel("Striped TCP connections per application stream").fill("33");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByRole("alert")).toContainText("integer from 1 through 32");
  expect(submitted).toHaveLength(0);
  await builder.getByLabel("Striped TCP connections per application stream").fill("1");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both Multi-Path endpoint graphs are valid")).toBeVisible();
  const request = submitted[0];
  expect(request.client_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "ConnectionStripeClient", "TcpConnector"]);
  expect(request.server_config.nodes.map((node) => node.type)).toEqual(["TcpListener", "ConnectionStripeServer", "TcpConnector"]);
  expect(request.pairs).toEqual([
    { client_node: "stripe-client", server_node: "stripe-server" },
    { client_node: "peer-carrier", server_node: "peer-listener" },
  ]);
  await expect(builder).toContainText("Plain TCP does not encrypt or authenticate the peer");
});


test("network family provides a pair-validated TLS Half-Duplex TCP template", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = {
    client_config: { name: string; nodes: TestNode[] };
    server_config: { name: string; nodes: TestNode[] };
    pairs: Array<{ client_node: string; server_node: string }>;
  };
  const submitted: RequestBody[] = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        valid: true,
        pair_count: 3,
        pair_checks: [
          { checks: ["HalfDuplexClient/HalfDuplexServer node-type pairing", "the server matches two transport lines using the generated 17-byte intro and pair ID"] },
          { checks: ["TlsClient certificate verification enabled"] },
          { checks: ["TCP peer carrier pair"] },
        ],
        errors: [],
        warnings: [],
        runtime_validation_required: true,
        message: "Both Half-Duplex endpoint graphs passed static schema, graph and pair validation.",
      }),
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();

  const panel = page.locator(".halfduplex-builder-panel");
  await panel.getByRole("button", { name: "Show Half-Duplex TCP setup" }).click();
  const builder = panel.locator(".halfduplex-builder");
  await expect(builder).toBeVisible();
  await expect(builder).toContainText("Two protected transport connections per application stream");

  await builder.getByLabel("Reachable Server address (peer)").fill("server.example.net");
  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("198.51.100.20/32");
  await builder.getByLabel("Server TLS name (SNI)").fill("tunnel.example.net");
  await builder.getByLabel("Server certificate-chain PEM path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key PEM path").fill("/etc/waterwall/privkey.pem");

  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByText("Both Half-Duplex endpoint graphs are valid")).toBeVisible();
  expect(submitted).toHaveLength(1);

  const request = submitted[0];
  expect(request.pairs).toEqual([
    { client_node: "halfduplex-client", server_node: "halfduplex-server" },
    { client_node: "tls-client", server_node: "tls-server" },
    { client_node: "peer-carrier", server_node: "peer-listener" },
  ]);
  expect(request.client_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "HalfDuplexClient", "TlsClient", "TcpConnector",
  ]);
  expect(request.server_config.nodes.map((node) => node.type)).toEqual([
    "TcpListener", "TlsServer", "HalfDuplexServer", "TcpConnector",
  ]);

  const client = Object.fromEntries(request.client_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  const server = Object.fromEntries(request.server_config.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  expect(client["client-inbound"].settings).toMatchObject({ address: "127.0.0.1", port: 1080 });
  expect(client["halfduplex-client"].settings).toEqual({});
  expect(client["halfduplex-client"].next).toBe("tls-client");
  expect(client["tls-client"].settings).toMatchObject({
    sni: "tunnel.example.net", verify: true, alpns: ["http/1.1"],
  });
  expect(client["tls-client"].next).toBe("peer-carrier");
  expect(client["peer-carrier"].settings).toMatchObject({
    address: "server.example.net",
    port: 9443,
    "dns-behaviour": { resolve: true, strategy: "only-ipv4" },
  });

  expect(server["peer-listener"].settings).toMatchObject({
    address: "0.0.0.0", port: 9443, whitelist: ["198.51.100.20/32"],
  });
  expect(server["tls-server"].settings).toMatchObject({
    "cert-file": "/etc/waterwall/fullchain.pem",
    "key-file": "/etc/waterwall/privkey.pem",
    sni: "tunnel.example.net",
    "select-alpns": ["http/1.1"],
  });
  expect(server["tls-server"].next).toBe("halfduplex-server");
  expect(server["halfduplex-server"].settings).toEqual({});
  expect(server["halfduplex-server"].next).toBe("local-service");
  expect(server["local-service"].settings).toMatchObject({ address: "127.0.0.1", port: 8080 });

  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-halfduplex-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-halfduplex-server.json");

  await expect(builder).toContainText("The internal 17-byte Half-Duplex pairing intro");
  await expect(builder).toContainText("not authentication or encryption");
});

test("Half-Duplex TCP template rejects unsafe or incomplete endpoint inputs before calling the pair validator", async ({ page }) => {
  const submitted: unknown[] = [];
  await page.route("**/api/validate/pair", async (route) => {
    submitted.push(route.request().postDataJSON());
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ valid: true, errors: [], warnings: [], pair_checks: [], runtime_validation_required: true }) });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const panel = page.locator(".halfduplex-builder-panel");
  await panel.getByRole("button", { name: "Show Half-Duplex TCP setup" }).click();
  const builder = panel.locator(".halfduplex-builder");
  const peerAddress = builder.getByLabel("Reachable Server address (peer)");
  await peerAddress.fill("[2001:db8::1]");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByRole("alert")).toContainText("IPv4-only Server peer listener");
  expect(submitted).toHaveLength(0);

  await peerAddress.fill("999.999.999.999");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByRole("alert")).toContainText("IPv4-only Server peer listener");
  expect(submitted).toHaveLength(0);

  await peerAddress.fill("server.example.net");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByRole("alert")).toContainText("Client host's public IPv4 address or CIDR");
  expect(submitted).toHaveLength(0);

  await builder.getByLabel("Client public IPv4 / CIDR allowlist").fill("0.0.0.0/0");
  await builder.getByLabel("Server TLS name (SNI)").fill("tunnel.example.net");
  await builder.getByLabel("Server certificate-chain PEM path").fill("/etc/waterwall/fullchain.pem");
  await builder.getByLabel("Server private-key PEM path").fill("/etc/waterwall/privkey.pem");
  await builder.getByRole("button", { name: "Validate and generate both configs" }).click();
  await expect(builder.getByRole("alert")).toContainText("Client host's public IPv4 address or CIDR");
  expect(submitted).toHaveLength(0);
});

test("network family provides a browser-only WireGuard Client handoff without sending Client private keys or PSK to Manager APIs", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = { name: string; nodes: TestNode[] };
  const submitted: RequestBody[] = [];
  const apiPostPaths: string[] = [];
  const apiMutations: string[] = [];
  const clientPrivateKey = "OifMN24K7a2acdnkULTG5pAypdiSdqmTAHlbjlRi+tk=";
  const clientPublicKey = "lOJxqZ1QQqyACY38LcAckO2CitX+sdc1laPmDZOhrRg=";
  const serverPrivateKey = "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=";
  const serverPublicKey = "GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=";
  const presharedKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
  await page.route("**/api/validate/config", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ valid: true, errors: [], warnings: [], nodes_checked: 3 }),
    });
  });
  await signIn(page);
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (request.method() === "POST" && pathname.startsWith(PANEL_PATH + "/api/")) {
      apiPostPaths.push(pathname);
    }
    if (!["GET", "HEAD"].includes(request.method()) && pathname.startsWith(PANEL_PATH + "/api/")) {
      apiMutations.push(request.method() + " " + pathname);
    }
  });
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const builder = page.locator(".wireguard-builder");
  await expect(builder).toBeVisible();
  await expect(builder).toContainText("Layer-3 packet path");
  await expect(builder).toContainText("real private keys and the optional PSK remain in this browser");

  const transfer = builder.locator(".wireguard-client-transfer");
  await expect(transfer.getByRole("heading", { name: "Browser-only WireGuard Client handoff" })).toBeVisible();
  const importField = transfer.getByLabel("WWM-WGCLIENT1 code to import");
  await importField.fill("WWM-WGCLIENT1:not-a-valid-payload");
  await transfer.getByRole("button", { name: "Validate and import Client code" }).click();
  await expect(transfer.getByRole("alert")).toBeVisible();
  expect(submitted).toHaveLength(0);
  expect(apiPostPaths).toEqual([]);
  expect(apiMutations).toEqual([]);
  await importField.fill("");

  await builder.getByLabel("Server hostname or IPv4 address").fill("server.example.net");
  await builder.getByLabel("Client WireGuard private key (Base64)").fill(clientPrivateKey);
  await builder.getByLabel("Client WireGuard public key (Base64)").fill(clientPublicKey);
  await builder.getByLabel("Server WireGuard private key (Base64)").fill(serverPrivateKey);
  await builder.getByLabel("Server WireGuard public key (Base64)").fill(serverPublicKey);
  await builder.getByRole("checkbox", { name: /Use an additional shared preshared key/ }).check();
  await builder.getByLabel("Shared WireGuard preshared key (Base64)").fill(presharedKey);
  await builder.getByLabel(/I have independently verified both private\/public key pairs/).check();
  await builder.getByRole("button", { name: "Validate and generate WireGuard configs" }).click();
  await expect(builder.getByText("Both WireGuard packet graphs passed structural validation")).toBeVisible();
  expect(submitted).toHaveLength(2);
  const clientRequest = submitted.find((config) => config.name === "wireguard-packet-client");
  const serverRequest = submitted.find((config) => config.name === "wireguard-packet-server");
  expect(clientRequest).toBeTruthy();
  expect(serverRequest).toBeTruthy();
  expect(clientRequest?.nodes.map((node) => node.type)).toEqual(["TunDevice", "WireGuardClient", "UdpConnector"]);
  expect(serverRequest?.nodes.map((node) => node.type)).toEqual(["UdpListener", "WireGuardServer", "TunDevice"]);
  const serializedRequests = JSON.stringify(submitted);
  expect(serializedRequests).not.toContain(clientPrivateKey);
  expect(serializedRequests).not.toContain(serverPrivateKey);
  expect(serializedRequests).not.toContain(presharedKey);
  const clientNode = clientRequest?.nodes.find((node) => node.type === "WireGuardClient");
  const serverNode = serverRequest?.nodes.find((node) => node.type === "WireGuardServer");
  expect(clientNode?.settings?.privatekey).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  expect(serverNode?.settings?.privatekey).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  expect(clientNode?.settings?.peers).toEqual([expect.objectContaining({
    publickey: serverPublicKey,
    allowedips: "10.80.0.0/24",
    endpoint: "server.example.net:51820",
  })]);
  expect(serverNode?.settings).toMatchObject({
    mode: "packet",
    peers: [expect.objectContaining({
      publickey: clientPublicKey,
      allowedips: "10.77.0.2/32",
    })],
  });
  expect(((clientNode?.settings?.peers as Array<Record<string, unknown>>)[0])).not.toHaveProperty("presharedkey");
  expect(apiPostPaths).toEqual([PANEL_PATH + "/api/validate/config", PANEL_PATH + "/api/validate/config"]);
  expect(apiMutations).toEqual(["POST " + PANEL_PATH + "/api/validate/config", "POST " + PANEL_PATH + "/api/validate/config"]);

  await transfer.getByRole("button", { name: "Create browser-only Client code" }).click();
  const code = await transfer.getByLabel("Generated WWM-WGCLIENT1 Client code").inputValue();
  expect(code).toMatch(/^WWM-WGCLIENT1:[A-Za-z0-9_-]+$/);
  expect(submitted).toHaveLength(2);
  const envelope = JSON.parse(Buffer.from(code.slice("WWM-WGCLIENT1:".length), "base64url").toString("utf8")) as {
    format: string;
    version: number;
    client_config: { name: string; nodes: Array<{ type: string; settings?: Record<string, unknown> }> };
  };
  expect(envelope).toMatchObject({ format: "WWM-WGCLIENT1", version: 1 });
  expect(envelope.client_config.name).toBe("wireguard-packet-client");
  expect(envelope.client_config.nodes.map((node) => node.type)).toEqual(["TunDevice", "WireGuardClient", "UdpConnector"]);
  const exportedClientNode = envelope.client_config.nodes.find((node) => node.type === "WireGuardClient");
  const exportedClientText = JSON.stringify(envelope.client_config);
  expect(exportedClientText).toContain(clientPrivateKey);
  expect(exportedClientText).toContain(presharedKey);
  expect(exportedClientText).not.toContain(serverPrivateKey);
  expect(exportedClientNode?.settings?.privatekey).toBe(clientPrivateKey);
  expect(exportedClientNode?.settings?.peers).toEqual([expect.objectContaining({
    publickey: serverPublicKey,
    presharedkey: presharedKey,
  })]);

  // This format is deliberately unsigned and has no expiry or replay protection.
  // Validate its strict envelope and graph contract without pretending it authenticates a sender.
  const encodeTestEnvelope = (value: unknown) =>
    `WWM-WGCLIENT1:${Buffer.from(JSON.stringify(value), "utf8").toString("base64url")}`;
  const unsupportedVersion = { ...envelope, version: 2 };
  const unexpectedEnvelopeField = { ...envelope, unexpected: true };
  const invalidGraphEnvelope = JSON.parse(JSON.stringify(envelope)) as typeof envelope;
  invalidGraphEnvelope.client_config.nodes.pop();
  const invalidKeyEnvelope = JSON.parse(JSON.stringify(envelope)) as typeof envelope;
  const invalidWireGuardNode = invalidKeyEnvelope.client_config.nodes.find((node) => node.type === "WireGuardClient");
  if (!invalidWireGuardNode?.settings) throw new Error("Generated WireGuard Client node is missing settings.");
  invalidWireGuardNode.settings.privatekey = "not-a-valid-WireGuard-key";
  const duplicateKeyJson = `{"format":"WWM-WGCLIENT1","version":1,"version":1,"client_config":${JSON.stringify(envelope.client_config)}}`;
  const duplicateKeyCode = `WWM-WGCLIENT1:${Buffer.from(duplicateKeyJson, "utf8").toString("base64url")}`;
  const duplicateNestedKeyJson = `{"format":"WWM-WGCLIENT1","version":1,"client_config":{"name":"wireguard-packet-client","name":"wireguard-packet-client","nodes":${JSON.stringify(envelope.client_config.nodes)}}}`;
  const duplicateNestedKeyCode = `WWM-WGCLIENT1:${Buffer.from(duplicateNestedKeyJson, "utf8").toString("base64url")}`;
  const malformedCodes = [
    duplicateKeyCode,
    duplicateNestedKeyCode,
    encodeTestEnvelope(unsupportedVersion),
    encodeTestEnvelope(unexpectedEnvelopeField),
    encodeTestEnvelope(invalidGraphEnvelope),
    encodeTestEnvelope(invalidKeyEnvelope),
    `${code}=`,
    `WWM-WGCLIENT1:${Buffer.from("{", "utf8").toString("base64url")}`,
    `WWM-WGCLIENT1:${Buffer.from([0xff, 0xff]).toString("base64url")}`,
    `WWM-WGCLIENT1:${"A".repeat(64 * 1024)}`,
  ];
  for (const malformedCode of malformedCodes) {
    await importField.fill(malformedCode);
    await transfer.getByRole("button", { name: "Validate and import Client code" }).click();
    await expect(transfer.getByRole("alert")).toBeVisible();
  }
  expect(submitted).toHaveLength(2);
  expect(apiPostPaths).toHaveLength(2);
  expect(apiMutations).toHaveLength(2);

  await importField.fill(code);
  await transfer.getByRole("button", { name: "Validate and import Client code" }).click();
  await expect(transfer.locator(".modular-message").filter({ hasText: "no Manager-side draft or Core configuration was created" })).toBeVisible();
  expect(submitted).toHaveLength(3);
  const importedValidation = submitted[2];
  const importedWireGuard = importedValidation.nodes.find((node) => node.type === "WireGuardClient");
  expect(importedValidation.name).toBe("wireguard-packet-client");
  expect(JSON.stringify(importedValidation)).not.toContain(clientPrivateKey);
  expect(JSON.stringify(importedValidation)).not.toContain(serverPrivateKey);
  expect(JSON.stringify(importedValidation)).not.toContain(presharedKey);
  expect(importedWireGuard?.settings?.privatekey).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  expect(((importedWireGuard?.settings?.peers as Array<Record<string, unknown>>)[0])).not.toHaveProperty("presharedkey");
  expect(apiPostPaths).toEqual([
    PANEL_PATH + "/api/validate/config",
    PANEL_PATH + "/api/validate/config",
    PANEL_PATH + "/api/validate/config",
  ]);
  expect(apiMutations).toEqual([
    "POST " + PANEL_PATH + "/api/validate/config",
    "POST " + PANEL_PATH + "/api/validate/config",
    "POST " + PANEL_PATH + "/api/validate/config",
  ]);

  const importedDownloadPromise = page.waitForEvent("download");
  await transfer.getByRole("button", { name: "Download imported Client config" }).click();
  const importedDownload = await importedDownloadPromise;
  expect(importedDownload.suggestedFilename()).toBe("waterwall-wireguard-client-imported.json");
  const importedPath = await importedDownload.path();
  expect(importedPath).toBeTruthy();
  const importedConfig = JSON.parse(await readFile(importedPath as string, "utf8")) as {
    name: string;
    nodes: Array<{ type: string; settings?: Record<string, unknown> }>;
  };
  const downloadedWireGuard = importedConfig.nodes.find((node) => node.type === "WireGuardClient");
  expect(importedConfig.name).toBe("wireguard-packet-client");
  expect(downloadedWireGuard?.settings?.privatekey).toBe(clientPrivateKey);
  expect(((downloadedWireGuard?.settings?.peers as Array<Record<string, unknown>>)[0]).presharedkey).toBe(presharedKey);

  const preview = builder.getByText("Show endpoint config previews (contain private keys)");
  await preview.click();
  const clientDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Client config" }).click();
  expect((await clientDownload).suggestedFilename()).toBe("waterwall-wireguard-client.json");
  const serverDownload = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download Server config" }).click();
  expect((await serverDownload).suggestedFilename()).toBe("waterwall-wireguard-server.json");
});

test("guided WireGuard connection mode builds an account-backed IPv4 exit and protects credentials", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = { name: string; nodes: TestNode[] };
  const submitted: RequestBody[] = [];
  const apiMutations: string[] = [];
  const serverPrivateKey = "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=";
  const serverPublicKey = "GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=";
  const accountPassword = "wireguard-user-secret";

  await page.route("**/api/validate/config", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      json: { valid: true, errors: [], warnings: [], nodes_checked: 3, runtime_validation_required: true },
    });
  });
  await signIn(page);
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (!["GET", "HEAD"].includes(request.method()) && pathname.startsWith(PANEL_PATH + "/api/")) {
      apiMutations.push(request.method() + " " + pathname);
    }
  });

  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const builder = page.locator(".wireguard-builder");
  await builder.getByRole("button", { name: "Connection mode (accounts)" }).click();
  const connection = builder.locator(".wireguard-connection-builder");
  await expect(connection).toBeVisible();
  await expect(connection).toContainText("unfragmented IPv4 TCP and UDP");
  await expect(connection).toContainText("The Server has no TUN interface");
  await connection.getByLabel("Server hostname or IPv4 address").fill("server.example.net");
  await connection.getByLabel("Account password (stored in the Server users database)").fill(accountPassword);
  await connection.getByLabel("Server WireGuard private key (Base64)").fill(serverPrivateKey);
  await connection.getByLabel("Server WireGuard public key (Base64)").fill(serverPublicKey);
  await connection.getByLabel(/I have independently verified that the Server public key/).check();

  const controlSecret = await connection.getByLabel("AuthenticationClient control secret").inputValue();
  expect(controlSecret).toMatch(/^wwg-[A-Za-z0-9_-]{43}$/);
  await connection.getByRole("button", { name: "Validate and generate connection-mode files" }).click();
  await expect(connection.getByText("Client graph and account-backed Server graph passed schema/graph validation")).toBeVisible();

  expect(submitted).toHaveLength(2);
  const clientRequest = submitted.find((config) => config.name === "wireguard-connection-client");
  const serverRequest = submitted.find((config) => config.name === "wireguard-connection-server");
  expect(clientRequest).toBeTruthy();
  expect(serverRequest).toBeTruthy();
  expect(clientRequest?.nodes.map((node) => node.type)).toEqual(["TunDevice", "WireGuardClient", "UdpConnector"]);
  expect(serverRequest?.nodes.map((node) => node.type)).toEqual([
    "UdpListener", "WireGuardServer", "TcpUdpConnector", "AuthenticationClient", "AuthenticationServer",
  ]);

  const clientTun = clientRequest?.nodes.find((node) => node.type === "TunDevice");
  const clientWireGuard = clientRequest?.nodes.find((node) => node.type === "WireGuardClient");
  const clientCarrier = clientRequest?.nodes.find((node) => node.type === "UdpConnector");
  const serverWireGuard = serverRequest?.nodes.find((node) => node.type === "WireGuardServer");
  const authClient = serverRequest?.nodes.find((node) => node.type === "AuthenticationClient");
  const authServer = serverRequest?.nodes.find((node) => node.type === "AuthenticationServer");
  expect(clientTun?.settings).toMatchObject({
    "device-name": "ww-client",
    "device-ip": "10.50.0.5/24",
    "route-table": "off",
    "system-route": false,
  });
  expect(clientWireGuard?.settings?.privatekey).toBe("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  expect(clientWireGuard?.settings?.peers).toEqual([expect.objectContaining({
    publickey: serverPublicKey,
    endpoint: "server.example.net:51820",
    allowedips: "0.0.0.0/0",
    persistentkeepalive: 25,
  })]);
  expect(clientCarrier?.settings).toEqual({ address: "dest_context->address", port: "dest_context->port" });
  expect(serverWireGuard?.settings).toMatchObject({
    mode: "connection",
    "auth-client-node-name": "accounts",
    privatekey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
  });
  expect(serverWireGuard?.settings).not.toHaveProperty("peers");
  expect(authClient?.settings).toEqual({ name: "edge", secret: "redacted-control-secret" });
  expect(authServer?.settings).toMatchObject({
    "db-path": "wireguard-users.json",
    "file-save-rate-ms": 60000,
    "auth-clients": [{
      name: "edge",
      secret: "redacted-control-secret",
      "allow-user-pull": true,
      "allow-stats-push": true,
      "allow-user-write": false,
    }],
  });
  expect(JSON.stringify(submitted)).not.toContain(accountPassword);
  expect(JSON.stringify(submitted)).not.toContain(serverPrivateKey);
  expect(JSON.stringify(submitted)).not.toContain(controlSecret);
  expect(apiMutations).toEqual([
    "POST " + PANEL_PATH + "/api/validate/config",
    "POST " + PANEL_PATH + "/api/validate/config",
  ]);

  const clientDownloadPromise = page.waitForEvent("download");
  await connection.getByRole("button", { name: "Download Client config" }).click();
  const clientDownload = await clientDownloadPromise;
  expect(clientDownload.suggestedFilename()).toBe("waterwall-wireguard-connection-client.json");
  const clientPath = await clientDownload.path();
  expect(clientPath).toBeTruthy();
  const downloadedClient = JSON.parse(await readFile(clientPath as string, "utf8")) as {
    nodes: Array<{ type: string; settings?: Record<string, unknown> }>;
  };
  const downloadedWireGuard = downloadedClient.nodes.find((node) => node.type === "WireGuardClient");
  expect(downloadedWireGuard?.settings?.privatekey).toBe("OifMN24K7a2acdnkULTG5pAypdiSdqmTAHlbjlRi+tk=");

  const usersDownloadPromise = page.waitForEvent("download");
  await connection.getByRole("button", { name: "Download Server users.json" }).click();
  const usersDownload = await usersDownloadPromise;
  expect(usersDownload.suggestedFilename()).toBe("wireguard-users.json");
  const usersPath = await usersDownload.path();
  expect(usersPath).toBeTruthy();
  const users = JSON.parse(await readFile(usersPath as string, "utf8")) as {
    users: Array<{ id: number; name: string; password: string; "wireguard-allowed-ips": string; limit: { ips: number } }>;
  };
  expect(users.users).toEqual([{
    id: 71,
    name: "wireguard-user",
    password: accountPassword,
    "wireguard-allowed-ips": "10.50.0.4/30",
    limit: { ips: 1 },
  }]);
});

test("Network family builds a TUN-to-connection gateway with a correctly placed Layer-4 Router", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = { name: string; nodes: TestNode[] };
  const submitted: RequestBody[] = [];
  await page.route("**/api/validate/config", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ valid: true, errors: [], warnings: [], nodes_checked: 5, runtime_validation_required: true }),
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const builder = page.locator(".packet-adapter-builder");
  await expect(builder).toBeVisible();
  await expect(builder).toContainText("This is not a generic TCP tunnel or an OS Router");
  await builder.getByLabel("TUN interface name").fill("ww-packet");
  await builder.getByLabel("TUN IPv4 address / CIDR").fill("10.77.0.1/24");
  await builder.getByLabel("TUN device MTU").fill("1380");
  await builder.getByLabel("Add an optional metadata-only Router rule").check();
  await builder.getByLabel("Match connection network").selectOption("tcp");
  await builder.getByLabel("Match destination port").fill("443");
  await builder.getByLabel("Matched branch destination host").fill("127.0.0.1");
  await builder.getByLabel("Matched branch destination port").fill("8443");
  await builder.getByRole("button", { name: "Validate and generate packet gateway" }).click();
  await expect(builder.getByText("Packet gateway graph passed static validation")).toBeVisible();
  expect(submitted).toHaveLength(1);
  const request = submitted[0];
  expect(request.nodes.map((node) => node.type)).toEqual([
    "TunDevice", "PacketsToConnection", "Router", "TcpUdpConnector", "TcpUdpConnector",
  ]);
  const nodes = Object.fromEntries(request.nodes.map((node) => [node.name, node])) as Record<string, TestNode>;
  expect(nodes["packet-ingress"].settings).toMatchObject({
    "device-name": "ww-packet", "device-ip": "10.77.0.1/24", "route-table": "off",
    "system-route": false, gso: false, "fragment-policy": "reassemble",
  });
  expect(nodes["packet-bridge"].next).toBe("connection-router");
  expect(nodes["connection-router"].next).toBe("default-egress");
  expect(nodes["connection-router"].settings?.rules).toEqual([{
    network: "tcp", "destination-port": 443, target: "matched-egress",
  }]);
  expect(nodes["default-egress"].settings).toEqual({
    address: "dest_context->address", port: "dest_context->port",
  });
  expect(nodes["matched-egress"].settings).toEqual({ address: "127.0.0.1", port: 8443 });
  await builder.getByText("Show generated configuration").click();
  const download = page.waitForEvent("download");
  await builder.getByRole("button", { name: "Download packet gateway config" }).click();
  expect((await download).suggestedFilename()).toBe("waterwall-packet-connection-gateway.json");
});

test("RawSocket packet capture requires explicit acknowledgement and limits capture to TCP/UDP", async ({ page }) => {
  type TestNode = { name: string; type: string; next?: string; settings?: Record<string, unknown> };
  type RequestBody = { name: string; nodes: TestNode[] };
  const submitted: RequestBody[] = [];
  await page.route("**/api/validate/config", async (route) => {
    submitted.push(route.request().postDataJSON() as RequestBody);
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ valid: true, errors: [], warnings: [], nodes_checked: 5, runtime_validation_required: true }),
    });
  });
  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await page.getByRole("button", { name: /Reverse tunnel and network links/ }).click();
  const builder = page.locator(".packet-adapter-builder");
  await builder.getByRole("button", { name: "RawSocket capture" }).click();
  await expect(builder).toContainText("matching packets are intercepted and dropped from the normal host kernel path");
  await builder.getByLabel("Captured source IPv4 addresses / CIDRs").fill("198.51.100.10/32");
  await builder.getByRole("button", { name: "Validate and generate packet gateway" }).click();
  await expect(builder.getByRole("alert")).toContainText("Acknowledge the RawSocket host-capture and firewall behavior");
  expect(submitted).toHaveLength(0);
  await builder.getByLabel(/I understand that starting this Core config will intercept the matching packets/).check();
  await builder.getByRole("button", { name: "Validate and generate packet gateway" }).click();
  await expect(builder.getByText("Packet gateway graph passed static validation")).toBeVisible();
  expect(submitted).toHaveLength(1);
  const request = submitted[0];
  expect(request.nodes.map((node) => node.type)).toEqual([
    "RawSocket", "PacketsToConnection", "TcpUdpConnector",
  ]);
  const raw = request.nodes[0];
  expect(raw.settings).toMatchObject({
    "capture-filter-mode": "source-ip",
    "capture-ips": ["198.51.100.10/32"],
    "capture-protocols": [6, 17],
    "skip-sysctl": true,
    "kernel-queue-tune": false,
    "fragment-policy": "reassemble",
  });
  expect(raw.settings).not.toHaveProperty("mark");
  expect(raw.next).toBe("packet-bridge");
  expect(request.nodes[1].next).toBe("default-egress");
});


test("Advanced Graph Editor exports a five-minute WWM-TEMPLATE1 code containing only the selected Server draft's Client graph", async ({ page }) => {
  const draftId = "00000000-0000-4000-8000-000000000411";
  const code = "WWM-TEMPLATE1:mock-five-minute-client-only-code";
  const design = {
    format: "WWM-ADVANCED-GRAPH",
    version: 1,
    endpoints: {
      client: { id: "client-endpoint", label: "Client" },
      server: { id: "server-endpoint", label: "Server" },
    },
    client_config: {
      name: "export-client",
      author: "waterwall-manager",
      "config-version": 1,
      "core-minimum-version": 0,
      nodes: [{ name: "client-entry", type: "TcpListener", settings: { address: "127.0.0.1", port: 1080 } }],
    },
    server_config: {
      name: "export-server",
      author: "waterwall-manager",
      "config-version": 1,
      "core-minimum-version": 0,
      nodes: [{ name: "server-private-destination", type: "TcpConnector", settings: { address: "192.0.2.77", port: 7589 } }],
    },
    pairs: [],
  };
  const draft = {
    tunnel_id: draftId,
    name: "Server-side saved design",
    local_role: "server" as const,
    status: "draft" as const,
    client_node_count: 1,
    server_node_count: 1,
    created_at: 1_800_000_000,
    updated_at: 1_800_000_000,
  };
  let exportBody: { draft_id?: string } | null = null;
  let coreMutations = 0;
  page.on("request", (request) => {
    if (/\/api\/core\//.test(request.url()) && ["POST", "PUT", "DELETE"].includes(request.method())) {
      coreMutations += 1;
    }
  });
  await page.route(/\/api\/tunnels$/, async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [draft], total: 1, limit: 100 }) });
      return;
    }
    await route.continue();
  });
  await page.route("**/api/tunnels/" + draftId, async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...draft, design }) });
  });
  await page.route(/\/api\/tunnel-endpoints$/, async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], total: 0, limit: 100 }) });
  });
  await page.route("**/api/agents/outbound-peers", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ profiles: [] }) });
  });
  await page.route("**/api/tunnel-bundle/template/export", async (route) => {
    expect(route.request().method()).toBe("POST");
    exportBody = route.request().postDataJSON() as { draft_id?: string };
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        code,
        expires_in_seconds: 300,
        message: "Client-only endpoint code generated; no Server graph or private destination included.",
        security_note: "Base64URL is not encryption.",
      }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  const library = page.locator(".advanced-graph-library");
  await library.getByLabel("Load saved tunnel draft").selectOption(draftId);
  await expect(library.getByLabel("Saved tunnel local role")).toHaveValue("server");
  await library.getByRole("button", { name: "Generate 5-minute Client code" }).click();
  await expect(library.getByLabel("Generated WWM-TEMPLATE1 Client code")).toHaveValue(code);
  await expect(library).toContainText("Declared expiry window: 300 seconds");
  await expect(library).toContainText("Base64URL is not encryption");
  await expect(library).toContainText("not a tamper-proof expiry");
  expect(exportBody).toEqual({ draft_id: draftId });
  expect(coreMutations).toBe(0);
});

test("Advanced Graph Editor imports one Client endpoint draft and never replaces the existing Server graph or mutates Core", async ({ page }) => {
  const code = "WWM-TEMPLATE1:mock-import-client-endpoint-code";
  const endpointId = "00000000-0000-4000-8000-000000000412";
  const importedConfig = {
    name: "received-client",
    author: "waterwall-manager",
    "config-version": 1,
    "core-minimum-version": 0,
    nodes: [{ name: "imported-client-entry", type: "TcpListener", settings: { address: "127.0.0.1", port: 1088 } }],
  };
  const importedSummary = {
    endpoint_id: endpointId,
    name: "Received Client only",
    local_role: "client",
    status: "draft",
    node_count: 1,
    source_code_sha256: "a".repeat(64),
    created_at: 1_800_000_000,
  };
  let imported = false;
  let importBody: { code?: string } | null = null;
  let coreMutations = 0;
  page.on("request", (request) => {
    if (/\/api\/core\//.test(request.url()) && ["POST", "PUT", "DELETE"].includes(request.method())) {
      coreMutations += 1;
    }
  });
  await page.route(/\/api\/tunnel-endpoints$/, async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: imported ? [importedSummary] : [], total: imported ? 1 : 0, limit: 100 }),
      });
      return;
    }
    await route.continue();
  });
  await page.route("**/api/tunnel-endpoints/" + endpointId, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ ...importedSummary, config: importedConfig }),
    });
  });
  await page.route("**/api/agents/outbound-peers", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ profiles: [] }) });
  });
  await page.route("**/api/tunnel-bundle/template/import", async (route) => {
    expect(route.request().method()).toBe("POST");
    importBody = route.request().postDataJSON() as { code?: string };
    imported = true;
    await route.fulfill({
      status: 201,
      contentType: "application/json",
      body: JSON.stringify({
        imported: true,
        endpoint_draft: importedSummary,
        validation: { valid: true, nodes_checked: 1, warnings: [] },
        message: "Only the Client endpoint was saved locally. No Server graph or Core config was changed.",
        security_note: "Treat the imported endpoint as secret.",
      }),
    });
  });

  await signIn(page);
  await navigate(page, "Tunnel Builder");
  await openAdvancedTunnelTools(page);
  await page.getByRole("tab", { name: /Server graph/ }).click();
  await page.getByLabel("Add node").selectOption("TcpListener");
  await page.getByRole("button", { name: "Add to Server" }).click();
  await expect(page.locator(".advanced-graph-node-card")).toContainText("TcpListener");
  await page.getByLabel("WWM-TEMPLATE1 import code").fill(code);
  await page.getByRole("button", { name: "Validate and import Client endpoint" }).click();
  await expect(page.getByLabel("Imported Client endpoint draft")).toContainText("Received Client only");
  expect(importBody).toEqual({ code });
  await page.getByLabel("Imported Client endpoint draft").selectOption(endpointId);
  await page.getByRole("button", { name: "Load only Client graph into editor" }).click();
  await expect(page.getByRole("tab", { name: /Client graph/ })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator(".advanced-graph-node-card")).toContainText("imported-client-entry");
  await page.getByRole("tab", { name: /Server graph/ }).click();
  await expect(page.locator(".advanced-graph-node-card")).toContainText("TcpListener");
  await expect(page.locator(".advanced-graph-node-card")).not.toContainText("imported-client-entry");
  expect(coreMutations).toBe(0);
});
