import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test as base } from "@playwright/test";
import { PYTHON, REPO, SUPPORT } from "./support/paths";

// The manager's port is only known once global setup has started it, so the base URL is resolved per test.
const test = base.extend({
  baseURL: async ({}, use) => {
    await use(`http://127.0.0.1:${process.env.DF_E2E_PORT}`);
  },
});

const PASSWORD = "correct horse battery staple";

// The second test signs in as the administrator the first one creates.
test.describe.configure({ mode: "serial" });

// The administrator's recovery codes, from the setup wizard: each later sign-in spends one as its second factor.
const recovery: string[] = [];

/** The authenticator app's current code for a base32 secret (RFC 6238: SHA-1, 30 s, 6 digits). */
function totp(secret: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secret.toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** The second step of signing in, with one of the recovery codes. */
async function secondFactor(page: import("@playwright/test").Page) {
  await expect(page.getByRole("heading", { name: "Second factor" })).toBeVisible();
  await page.getByLabel(/recovery code/).fill(recovery.shift() ?? "");
  await page.getByRole("button", { name: "Continue" }).click();
}

// Stops the agent and waits for it to exit: it flushes its spool on the way out, so removing its state directory
// while it is still running races with that write (ENOTEMPTY). A hung agent is killed after ten seconds.
async function stopAgent(agent: ChildProcess | undefined): Promise<void> {
  if (!agent || agent.exitCode !== null || agent.signalCode !== null) return;
  const exited = new Promise<boolean>((resolve) => agent.once("exit", () => resolve(true)));
  agent.kill();
  const timeout = new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 10_000));
  if (!(await Promise.race([exited, timeout]))) {
    agent.kill("SIGKILL");
    await exited;
  }
}

test("an MSSP goes from a fresh install to a verified client", async ({ page, baseURL }) => {
  const scratch = mkdtempSync(join(tmpdir(), "df-e2e-"));
  try {
    // An anonymous visit to the dashboard goes to sign-in; the installer prints /app/setup as the first address.
    await page.goto("/app/");
    await expect(page).toHaveURL(/\/login\/\?next=%2Fapp%2F$/);
    await page.goto("/app/setup");
    await expect(page.getByRole("heading", { name: "Create the administrator" })).toBeVisible();

    await page.getByLabel("Setup code").fill(process.env.DF_E2E_CODE ?? "");
    await page.getByLabel("Username", { exact: true }).fill("founder");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Confirm password").fill(PASSWORD);
    // The mode is chosen with the administrator: the wizard has four steps.
    await page.getByRole("radio", { name: "As an MSSP, for several clients" }).check();
    await page.getByRole("button", { name: "Next: second factor" }).click();
    // Every account has a second factor: the wizard enrols an authenticator app as the administrator is made.
    const secret = (await page.locator("code.secret").textContent()) ?? "";
    await page.getByLabel("Code from the app").fill(totp(secret));
    await page.getByRole("button", { name: "Create the administrator" }).click();
    await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
    recovery.push(...(await page.getByRole("list", { name: "Recovery codes" }).locator("code").allTextContents()));
    expect(recovery).toHaveLength(10);
    await page.getByRole("button", { name: "I saved these codes; continue" }).click();

    await expect(page.getByRole("heading", { name: "Brand it" })).toBeVisible();
    await page.getByLabel("Display name").fill("Northwind Security");
    await page.getByLabel("Primary colour").fill("#1a3c5e");
    await page.getByLabel("Accent colour").fill("#e8a33d");
    await page.getByRole("button", { name: "Next" }).click();

    await expect(page.getByRole("heading", { name: "Where should alerts go?" })).toBeVisible();
    await page.getByRole("button", { name: "Skip for now" }).click();

    await expect(page.getByRole("heading", { name: "You are set up" })).toBeVisible();
    // The header already carries the new brand.
    await expect(page.getByRole("banner").getByText("Northwind Security")).toBeVisible();
    await page.getByRole("button", { name: "Add your first client" }).click();

    // Client profile.
    await expect(page).toHaveURL(/\/app\/clients\/new$/);
    await expect(page.getByRole("heading", { name: "Describe the client" })).toBeVisible();
    await page.getByLabel("Name", { exact: true }).fill("Acme Dental");
    await expect(page.getByText("acme-dental", { exact: true })).toBeVisible();
    await page.getByLabel("Industry").selectOption("healthcare");
    await page.getByLabel("Size").selectOption("11-50");
    await page.getByRole("checkbox", { name: "Microsoft 365" }).check();
    await page.getByRole("button", { name: "Add client" }).click();

    // The install step lists the suggested decoys. Change one title and keep the rest.
    await expect(page.getByRole("heading", { name: "Install on a machine" })).toBeVisible();
    await page.getByRole("button", { name: "Review the decoys" }).click();
    await page.locator(".plan-row summary").first().click();
    await page.getByRole("textbox", { name: /^Title of / }).first().fill("Quarterly patient export");
    await page.getByRole("button", { name: "Save the decoys" }).click();

    // The Docker sensor here; the agent path is the next test.
    await expect(page.getByText(/Quarterly patient export/)).toBeVisible();
    await page.getByRole("radio", { name: "Docker sensor" }).check();
    await page.getByRole("button", { name: "Get the deployment kit" }).click();
    await expect(page.getByRole("heading", { name: "Your deployment kit" })).toBeVisible();
    const sensor = (await page.locator("p", { hasText: /^Site .*, sensor / }).locator("strong").nth(1).textContent()) ?? "";
    expect(sensor).toBe("acme-dental-hq-net");
    const plan1 = await (await page.request.get("/api/v1/clients/acme-dental/plan")).json();
    const tryPath: string = plan1.items.find((i: { surface: string; audience: string }) => i.surface === "network" && i.audience === "restricted").path;
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("link", { name: "Download sensor.key" }).click(),
    ]);
    const keyFile = join(scratch, "sensor.key");
    await download.saveAs(keyFile);
    expect(readFileSync(keyFile, "utf8").trim().length).toBeGreaterThan(20);

    // The same screen watches for it: the support script sends one real observation through the sensor wire.
    await expect(page.getByText("Waiting for the sensor to connect")).toBeVisible();
    execFileSync(PYTHON[0], [...PYTHON.slice(1), join(SUPPORT, "manager.py"), "trip", "--url", baseURL ?? "", "--key-file", keyFile, "--path", tryPath], {
      stdio: "inherit",
      cwd: REPO,
    });
    await expect(page.getByText(/request received from acme-dental-hq-net/)).toBeVisible();
    await page.getByRole("button", { name: "Finish", exact: true }).click();

    await expect(page.getByRole("heading", { name: "Acme Dental is watching" })).toBeVisible();
    await expect(page.getByText(/Verified: acme-dental-hq-net reported the test request/)).toBeVisible();
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Clients" }).click();

    // Dashboard.
    await expect(page.getByRole("heading", { name: "Clients", exact: true })).toBeVisible();
    const row = page.getByRole("row").filter({ has: page.getByRole("link", { name: "Acme Dental", exact: true }) });
    await expect(row).toBeVisible();
    await expect(row.getByText(/^\d+%$/)).toBeVisible();

    // The edited plan item was saved, not only shown.
    const plan = await (await page.request.get("/api/v1/clients/acme-dental/plan")).json();
    expect(plan.saved).toBe(true);
    expect(plan.items.map((item: { title: string }) => item.title)).toContain("Quarterly patient export");

    // The trip's incident: resolve it, then reopen it by hand (UI-122).
    await page.goto("/app/clients/acme-dental/incidents");
    await page.getByRole("link", { name: /^INC-\d+$/ }).first().click();
    await page.getByRole("button", { name: "Resolve" }).click();
    await page.getByLabel("Reason").selectOption("benign");
    await page.getByRole("button", { name: "Resolve incident" }).click();
    await page.getByRole("button", { name: "Reopen" }).click();
    await expect(page.getByRole("button", { name: "Acknowledge" })).toBeVisible();
    await expect(page.getByText("Once", { exact: true })).toBeVisible();

    // On a phone the page never scrolls sideways: the menu wraps and scrolls within its own row (UI-109).
    await page.setViewportSize({ width: 390, height: 844 });
    for (const path of ["/app/", "/app/incidents", "/app/clients/acme-dental", "/app/clients/acme-dental?tab=agents", "/app/clients/acme-dental?tab=decoys", "/app/clients/acme-dental?tab=settings", "/app/clients/new", "/app/account", "/app/settings", "/app/settings?tab=reachability"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 }).first()).toBeVisible();
      const [scroll, client] = (await page.evaluate("[document.documentElement.scrollWidth, document.documentElement.clientWidth]")) as number[];
      // On failure, name the outermost elements that reach past the screen with no scrolling box around them.
      const wide = scroll > client ? await page.evaluate(`(() => {
        const vw = ${client};
        const clipped = (e) => { for (let a = e.parentElement; a; a = a.parentElement) if (["auto", "scroll", "hidden", "clip"].includes(getComputedStyle(a).overflowX)) return true; return false; };
        const out = [...document.querySelectorAll("body *")].filter((e) => e.getBoundingClientRect().right > vw + 1 && !clipped(e) && !(e.parentElement && e.parentElement.getBoundingClientRect().right > vw + 1));
        return out.slice(0, 6).map((e) => e.tagName + "." + e.className + " w=" + Math.round(e.getBoundingClientRect().width) + " " + (e.textContent || "").slice(0, 40));
      })()`) : [];
      expect(scroll, `${path}: ${JSON.stringify(wide)}`).toBeLessThanOrEqual(client);
    }
    await page.setViewportSize({ width: 1280, height: 800 });

    // The header says what runs, and its menu shows whole at this width.
    await page.goto("/app/incidents");
    await expect(page.getByRole("link", { name: /^Version 0\.\d+\.\d+/ })).toBeVisible();
    expect(await page.evaluate("(() => { const n = document.querySelector('header nav'); return n.scrollWidth - n.clientWidth; })()")).toBeLessThanOrEqual(0);

    // Their own settings: a zone and a clock that hold at once, the page to start on, a token shown once, this device.
    await page.getByRole("link", { name: "Your settings: founder" }).click();
    await page.getByLabel("Time zone").selectOption("Asia/Amman");
    await page.getByLabel("Clock").selectOption("24");
    await page.getByLabel("Open after signing in").selectOption("incidents");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("Saved.")).toBeVisible();
    await page.getByRole("link", { name: "API tokens" }).click();
    await page.getByLabel("What it is for").fill("Journey");
    await page.getByRole("button", { name: "Make a token" }).click();
    const token = await page.getByLabel("Token Journey").inputValue();
    expect(token).toMatch(/^dft_/);
    const asTool = await fetch(new URL("/api/v1/me", baseURL), { headers: { Authorization: `Bearer ${token}` } });
    expect(((await asTool.json()) as { preferences: { timezone: string } }).preferences.timezone).toBe("Asia/Amman");
    await page.getByRole("link", { name: "Devices" }).click();
    await expect(page.getByRole("row").filter({ hasText: "This device" })).toContainText("127.0.0.1");

    // Sign out from the console header, then sign back in through /login/.
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/login\/$/);
    await page.goto("/app/");
    await expect(page).toHaveURL(/\/login\//);
    await expect(page.getByRole("heading", { name: /^Sign in/ })).toBeVisible();
    await page.getByLabel("Username").fill("founder");
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await secondFactor(page);
    await expect(page).toHaveURL(/\/app\/incidents$/);
    await page.goto("/app/account");
    await page.getByLabel("Open after signing in").selectOption("clients");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("Saved.")).toBeVisible();
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Clients" }).click();
    await expect(page.getByRole("heading", { name: "Clients", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Acme Dental", exact: true })).toBeVisible();
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

// The agent path, on Linux only: the generated Linux command is run as given, with the test-only overrides that
// keep it in a scratch directory, unprivileged and without a supervisor (see deceptionfield/agentkit.py). The agent
// it installs is then started here, serves the plan on DF_E2E_PLAN_PORT and the trip shows in the console.
test("an MSSP adds a client and enrols an agent with the generated command", async ({ page }) => {
  test.skip(process.platform !== "linux", "the Linux install command runs on Linux");
  // On CI a missing agent is a broken setup (Go not installed), not a reason to skip.
  if (process.env.CI) expect(process.env.DF_E2E_AGENT, "the manager has no agent to download: is Go installed?").toBeTruthy();
  else test.skip(!process.env.DF_E2E_AGENT, "the manager has no agent to download: go is not on PATH");
  const scratch = mkdtempSync(join(tmpdir(), "df-e2e-agent-"));
  let agent: ChildProcess | undefined;
  try {
    await page.goto("/app/");
    await expect(page.getByRole("heading", { name: /^Sign in/ })).toBeVisible();
    await page.getByLabel("Username").fill("founder");
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await secondFactor(page);
    await expect(page.getByRole("heading", { name: "Clients", exact: true })).toBeVisible();

    await page.goto("/app/clients/new");
    await expect(page.getByRole("heading", { name: "Describe the client" })).toBeVisible();
    await page.getByLabel("Name", { exact: true }).fill("Bayside Clinic");
    await expect(page.getByText("bayside-clinic", { exact: true })).toBeVisible();
    await page.getByLabel("Industry").selectOption("healthcare");
    await page.getByLabel("Size").selectOption("11-50");
    await page.getByRole("checkbox", { name: "Microsoft 365" }).check();
    await page.getByRole("button", { name: "Add client" }).click();
    await page.getByRole("button", { name: "Review the decoys" }).click();
    // The agent runs here with no shared folder set, so the template's decoy files would land in this machine's
    // real documents folder: drop them, keeping the network items the trip test needs.
    for (const [id, title] of [["server-inventory", "Server inventory"], ["service-accounts", "Service account register"]]) {
      await page.locator(".plan-row summary").filter({ hasText: title }).click();
      await page.getByRole("button", { name: `Remove ${id}` }).click();
    }
    await expect(page.getByRole("button", { name: /^Remove / })).toHaveCount(0);
    await page.getByRole("button", { name: "Save the decoys" }).click();

    // The agent, chosen already: one button to the command.
    await expect(page.getByRole("radio", { name: "Agent", exact: true })).toBeChecked();
    await page.getByRole("button", { name: "Get the install command" }).click();
    await expect(page.getByRole("tab", { name: "Linux" })).toHaveAttribute("aria-selected", "true");
    const command = await page.getByLabel("Linux install command").inputValue();
    expect(command).toMatch(/^bash <<'DF_AGENT_INSTALL'/);
    await expect(page.getByText("Waiting for the agent to connect")).toBeVisible();

    const bin = join(scratch, "bin");
    const state = join(scratch, "state");
    const output = execFileSync("bash", ["-c", command], {
      env: { ...process.env, DF_AGENT_BIN_DIR: bin, DF_AGENT_STATE_DIR: state, DF_AGENT_SKIP_SERVICE: "1", DF_AGENT_BIND: "127.0.0.1" },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      timeout: 120_000,
    });
    expect(output).toContain(`deceptionfield-agent installed in ${bin}`);
    const sensor = /enrolled as sensor (\S+)/.exec(output)?.[1] ?? "";
    expect(sensor).not.toBe(""); // Named after the host.
    agent = spawn(join(bin, "deceptionfield-agent"), ["run", "--dir", state], { stdio: "inherit" });

    // The page sees it connect by itself and shows the address to open, with the agent's own IP address in it.
    await expect(page.getByText(`Connected: ${sensor}`)).toBeVisible({ timeout: 30_000 });
    const shown = await page.getByLabel("Open this address from another machine on that network").inputValue();
    expect(shown).toMatch(/^http:\/\/\d+\.\d+\.\d+\.\d+:18721\/./);
    const tryPath = new URL(shown).pathname;
    if (process.env.DF_E2E_SHOTS) await page.screenshot({ path: join(process.env.DF_E2E_SHOTS, "connected.png"), fullPage: true });

    // Request it from the agent (here on a port of its own) until it serves it; that request is the test.
    const url = `http://127.0.0.1:${process.env.DF_E2E_PLAN_PORT}${tryPath}`;
    await expect
      .poll(async () => (await fetch(url).catch(() => null))?.status ?? 0, { timeout: 30_000, intervals: [500] })
      .toBe(200);
    await expect(page.getByText(`request received from ${sensor}`)).toBeVisible({ timeout: 30_000 });
    if (process.env.DF_E2E_SHOTS) await page.screenshot({ path: join(process.env.DF_E2E_SHOTS, "passed.png"), fullPage: true });
    await page.getByRole("button", { name: "Finish", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Bayside Clinic is watching" })).toBeVisible();
    await expect(page.getByText(`Verified: ${sensor} reported the test request`)).toBeVisible();
    if (process.env.DF_E2E_SHOTS) await page.screenshot({ path: join(process.env.DF_E2E_SHOTS, "ready.png"), fullPage: true });
  } finally {
    await stopAgent(agent);
    rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});
