import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { RequireSession } from "../components/RequireSession";
import { SetupGate } from "../components/SetupGate";
import { SessionProvider } from "../session";
import { Setup } from "./Setup";

const ME = { username: "boss", org_role: "mssp_admin", clients: {}, sites: {} };
const ORG = {
  name: "Default organization",
  mode: "single",
  branding: {},
  alert_channel: null,
  ai_provider: "none",
  sso_configured: false,
  setup_complete: false,
};
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

interface Call {
  method: string;
  path: string;
  body: any;
}
type Handler = (call: Call) => Response | undefined;

function stub(handler: Handler) {
  const calls: Call[] = [];
  const fn = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const call = { method: init?.method ?? "GET", path: url.replace("/api/v1", ""), body: init?.body ? JSON.parse(init.body as string) : undefined };
    calls.push(call);
    const response = handler(call);
    if (response) return response;
    if (call.path === "/setup/admin/app") return json(200, APP);
    if (call.path === "/me") return json(200, ME);
    if (call.path === "/org" && call.method === "GET") return json(200, ORG);
    if (call.path === "/branding") return json(200, { display_name: null, primary: null, accent: null, logo: null });
    return json(404, { detail: "unhandled " + call.method + " " + call.path });
  });
  vi.stubGlobal("fetch", fn);
  return calls;
}

function renderSetup() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/setup"]}>
        <Routes>
          <Route path="/setup" element={<Setup />} />
          <Route path="/clients" element={<p>clients page</p>} />
          <Route path="/clients/new" element={<p>new client page</p>} />
          <Route path="/" element={<p>dashboard</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

const status = (admin_created: boolean, complete = false) => (c: Call) =>
  c.path === "/setup" && c.method === "GET" ? json(200, { complete, admin_created }) : undefined;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const current = () => screen.getByRole("listitem", { current: "step" }).textContent;
const type = (label: RegExp | string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

test("resumes at Brand when the admin exists and the organization name is still the default", async () => {
  stub(status(true));
  renderSetup();
  await screen.findByLabelText(/display name/i);
  expect(current()).toMatch(/Brand/);
  expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["Admin", "Brand", "Alert channel", "Finish"]);
});

test("resumes at Brand once the mode is set and the name is not the default", async () => {
  stub((c) => status(true)(c) ?? (c.path === "/org" && c.method === "GET" ? json(200, { ...ORG, name: "Acme" }) : undefined));
  renderSetup();
  await screen.findByLabelText(/display name/i);
  expect(current()).toMatch(/Brand/);
});

test("resumes at Admin when no admin exists", async () => {
  stub(status(false));
  renderSetup();
  await screen.findByLabelText(/setup code/i);
  expect(current()).toMatch(/Admin/);
});

test("an existing admin who is not signed in gets a login link instead of the code form", async () => {
  stub((c) => status(true)(c) ?? (c.path === "/me" ? json(401, { detail: "no" }) : undefined));
  renderSetup();
  const link = await screen.findByRole("link", { name: /sign in/i });
  expect(link.getAttribute("href")).toBe("/login/?next=" + encodeURIComponent("/app/setup"));
  expect(screen.queryByLabelText(/setup code/i)).toBeNull();
});

test("a completed setup leaves the wizard", async () => {
  stub(status(true, true));
  renderSetup();
  await screen.findByText("dashboard");
});

const APP = { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/x", qr: "data:image/svg+xml;base64,AA" };
const CODES = Array.from({ length: 10 }, (_, i) => `abcde-fghi${i}`);

/** The second half of the admin step: the authenticator app, then Create. */
async function redeem() {
  fireEvent.click(screen.getByRole("button", { name: /next: second factor/i }));
  await screen.findByLabelText(/code from the app/i);
  type(/code from the app/i, "123456");
  fireEvent.click(screen.getByRole("button", { name: /create the administrator/i }));
}

async function fillAdmin(password = "correct horse battery", confirm = password) {
  await screen.findByLabelText(/setup code/i);
  type(/setup code/i, "ABCD-1234");
  type(/username/i, "boss");
  type(/^password/i, password);
  type(/confirm password/i, confirm);
}

test("a wrong code shows the API detail beside the code field and keeps the other fields", async () => {
  stub((c) => status(false)(c) ?? (c.path === "/setup/admin" ? json(400, { detail: "Setup code is not valid" }) : undefined));
  renderSetup();
  await fillAdmin();
  await redeem();
  const alert = await screen.findByText("Setup code is not valid");
  expect(alert.closest(".field")?.querySelector("input")?.id).toBe(screen.getByLabelText(/setup code/i).id);
  expect((screen.getByLabelText(/username/i) as HTMLInputElement).value).toBe("boss");
  expect((screen.getByLabelText(/^password/i) as HTMLInputElement).value).toBe("correct horse battery");
});

test("a double click on Create sends one request", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls = stub((c) => status(false)(c));
  const base = (globalThis.fetch as any).getMockImplementation();
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/setup/admin")) {
        calls.push({ method: "POST", path: "/setup/admin", body: JSON.parse(init!.body as string) });
        await gate;
        return json(201, { username: "boss", codes: CODES });
      }
      return base(url, init);
    }),
  );
  renderSetup();
  await fillAdmin();
  fireEvent.click(screen.getByRole("button", { name: /next: second factor/i }));
  await screen.findByLabelText(/code from the app/i);
  type(/code from the app/i, "123456");
  const button = screen.getByRole("button", { name: /create the administrator/i });
  fireEvent.click(button);
  fireEvent.click(button);
  release();
  await waitFor(() => expect(calls.filter((c) => c.path === "/setup/admin")).toHaveLength(1));
});

test("a password mismatch blocks the request and says so", async () => {
  const calls = stub(status(false));
  renderSetup();
  await fillAdmin("correct horse battery", "something else entirely");
  fireEvent.click(screen.getByRole("button", { name: /next: second factor/i }));
  expect(await screen.findByText(/do not match/i)).toBeTruthy();
  expect(calls.some((c) => c.path === "/setup/admin")).toBe(false);
});

test("a short password is refused before sending", async () => {
  const calls = stub(status(false));
  renderSetup();
  await fillAdmin("short", "short");
  fireEvent.click(screen.getByRole("button", { name: /next: second factor/i }));
  expect(await screen.findByText(/at least 12/i)).toBeTruthy();
  expect(calls.some((c) => c.path === "/setup/admin")).toBe(false);
});

test("redeeming the code signs the session in and moves to Brand", async () => {
  let created = false;
  const calls = stub((c) => {
    if (c.path === "/setup" && c.method === "GET") return json(200, { complete: false, admin_created: created });
    if (c.path === "/setup/admin") {
      created = true;
      return json(201, { username: "boss", codes: CODES });
    }
    if (c.path === "/me" && !created) return json(401, { detail: "no" });
    return undefined;
  });
  renderSetup();
  await fillAdmin();
  await redeem();
  // The recovery codes are shown once before the wizard goes on.
  expect(await screen.findAllByText(/^abcde-fghi\d$/)).toHaveLength(10);
  fireEvent.click(screen.getByRole("button", { name: /i saved these codes/i }));
  await screen.findByLabelText(/display name/i);
  expect(current()).toMatch(/Brand/);
  expect(calls.find((c) => c.path === "/setup/admin")?.body.mode).toBe("single");
  await waitFor(() => expect(document.activeElement?.textContent).toBe("Brand it"));
});

test("the mode is chosen on the admin step and sent with the account", async () => {
  const calls = stub((c) => (c.path === "/setup/admin" ? json(201, { username: "boss", codes: CODES }) : status(false)(c)));
  renderSetup();
  await fillAdmin();
  fireEvent.click(screen.getByRole("radio", { name: /mssp/i }));
  await redeem();
  await screen.findAllByText(/^abcde-fghi\d$/);
  expect(calls.find((c) => c.path === "/setup/admin")?.body).toMatchObject({ username: "boss", mode: "mssp" });
});

async function toBrand() {
  stub((c) => {
    const s = status(true)(c);
    if (s) return s;
    if (c.path === "/org" && c.method === "PATCH") return json(200, { ...ORG, name: c.body.name ?? ORG.name, branding: c.body.branding ?? {} });
    return undefined;
  });
  const calls = (globalThis.fetch as any).mock;
  renderSetup();
  await screen.findByLabelText(/display name/i);
  return calls;
}

test("Brand rejects a short hex colour before sending", async () => {
  const mock = await toBrand();
  type(/display name/i, "Acme Security");
  type(/primary colour/i, "#12");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  expect(await screen.findByText(/#rrggbb/i)).toBeTruthy();
  expect(mock.calls.filter((c: any[]) => c[1]?.method === "PATCH")).toHaveLength(0);
});

test("Brand sends valid values and moves to the alert channel", async () => {
  const mock = await toBrand();
  type(/display name/i, "Acme Security");
  type(/primary colour/i, "#112233");
  type(/accent colour/i, "#AABBCC");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByLabelText(/send alerts to/i);
  const patches = mock.calls.filter((c: any[]) => c[1]?.method === "PATCH").map((c: any[]) => JSON.parse(c[1].body));
  expect(patches[0]).toEqual({ name: "Acme Security", branding: { display_name: "Acme Security", primary: "#112233", accent: "#AABBCC" } });
});

test("Brand refuses a logo that is not a PNG", async () => {
  await toBrand();
  const file = new File(["hello"], "logo.jpg", { type: "image/jpeg" });
  fireEvent.change(screen.getByLabelText(/logo/i), { target: { files: [file] } });
  expect((await screen.findByRole("alert")).textContent).toMatch(/png/i);
});

test("Brand refuses a logo over 100 KiB", async () => {
  await toBrand();
  const file = new File([new Uint8Array(100 * 1024 + 1)], "logo.png", { type: "image/png" });
  fireEvent.change(screen.getByLabelText(/logo/i), { target: { files: [file] } });
  expect((await screen.findByRole("alert")).textContent).toMatch(/100 KiB/i);
});

async function toAlert(mode: "single" | "mssp" = "mssp") {
  const calls = stub((c) => {
    const s = status(true)(c);
    if (s) return s;
    if (c.path === "/setup/complete") return json(200, { complete: true, admin_created: true });
    if (c.path === "/org" && c.method === "GET") return json(200, { ...ORG, mode, name: "Acme", branding: { display_name: "Acme" } });
    if (c.path === "/settings" && c.method === "GET") return json(200, { tabs: [], keys: [], sections: [{ name: "destination_profiles", editable: true, value: { mail: { type: "email" } } }] });
    if (c.path === "/settings/sections/destination_profiles" && c.method === "PUT") return json(200, { name: "destination_profiles", value: c.body.value, source: "console" });
    if (c.path === "/destinations" && c.method === "POST") return json(201, { id: 1 });
    if (c.path === "/org" && c.method === "PATCH")
      return json(200, { ...ORG, mode, name: "Acme", alert_channel: c.body.alert_channel ? { type: c.body.alert_channel.type, target_hint: "example.com" } : null });
    return undefined;
  });
  renderSetup();
  await screen.findByLabelText(/send alerts to/i);
  return calls;
}

test("A Slack channel becomes a profile and an organization destination; the URL is checked first (UI-023)", async () => {
  const calls = await toAlert();
  type(/send alerts to/i, "slack");
  type(/incoming webhook url/i, "http://hooks.example");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  expect(await screen.findByText("Use an https:// URL.")).toBeTruthy();
  type(/incoming webhook url/i, "https://hooks.slack.example/services/T0/B0/x");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByRole("button", { name: /finish later/i });
  const put = calls.find((c) => c.method === "PUT")!;
  expect(put.path).toBe("/settings/sections/destination_profiles");
  expect(put.body).toEqual({ value: { mail: { type: "email" }, "alerts-slack": { type: "slack", url_file: { secret: "https://hooks.slack.example/services/T0/B0/x" } } } });
  expect(calls.find((c) => c.method === "POST" && c.path === "/destinations")!.body).toEqual(
    { scope: "org", name: "alerts-slack", profile: "alerts-slack", options: {}, enabled: true, previous: 0 });
  expect(calls.some((c) => c.method === "PATCH")).toBe(false);
  expect(document.body.textContent).not.toContain("hooks.slack.example");
});

test("Something else links to Settings and Destinations and stores nothing", async () => {
  const calls = await toAlert();
  type(/send alerts to/i, "other");
  expect(screen.getByRole("link", { name: "Destinations" }).getAttribute("href")).toBe("/destinations");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByRole("button", { name: /finish later/i });
  expect(calls.some((c) => c.method !== "GET" && c.path !== "/setup/complete")).toBe(false);
});

test("Skip for now moves on without saving", async () => {
  const calls = await toAlert();
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  await screen.findByRole("button", { name: /finish later/i });
  expect(calls.some((c) => c.method === "PATCH")).toBe(false);
});

test("Finish later completes setup and goes to the dashboard", async () => {
  const calls = await toAlert();
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  fireEvent.click(await screen.findByRole("button", { name: /finish later/i }));
  await screen.findByText("dashboard");
  expect(calls.some((c) => c.method === "POST" && c.path === "/setup/complete")).toBe(true);
});

test("Add your first client completes setup then opens the client wizard", async () => {
  const calls = await toAlert();
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  fireEvent.click(await screen.findByRole("button", { name: /add your first client/i }));
  await screen.findByText("new client page");
  expect(calls.some((c) => c.method === "POST" && c.path === "/setup/complete")).toBe(true);
});

test("in single mode the last step says Set up protection, not Add your first client", async () => {
  await toAlert("single");
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  expect(await screen.findByRole("button", { name: "Set up protection" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /add your first client/i })).toBeNull();
  expect(screen.getByText(/Set up protection for your environment now/)).toBeTruthy();
});

test("completing setup reads the session and organization again so later pages see the new mode", async () => {
  const calls = await toAlert();
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  fireEvent.click(await screen.findByRole("button", { name: /add your first client/i }));
  await screen.findByText("new client page");
  const done = calls.findIndex((c) => c.method === "POST" && c.path === "/setup/complete");
  await waitFor(() => {
    const after = calls.slice(done + 1).map((c) => c.path);
    expect(after).toContain("/me");
    expect(after).toContain("/org");
  });
});

function gated(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/setup" element={<p>setup page</p>} />
          <Route element={<RequireSession />}>
            <Route element={<SetupGate />}>
              <Route path="/clients" element={<p>clients page</p>} />
            </Route>
          </Route>
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

test("the gate sends a signed-in user to setup while it is incomplete", async () => {
  stub(status(true, false));
  gated("/clients");
  await screen.findByText("setup page");
});

test("the gate lets a signed-in user through once setup is complete", async () => {
  stub(status(true, true));
  gated("/clients");
  await screen.findByText("clients page");
});

// ---- review fixes ----

test("while /me is still pending after redeeming, the page says it is signing in and never offers a login link", async () => {
  let created = false;
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const path = url.replace("/api/v1", "");
      const method = init?.method ?? "GET";
      if (path === "/setup" && method === "GET") return json(200, { complete: false, admin_created: created });
      if (path === "/setup/admin/app") return json(200, APP);
      if (path === "/setup/admin") {
        created = true;
        return json(201, { username: "boss", codes: CODES });
      }
      if (path === "/me") {
        if (!created) return json(401, { detail: "no" });
        await gate;
        return json(200, ME);
      }
      if (path === "/org") return json(200, ORG);
      if (path === "/branding") return json(200, { display_name: null, primary: null, accent: null, logo: null });
      return json(404, { detail: "x" });
    }),
  );
  renderSetup();
  await fillAdmin();
  await redeem();
  fireEvent.click(await screen.findByRole("button", { name: /i saved these codes/i }));
  await screen.findByText(/signing you in/i);
  expect(screen.queryByRole("link", { name: /sign in/i })).toBeNull();
  release();
  await screen.findByLabelText(/display name/i);
  expect(screen.queryByRole("link", { name: /sign in/i })).toBeNull();
});

test("resumes at Alert channel when the name and display name are set", async () => {
  stub((c) => status(true)(c) ?? (c.path === "/org" && c.method === "GET" ? json(200, { ...ORG, name: "Acme", branding: { display_name: "Acme" } }) : undefined));
  renderSetup();
  await screen.findByLabelText(/send alerts to/i);
  expect(current()).toMatch(/Alert/);
});

test("a failed GET /setup shows an alert and Retry recovers", async () => {
  let up = false;
  stub((c) => (c.path === "/setup" ? (up ? json(200, { complete: false, admin_created: false }) : json(500, { detail: "boom" })) : undefined));
  renderSetup();
  expect((await screen.findByRole("alert")).textContent).toMatch(/could not be loaded/i);
  up = true;
  fireEvent.click(screen.getByRole("button", { name: /retry/i }));
  await screen.findByLabelText(/setup code/i);
});

test("a failed completion shows the error and stays on Finish", async () => {
  const calls = await toAlert();
  const previous = (globalThis.fetch as any).getMockImplementation();
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: string, init?: RequestInit) => (url.endsWith("/setup/complete") ? json(500, { detail: "Server error" }) : previous(url, init))));
  fireEvent.click(screen.getByRole("button", { name: /skip for now/i }));
  fireEvent.click(await screen.findByRole("button", { name: /finish later/i }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/server error/i);
  expect(screen.queryByText("dashboard")).toBeNull();
  expect(calls.length).toBeGreaterThan(0);
});

test("a 401 when saving the brand sends the user to login", async () => {
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, pathname: "/app/setup", search: "", assign });
  stub((c) => {
    const s = status(true)(c);
    if (s) return s;
    if (c.path === "/org" && c.method === "GET") return json(200, { ...ORG, name: "Acme" });
    if (c.path === "/org" && c.method === "PATCH") return json(401, { detail: "Not authenticated" });
    return undefined;
  });
  renderSetup();
  await screen.findByLabelText(/display name/i);
  type(/display name/i, "Acme");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login/?next=" + encodeURIComponent("/app/setup")));
});

test("a taken username is shown beside the username field, not the code field", async () => {
  stub((c) => status(false)(c) ?? (c.path === "/setup/admin" ? json(400, { detail: "Username is not available" }) : undefined));
  renderSetup();
  await fillAdmin();
  await redeem();
  const text = await screen.findByText("Username is not available");
  expect(text.closest(".field")?.querySelector("input")?.id).toBe(screen.getByLabelText(/username/i).id);
});

test("a 422 names its field", async () => {
  stub((c) => status(false)(c) ?? (c.path === "/setup/admin" ? json(422, { detail: [{ type: "string_pattern_mismatch", loc: ["body", "body", "password"], msg: "String should match pattern" }] }) : undefined));
  renderSetup();
  await fillAdmin();
  await redeem();
  const text = await screen.findByText("String should match pattern");
  expect(text.closest(".field")?.querySelector("input")?.id).toBe(screen.getByLabelText(/^password/i).id);
});

test("an unexpected failure is a form-level alert", async () => {
  stub((c) => status(false)(c) ?? (c.path === "/setup/admin" ? json(500, { detail: "Server error" }) : undefined));
  renderSetup();
  await fillAdmin();
  await redeem();
  const alert = await screen.findByText("Server error");
  expect(alert.closest(".field")).toBeNull();
});

test("a failed submit focuses the first invalid field", async () => {
  stub(status(false));
  renderSetup();
  await fillAdmin("correct horse battery", "something else entirely");
  fireEvent.click(screen.getByRole("button", { name: /next: second factor/i }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText(/confirm password/i)));
});

test("moving to a new step focuses its heading", async () => {
  stub((c) => status(true)(c) ?? (c.path === "/org" && c.method === "PATCH" ? json(200, { ...ORG, name: "Acme", branding: { display_name: "Acme" } }) : undefined));
  renderSetup();
  type(await screen.findByLabelText(/display name/i).then(() => /display name/i), "Acme");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await waitFor(() => expect(current()).toMatch(/Alert/));
  await waitFor(() => expect((document.activeElement as HTMLElement | null)?.tagName).toBe("H2"));
});

test("an invalid colour focuses the colour field", async () => {
  await toBrand();
  type(/display name/i, "Acme");
  type(/primary colour/i, "#12");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText(/primary colour/i)));
});

const png = (name = "logo.png", size = 10) => new File([new Uint8Array(size)], name, { type: "image/png" });
const pick = (file?: File) => fireEvent.change(screen.getByLabelText(/logo/i), { target: { files: file ? [file] : [] } });

test("a rejected logo does not block Next and says no logo is kept", async () => {
  const mock = await toBrand();
  type(/display name/i, "Acme");
  pick(new File(["x"], "logo.jpg", { type: "image/jpeg" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/not used.*no logo/i);
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByLabelText(/send alerts to/i);
  const patches = mock.calls.filter((c: any[]) => c[1]?.method === "PATCH").map((c: any[]) => JSON.parse(c[1].body));
  expect(patches[0].branding.logo).toBeUndefined();
});

test("a rejected logo keeps the previous valid one and says so", async () => {
  const mock = await toBrand();
  type(/display name/i, "Acme");
  pick(png());
  await screen.findByRole("button", { name: /remove logo/i });
  pick(new File(["x"], "logo.jpg", { type: "image/jpeg" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/keeping the previous logo/i);
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByLabelText(/send alerts to/i);
  const patches = mock.calls.filter((c: any[]) => c[1]?.method === "PATCH").map((c: any[]) => JSON.parse(c[1].body));
  expect(patches[0].branding.logo).toMatch(/^data:image\/png;base64,/);
});

test("Remove logo and cancelling the file dialog clear the logo error", async () => {
  await toBrand();
  pick(png());
  await screen.findByRole("button", { name: /remove logo/i });
  pick(new File(["x"], "logo.jpg", { type: "image/jpeg" }));
  await screen.findByRole("alert");
  fireEvent.click(screen.getByRole("button", { name: /remove logo/i }));
  expect(screen.queryByRole("alert")).toBeNull();
  pick(new File(["x"], "logo.jpg", { type: "image/jpeg" }));
  await screen.findByRole("alert");
  pick(); // dialog cancelled
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a channel stored by an earlier version is cleared once a destination takes its place", async () => {
  const calls = stub((c) => {
    const s = status(true)(c);
    if (s) return s;
    if (c.path === "/org" && c.method === "GET")
      return json(200, { ...ORG, name: "Acme", branding: { display_name: "Acme" }, alert_channel: { type: "slack", target_hint: "hooks.slack.com" } });
    if (c.path === "/settings" && c.method === "GET") return json(200, { tabs: [], keys: [], sections: [{ name: "destination_profiles", editable: true, value: null }] });
    if (c.method === "PUT") return json(200, {});
    if (c.path === "/destinations" && c.method === "POST") return json(201, { id: 1 });
    if (c.path === "/org" && c.method === "PATCH") return json(200, { ...ORG, name: "Acme", alert_channel: null });
    return undefined;
  });
  renderSetup();
  await screen.findByLabelText(/send alerts to/i);
  type(/send alerts to/i, "teams");
  type(/incoming webhook url/i, "https://example.webhook.office.com/x");
  fireEvent.click(screen.getByRole("button", { name: /next/i }));
  await screen.findByRole("button", { name: /finish later/i });
  expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ alert_channel: null });
  expect(calls.find((c) => c.method === "POST" && c.path === "/destinations")!.body.name).toBe("alerts-teams");
});

test("Back and Skip are disabled while the alert channel is saving, and a double click sends one request", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls = await toAlert();
  const previous = (globalThis.fetch as any).getMockImplementation();
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if ((init?.method ?? "GET") === "PUT") {
        calls.push({ method: "PUT", path: "/settings/sections/destination_profiles", body: JSON.parse(init!.body as string) });
        await gate;
        return json(200, {});
      }
      return previous(url, init);
    }),
  );
  type(/send alerts to/i, "slack");
  type(/incoming webhook url/i, "https://hooks.slack.example/x");
  const next = screen.getByRole("button", { name: /next/i });
  fireEvent.click(next);
  fireEvent.click(next);
  await waitFor(() => expect((screen.getByRole("button", { name: /skip for now/i }) as HTMLButtonElement).disabled).toBe(true));
  expect((screen.getByRole("button", { name: /back/i }) as HTMLButtonElement).disabled).toBe(true);
  release();
  await screen.findByRole("button", { name: /finish later/i });
  expect(calls.filter((c) => c.method === "PUT")).toHaveLength(1);
});
