import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { ADMIN, json, noContent, ORG, stub, type Call } from "../test/stub";
import { ClientDetail } from "./ClientDetail";

const CLIENT = { slug: "acme", name: "Acme Corp", archived: false, sites: 1, open_findings: 2, open_incidents: 3, coverage: 60 };
const INCIDENT = { id: 12, client: "acme", site: "hq", source_kind: "peer", source: "203.0.113.9", source_user: "", state: "open", resolution: "", severity: "high", opened: "2030-01-01T00:00:00Z", last_seen: "2030-01-01T01:00:00Z", acknowledged_at: null, resolved_at: null, reopened: 0, findings: 2, open_findings: 2 };
const VIEWER = { username: "v", org_role: null, clients: { acme: "client_viewer" }, sites: {} };
const INVITES = [
  { id: 1, role: "client_viewer", expires: "2030-01-01T00:00:00Z", accepted: null, invited_by: "boss" },
  { id: 2, role: "client_admin", expires: "2030-01-01T00:00:00Z", accepted: "2029-01-01T00:00:00Z", invited_by: "boss" },
];

function base(over: (c: Call) => Response | undefined = () => undefined, client: object = CLIENT) {
  return (c: Call) => {
    const r = over(c);
    if (r) return r;
    if (c.path === "/clients/acme") return json(200, client);
    if (c.path === "/clients/acme/sites") return json(200, [{ name: "hq", client: "acme", retained: 12, quota: 250000, keep_days: null, percent: 0, state: "ok", forgotten: 0 }]);
    if (c.path === "/clients/acme/members") return json(200, [{ username: "pat", role: "client_admin" }]);
    if (c.path === "/clients/acme/invitations" && c.method === "GET") return json(200, INVITES);
    if (c.path === "/clients/acme/enrollment-tokens") return json(200, []);
    if (c.path === "/clients/acme/canaries") return json(200, { dns_zone: null, items: [] });
    if (c.path === "/clients/acme/reports" && c.method === "GET") return json(200, []);
    if (c.path.startsWith("/clients/acme/incidents")) return json(200, { items: [INCIDENT], next_cursor: null });
    if (c.path.startsWith("/sensors")) return json(200, [{ name: "s1", client: "acme", site: "hq", group: "g", seen: "2030-01-01T00:00:00Z", retired: false, healthy: true }, { name: "s2", client: "acme", site: "hq", group: "g", seen: null, retired: false, healthy: false }]);
  };
}

function renderPage(tab = "") {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[`/clients/acme${tab && `?tab=${tab}`}`]}>
        <Routes>
          <Route path="/clients/:slug" element={<ClientDetail />} />
          <Route path="/" element={<p>dashboard</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the overview has sites, unresolved incidents and the tabs of the client", async () => {
  const calls = stub(base());
  renderPage();
  await screen.findByRole("heading", { name: "Acme Corp" });
  await screen.findByRole("link", { name: "INC-12" });
  expect(screen.getAllByText("hq").length).toBeGreaterThan(0);
  expect(screen.getByText(/3 open incidents/)).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Incidents" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "INC-12" }).getAttribute("href")).toBe("/incidents/12");
  const incidentRow = screen.getByRole("link", { name: "INC-12" }).closest("tr")!;
  expect(Array.from(incidentRow.querySelectorAll("td")).map((td) => td.textContent).slice(1, 6)).toEqual(["High", "Open", "hq", "203.0.113.9", "2"]);
  expect(calls.some((c) => c.path === "/clients/acme/incidents?state=open&state=acknowledged&limit=5")).toBe(true);
  expect(screen.queryByText(/Open findings/)).toBeNull();
  expect(screen.getByRole("link", { name: "1 of 2 healthy" }).getAttribute("href")).toBe("/clients/acme?tab=agents");
  const tabs = within(screen.getByRole("navigation", { name: "Client" })).getAllByRole("link");
  expect(tabs.map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
    ["Overview", "/clients/acme"], ["Incidents", "/clients/acme/incidents"], ["Monitoring", "/clients/acme/monitoring"], ["Agents", "/clients/acme?tab=agents"],
    ["Decoys", "/clients/acme?tab=decoys"], ["Destinations", "/clients/acme/destinations"], ["Settings", "/clients/acme?tab=settings"]]);
  expect(tabs.filter((a) => a.getAttribute("aria-current")).map((a) => a.textContent)).toEqual(["Overview"]);
});

test("the agents tab has the sensors with last seen, the settings tab the members and only the pending invitation", async () => {
  stub(base());
  renderPage("agents");
  expect(await screen.findByText(/Not seen yet/)).toBeTruthy();
  cleanup();
  renderPage("settings");
  await screen.findByText("pat");
  expect(screen.getAllByRole("button", { name: /Revoke/ })).toHaveLength(1);
});

const NO_SENSORS = (c: Call) => (c.path.startsWith("/sensors") ? json(200, []) : undefined);

// Links made before there were tabs (the setup checklist's, bookmarks, the docs') still lead to their section.
test.each([["reports", "Reports"], ["agents", "Agents and tokens"], ["canary-tokens", "Canary tokens"], ["members", "Members and invitations"]])("a link to #%s opens the tab that holds it", async (id, title) => {
  stub(base());
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[`/clients/acme#${id}`]}>
        <Routes><Route path="/clients/:slug" element={<ClientDetail />} /></Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  expect(await screen.findByRole("heading", { name: title })).toBeTruthy();
});

test("an agent is listed under Agents and not again under Sensors", async () => {
  const agent = { name: "ws-9", client: "acme", site: "hq", group: "agent", seen: null, retired: false, healthy: true, agent: { version: "1", os: "linux", arch: "amd64", mode: "full", capabilities: [] } };
  stub(base((c) => (c.path.startsWith("/sensors") ? json(200, [agent]) : undefined)));
  renderPage("agents");
  await screen.findByRole("table", { name: "Agents" });
  expect(screen.queryByText(/ws-9 at hq/)).toBeNull();
  expect(screen.getByText("No sensors yet.")).toBeTruthy();
});

test("a live agent counts as a live sensor, so there is no Continue setup link", async () => {
  const agent = { name: "ws-9", client: "acme", site: "hq", group: "agent", seen: null, retired: false, healthy: true, agent: { version: "1", os: "linux", arch: "amd64", mode: "full", capabilities: [] } };
  stub(base((c) => (c.path.startsWith("/sensors") ? json(200, [agent]) : undefined)));
  renderPage("agents");
  await screen.findByRole("table", { name: "Agents" });
  expect(screen.queryByRole("link", { name: "Continue setup" })).toBeNull();
});

test("a revoked (retired) agent is not in the live Agents table and does not count as live", async () => {
  const agent = { name: "ws-9", client: "acme", site: "hq", group: "agent", seen: null, retired: true, healthy: false, agent: { version: "1", os: "linux", arch: "amd64", mode: "full", capabilities: [] } };
  stub(base((c) => (c.path.startsWith("/sensors") ? json(200, [agent]) : undefined)));
  renderPage();
  expect(await screen.findByRole("link", { name: "Continue setup" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Revoke agent ws-9" })).toBeNull();
});

test("a client with no live sensor links to Continue setup, even though it has a profile and plan", async () => {
  stub(base(NO_SENSORS));
  renderPage();
  const link = await screen.findByRole("link", { name: "Continue setup" });
  expect(link.getAttribute("href")).toBe("/clients/acme/onboard");
});

test("a retired sensor does not count as a live one", async () => {
  stub(base((c) => (c.path.startsWith("/sensors") ? json(200, [{ name: "s1", client: "acme", site: "hq", group: "g", seen: null, retired: true, healthy: false }]) : undefined)));
  renderPage();
  expect(await screen.findByRole("link", { name: "Continue setup" })).toBeTruthy();
});

test("a client with a live sensor has no Continue setup link", async () => {
  stub(base());
  renderPage();
  await screen.findByRole("link", { name: "1 of 2 healthy" });
  expect(screen.queryByRole("link", { name: "Continue setup" })).toBeNull();
});

test("a client admin of this client sees Continue setup, a viewer does not", async () => {
  const CLIENT_ADMIN = { username: "c", org_role: null, clients: { acme: "client_admin" }, sites: {} };
  stub(base(NO_SENSORS), CLIENT_ADMIN, null);
  renderPage();
  expect(await screen.findByRole("link", { name: "Continue setup" })).toBeTruthy();
  cleanup();
  stub(base(NO_SENSORS), VIEWER, null);
  renderPage();
  await screen.findByRole("heading", { name: "Acme Corp" });
  await screen.findByText("None yet", { selector: "dd span" });
  expect(screen.queryByRole("link", { name: "Continue setup" })).toBeNull();
});

test("a client with no sites says Not deployed instead of a percentage", async () => {
  stub(base(undefined, { ...CLIENT, sites: 0, coverage: 25 }));
  renderPage();
  await screen.findByRole("heading", { name: "Acme Corp" });
  expect(screen.getByText("Not deployed")).toBeTruthy();
  expect(screen.queryByText(/%/)).toBeNull();
});

test("a client with sites shows the share of surfaces supported", async () => {
  stub(base());
  renderPage();
  expect(await screen.findByText("60% of surfaces supported")).toBeTruthy();
});

test("an invitation token is shown once with a warning and cleared on close", async () => {
  const calls = stub(base((c) => (c.method === "POST" && c.path === "/clients/acme/invitations" ? json(201, { token: "dfi_example_token", expires: "2030-01-08T00:00:00Z" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.change(screen.getByLabelText("Role"), { target: { value: "client_admin" } });
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  const box = (await screen.findByLabelText("Invitation token")) as HTMLInputElement;
  expect(box.value).toBe("dfi_example_token");
  expect(screen.getByText(/cannot be shown again/)).toBeTruthy();
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ role: "client_admin" });
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  expect(screen.queryByLabelText("Invitation token")).toBeNull();
  expect(document.body.textContent).not.toContain("dfi_example_token");
});

test("the invitation box says where to send the person, with the link and the token in separate boxes", async () => {
  stub(base((c) => (c.method === "POST" && c.path === "/clients/acme/invitations" ? json(201, { token: "dfi_example_token", expires: "2030-01-08T00:00:00Z" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  const link = (await screen.findByLabelText("Invitation page")) as HTMLTextAreaElement;
  expect(link.value).toBe(window.location.origin + "/app/invite");
  expect(link.value).not.toContain("dfi_");
  expect((screen.getByLabelText("Invitation token") as HTMLTextAreaElement).value).toBe("dfi_example_token");
});

test("revoking removes the row", async () => {
  const calls = stub(base((c) => (c.method === "DELETE" ? noContent() : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: /Revoke/ }));
  await waitFor(() => expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull());
  expect(calls.some((c) => c.method === "DELETE" && c.path === "/clients/acme/invitations/1")).toBe(true);
});

test("a failed revoke keeps the row and says why", async () => {
  stub(base((c) => (c.method === "DELETE" ? json(400, { detail: "Invitation already accepted" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: /Revoke/ }));
  expect((await screen.findByRole("alert")).textContent).toContain("Invitation already accepted");
  expect(screen.getAllByRole("button", { name: /Revoke/ })).toHaveLength(1);
});

test("a viewer who cannot see members is told in words and cannot invite", async () => {
  stub(
    base((c) => (c.path === "/clients/acme/members" || (c.path === "/clients/acme/invitations" && c.method === "GET") ? json(403, { detail: "Forbidden" }) : undefined)),
    VIEWER,
    null,
  );
  renderPage("settings");
  await screen.findByText(/Only client admins can see members and invitations/);
  expect(screen.queryByRole("button", { name: "Invite" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Archive/ })).toBeNull();
});

test("a 403 on Invite is rendered as words", async () => {
  stub(base((c) => (c.method === "POST" ? json(403, { detail: "Forbidden" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  expect((await screen.findByRole("alert")).textContent).toContain("You do not have permission to invite people to this client");
});

test("archive asks to confirm, cancel does nothing, confirm returns to the list", async () => {
  const calls = stub(base((c) => (c.path === "/clients/acme/archive" ? json(200, { ...CLIENT, archived: true }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Archive client" }));
  expect(calls.some((c) => c.path.endsWith("/archive"))).toBe(false);
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(calls.some((c) => c.path.endsWith("/archive"))).toBe(false);

  fireEvent.click(screen.getByRole("button", { name: "Archive client" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Archive" }));
  await screen.findByText("dashboard");
  expect(calls.filter((c) => c.path === "/clients/acme/archive")).toHaveLength(1);
});

test("an archive failure shows the server's reason", async () => {
  stub(base((c) => (c.path.endsWith("/archive") ? json(400, { detail: "Cannot archive" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Archive client" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Archive" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Cannot archive");
});

test("an unknown client is said in words", async () => {
  stub((c) => (c.path === "/clients/acme" ? json(404, { detail: "Not found" }) : undefined));
  renderPage();
  expect(await screen.findByRole("heading", { level: 1, name: "Client not found" })).toBeTruthy();  // A page, with its h1 (UI-102).
});

const created = (c: Call) => (c.method === "POST" && c.path === "/clients/acme/invitations" ? json(201, { token: "dfi_TOK", expires: "2030-01-08T00:00:00Z" }) : undefined);

test("Copy says Copied, and the token box takes focus after Invite", async () => {
  const writeText = vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  stub(base(created));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  const box = await screen.findByLabelText("Invitation token");
  await waitFor(() => expect(document.activeElement).toBe(box));
  fireEvent.click(screen.getAllByRole("button", { name: "Copy" })[1]);
  await waitFor(() => expect(screen.getByText("Copied").getAttribute("role")).toBe("status"));
  expect(writeText).toHaveBeenCalledWith("dfi_TOK");
});

test("a failed or unavailable clipboard says to copy it by hand", async () => {
  vi.stubGlobal("navigator", { clipboard: { writeText: vi.fn().mockRejectedValue(new Error("denied")) } });
  stub(base(created));
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  await screen.findByLabelText("Invitation token");
  fireEvent.click(screen.getAllByRole("button", { name: "Copy" })[1]);
  await screen.findByText(/Copy failed, select the text and copy it yourself/);
  cleanup();
  vi.stubGlobal("navigator", {});
  renderPage("settings");
  await screen.findByText("pat");
  fireEvent.click(screen.getByRole("button", { name: "Invite" }));
  await screen.findByLabelText("Invitation token");
  fireEvent.click(screen.getAllByRole("button", { name: "Copy" })[1]);
  await screen.findByText(/Copy failed/);
});

test("a double click on Invite sends one request", async () => {
  const calls = stub(base(created));
  renderPage("settings");
  await screen.findByText("pat");
  const button = screen.getByRole("button", { name: "Invite" });
  fireEvent.click(button);
  fireEvent.click(button);
  await screen.findByLabelText("Invitation token");
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
});

test("an expired invitation is marked expired", async () => {
  stub(base((c) => (c.path === "/clients/acme/invitations" && c.method === "GET" ? json(200, [{ ...INVITES[0], expires: "2020-01-01T00:00:00Z" }]) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  expect(screen.getByText(/expired/)).toBeTruthy();
  expect(screen.queryByText(/pending/i)).toBeNull();
});

test("a failing section leaves the rest intact", async () => {
  stub(base((c) => (c.path.startsWith("/sensors") ? json(403, { detail: "Forbidden" }) : undefined)));
  renderPage();
  expect(await screen.findByRole("link", { name: "INC-12" })).toBeTruthy();
  expect(await screen.findByText("Not known")).toBeTruthy();
  cleanup();
  renderPage("agents");
  expect(await screen.findByText("Sensors could not be loaded.")).toBeTruthy();
  cleanup();
  renderPage("settings");
  expect(await screen.findByRole("button", { name: "Invite" })).toBeTruthy();
});

test("archive: Cancel returns focus to the trigger, a failure focuses the alert", async () => {
  stub(base((c) => (c.path.endsWith("/archive") ? json(400, { detail: "Cannot archive" }) : undefined)));
  renderPage("settings");
  await screen.findByText("pat");
  const trigger = screen.getByRole("button", { name: "Archive client" });
  fireEvent.click(trigger);
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Archive client" })));
  fireEvent.click(screen.getByRole("button", { name: "Archive client" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Archive" }));
  const alert = await screen.findByRole("alert");
  await waitFor(() => expect(document.activeElement).toBe(alert));
});

test("another client's data never shows under a new URL", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string) => {
      const path = url.replace("/api/v1", "");
      calls.push(path);
      if (path === "/me") return json(200, ADMIN);
      if (path === "/org") return json(200, { name: "A", mode: "mssp", branding: {}, alert_channel: null, ai_provider: "none", sso_configured: false, setup_complete: true });
      if (path === "/branding") return json(200, {});
      if (path === "/clients/acme") return json(200, CLIENT);
      if (path === "/clients/other") {
        await gate;
        return json(200, { ...CLIENT, slug: "other", name: "Other Ltd" });
      }
      if (path.endsWith("/members")) return json(200, path.includes("other") ? [] : [{ username: "pat", role: "client_admin" }]);
      if (path.endsWith("/invitations")) return json(200, []);
      if (path.endsWith("/sites")) return json(200, []);
      if (path.endsWith("/canaries")) return json(200, { dns_zone: null, items: [] });
      if (path.includes("/incidents")) return json(200, { items: [], next_cursor: null });
      return json(200, []);
    }),
  );
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/clients/acme?tab=settings"]}>
        <Link to="/clients/other?tab=settings">go other</Link>
        <Routes>
          <Route path="/clients/:slug" element={<ClientDetail />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  await screen.findByText("pat");
  fireEvent.click(screen.getByText("go other"));
  expect(screen.queryByText("Acme Corp")).toBeNull();
  expect(screen.queryByText("pat")).toBeNull();
  release();
  await screen.findByRole("heading", { name: "Settings of Other Ltd" });
  expect(screen.queryByText("pat")).toBeNull();
});

test("client admins see canary tokens; viewers do not and never ask", async () => {
  const admin = stub(base());
  renderPage("decoys");
  await screen.findByRole("heading", { name: "Canary tokens" });
  expect(admin.some((c) => c.path === "/clients/acme/canaries")).toBe(true);
  cleanup();
  vi.unstubAllGlobals();
  const viewer = stub(base(), VIEWER);
  renderPage("decoys");
  await screen.findByRole("heading", { name: "Decoys of Acme Corp" });
  expect(screen.queryByRole("heading", { name: "Canary tokens" })).toBeNull();
  expect(viewer.some((c) => c.path.includes("canaries"))).toBe(false);
});

test("the AI switch is hidden when the organization has no provider, read-only for a viewer, and saves for an admin", async () => {
  const withAi = { ...CLIENT, ai: "off" };
  const local = { ...ORG, ai_provider: "local", ai_providers: [{ name: "local", type: "ollama", hosted: false }] };
  // No provider: nothing about AI on the page, even for an admin.
  stub(base(undefined, withAi));
  renderPage("settings");
  await screen.findByRole("heading", { name: "Reports" });
  await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
  expect(screen.queryByRole("heading", { name: "AI summaries" })).toBeNull();
  cleanup();

  // An analyst cannot read the organization or change the client: the state in words, no switch.
  stub(base(undefined, { ...withAi, ai: "on", ai_available: true }), { ...ADMIN, org_role: "mssp_analyst" }, null);
  renderPage("settings");
  expect(await screen.findByText("AI summaries are on for this client.")).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
  cleanup();

  const calls = stub(base((c) => (c.path === "/clients/acme/ai" && c.method === "PUT" ? json(200, { state: c.body.state }) : undefined), withAi), ADMIN, local);
  renderPage("settings");
  const box = (await screen.findByRole("checkbox", { name: /Allow AI summaries/ })) as HTMLInputElement;
  expect(box.checked).toBe(false);
  fireEvent.click(box);
  await waitFor(() => expect((screen.getByRole("checkbox", { name: /Allow AI summaries/ }) as HTMLInputElement).checked).toBe(true));
  expect(calls.find((c) => c.method === "PUT")!.body).toEqual({ state: "on" });
});

test("cloud connectors show each state in words with the reason of a failing one; a refused role sees no panel", async () => {
  const CONNECTORS = [
    { name: "acme-aws", type: "aws", state: "failing", reason: "Access refused", checked: "2030-01-01T00:00:00Z" },
    { name: "acme-entra", type: "azure", state: "ok", reason: "", checked: "2030-01-01T00:00:00Z" },
    { name: "acme-gcp", type: "gcp", state: "new", reason: "", checked: null },
    { name: "acme-old", type: "aws", state: "disabled", reason: "", checked: null },
  ];
  stub(base((c) => (c.path === "/clients/acme/connectors" ? json(200, CONNECTORS) : undefined)));
  const first = renderPage("decoys");
  const table = await screen.findByRole("table", { name: "Cloud connectors" });
  const cells = (name: string) => Array.from(within(table).getByText(name).closest("tr")!.querySelectorAll("td")).map((td) => td.textContent);
  expect(cells("acme-aws").slice(1, 4)).toEqual(["AWS", "Failing", "Access refused"]);
  expect(cells("acme-entra").slice(1, 4)).toEqual(["Azure", "OK", "—"]);
  expect(cells("acme-gcp").slice(1)).toEqual(["GCP", "Not polled yet", "—", "Not yet"]);
  expect(cells("acme-old")[2]).toBe("Disabled");
  first.unmount();

  // An empty list says where connectors come from: Settings, and never the host's file, which switches the others off (C4).
  stub(base((c) => (c.path === "/clients/acme/connectors" ? json(200, []) : undefined)));
  const second = renderPage("decoys");
  const empty = await screen.findByText(/No cloud connectors for this client/);
  expect(empty.querySelector("a")!.getAttribute("href")).toBe("/settings?tab=cloud");
  expect(empty.textContent).toContain("one block there switches off every connector set in Settings");
  second.unmount();

  stub(base((c) => (c.path === "/clients/acme/connectors" ? json(403, { detail: "Forbidden" }) : undefined)), { ...ADMIN, org_role: "mssp_analyst" });
  renderPage("decoys");
  await screen.findByRole("heading", { name: "Decoys of Acme Corp" });
  expect(screen.queryByRole("heading", { name: "Cloud connectors" })).toBeNull();
  expect(screen.queryByText(/Cloud connectors could not be loaded/)).toBeNull();
});

test("a member is removed after a question, and nobody removes themselves (C12)", async () => {
  const calls = stub(base((c) => (c.path === "/clients/acme/members" ? json(200, [{ username: "boss", role: "client_admin" }, { username: "pat", role: "client_admin" }])
    : c.method === "DELETE" && c.path === "/clients/acme/members/pat" ? noContent() : undefined)));
  const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
  renderPage("settings");
  const remove = await screen.findByRole("button", { name: "Remove pat from this client" });
  expect(screen.queryByRole("button", { name: "Remove boss from this client" })).toBeNull();
  fireEvent.click(remove);
  expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  ask.mockReturnValue(true);
  fireEvent.click(remove);
  await waitFor(() => expect(screen.queryByText("pat")).toBeNull());
  expect(calls.filter((c) => c.method === "DELETE").map((c) => c.path)).toEqual(["/clients/acme/members/pat"]);
  ask.mockRestore();
});
