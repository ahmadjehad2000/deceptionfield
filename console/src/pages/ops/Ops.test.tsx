import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { ConsoleRoutes } from "../../App";
import { SessionProvider } from "../../session";
import { json, stub, type Call } from "../../test/stub";

const OPERATOR = { username: "olive", org_role: null, clients: {}, sites: { north: "operator" }, portal: false };
const ENGINEER = { ...OPERATOR, username: "eng", sites: { north: "engineer" } };
const DEPLOYMENT = {
  name: "build", site: "north", group: "default", desired: 2, generation: 3, retired: false, seen: "2030-01-01T00:00:00Z", fresh: true,
  role: "operator", ops: ["validate", "plan", "apply", "reset", "retire", "rollback"], source: "site: north\nsensor: build\n", can_commission: true,
  listeners: [{ id: "archive", requested: { protocol: "http", port: 8080 }, state: { ready: false, reason: "port in use" } }],
  revisions: [{ id: 2, created: "2030-01-01T00:00:00Z" }, { id: 1, created: "2029-12-01T00:00:00Z" }],
  changes: [{ operation: "apply", actor: "olive", at: "2030-01-01T00:00:00Z", revision: 2 }],
};

function base(c: Call) {
  if (c.path === "/setup") return json(200, { complete: true, admin_created: true });
}

function renderAt(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <ConsoleRoutes />
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("someone with only site roles lands on the operations overview, with Operations in the nav", async () => {
  stub((c) => base(c) ?? (c.path.startsWith("/operations/overview") ? json(200, {
    sites: ["north"], site: "", active: 2, stale_count: 1, can_enroll: true, stale: [{ name: "edge-2", seen: null }], failed: [],
    faults: [{ sensor: "build", destination: "archive", state: "rejected", total: 3, oldest: "2030-01-01T00:00:00Z" }], checks: [], changes: [],
  }) : undefined), OPERATOR);
  renderAt("/");
  await screen.findByRole("heading", { name: "Operations" });
  expect(await screen.findByText(/never reported/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "archive" }).getAttribute("href")).toBe("/ops/fleet/build/archive");
  const nav = within(screen.getByRole("navigation", { name: "Main" })).getAllByRole("link").map((a) => a.textContent);
  expect(nav).toContain("Operations");
});

test("a portal user has no Operations and is sent away from /ops", async () => {
  const portal = { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: { a1: "viewer" }, portal: true };
  stub((c) => base(c) ?? (c.path === "/clients/acme" ? json(200, { slug: "acme", name: "Acme", archived: false, sites: 1, open_findings: 0, open_incidents: 0, coverage: null }) : c.path === "/clients/acme/monitoring" ? json(200, { coverage: null, surfaces: [], sensors: [], decoys: [], deliveries: [] }) : undefined), portal, null);
  renderAt("/ops/fleet");
  await screen.findByRole("heading", { name: "Monitoring for Acme" });
  expect(within(screen.getByRole("navigation", { name: "Main" })).queryByText("Operations")).toBeNull();
});

test("an operator previews a manifest change and applies it with the preview's ticket", async () => {
  vi.stubGlobal("confirm", vi.fn(() => true));
  const calls = stub((c) => {
    if (c.path === "/operations/deployments/build" && c.method === "GET") return json(200, DEPLOYMENT);
    if (c.path === "/operations/deployments/build/preview") return json(200, { diff: "- old\n+ new", ticket: "T1", analysis: null });
    if (c.path === "/operations/deployments/build/actions/apply") return json(200, { ...DEPLOYMENT, generation: 4, source: c.body.ticket === "T1" ? "applied\n" : "" });
    if (c.path === "/operations/deployments/build/actions/reset") return json(200, { ...DEPLOYMENT, generation: 5 });
    return base(c);
  }, OPERATOR);
  renderAt("/ops/deployments/build");
  const editor = (await screen.findByLabelText("Manifest (YAML)")) as HTMLTextAreaElement;
  expect(screen.getByText("Not ready: port in use")).toBeTruthy();
  fireEvent.change(editor, { target: { value: "site: north\nsensor: build\nx: 1\n" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview the change" }));
  await screen.findByText(/\+ new/);
  expect(calls.find((c) => c.path.endsWith("/preview"))!.body).toMatchObject({ source: "site: north\nsensor: build\nx: 1\n", generation: 3, simulation: null });
  fireEvent.click(screen.getByRole("button", { name: "Apply this change" }));
  await waitFor(() => expect(editor.value).toBe("applied\n"));
  expect(calls.find((c) => c.path.endsWith("/actions/apply"))!.body).toEqual({ generation: 3, ticket: "T1" });
  expect(screen.queryByRole("button", { name: "Apply this change" })).toBeNull(); // The ticket was used.
  fireEvent.click(screen.getByRole("button", { name: "Reset" }));
  await waitFor(() => expect(calls.some((c) => c.path.endsWith("/actions/reset") && c.body.generation === 4)).toBe(true));
});

test("an engineer is told the limit and a refused preview shows the server's reason", async () => {
  stub((c) => {
    if (c.path === "/operations/deployments/build" && c.method === "GET") return json(200, { ...DEPLOYMENT, role: "engineer", ops: ["validate", "plan", "apply"] });
    if (c.path === "/operations/deployments/build/preview") return json(422, { detail: "Deployment changed. Compare your draft with the current revision." });
    return base(c);
  }, ENGINEER);
  renderAt("/ops/deployments/build");
  await screen.findByText(/As an engineer you may change placements and exceptions/);
  expect(screen.queryByRole("button", { name: "Retire" })).toBeNull();
  fireEvent.change(screen.getByRole("combobox", { name: /Run/ }), { target: { value: "compare-scenarios" } });
  fireEvent.click(screen.getByRole("button", { name: "Compare scenarios" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Deployment changed");
});

test("a viewer reads the manifest but has nothing to change", async () => {
  stub((c) => (c.path === "/operations/deployments/build" ? json(200, { ...DEPLOYMENT, role: "viewer", ops: [], can_commission: false }) : base(c)), { ...OPERATOR, sites: { north: "viewer" } });
  renderAt("/ops/deployments/build");
  await screen.findByText("Your role can read this deployment but not change it.");
  expect(screen.queryByLabelText("Manifest (YAML)")).toBeNull();
  expect(screen.queryByRole("button", { name: "Reset" })).toBeNull();
});

test("a trip test starts and shows the request to make", async () => {
  const calls = stub((c) => {
    if (c.path === "/operations/deployments/build/checks" && c.method === "GET")
      return json(200, { capable: true, operator: true, choices: [{ id: "inventory", title: "Build inventory" }], destinations: ["archive"], recent: [] });
    if (c.path === "/operations/deployments/build/checks") return json(201, { id: 7, path: "/build-inventory", tokenized: false, marker: "abc", expires: "2030-01-01T00:10:00Z" });
    return base(c);
  }, OPERATOR);
  renderAt("/ops/deployments/build/checks");
  fireEvent.change(await screen.findByRole("combobox", { name: /Placement/ }), { target: { value: "inventory" } });
  fireEvent.change(screen.getByRole("combobox", { name: /Destination/ }), { target: { value: "archive" } });
  fireEvent.click(screen.getByRole("button", { name: "Start trip test" }));
  expect(((await screen.findByLabelText("Request path")) as HTMLTextAreaElement).value).toBe("/build-inventory?df_check=abc");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ placement: "inventory", destination: "archive" });
  expect(screen.getByRole("link", { name: "Follow this trip test" }).getAttribute("href")).toBe("/ops/deployments/build/checks/7");
});

test("runtime settings are requested with the revision last seen, and a stale one says why", async () => {
  const runtime = {
    name: "build", site: "north", group: "default", report: { effective: { interval: 1 }, applied: 4 }, latest: { id: 4, profile: {} },
    values: { interval: 1, max_events: 1000, max_bytes: 262144, recovery_fresh_slots: 5, preferred_collector: 0 }, collectors: 2, editable: true, revisions: [{ id: 4, actor: "olive", created: "2030-01-01T00:00:00Z" }],
  };
  let answer = json(200, { members: [], ticket: "" });
  const calls = stub((c) => (c.path === "/operations/sensors/build/runtime" ? (c.method === "GET" ? json(200, runtime) : answer) : base(c)), OPERATOR);
  renderAt("/ops/sensors/build/runtime");
  fireEvent.change(await screen.findByLabelText(/Sync interval/), { target: { value: "2.5" } });
  fireEvent.click(screen.getByRole("button", { name: "Request these settings" }));
  await screen.findByText(/Requested. The sensor applies it/);
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ previous: 4, op: "set", profile: { interval: 2.5, max_events: 1000, max_bytes: 262144, recovery_fresh_slots: 5, preferred_collector: 0 } });
  answer = json(409, { detail: "A newer profile exists. Review its settings before submitting." });
  fireEvent.click(screen.getByRole("button", { name: "Request these settings" }));
  expect((await screen.findByRole("alert")).textContent).toContain("A newer profile exists");
});

test("an operator enrols a Docker sensor from the fleet page and sees its key once", async () => {
  const calls = stub((c) => {
    if (c.path.startsWith("/operations/fleet")) return json(200, { page: 1, pages: 1, count: 0, items: [] });
    if (c.path === "/operations/enrollment") return json(201, { name: "edge-2", token: "secret-key" });
    return base(c);
  }, OPERATOR);
  renderAt("/ops/fleet");
  fireEvent.change(await screen.findByLabelText("Sensor ID"), { target: { value: "edge-2" } });
  fireEvent.click(screen.getByRole("button", { name: "Enrol" }));
  expect(((await screen.findByLabelText(/Bootstrap key for edge-2/)) as HTMLTextAreaElement).value).toBe("secret-key");
  expect(calls.find((c) => c.path === "/operations/enrollment")!.body).toEqual({ site: "north", name: "edge-2", group: "default" });
});

test("a rejected record is sent again from the delivery page", async () => {
  const page = {
    page: 1, pages: 1, count: 1, sensor: "build", site: "north", destination: "archive", operator: true, metrics: { recovered: null },
    history: [{ minute: "2030-01-01T00:00:00Z", sample: null }],
    items: [{ id: 9, observation: 3, event_id: "0123456789", state: "rejected", attempts: 1, reason: "HTTP 400", replays: [] }],
  };
  const calls = stub((c) => (c.path.startsWith("/operations/fleet/build/archive") ? (c.method === "GET" ? json(200, page) : new Response(null, { status: 202 })) : base(c)), OPERATOR);
  renderAt("/ops/fleet/build/archive");
  fireEvent.click(await screen.findByRole("button", { name: "Send again" }));
  await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ record: 9 }));
  expect(screen.getByRole("link", { name: "01234567" }).getAttribute("href")).toBe("/ops/observations/3");
});

test("site destinations are tested and disabled with the revision seen", async () => {
  const view = {
    destinations: [{ id: 5, site: "north", name: "archive", type: "elastic", profile: "es", actor: "olive", enabled: true, operator: true }],
    installation: [], profiles: ["es"], sites: ["north"], probes: [],
  };
  const calls = stub((c) => (c.path === "/operations/destinations" ? json(200, view) : base(c)), OPERATOR);
  renderAt("/ops/destinations");
  fireEvent.click(await screen.findByRole("button", { name: "Test" }));
  fireEvent.click(screen.getByRole("button", { name: "Disable" }));
  await waitFor(() => expect(calls.filter((c) => c.method === "POST").map((c) => c.body.op)).toEqual(["probe", "disable"]));
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "north", name: "archive", previous: 5, op: "probe" });
});

test("a STIX handoff is approved with its ticket", async () => {
  const review = { finding: 4, incident: 2, title: "Restricted retrieval", analysis: null, attribution: null, chronology: [], truncated: false, receiver: "https://taxii.example/c", receiver_problem: null, approval: null, bundle: { type: "bundle" }, ticket: "S1" };
  const calls = stub((c) => (c.path === "/operations/findings/4/intelligence" ? (c.method === "GET" ? json(200, review) : json(201, { ...review, ticket: null, approval: { actor: "olive", approved: "2030-01-01T00:00:00Z", state: "queued", detail: "" } })) : base(c)), OPERATOR);
  renderAt("/ops/findings/4/intelligence");
  fireEvent.click(await screen.findByRole("button", { name: "Approve and send this bundle" }));
  await screen.findByText(/queued · approved by olive/);
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ ticket: "S1" });
});

test("an observation on someone else's site reads as not found", async () => {
  stub((c) => (c.path === "/operations/observations/77" ? json(404, { detail: "Not Found" }) : base(c)), OPERATOR);
  renderAt("/ops/observations/77");
  expect((await screen.findByRole("alert")).textContent).toContain("No such observation");
});

test("placements come a page at a time, with the search in the address (C10)", async () => {
  const row = (id: string) => ({ sensor: "web-01", site: "hq", id, title: `Page ${id}`, audience: "public", owner: "Ops", listener: "web", valid_from: null, expires: null, current: true, findings: [] });
  const calls = stub((c) => base(c) ?? (c.path.startsWith("/operations/placements") ? json(200, { items: [row(c.path.includes("page=2") ? "p31" : "p1")], page: c.path.includes("page=2") ? 2 : 1, pages: 2, count: 31 }) : undefined), OPERATOR);
  renderAt("/ops/placements");
  expect(await screen.findByText("Page p1")).toBeTruthy();
  expect(screen.getByText("31 placements")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByText("Page p31")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Search"), { target: { value: "web-01" } });
  fireEvent.click(screen.getByRole("button", { name: "Filter" }));
  await waitFor(() => expect(calls.at(-1)!.path).toBe("/operations/placements?q=web-01&page=1"));
});
