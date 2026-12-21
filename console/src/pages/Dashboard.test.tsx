import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { ADMIN, json, ORG, stub } from "../test/stub";
import { Dashboard } from "./Dashboard";

const client = (over: object) => ({ slug: "x", name: "X", archived: false, sites: 1, open_findings: 0, open_incidents: 0, coverage: 50, ...over });
const ranked = (over: object) => ({ slug: "x", name: "X", open_incidents: 0, worst_severity: null, coverage: 50, sensors: {}, decoys: {}, deliveries: {}, attention: 0, ...over });
// Deliberately neither alphabetical nor by any single column: only the server's order explains it.
const OVERVIEW = {
  clients: [
    ranked({ slug: "zeta", name: "Zeta Ltd", open_incidents: 1, worst_severity: "critical", coverage: 100 }),
    ranked({ slug: "acme", name: "Acme Co", open_incidents: 3, worst_severity: "low", coverage: 40, sensors: { healthy: 2, silent: 1, stale: 2 }, decoys: { ok: 4, drifted: 1 }, deliveries: { failing: 1 }, attention: 5 }),
    ranked({ slug: "mid", name: "Mid Inc", coverage: null }),
  ],
};
const MONITORING = { coverage: 50, surfaces: [{ surface: "network", state: "protected", detail: "1 sensor serving decoys" }], sensors: [], decoys: [], deliveries: [] };

function renderDashboard() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/"]}>
        <Routes>
          <Route path="/" element={<Dashboard />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("lists clients in the order the server ranked them, with what needs attention", async () => {
  stub((c) => (c.path === "/monitoring/overview" ? json(200, OVERVIEW) : undefined));
  renderDashboard();
  const table = await screen.findByRole("table");
  expect(within(table).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("link")[0].textContent)).toEqual(["Zeta Ltd", "Acme Co", "Mid Inc"]);
  expect(within(table).getByRole("link", { name: "3 open incidents for Acme Co" }).getAttribute("href")).toBe("/clients/acme/incidents");
  const acme = within(screen.getByText("Acme Co").closest("tr")!);
  expect(acme.getByText("1 silent, 2 stale")).toBeTruthy();
  expect(acme.getByText("1 drifted")).toBeTruthy();
  expect(acme.getByText("1 failing")).toBeTruthy();
  expect(acme.getByText("40%")).toBeTruthy();
  expect(within(screen.getByText("Zeta Ltd").closest("tr")!).getByText("Critical")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Add client" }).getAttribute("href")).toBe("/clients/new");
});

test("the built-in default client stays out of the ranking until it has a plan, a reporting sensor, a decoy or an incident", async () => {
  const unused = ranked({ slug: "default", name: "Default client", coverage: null, sensors: { never: 1, healthy: 0 }, deliveries: { idle: 2 } });
  const serve = (rows: object[]) => stub((c) => (c.path === "/monitoring/overview" ? json(200, { clients: rows }) : undefined));
  serve([OVERVIEW.clients[0], unused]);
  renderDashboard();
  await screen.findByText("Zeta Ltd");
  expect(screen.queryByText("Default client")).toBeNull();
  cleanup();
  // On a new installation it is the only client: the page says there are none yet and offers to add the first.
  serve([unused]);
  renderDashboard();
  expect(await screen.findByText("No clients yet.")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Add your first client" })).toBeTruthy();
  cleanup();
  for (const used of [{ coverage: 0 }, { sensors: { never: 0, healthy: 1 } }, { decoys: { ok: 1 } }, { open_incidents: 1, worst_severity: "low" }]) {
    serve([{ ...unused, ...used }]);
    renderDashboard();
    expect(await screen.findByText("Default client")).toBeTruthy();
    cleanup();
  }
});

test("single mode shows the environment's monitoring instead of a client list", async () => {
  stub(
    (c) => {
      if (c.path === "/clients") return json(200, [client({ slug: "default", name: "Default" }), client({ slug: "hq", name: "HQ" })]);
      if (c.path === "/clients/hq/monitoring") return json(200, MONITORING);
    },
    ADMIN,
    { ...ORG, mode: "single" },
  );
  renderDashboard();
  await screen.findByRole("heading", { name: "Protected environment" });
  expect(await screen.findByText("1 sensor serving decoys")).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Set up protection|Add client/ })).toBeNull();
});

test("a failed overview says so and retries; an empty one offers an admin the first client", async () => {
  let n = 0;
  stub((c) => {
    if (c.path !== "/monitoring/overview") return undefined;
    return ++n === 1 ? json(500, { detail: "boom" }) : json(200, { clients: [] });
  });
  renderDashboard();
  await screen.findByRole("alert");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  const add = await screen.findByRole("link", { name: "Add your first client" });
  expect(add.getAttribute("href")).toBe("/clients/new");
});

test("an admin can still list archived clients and restore one after confirming", async () => {
  let restored = false;
  const calls = stub((c) => {
    if (c.path === "/clients/old/unarchive") {
      restored = true;
      return json(200, client({ slug: "old", name: "Old Co" }));
    }
    if (c.path === "/clients?archived=true") return json(200, restored ? [] : [client({ slug: "old", name: "Old Co", archived: true })]);
    if (c.path === "/monitoring/overview") return json(200, OVERVIEW);
  });
  renderDashboard();
  await screen.findByText("Acme Co");
  fireEvent.click(screen.getByLabelText("Show archived clients"));
  await screen.findByText("Old Co");
  expect(screen.queryByText("Acme Co")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Restore client" }));
  expect(calls.some((c) => c.path.endsWith("/unarchive"))).toBe(false);
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Restore" }));
  await screen.findByText("No archived clients.");
});

test("the client list can be searched and narrowed without changing its order", async () => {
  stub((c) => (c.path === "/monitoring/overview" ? json(200, OVERVIEW) : undefined));
  renderDashboard();
  const names = () => within(screen.getByRole("table")).getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("link")[0].textContent);
  await screen.findByRole("table");
  fireEvent.change(screen.getByLabelText("Search clients"), { target: { value: "ac" } });
  expect(names()).toEqual(["Acme Co"]);
  fireEvent.change(screen.getByLabelText("Search clients"), { target: { value: "" } });
  fireEvent.change(screen.getByLabelText("Worst open severity"), { target: { value: "high" } });
  expect(names()).toEqual(["Zeta Ltd"]);
  fireEvent.change(screen.getByLabelText("Worst open severity"), { target: { value: "" } });
  fireEvent.click(screen.getByLabelText(/only with something to look at/i));
  expect(names()).toEqual(["Zeta Ltd", "Acme Co"]);
  expect(screen.getByRole("status").textContent).toBe("2 of 3 clients shown.");
  fireEvent.change(screen.getByLabelText("Search clients"), { target: { value: "nobody" } });
  expect(screen.getByText("No client matches.")).toBeTruthy();
});

test("a failing organization destination is named once, above the clients (UI-179)", async () => {
  stub((c) => (c.path === "/monitoring/overview" ? json(200, { ...OVERVIEW, organization: { deliveries: { failing: 1, ok: 0, backlog: 0, idle: 0 }, failing: ["soc-chat"] } }) : undefined));
  renderDashboard();
  const banner = await screen.findByText(/Organization destinations need attention: soc-chat\./);
  expect(within(banner).getByRole("link", { name: "Open destinations" }).getAttribute("href")).toBe("/destinations");
});
