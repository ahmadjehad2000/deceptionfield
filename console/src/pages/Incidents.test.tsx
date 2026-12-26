import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import type { Incident } from "../api/types";
import { Incidents } from "./Incidents";
import { REFRESH_MS } from "./incidents/useIncidentList";

const inc = (id: number, over: Partial<Incident> = {}): Incident => ({
  id, client: "acme", client_name: "Acme Dental", site: "acme-hq", source_kind: "peer", source: "203.0.113.9", source_user: "", state: "open", resolution: "", severity: "high",
  opened: "2030-01-01T00:00:00Z", last_seen: "2030-01-01T01:00:00Z", acknowledged_at: null, resolved_at: null, reopened: 0, findings: 2, open_findings: 2, ...over,
});

function renderAt(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/clients/:slug/incidents" element={<Incidents />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("keeps the server's order and links each row, with the client column MSSP-wide", async () => {
  const calls = stub((c) => (c.path.startsWith("/incidents") ? json(200, { items: [inc(9, { severity: "low" }), inc(30, { client: "beta", source_user: "pat" })], next_cursor: null }) : undefined));
  renderAt("/incidents");
  const table = await screen.findByRole("table", { name: "Incidents" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows.map((r) => within(r).getAllByRole("cell")[1].textContent)).toEqual(["INC-9", "INC-30"]);
  expect(within(rows[0]).getByRole("link", { name: "INC-9" }).getAttribute("href")).toBe("/incidents/9");
  expect(within(table).getByRole("columnheader", { name: "Client" })).toBeTruthy();
  expect(within(rows[1]).getByText("203.0.113.9 (pat)")).toBeTruthy();
  expect(calls.find((c) => c.path.startsWith("/incidents"))!.path).toBe("/incidents?state=open&state=acknowledged");
});

test("the per-client list has no client column and asks the client's route", async () => {
  const calls = stub((c) => (c.path.startsWith("/clients/acme/incidents") ? json(200, { items: [inc(9)], next_cursor: null }) : c.path === "/clients/acme" ? json(200, { slug: "acme", name: "Acme Dental" }) : undefined));
  renderAt("/clients/acme/incidents");
  await screen.findByRole("table", { name: "Incidents" });
  expect(screen.queryByRole("columnheader", { name: "Client" })).toBeNull();
  expect(await screen.findByRole("heading", { name: "Incidents for Acme Dental" })).toBeTruthy();
  expect(calls.some((c) => c.path === "/clients/acme/incidents?state=open&state=acknowledged")).toBe(true);
});

test("filters set the query, with a repeated state", async () => {
  const calls = stub((c) => (c.path.startsWith("/incidents") ? json(200, { items: [inc(1)], next_cursor: null }) : undefined));
  renderAt("/incidents");
  await screen.findByRole("table", { name: "Incidents" });
  fireEvent.click(screen.getByLabelText("Resolved"));
  fireEvent.click(screen.getByLabelText("Open"));
  fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "critical" } });
  await waitFor(() => expect(calls.some((c) => c.path === "/incidents?state=acknowledged&state=resolved&severity=critical")).toBe(true));
});

test("an empty list says so", async () => {
  stub((c) => (c.path.startsWith("/incidents") ? json(200, { items: [], next_cursor: null }) : undefined));
  renderAt("/incidents");
  expect(await screen.findByText("No incidents match these filters.")).toBeTruthy();
});

test("Load more sends the cursor and appends", async () => {
  const calls = stub((c) => {
    if (!c.path.startsWith("/incidents")) return undefined;
    return c.path.includes("cursor=c2") ? json(200, { items: [inc(2)], next_cursor: null }) : json(200, { items: [inc(5)], next_cursor: "c2" });
  });
  renderAt("/incidents");
  await screen.findByText("INC-5");
  fireEvent.click(screen.getByRole("button", { name: "Load more" }));
  await screen.findByText("INC-2");
  expect(screen.getByText("INC-5")).toBeTruthy();
  expect(calls.some((c) => c.path === "/incidents?state=open&state=acknowledged&cursor=c2")).toBe(true);
  expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
});

test("a failed load is shown in words", async () => {
  stub((c) => (c.path.startsWith("/incidents") ? json(500, { detail: "Boom" }) : undefined));
  renderAt("/incidents");
  expect((await screen.findByRole("alert")).textContent).toBe("Boom");
});

test("Load more drops an incident that moved onto the next page", async () => {
  stub((c) => {
    if (!c.path.startsWith("/incidents")) return undefined;
    return c.path.includes("cursor=c2") ? json(200, { items: [inc(5), inc(2)], next_cursor: null }) : json(200, { items: [inc(5)], next_cursor: "c2" });
  });
  renderAt("/incidents");
  await screen.findByText("INC-5");
  fireEvent.click(screen.getByRole("button", { name: "Load more" }));
  await screen.findByText("INC-2");
  expect(screen.getAllByText("INC-5")).toHaveLength(1);
});

/** The list and an incident's page, to leave the one for the other and come back. */
function renderRoutes(path: string) {
  function Other() {
    const go = useNavigate();
    return <><h1>An incident</h1><button onClick={() => go(-1)}>Back</button></>;
  }
  function Where() {
    const { pathname, search } = useLocation();
    return <output aria-label="Address">{pathname + search}</output>;
  }
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Where />
        <Routes>
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<Other />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}
const address = () => screen.getByLabelText("Address").textContent;

test("filters, client and order stand in the address, and coming back brings the list as it was left (C7)", async () => {
  let resolved = false;
  const calls = stub((c) => {
    if (c.path === "/clients") return json(200, [{ slug: "acme", name: "Acme Dental" }, { slug: "beta", name: "Beta" }]);
    if (c.path === "/incidents/3") return json(200, inc(3, { state: "resolved", resolution: "benign" }));
    if (!c.path.startsWith("/incidents?")) return undefined;
    if (c.path.includes("cursor=c2")) return json(200, { items: [inc(3)], next_cursor: null });
    return json(200, { items: resolved ? [inc(5)] : [inc(5), inc(4)], next_cursor: "c2" });
  });
  const scrollTo = vi.fn();
  vi.stubGlobal("scrollTo", scrollTo);
  renderRoutes("/incidents");
  await screen.findByText("INC-5");
  fireEvent.change(screen.getByLabelText("Severity"), { target: { value: "high" } });
  fireEvent.change(await screen.findByLabelText("Client"), { target: { value: "acme" } });
  fireEvent.change(screen.getByLabelText("Order"), { target: { value: "latest" } });
  fireEvent.click(screen.getByLabelText("Acknowledged"));
  expect(address()).toBe("/incidents?state=open&severity=high&client=acme&sort=latest");
  await waitFor(() => expect(calls.some((c) => c.path === "/incidents?state=open&severity=high&client=acme&sort=latest")).toBe(true));
  await screen.findByText("INC-5");
  fireEvent.click(screen.getByRole("button", { name: "Load more" }));
  const third = await screen.findByRole("link", { name: "INC-3" });
  Object.defineProperty(window, "scrollY", { value: 640, configurable: true });
  const before = calls.length;
  fireEvent.click(third);
  await screen.findByRole("heading", { name: "An incident" });
  resolved = true;
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  // At once, without loading: the same three rows, the same height, the focus on the one that was opened.
  expect(screen.getAllByRole("row")).toHaveLength(4);
  expect(scrollTo).toHaveBeenCalledWith(0, 640);
  expect(document.activeElement).toBe(screen.getByRole("link", { name: "INC-3" }));
  expect((screen.getByLabelText("Severity") as HTMLSelectElement).value).toBe("high");
  // And what was done to it shows in its row.
  expect(await screen.findByText("Resolved: Benign")).toBeTruthy();
  expect(calls.slice(before).some((c) => c.path.includes("cursor="))).toBe(false);
  Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
});

test("an address with filters opens filtered, and one with nonsense in it as the plain list (C7)", async () => {
  const calls = stub((c) => (c.path.startsWith("/incidents") ? json(200, { items: [], next_cursor: null }) : undefined));
  renderAt("/incidents?state=resolved&assignee=me");
  await screen.findByText("No incidents match these filters.");
  expect(calls.some((c) => c.path === "/incidents?state=resolved&assignee=me")).toBe(true);
  cleanup();
  renderAt("/incidents?severity=urgent&assignee=pat&sort=age");
  await waitFor(() => expect(calls.some((c) => c.path === "/incidents?state=open&state=acknowledged")).toBe(true));
});

test("what arrives is counted and shown on request; the rows shown change in place (C7)", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    let items = [inc(9, { severity: "critical" }), inc(5)];
    stub((c) => (c.path.startsWith("/incidents") ? json(200, { items, next_cursor: "c2" }) : undefined));
    renderAt("/incidents");
    await screen.findByText("INC-9");
    // 11 is new, 5 has more findings, and 2 only moved up from the page that is not loaded.
    items = [inc(11, { severity: "critical" }), inc(9, { severity: "critical" }), inc(5, { findings: 77 }), inc(2)];
    vi.advanceTimersByTime(REFRESH_MS);
    const said = await screen.findByText(/^1 new/);
    expect(screen.queryByText("INC-11")).toBeNull();
    expect(screen.getByText("77")).toBeTruthy();
    expect(screen.getAllByRole("link", { name: /^INC-/ }).map((a) => a.textContent)).toEqual(["INC-9", "INC-5"]);
    fireEvent.click(within(said).getByRole("button", { name: "Show it" }));
    expect(await screen.findByText("INC-11")).toBeTruthy();
    expect(screen.queryByText(/new/)).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});

test("ticked incidents are resolved with one reason and one note (C13)", async () => {
  const calls = stub((c) => {
    if (c.path === "/incidents/resolve") return json(200, { resolved: [9], left: [{ id: 5, why: "It has new findings since you looked" }] });
    return c.path.startsWith("/incidents") ? json(200, { items: [inc(9), inc(5), inc(4, { state: "resolved", resolution: "benign" })], next_cursor: null }) : undefined;
  });
  renderAt("/incidents");
  await screen.findByText("INC-9");
  expect(screen.queryByLabelText("Tick INC-4")).toBeNull();
  fireEvent.click(screen.getByLabelText("Tick every incident shown"));
  fireEvent.click(screen.getByRole("button", { name: "Resolve 2 ticked" }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Reason")));
  fireEvent.click(screen.getByRole("button", { name: "Resolve 2 incidents" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Choose a reason.");
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "expected" } });
  fireEvent.change(screen.getByLabelText("Note on each (optional)"), { target: { value: "The monthly scan." } });
  fireEvent.click(screen.getByRole("button", { name: "Resolve 2 incidents" }));
  expect((await screen.findByText(/^1 incident resolved/)).textContent).toContain("1 incident resolved.");
  expect(screen.getByText(/It has new findings since you looked/)).toBeTruthy();
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ incidents: [{ id: 9, findings: 2 }, { id: 5, findings: 2 }], reason: "expected", note: "The monthly scan." });
});

test("all that match are counted first and resolved fifty at a time (C13)", async () => {
  const all = Array.from({ length: 87 }, (_, n) => ({ id: n + 1, findings: 1 }));
  const calls = stub((c) => {
    if (c.path.startsWith("/incidents/matching")) return json(200, { count: 87, read_only: 3, incidents: all });
    if (c.path === "/incidents/resolve") return json(200, { resolved: c.body.incidents.map((i: { id: number }) => i.id), left: [] });
    return c.path.startsWith("/incidents") ? json(200, { items: [inc(9)], next_cursor: "c2" }) : undefined;
  });
  renderAt("/incidents?severity=low&client=acme");
  await screen.findByText("INC-9");
  fireEvent.click(screen.getByRole("button", { name: "Resolve all that match" }));
  expect(await screen.findByText("Resolve all 87 incidents that match these filters.")).toBeTruthy();
  expect(screen.getByText(/3 incidents more match, where you can only read/)).toBeTruthy();
  expect(calls.find((c) => c.path.startsWith("/incidents/matching"))!.path).toBe("/incidents/matching?state=open&state=acknowledged&severity=low&client=acme");
  expect(calls.some((c) => c.method === "POST")).toBe(false);
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "benign" } });
  fireEvent.click(screen.getByRole("button", { name: "Resolve 87 incidents" }));
  expect(await screen.findByText(/^87 incidents resolved/)).toBeTruthy();
  expect(calls.filter((c) => c.method === "POST").map((c) => c.body.incidents.length)).toEqual([50, 37]);
});

test("someone who only reads is offered no ticks (C13)", async () => {
  stub((c) => (c.path.startsWith("/incidents") ? json(200, { items: [inc(9)], next_cursor: null }) : undefined),
    { username: "v", org_role: null, clients: { acme: "client_viewer" }, sites: { "acme-hq": "viewer" }, portal: true });
  renderAt("/incidents");
  await screen.findByText("INC-9");
  expect(screen.queryByRole("checkbox", { name: /Tick/ })).toBeNull();
  expect(screen.queryByRole("button", { name: /Resolve/ })).toBeNull();
});
