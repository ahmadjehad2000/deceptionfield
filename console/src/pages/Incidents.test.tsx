import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import type { Incident } from "../api/types";
import { Incidents } from "./Incidents";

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
  expect(rows.map((r) => within(r).getAllByRole("cell")[0].textContent)).toEqual(["INC-9", "INC-30"]);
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
