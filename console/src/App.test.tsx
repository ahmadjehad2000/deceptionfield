import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { ConsoleRoutes } from "./App";
import { SessionProvider } from "./session";
import { json, stub, type Call } from "./test/stub";

const PORTAL = { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: {}, portal: true };
const CLIENT = { slug: "acme", name: "Acme Corp", archived: false, sites: 1, open_findings: 0, open_incidents: 0, coverage: 50 };
const MONITORING = {
  coverage: 50,
  surfaces: [{ surface: "network", state: "protected", detail: "1 sensor serving decoys" }],
  sensors: [{ name: "edge-1", site: "hq", mode: "network", state: "healthy", seen: "2030-01-01T00:00:00Z", version: "0.2.2" }],
  decoys: [{ sensor: "edge-1", decoy: "/payroll", kind: "listener", state: "drifted", reason: "content changed" }],
  deliveries: [{ destination: "soc-mail", scope: "client", type: "email", state: "ok", pending: 0, delayed: 0, rejected_24h: 0, oldest_pending: null, last_probe: null }],
};

function server(c: Call) {
  if (c.path === "/setup") return json(200, { complete: true, admin_created: true });
  if (c.path === "/clients/acme") return json(200, CLIENT);
  if (c.path === "/clients/acme/monitoring") return json(200, MONITORING);
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderAt(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <ConsoleRoutes />
      </MemoryRouter>
    </SessionProvider>,
  );
}

// "/" is the landing page; the others are the pages that create or edit, typed into the address bar.
test.each(["/", "/clients/acme", "/clients/new", "/clients/acme/onboard"])("a portal user at %s gets their client's monitoring, three nav entries and nothing to change", async (path) => {
  const calls = stub(server, PORTAL, null);
  renderAt(path);
  await screen.findByRole("heading", { name: "Monitoring for Acme Corp" });
  await screen.findByText("Drifted");
  const nav = within(screen.getByRole("navigation", { name: "Main" })).getAllByRole("link");
  expect(nav.map((a) => [a.textContent, a.getAttribute("href")])).toEqual([["Monitoring", "/clients/acme/monitoring"], ["Incidents", "/incidents"], ["Sources", "/sources"]]);
  // The only control on the page is signing out: no button, field or link that creates, edits or archives.
  expect(screen.getAllByRole("button").map((b) => b.textContent)).toEqual(["Sign out"]);
  // The insights range is a filter of what is shown, not a change: the one control a portal user has.
  expect(document.querySelectorAll("main input, main select:not(#insights-range), main textarea")).toHaveLength(0);
  expect(document.querySelector('a[href$="/new"], a[href$="/onboard"], a[href="/clients/acme"]')).toBeNull();
  expect(calls.every((c) => c.method === "GET")).toBe(true);
});

// UI-101: the menu hides these from a client's admin; typed in, they lead to the start page, not a page that cannot load.
test.each(["/campaigns", "/destinations", "/destinations/999"])("a client admin at %s is sent to their start page", async (path) => {
  const ADMIN_OF_ACME = { username: "nadmin", org_role: null, clients: { acme: "client_admin" }, sites: {}, portal: false };
  const calls = stub((c) => server(c) ?? (c.path === "/clients" ? json(200, [CLIENT]) : undefined), ADMIN_OF_ACME, null);
  renderAt(path);
  await screen.findByRole("navigation", { name: "Main" });
  await new Promise((r) => setTimeout(r, 50));
  expect(calls.some((c) => c.path.startsWith("/campaigns") || c.path.startsWith("/destinations"))).toBe(false);
});
