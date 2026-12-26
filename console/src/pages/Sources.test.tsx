import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { SourceDetail, SourceProfile, SourceRow } from "../api/types";
import { SessionProvider } from "../session";
import { json, stub } from "../test/stub";
import { Source } from "./Source";
import { Sources } from "./Sources";

const PROFILE: SourceProfile = {
  scope: "public", category: "hosting", country: "NL", country_name: "Netherlands", continent: "EU", region: "", city: "Amsterdam",
  lat: 52.4, lon: 4.9, asn: 64500, as_org: "Example Hosting", routed: true, feeds: [{ id: "cins", title: "CINS Army", category: "attacker" }],
  ptr: "", ptr_confirmed: false, ptr_state: "pending", enriched: "2026-12-20T10:00:00Z", attribution: "IP geolocation by DB-IP",
};
const row = (peer: string, over: Partial<SourceRow> = {}): SourceRow => ({
  peer, hits: 12, incidents: 2, clients: 2, first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-20T09:00:00Z",
  severity: "high", profile: PROFILE, spark: [0, 2, 4, 6], ...over,
});
const PORTAL = { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: {}, portal: true };

function renderAt(path: string, me?: unknown) {
  const calls = stub((c) => {
    if (c.path.startsWith("/sources?")) return json(200, { items: [row("45.155.205.7"), row("10.20.4.37", { profile: null, severity: null, incidents: 0 })], more: false, range: "7d", bucket: "hour" });
    if (c.path === "/clients") return json(200, [{ slug: "acme", name: "Acme Dental" }, { slug: "beta", name: "Beta Law" }]);
    if (c.path.startsWith("/sources/45.155.205.7")) return json(200, DETAIL);
    return undefined;
  }, me);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/sources" element={<Sources />} />
          <Route path="/sources/:ip" element={<Source />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

const DETAIL: SourceDetail = {
  ip: "45.155.205.7", profile: PROFILE, hits: 3, first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-20T09:00:00Z",
  clients: [
    { client: "acme", client_name: "Acme Dental", hits: 2, incidents: 1, severity: "high", first_seen: "2026-12-19T10:00:00Z", last_seen: "2026-12-20T09:00:00Z" },
    { client: "beta", client_name: "Beta Law", hits: 1, incidents: 1, severity: "critical", first_seen: "2026-12-19T11:00:00Z", last_seen: "2026-12-19T11:00:00Z" },
  ],
  range: "30d", bucket: "day",
  timeline: [
    { client: "acme", points: [{ t: "2026-12-19T00:00:00Z", n: 1 }, { t: "2026-12-20T00:00:00Z", n: 1 }] },
    { client: "beta", points: [{ t: "2026-12-19T00:00:00Z", n: 1 }, { t: "2026-12-20T00:00:00Z", n: 0 }] },
  ],
  incidents: [{ id: 7, client: "beta", client_name: "Beta Law", severity: "critical", state: "open", opened: "2026-12-19T11:00:00Z", last_seen: "2026-12-19T11:00:00Z" }],
  rules: [{ rule: "decoy-lateral-movement", title: "Lateral movement to a decoy", findings: 2 }],
  attack: [{ technique: "T1021.002", findings: 2 }],
  decoys: [{ sensor: "fs1", listener: "smb", protocol: "smb", hits: 3 }], decoys_touched: 25,
  usernames: [{ username: "administrator", tries: 2 }], methods: [{ method: "ntlm", tries: 2 }], passwords: 1,
  tools: [{ fingerprint: "feedfacefeedface", tool: "impacket", hits: 2 }], payloads: [],
  related: [{ ip: "185.220.101.4", why: "password", hits: 4, profile: null }],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("lists sources busiest first, each linked, with its profile and activity", async () => {
  const calls = renderAt("/sources");
  const table = await screen.findByRole("table", { name: "Sources" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(within(rows[0]).getByRole("link", { name: "45.155.205.7" }).getAttribute("href")).toBe("/sources/45.155.205.7");
  expect(within(rows[0]).getByText("On CINS Army")).toBeTruthy();
  expect(within(rows[0]).getByRole("img", { name: /12 hits/ })).toBeTruthy();
  expect(within(rows[1]).getByText("None")).toBeTruthy();
  expect(within(table).getByRole("columnheader", { name: "Clients" })).toBeTruthy();
  expect(calls.some((c) => c.path === "/sources?range=7d&limit=50")).toBe(true);
});

test("filters go into the address and the request", async () => {
  const calls = renderAt("/sources?range=30d");
  await screen.findByRole("table", { name: "Sources" });
  fireEvent.change(screen.getByLabelText("Blocklists"), { target: { value: "true" } });
  await waitFor(() => expect(calls.some((c) => c.path === "/sources?range=30d&listed=true&limit=50")).toBe(true));
  fireEvent.change(screen.getByLabelText("Client"), { target: { value: "beta" } });
  await waitFor(() => expect(calls.some((c) => c.path.includes("client=beta"))).toBe(true));
});

test("the portal sees no client column and no client filter", async () => {
  renderAt("/sources", PORTAL);
  const table = await screen.findByRole("table", { name: "Sources" });
  expect(within(table).queryByRole("columnheader", { name: "Clients" })).toBeNull();
  expect(screen.queryByLabelText("Client")).toBeNull();
});

test("one source: where, whose network, the clients it reached and what it tried", async () => {
  renderAt("/sources/45.155.205.7");
  expect(await screen.findByText(/The 1 it touched most, of 25/)).toBeTruthy(); // Not the number of rows shown (C11).
  expect(await screen.findByRole("heading", { name: "45.155.205.7" })).toBeTruthy();
  expect(screen.getByText("Amsterdam, Netherlands")).toBeTruthy();
  expect(screen.getAllByText("AS64500 Example Hosting")).toHaveLength(2); // the chip and the Network fact
  expect(screen.getByText(/Pending/)).toBeTruthy();
  const clients = screen.getByRole("table", { name: "Clients this source reached" });
  expect(within(clients).getAllByRole("row")).toHaveLength(3);
  expect(screen.getByRole("img", { name: "3 hits from 45.155.205.7" })).toBeTruthy();
  expect(screen.getByRole("img", { name: "Hits per client per day" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "T1021.002" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1021/002/");
  expect(screen.getByText("impacket")).toBeTruthy();
  expect(screen.getByRole("link", { name: "185.220.101.4" }).getAttribute("href")).toBe("/sources/185.220.101.4");
  expect(screen.getByRole("link", { name: "INC-7" })).toBeTruthy();
  // Every chart has its table twin.
  fireEvent.click(screen.getAllByRole("button", { name: "Table" })[0]);
  expect(screen.getByRole("columnheader", { name: "Beta Law" })).toBeTruthy();
});

test("an address none of your decoys saw", async () => {
  renderAt("/sources/198.51.100.1");
  expect(await screen.findByRole("heading", { level: 1, name: "Source not seen" })).toBeTruthy();
  expect(screen.getByText(/None of your decoys saw/)).toBeTruthy();
});
