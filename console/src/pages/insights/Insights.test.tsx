import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { Insights as Data } from "../../api/types";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { Insights } from "./Insights";

const point = (t: string, over: Partial<Data["timeline"][number]> = {}) => ({ t, hits: 0, incidents: 0, low: 0, medium: 0, high: 0, critical: 0, ...over });
const DATA: Data = {
  range: "7d", bucket: "hour", since: "2026-12-13T10:00:00Z", now: "2026-12-20T10:00:00Z",
  kpis: {
    hits: { value: 40, previous: 10 }, incidents: { value: 5, previous: 8 }, serious: { value: 3, previous: 3 }, unresolved: 4,
    sources: { value: 6, previous: 2 }, clients: { value: 2, previous: 1 }, decoys: 7, mtta: { value: 1800, previous: 3600 }, mttr: { value: null, previous: null },
  },
  timeline: [point("2026-12-20T08:00:00Z", { hits: 10, high: 2, critical: 1 }), point("2026-12-20T09:00:00Z", { hits: 30, low: 4 })],
  top_sources: [{ peer: "45.155.205.7", hits: 20, incidents: 2, clients: 2, first_seen: "2026-12-19T00:00:00Z", last_seen: "2026-12-20T09:00:00Z", severity: "critical", profile: null, spark: [1, 2, 3] }],
  top_decoys: [{ sensor: "fs1", listener: "smb", protocol: "smb", hits: 12 }],
  top_usernames: [{ username: "administrator", tries: 9 }],
  rules: [{ rule: "decoy-lateral-movement", title: "Lateral movement", findings: 3 }],
  tactics: [{ id: "TA0007", short: "discovery", name: "Discovery" }, { id: "TA0008", short: "lateral-movement", name: "Lateral Movement" }],
  attack: [{ technique: "T1021.002", name: "SMB/Windows Admin Shares", tactics: ["lateral-movement"], findings: 3 }],
  funnel: [{ stage: "recon", label: "Reconnaissance and discovery", incidents: 4 }, { stage: "lateral", label: "Lateral movement", incidents: 1 }],
  week: Array.from({ length: 7 }, (_, d) => Array.from({ length: 24 }, (_, h) => (d === 0 && h === 9 ? 5 : 0))),
  time_zone: "UTC",
  countries: [{ country: "NL", name: "Netherlands", hits: 20 }],
  sources: { total: 6, public: 4, internal: 2, unprofiled: 0, unlisted: 3, returning: 1, new: 5, kinds: { hosting: 3, "tor-exit": 1 } },
  campaigns: { sources: [{ ip: "45.155.205.7", clients: 2, hits: 20, profile: null }], passwords: [{ label: "Password 1", clients: 3, sources: 4, tries: 12, usernames: ["admin"] }] },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function show(client?: string, me?: unknown) {
  const calls = stub((c) => {
    if (c.path.startsWith("/insights")) return json(200, c.path.includes("client=") ? { ...DATA, campaigns: null } : DATA);
    if (c.path === "/clients") return json(200, [{ slug: "acme", name: "Acme Dental" }]);
    return undefined;
  }, me);
  render(<SessionProvider><MemoryRouter><Insights client={client} /></MemoryRouter></SessionProvider>);
  return calls;
}

test("headline figures say how they moved, in words and not colour alone", async () => {
  show();
  const incidents = (await screen.findByText("Incidents opened")).closest(".kpi")!;
  expect(within(incidents as HTMLElement).getByText("5")).toBeTruthy();
  expect(incidents.textContent).toContain("Down 3 on the 7 days before");
  expect(incidents.querySelector(".better")).toBeTruthy(); // Fewer incidents is better.
  expect(screen.getByText("High or critical").closest(".kpi")!.textContent).toContain("Same as the 7 days before");
  expect(screen.getByText("Mean time to acknowledge").closest(".kpi")!.textContent).toContain("30 min");
  expect(screen.getByText("Mean time to acknowledge").closest(".kpi")!.textContent).toContain("Down 30 min on the 7 days before");
  expect(screen.getByText("Mean time to resolve").closest(".kpi")!.textContent).toContain("—");
  expect(screen.getByText("Clients with an incident")).toBeTruthy();
});

test("every chart is drawn and has its table", async () => {
  show();
  expect(await screen.findByRole("img", { name: /7 findings over last 7 days, by severity/ })).toBeTruthy();
  expect(screen.getByRole("link", { name: /T1021\.002/ }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1021/002/");
  expect(screen.getByRole("list", { name: "Incidents per kill-chain stage" })).toBeTruthy();
  expect(screen.getByText("75%")).toBeTruthy(); // 3 of 4 public sources on no blocklist.
  expect(screen.getByRole("img", { name: "Hits by weekday and hour, UTC" })).toBeTruthy();
  expect(screen.getByText("Password 1")).toBeTruthy();
  expect(screen.getAllByRole("link", { name: "45.155.205.7" })[0].getAttribute("href")).toBe("/sources/45.155.205.7");
  const tables = screen.getAllByRole("button", { name: "Table" });
  fireEvent.click(tables[0]);
  expect(screen.getByRole("columnheader", { name: "Incidents opened" })).toBeTruthy();
});

test("the range and client go to the server", async () => {
  const calls = show();
  await screen.findByText("Incidents opened");
  fireEvent.change(screen.getByLabelText("Range"), { target: { value: "30d" } });
  await waitFor(() => expect(calls.some((c) => c.path === "/insights?range=30d")).toBe(true));
  fireEvent.change(screen.getByLabelText("Client"), { target: { value: "acme" } });
  await waitFor(() => expect(calls.some((c) => c.path === "/insights?range=30d&client=acme")).toBe(true));
});

test("for one client: no client filter and nothing across clients", async () => {
  const calls = show("acme");
  await screen.findByText("Incidents opened");
  expect(screen.queryByLabelText("Client")).toBeNull();
  expect(screen.queryByText("Clients with an incident")).toBeNull();
  expect(screen.queryByText("Across clients")).toBeNull();
  expect(calls.some((c) => c.path === "/insights?range=7d&client=acme")).toBe(true);
});

test("sources nobody looked up show the reason, not 0% and an empty map; the other figures stay", async () => {
  const blind = { ...DATA, countries: [], lookup: { countries: "stopped", lists: "stopped", error: "", staff: true }, sources: { ...DATA.sources, public: 0, internal: 0, unprofiled: 6, unlisted: 0 } };
  stub((c) => (c.path.startsWith("/insights") ? json(200, blind) : c.path === "/clients" ? json(200, []) : undefined));
  render(<SessionProvider><MemoryRouter><Insights /></MemoryRouter></SessionProvider>);
  expect(await screen.findByText("The lookup of the countries has not run")).toBeTruthy();
  expect(screen.getByText("The lookup of the blocklists has not run")).toBeTruthy();
  expect(screen.queryByText(/of 0 public sources/)).toBeNull();
  expect(screen.getByText("6 sources, countries unknown")).toBeTruthy();
  expect(screen.getByText("5 new")).toBeTruthy();
});
