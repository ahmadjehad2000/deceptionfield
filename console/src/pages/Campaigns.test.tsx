import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { expect, test } from "vitest";
import { SessionProvider } from "../session";
import { json, stub } from "../test/stub";
import { CampaignsPage, type Campaigns } from "./Campaigns";

const DATA: Campaigns = {
  days: 30,
  campaigns: [{
    id: "abc123", indicators: [{ kind: "tool", value: "aaaa000000000001", tool: "libssh 0.9" }, { kind: "password", value: "0badf00d", tool: null }],
    sources: ["81.2.69.1", "81.2.69.2", "81.2.69.3", "81.2.69.4", "81.2.69.5", "81.2.69.6"].map((ip, n) => ({ ip, hits: 10 - n })),
    source_count: 7, clients: ["acme", "beta"], hits: 55, first: "2026-12-01T10:00:00Z", last: "2026-12-20T09:00:00Z", severity: "critical",
  }],
  common: [{ kind: "password", value: "e10adc39", sources: 900 }],
};

function renderAt(path: string, data: Campaigns = DATA) {
  const calls = stub((c) => (c.path.startsWith("/campaigns") ? json(200, data) : undefined));
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes><Route path="/campaigns" element={<CampaignsPage />} /></Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

test("a campaign names what was shared, its busiest sources and its clients", async () => {
  const calls = renderAt("/campaigns?days=90");
  const table = await screen.findByRole("table", { name: "Campaigns" });
  expect(within(table).getByText("Tool libssh 0.9")).toBeTruthy();
  expect(within(table).getByText("Password 0badf00d")).toBeTruthy();
  expect(within(table).getAllByRole("link").filter((a) => a.getAttribute("href")?.startsWith("/sources/"))).toHaveLength(5);
  expect(within(table).getByText("and 2 more")).toBeTruthy();
  expect(within(table).getByRole("link", { name: "beta" }).getAttribute("href")).toBe("/clients/beta");
  expect(screen.getByText(/Too common to link anything: password e10adc39 \(900 sources\)/)).toBeTruthy();
  expect(calls.some((c) => c.path === "/campaigns?days=90")).toBe(true);
});

test("no campaigns says so", async () => {
  renderAt("/campaigns", { days: 30, campaigns: [], common: [] });
  await waitFor(() => expect(screen.getByText(/No campaigns in the last 30 days/)).toBeTruthy());
});
