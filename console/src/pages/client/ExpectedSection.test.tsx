import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { json, noContent, stub } from "../../test/stub";
import { ExpectedSection } from "./ExpectedSection";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const ROW = { id: 5, address: "198.51.100.7", site: null, reason: "Quarterly scan", until: null, created_by: "kim", created: "2030-01-01T00:00:00Z", incident: 12, active: true };

test("lists expected sources and withdraws one after confirming", async () => {
  vi.stubGlobal("confirm", vi.fn(() => true));
  let rows = [ROW, { ...ROW, id: 4, address: "198.51.100.8", active: false }];
  const calls = stub((c) => {
    if (c.path === "/clients/acme/expected-sources") return json(200, rows);
    if (c.path === "/expected-sources/5" && c.method === "DELETE") {
      rows = rows.map((r) => (r.id === 5 ? { ...r, active: false } : r));
      return noContent();
    }
    return undefined;
  });
  render(<MemoryRouter><ExpectedSection slug="acme" canWithdraw /></MemoryRouter>);
  expect(await screen.findByText("198.51.100.7")).toBeTruthy();
  expect(screen.getAllByText("Every site")).toHaveLength(2);
  expect(screen.getAllByRole("link", { name: "INC-12" })[0].getAttribute("href")).toBe("/incidents/12");
  const withdraw = screen.getAllByRole("button", { name: "Withdraw" });
  expect(withdraw).toHaveLength(1); // An ended mark has nothing to withdraw.
  fireEvent.click(withdraw[0]);
  await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true));
  await waitFor(() => expect(screen.queryAllByRole("button", { name: "Withdraw" })).toHaveLength(0));
});
