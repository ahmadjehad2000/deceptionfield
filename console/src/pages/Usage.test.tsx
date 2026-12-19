import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../test/stub";
import { Usage } from "./Usage";

const NOW = new Date("2026-12-19T10:00:00Z");
const ROWS = [
  { client: "acme", client_name: "Acme Corp", month: "2026-11", events: 1200, peak_sensors: 4, peak_decoys: 31, peak_tokens: 6, complete: true },
  { client: "globex", client_name: "Globex", month: "2026-12", events: 17, peak_sensors: 1, peak_decoys: 2, peak_tokens: 0, complete: false },
];

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the table and the CSV link ask for the same range: the last three finished months, then whatever is picked", async () => {
  const calls = stub((c) => (c.path.startsWith("/usage?") ? json(200, ROWS) : undefined));
  render(<Usage now={NOW} />);
  const acme = within((await screen.findByText("Acme Corp")).closest("tr")!);
  expect(acme.getByText((1200).toLocaleString())).toBeTruthy();
  expect(acme.getByText("31")).toBeTruthy();
  expect(calls.map((c) => c.path)).toEqual(["/usage?from=2026-09&to=2026-11"]);
  const csv = () => screen.getByRole("link", { name: "Download CSV" }).getAttribute("href");
  expect(csv()).toBe("/api/v1/usage.csv?from=2026-09&to=2026-11");

  fireEvent.change(screen.getByLabelText("From"), { target: { value: "2026-06" } });
  await screen.findByText("Acme Corp");
  expect(calls[calls.length - 1].path).toBe("/usage?from=2026-06&to=2026-11");
  expect(csv()).toBe("/api/v1/usage.csv?from=2026-06&to=2026-11");

  // A range that runs backwards asks for nothing and offers no file.
  fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-01" } });
  expect(screen.getByRole("alert").textContent).toMatch(/must not be after/);
  expect(screen.queryByRole("link", { name: "Download CSV" })).toBeNull();
  expect(calls).toHaveLength(2);
});

test("a month that is not closed is marked provisional and a closed one is not", async () => {
  stub((c) => (c.path.startsWith("/usage?") ? json(200, ROWS) : undefined));
  render(<Usage now={NOW} />);
  const row = (name: string) => within(screen.getByText(name).closest("tr")!);
  await screen.findByText("Globex");
  expect(row("Globex").getByText("Provisional")).toBeTruthy();
  expect(row("Acme Corp").queryByText("Provisional")).toBeNull();
});
