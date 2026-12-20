import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { HealthEvent } from "../api/types";
import { json, stub } from "../test/stub";
import { HealthHistory, spans } from "./HealthHistory";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const NOW = Date.parse("2026-12-08T12:00:00Z");
const ev = (at: string, state: string, bad: boolean, extra: Partial<HealthEvent> = {}): HealthEvent => ({
  kind: "sensor", subject: "build", site: "hq", state, previous: "", text: `Sensor build is ${state}`, at, notified: null, bad, ...extra,
});

test("spans run from each change to the next, and nothing is assumed before the first", () => {
  const start = NOW - 4 * 3600_000;
  const out = spans([ev("2026-12-08T11:00:00Z", "healthy", false), ev("2026-12-08T10:00:00Z", "silent", true)], start, NOW);
  expect(out.map((s) => [s.tone, (s.to - s.from) / 3600_000])).toEqual([["none", 2], ["fail", 1], ["ok", 1]]);
});

test("shows each change, newest first, with the notice that went out", async () => {
  const calls = stub((c) =>
    c.path.startsWith("/clients/acme/health-history")
      ? json(200, [ev("2026-12-08T11:00:00Z", "healthy", false, { previous: "silent" }), ev("2026-12-08T10:00:00Z", "silent", true, { notified: "2026-12-08T10:05:00Z" })])
      : undefined,
  );
  render(<HealthHistory client="acme" subject="build" now={NOW} />);
  const rows = await screen.findAllByRole("row");
  expect(rows[1].textContent).toContain("Sensor build is healthy");
  expect(rows[1].textContent).toContain("(was silent)");
  expect(rows[2].textContent).toContain("Sent");
  expect(calls.find((c) => c.path.startsWith("/clients/acme/health-history"))!.path).toBe("/clients/acme/health-history?days=7&subject=build");
});

test("says so when nothing changed", async () => {
  stub((c) => (c.path.startsWith("/clients/acme/health-history") ? json(200, []) : undefined));
  render(<HealthHistory client="acme" />);
  expect(await screen.findByText("No changes recorded in this time.")).toBeTruthy();
});
