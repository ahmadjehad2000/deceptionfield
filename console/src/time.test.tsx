import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { bucketLabel } from "./charts/format";
import { exactTime, shortTime, showTimesAs, Time, zonedTime } from "./time";

afterEach(() => {
  cleanup();
  showTimesAs();
});
const NOW = new Date(2026, 11, 19, 12, 0, 0); // Local time, like the reader's clock.
const back = (ms: number) => new Date(NOW.getTime() - ms).toISOString();
const MIN = 60_000;

test("a recent moment is relative, an older one a date; the year shows only when it is not this year", () => {
  expect(shortTime(back(20_000), NOW)).toBe("Just now");
  expect(shortTime(back(12 * MIN), NOW)).toBe("12 min ago");
  expect(shortTime(back(59 * MIN + 59_000), NOW)).toBe("59 min ago");
  expect(shortTime(back(3 * 60 * MIN + 5 * MIN), NOW)).toBe("3 h ago");
  const older = shortTime(new Date(2026, 11, 10, 9, 44).toISOString(), NOW);
  expect(older).toMatch(/10/);
  expect(older).not.toMatch(/2026|ago/);
  expect(shortTime(new Date(2025, 11, 10, 9, 44).toISOString(), NOW)).toMatch(/2025/);
  // A moment still to come (an expiry) is a date, never "ago"; next year's says so.
  const expiry = shortTime(new Date(2027, 0, 2, 9, 45).toISOString(), NOW);
  expect(expiry).toMatch(/2027/);
  expect(expiry).not.toMatch(/ago/);
  expect(shortTime("not a date", NOW)).toBe("not a date");
});

test("Time shows the short form and keeps the exact moment, with its year, in the tooltip and the machine value", () => {
  const at = back(12 * MIN);
  render(<Time at={at} now={NOW} />);
  const node = screen.getByText("12 min ago");
  expect(node.tagName).toBe("TIME");
  expect(node.getAttribute("datetime")).toBe(at);
  expect(node.getAttribute("title")).toBe(exactTime(at));
  expect(node.getAttribute("title")).toMatch(/2026/);
});

const AT = "2026-12-20T22:30:00Z";
const LATER = new Date("2026-12-25T00:00:00Z");

test("someone who chose nothing sees times as the browser has them", () => {
  const plain = { exact: exactTime(AT), short: shortTime(AT, LATER), hour: bucketLabel(AT, "hour", false) };
  expect(plain.exact).toBe(new Date(AT).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }));
  showTimesAs({ timezone: "", clock: "auto", times: "relative" });
  expect({ exact: exactTime(AT), short: shortTime(AT, LATER), hour: bucketLabel(AT, "hour", false) }).toEqual(plain);
});

test("a chosen zone and clock hold everywhere: text, tooltip, evidence and charts", () => {
  showTimesAs({ timezone: "Asia/Amman", clock: "24", times: "relative" });
  expect(shortTime(AT, LATER)).toMatch(/21.*01:30/); // Three hours on, so the next day.
  expect(exactTime(AT)).toMatch(/21.*01:30:00/);
  expect(zonedTime(AT)).toMatch(/GMT\+3/);
  expect(bucketLabel(AT, "hour", false)).toMatch(/21.*01:30/);
  expect(bucketLabel("2026-12-20T21:00:00Z", "hour")).toBe("Dec 21"); // Midnight there starts a day.
  showTimesAs({ timezone: "America/New_York", clock: "12", times: "relative" });
  expect(shortTime(AT, LATER)).toMatch(/20.*5:30\sPM/);
  expect(bucketLabel(AT, "hour")).toMatch(/05:30\sPM/);
});

test("the year is left out by the chosen zone's calendar", () => {
  showTimesAs({ timezone: "Asia/Amman", clock: "24", times: "relative" });
  const eve = "2026-12-31T22:30:00Z"; // Already 2027 in Amman.
  expect(shortTime(eve, new Date("2027-03-01T00:00:00Z"))).not.toMatch(/202/);
});

test("exact times leave no 'ago', and a zone this browser does not know falls back to its own", () => {
  showTimesAs({ timezone: "", clock: "auto", times: "exact" });
  expect(shortTime(back(12 * MIN), NOW)).not.toMatch(/ago/);
  showTimesAs({ timezone: "Mars/Olympus", clock: "auto", times: "relative" });
  expect(exactTime(AT)).toBe(new Date(AT).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }));
});
