import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { exactTime, shortTime, Time } from "./time";

afterEach(cleanup);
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
