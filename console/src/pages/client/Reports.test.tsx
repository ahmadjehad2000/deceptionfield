import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { ClientReport, ReportState } from "../../api/types";
import { json, stub, type Call } from "../../test/stub";
import { controlsFor, POLL_MS, ReportsSection } from "./Reports";

const NOW = new Date("2026-12-19T10:00:00Z");
const report = (id: number, month: string, state: ReportState, reason = ""): ClientReport => ({
  id, month, state, reason, requested_by: "boss", created: "2026-12-01T00:10:00Z", rendered: state === "ready" ? "2026-12-01T00:11:00Z" : null, sha256: state === "ready" ? "ab12" : "",
});
const list = (rows: ClientReport[], over: (c: Call) => Response | undefined = () => undefined) => (c: Call) =>
  over(c) ?? (c.path === "/clients/acme/reports" && c.method === "GET" ? json(200, rows) : undefined);

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("each state offers exactly its controls, and someone who cannot edit only ever gets Download", () => {
  expect(controlsFor("ready", true)).toEqual(["download", "regenerate"]);
  expect(controlsFor("failed", true)).toEqual(["retry"]);
  expect(controlsFor("queued", true)).toEqual([]);
  expect(controlsFor("rendering", true)).toEqual([]);
  const states: ReportState[] = ["queued", "rendering", "ready", "failed"];
  expect(states.map((s) => controlsFor(s, false))).toEqual([[], [], ["download"], []]);
});

test("a viewer sees the list and the PDF link but nothing that requests, retries or regenerates", async () => {
  const calls = stub(list([report(7, "2026-11", "ready"), report(6, "2026-10", "failed", "Render failed")]));
  render(<ReportsSection slug="acme" canEdit={false} now={NOW} />);
  const table = await screen.findByRole("table", { name: "Reports" });
  expect(within(table).getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual(["/api/v1/reports/7/pdf"]);
  expect(within(table).getByText(/Render failed/)).toBeTruthy();
  expect(screen.queryAllByRole("button")).toHaveLength(0);
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(calls.every((c) => c.method === "GET")).toBe(true);
});

test("requesting posts the chosen finished month; a 422 shows the server's words; Retry posts the failed row's month", async () => {
  let refuse = true;
  const calls = stub(
    list([report(6, "2026-10", "failed", "Render failed")], (c) => {
      if (c.method !== "POST") return undefined;
      if (refuse) return json(422, { detail: "Month not finished" });
      return json(201, report(c.body.month === "2026-10" ? 6 : 8, c.body.month, "queued"));
    }),
  );
  render(<ReportsSection slug="acme" canEdit now={NOW} />);
  await screen.findByRole("table", { name: "Reports" });
  // Only finished months can be chosen: the newest is last month, never the current one.
  const options = within(screen.getByLabelText("Month")).getAllByRole("option").map((o) => (o as HTMLOptionElement).value);
  expect(options[0]).toBe("2026-11");
  expect(options).not.toContain("2026-12");

  fireEvent.change(screen.getByLabelText("Month"), { target: { value: "2026-09" } });
  fireEvent.click(screen.getByRole("button", { name: "Request report" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Month not finished");
  expect(calls.find((c) => c.method === "POST")).toMatchObject({ path: "/clients/acme/reports", body: { month: "2026-09" } });

  refuse = false;
  fireEvent.click(screen.getByRole("button", { name: /^Retry report/ }));
  await screen.findByText("Queued");
  expect(calls.filter((c) => c.method === "POST")[1].body).toEqual({ month: "2026-10" });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button", { name: /^Retry report/ })).toBeNull();
});

test("the list is asked again while a report is queued or rendering, and no longer once it is ready", async () => {
  vi.useFakeTimers();
  let state: ReportState = "queued";
  const calls = stub((c) => (c.path === "/clients/acme/reports" ? json(200, [report(7, "2026-11", state)]) : undefined));
  const gets = () => calls.filter((c) => c.path === "/clients/acme/reports").length;
  render(<ReportsSection slug="acme" canEdit={false} now={NOW} />);
  await act(() => vi.advanceTimersByTimeAsync(0));
  expect(screen.getByText("Queued")).toBeTruthy();
  expect(gets()).toBe(1);
  state = "ready";
  await act(() => vi.advanceTimersByTimeAsync(POLL_MS));
  expect(gets()).toBe(2);
  expect(screen.getByRole("link", { name: /^Download report/ })).toBeTruthy();
  await act(() => vi.advanceTimersByTimeAsync(POLL_MS * 3));
  expect(gets()).toBe(2);
});
