import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { Reach } from "../../api/types";
import { json, stub } from "../../test/stub";
import { ReachSection } from "./ReachSection";

let role = "mssp_admin";
vi.mock("../../session", () => ({ useSession: () => ({ me: { org_role: role, clients: {}, preferences: {} } }) }));
beforeEach(() => { role = "mssp_admin"; });
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const failed = (n: number) => Array.from({ length: n }, (_, i) => ({ sensor: "decoys", decoy: `d${i}`, address: "10.0.0.5", port: 100 + i, outcome: "timeout" as const }));
const REACH: Reach = {
  ready: true, agents: 2, without: ["old-1"], decoys: 31, unchecked: [{ sensor: "decoys", decoy: "phone", why: "UDP is not checked" }], again: null,
  last: { id: 1, at: "2030-01-01T00:00:00Z", made_by: "boss", running: false, sources: [
    { sensor: "ws-1", asked: 31, reached: 31, waiting: 0, failed: [] }, { sensor: "media-1", asked: 31, reached: 3, waiting: 0, failed: failed(28) }] },
};
const answer = (data: Reach) => stub((c) => (c.path === "/clients/acme/reach" ? json(c.method === "POST" ? 202 : 200, data) : undefined));

test("each machine says how many decoys it reaches, and which it does not and why", async () => {
  answer(REACH);
  render(<ReachSection slug="acme" />);
  expect(await screen.findByText("31 of 31 decoys")).toBeTruthy();
  const row = screen.getByText("media-1").closest("tr")!;
  expect(within(row).getByText("3 of 31 decoys")).toBeTruthy();
  expect(within(row).getByText("28 decoys")).toBeTruthy();
  expect(within(row).getAllByText(/a firewall drops it/)).toHaveLength(1);
  expect(within(row).getByText(/d0 100, d1 101, .*d27 127/)).toBeTruthy();
  expect(screen.getByText("UDP is not checked")).toBeTruthy();
  expect(screen.getByText(/old-1/)).toBeTruthy();
});

test("an admin starts a check, and a refusal is said", async () => {
  let started = false;
  const calls = stub((c) => {
    if (c.method === "POST") return started ? json(400, { detail: "Checked less than ten minutes ago. Try again in 4 min" }) : (started = true, json(202, REACH));
    return json(200, started ? { ...REACH, last: { ...REACH.last!, running: false } } : { ...REACH, last: null });
  });
  render(<ReachSection slug="acme" />);
  fireEvent.click(await screen.findByRole("button", { name: "Check reach" }));
  expect(await screen.findByText("3 of 31 decoys")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Check reach" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Try again in 4 min");
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(2);
});

test("while it runs it cannot be started again, and a viewer has no button", async () => {
  const running = { ...REACH, last: { ...REACH.last!, running: true, sources: [{ sensor: "ws-1", asked: 31, reached: 0, waiting: 31, failed: [] }] } };
  const calls = answer(running);
  render(<ReachSection slug="acme" />);
  fireEvent.click(await screen.findByRole("button", { name: "Checking" }));
  expect(screen.getByText("Waiting for the agent")).toBeTruthy();
  await waitFor(() => expect(calls.every((c) => c.method === "GET")).toBe(true));
  cleanup();
  role = "mssp_analyst";
  render(<ReachSection slug="acme" />);
  expect(await screen.findByText("0 of 31 decoys")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("with nothing to check it says what it takes", async () => {
  answer({ ...REACH, ready: false, last: null, unchecked: [], without: [] });
  render(<ReachSection slug="acme" />);
  expect(await screen.findByText(/Nothing can be checked now/)).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});
