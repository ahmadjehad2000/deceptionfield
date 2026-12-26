import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../../session";
import { json, stub, type Handler } from "../../test/stub";
import { AgentUpdates } from "./AgentUpdates";
import { Approvals } from "./Approvals";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const at = "2027-01-06T10:00:00Z";
const row = (id: number, asked_by: string, state = "waiting", decided_by = "") => ({ id, what: `Thing ${id}`, asked_by, asked: at, state, decided_by, decided: decided_by ? at : null });
const show = (what: React.ReactNode, handler: Handler) => {
  const calls = stub(handler);
  render(<SessionProvider>{what}</SessionProvider>);
  return calls;
};

test("you answer another admin's request, and can only take back your own", async () => {
  const calls = show(<Approvals />, (c) => (c.path === "/approvals" ? json(200, [row(3, "deputy"), row(2, "boss"), row(1, "deputy", "used", "boss")]) : c.method === "POST" ? json(200, []) : undefined));
  const theirs = (await screen.findByText("Thing 3")).closest("li")!;
  const mine = screen.getByText("Thing 2").closest("li")!;
  await waitFor(() => expect(within(mine).queryByRole("button", { name: "Approve" })).toBeNull());
  expect(within(mine).getByRole("button", { name: "Take it back" })).toBeTruthy();
  expect(screen.getByRole("cell", { name: "Approved and done (boss)" })).toBeTruthy();
  fireEvent.click(within(theirs).getByRole("button", { name: "Approve" }));
  await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/approvals/3/approve")).toBe(true));
});

test("a refusal from the manager is shown", async () => {
  show(<Approvals />, (c) => (c.path === "/approvals" ? json(200, [row(3, "deputy")]) : c.method === "POST" ? json(409, { detail: "This request is no longer open" }) : undefined));
  fireEvent.click(await screen.findByRole("button", { name: "Refuse" }));
  expect((await screen.findByRole("alert")).textContent).toBe("This request is no longer open");
});

test("a request shows what is there now and what it would be, a list whole with the new part first", async () => {
  const changes = [
    { field: "Console only from these addresses", before: ["10.0.0.0/8", "10.9.9.9/32"], after: ["10.0.0.0/8", "0.0.0.0/0"] },
    { field: "Client secret", before: "set", after: "changed" },
    { field: "Issuer", before: null, after: "https://login.example.com" },
  ];
  show(<Approvals />, (c) => (c.path === "/approvals" ? json(200, [{ ...row(3, "deputy"), changes }, row(2, "deputy")]) : undefined));
  const request = (await screen.findByText("Thing 3")).closest("li")!;
  const said = [...request.querySelectorAll("dl")].map((dl) => [...dl.querySelectorAll("dt, dd")].map((e) => e.textContent));
  expect(said).toEqual([
    ["Console only from these addresses now", "10.9.9.9/32 (goes)10.0.0.0/8", "After", "0.0.0.0/0 (new)10.0.0.0/8"],
    ["Client secret now", "set", "After", "changed"],
    ["Issuer now", "Not set", "After", "https://login.example.com"],
  ]);
  expect(screen.getByText("Thing 2").closest("li")!.querySelector("dl")).toBeNull(); // One asked before the upgrade.
});

const ROLL = { version: "0.2.6", started: at, due: at, everyone: false, by: "", held: "", first: [{ sensor: "fin-1", done: true, failed: false }, { sensor: "fin-2", done: false, failed: true }], total: 40, done: 1 };

test("an update held says why, and an admin can let it go on", async () => {
  const calls = show(<AgentUpdates />, (c) => (c.path === "/settings/agent-updates" ? json(200, { ...ROLL, held: "fin-2 did not keep it: no sync" }) : c.method === "POST" ? json(200, ROLL) : undefined));
  expect(await screen.findByText("The others wait: fin-2 did not keep it: no sync.")).toBeTruthy();
  expect(screen.getByText("fin-1").closest("li")!.textContent).toBe("fin-1: runs it");
  fireEvent.click(screen.getByRole("button", { name: "Update everyone now" }));
  await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/settings/agent-updates/everyone")).toBe(true));
});

test("one client's agents wait while the others go on, and an agent that put it back can be asked again", async () => {
  const waiting = [{ client: "acme", why: "fin-2 did not keep it: no sync" }];
  show(<AgentUpdates />, (c) => (c.path === "/settings/agent-updates" ? json(200, { ...ROLL, held: waiting[0].why, waiting, released: true, failed: 0 }) : undefined));
  expect((await screen.findByText(/The agents of acme wait/)).closest("p")!.textContent).toContain("The agents of acme wait: fin-2 did not keep it: no sync. The other clients' agents follow as they report.");
  cleanup();
  show(<AgentUpdates />, (c) => (c.path === "/settings/agent-updates" ? json(200, { ...ROLL, everyone: true, waiting: [], released: true, failed: 2 }) : undefined));
  expect(await screen.findByText("2 agents put it back and try again after a day, or when you update everyone now.")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Update everyone now" })).toBeTruthy();
});

test("nothing to update, nothing to see", async () => {
  const calls = show(<AgentUpdates />, (c) => (c.path === "/settings/agent-updates" ? json(200, null) : undefined));
  await waitFor(() => expect(calls.some((c) => c.path === "/settings/agent-updates")).toBe(true));
  expect(screen.queryByRole("heading")).toBeNull();
});
