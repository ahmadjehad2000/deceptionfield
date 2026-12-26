import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { PlanAgent, PlanAgents } from "../../api/types";
import { json, stub } from "../../test/stub";
import { PlanSection } from "./PlanApply";

const agent = (sensor: string, over: Partial<PlanAgent> = {}): PlanAgent => ({ sensor, site: "acme-hq", group: "agent", generation: 4, agent: true, starts: false, add: [], change: [], remove: [], keep: [], cannot: [], ...over });
const FOUND: PlanAgents = {
  plan: "d1", saved: true,
  sensors: [
    agent("web-01", {
      add: [{ id: "n", title: "New page", where: "/new" }],
      change: [{ id: "env-file", title: "Environment file", where: "/.env", differs: [{ name: "Text", before: "written by hand", after: "APP=1" }] },
        { id: "bc-1", title: "FileZilla", where: "sitemanager.xml (documents)", differs: [{ name: "Text", before: "", after: "" }] }],
      remove: [{ id: "old", title: "Old page", where: "/old" }], keep: [{ id: "own", title: "Its own page", where: "/own" }],
    }),
    agent("db-01", { generation: 9, starts: true, add: [{ id: "n", title: "New page", where: "/new" }] }),
    agent("web-02"),
    agent("acme-net", { agent: false, cannot: [{ id: "f", title: "List", where: "List.txt (documents)", why: "This sensor places no files" }] }),
  ],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("applying the plan shows what changes per agent, and sends only what was ticked (C2)", async () => {
  let found = FOUND;
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/plan/agents") return undefined;
    if (c.method === "GET") return json(200, found);
    found = { ...FOUND, sensors: FOUND.sensors.map((s) => (s.sensor === "web-01" ? agent("web-01", { generation: 5 }) : s)) };
    return json(200, { applied: ["web-01"], left: [] });
  });
  render(<MemoryRouter><PlanSection slug="acme" /></MemoryRouter>);
  expect(screen.getByText(/An agent that already runs keeps what it has until you apply the plan to it/)).toBeTruthy();
  expect(calls).toHaveLength(0); // Nothing is compared, let alone changed, before a press.
  fireEvent.click(screen.getByRole("button", { name: "Apply to agents" }));
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Apply the plan to agents" })));
  expect(screen.getByText("1 new, 2 changed, 1 taken away")).toBeTruthy();
  expect(screen.getByText("Serves nothing yet: gets the whole plan (1)")).toBeTruthy();
  expect((screen.getByRole("checkbox", { name: /web-02/ }) as HTMLInputElement).disabled).toBe(true);
  const details = screen.getByText("What exactly on web-01").closest("details")!;
  expect(within(details).getByLabelText("Text of env-file now").textContent).toBe("written by hand");
  expect(within(details).getByLabelText("Text of env-file then").textContent).toBe("APP=1");
  expect(within(details).getByText(/It holds a password or a key of its own/)).toBeTruthy();
  expect(within(details).getByRole("heading", { name: "Taken away" }).parentElement!.textContent).toContain("Old page");
  expect(within(details).getByRole("heading", { name: "Its own, kept" }).parentElement!.textContent).toContain("Its own page");
  expect(screen.getByText(/This sensor places no files/)).toBeTruthy();
  expect((screen.getByRole("button", { name: "Apply" }) as HTMLButtonElement).disabled).toBe(true);

  fireEvent.click(screen.getByRole("checkbox", { name: /web-01/ }));
  fireEvent.click(screen.getByRole("button", { name: "Apply to 1 agent" }));
  expect((await screen.findByRole("status")).textContent).toContain("Applied to web-01.");
  expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([{ plan: "d1", sensors: [{ sensor: "web-01", generation: 4 }] }]);
  expect(calls.filter((c) => c.method === "GET")).toHaveLength(2); // Compared again: it now has what the plan says.
});

test("a plan that changed meanwhile is refused in words and compared again (C2)", async () => {
  stub((c) => (c.path !== "/clients/acme/plan/agents" ? undefined : c.method === "GET" ? json(200, FOUND) : json(409, { detail: "The plan was changed since you looked. Look at what it would do now" })));
  render(<MemoryRouter><PlanSection slug="acme" /></MemoryRouter>);
  fireEvent.click(screen.getByRole("button", { name: "Apply to agents" }));
  fireEvent.click(await screen.findByRole("checkbox", { name: "All 2" }));
  fireEvent.click(screen.getByRole("button", { name: "Apply to 2 agents" }));
  expect((await screen.findByRole("alert")).textContent).toContain("The plan was changed since you looked");
});
