import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { Deception } from "./Deception";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const lead = (n: number) => ({ sensor: `app-${n}`, decoy: "shell", to_sensor: n % 2 ? "db-1" : `app-${n}`, to_decoy: "ssh", protocol: "ssh" });

test("an admin switches trails on and reads where they lead", async () => {
  let trails = false;
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/deception") return undefined;
    if (c.method === "PUT") trails = c.body.trails;
    return json(200, { trails, maze: false, leads: trails ? Array.from({ length: 14 }, (_, n) => lead(n)) : [] });
  });
  render(<Deception slug="acme" canAct />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "What lies in one decoy leads to the next" }));
  const list = await screen.findByRole("list", { name: "Where the trails lead" });
  expect(within(list).getAllByRole("listitem")).toHaveLength(12);
  expect(within(list).getByText(/app-0/).textContent).toBe("shell on app-0 leads to ssh on the same machine");
  fireEvent.click(screen.getByRole("button", { name: "Show all 14" }));
  expect(within(list).getAllByRole("listitem")).toHaveLength(14);
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ trails: true }]);
});

test("the endless intranet is a switch of its own, and a refusal is said", async () => {
  stub((c) => (c.path !== "/clients/acme/deception" ? undefined : c.method === "PUT" ? json(403, {}) : json(200, { trails: true, maze: false, leads: [] })));
  render(<Deception slug="acme" canAct />);
  expect(await screen.findByText(/There is no trail yet/)).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox", { name: "Web decoys go on without an end" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("Only an administrator can change this."));
});

test("a viewer reads how it is and changes nothing", async () => {
  stub((c) => (c.path === "/clients/acme/deception" ? json(200, { trails: false, maze: false, leads: [] }) : undefined));
  render(<Deception slug="acme" canAct={false} />);
  expect(await screen.findByText("What lies in one decoy does not lead to the next.")).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
});
