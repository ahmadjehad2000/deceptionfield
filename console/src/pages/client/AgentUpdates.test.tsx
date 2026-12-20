import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { AgentUpdates } from "./AgentUpdates";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an admin pauses updates for the client", async () => {
  let on = true;
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/agent-updates") return undefined;
    if (c.method === "PUT") on = c.body.on;
    return json(200, { on, everywhere: true, bundled: "0.2.5" });
  });
  render(<AgentUpdates slug="acme" canAct />);
  const box = await screen.findByRole("checkbox", { name: "Update agents automatically to version 0.2.5" });
  expect((box as HTMLInputElement).checked).toBe(true);
  fireEvent.click(box);
  await waitFor(() => expect((screen.getByRole("checkbox") as HTMLInputElement).checked).toBe(false));
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ on: false }]);
});

test("off everywhere: the switch is disabled and says where to turn it on", async () => {
  stub((c) => (c.path === "/clients/acme/agent-updates" ? json(200, { on: true, everywhere: false, bundled: "0.2.5" }) : undefined));
  render(<AgentUpdates slug="acme" canAct />);
  expect(((await screen.findByRole("checkbox")) as HTMLInputElement).disabled).toBe(true);
  expect(screen.getByText(/off for every client in Settings/)).toBeTruthy();
});

test("a viewer reads a sentence", async () => {
  stub((c) => (c.path === "/clients/acme/agent-updates" ? json(200, { on: false, everywhere: true, bundled: "0.2.5" }) : undefined));
  render(<AgentUpdates slug="acme" canAct={false} />);
  expect(await screen.findByText("Agents do not update automatically.")).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
});
