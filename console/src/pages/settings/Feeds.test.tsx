import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, noContent, stub } from "../../test/stub";
import { Feeds } from "./Feeds";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an admin adds a blocklist and makes a feed token, shown once", async () => {
  const lists: unknown[] = [];
  const calls = stub((c) => {
    if (c.path === "/feeds/settings/blocklists" && c.method === "POST") {
      lists.push({ ...c.body, clients: c.body.clients, limit: 10000, count: 3, created_by: "boss", updated: "" });
      return json(201, lists[0]);
    }
    if (c.path === "/feeds/settings/blocklists") return json(200, lists);
    if (c.path === "/feeds/settings/tokens" && c.method === "POST") return json(201, { id: 1, token: "dft_secret" });
    if (c.path === "/feeds/settings/tokens") return json(200, []);
    return undefined;
  });
  render(<Feeds />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "edge" } });
  fireEvent.change(screen.getByLabelText("Clients"), { target: { value: "acme, globex" } });
  fireEvent.click(screen.getByRole("button", { name: "Add blocklist" }));
  expect(await screen.findByText(/\/api\/v1\/feeds\/blocklist\/edge\.txt/)).toBeTruthy();
  expect(calls.find((c) => c.method === "POST")?.body).toEqual({ slug: "edge", min_severity: "high", days: 30, limit: 10000, min_sensors: 1, clients: ["acme", "globex"] });
  fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "palo alto" } });
  fireEvent.click(screen.getByRole("button", { name: "Make a feed token" }));
  await waitFor(() => expect(screen.getByDisplayValue("dft_secret")).toBeTruthy());
});

test("a taken name says so", async () => {
  stub((c) => {
    if (c.path === "/feeds/settings/blocklists" && c.method === "POST") return json(409, { detail: "A blocklist has this name" });
    if (c.path.startsWith("/feeds/settings/")) return json(200, []);
    return undefined;
  });
  render(<Feeds />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "edge" } });
  fireEvent.click(screen.getByRole("button", { name: "Add blocklist" }));
  expect(await screen.findByText("A blocklist has this name.")).toBeTruthy();
});

test("an unknown client: the manager's own reason is shown (UI-150)", async () => {
  stub((c) => {
    if (c.path === "/feeds/settings/blocklists" && c.method === "POST") return json(422, { detail: "Unknown client: globex" });
    if (c.path.startsWith("/feeds/settings/")) return json(200, []);
    return undefined;
  });
  render(<Feeds />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "edge" } });
  fireEvent.change(screen.getByLabelText("Clients"), { target: { value: "globex" } });
  fireEvent.click(screen.getByRole("button", { name: "Add blocklist" }));
  expect(await screen.findByText("Unknown client: globex")).toBeTruthy();
});

test("days out of range is said inline, nothing is sent (UI-150)", async () => {
  const calls = stub((c) => (c.path.startsWith("/feeds/settings/") ? json(200, []) : undefined));
  render(<Feeds />);
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "edge" } });
  fireEvent.change(screen.getByLabelText("Days"), { target: { value: "900" } });
  fireEvent.click(screen.getByRole("button", { name: "Add blocklist" }));
  expect(await screen.findByText("Days: a whole number from 1 to 365.")).toBeTruthy();
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("delete and revoke ask first; a revoked token leaves the screen (UI-153, UI-157)", async () => {
  const confirm = vi.fn(() => false);
  vi.stubGlobal("confirm", confirm);
  let tokens: unknown[] = [];
  const calls = stub((c) => {
    if (c.path === "/feeds/settings/blocklists") return json(200, [{ slug: "edge", min_severity: "high", days: 30, clients: [], limit: 10000, count: 0, created_by: "boss", updated: "" }]);
    if (c.path === "/feeds/settings/tokens" && c.method === "POST") {
      tokens = [{ id: 7, name: "pa", user: "boss", last_used: null, expires: "2027-12-21T00:00:00Z", revoked: false }];
      return json(201, { id: 7, token: "dft_once" });
    }
    if (c.path === "/feeds/settings/tokens/7" && c.method === "DELETE") { tokens = []; return noContent(); }
    if (c.path === "/feeds/settings/tokens") return json(200, tokens);
    return undefined;
  });
  render(<Feeds />);
  fireEvent.click(await screen.findByRole("button", { name: "Delete blocklist edge" }));
  expect(confirm).toHaveBeenCalledTimes(1);
  expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  fireEvent.change(screen.getByLabelText("Token name"), { target: { value: "pa" } });
  fireEvent.click(screen.getByRole("button", { name: "Make a feed token" }));
  expect(await screen.findByDisplayValue("dft_once")).toBeTruthy();
  confirm.mockReturnValue(true);
  fireEvent.click(await screen.findByRole("button", { name: "Revoke feed token pa" }));
  await waitFor(() => expect(screen.queryByDisplayValue("dft_once")).toBeNull());
  expect(calls.some((c) => c.method === "DELETE" && c.path === "/feeds/settings/tokens/7")).toBe(true);
});

test("a blocklist's settings, its maximum among them, are changed in place (C12)", async () => {
  let list = { slug: "edge", clients: ["acme"], min_severity: "high", days: 30, limit: 10000, count: 3, created_by: "boss", updated: "" };
  const calls = stub((c) => {
    if (c.method === "PUT") { list = { ...list, ...c.body }; return json(200, list); }
    if (c.path === "/feeds/settings/blocklists") return json(200, [list]);
    return c.path === "/feeds/settings/tokens" ? json(200, []) : undefined;
  });
  render(<Feeds />);
  fireEvent.click(await screen.findByRole("button", { name: "Edit blocklist edge" }));
  expect((screen.getByLabelText("Name") as HTMLInputElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("At most (addresses)"), { target: { value: "0" } });
  fireEvent.click(screen.getByRole("button", { name: "Save edge" }));
  expect(await screen.findByText("At most: a whole number from 1 to 50,000.")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("At most (addresses)"), { target: { value: "500" } });
  fireEvent.click(screen.getByRole("button", { name: "Save edge" }));
  expect(await screen.findByRole("cell", { name: "500" })).toBeTruthy();
  expect(calls.find((c) => c.method === "PUT")).toMatchObject({ path: "/feeds/settings/blocklists/edge", body: { min_severity: "high", days: 30, limit: 500, min_sensors: 1, clients: ["acme"] } });
  expect(screen.getByRole("button", { name: "Add blocklist" })).toBeTruthy();
});
