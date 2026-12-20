import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { json, noContent, stub, type Call } from "../../test/stub";
import { AgentsSection } from "./AgentsSection";
import { useLoad } from "../../useLoad";
import type { SensorOut } from "../../api/types";

const AGENT = { name: "ws-1", client: "acme", site: "hq", group: "agent", seen: "2030-01-01T00:00:00Z", retired: false, healthy: true, agent: { version: "1.2.3", os: "linux", arch: "amd64", mode: "full", capabilities: ["files", "net"] } };
const TOKENS = [
  { id: 1, site: "hq", created: "2030-01-01T00:00:00Z", expires: "2030-01-02T00:00:00Z", used: null, sensor: null, kind: "single", uses: 0, max_uses: 1, state: "unused" },
  { id: 2, site: "hq", created: "2030-01-01T00:00:00Z", expires: "2030-01-02T00:00:00Z", used: "2030-01-01T01:00:00Z", sensor: "ws-1", kind: "single", uses: 1, max_uses: 1, state: "used" },
  { id: 3, site: "hq", created: "2030-01-03T00:00:00Z", expires: "2030-01-10T00:00:00Z", used: "2030-01-03T01:00:00Z", sensor: null, kind: "fleet", uses: 3, max_uses: 100, state: "active" },
  { id: 4, site: "hq", created: "2030-01-03T00:00:00Z", expires: "2030-01-10T00:00:00Z", used: "2030-01-03T01:00:00Z", sensor: null, kind: "fleet", uses: 5, max_uses: 5, state: "exhausted" },
];

function Host({ canAct }: { canAct: boolean }) {
  const sensors = useLoad<SensorOut[]>("/sensors?client=acme");
  return <MemoryRouter><AgentsSection slug="acme" canAct={canAct} sensors={sensors.result} reloadSensors={sensors.reload} /></MemoryRouter>;
}

function data(over: (c: Call) => Response | undefined = () => undefined, agents: object[] = [AGENT]) {
  return (c: Call) =>
    over(c) ??
    (c.path.startsWith("/sensors?") ? json(200, [...agents, { ...AGENT, name: "net-1", group: "g", agent: null }]) : c.path === "/clients/acme/enrollment-tokens" ? json(200, TOKENS) : undefined);
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("renders agent and token tables from the API", async () => {
  stub(data());
  render(<Host canAct />);
  const row = (await screen.findByRole("button", { name: "Revoke agent ws-1" })).closest("tr")!;
  expect(within(row).getByText("linux/amd64")).toBeTruthy();
  expect(within(row).getByText("1.2.3")).toBeTruthy();
  expect(within(row).getByText("files, net")).toBeTruthy();
  expect(screen.queryByText("net-1")).toBeNull();
  await screen.findByText("Unused");
  expect(screen.getByText("Used")).toBeTruthy();
  // unused and active tokens offer Revoke; used and exhausted ones do not
  expect(screen.getAllByRole("button", { name: /Revoke token/ })).toHaveLength(2);
  expect(screen.getByText("3 / 100")).toBeTruthy();
  expect(screen.getByText("0 / 1")).toBeTruthy();
  expect(screen.getAllByText("Fleet")).toHaveLength(2);
  expect(screen.getByText("Active")).toBeTruthy();
  expect(screen.getByText("Exhausted")).toBeTruthy();
});

test("revoking an agent asks first, calls the route and refreshes", async () => {
  let revoked = false;
  const calls = stub(data((c) => (c.method === "POST" && c.path === "/sensors/ws-1/revoke" ? ((revoked = true), noContent()) : revoked && c.path.startsWith("/sensors?") ? json(200, [{ ...AGENT, retired: true }]) : undefined)));
  render(<Host canAct />);
  const button = await screen.findByRole("button", { name: "Revoke agent ws-1" });
  button.focus();
  fireEvent.click(button);
  const dialog = await screen.findByRole("alertdialog");
  await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
  fireEvent.click(within(dialog).getByRole("button", { name: "Revoke agent" }));
  await screen.findByText("No agents yet.");
  expect(screen.queryByRole("button", { name: "Revoke agent ws-1" })).toBeNull();
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Agents" }));
});

test("cancelling returns focus to the Revoke button and calls nothing", async () => {
  const calls = stub(data());
  render(<Host canAct />);
  const button = await screen.findByRole("button", { name: "Revoke agent ws-1" });
  fireEvent.click(button);
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Cancel" }));
  await waitFor(() => expect(document.activeElement).toBe(button));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("revoking a token calls DELETE and reloads the list", async () => {
  let revoked = false;
  const calls = stub(data((c) => (c.method === "DELETE" && c.path === "/clients/acme/enrollment-tokens/1" ? ((revoked = true), noContent()) : revoked && c.path === "/clients/acme/enrollment-tokens" ? json(200, [{ ...TOKENS[0], state: "revoked" }]) : undefined)));
  render(<Host canAct />);
  fireEvent.click((await screen.findAllByRole("button", { name: /Revoke token for hq/ }))[0]);
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke token" }));
  await screen.findByText("Revoked");
  expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(1);
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Enrolment tokens" }));
  expect(screen.queryByRole("button", { name: /Revoke token/ })).toBeNull();
});

test("a refused revoke shows the reason and keeps the row", async () => {
  stub(data((c) => (c.method === "DELETE" ? json(422, { detail: "Only an unused token can be revoked." }) : undefined)));
  render(<Host canAct />);
  fireEvent.click((await screen.findAllByRole("button", { name: /Revoke token for hq/ }))[0]);
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke token" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Only an unused token can be revoked.");
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("alert"));
  expect(screen.getAllByRole("button", { name: /Revoke token for hq/ })).toHaveLength(2);
});

test("a refused agent revoke shows the reason, focuses it and keeps the row", async () => {
  stub(data((c) => (c.method === "POST" ? json(403, { detail: "Not allowed." }) : undefined)));
  render(<Host canAct />);
  fireEvent.click(await screen.findByRole("button", { name: "Revoke agent ws-1" }));
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke agent" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Not allowed.");
  await waitFor(() => expect(document.activeElement).toBe(alert));
  expect(screen.getByRole("button", { name: "Revoke agent ws-1" })).toBeTruthy();
});

test("a viewer sees the agents read-only and never asks for tokens", async () => {
  const calls = stub(data());
  render(<Host canAct={false} />);
  await screen.findByText("1.2.3");
  expect(screen.queryByRole("button", { name: /Revoke/ })).toBeNull();
  expect(screen.queryByText("Enrolment tokens")).toBeNull();
  expect(calls.some((c) => c.path.includes("enrollment-tokens"))).toBe(false);
});

test("with no agents it says so", async () => {
  stub((c) => (c.path.startsWith("/sensors?") ? json(200, []) : c.path.includes("enrollment-tokens") ? json(200, []) : undefined));
  render(<Host canAct />);
  await screen.findByText("No agents yet.");
  await screen.findByText(/^No enrolment tokens yet\./);
});

test("revoking an active fleet token sends DELETE for that token", async () => {
  const calls = stub(data((c) => (c.method === "DELETE" ? noContent() : undefined)));
  render(<Host canAct />);
  const rows = await screen.findAllByRole("button", { name: /Revoke token for hq created/ });
  fireEvent.click(rows[1]);
  fireEvent.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Revoke token" }));
  await waitFor(() => expect(calls.filter((c) => c.method === "DELETE").map((c) => c.path)).toEqual(["/clients/acme/enrollment-tokens/3"]));
});

test("each agent links to its page and shows its problems", async () => {
  stub(data(undefined, [{ ...AGENT, problems: [{ level: "fail", code: "listener-failed", text: "x" }, { level: "warn", code: "disk-low", text: "y" }] }]));
  render(<Host canAct={false} />);
  const table = await screen.findByRole("table", { name: "Agents" });
  expect(within(table).getByRole("link", { name: "ws-1" }).getAttribute("href")).toBe("/clients/acme/agents/ws-1");
  expect(within(table).getByText("2 problems")).toBeTruthy();
});
