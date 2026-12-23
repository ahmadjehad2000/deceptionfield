import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Canary } from "../../api/types";
import { json, stub } from "../../test/stub";
import { AgentGroup } from "./AgentGroup";
import { aimBody, aimed, aimText } from "./Aim";
import { BreadcrumbsSection } from "./BreadcrumbsSection";
import { PlaceToken } from "./PlaceToken";

const AGENT = { name: "web-01", client: "acme", site: "acme-hq", group: "web", seen: null, retired: false, healthy: true, agent: { version: "0.2.4", os: "linux", arch: "amd64", mode: "network", capabilities: [] } };
const AGENTS = [AGENT, { ...AGENT, name: "db-01", group: "databases" }, { ...AGENT, name: "old-01", retired: true }, { ...AGENT, name: "docker-1", agent: null }];
const HISTORY = { id: "bc-1", title: "History", surface: "endpoint", filename: "history", location: "profile", text: "x", audience: "restricted", sensors: ["web-01"], accounts: { only: ["deploy"], skip: [] }, breadcrumb: { kind: "history", protocol: "ssh", target: "10.20.0.5", port: 22, user: "deploy" } };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("a choice of every agent adds nothing to the request, and an empty choice is not one", () => {
  expect(aimBody({ to: "all" })).toEqual({});
  expect(aimBody({ to: "agents", sensors: ["a"] }, { who: "skip", names: " root, j.doe ,root," })).toEqual({ sensors: ["a"], accounts: { skip: ["root", "j.doe"] } });
  expect(aimed({ to: "agents", sensors: [] })).toBe(false);
  expect(aimed({ to: "all" }, { who: "only", names: " , " })).toBe(false);
  expect(aimText({ groups: ["web"], accounts: { only: [], skip: ["root"] } })).toBe("Group web; not root");
});

test("a breadcrumb is added on chosen agents for chosen accounts", async () => {
  const calls = stub((c) =>
    c.method === "POST" ? json(201, { item: HISTORY, placed: ["db-01"] })
      : c.path === "/clients/acme/plan" ? json(200, { items: [], coverage: [] })
        : c.path === "/sensors?client=acme" ? json(200, AGENTS) : undefined);
  render(<BreadcrumbsSection slug="acme" canAct />);
  fireEvent.change(await screen.findByLabelText("File"), { target: { value: "history" } });
  fireEvent.change(screen.getByLabelText("SSH decoy host"), { target: { value: "10.20.0.5" } });
  fireEvent.change(screen.getByLabelText("Goes on"), { target: { value: "agents" } });
  const box = await screen.findByLabelText("db-01");
  expect(screen.queryByLabelText("old-01")).toBeNull();
  expect(screen.queryByLabelText("docker-1")).toBeNull();
  // None chosen yet: adding would read as every agent, so nothing is sent.
  fireEvent.click(screen.getByRole("button", { name: "Add breadcrumb" }));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
  fireEvent.click(box);
  fireEvent.change(screen.getByLabelText("In the profiles of"), { target: { value: "only" } });
  fireEvent.change(screen.getByLabelText("Account names"), { target: { value: "deploy, svc-ci" } });
  fireEvent.click(screen.getByRole("button", { name: "Add breadcrumb" }));
  expect((await screen.findByRole("status")).textContent).toBe("Placed on 1 agent.");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ kind: "history", target: "10.20.0.5", via: "ssh", sensors: ["db-01"], accounts: { only: ["deploy", "svc-ci"] } });
});

test("where a breadcrumb goes can be changed, and an agent that is gone can be taken off", async () => {
  const calls = stub((c) =>
    c.method === "PUT" ? json(200, { item: HISTORY, placed: ["db-01"], withdrawn: ["web-01"] })
      : c.path === "/clients/acme/plan" ? json(200, { items: [{ ...HISTORY, sensors: ["web-01", "gone-01"] }], coverage: [] })
        : c.path === "/sensors?client=acme" ? json(200, AGENTS) : undefined);
  render(<BreadcrumbsSection slug="acme" canAct />);
  expect(await screen.findByText("web-01, gone-01; only deploy")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Change where history goes" }));
  const form = within(screen.getByRole("form", { name: "Where history goes" }));
  fireEvent.click(await form.findByLabelText("db-01"));
  fireEvent.click(form.getByLabelText("web-01"));
  fireEvent.click(form.getByLabelText("gone-01"));
  fireEvent.click(form.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Saved: placed on db-01; taken off web-01.")).toBeTruthy();
  const put = calls.find((c) => c.method === "PUT")!;
  expect([put.path, put.body]).toEqual(["/clients/acme/plan/items/bc-1/agents", { sensors: ["db-01"], accounts: { only: ["deploy"] } }]);
});

test("a cloud key's file is placed from its row, and a token that is no file offers nothing", async () => {
  const placed = vi.fn();
  const calls = stub((c) => (c.method === "POST" ? json(201, {}) : c.path === "/sensors?client=acme" ? json(200, AGENTS) : undefined));
  const token = { id: 7, label: "Export key", state: "active", file: "svc-export.json", placed: false } as unknown as Canary;
  const { rerender } = render(<PlaceToken slug="acme" token={token} onPlaced={placed} />);
  fireEvent.change(screen.getByLabelText("Goes on"), { target: { value: "groups" } });
  fireEvent.click(await screen.findByLabelText("databases"));
  fireEvent.change(screen.getByLabelText("Folder"), { target: { value: "shared" } });
  fireEvent.click(screen.getByRole("button", { name: "Place on agents" }));
  await vi.waitFor(() => expect(placed).toHaveBeenCalled());
  const post = calls.find((c) => c.method === "POST")!;
  expect([post.path, post.body]).toEqual(["/canaries/7/decoy-file", { groups: ["databases"], location: "shared" }]);
  rerender(<PlaceToken slug="acme" token={{ ...token, placed: true }} onPlaced={placed} />);
  expect(screen.getByText(/is in the decoy plan/)).toBeTruthy();
  rerender(<PlaceToken slug="acme" token={{ ...token, file: null }} onPlaced={placed} />);
  expect(screen.queryByRole("button")).toBeNull();
});

test("an agent's group is changed in place", async () => {
  const saved = vi.fn();
  const calls = stub((c) => (c.method === "PUT" ? json(200, {}) : undefined));
  render(<AgentGroup agent={AGENT as never} onSaved={saved} />);
  fireEvent.click(screen.getByRole("button", { name: "Change the group of web-01" }));
  const input = screen.getByLabelText("Group for web-01");
  fireEvent.change(input, { target: { value: "9 bad" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(calls).toHaveLength(0);
  fireEvent.change(input, { target: { value: "Databases" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await vi.waitFor(() => expect(saved).toHaveBeenCalled());
  expect([calls[0].path, calls[0].body]).toEqual(["/sensors/web-01/group", { group: "databases" }]);
});
