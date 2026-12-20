import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, noContent, stub } from "../../test/stub";
import { BreadcrumbsSection } from "./BreadcrumbsSection";

const CRUMB = { id: "bc-1a2b3c4d5e6f", title: "MySQL client options", surface: "endpoint", filename: "my.cnf", location: "documents", text: "password=@@BREADCRUMB_PASSWORD@@", audience: "restricted", breadcrumb: { kind: "mysql", protocol: "mysql", target: "10.20.0.5", port: 3306, user: "app_reporting" } };
const FILE = { id: "server-inventory", title: "Server inventory", surface: "endpoint", filename: "Server inventory.txt", location: "documents", text: "x", audience: "restricted" };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("lists the client's breadcrumbs, adds one with its decoy host and removes one", async () => {
  let items: object[] = [CRUMB, FILE];
  const calls = stub((c) => {
    if (c.method === "POST" && c.path === "/clients/acme/breadcrumbs") {
      items = [...items, { ...CRUMB, id: "bc-ffffffffffff", filename: "app.env", breadcrumb: { ...CRUMB.breadcrumb, kind: "redis", protocol: "redis", port: 6380, user: "" } }];
      return json(201, { item: items[items.length - 1], placed: ["ws-17", "ws-18"] });
    }
    if (c.method === "DELETE") return (items = items.filter((i) => (i as { id: string }).id !== "bc-1a2b3c4d5e6f")), noContent();
    if (c.path === "/clients/acme/plan") return json(200, { items, coverage: [] });
    return undefined;
  });
  render(<BreadcrumbsSection slug="acme" canAct />);
  const row = (await screen.findByText("my.cnf")).closest("tr")!;
  expect(within(row).getByText("10.20.0.5:3306")).toBeTruthy();
  expect(screen.queryByText("Server inventory.txt")).toBeNull();
  fireEvent.change(screen.getByLabelText("File"), { target: { value: "redis" } });
  fireEvent.change(screen.getByLabelText("Redis decoy host"), { target: { value: "10.20.0.6" } });
  fireEvent.change(screen.getByLabelText("Port"), { target: { value: "6380" } });
  fireEvent.click(screen.getByRole("button", { name: "Add breadcrumb" }));
  expect((await screen.findByRole("status")).textContent).toBe("Placed on 2 agents. The rest get it with the plan.");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ kind: "redis", target: "10.20.0.6", port: 6380 });
  await screen.findByText("app.env");
  fireEvent.click(screen.getByRole("button", { name: "Remove breadcrumb my.cnf" }));
  await waitFor(() => expect(screen.queryByText("my.cnf")).toBeNull());
});

test("a viewer sees the breadcrumbs without the form", async () => {
  stub((c) => (c.path === "/clients/acme/plan" ? json(200, { items: [CRUMB], coverage: [] }) : undefined));
  render(<BreadcrumbsSection slug="acme" canAct={false} />);
  await screen.findByText("my.cnf");
  expect(screen.queryByRole("form", { name: "Add a breadcrumb" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Remove/ })).toBeNull();
});
