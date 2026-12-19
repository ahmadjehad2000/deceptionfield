import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../test/stub";
import { Routing } from "./Routing";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const answer = (c: { path: string; method: string; body: any }) =>
  c.path !== "/clients/acme/routing" ? undefined : c.method === "PUT" ? json(200, { modes: c.body.modes }) : json(200, { modes: { slack: "off" } });

test("anyone but an MSSP admin reads the modes and cannot change them", async () => {
  const calls = stub(answer);
  render(<Routing slug="acme" canEdit={false} />);
  const table = await screen.findByRole("table", { name: "Routing" });
  expect(table.textContent).toContain("SlackOff");
  expect(table.textContent).toContain("EmailOrganization and client destinations"); // a type left out inherits
  expect(screen.queryByRole("combobox")).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
  expect(calls.every((c) => c.method === "GET")).toBe(true);
});

test("an MSSP admin saves a mode for every notice type", async () => {
  const calls = stub(answer);
  render(<Routing slug="acme" canEdit />);
  const email = (await screen.findByLabelText("Routing for Email")) as HTMLSelectElement;
  expect((screen.getByLabelText("Routing for Slack") as HTMLSelectElement).value).toBe("off");
  fireEvent.change(email, { target: { value: "override" } });
  fireEvent.click(screen.getByRole("button", { name: "Save routing" }));
  await screen.findByText("Routing saved.");
  const put = calls.find((c) => c.method === "PUT")!;
  expect(put.body.modes).toMatchObject({ email: "override", slack: "off", halopsa: "inherit" });
  expect(Object.keys(put.body.modes)).toHaveLength(11);
  await waitFor(() => expect((screen.getByRole("button", { name: "Save routing" }) as HTMLButtonElement).disabled).toBe(true));
});
