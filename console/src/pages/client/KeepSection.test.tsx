import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Site } from "../../api/types";
import { json, stub } from "../../test/stub";
import { KeepSection } from "./KeepSection";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const site = (more: Partial<Site>): Site => ({ name: "acme-hq", client: "acme", retained: 1200, quota: 250000, keep_days: null, percent: 0, state: "ok", forgotten: 0, ...more });

test("a full site says so, and an admin gives it a number of days or takes it away", async () => {
  const saved = vi.fn();
  const calls = stub((c) => (c.method === "PUT" ? json(200, site({})) : undefined));
  render(<KeepSection slug="acme" canSet onSaved={saved} sites={[site({ state: "full", percent: 100, forgotten: 5400 }), site({ name: "acme-lab", keep_days: 14 })]} />);
  expect(screen.getByText("Full")).toBeTruthy();
  expect(screen.getByText(/forgot 5,400 in 7 days/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  const [first, second] = screen.getAllByRole("spinbutton");
  fireEvent.change(first, { target: { value: "30" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
  fireEvent.change(second, { target: { value: "" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(saved).toHaveBeenCalledTimes(2));
  expect(calls.map((c) => [c.path, c.body])).toEqual([["/clients/acme/sites/acme-hq/keep", { keep_days: 30 }], ["/clients/acme/sites/acme-lab/keep", { keep_days: null }]]);
});

test("the server's reason is shown, and others only read", async () => {
  stub((c) => (c.method === "PUT" ? json(400, { detail: "Keep hits for 1 to 3650 days" }) : undefined));
  render(<KeepSection slug="acme" canSet onSaved={() => {}} sites={[site({})]} />);
  fireEvent.change(screen.getByRole("spinbutton"), { target: { value: "9" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("1 to 3650");
  cleanup();
  render(<KeepSection slug="acme" canSet={false} onSaved={() => {}} sites={[site({})]} />);
  expect(screen.getByText("Until it is full")).toBeTruthy();
  expect(screen.queryByRole("spinbutton")).toBeNull();
});
