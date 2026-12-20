import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { Checklist } from "./Checklist";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const ITEMS = [
  { id: "plan", label: "Choose the decoy plan", done: true, link: "/clients/acme/onboard?step=plan" },
  { id: "token", label: "Plant a canary token", done: false, link: "/clients/acme#canary-tokens" },
  { id: "reachability", label: "Check that tokens are reachable from the internet", done: false, link: "/settings?tab=reachability" },
];

test("lists what is left, each linked to the page that finishes it", async () => {
  stub((c) => (c.path === "/clients/acme/checklist" ? json(200, { items: ITEMS, done: false }) : undefined));
  render(<MemoryRouter><Checklist slug="acme" canAct /></MemoryRouter>);
  expect(await screen.findByText("2 of 3 left.", { exact: false })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Plant a canary token" }).getAttribute("href")).toBe("/clients/acme#canary-tokens");
  expect(screen.queryByRole("link", { name: "Choose the decoy plan" })).toBeNull(); // Done: no link.
});

test("hidden when everything is done, and never asked for by someone who cannot act", async () => {
  const calls = stub((c) => (c.path === "/clients/acme/checklist" ? json(200, { items: ITEMS.map((i) => ({ ...i, done: true })), done: true }) : undefined));
  const { container, unmount } = render(<MemoryRouter><Checklist slug="acme" canAct /></MemoryRouter>);
  await new Promise((r) => setTimeout(r, 20));
  expect(container.textContent).toBe("");
  unmount();
  render(<MemoryRouter><Checklist slug="acme" canAct={false} /></MemoryRouter>);
  expect(calls.filter((c) => c.path.endsWith("/checklist"))).toHaveLength(1);
});
