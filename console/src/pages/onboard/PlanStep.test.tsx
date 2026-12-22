import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Plan, PlanItem } from "../../api/types";
import { json, stub } from "../../test/stub";
import { PlanStep } from "./PlanStep";

const net = (id: string, audience: PlanItem["audience"]): PlanItem => ({ id, surface: "network", title: `T ${id}`, text: "x", audience, path: `/${id}` });
const ITEMS: PlanItem[] = [net("a", "restricted"), net("b", "public"), net("c", "restricted"), { id: "file-1", surface: "endpoint", title: "F", text: "x", audience: "public", filename: "f.txt", location: "documents" }];
const PLAN: Plan = { items: ITEMS, coverage: [], saved: false };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("Recommend order puts the items in the API's order with each reason, and a template answer never mentions AI", async () => {
  const calls = stub((c) => {
    if (c.path === "/clients/acme/plan/recommend" && c.method === "POST")
      return json(200, { source: "template", items: [{ id: "c", reason: "Finance shares draw attackers first." }, { id: "file-1", reason: "Covers endpoints." }, { id: "a", reason: "A second share." }] });
    if (c.path === "/clients/acme/plan" && c.method === "PUT") return json(200, { ...PLAN, items: c.body.items, saved: true });
  });
  const saved = vi.fn();
  const { container } = render(<PlanStep slug="acme" plan={PLAN} template={ITEMS} onSaved={saved} onBack={() => {}} />);
  fireEvent.click(screen.getByRole("button", { name: "Recommend order" }));
  expect(await screen.findByText("Recommended 1 of 3: Finance shares draw attackers first.")).toBeTruthy();
  // Within the restricted group, c now comes before a.
  expect([...container.querySelectorAll("summary code")].map((l) => l.textContent)).toEqual(["/c", "/a", "/b", "f.txt"]);
  expect(container.textContent).not.toMatch(/\bAI\b/);
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  await waitFor(() => expect(saved).toHaveBeenCalled());
  // The saved plan carries the order; b, which the answer did not name, keeps its place after the rest.
  expect(calls.find((c) => c.method === "PUT")!.body.items.map((i: PlanItem) => i.id)).toEqual(["c", "file-1", "a", "b"]);
});
