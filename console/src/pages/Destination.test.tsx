import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { Delivery } from "../api/types";
import { SessionProvider } from "../session";
import { json, stub } from "../test/stub";
import { Destination } from "./Destination";

const row = (id: number, state: Delivery["state"]): Delivery => ({ id, kind: "notice", incident: 12, event: "opened", state, attempts: 1, reason: state === "rejected" ? "HTTP 400" : "", due: "2030-01-01T00:00:00Z", replays: 0 });

function renderPage() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/destinations/7"]}>
        <Routes>
          <Route path="/destinations/:id" element={<Destination />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("Replay is offered only on rejected deliveries, and a replayed one is queued", async () => {
  const calls = stub((c) => {
    if (c.path === "/destinations/7/deliveries") return json(200, { items: [row(1, "acknowledged"), row(2, "rejected"), row(3, "delayed"), row(4, "queued")], next_cursor: null });
    if (c.path === "/deliveries/2/replay" && c.method === "POST") return json(200, {});
    return undefined;
  });
  renderPage();
  await screen.findByRole("table", { name: "Deliveries" });
  const buttons = await screen.findAllByRole("button", { name: /^Replay/ }); // after /me says who is asking
  expect(buttons.map((b) => b.getAttribute("aria-label"))).toEqual(["Replay delivery 2"]);

  fireEvent.click(buttons[0]);
  await waitFor(() => expect(screen.queryByRole("button", { name: /^Replay/ })).toBeNull());
  expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["/deliveries/2/replay"]);
  const cells = within(screen.getAllByRole("row")[2]).getAllByRole("cell").map((c) => c.textContent);
  expect(cells[3]).toBe("Queued");
  expect(cells[7]).toBe("1");
});

test("Load more asks for next_cursor within the chosen state and appends", async () => {
  const calls = stub((c) => {
    if (!c.path.startsWith("/destinations/7/deliveries")) return undefined;
    if (!c.path.includes("state=rejected")) return json(200, { items: [row(9, "acknowledged")], next_cursor: null });
    return c.path.includes("cursor=c2") ? json(200, { items: [row(4, "rejected")], next_cursor: null }) : json(200, { items: [row(5, "rejected")], next_cursor: "c2" });
  });
  renderPage();
  await screen.findByRole("table", { name: "Deliveries" });
  fireEvent.change(screen.getByLabelText("State"), { target: { value: "rejected" } });
  const more = await screen.findByRole("button", { name: "Load more" });
  fireEvent.click(more);
  await waitFor(() => expect(screen.getAllByRole("row")).toHaveLength(3));
  expect(calls.some((c) => c.path === "/destinations/7/deliveries?state=rejected&cursor=c2")).toBe(true);
  expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
});
