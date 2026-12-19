import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { ADMIN, json, stub } from "../test/stub";
import { SetupGate } from "./SetupGate";

const VIEWER = { username: "v", org_role: null, clients: { acme: "client_viewer" }, sites: {} };
const unfinished = (c: { path: string }) => (c.path === "/setup" ? json(200, { complete: false, admin_created: true }) : undefined);

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderGate() {
  return render(
    <SessionProvider>
      <MemoryRouter>
        <Routes>
          <Route element={<SetupGate />}>
            <Route path="/" element={<p>dashboard</p>} />
          </Route>
          <Route path="/setup" element={<p>wizard</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

test("a signed-in non-admin is told an administrator must finish setup, with no Retry", async () => {
  stub(unfinished, VIEWER, null);
  renderGate();
  expect((await screen.findByRole("alert")).textContent).toBe("An administrator must finish setting up deceptionfield.");
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  expect(screen.queryByText("wizard")).toBeNull();
});

test("an administrator goes to the wizard", async () => {
  stub(unfinished, ADMIN);
  renderGate();
  await screen.findByText("wizard");
});

test("complete setup opens the console", async () => {
  stub((c) => (c.path === "/setup" ? json(200, { complete: true, admin_created: true }) : undefined), VIEWER, null);
  renderGate();
  await screen.findByText("dashboard");
});
