import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../../session";
import { json, noContent, stub } from "../../test/stub";
import { People } from "./People";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an admin deactivates and reactivates someone, after confirming; never their own account (API-661)", async () => {
  vi.stubGlobal("confirm", vi.fn(() => true));
  let active = true;
  const calls = stub((c) => {
    if (c.path === "/users/ana/deactivate") { active = false; return noContent(); }
    if (c.path === "/users/ana/activate") { active = true; return noContent(); }
    if (c.path === "/users") return json(200, [
      { username: "boss", org_role: "mssp_admin", clients: 0, factors: 1, passkeys: 0, last_login: "2026-12-20T10:00:00Z", active: true },
      { username: "ana", org_role: "mssp_analyst", clients: 0, factors: 1, passkeys: 0, last_login: null, active },
    ]);
    return undefined;
  });
  render(<SessionProvider><People /></SessionProvider>);
  fireEvent.click(await screen.findByRole("button", { name: "Deactivate ana" }));
  await screen.findByText("(deactivated)");
  expect(screen.queryByRole("button", { name: "Deactivate boss" })).toBeNull();
  fireEvent.click(await screen.findByRole("button", { name: "Activate ana" }));
  await waitFor(() => expect(screen.queryByText("(deactivated)")).toBeNull());
  expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["/users/ana/deactivate", "/users/ana/activate"]);
  expect(screen.getByRole("button", { name: "Reset ana's second factor" })).toBeTruthy();
});
