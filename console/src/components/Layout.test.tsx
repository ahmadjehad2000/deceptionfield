import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { ADMIN, json, stub } from "../test/stub";
import { Layout } from "./Layout";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderLayout() {
  return render(
    <SessionProvider>
      <MemoryRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/" element={<p>page</p>} />
          </Route>
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

test("a signed-in user gets a Sign out form that posts to /logout/ with the CSRF token", async () => {
  document.cookie = "csrftoken=tok456";
  stub(() => undefined);
  renderLayout();
  const button = await screen.findByRole("button", { name: "Sign out" });
  const form = button.closest("form")!;
  expect(form.getAttribute("action")).toBe("/logout/");
  expect(form.method).toBe("post");
  expect((form.querySelector('input[name="csrfmiddlewaretoken"]') as HTMLInputElement).value).toBe("tok456");
});

test("an anonymous visitor has no Sign out", async () => {
  stub((c) => (c.path === "/me" ? new Response("{}", { status: 401 }) : undefined));
  renderLayout();
  await screen.findByText("page");
  expect(screen.queryByRole("button", { name: "Sign out" })).toBeNull();
});

test("an admin sees in the header that another one waits for them, and that it is answered (C6)", async () => {
  let waiting = 2;
  stub((c) => (c.path === "/approvals/waiting" ? json(200, { waiting }) : undefined), { ...ADMIN, approvals: 1 });
  renderLayout();
  const link = await screen.findByRole("link", { name: "1 request of another admin waits for your approval" });
  expect(link.getAttribute("href")).toBe("/settings?tab=approvals");
  window.dispatchEvent(new Event("df:approvals"));
  expect(await screen.findByRole("link", { name: "2 requests of another admin wait for your approval" })).toBeTruthy();
  waiting = 0;
  window.dispatchEvent(new Event("df:approvals"));
  await waitFor(() => expect(screen.queryByText(/to approve/)).toBeNull());
});

test("nobody is asked about approvals while no second admin is needed", async () => {
  const calls = stub(() => undefined, { ...ADMIN, approvals: null });
  renderLayout();
  await screen.findByRole("button", { name: "Sign out" });
  window.dispatchEvent(new Event("df:approvals"));
  expect(calls.some((c) => c.path.startsWith("/approvals"))).toBe(false);
});
