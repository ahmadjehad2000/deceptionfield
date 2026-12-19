import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { stub } from "../test/stub";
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
