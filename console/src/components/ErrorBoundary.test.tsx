import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { stub } from "../test/stub";
import { ErrorBoundary } from "./ErrorBoundary";
import { Layout } from "./Layout";

function Broken(): never {
  throw new TypeError("value.join is not a function");
}
const ignore = (e: ErrorEvent) => e.preventDefault(); // React reports the caught error to the window as well.

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  window.addEventListener("error", ignore);
});
afterEach(() => {
  cleanup();
  window.removeEventListener("error", ignore);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test("a page that fails leaves the menu, says so, and another page opens (C9)", async () => {
  stub(() => undefined);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/broken"]}>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/broken" element={<Broken />} />
            <Route path="/incidents" element={<p>The incidents</p>} />
          </Route>
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  const heading = await screen.findByRole("heading", { name: "This page could not be shown" });
  expect(document.activeElement).toBe(heading);
  expect(screen.getByRole("link", { name: "Back to the start page" })).toBeTruthy();
  fireEvent.click(await screen.findByRole("link", { name: "Incidents" }));
  expect(await screen.findByText("The incidents")).toBeTruthy();
});

test("a page that works is left alone", () => {
  render(<MemoryRouter><ErrorBoundary><Link to="/x">In</Link></ErrorBoundary></MemoryRouter>);
  expect(screen.getByRole("link", { name: "In" })).toBeTruthy();
});
