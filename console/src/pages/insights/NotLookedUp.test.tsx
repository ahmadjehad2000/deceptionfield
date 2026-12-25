import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { NotLookedUp } from "./NotLookedUp";

afterEach(cleanup);

test("each fault says what it is, and its error, to the provider's people", () => {
  const { rerender, container } = render(<NotLookedUp state="stopped" error="" staff what="the countries" />);
  expect(screen.getByText("The lookup of the countries has not run")).toBeTruthy();
  expect(screen.getByText(/enrich-worker, is not running/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "How to mend it" }).getAttribute("href")).toContain("#when-nothing-is-looked-up");
  rerender(<NotLookedUp state="no-data" error="no route to host" staff what="the countries" />);
  expect(screen.getByText("no route to host")).toBeTruthy();
  rerender(<NotLookedUp state="waiting" error="" staff what="the blocklists" />);
  expect(screen.getByText("Looking up the blocklists")).toBeTruthy();
  expect(screen.queryByRole("link")).toBeNull();
  rerender(<NotLookedUp state="ok" error="" staff what="the countries" />);
  expect(container.innerHTML).toBe("");
});

test("a client's own people read that the figure says nothing, and no detail of the host", () => {
  render(<NotLookedUp state="stopped" error="" staff={false} what="the countries" />);
  expect(screen.getByText(/Your provider can see why/)).toBeTruthy();
  expect(screen.queryByText(/enrich-worker/)).toBeNull();
});
