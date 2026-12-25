import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { AnyBait } from "./AnyBait";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const PATH = "/clients/edge/any-bait";

test("an MSSP admin turns it on and reads how many passwords it knows", async () => {
  let on = false;
  const calls = stub((c) => {
    if (c.path !== PATH) return undefined;
    if (c.method === "PUT") on = c.body.on;
    return json(200, { on, passwords: on ? 1500 : null, limit: 5000, complete: true });
  });
  render(<AnyBait slug="edge" canSet />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "Recognise passwords planted at any client" }));
  expect(await screen.findByText(/1,?500 planted passwords are known/)).toBeTruthy();
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ on: true }]);
});

test("a limit that is reached is said, and an analyst has no switch", async () => {
  stub((c) => (c.path === PATH ? json(200, { on: true, passwords: 15000, limit: 5000, complete: false }) : undefined));
  render(<AnyBait slug="edge" canSet={false} />);
  expect(await screen.findByText(/compared with the first 5,000 only/)).toBeTruthy();
  expect(screen.queryByRole("checkbox")).toBeNull();
});

test("a client's own people see nothing of it", async () => {
  const calls = stub((c) => (c.path === PATH ? json(403, { detail: "Not allowed" }) : undefined));
  const { container } = render(<AnyBait slug="edge" canSet={false} />);
  await waitFor(() => expect(calls).toHaveLength(1));
  expect(container.innerHTML).toBe("");
});
