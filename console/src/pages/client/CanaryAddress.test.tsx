import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { CanaryAddress } from "./CanaryAddress";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const PATH = "/clients/acme/canary-address";

test("an MSSP admin gives a client an address of its own, and a refusal is said", async () => {
  let address = "";
  const calls = stub((c) => {
    if (c.path !== PATH) return undefined;
    if (c.method === "PUT") {
      if (!c.body.address.startsWith("http")) return json(422, { detail: "Use an http:// or https:// address" });
      address = c.body.address;
    }
    return json(200, { address, used: address || "https://df.example.com", default: "https://df.example.com" });
  });
  render(<CanaryAddress slug="acme" canSet />);
  expect(await screen.findByText(/as every client's do/)).toBeTruthy();
  const box = screen.getByLabelText("An address of its own");
  fireEvent.change(box, { target: { value: "links.acme.internal" } });
  fireEvent.click(screen.getByRole("button", { name: "Save address" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Use an http://");
  fireEvent.change(box, { target: { value: " https://links.acme.internal " } });
  fireEvent.click(screen.getByRole("button", { name: "Save address" }));
  expect(await screen.findByText(/Saved/)).toBeTruthy();
  await waitFor(() => expect(screen.getByText("https://links.acme.internal")).toBeTruthy());
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body.address)).toEqual(["links.acme.internal", "https://links.acme.internal"]);
});

test("a client's admin reads the address and cannot change it", async () => {
  stub((c) => (c.path === PATH ? json(200, { address: "https://l.example.com", used: "https://l.example.com", default: null }) : undefined));
  render(<CanaryAddress slug="acme" canSet={false} />);
  expect(await screen.findByText("https://l.example.com")).toBeTruthy();
  expect(screen.queryByRole("textbox")).toBeNull();
});
