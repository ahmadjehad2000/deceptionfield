import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { Reachability } from "./Reachability";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const DONE = {
  id: 3, actor: "boss", requested: "2030-01-01T00:00:00Z", completed: "2030-01-01T00:00:05Z", ok: false, target: "https://df.example.com",
  checks: [
    { id: "dns", label: "Name resolves", state: "ok", detail: "df.example.com resolves to 203.0.113.5.", fix: "" },
    { id: "fetch", label: "Token path answers", state: "fail", detail: "Nothing answered at df.example.com.", fix: "Open port 443 to this host." },
  ],
};

test("shows the entry point, runs the self-test and lists what to fix", async () => {
  let latest: unknown = null;
  const calls = stub((c) => {
    if (c.path === "/settings/reachability") return json(200, { entry: { mode: "caddy", host: "df.example.com" }, public_url: "https://df.example.com", dns_zone: null, latest });
    if (c.path === "/settings/reachability/test") {
      latest = DONE;
      return json(202, { id: 3 });
    }
  });
  render(<Reachability />);
  expect(await screen.findByText(/Caddy on ports 80 and 443/)).toBeTruthy();
  expect(screen.getByText("Off (no canary DNS zone)")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Run the self-test" }));
  await screen.findByText(/Not reachable yet/);
  expect(screen.getByText("Open port 443 to this host.")).toBeTruthy();
  expect(screen.queryByText("df.example.com resolves to 203.0.113.5.", { exact: false })).toBeTruthy();
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(1));
});

test("a waiting self-test disables the button", async () => {
  stub((c) => (c.path === "/settings/reachability" ? json(200, { entry: { mode: "none", host: "" }, public_url: null, dns_zone: null, latest: { ...DONE, completed: null, ok: null, checks: [] } }) : undefined));
  render(<Reachability />);
  expect(((await screen.findByRole("button", { name: "Running the self-test…" })) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByText(/Nothing yet: set the public address/)).toBeTruthy();
});
