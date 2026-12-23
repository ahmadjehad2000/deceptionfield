import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { PersonaSection } from "./Persona";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const reported = { os: "Debian GNU/Linux 12 (bookworm)", host: "FS07", linux_host: "web03", ssh: "OpenSSH_9.2p1 Debian-2+deb12u3",
  http: "nginx/1.22.1", mysql: "8.0.39", postgres: "15.8", redis: "7.0.15", kernel: "6.1.0-25-amd64", domain: "ACME" };

test("an admin sets the domain and draws new identities", async () => {
  let domain = "ACME";
  let set = false;
  const calls = stub((c) => {
    if (c.path !== "/clients/acme/persona") return undefined;
    if (c.method === "PUT" && typeof c.body.domain === "string") {
      domain = c.body.domain.toUpperCase();
      set = true;
    }
    return json(200, { domain, domain_set: set, sensors: [{ sensor: "ws-1", persona: reported }, { sensor: "ws-2", persona: null }] });
  });
  render(<PersonaSection slug="acme" canAct />);
  expect(await screen.findByText("Debian GNU/Linux 12 (bookworm)")).toBeTruthy();
  expect(screen.getByText("Not reported yet")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Windows domain"), { target: { value: "corp" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Use the client's name" })).toBeTruthy());
  fireEvent.click(screen.getByRole("button", { name: "Draw new identities" }));
  await waitFor(() => expect(calls.filter((c) => c.method === "PUT").length).toBe(2));
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ domain: "corp" }, { reroll: true }]);
});

test("a viewer reads the domain and gets no controls", async () => {
  stub((c) => (c.path === "/clients/acme/persona" ? json(200, { domain: "", domain_set: false, sensors: [] }) : undefined));
  render(<PersonaSection slug="acme" canAct={false} />);
  expect(await screen.findByText("Windows domain: chosen by each sensor.")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("a domain no real network has is said to give the decoys away", async () => {
  let generic = true;
  stub((c) => (c.path === "/clients/acme/persona" ? json(200, { domain: generic ? "DEFAULT" : "ACME", domain_set: false, domain_generic: generic, sensors: [] }) : undefined));
  render(<PersonaSection slug="acme" canAct />);
  expect(await screen.findByText(/say their domain is DEFAULT.*gives them away.*Type your own/)).toBeTruthy();
  cleanup();
  generic = false;
  render(<PersonaSection slug="acme" canAct />);
  await screen.findByLabelText("Windows domain");
  expect(screen.queryByText(/gives them away/)).toBeNull();
});
