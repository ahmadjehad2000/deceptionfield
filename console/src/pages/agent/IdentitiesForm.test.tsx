import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import type { Identities } from "../../api/types";
import { json, stub } from "../../test/stub";
import { IdentitiesForm } from "./IdentitiesForm";

const NOW: Identities = {
  supported: true, per_address: false, listeners: ["smb", "db"],
  identities: [{ id: "files", addresses: ["10.0.0.5"], windows_name: "FILES01" }],
  reported: [{ id: "files", address: "", os: "Debian GNU/Linux 12", domain: "ACME", host: "FILES01", linux_host: "files-01" }],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("shows who each server says it is, and saves a new one with only what was filled in", async () => {
  const saved = vi.fn();
  const calls = stub((c) => (c.method === "PUT" ? json(200, NOW) : undefined));
  render(<IdentitiesForm sensor="web-01" value={NOW} canAct onSaved={saved} />);
  expect(screen.getByText("ACME\\FILES01")).toBeTruthy();
  fireEvent.click(screen.getByLabelText("Every address is a server of its own"));
  fireEvent.click(screen.getByRole("button", { name: "Add a server" }));
  const added = within(screen.getByRole("group", { name: "New server" }));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect(calls).toHaveLength(0); // No label, and nothing it is for.
  fireEvent.change(added.getByLabelText("Label"), { target: { value: "database" } });
  const named = within(screen.getByRole("group", { name: "database" }));
  fireEvent.click(named.getByLabelText("db"));
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect([calls[0].path, calls[0].body]).toEqual(["/sensors/web-01/identities", { per_address: true, identities: [
    { id: "files", addresses: ["10.0.0.5"], windows_name: "FILES01" }, { id: "database", listeners: ["db"] }] }]);
});

test("a server's system is chosen, on an agent that takes it", async () => {
  const saved = vi.fn();
  const calls = stub((c) => (c.method === "PUT" ? json(200, NOW) : undefined));
  render(<IdentitiesForm sensor="web-01" value={{ ...NOW, systems: true, listeners_max: 128 }} canAct onSaved={saved} />);
  expect(screen.getByText(/It has 2 of at most 128 decoys/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("System"), { target: { value: "windows-2022" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(saved).toHaveBeenCalled());
  expect((calls[0].body as { identities: unknown[] }).identities).toEqual([{ id: "files", addresses: ["10.0.0.5"], windows_name: "FILES01", os: "windows-2022" }]);
  cleanup();
  render(<IdentitiesForm sensor="web-01" value={NOW} canAct onSaved={() => {}} />);
  expect(screen.queryByLabelText("System")).toBeNull();
});

test("the server's reason is shown when it refuses", async () => {
  stub((c) => (c.method === "PUT" ? json(422, { detail: "two identities claim the same address and listener" }) : undefined));
  render(<IdentitiesForm sensor="web-01" value={NOW} canAct onSaved={() => {}} />);
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toBe("two identities claim the same address and listener");
});

test("a viewer sees who they are and no form; an older agent is named as one", () => {
  render(<IdentitiesForm sensor="web-01" value={{ ...NOW, supported: false }} canAct={false} onSaved={() => {}} />);
  expect(screen.getByText("files-01")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.getByText(/older than 0\.2\.4/)).toBeTruthy();
});
