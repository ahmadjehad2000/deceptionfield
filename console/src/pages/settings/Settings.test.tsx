import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { RequireSession } from "../../components/RequireSession";
import { Settings } from "./Settings";

const LOADED = {
  tabs: [{ id: "organization", label: "Organization" }, { id: "fetch", label: "Payload fetching" }, { id: "ai", label: "AI" }],
  keys: [
    { key: "public_url", label: "Public address", kind: "url", help: "", choices: [], low: null, high: null, value: null, source: "default", editable: true, restart: "", tab: "organization" },
    { key: "hosts", label: "Allowed host names", kind: "list", help: "", choices: [], low: null, high: null, value: ["df.example"], source: "host", editable: false, restart: "", tab: "organization" },
    { key: "fetch.urlhaus_key", label: "URLhaus API key", kind: "secret", help: "", choices: [], low: null, high: null, value: { set: true }, source: "console", editable: true, restart: "", tab: "fetch" },
  ],
  sections: [
    { name: "ai", label: "AI providers", tab: "ai", source: "default", editable: true, named: true, value: {},
      form: { shape: "typed", types: { ollama: [{ name: "url", kind: "text", required: true, default: null, choices: [] }, { name: "model", kind: "text", required: true, default: null, choices: [] }, { name: "key_file", kind: "secret", required: false, default: null, choices: [] }] }, extra: [] } },
  ],
};

function show(path: string) {
  const calls = stub((c) => (c.path === "/settings" ? json(200, LOADED) : c.path.startsWith("/settings/") ? json(200, {}) : undefined));
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}><Routes><Route element={<RequireSession />}><Route path="/settings" element={<Settings />} /></Route></Routes></MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("a pinned key is locked and an editable one saves", async () => {
  const calls = show("/settings");
  const hosts = await screen.findByLabelText("Allowed host names");
  expect((hosts as HTMLInputElement).disabled).toBe(true);
  expect(screen.getByText("Set in manager.toml")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Public address"), { target: { value: "https://df.example" } });
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[0]);
  await screen.findByRole("status");
  expect(calls.find((c) => c.method === "PUT")).toMatchObject({ path: "/settings/keys/public_url", body: { value: "https://df.example" } });
});

test("a secret is never shown, only replaced", async () => {
  show("/settings?tab=fetch");
  const key = (await screen.findByLabelText("URLhaus API key")) as HTMLInputElement;
  expect(key.value).toBe("");
  expect(key.placeholder).toBe("Stored; type to replace");
});

test("a provider is added from its type's fields, with its key as a secret", async () => {
  const calls = show("/settings?tab=ai");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "local" } });
  fireEvent.click(screen.getByRole("button", { name: "Add" }));
  fireEvent.change(screen.getByLabelText("Url"), { target: { value: "http://10.0.0.5:11434" } });
  fireEvent.change(screen.getByLabelText("Model"), { target: { value: "llama3" } });
  fireEvent.change(screen.getByLabelText("Key (optional)"), { target: { value: "k" } });
  fireEvent.click(screen.getByRole("button", { name: "Save ai providers" }));
  await screen.findByText("Saved");
  expect(calls.find((c) => c.path === "/settings/sections/ai")?.body).toEqual({
    value: { local: { type: "ollama", url: "http://10.0.0.5:11434", model: "llama3", key_file: { secret: "k" } } },
  });
});
