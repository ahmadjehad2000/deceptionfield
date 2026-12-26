import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { type } from "../../test/type";
import { RequireSession } from "../../components/RequireSession";
import { Settings } from "./Settings";

const LOADED = {
  tabs: [{ id: "organization", label: "Organization" }, { id: "fetch", label: "Payload fetching" }, { id: "ai", label: "AI" }],
  keys: [
    { key: "public_url", label: "Public address", kind: "url", help: "", choices: [], low: null, high: null, value: null, source: "default", editable: true, restart: "", tab: "organization" },
    { key: "hosts", label: "Allowed host names", kind: "list", help: "", choices: [], low: null, high: null, value: ["df.example"], source: "host", editable: false, restart: "", tab: "organization" },
    { key: "research.retention_days", label: "Research retention", kind: "int", help: "", choices: [], low: 1, high: 3650, value: 30, source: "default", editable: true, restart: "", tab: "organization" },
    { key: "secure_cookies", label: "Secure cookies", kind: "bool", help: "", choices: [], low: null, high: null, value: true, source: "host", editable: false, restart: "", tab: "fetch", shadowed: { value: false } },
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

test("an out-of-range number is refused inline, and nothing is sent (UI-139)", async () => {
  const calls = show("/settings");
  fireEvent.change(await screen.findByLabelText("Research retention"), { target: { value: "0" } });
  fireEvent.click(screen.getAllByRole("button", { name: "Save" })[1]);
  expect((await screen.findByRole("alert")).textContent).toBe("Use a whole number from 1 to 3650.");
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("a pinned key says which value of the console's it hides, and drops it (OPS-140)", async () => {
  const calls = show("/settings?tab=fetch");
  const note = await screen.findByText(/A value set here earlier \(off\) applies again/);
  fireEvent.click(within(note).getByRole("button", { name: "Drop it" }));
  await screen.findByRole("status");
  expect(calls.find((c) => c.method === "DELETE")).toMatchObject({ path: "/settings/keys/secure_cookies" });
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
  fireEvent.change(screen.getByLabelText("URL"), { target: { value: "http://10.0.0.5:11434" } });
  fireEvent.change(screen.getByLabelText("Model"), { target: { value: "llama3" } });
  fireEvent.change(screen.getByLabelText("Key (optional)"), { target: { value: "k" } });
  fireEvent.click(screen.getByRole("button", { name: "Save AI providers" }));
  await screen.findByText("Saved");
  expect(calls.find((c) => c.path === "/settings/sections/ai")?.body).toEqual({
    value: { local: { type: "ollama", url: "http://10.0.0.5:11434", model: "llama3", key_file: { secret: "k" } } },
  });
});

const NO = { required: false, default: null, choices: [] };
const FORMS = {
  tabs: [{ id: "organization", label: "Organization" }, { id: "signin", label: "Sign-in" }, { id: "destinations", label: "Destinations" }, { id: "cloud", label: "Cloud connectors" }, { id: "ai", label: "AI" }],
  keys: [
    { key: "feeds.never", label: "Never list these addresses", kind: "list", help: "", choices: [], low: null, high: null, value: [], source: "default", editable: true, restart: "", tab: "organization" },
    { key: "replies.mode", label: "Decoys answer with a self-hosted model", kind: "choice", help: "", choices: ["auto", "off"], low: null, high: null, value: "auto", source: "default", editable: true, restart: "", tab: "ai" },
    { key: "ai.key", label: "Some key", kind: "secret", help: "", choices: [], low: null, high: null, value: { set: true }, source: "console", editable: true, restart: "", tab: "ai" },
  ],
  sections: [
    { name: "peer_lists", label: "Known peers per site", tab: "organization", source: "default", editable: true, named: true, value: { north: [] as string[] | string }, form: { shape: "addresses" } },
    { name: "organization", label: "Single sign-on (OIDC)", tab: "signin", source: "default", editable: true, named: false, value: {},
      form: { shape: "single", fields: [{ name: "issuer", kind: "text", ...NO, required: true }, { name: "subjects", kind: "map", ...NO }] } },
    { name: "destination_profiles", label: "Destination profiles", tab: "destinations", source: "console", editable: true, named: true, value: { siem: { type: "elastic" } },
      form: { shape: "typed", types: { elastic: [{ name: "ca_file", kind: "certificate", ...NO }] }, extra: [{ name: "clients", kind: "list", ...NO }] } },
    { name: "cloud", label: "Cloud connectors", tab: "cloud", source: "console", editable: true, named: true, value: { prod: { type: "aws", regions: ["eu-west-1"] } },
      form: { shape: "typed", types: { aws: [{ name: "regions", kind: "list", ...NO }] }, extra: [] } },
    { name: "ai", label: "AI providers", tab: "ai", source: "default", editable: true, named: true, value: {},
      form: { shape: "typed", types: { ollama: [{ name: "url", kind: "text", ...NO }, { name: "key_file", kind: "secret", ...NO }] }, extra: [] } },
  ],
};

function open(path: string, loaded: unknown = FORMS, put?: (path: string) => Response | undefined) {
  // Every answer is a new object, as over the network.
  const calls = stub((c) => (c.path === "/settings" ? json(200, loaded) : c.path.startsWith("/settings/") ? (put?.(c.path) ?? json(200, {})) : undefined));
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}><Routes><Route element={<RequireSession />}><Route path="/settings" element={<Settings />} /></Route></Routes></MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}
const sent = (calls: ReturnType<typeof stub>, path: string) => calls.find((c) => c.method === "PUT" && c.path === path)?.body;

test("a list, addresses and a map are read when they are saved, not at every key (C1)", async () => {
  const calls = open("/settings");
  type(await screen.findByLabelText("Never list these addresses"), "10.0.0.0/8, 192.0.2.1");
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText("Saved");
  expect(sent(calls, "/settings/keys/feeds.never")).toEqual({ value: ["10.0.0.0/8", "192.0.2.1"] });

  type(screen.getByLabelText("Addresses, one per line"), "10.0.0.1\n10.0.0.2");
  fireEvent.click(screen.getByRole("button", { name: "Save known peers per site" }));
  await screen.findAllByText("Saved");
  expect(sent(calls, "/settings/sections/peer_lists")).toEqual({ value: { north: ["10.0.0.1", "10.0.0.2"] } });

  fireEvent.click(screen.getByRole("tab", { name: "Cloud connectors" }));
  const regions = await screen.findByLabelText("Regions (optional)");
  type(regions, ", us-east-1");
  expect((regions as HTMLInputElement).value).toBe("eu-west-1, us-east-1");
  fireEvent.click(screen.getByRole("button", { name: "Save cloud connectors" }));
  await screen.findByText("Saved");
  expect(sent(calls, "/settings/sections/cloud")).toEqual({ value: { prod: { type: "aws", regions: ["eu-west-1", "us-east-1"] } } });
});

test("single sign-on subjects can be typed, with an equals sign in them (C1)", async () => {
  const calls = open("/settings?tab=signin");
  const subjects = await screen.findByLabelText("Subjects (optional)");
  type(subjects, "auth0|7f = ana\nQWxpY2U== = alice\nQm9i==bob");
  fireEvent.click(screen.getByRole("button", { name: "Save single sign-on (OIDC)" }));
  await screen.findByText("Saved");
  expect(sent(calls, "/settings/sections/organization")).toEqual({ value: { subjects: { "auth0|7f": "ana", "QWxpY2U==": "alice", "Qm9i=": "bob" } } });
});

test("a map line that says nothing is named instead of dropped, and nothing is sent (C1)", async () => {
  const calls = open("/settings?tab=signin");
  type(await screen.findByLabelText("Subjects (optional)"), "abc = ana\nbob");
  fireEvent.click(screen.getByRole("button", { name: "Save single sign-on (OIDC)" }));
  await screen.findByText('Subjects: "bob" is not "key = value". Write one per line.');
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("a certificate has a field of several lines that keeps its line breaks (C1)", async () => {
  const calls = open("/settings?tab=destinations");
  const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
  const field = await screen.findByLabelText("CA certificate (optional)");
  expect(field.tagName).toBe("TEXTAREA");
  type(field, pem);
  type(screen.getByLabelText("Clients (optional)"), "acme, beta");
  fireEvent.click(screen.getByRole("button", { name: "Save destination profiles" }));
  await screen.findByText("Saved");
  expect(sent(calls, "/settings/sections/destination_profiles")).toEqual({ value: { siem: { type: "elastic", ca_file: { secret: pem }, clients: ["acme", "beta"] } } });
});

test("saving one setting keeps what is typed in another (C8)", async () => {
  open("/settings?tab=ai");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "local" } });
  fireEvent.click(screen.getByRole("button", { name: "Add" }));
  type(screen.getByLabelText("URL (optional)"), "http://10.0.0.5");
  type(screen.getByLabelText("Key (optional)"), "s3cret");
  fireEvent.change(screen.getByLabelText("Decoys answer with a self-hosted model"), { target: { value: "off" } });
  await screen.findByText("Saved");
  await new Promise((r) => setTimeout(r, 20)); // The reload's answer has been drawn.
  expect((screen.getByLabelText("URL (optional)") as HTMLInputElement).value).toBe("http://10.0.0.5");
  expect((screen.getByLabelText("Key (optional)") as HTMLInputElement).value).toBe("s3cret");
});

test("a secret that was saved leaves its field (C8)", async () => {
  open("/settings?tab=ai");
  const key = (await screen.findByLabelText("Some key")) as HTMLInputElement;
  type(key, "s3cret");
  fireEvent.click(within(key.closest("form")!).getByRole("button", { name: "Save" }));
  await screen.findByText("Saved");
  await waitFor(() => expect(key.value).toBe(""));
});

test("a secret typed and taken back leaves the stored one (C1)", async () => {
  const ai = FORMS.sections[4];
  const calls = open("/settings?tab=ai", { ...FORMS, sections: [{ ...ai, source: "console", value: { local: { type: "ollama", key_file: "db:ai.local.key_file.1" } } }] });
  const key = (await screen.findByLabelText("Key (optional)")) as HTMLInputElement;
  type(key, "x");
  fireEvent.change(key, { target: { value: "" } });
  expect(key.placeholder).toBe("Stored; type to replace");
  fireEvent.click(screen.getByRole("button", { name: "Save AI providers" }));
  await screen.findByText("Saved");
  expect(sent(calls, "/settings/sections/ai")).toEqual({ value: { local: { type: "ollama", key_file: "db:ai.local.key_file.1" } } });
});

test("known peers from a file on the host are shown by its name (C9)", async () => {
  const peers = FORMS.sections[0];
  open("/settings", { ...FORMS, sections: [{ ...peers, source: "host", editable: false, value: { north: "peers/north.txt", south: ["10.0.0.1"] } }] });
  expect(await screen.findByText("peers/north.txt")).toBeTruthy();
  expect((screen.getByLabelText("Addresses, one per line") as HTMLTextAreaElement).value).toBe("10.0.0.1");
});

test("a section the host's file took over names what it hides (C4)", async () => {
  const cloud = FORMS.sections[3];
  open("/settings?tab=cloud", { ...FORMS, sections: [{ ...cloud, source: "host", editable: false, hidden: ["acme-aws", "beta-entra"] }] });
  expect((await screen.findByText(/Saved here, but not in use/)).textContent).toBe("Saved here, but not in use: acme-aws, beta-entra.");
});
