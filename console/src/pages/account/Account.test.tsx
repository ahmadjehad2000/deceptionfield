import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { RequireSession } from "../../components/RequireSession";
import { SessionProvider } from "../../session";
import { ADMIN, json, noContent, ORG, stub, type Handler } from "../../test/stub";
import { showTimesAs } from "../../time";
import { Account } from "./Account";
import { deviceName } from "./Devices";

const PREFS = { timezone: "", clock: "auto", times: "relative", start: "clients", hide_update: "" };
const BOSS = { ...ADMIN, sites: { hq: "admin" }, version: "0.2.4", update: null, preferences: PREFS };
const VIEWER = { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: {}, portal: true, version: null, update: null, preferences: PREFS };

function show(tab: string, handler: Handler = () => undefined, me: object = BOSS) {
  const calls = stub(handler, me);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[`/account${tab && `?tab=${tab}`}`]}><Routes><Route element={<RequireSession />}><Route path="/account" element={<Account />} /></Route></Routes></MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}
const tabs = () => within(screen.getByRole("navigation", { name: "Your settings" })).getAllByRole("link").map((a) => a.textContent);

afterEach(() => {
  cleanup();
  showTimesAs();
  vi.unstubAllGlobals();
});

test("an administrator has branding among their settings, a portal user neither that nor a start page", async () => {
  show("");
  await screen.findByRole("heading", { name: "Your settings" });
  expect(tabs()).toEqual(["Preferences", "Security", "API tokens", "Devices", "Branding"]);
  expect(screen.getByLabelText("Open after signing in")).toBeTruthy();
  cleanup();
  show("branding", undefined, VIEWER); // Typed in, it leads to the first tab.
  await screen.findByRole("heading", { name: "Dates and times" });
  expect(tabs()).toEqual(["Preferences", "Security", "API tokens", "Devices"]);
  expect(screen.queryByLabelText("Open after signing in")).toBeNull();
});

test("Operations is a start page only for someone with a site", async () => {
  show("", undefined, { ...BOSS, sites: {} });
  const options = within(await screen.findByLabelText("Open after signing in")).getAllByRole("option").map((o) => o.textContent);
  expect(options).toEqual(["Clients", "Incidents", "Sources"]);
});

test("only what was changed is saved, and it shows at once", async () => {
  const calls = show("", (c) => (c.method === "PATCH" && c.path === "/me/preferences" ? json(200, { ...PREFS, ...c.body }) : undefined));
  const save = (await screen.findByRole("button", { name: "Save" })) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  fireEvent.change(screen.getByLabelText("Time zone"), { target: { value: "Asia/Amman" } });
  fireEvent.change(screen.getByLabelText("Clock"), { target: { value: "24" } });
  fireEvent.click(save);
  await screen.findByText("Saved.");
  expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ timezone: "Asia/Amman", clock: "24" });
  expect(save.disabled).toBe(true);
  expect(calls.filter((c) => c.path === "/me")).toHaveLength(1); // The page stays; nothing is loaded again.
});

test("a refused change is said and keeps what was chosen", async () => {
  show("", (c) => (c.method === "PATCH" ? json(400, { detail: "Choose a time zone such as Europe/London" }) : undefined));
  fireEvent.change(await screen.findByLabelText("Clock"), { target: { value: "12" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Europe/London");
  expect((screen.getByLabelText("Clock") as HTMLSelectElement).value).toBe("12");
});

const TOKEN = { id: 5, name: "Export", created: "2026-12-01T10:00:00Z", last_used: null, expires: null, revoked: null };

test("a token is made with an end date and shown once; revoked and expired ones are only counted", async () => {
  let rows: object[] = [TOKEN, { ...TOKEN, id: 6, name: "Old", revoked: "2026-12-02T10:00:00Z" }, { ...TOKEN, id: 7, name: "Past", expires: "2020-01-01T00:00:00Z" }];
  vi.stubGlobal("confirm", () => true);
  const calls = show("tokens", (c) => {
    if (c.path === "/me/tokens" && c.method === "GET") return json(200, rows);
    if (c.path === "/me/tokens" && c.method === "POST") return json(200, { id: 8, token: "dft_secret" });
    if (c.path === "/me/tokens/5" && c.method === "DELETE") { rows = []; return json(200, { detail: "revoked" }); }
    return undefined;
  });
  await screen.findByText("Export");
  expect(screen.queryByText("Old")).toBeNull();
  expect(screen.getByText("2 revoked or expired tokens are not shown.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Make a token" }));
  expect(screen.getByRole("alert").textContent).toBe("Say what the token is for.");
  fireEvent.change(screen.getByLabelText("What it is for"), { target: { value: " Nightly " } });
  fireEvent.click(screen.getByRole("button", { name: "Make a token" }));
  expect(((await screen.findByLabelText("Token Nightly")) as HTMLTextAreaElement).value).toBe("dft_secret");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ name: "Nightly", expires_days: 90 });
  expect(JSON.stringify(Object.entries(localStorage)) + JSON.stringify(Object.entries(sessionStorage))).not.toContain("dft_secret");
  fireEvent.click(screen.getByRole("button", { name: "Revoke Export" }));
  await screen.findByText("No working tokens.");
});

const HERE = { id: "a", current: true, complete: true, agent: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", address: "10.0.0.5", since: "2026-12-20T10:00:00Z", seen: "2026-12-20T11:00:00Z" };

test("devices: another one is signed out, this one cannot be; a half sign-in stands out", async () => {
  vi.stubGlobal("confirm", () => true);
  let rows = [HERE, { ...HERE, id: "b", current: false, address: "10.0.0.6" }, { ...HERE, id: "c", current: false, complete: false, agent: "", address: "", since: null, seen: null }];
  const calls = show("devices", (c) => {
    if (c.path === "/me/sessions") return json(200, rows);
    if (c.path === "/me/sessions/b") { rows = rows.filter((r) => r.id !== "b"); return noContent(); }
    if (c.path === "/me/sessions/end-others") { rows = [HERE]; return json(200, { ended: 1 }); }
    return undefined;
  });
  expect(await screen.findByText("This device")).toBeTruthy();
  expect(screen.getByText("Password given, no second factor")).toBeTruthy();
  expect(screen.getAllByRole("button", { name: /^Sign out / })).toHaveLength(3); // Two others, and everywhere else.
  fireEvent.click(screen.getByRole("button", { name: "Sign out Firefox on Linux, 10.0.0.6" }));
  await waitFor(() => expect(screen.queryByText("10.0.0.6")).toBeNull());
  fireEvent.click(screen.getByRole("button", { name: "Sign out everywhere else" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: /Sign out/ })).toBeNull());
  expect(calls.filter((c) => c.method !== "GET").map((c) => `${c.method} ${c.path}`)).toEqual(["DELETE /me/sessions/b", "POST /me/sessions/end-others"]);
});

test.each([
  ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0", "Edge on Windows"],
  ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", "Safari on macOS"],
  ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 CriOS/140.0 Mobile Safari/604.1", "Chrome on iOS"],
  ["Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140.0 Mobile Safari/537.36", "Chrome on Android"],
  ["curl/8.5.0", "curl/8.5.0"], ["", "Unknown device"],
])("%s is %s", (agent, name) => expect(deviceName(agent)).toBe(name));

test("branding is saved from the settings and the header is told", async () => {
  const told = vi.fn();
  window.addEventListener("df:branding", told);
  const calls = show("branding", (c) => (c.path === "/org" && c.method === "PATCH" ? json(200, ORG) : undefined));
  fireEvent.change(await screen.findByLabelText("Display name"), { target: { value: "Northwind Security" } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText(/^Saved/);
  expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ name: "Northwind Security", branding: { display_name: "Northwind Security" } });
  expect(told).toHaveBeenCalledTimes(1);
  window.removeEventListener("df:branding", told);
});
