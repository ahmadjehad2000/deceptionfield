import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { Layout } from "../../components/Layout";
import { SessionProvider } from "../../session";
import { ADMIN, json, stub, type Handler } from "../../test/stub";
import { Updates } from "./Updates";

const PREFS = { timezone: "", clock: "auto", times: "relative", start: "clients", hide_update: "" };
const VIEW = { current: "0.2.4", known: true, enabled: true, available: "0.2.5", latest: "0.2.5", published: "2027-01-05T10:00:00Z",
  notes: "https://github.com/ahmadjehad2000/deceptionfield/releases/tag/v0.2.5", checked: "2027-01-06T10:00:00Z", error: "", waiting: false };
const ME = { ...ADMIN, version: "0.2.4", update: "0.2.5", preferences: PREFS };

function show(handler: Handler, me: object = ME) {
  const calls = stub(handler, me);
  render(<SessionProvider><MemoryRouter initialEntries={["/settings#updates"]}><Routes><Route element={<Layout />}><Route path="/settings" element={<Updates />} /></Route></Routes></MemoryRouter></SessionProvider>);
  return calls;
}
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("a newer release: the header says so and leads to the steps, which name the version and back up first", async () => {
  show((c) => (c.path === "/settings/updates" ? json(200, VIEW) : undefined));
  await screen.findByRole("heading", { name: "0.2.5 is out" });
  const badge = screen.getByRole("link", { name: "Version 0.2.4. Version 0.2.5 is out: see how to upgrade" });
  expect(badge.getAttribute("href")).toBe("/settings?tab=maintenance#updates");
  const steps = (screen.getByLabelText(/^Read what is new/) as HTMLTextAreaElement).value.split("\n");
  expect(steps[0]).toContain("backup now");
  // The deploy files first: an old backup.sh knows no certificate (C5).
  expect(steps[1]).toContain("/v0.2.5/install.sh");
  expect(steps[2]).toBe('DF_HOME="$PWD" DF_UPDATE_FILES=1 sh install.sh');
  expect(steps[3]).toBe("sed -i 's/^DF_VERSION=.*/DF_VERSION=0.2.5/' .env");
  expect(steps.at(-1)).toBe("docker compose up -d --force-recreate");
  expect(screen.getByRole("link", { name: /What is new/ }).getAttribute("href")).toBe(VIEW.notes);
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Updates" })));
});

test("the notice is put away for this version only", async () => {
  const calls = show((c) => (c.path === "/settings/updates" ? json(200, VIEW) : c.method === "PATCH" ? json(200, { ...PREFS, ...c.body }) : undefined));
  fireEvent.click(await screen.findByRole("button", { name: "Hide until the next version" }));
  expect(await screen.findByRole("link", { name: "Version 0.2.4: see updates" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "0.2.5 is out" })).toBeTruthy(); // Here it stays.
  expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ hide_update: "0.2.5" });
  cleanup();
  show(() => undefined, { ...ME, update: "0.2.6", preferences: { ...PREFS, hide_update: "0.2.5" } });
  expect(await screen.findByRole("link", { name: /Version 0\.2\.6 is out/ })).toBeTruthy();
});

test("staff who cannot upgrade see the version and no notice; a portal user sees neither", async () => {
  show(() => undefined, { username: "ana", org_role: "mssp_analyst", clients: {}, sites: {}, portal: false, version: "0.2.4", update: null, preferences: PREFS });
  expect((await screen.findByText("0.2.4")).tagName).toBe("SPAN");
  cleanup();
  show(() => undefined, { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: {}, portal: true, version: null, update: null, preferences: PREFS });
  await screen.findByRole("button", { name: "Sign out" });
  expect(document.querySelector(".version")).toBeNull();
});

test("up to date, switched off, a development build and a failed look each say what they are", async () => {
  const says = async (over: object, text: RegExp) => {
    show((c) => (c.path === "/settings/updates" ? json(200, { ...VIEW, available: null, ...over }) : undefined));
    expect(await screen.findByText(text)).toBeTruthy();
    cleanup();
  };
  await says({}, /You run 0\.2\.4, the newest version/);
  await says({ enabled: false }, /Looking for new versions is off/);
  await says({ known: false, current: "unknown" }, /development build/);
  await says({ checked: null, error: "GitHub could not be reached" }, /The last try failed: GitHub could not be reached\. It tries again by itself/);
});

test("Look now waits for the worker's answer, then stops asking", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval"] });
  let waiting = false;
  const calls = show((c) => {
    if (c.path === "/settings/updates/check") { waiting = true; return json(202, { ...VIEW, waiting }); }
    return c.path === "/settings/updates" ? json(200, { ...VIEW, waiting }) : undefined;
  });
  const settle = (ms = 0) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Look now" }));
  await settle();
  expect(screen.getByText(/Looking now/)).toBeTruthy();
  waiting = false;
  await settle(5000);
  expect(screen.queryByText(/Looking now/)).toBeNull();
  const asked = calls.length;
  await settle(30000);
  expect(calls).toHaveLength(asked);
});
