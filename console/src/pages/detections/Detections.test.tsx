import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { Detection, Detections as DetectionsData } from "../../api/types";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { Detections } from "./Detections";
import { DetectionEditor } from "./Editor";

const YAML = "id: ftp-admin\ntitle: Admin tried on FTP\nseverity: high\nwhy: Because.\nmatch:\n  credential.user: admin\n";
const ONE: Detection = {
  slug: "ftp-admin", rule: "custom-ftp-admin", title: "Admin tried on FTP", severity: "high", attack: ["T1110"], enabled: true,
  source: "console", version: 2, created_by: "boss", created: "2026-12-18T10:00:00Z", updated: "2026-12-19T10:00:00Z", problem: "",
  findings: 3, last_finding: "2026-12-20T09:00:00Z", yaml: YAML,
};
const LIST = (over: Partial<DetectionsData> = {}): DetectionsData => ({
  items: [ONE, { ...ONE, slug: "slow", rule: "custom-slow", title: "Slow pattern", enabled: false, problem: "Turned off: a regular expression ran out of time 3 times", source: "file", findings: 0, last_finding: null }],
  builtin: [{ rule: "decoy-credential-tried", title: "Sign-in tried on a decoy", severity: "high", attack: ["T1110"], yaml: "id: decoy-credential-tried\n" }],
  fields: [{ name: "credential.user", about: "The user name tried" }], modifiers: ["contains", "re"], can_edit: true, ...over,
});
const ANALYST = { username: "ana", org_role: "mssp_analyst", clients: {}, sites: {}, portal: false };

function renderAt(path: string, handler: Parameters<typeof stub>[0], me?: unknown) {
  const calls = stub(handler, me);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/" element={<p>Home</p>} />
          <Route path="/detections" element={<Detections />} />
          <Route path="/detections/new" element={<DetectionEditor />} />
          <Route path="/detections/:slug" element={<DetectionEditor />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the list shows each detection's state, where it is edited and its findings, and the built-in rules", async () => {
  renderAt("/detections", (c) => (c.path === "/detections" ? json(200, LIST()) : undefined));
  const table = await screen.findByRole("table", { name: "Custom detections" });
  const rows = within(table).getAllByRole("row");
  expect(within(rows[1]).getByRole("link", { name: "Admin tried on FTP" }).getAttribute("href")).toBe("/detections/ftp-admin");
  expect(within(rows[1]).getByText("On")).toBeTruthy();
  expect(within(rows[2]).getByText("Turned off")).toBeTruthy();
  expect(within(rows[2]).getByText(/ran out of time/)).toBeTruthy();
  expect(within(rows[2]).getByText("Files")).toBeTruthy();
  expect(screen.getByRole("link", { name: "New detection" })).toBeTruthy();
  expect(screen.getByText("Sign-in tried on a decoy")).toBeTruthy();
});

test("an analyst reads without the new button, and a client user is sent home", async () => {
  renderAt("/detections", (c) => (c.path === "/detections" ? json(200, LIST({ can_edit: false })) : undefined), ANALYST);
  await screen.findByRole("table", { name: "Custom detections" });
  expect(screen.queryByRole("link", { name: "New detection" })).toBeNull();
  cleanup();
  renderAt("/detections", () => undefined, { username: "pat", org_role: null, clients: { acme: "client_viewer" }, sites: {}, portal: true });
  expect(await screen.findByText("Home")).toBeTruthy();
});

test("an invalid detection marks its line, and a valid one says what it raises", async () => {
  renderAt("/detections/new", (c) => {
    if (c.path === "/detections") return json(200, LIST());
    if (c.path === "/detections/validate" && c.body.yaml.includes("nope")) return json(422, { detail: "match: unknown field 'nope'", line: 7 });
    if (c.path === "/detections/validate") return json(200, { rule: "custom-my-detection", title: "T", severity: "high", fields: ["protocol"] });
    return undefined;
  });
  const editor = (await screen.findByLabelText("YAML")) as HTMLTextAreaElement;
  expect(editor.value).toContain("id: my-detection");
  fireEvent.change(editor, { target: { value: editor.value + "  nope: 1\n" } });
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Line 7: match: unknown field 'nope'");
  expect(editor.getAttribute("aria-invalid")).toBe("true");
  expect(document.querySelector(".gutter .bad")?.textContent).toBe("7\n");
  fireEvent.change(editor, { target: { value: YAML } });
  fireEvent.click(screen.getByRole("button", { name: "Check" }));
  expect((await screen.findByText(/Valid: raises/)).textContent).toContain("custom-my-detection");
});

test("a backtest shows what would have fired, and creating opens the new detection", async () => {
  const calls = renderAt("/detections/new", (c) => {
    if (c.path === "/detections" && c.method === "GET") return json(200, LIST());
    if (c.path === "/detections/test") return json(200, { scanned: 1200, matched: 4, fired: 2, complete: true, hits: [
      { observation: 9, observed: "2026-12-20T08:00:00Z", client: "acme", site: "hq", sensor: "edge", peer: "45.155.205.7", action: "auth", outcome: "denied", listener: "ftp" },
    ] });
    if (c.path === "/detections" && c.method === "POST") return json(201, ONE);
    if (c.path === "/detections/ftp-admin") return json(200, ONE);
    return undefined;
  });
  await screen.findByLabelText("YAML");
  fireEvent.change(screen.getByLabelText("Backtest over"), { target: { value: "7" } });
  fireEvent.click(screen.getByRole("button", { name: "Run backtest" }));
  const table = await screen.findByRole("table", { name: "Backtest findings" });
  expect(within(table).getByRole("link", { name: "45.155.205.7" }).getAttribute("href")).toBe("/sources/45.155.205.7");
  expect(screen.getByText(/1,200 observations of the last 7 days read/)).toBeTruthy();
  expect(calls.find((c) => c.path === "/detections/test")?.body.days).toBe(7);
  fireEvent.click(screen.getByRole("button", { name: "Create" }));
  expect(await screen.findByRole("heading", { name: "Admin tried on FTP" })).toBeTruthy();
});

test("a file-managed detection cannot be saved or deleted here, but can be turned off", async () => {
  const file = { ...ONE, source: "file" as const };
  const calls = renderAt("/detections/ftp-admin", (c) => {
    if (c.path === "/detections") return json(200, LIST());
    if (c.path === "/detections/ftp-admin") return json(200, file);
    if (c.path === "/detections/ftp-admin/enabled") return json(200, { ...file, enabled: false });
    return undefined;
  });
  expect(await screen.findByText(/Managed in files/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Save new version" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Delete" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
  await waitFor(() => expect(calls.some((c) => c.path === "/detections/ftp-admin/enabled" && c.body.enabled === false)).toBe(true));
});
