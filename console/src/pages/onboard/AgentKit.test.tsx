import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { AgentKit, agentReducer, type AgentState } from "./AgentKit";

const INSTALL = { linux: "curl LINUXCMD | sh", macos: "curl MACCMD | sh", windows: { state: "ready" as const, command: "powershell -EncodedCommand WINONELINER", script: "Write-Host WINSCRIPT" } };
const TOKEN = { token: "SECRETTOKEN", site: "acme-hq", expires: "2030-01-02T00:00:00Z", kind: "single" as const, max_uses: 1, rmm: null, install: INSTALL, install_unavailable: null };

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function mount(answer: (body: any) => Response) {
  const onPlaced = vi.fn();
  const onNext = vi.fn();
  const onBack = vi.fn();
  const calls = stub((c) => (c.method === "POST" && c.path === "/clients/acme/enrollment-tokens" ? answer(c.body) : undefined));
  render(<AgentKit slug="acme" tryPath="/finance/payroll" onPlaced={onPlaced} onNext={onNext} onBack={onBack} />);
  return { calls, onPlaced, onNext, onBack };
}

test("generating shows Linux, Windows and macOS commands; the token is never stored", async () => {
  const { calls, onPlaced, onNext } = mount(() => json(201, TOKEN));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  expect(await screen.findByDisplayValue(INSTALL.linux)).toBeTruthy();
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq" });
  expect(screen.getAllByRole("tab").map((t) => t.textContent)).toEqual(["Linux", "Windows", "macOS"]);
  fireEvent.click(screen.getByRole("tab", { name: "macOS" }));
  expect(screen.getByDisplayValue(INSTALL.macos)).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Windows" }));
  const script = screen.getByLabelText("Paste into an elevated PowerShell");
  const oneLiner = screen.getByLabelText("Or, from an elevated Command Prompt");
  expect((script as HTMLTextAreaElement).value).toBe(INSTALL.windows.script);
  expect((oneLiner as HTMLTextAreaElement).value).toBe(INSTALL.windows.command);
  expect(script.compareDocumentPosition(oneLiner) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.getByText(/works once and expires in 24 hours\. It is shown only now\./)).toBeTruthy();
  for (const store of [localStorage, sessionStorage]) {
    const dump = JSON.stringify(Object.entries(store));
    expect(dump).not.toContain("SECRETTOKEN");
    expect(dump).not.toContain("LINUXCMD");
  }
  expect(sessionStorage.getItem("df.trip.since.acme")).toMatch(/Z$/);
  expect(onPlaced).toHaveBeenCalledWith({ kind: "agent", site: "acme-hq", sensor: null, tryPath: "/finance/payroll" });
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  expect(onNext).toHaveBeenCalled();
});

test("tabs follow the ARIA pattern: only the selected tab is tabbable and arrow keys, Home and End move", async () => {
  mount(() => json(201, TOKEN));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  await screen.findByDisplayValue(INSTALL.linux);
  const tab = (n: string) => screen.getByRole("tab", { name: n });
  expect(tab("Linux").tabIndex).toBe(0);
  expect(tab("Windows").tabIndex).toBe(-1);
  fireEvent.keyDown(tab("Linux"), { key: "ArrowRight" });
  expect(tab("Windows").getAttribute("aria-selected")).toBe("true");
  expect(document.activeElement).toBe(tab("Windows"));
  fireEvent.keyDown(tab("Windows"), { key: "End" });
  expect(document.activeElement).toBe(tab("macOS"));
  fireEvent.keyDown(tab("macOS"), { key: "ArrowRight" });
  expect(document.activeElement).toBe(tab("Linux"));
  fireEvent.keyDown(tab("Linux"), { key: "ArrowLeft" });
  expect(document.activeElement).toBe(tab("macOS"));
  fireEvent.keyDown(tab("macOS"), { key: "Home" });
  expect(document.activeElement).toBe(tab("Linux"));
});

test("focus lands on the heading once the commands appear, and the site is locked while issuing", async () => {
  mount(() => json(201, TOKEN));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  expect((screen.getByLabelText("Site name") as HTMLInputElement).disabled).toBe(true);
  await screen.findByDisplayValue(INSTALL.linux);
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Install the agent" }));
});

test("an unavailable install shows the reason and goes back to the choice", async () => {
  const { onBack, onPlaced } = mount(() => json(201, { ...TOKEN, install: null, install_unavailable: "No agent binaries are built into this image." }));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  expect((await screen.findByRole("alert")).textContent).toContain("No agent binaries");
  expect(onPlaced).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Back to the choice" }));
  expect(onBack).toHaveBeenCalled();
});

test("a Windows one-liner over the cmd.exe limit: the tab keeps the script and says why there is no one-liner", async () => {
  const reason = "The one-line Windows command would exceed the cmd.exe line limit; paste the script into an elevated PowerShell, or shorten the URLs";
  const install = { ...INSTALL, windows: { state: "script_only" as const, script: "Write-Host WINSCRIPT", reason } };
  const { onPlaced } = mount(() => json(201, { ...TOKEN, install }));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  expect(await screen.findByDisplayValue(INSTALL.linux)).toBeTruthy();
  expect(onPlaced).toHaveBeenCalled();
  fireEvent.click(screen.getByRole("tab", { name: "macOS" }));
  expect(screen.getByDisplayValue(INSTALL.macos)).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Windows" }));
  expect((screen.getByLabelText("Paste into an elevated PowerShell") as HTMLTextAreaElement).value).toBe("Write-Host WINSCRIPT");
  expect(screen.getByRole("tabpanel").textContent).toContain(reason);
  expect(screen.queryByLabelText("Or, from an elevated Command Prompt")).toBeNull();
});
test("a failed request shows the API's words and allows another try; double click sends one request", async () => {
  let n = 0;
  const { calls } = mount(() => (++n === 1 ? json(400, { detail: "Client is archived" }) : json(201, TOKEN)));
  const button = screen.getByRole("button", { name: "Generate install command" });
  fireEvent.click(button);
  fireEvent.click(button);
  expect((await screen.findByRole("alert")).textContent).toContain("Client is archived");
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  expect(await screen.findByDisplayValue(INSTALL.linux)).toBeTruthy();
});

test("the site is checked with the client slug within 50 characters, with no -net suffix", () => {
  mount(() => json(201, TOKEN));
  const input = screen.getByLabelText("Site name");
  fireEvent.change(input, { target: { value: "a".repeat(46) } }); // acme- + 46 = 51
  expect(screen.getByText(/Too long/)).toBeTruthy();
  expect((screen.getByRole("button", { name: "Generate install command" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(input, { target: { value: "a".repeat(45) } }); // 50
  expect(screen.queryByText(/Too long/)).toBeNull();
});

test("reducer: only legal transitions move the state", () => {
  const site: AgentState = { kind: "site" };
  const issuing = agentReducer(site, { type: "submit" });
  expect(issuing).toEqual({ kind: "issuing" });
  expect(agentReducer(issuing, { type: "submit" })).toBe(issuing);
  expect(agentReducer(site, { type: "resolved", token: TOKEN })).toBe(site);
  expect(agentReducer(issuing, { type: "resolved", token: TOKEN }).kind).toBe("issued");
  expect(agentReducer(issuing, { type: "resolved", token: { ...TOKEN, install: null, install_unavailable: null } }).kind).toBe("unavailable");
  const failed = agentReducer(issuing, { type: "rejected", message: "x" });
  expect(failed).toEqual({ kind: "failed", message: "x" });
  expect(agentReducer(failed, { type: "submit" })).toEqual({ kind: "issuing" });
});

test("an agent can start with nothing or with a manifest, and join a group", async () => {
  const { calls } = mount(() => json(201, TOKEN));
  fireEvent.change(screen.getByLabelText("Starts with"), { target: { value: "manifest" } });
  const generate = screen.getByRole("button", { name: "Generate install command" }) as HTMLButtonElement;
  expect(generate.disabled).toBe(true); // No manifest yet.
  fireEvent.change(screen.getByLabelText("Manifest (YAML)"), { target: { value: "listeners: []" } });
  fireEvent.change(screen.getByLabelText("Group"), { target: { value: "databases" } });
  expect(generate.disabled).toBe(false);
  fireEvent.change(screen.getByLabelText("Starts with"), { target: { value: "nothing" } });
  fireEvent.click(generate);
  await screen.findByDisplayValue(INSTALL.linux);
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq", start: "nothing", group: "databases" });
  // There is no decoy to request, so it does not ask for one.
  expect(screen.queryByText("/finance/payroll")).toBeNull();
});
