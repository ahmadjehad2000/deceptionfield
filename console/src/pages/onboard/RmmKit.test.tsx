import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import type { EnrollmentToken, RmmScript } from "../../api/types";
import serverMatrix from "../../test/rmm-matrix.json";
import { RMM_LABELS, RMM_OSES, RmmKit, rmmReducer, withRmm, type RmmState } from "./RmmKit";

const SCRIPT: RmmScript = { rmm: "ninjaone", os: "windows", filename: "deceptionfield-ninjaone-windows.ps1", script: "Write-Host SCRIPTBODY", token_source: "variable", variable: "NinjaOne script variable dfEnrollToken", steps: ["Administration > Library > Automation: add a new script, language PowerShell, operating system Windows, and paste this script.", "Add a script variable named dfEnrollToken (secure, if your tenant offers it) and set it to the token when you run the script. NinjaOne passes it to the script as the environment variable dfEnrollToken."] };
const TOKEN: EnrollmentToken = { token: "SECRETTOKEN", site: "acme-hq", expires: "2030-01-08T00:00:00Z", kind: "fleet", max_uses: 100, install: null, install_unavailable: null, rmm: SCRIPT };

beforeEach(() => {
  URL.createObjectURL = vi.fn(() => "blob:fake");
  URL.revokeObjectURL = vi.fn();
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
  render(<RmmKit slug="acme" tryPath="/finance/payroll" onPlaced={onPlaced} onNext={onNext} onBack={onBack} />);
  return { calls, onPlaced, onNext, onBack };
}

test("the reducer ignores events that are illegal in the current state", () => {
  const form: RmmState = { kind: "form" };
  const issuing: RmmState = { kind: "issuing" };
  const issued: RmmState = { kind: "issued", token: { ...TOKEN, rmm: SCRIPT } };
  const failed: RmmState = { kind: "failed", message: "no" };
  expect(rmmReducer(form, { type: "resolved", token: TOKEN })).toBe(form);
  expect(rmmReducer(form, { type: "rejected", message: "x" })).toBe(form);
  expect(rmmReducer(issuing, { type: "submit" })).toBe(issuing);
  expect(rmmReducer(issued, { type: "submit" })).toBe(issued);
  expect(rmmReducer(issued, { type: "rejected", message: "x" })).toBe(issued);
  expect(rmmReducer(failed, { type: "resolved", token: TOKEN })).toBe(failed);
  expect(rmmReducer(form, { type: "submit" })).toEqual({ kind: "issuing" });
  expect(rmmReducer(failed, { type: "submit" })).toEqual({ kind: "issuing" });
  expect(rmmReducer(issuing, { type: "resolved", token: TOKEN })).toEqual({ kind: "issued", token: TOKEN });
  expect(rmmReducer(issuing, { type: "rejected", message: "no" })).toEqual({ kind: "failed", message: "no" });
  expect(rmmReducer(issuing, { type: "resolved", token: { ...TOKEN, rmm: null } }).kind).toBe("failed");
});

test("withRmm resets an OS the chosen RMM does not offer and keeps one it does", () => {
  const draft = { site: "hq", rmm: "ninjaone" as const, os: "linux" as const, uses: 100, days: 7 };
  expect(withRmm(draft, "automate")).toEqual({ ...draft, rmm: "automate", os: "windows" });
  expect(withRmm(draft, "datto").os).toBe("linux");
  expect(RMM_OSES.intune).toEqual(["windows", "macos"]);
  expect(RMM_OSES.ncentral).toEqual(["windows"]);
});

test("the RMM matrix and labels match the server's (rmm-matrix.json, generated from agentkit.RMMS)", () => {
  const server = serverMatrix as Record<string, { label: string; oses: string[] }>;
  expect(Object.keys(RMM_OSES).sort()).toEqual(Object.keys(server).sort());
  for (const [rmm, { label, oses }] of Object.entries(server)) {
    expect(RMM_OSES[rmm as keyof typeof RMM_OSES], rmm).toEqual(oses);
    expect(RMM_LABELS[rmm as keyof typeof RMM_LABELS], rmm).toBe(label);
  }
});

test("generating posts a fleet token with the RMM and OS, then shows script, variable token and steps", async () => {
  const { calls, onPlaced, onNext } = mount(() => json(201, TOKEN));
  fireEvent.change(screen.getByLabelText("Uses"), { target: { value: "50" } });
  fireEvent.change(screen.getByLabelText("Expires after (days)"), { target: { value: "3" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate script" }));
  expect(await screen.findByDisplayValue(SCRIPT.script)).toBeTruthy();
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq", kind: "fleet", max_uses: 50, days: 3, rmm: { rmm: "ninjaone", os: "windows" } });
  expect((screen.getByLabelText("NinjaOne script variable dfEnrollToken") as HTMLTextAreaElement).value).toBe("SECRETTOKEN");
  expect(screen.getByText(SCRIPT.steps[0])).toBeTruthy();
  expect(screen.getByText(/shown only now/)).toBeTruthy();
  expect(screen.getByText(/100 uses/)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Deploy with your RMM" }));
  for (const store of [localStorage, sessionStorage]) expect(JSON.stringify(Object.entries(store))).not.toContain("SECRETTOKEN");
  expect(sessionStorage.getItem("df.trip.since.acme")).toMatch(/Z$/);
  expect(onPlaced).toHaveBeenCalledWith({ kind: "agent", site: "acme-hq", sensor: null, tryPath: "/finance/payroll" });
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  expect(onNext).toHaveBeenCalled();
});

test("an embedded-token RMM shows no token box", async () => {
  mount(() => json(201, { ...TOKEN, rmm: { ...SCRIPT, rmm: "automate", token_source: "embedded", variable: null } }));
  fireEvent.change(screen.getByLabelText("RMM"), { target: { value: "automate" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate script" }));
  await screen.findByDisplayValue(SCRIPT.script);
  expect(screen.queryByDisplayValue("SECRETTOKEN")).toBeNull();
  expect(screen.getAllByRole("textbox")).toHaveLength(1);
});

test("the OS list follows the RMM", () => {
  mount(() => json(201, TOKEN));
  fireEvent.change(screen.getByLabelText("RMM"), { target: { value: "ncentral" } });
  expect(Array.from((screen.getByLabelText("Operating system") as HTMLSelectElement).options).map((o) => o.value)).toEqual(["windows"]);
});

test("Download offers the script as a Blob named by filename", async () => {
  const made: Blob[] = [];
  URL.createObjectURL = vi.fn((b: Blob | MediaSource) => (made.push(b as Blob), "blob:script"));
  mount(() => json(201, TOKEN));
  fireEvent.click(screen.getByRole("button", { name: "Generate script" }));
  const link = (await screen.findByRole("link", { name: /Download/ })) as HTMLAnchorElement;
  expect(link.getAttribute("download")).toBe("deceptionfield-ninjaone-windows.ps1");
  await waitFor(() => expect(made.length).toBeGreaterThan(0));
  expect(await made[0].text()).toBe(SCRIPT.script);
});

test("a 422 shows the reason, focuses it and lets the user retry", async () => {
  let n = 0;
  mount(() => (++n === 1 ? json(422, { detail: "The agent binaries are not available." }) : json(201, TOKEN)));
  fireEvent.click(screen.getByRole("button", { name: "Generate script" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("The agent binaries are not available.");
  await waitFor(() => expect(document.activeElement).toBe(alert));
  fireEvent.click(screen.getByRole("button", { name: "Generate script" }));
  expect(await screen.findByDisplayValue(SCRIPT.script)).toBeTruthy();
});

test("bad uses or days are explained and block generating", () => {
  mount(() => json(201, TOKEN));
  fireEvent.change(screen.getByLabelText("Uses"), { target: { value: "5000" } });
  expect(screen.getByText("Use a whole number from 1 to 1000.")).toBeTruthy();
  expect((screen.getByRole("button", { name: "Generate script" }) as HTMLButtonElement).disabled).toBe(true);
});
