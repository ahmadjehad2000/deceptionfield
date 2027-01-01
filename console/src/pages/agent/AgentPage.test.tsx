import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { SensorStatus } from "../../api/types";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { AgentPage } from "./AgentPage";
import { bytes, skew, uptime } from "./format";

const STATUS: SensorStatus = {
  sensor: { name: "fs01", client: "acme", site: "hq", group: "agent", seen: "2026-12-20T10:00:00Z", retired: false, healthy: true,
    agent: { version: "0.2.4-rc.1", os: "windows", arch: "amd64", mode: "endpoint", capabilities: ["smb", "file-decoy"] },
    capture: "standard", capture_own: null, problems: [] },
  state: "healthy", seen: "2026-12-20T10:00:00Z", agent: { version: "0.2.4-rc.1", os: "windows", arch: "amd64", mode: "endpoint", capabilities: ["smb", "file-decoy"] },
  health: { uptime_s: 93784, memory_bytes: 31457280, goroutines: 20, disk_free_bytes: 524288000, clock: "2026-12-20T10:07:00Z", addresses: ["10.20.4.37"] },
  clock_skew_s: 420,
  service: { limited: false, profiles: false },
  listeners: [{ id: "smb", state: "failed", reason: "Port in use", port: 445, reached: null }],
  files: [{ id: "payroll", state: "ok", reason: "", reached: null }], watch: { state: "watching", reason: "" },
  backlog: 0, oldest_pending: null, loss: null,
  problems: [
    { level: "fail", code: "listener-failed", text: "Decoy smb is not serving: Port in use" },
    { level: "warn", code: "disk-low", text: "Only 500.0 MB free for the agent's state" },
  ],
};

function renderAt(path: string, status = STATUS) {
  const calls = stub((c) => (c.path === "/sensors/fs01/status" ? json(200, status) : c.path === "/sensors/fs01/capture" ? json(200, status.sensor) : undefined));
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes><Route path="/clients/:slug/agents/:name" element={<AgentPage />} /></Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the status says whether a Linux agent runs with limits", async () => {
  renderAt("/clients/acme/agents/fs01", STATUS);
  expect((await screen.findByText("Service")).parentElement?.textContent).toContain("Root without limits");
  cleanup();
  renderAt("/clients/acme/agents/fs01", { ...STATUS, service: { limited: true, profiles: true } });
  expect((await screen.findByText("Service")).parentElement?.textContent).toContain("Limited to its decoys and users' profiles");
  cleanup();
  renderAt("/clients/acme/agents/fs01", { ...STATUS, service: null });
  await screen.findByText("Version");
  expect(screen.queryByText("Service")).toBeNull();
});

test("the status tab opens first with its problems, figures and decoys", async () => {
  renderAt("/clients/acme/agents/fs01");
  expect(await screen.findByText("Decoy smb is not serving: Port in use")).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Status" }).getAttribute("aria-selected")).toBe("true");
  expect(screen.getByText("Reporting")).toBeTruthy();
  expect(screen.getByText("1 d 2 h")).toBeTruthy();
  expect(screen.getByText("7 min ahead")).toBeTruthy();
  const decoys = screen.getByRole("table", { name: "Decoys" });
  expect(within(decoys).getByText("Port in use")).toBeTruthy();
  expect(within(decoys).getByText("Placed")).toBeTruthy();
});

test("settings change the capture level for the MSSP admin", async () => {
  const calls = renderAt("/clients/acme/agents/fs01?tab=settings");
  const select = await screen.findByLabelText("Capture level");
  fireEvent.change(select, { target: { value: "research" } });
  await screen.findByLabelText("Capture level");
  expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ capture: "research" });
});

test("an MSSP admin turns packet capture on with its windows, and the setup tab gives the agent's OS script", async () => {
  URL.createObjectURL = vi.fn(() => "blob:fake");
  URL.revokeObjectURL = vi.fn();
  const on = { ...STATUS.sensor, packet_capture: { snaplen: 65535, ring_mb: 64, before_s: 30, after_s: 120, daily_mb: 200 } };
  const calls = stub((c) => (c.path === "/sensors/fs01/status" ? json(200, STATUS) : c.path === "/sensors/fs01/packet-capture" ? json(200, on)
    : c.path === "/capture-setup/windows" ? json(200, { os: "windows", filename: "deceptionfield-capture-setup-windows.ps1", script: "param()", steps: ["Run it as Administrator."] }) : undefined));
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/clients/acme/agents/fs01?tab=settings"]}>
        <Routes><Route path="/clients/:slug/agents/:name" element={<AgentPage />} /></Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
  const after = await screen.findByLabelText("After the hit (s)");
  expect(screen.getByText("Off")).toBeTruthy();
  fireEvent.change(after, { target: { value: "700" } });
  expect(screen.getByText(/After the hit: use a whole number from 0 to 600/)).toBeTruthy();
  expect((screen.getByRole("button", { name: "Turn on" }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(after, { target: { value: "120" } });
  fireEvent.click(screen.getByRole("button", { name: "Turn on" }));
  await screen.findByLabelText("After the hit (s)");
  expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ enabled: true, settings: { snaplen: 65535, ring_mb: 64, before_s: 30, after_s: 120, daily_mb: 200 } });
  fireEvent.click(screen.getByRole("tab", { name: "Setup" }));
  expect(await screen.findByText("Run it as Administrator.")).toBeTruthy();
  expect(screen.getByRole("radio", { name: "Windows" }).getAttribute("aria-checked")).toBe("true");
  expect(screen.getByRole("link", { name: /Download deceptionfield-capture-setup-windows.ps1/ }).getAttribute("href")).toBe("blob:fake");
});

test("an agent older than health says so", async () => {
  renderAt("/clients/acme/agents/fs01", { ...STATUS, health: null, clock_skew_s: null, problems: [] });
  expect(await screen.findByText(/sends no health block/)).toBeTruthy();
});

test("figures read as people say them", () => {
  expect(bytes(1536)).toBe("1.5 KB");
  expect(bytes(null)).toBe("Unknown");
  expect(uptime(59)).toBe("59 s");
  expect(uptime(3720)).toBe("1 h 2 min");
  expect(skew(3)).toBe("In step");
  expect(skew(-90)).toBe("90 s behind");
});

test("the status says what the machine's owner forbids", async () => {
  const open = { ports: null, packet_capture: true, passwords: true, web_content: true, connects: "", hit_log: "" };
  renderAt("/clients/acme/agents/fs01", { ...STATUS, limits: open });
  expect((await screen.findByText("Connections by its decoys")).parentElement?.textContent).toContain("Blocked: they only answer");
  expect(screen.queryByText("Forbidden by this machine")).toBeNull();
  cleanup();
  renderAt("/clients/acme/agents/fs01", { ...STATUS, limits: { ports: ["22", "8000-8999"], packet_capture: false, passwords: false, web_content: false, connects: "only Linux can forbid it", hit_log: "system" } });
  const row = (await screen.findByText("Forbidden by this machine")).parentElement?.textContent;
  expect(row).toContain("decoys on ports other than 22, 8000-8999; packet capture; keeping the text of passwords");
  expect(screen.getByText("To this machine's own log")).toBeTruthy();
  expect(screen.getByText(/^Not blocked: only Linux/).className).toBe("");
});

test("the status says where an agent reports from and that it was stopped", async () => {
  renderAt("/clients/acme/agents/fs01", { ...STATUS, left: "2026-12-20T10:00:00Z", addresses: [{ address: "10.0.0.5", since: "2026-12-20T09:00:00Z" }, { address: "10.0.0.9", since: "2026-12-19T09:00:00Z" }] });
  expect((await screen.findByText("Reports from")).parentElement?.textContent).toBe("Reports from10.0.0.5 (before: 10.0.0.9)");
  expect(screen.getByText("Stopped on its host")).toBeTruthy();
});
