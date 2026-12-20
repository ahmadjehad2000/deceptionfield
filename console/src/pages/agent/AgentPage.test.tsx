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
  listeners: [{ id: "smb", state: "failed", reason: "Port in use", port: 445, reached: null }],
  files: [{ id: "payroll", state: "ok", reason: "" }], watch: { state: "watching", reason: "" },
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
