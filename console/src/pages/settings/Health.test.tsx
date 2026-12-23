import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { MemoryRouter } from "react-router-dom";
import { SessionProvider } from "../../session";
import { Health } from "./Health";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const VIEW = {
  version: "0.2.4rc1",
  services: [
    { service: "manager", profile: null, state: "ok", version: "0.2.4rc1", host: "m", at: "2030-01-01T00:00:00Z" },
    { service: "worker", profile: null, state: "stale", version: "0.2.4rc1", host: "w", at: "2029-12-31T00:00:00Z" },
    { service: "fetch-worker", profile: "fetch", state: "off", version: null, host: null, at: null },
  ],
  migrations: [],
  disks: [{ label: "Configuration", path: "/config", total: 100e9, free: 4e9, state: "fail" }],
  queue: { waiting: 3, lag_s: 600, state: "warn" },
  certificate: null,
  backups: { state: "failed", dir: "/backups", last: { at: "2030-01-01T02:00:00Z", ok: false, file: "", bytes: 0, error: "pg_dump: connection refused", keep: 14 }, files: [{ name: "df-20291231T020000Z.tar.gz", bytes: 2e6 }], requested: null },
  problems: [{ level: "fail", text: "The worker service has not reported since 2029-12-31 00:00 UTC." }],
};

test("shows problems, services, disks and the last backup's error, and asks for a backup", async () => {
  let view: any = VIEW;
  const calls = stub((c) => {
    if (c.path === "/settings/health") return json(200, view);
    if (c.path === "/settings/backups/now") {
      view = { ...VIEW, backups: { ...VIEW.backups, requested: { id: 1, actor: "boss", requested: "2030-01-01T03:00:00Z" } } };
      return json(202, { id: 1 });
    }
  });
  render(<SessionProvider><MemoryRouter><Health /></MemoryRouter></SessionProvider>);
  expect(await screen.findByText(/worker service has not reported/)).toBeTruthy();
  expect(screen.getByText("Not started (optional)")).toBeTruthy();
  expect(screen.getByText(/pg_dump: connection refused/)).toBeTruthy();
  expect(screen.getByText("4.0 GB free of 100.0 GB")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Download diagnostics" }).getAttribute("href")).toBe("/api/v1/settings/diagnostics");
  fireEvent.click(screen.getByRole("button", { name: "Back up now" }));
  await screen.findByRole("button", { name: "Backup requested…" });
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(1));
});
