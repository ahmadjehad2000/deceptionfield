import { cleanup, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub } from "../test/stub";
import { ClientMonitoring } from "./ClientMonitoring";

const MONITORING = {
  coverage: 50,
  surfaces: [
    { surface: "network", state: "protected", detail: "1 sensor serving decoys" },
    { surface: "endpoint", state: "degraded", detail: "No healthy agent holds a decoy file" },
  ],
  sensors: [
    { name: "edge-1", site: "hq", mode: "network", state: "healthy", seen: "2030-01-01T00:00:00Z", version: "0.2.2" },
    { name: "laptop-7", site: "hq", mode: "endpoint", state: "silent", seen: "2029-12-30T00:00:00Z", version: "0.2.1" },
  ],
  decoys: [
    { sensor: "edge-1", decoy: "/payroll", kind: "listener", state: "ok", reason: "" },
    { sensor: "edge-1", decoy: "passwords.xlsx", kind: "file", state: "drifted", reason: "content changed" },
    { sensor: "laptop-7", decoy: "vpn.txt", kind: "file", state: "unknown", reason: "" },
  ],
  deliveries: [{ destination: "soc-mail", scope: "client", type: "email", state: "failing", pending: 2, delayed: 1, rejected_24h: 4, oldest_pending: null, last_probe: "refused" }],
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderPage() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/clients/acme/monitoring"]}>
        <Routes>
          <Route path="/clients/:slug/monitoring" element={<ClientMonitoring />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

const rowOf = (table: string, text: string) => within(within(screen.getByRole("table", { name: table })).getByText(text).closest("tr")!);

test("each decoy shows the state the server gave it: drifted is drifted, unknown says the sensor is not reporting", async () => {
  stub((c) => (c.path === "/clients/acme/monitoring" ? json(200, MONITORING) : c.path === "/clients/acme" ? json(200, { slug: "acme", name: "Acme" }) : undefined));
  renderPage();
  await screen.findByRole("table", { name: "Decoys" });
  const drifted = rowOf("Decoys", "passwords.xlsx");
  expect(drifted.getByText("Drifted")).toBeTruthy();
  expect(drifted.getByText("content changed")).toBeTruthy();
  expect(rowOf("Decoys", "/payroll").getByText("OK")).toBeTruthy();
  expect(rowOf("Decoys", "vpn.txt").getByText(/sensor not reporting/)).toBeTruthy();
  expect(rowOf("Sensors", "laptop-7").getByText("Silent")).toBeTruthy();
  expect(rowOf("Coverage", "Endpoints").getByText("Decoys down")).toBeTruthy();
  const mail = rowOf("Delivery", "soc-mail");
  expect(mail.getByText("Failing")).toBeTruthy();
  expect(mail.getByText("refused")).toBeTruthy();
});

test("a client the user cannot see is reported as not found, with no tables", async () => {
  stub((c) => (c.path === "/clients/acme/monitoring" || c.path === "/clients/acme" ? json(404, { detail: "Not found" }) : undefined));
  renderPage();
  expect(await screen.findByRole("heading", { level: 1, name: "Client not found" })).toBeTruthy();  // UI-098: one page, no title from the URL.
  expect(screen.queryByRole("table")).toBeNull();
});
