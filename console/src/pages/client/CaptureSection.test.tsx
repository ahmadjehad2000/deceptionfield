import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub } from "../../test/stub";
import { CaptureSection } from "./CaptureSection";
import { useLoad } from "../../useLoad";
import type { SensorOut } from "../../api/types";

const SENSOR = { name: "net-1", client: "acme", site: "hq", group: "g", seen: null, retired: false, healthy: true, agent: null, capture: "research", capture_own: null };
const AGENT = { ...SENSOR, name: "ws-1", group: "agent", capture: "standard", capture_own: "standard" };

function Host({ canSwitch }: { canSwitch: boolean }) {
  const sensors = useLoad<SensorOut[]>("/sensors?client=acme");
  return <CaptureSection slug="acme" canSwitch={canSwitch} sensors={sensors.result} reloadSensors={sensors.reload} />;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("says which sensors capture for research, and a viewer cannot switch", async () => {
  stub((c) => (c.path.startsWith("/sensors?") ? json(200, [SENSOR, AGENT, { ...SENSOR, name: "old", retired: true }]) : undefined));
  render(<Host canSwitch={false} />);
  const row = (await screen.findByText("net-1")).closest("tr")!;
  expect(within(row).getByText("Research")).toBeTruthy();
  expect(within(row).getByText("(host default)")).toBeTruthy();
  expect(within(screen.getByText("ws-1").closest("tr")!).getByText("Standard")).toBeTruthy();
  expect(screen.getByText(/Research capture is on for 1 of 2 sensors/)).toBeTruthy();
  expect(screen.queryByText("old")).toBeNull();
  expect(screen.queryByRole("combobox")).toBeNull();
});

test("an MSSP admin switches a sensor, and back to the host default", async () => {
  let level: string | null = null;
  const calls = stub((c) => {
    if (c.method === "PUT" && c.path === "/sensors/net-1/capture") {
      level = c.body.capture;
      return json(200, { ...SENSOR, capture: level ?? "research", capture_own: level });
    }
    if (c.path.startsWith("/sensors?")) return json(200, [{ ...SENSOR, capture: level ?? "research", capture_own: level }]);
    return undefined;
  });
  render(<Host canSwitch />);
  const select = await screen.findByRole("combobox", { name: "Capture level of net-1" });
  fireEvent.change(select, { target: { value: "standard" } });
  await waitFor(() => expect(within(screen.getByText("net-1").closest("tr")!).getByText("Standard")).toBeTruthy());
  expect(screen.queryByText(/Research capture is on/)).toBeNull();
  fireEvent.change(screen.getByRole("combobox", { name: "Capture level of net-1" }), { target: { value: "" } });
  await waitFor(() => expect(within(screen.getByText("net-1").closest("tr")!).getByText("Research")).toBeTruthy());
  expect(calls.filter((c) => c.method === "PUT").map((c) => c.body)).toEqual([{ capture: "standard" }, { capture: null }]);
});

test("a refused switch says why", async () => {
  stub((c) => (c.method === "PUT" ? json(403, { detail: "Only an MSSP admin can do this." }) : c.path.startsWith("/sensors?") ? json(200, [SENSOR]) : undefined));
  render(<Host canSwitch />);
  fireEvent.change(await screen.findByRole("combobox", { name: "Capture level of net-1" }), { target: { value: "standard" } });
  expect((await screen.findByRole("alert")).textContent).toBe("Only an MSSP admin can do this.");
});
