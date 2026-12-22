import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { IncidentPacks, Pack, Packs } from "../../api/types";
import { SessionProvider } from "../../session";
import { json, stub } from "../../test/stub";
import { PacksPanel } from "../incident/Packs";
import { Playbooks } from "./Playbooks";

const PACK: Pack = {
  id: "name-poisoning", version: "1.0", title: "Name poisoning on the LAN", use_case: "Lateral movement", summary: "Responder answered.",
  applies_to: { rules: ["name-poisoning-detected"], detections: [], techniques: ["T1557.001"], cross_client: false, min_severity: "medium" },
  steps: [{ text: "Find the host.", who: "engineer", evidence: ["source"] }], actions: [{ do: "notify" }, { do: "tag", tags: ["lateral-movement"] }],
  limit_per_hour: 20, org: null, clients: [],
};
const DATA = (over: Partial<Packs> = {}): Packs => ({
  packs: [PACK, { ...PACK, id: "exposed-service-scanning", title: "Exposed service scanning (noise)", use_case: "Noise", actions: [{ do: "auto-acknowledge" }],
    org: { client: null, enabled: true, dry_run: true, settings: { notify: null, webhook: null }, changed_by: "boss", updated: "2026-12-20T10:00:00Z" } }],
  destinations: [{ name: "soc-chat", type: "slack", scope: "org", client: null }], can_edit: true, ...over,
});

function renderPage(handler: Parameters<typeof stub>[0], me?: unknown) {
  const calls = stub(handler, me);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/playbooks"]}>
        <Routes>
          <Route path="/" element={<p>Home</p>} />
          <Route path="/playbooks" element={<Playbooks />} />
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

test("each pack says its use case, and turning one on sends the organization's row", async () => {
  const calls = renderPage((c) => {
    if (c.path === "/packs") return json(200, DATA());
    if (c.path === "/clients") return json(200, [{ slug: "acme", name: "Acme Dental" }]);
    if (c.path === "/packs/name-poisoning/enablement") return json(200, PACK);
    return undefined;
  });
  const card = await screen.findByRole("article", { name: "Name poisoning on the LAN" });
  expect(within(card).getByText("Lateral movement")).toBeTruthy();
  expect(within(card).getByText(/1 steps. Notify, Tag: lateral-movement/)).toBeTruthy();
  expect(screen.getByText("Noise")).toBeTruthy();
  // Those in use, or those that are off, alone.
  fireEvent.click(screen.getByRole("button", { name: /^In use/ }));
  expect(screen.queryByRole("article", { name: "Name poisoning on the LAN" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: /^All/ }));
  const dry = screen.getByLabelText("Exposed service scanning (noise): All clients") as HTMLSelectElement;
  expect(dry.value).toBe("dry");
  fireEvent.change(within(screen.getByRole("article", { name: "Name poisoning on the LAN" })).getByLabelText("Name poisoning on the LAN: All clients"), { target: { value: "on" } });
  await waitFor(() => expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ client: null, enabled: true, dry_run: false, settings: { notify: null, webhook: null } }));
});

test("an analyst sees the state as words, not controls", async () => {
  renderPage((c) => (c.path === "/packs" ? json(200, DATA({ can_edit: false })) : c.path === "/clients" ? json(200, []) : undefined),
    { username: "ana", org_role: "mssp_analyst", clients: {}, sites: {}, portal: false });
  expect(await screen.findByText("Dry run")).toBeTruthy();
  expect(screen.queryByRole("combobox")).toBeNull();
});

const PANEL: IncidentPacks = {
  tags: ["lateral-movement"], can_act: true,
  packs: [{
    id: "name-poisoning", version: "1.0", title: "Name poisoning on the LAN", use_case: "Lateral movement", summary: "Responder answered.", dry_run: false,
    steps: [
      { index: 0, text: "Find the host.", who: "engineer", evidence: ["source"], checked_by: null, checked_at: null },
      { index: 1, text: "Reset the accounts.", who: "client", evidence: [], checked_by: "ana", checked_at: "2026-12-20T10:00:00Z" },
    ],
    runs: [{ kind: "notify", outcome: "skipped", detail: "No destination chosen for this pack", at: "2026-12-20T09:00:00Z", dry_run: false }],
  }],
};

test("the incident panel shows the checklist and what the pack did, and ticks a step", async () => {
  const calls = stub((c) => {
    if (c.path.startsWith("/incidents/7/packs?")) return json(200, PANEL);
    if (c.path === "/incidents/7/packs/name-poisoning/steps/0") return json(200, { ...PANEL, packs: [{ ...PANEL.packs[0], steps: PANEL.packs[0].steps.map((s) => ({ ...s, checked_by: "ana" })) }] });
    return undefined;
  });
  render(<MemoryRouter><PacksPanel incident={7} stamp="open/1" /></MemoryRouter>);
  expect(await screen.findByText("1 of 2 done")).toBeTruthy();
  expect(screen.getByText("lateral-movement")).toBeTruthy();
  expect(within(screen.getByRole("list", { name: "What Name poisoning on the LAN did" })).getByText("Skipped")).toBeTruthy();
  fireEvent.click(screen.getAllByRole("checkbox")[0]);
  expect(await screen.findByText("2 of 2 done")).toBeTruthy();
  expect(calls.find((c) => c.method === "PUT")?.body).toEqual({ checked: true });
});

test("the panel is absent when no pack applies", async () => {
  stub((c) => (c.path.startsWith("/incidents/8/packs") ? json(200, { packs: [], tags: [], can_act: true }) : undefined));
  const { container } = render(<MemoryRouter><PacksPanel incident={8} stamp="x" /></MemoryRouter>);
  await waitFor(() => expect(container.innerHTML).toBe(""));
});
