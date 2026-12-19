import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import type { IncidentDetail } from "../api/types";
import { Incident } from "./Incident";

const DETAIL: IncidentDetail = {
  id: 12, client: "acme", site: "hq", source_kind: "peer", source: "203.0.113.9", source_user: "", state: "open", resolution: "", severity: "high",
  opened: "2030-01-01T00:00:00Z", last_seen: "2030-01-01T01:00:00Z", acknowledged_at: null, resolved_at: null, reopened: 1, findings: 2, open_findings: 2,
  attack: ["T1021.002", "T1083"],
  timeline: [
    { id: 41, rule: "r", title: "Share touched", severity: "medium", disposition: "open", resolution: "", observed: "2030-01-01T00:00:00Z", sensor: "s1", evidence: "/observations/77/", packet: "/findings/41/packet/" },
    { id: 42, rule: "r2", title: "Login probe", severity: "high", disposition: "open", resolution: "", observed: "2030-01-01T01:00:00Z", sensor: "s1", evidence: "/observations/78/", packet: "/findings/42/packet/" },
  ],
  moves: [{ at: "2030-01-01T02:00:00Z", actor: "pat", event: "resolve", state: "resolved", reason: "benign" }],
  can_act: true,
};

function serve(detail: () => IncidentDetail, over: (c: Call) => Response | undefined = () => undefined) {
  return (c: Call) => over(c) ?? (c.path === "/incidents/12" && c.method === "GET" ? json(200, detail()) : undefined);
}
function renderPage() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/incidents/12"]}>
        <Routes>
          <Route path="/incidents/:id" element={<Incident />} />
          <Route path="/incidents" element={<p>list</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("renders the header, ATT&CK links, the timeline with plain evidence links and the moves", async () => {
  stub(serve(() => DETAIL));
  renderPage();
  expect(await screen.findByRole("heading", { name: "INC-12" })).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "INC-12" })));
  expect(screen.getByText("Once")).toBeTruthy();
  expect(screen.getByText("203.0.113.9")).toBeTruthy();
  expect(screen.getByRole("link", { name: "T1021.002" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1021/002/");
  expect(screen.getByRole("link", { name: "T1083" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1083/");
  expect(screen.getByRole("link", { name: "T1083" }).getAttribute("rel")).toBe("noopener noreferrer");
  expect(screen.getByRole("link", { name: "Evidence for finding 41" }).getAttribute("href")).toBe("/observations/77/");
  expect(screen.getByRole("link", { name: "Handoff packet for finding 42" }).getAttribute("href")).toBe("/findings/42/packet/");
  const items = screen.getAllByRole("listitem").map((l) => l.textContent ?? "");
  expect(items.findIndex((t) => t.includes("Share touched"))).toBeLessThan(items.findIndex((t) => t.includes("Login probe")));
  expect(screen.getByText(/Resolved by pat \(Benign\)/)).toBeTruthy();
});

test("buttons follow the state, and none without can_act", async () => {
  stub(serve(() => DETAIL));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  expect(screen.getByRole("button", { name: "Acknowledge" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Resolve" })).toBeTruthy();
  cleanup();
  stub(serve(() => ({ ...DETAIL, state: "acknowledged" })));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  expect(screen.queryByRole("button", { name: "Acknowledge" })).toBeNull();
  expect(screen.getByRole("button", { name: "Resolve" })).toBeTruthy();
  cleanup();
  stub(serve(() => ({ ...DETAIL, state: "resolved", resolution: "benign" })));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  expect(screen.queryByRole("button", { name: /Acknowledge|Resolve/ })).toBeNull();
  cleanup();
  stub(serve(() => ({ ...DETAIL, can_act: false })));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  expect(screen.queryByRole("button")).toBeNull();
});

test("acknowledge posts, reloads and shows the new state", async () => {
  let current = DETAIL;
  const calls = stub(serve(() => current, (c) => {
    if (c.method === "POST" && c.path === "/incidents/12/acknowledge") {
      current = { ...DETAIL, state: "acknowledged" };
      return json(200, current);
    }
  }));
  renderPage();
  const ack = await screen.findByRole("button", { name: "Acknowledge" });
  ack.focus();
  expect(document.activeElement).toBe(ack);
  fireEvent.click(ack);
  await waitFor(() => expect(screen.queryByRole("button", { name: "Acknowledge" })).toBeNull());
  await screen.findByRole("button", { name: "Resolve" });
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "INC-12" })));
  expect(calls.find((c) => c.method === "POST")!.body).toBeUndefined();
  expect(screen.getByText("Acknowledged", { selector: ".tag" })).toBeTruthy();
});

test("resolve is disabled until a reason is chosen, then posts it", async () => {
  let current = DETAIL;
  const calls = stub(serve(() => current, (c) => {
    if (c.method === "POST" && c.path === "/incidents/12/resolve") {
      current = { ...DETAIL, state: "resolved", resolution: "false-positive" };
      return json(200, current);
    }
  }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
  const select = screen.getByLabelText("Reason") as HTMLSelectElement;
  await waitFor(() => expect(document.activeElement).toBe(select));
  expect(Array.from(select.options).map((o) => o.text)).toEqual(["Choose a reason", "Benign", "Expected", "Contained", "False positive", "Duplicate"]);
  const confirm = screen.getByRole("button", { name: "Resolve incident" }) as HTMLButtonElement;
  expect(confirm.disabled).toBe(true);
  fireEvent.change(select, { target: { value: "false-positive" } });
  expect(confirm.disabled).toBe(false);
  fireEvent.click(confirm);
  await screen.findByText("Resolved: False positive", { selector: ".tag" });
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ reason: "false-positive" });
  expect(screen.queryByRole("button", { name: "Resolve" })).toBeNull();
});

test("cancel returns to the buttons and sends nothing", async () => {
  const calls = stub(serve(() => DETAIL));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  const back = await screen.findByRole("button", { name: "Resolve" });
  await waitFor(() => expect(document.activeElement).toBe(back));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("a 422 shows its detail, focuses it, reloads the incident and keeps the alert", async () => {
  let current = DETAIL;
  const calls = stub(serve(() => current, (c) => {
    if (c.method !== "POST") return undefined;
    current = { ...DETAIL, state: "resolved", resolution: "benign" };
    return json(422, { detail: "A resolved incident cannot acknowledge" });
  }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Acknowledge" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("A resolved incident cannot acknowledge");
  await waitFor(() => expect(document.activeElement).toBe(alert));
  await waitFor(() => expect(calls.filter((c) => c.path === "/incidents/12" && c.method === "GET")).toHaveLength(2));
  await screen.findByText("Resolved: Benign", { selector: ".tag" });
  expect(screen.getByRole("alert").textContent).toBe("A resolved incident cannot acknowledge");
});

test("a refused resolve keeps the chooser open with the reason, focuses the alert, and a retry posts the same reason", async () => {
  let refuse = true;
  const calls = stub(serve(() => DETAIL, (c) => {
    if (c.method !== "POST") return undefined;
    if (refuse) return json(422, { detail: "Try again later" });
    return json(200, { ...DETAIL, state: "resolved", resolution: "expected" });
  }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "expected" } });
  fireEvent.click(screen.getByRole("button", { name: "Resolve incident" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Try again later");
  await waitFor(() => expect(document.activeElement).toBe(alert));
  const select = screen.getByLabelText("Reason") as HTMLSelectElement;
  expect(select.value).toBe("expected");
  expect(select.getAttribute("aria-describedby")).toBe(alert.id);
  refuse = false;
  fireEvent.click(screen.getByRole("button", { name: "Resolve incident" }));
  await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(2));
  expect(calls.filter((c) => c.method === "POST").map((c) => c.body)).toEqual([{ reason: "expected" }, { reason: "expected" }]);
});

test("an unknown incident says so", async () => {
  stub((c) => (c.path === "/incidents/12" ? json(404, { detail: "Not found" }) : undefined));
  renderPage();
  expect((await screen.findByRole("alert")).textContent).toContain("This incident could not be found.");
});

test("the buttons stay disabled from the post until the reload settles", async () => {
  let current = DETAIL;
  let reloads = 0;
  const calls = stub((c: Call) => {
      if (c.method === "POST") {
        current = { ...DETAIL, state: "acknowledged" };
        return json(200, current);
      }
      if (c.path === "/incidents/12") {
        reloads += 1;
        return json(200, current);
      }
  });
  renderPage();
  const ack = await screen.findByRole("button", { name: "Acknowledge" });
  fireEvent.click(ack);
  // Straight after success, before the new state shows, a second click cannot post again.
  fireEvent.click(ack);
  await screen.findByText("Acknowledged", { selector: ".tag" });
  await waitFor(() => expect(screen.getByRole("button", { name: "Resolve" })).toHaveProperty("disabled", false));
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  expect(reloads).toBe(2);
});

test("a chooser left open when the reload shows the incident resolved is closed, and the refusal stays", async () => {
  let current = DETAIL;
  stub(serve(() => current, (c) => {
    if (c.method !== "POST") return undefined;
    current = { ...DETAIL, state: "resolved", resolution: "benign" };
    return json(422, { detail: "Already resolved" });
  }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Resolve" }));
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "expected" } });
  fireEvent.click(screen.getByRole("button", { name: "Resolve incident" }));
  await screen.findByText("Resolved: Benign", { selector: ".tag" });
  await waitFor(() => expect(screen.queryByLabelText("Reason")).toBeNull());
  expect(screen.getByRole("alert").textContent).toBe("Already resolved");
  expect(screen.queryByRole("button", { name: /Resolve/ })).toBeNull();
});

test("a reload that fails after a successful move does not steal focus and frees the buttons", async () => {
  let reloads = 0;
  stub((c) => {
    if (c.method === "POST") return json(200, { ...DETAIL, state: "acknowledged" });
    if (c.path === "/incidents/12") return ++reloads === 1 ? json(200, DETAIL) : json(500, { detail: "down" });
  });
  renderPage();
  const ack = await screen.findByRole("button", { name: "Acknowledge" });
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "INC-12" })));
  ack.focus();
  fireEvent.click(ack);
  await waitFor(() => expect(reloads).toBe(2));
  await waitFor(() => expect((screen.getByRole("button", { name: "Acknowledge" }) as HTMLButtonElement).disabled).toBe(false));
  expect(document.activeElement).not.toBe(screen.getByRole("heading", { name: "INC-12" }));
});
