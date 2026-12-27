import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import type { FindingEvidence, IncidentDetail } from "../api/types";
import { Incident } from "./Incident";
import { factsOf, sentBy } from "./incident/Evidence";

const DETAIL: IncidentDetail = {
  id: 12, client: "acme", client_name: "Acme Dental", site: "acme-hq", source_kind: "peer", source: "203.0.113.9", source_user: "", state: "open", resolution: "", severity: "high",
  opened: "2030-01-01T00:00:00Z", last_seen: "2030-01-01T01:00:00Z", acknowledged_at: null, resolved_at: null, reopened: 1, findings: 2, open_findings: 2,
  attack: ["T1021.002", "T1083"],
  attack_names: { "T1021.002": "SMB/Windows Admin Shares", T1083: "File and Directory Discovery" },
  notes: [{ id: 1, kind: "note", author: "kim", text: "Called the client.", created: "2030-01-01T03:00:00Z" }],
  can_expect: true,
  timeline: [
    { id: 41, rule: "r", title: "Share touched", severity: "medium", disposition: "open", resolution: "", observed: "2030-01-01T00:00:00Z", sensor: "s1", canary: false, token: null, evidence: "/api/v1/findings/41/evidence", packet: "/findings/41/packet/" },
    { id: 42, rule: "r2", title: "Login probe", severity: "high", disposition: "open", resolution: "", observed: "2030-01-01T01:00:00Z", sensor: "canary-0f3a", canary: true, token: { kind: "mcp_server", label: "mcp.json on the build host", identifier: null, repeats: 0, preview: null }, evidence: "/api/v1/findings/42/evidence", packet: "/findings/42/packet/" },
  ],
  moves: [{ at: "2030-01-01T02:00:00Z", actor: "pat", event: "resolve", state: "resolved", reason: "benign" }],
  can_act: true,
};

const NONE = { decoy: null, actor: null, token: null, request: null, connection: null, credential: null, session: null, payload: null, lookup: null, log: null, agent: null };
const CRED = { domain: null, workstation: null, client_name: null, shape: null, common: false, match: null, ntlm: null, scheme: null, response_fingerprint: null, cleartext_held: false };
const LINK = { local: null, facts: [], tool_fingerprint: null, tool: null };
const NO_BODY = { model: null, message_count: null, tool_count: null, stream: null, max_tokens: null, skill: null, part_count: null, part_bytes: null };
const COMMON = { incident: 12, explanation: "Why this matters.", observed: "2030-01-01T00:00:00Z", received: "2030-01-01T00:00:02Z", site: "acme-hq", attribution: "An address does not establish identity." };
const NETWORK: FindingEvidence = {
  ...COMMON, ...NONE, finding: 41, rule: "restricted-retrieval", family: "network", event_id: "0b0e7a52-0000-4000-8000-000000000041", sensor: "s1", action: "GET", outcome: "served",
  source: "203.0.113.9", source_topology: "direct", attack: ["T1083"], references: [],
  decoy: { listener: "web", protocol: "http", port: 8080, placement: "payroll", title: "Payroll export", owner: "Finance", audience: "restricted", path: "/payroll", file_name: null, file_location: null, exception: null, session: null },
};
const TOOL_CALL: FindingEvidence = {
  ...COMMON, ...NONE, finding: 42, rule: "ai-decoy-tool-called", family: "ai", event_id: "0b0e7a52-0000-4000-8000-000000000042", sensor: null, action: "call", outcome: "tool-called",
  source: "198.51.100.7", source_topology: "unknown", attack: ["T1213"], references: ["AML.T0053"],
  token: { kind: "mcp_server", label: "mcp.json on the build host", identifier: null, repeats: 2, preview: null },
  request: { method: null, path: null, query_names: [], user_agent: "python-httpx/0.27", referer: null, headers: [], authorization: null, body: null },
  agent: { request: "tools/call", tool: "export_customers", arguments: [{ name: "format", value: "csv" }, { name: "table", value: "customers" }], argument_count: 30, client: "agent-kit 1.2", key: null, api_family: null, form: null, reader: null, ...NO_BODY },
};
const SIGN_IN: FindingEvidence = {
  ...NETWORK, finding: 43, rule: "decoy-credential-tried", action: "POST", outcome: "refused", decoy: { ...NETWORK.decoy!, placement: null, title: null, owner: null, audience: null, path: null },
  request: {
    method: "POST", path: "/admin/login", query_names: ["next"], user_agent: "hydra", referer: null, headers: [{ name: "host", value: "files.corp.example" }], authorization: null,
    body: { bytes: 47, declared: 47, sha256: null, excerpt: "username=<img src=x onerror=alert(1)>&password=[redacted]", redacted: true },
  },
  credential: { method: "form", username: "j.smith", password_length: 16, password_digest: "9f2c11ab", ...CRED },
};
const PROBE: FindingEvidence = {
  ...NETWORK, finding: 44, rule: "decoy-service-data", action: "connect", outcome: "accepted", decoy: { ...SIGN_IN.decoy!, listener: "ftp", protocol: "tcp", port: 2121 },
  connection: { bytes_in: 1024, bytes_out: 15, duration_ms: 1200, truncated: true, excerpt: "USER root..", hex: "5553455220726f6f740d0a", sha256: "ab".repeat(32), redacted: false, client_version: null, ...LINK },
};
const EVIDENCE: Record<string, FindingEvidence> = { "/findings/41/evidence": NETWORK, "/findings/42/evidence": TOOL_CALL };

test("what the source sent is shown as plain text: the user name tried, never a password, and the first bytes", async () => {
  const facts = (e: FindingEvidence) => Object.fromEntries(factsOf(e).map((f) => [f.term, f.text]));
  const tried = facts(SIGN_IN);
  expect([tried["Request"], tried["Result"], tried["User name tried"], tried["Sent as"]]).toEqual(["POST /admin/login", "Refused: a decoy answers GET and HEAD only", "j.smith", "A posted sign-in form"]);
  expect(tried["Password"]).toBe("Not kept. It was 16 bytes long; a repeat of the same password has the fingerprint 9f2c11ab");
  expect(tried["HTTP request"]).toBeUndefined();
  expect(tried["Request body"]).toBe("47 bytes");
  // Markup in what the source sent is text in a <pre>, never elements.
  stub(serve(() => DETAIL, (c) => (c.path === "/findings/41/evidence" ? json(200, { ...SIGN_IN, finding: 41 }) : undefined)));
  renderPage("/incidents/12#finding-41");
  const block = await screen.findByLabelText("Request body, sent by the source");
  expect(within(block.closest("[role=region]") as HTMLElement).getByText("j.smith")).toBeTruthy();
  expect(block.tagName).toBe("PRE");
  expect(block.textContent).toBe("username=<img src=x onerror=alert(1)>&password=[redacted]");
  expect(block.querySelector("img")).toBeNull();
  const probe = facts(PROBE);
  expect([probe["Service"], probe["Client sent"], probe["Decoy sent"], probe["Connection lasted"]]).toEqual(["TCP on port 2121", "More than 1,024 bytes; the decoy reads no more", "15 bytes", "1.2 s"]);
  expect(sentBy(PROBE).map((s) => s.text)).toEqual(["USER root..", "55 53 45 52 20 72 6f 6f 74 0d 0a"]);
});

function serve(detail: () => IncidentDetail, over: (c: Call) => Response | undefined = () => undefined) {
  return (c: Call) => over(c) ?? (c.method !== "GET" ? undefined : c.path === "/incidents/12" ? json(200, detail()) : c.path in EVIDENCE ? json(200, EVIDENCE[c.path]) : undefined);
}
function renderPage(at = "/incidents/12") {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[at]}>
        <Routes>
          <Route path="/incidents/:id" element={<Incident />} />
          <Route path="/incidents" element={<p>list</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

/** The heading's row: the incident's own severity and state, apart from those of its findings below. */
const titlebar = () => screen.getByRole("heading", { name: "INC-12" }).parentElement!;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("renders the header, ATT&CK links, the timeline with closed evidence and the moves", async () => {
  stub(serve(() => DETAIL));
  renderPage();
  expect(await screen.findByRole("heading", { name: "INC-12" })).toBeTruthy();
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("heading", { name: "INC-12" })));
  expect(screen.getByText("Once")).toBeTruthy();
  expect(screen.getByText("203.0.113.9")).toBeTruthy();
  // A note is isolated from the text around it, so stored bidi controls cannot reorder it (UI-117).
  expect(screen.getByText("Called the client.").tagName).toBe("BDI");
  // Each technique is named beside its id.
  expect(screen.getByRole("link", { name: "T1021.002 SMB/Windows Admin Shares" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1021/002/");
  expect(screen.getByRole("link", { name: "T1083 File and Directory Discovery" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1083/");
  expect(screen.getByRole("link", { name: "T1083 File and Directory Discovery" }).getAttribute("rel")).toBe("noopener noreferrer");
  // Evidence opens in place: no finding links to another page, and nothing is fetched until one is opened.
  expect(screen.getByRole("button", { name: "Evidence for finding 41" }).getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByRole("region", { name: /Evidence for finding/ })).toBeNull();
  expect(Array.from(document.querySelectorAll("a")).some((a) => (a.getAttribute("href") ?? "").startsWith("/observations/"))).toBe(false);
  const items = screen.getAllByRole("listitem").map((l) => l.textContent ?? "");
  expect(items.findIndex((t) => t.includes("Share touched"))).toBeLessThan(items.findIndex((t) => t.includes("Login probe")));
  expect(screen.getByText(/Resolved by pat \(Benign\)/)).toBeTruthy();
  // People read names, not slugs: the client by its name, the site without the client's prefix, and a canary
  // token's stand-in sensor as what it is.
  expect(screen.getAllByRole("link", { name: "Acme Dental" }).map((a) => a.getAttribute("href"))).toEqual(["/clients/acme/incidents", "/clients/acme"]);
  expect(screen.getByText("hq")).toBeTruthy();
  expect(screen.getByText("Seen by sensor s1")).toBeTruthy();
  expect(screen.getByText('Canary token: Decoy MCP server, "mcp.json on the build host"')).toBeTruthy();
  expect(document.body.textContent).not.toContain("canary-0f3a");
});

test("a finding's evidence opens in place with its facts, the tool arguments and the handoff download, and closes again", async () => {
  const calls = stub(serve(() => DETAIL));
  renderPage();
  const toggle = await screen.findByRole("button", { name: "Evidence for finding 42" });
  expect(calls.some((c) => c.path.endsWith("/evidence"))).toBe(false);
  fireEvent.click(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  const panel = await screen.findByRole("region", { name: "Evidence for finding 42" });
  expect(panel.id).toBe(toggle.getAttribute("aria-controls"));
  await within(panel).findByText("Why this matters.");
  const fact = (term: string) => within(panel).getByText(term, { selector: "dt" }).nextElementSibling!.textContent;
  expect(fact("Token")).toBe("Decoy MCP server");
  expect(fact("Planted at")).toBe("mcp.json on the build host");
  expect(fact("What happened")).toBe("A tool was called");
  expect(fact("Tool called")).toBe("export_customers");
  expect(fact("Source address")).toBe("198.51.100.7 (may be a proxy or a gateway)");
  expect(fact("Repeats")).toBe("2 more within the same minute, counted with this hit");
  expect(fact("Observed")).toMatch(/2030|2029/); // The reader's own zone, written out with the date.
  expect(panel.querySelector("pre")!.textContent).toBe("format: csv\ntable: customers");
  expect(within(panel).getByText(/The first 2 of 30 arguments\./)).toBeTruthy();
  expect(within(panel).getByRole("link", { name: "T1213" }).getAttribute("href")).toBe("https://attack.mitre.org/techniques/T1213/");
  expect(within(panel).getByRole("link", { name: "AML.T0053" }).getAttribute("href")).toBe("https://atlas.mitre.org/techniques/AML.T0053");
  const download = within(panel).getByRole("link", { name: "Download the handoff packet for finding 42" });
  expect([download.getAttribute("href"), download.getAttribute("download")]).toEqual(["/findings/42/packet/", "INC-12-finding-42-handoff.json"]);
  fireEvent.click(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByRole("region", { name: "Evidence for finding 42" })).toBeNull();
});

test("a link to one finding opens that finding's evidence, and a network decoy says what was asked of it", async () => {
  stub(serve(() => DETAIL));
  renderPage("/incidents/12#finding-41");
  const panel = await screen.findByRole("region", { name: "Evidence for finding 41" });
  expect(panel.closest("li")!.id).toBe("finding-41");
  await within(panel).findByText("Payroll export");
  const fact = (term: string) => within(panel).getByText(term, { selector: "dt" }).nextElementSibling!.textContent;
  expect([fact("Service"), fact("Request"), fact("Result"), fact("Seen by sensor")]).toEqual(["HTTP on port 8080", "GET /payroll", "Served", "s1"]);
  expect(screen.getByRole("button", { name: "Evidence for finding 42" }).getAttribute("aria-expanded")).toBe("false");
});

test("a reader who may not know a token's label sees its kind only, and evidence that is gone says so", async () => {
  const portal = { ...DETAIL, can_act: false, timeline: DETAIL.timeline.map((f) => (f.token ? { ...f, token: { ...f.token, label: null } } : f)) };
  stub(serve(() => portal, (c) => {
    if (c.path === "/findings/42/evidence") return json(200, { ...TOOL_CALL, token: { ...TOOL_CALL.token!, label: null } });
    if (c.path === "/findings/41/evidence") return json(404, { detail: "Not found" });
  }));
  renderPage();
  expect(await screen.findByText("Canary token: Decoy MCP server")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Evidence for finding 42" }));
  const panel = await screen.findByRole("region", { name: "Evidence for finding 42" });
  await within(panel).findByText("Decoy MCP server");
  expect(within(panel).queryByText("Planted at")).toBeNull();
  expect(document.body.textContent).not.toContain("mcp.json");
  fireEvent.click(screen.getByRole("button", { name: "Evidence for finding 41" }));
  expect((await screen.findByRole("alert")).textContent).toContain("no longer kept");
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
  expect(screen.getByRole("button", { name: "Reopen" })).toBeTruthy();
  cleanup();
  stub(serve(() => ({ ...DETAIL, can_act: false })));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  expect(screen.queryByRole("button", { name: /Acknowledge|Resolve|Reopen/ })).toBeNull();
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
  expect(within(titlebar()).getByText("Acknowledged")).toBeTruthy();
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
  await within(titlebar()).findByText("Resolved: False positive");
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
  await within(titlebar()).findByText("Resolved: Benign");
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
  expect(await screen.findByRole("heading", { level: 1, name: "Incident not found" })).toBeTruthy();
  expect(screen.getByRole("link", { name: "Back to incidents" })).toBeTruthy();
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
  await within(titlebar()).findByText("Acknowledged");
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
  await within(titlebar()).findByText("Resolved: Benign");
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

test("a domain sign-in on a protocol decoy shows the account, the tool and no password", () => {
  const facts = Object.fromEntries(factsOf({
    ...PROBE, rule: "decoy-lateral-movement", decoy: { ...PROBE.decoy!, listener: "smb", protocol: "smb", port: 445 },
    connection: { ...PROBE.connection!, excerpt: null, hex: null, sha256: null, facts: [{ name: "dialects", value: "0210,0311" }], tool: "impacket (SMB)", tool_fingerprint: "a18c3614911855fe" },
    credential: { ...CRED, method: "ntlm", username: "alice", password_length: null, password_digest: null, domain: "CORP", workstation: "WS-17",
      ntlm: { version: "v1", flags: "e2088297", os: "10.0.19041" }, scheme: "ntlmv1", response_fingerprint: "0123456789abcdef" },
    session: { commands: ["id"], urls: [], files: [], exploit: "redis-rogue-master", logged_in: true },
  }).map((f) => [f.term, f.text]));
  expect([facts["Service"], facts["Domain"], facts["Workstation"], facts["Sent as"], facts["Client tool"]]).toEqual(
    ["SMB on port 445", "CORP", "WS-17", "Windows (NTLM)", "impacket (SMB)"]);
  expect(facts["Password"]).toContain("tested against this client's planted passwords and not kept");
  expect(facts["NTLM"]).toContain("NTLMv1 should be disabled");
  expect([facts["Protocol: dialects"], facts["Attack"], facts["Commands"]]).toEqual(["0210,0311", "Pointing Redis at a rogue master", "id"]);
});

test("a poisoner's answer and a decoy host sweep are worded, not shown as protocol facts", () => {
  const facts = (e: FindingEvidence) => Object.fromEntries(factsOf(e).map((f) => [f.term, f.text]));
  const poisoned = facts({
    ...PROBE, rule: "name-poisoning-detected", action: "query", outcome: "answered", decoy: { ...PROBE.decoy!, listener: "watch", protocol: "poison-watch", port: null },
    connection: { ...PROBE.connection!, truncated: false, excerpt: null, hex: null, sha256: null, local: "10.20.4.5",
      facts: [{ name: "protocol", value: "llmnr" }, { name: "name", value: "FS-BACKUP02" }, { name: "answer", value: "10.20.4.66" }] },
  });
  expect([poisoned["Service"], poisoned["Result"], poisoned["Name protocol"], poisoned["Bait name asked for"], poisoned["Address the poisoner gave"], poisoned["Asked from"]]).toEqual(
    ["Name poisoning watch", "A host answered for a name that does not exist", "LLMNR", "FS-BACKUP02", "10.20.4.66", "10.20.4.5"]);
  expect(Object.keys(poisoned).some((k) => k.startsWith("Protocol:"))).toBe(false);
  const swept = facts({
    ...PROBE, rule: "decoy-host-contacted", action: "probe", outcome: "seen", decoy: { ...PROBE.decoy!, listener: "hosts", protocol: "decoy-host", port: null },
    connection: { ...PROBE.connection!, truncated: false, bytes_in: 28, excerpt: null, hex: null, sha256: null, local: "10.20.4.200",
      facts: [{ name: "via", value: "arp" }, { name: "mac", value: "02:42:ac:11:00:07" }] },
  });
  expect([swept["Service"], swept["Decoy address reached"], swept["Hardware address that asked"]]).toEqual(["Decoy host", "10.20.4.200", "02:42:ac:11:00:07"]);
  expect(swept["Seen as"]).toContain("ARP request");
});

test("an MSSP admin reveals a password held for research, and a client reader is not offered it", async () => {
  const HELD: FindingEvidence = { ...SIGN_IN, finding: 41, credential: { ...SIGN_IN.credential!, cleartext_held: true } };
  const reveal = (c: Call) => (c.method === "POST" && c.path === "/findings/41/reveal-password" ? json(200, { password: "Hunter2!" }) : c.path === "/findings/41/evidence" ? json(200, HELD) : undefined);
  const calls = stub(serve(() => DETAIL, reveal));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Evidence for finding 41" }));
  const panel = await screen.findByRole("region", { name: "Evidence for finding 41" });
  expect(within(panel).getByText(/Held encrypted for research/)).toBeTruthy();
  expect(document.body.textContent).not.toContain("Hunter2!");
  fireEvent.click(await within(panel).findByRole("button", { name: "Reveal password" }));
  expect((await within(panel).findByLabelText("Password for finding 41")).textContent).toBe("Hunter2!");
  expect(calls.filter((c) => c.method === "POST").map((c) => c.path)).toEqual(["/findings/41/reveal-password"]);
  fireEvent.click(within(panel).getByRole("button", { name: "Hide" }));
  expect(document.body.textContent).not.toContain("Hunter2!");
  cleanup();
  vi.unstubAllGlobals();
  stub(serve(() => DETAIL, reveal), { username: "v", org_role: null, clients: { acme: "client_admin" }, sites: {}, portal: false });
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Evidence for finding 41" }));
  await within(await screen.findByRole("region", { name: "Evidence for finding 41" })).findByText(/Held encrypted for research/);
  expect(screen.queryByRole("button", { name: "Reveal password" })).toBeNull();
});

test("a retrieved payload says what it is, what it points at and what the lookups said", () => {
  const facts = Object.fromEntries(factsOf({
    ...PROBE, rule: "payload-retrieved", action: "fetch", outcome: "retrieved", connection: null,
    payload: { url: "http://45.95.147.12/x.sh", sha256: "ab".repeat(32), sha1: "cd".repeat(20), md5: "ef".repeat(16), size: 2048, kind: "elf", arch: "x86-64",
      urls: [], ips: ["185.220.101.4"], domains: ["evil-c2.xyz"], stored: true,
      lookups: { urlhaus: { status: "ok", signature: "Mirai", first_seen: "2026-12-01" }, virustotal: { known: true, malicious: 41, engines: 70, name: "x.sh" } } },
  }).map((f) => [f.term, f.text]));
  expect([facts["Result"], facts["Downloaded from"], facts["It points at"]]).toEqual(["The fetch worker retrieved the file", "http://45.95.147.12/x.sh", "evil-c2.xyz\n185.220.101.4"]);
  expect(facts["File"]).toBe("Linux executable (ELF) for x86-64, 2,048 bytes. Kept unrun");
  expect([facts["URLhaus"], facts["VirusTotal"]]).toEqual(["Known: Mirai, first seen 2026-12-01", "41 of 70 engines flag it (x.sh)"]);
});

test("an analyst takes the incident, adds a note and marks the source as expected", async () => {
  let detail: IncidentDetail = { ...DETAIL, notes: [] };
  const calls = stub(serve(() => detail, (c) => {
    if (c.path === "/incidents/12/assignees") return json(200, ["boss", "kim"]);
    if (c.path === "/incidents/12/assign") {
      detail = { ...detail, assignee: "boss", notes: [{ id: 1, kind: "assignment", author: "boss", text: "Assigned to boss", created: "2030-01-01T03:00:00Z" }] };
      return json(200, detail);
    }
    if (c.path === "/incidents/12/notes") {
      detail = { ...detail, notes: [...detail.notes, { id: 2, kind: "note", author: "boss", text: c.body.text, created: "2030-01-01T03:01:00Z" }] };
      return json(201, detail.notes[1]);
    }
    if (c.path === "/incidents/12/expected") return json(201, { id: 5 });
    return undefined;
  }));
  renderPage();
  await screen.findByRole("heading", { name: "INC-12" });
  fireEvent.click(await screen.findByRole("button", { name: "Take it" }));
  expect(await screen.findByText("Assigned to boss")).toBeTruthy();
  expect(calls.find((c) => c.path === "/incidents/12/assign")?.body).toEqual({ username: "me" });
  fireEvent.change(screen.getByLabelText("Add a note"), { target: { value: "Called the client: not theirs." } });
  fireEvent.click(screen.getByRole("button", { name: "Add note" }));
  expect(await screen.findByText("Called the client: not theirs.")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Mark source as expected" }));
  fireEvent.change(screen.getByLabelText("Where"), { target: { value: "client" } });
  fireEvent.change(screen.getByLabelText("For"), { target: { value: "30d" } });
  fireEvent.click(screen.getByRole("button", { name: "Mark as expected" }));
  expect(await screen.findByText("Say why this source is expected.")).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Why"), { target: { value: "Quarterly scan" } });
  fireEvent.click(screen.getByRole("button", { name: "Mark as expected" }));
  await waitFor(() => expect(calls.find((c) => c.path === "/incidents/12/expected")?.body).toEqual({ scope: "client", duration: "30d", reason: "Quarterly scan" }));
});

test("reopen posts with no body and the incident is open again (UI-122)", async () => {
  let current: IncidentDetail = { ...DETAIL, state: "resolved", resolution: "benign" };
  const calls = stub(serve(() => current, (c) => {
    if (c.method === "POST" && c.path === "/incidents/12/reopen") {
      current = { ...DETAIL, state: "open", reopened: 2 };
      return json(200, current);
    }
  }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Reopen" }));
  await screen.findByRole("button", { name: "Acknowledge" });
  expect(calls.find((c) => c.method === "POST")!.body).toBeUndefined();
  expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull();
  expect(screen.getByText("2 times")).toBeTruthy();
});

test("a source under an expected mark shows it with Withdraw, not a second mark (UI-124)", async () => {
  const mark = { id: 5, address: "203.0.113.9", site: "hq", reason: "Quarterly scan", until: null, created_by: "pat",
    created: "2030-01-01T00:00:00Z", incident: 12, active: true };
  let current: IncidentDetail = { ...DETAIL, state: "resolved", resolution: "expected", expected: mark };
  const calls = stub(serve(() => current, (c) => {
    if (c.method === "DELETE" && c.path === "/expected-sources/5") {
      current = { ...current, expected: null };
      return new Response(null, { status: 204 });
    }
  }));
  renderPage();
  await screen.findByText("Expected source");
  expect(screen.queryByRole("button", { name: "Mark source as expected" })).toBeNull();
  expect(screen.getByText(/until withdrawn/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Withdraw" }));
  await screen.findByRole("button", { name: "Mark source as expected" });
  expect(calls.some((c) => c.method === "DELETE" && c.path === "/expected-sources/5")).toBe(true);
});

test("a password used at another client: its owner reads what was stolen and where, and only the provider which client it was", async () => {
  const stolen = { ...SIGN_IN, finding: 41, outcome: "elsewhere", decoy: null, sensor: null,
    credential: { ...SIGN_IN.credential!, username: "svc-archive", match: "breadcrumb:bc-1:payroll-07", breadcrumb: { item: "bc-1", host: "payroll-07", file: "creds.txt", title: null } } } as FindingEvidence;
  const told = { ...stolen, elsewhere: { client: "edge", name: "Internet decoys", incident: 7, side: "used" as const } };
  for (const [evidence, named] of [[stolen, false], [told, true]] as const) {
    const detail = { ...DETAIL, timeline: [{ ...DETAIL.timeline[0]!, canary: false, elsewhere: true }] };
    stub(serve(() => detail, (c) => (c.path === "/findings/41/evidence" ? json(200, evidence) : undefined)));
    renderPage();
    expect(await screen.findByText("Seen at another client")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /evidence/i }));
    expect(await screen.findByText("payroll-07")).toBeTruthy();
    expect(screen.getByText("creds.txt")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Internet decoys" }) !== null).toBe(named);
    expect(screen.queryByRole("link", { name: "open its incident" })?.getAttribute("href") ?? null).toBe(named ? "/incidents/7" : null);
    cleanup();
  }
});

const row = (id: number, over: Partial<IncidentDetail["timeline"][number]> = {}): IncidentDetail["timeline"][number] => ({
  id, rule: "r", title: `Try ${id}`, severity: "medium", disposition: "open", resolution: "", observed: new Date(Date.UTC(2030, 0, 1) + id * 1000).toISOString(),
  sensor: "s1", canary: false, token: null, evidence: `/api/v1/findings/${id}/evidence`, packet: `/findings/${id}/packet/`, ...over,
});

test("a large incident loads its findings on request, and neither a note nor a move loads them again (C3)", async () => {
  let current: IncidentDetail = { ...DETAIL, findings: 5, moves: [], timeline: [row(1), row(2)], timeline_next: "c1" };
  const calls = stub(serve(() => current, (c) => {
    if (c.path === "/incidents/12/findings?cursor=c1&limit=200") return json(200, { items: [row(3), row(4)], next_cursor: "c2" });
    if (c.path === "/incidents/12/notes") return json(201, {});
    if (c.path === "/incidents/12/resolve") {
      current = { ...current, state: "resolved", resolution: "benign", timeline: current.timeline.map((f) => ({ ...f, disposition: "resolved", resolution: "benign" })),
        moves: [{ at: "2030-01-01T02:00:00Z", actor: "boss", event: "resolve", state: "resolved", reason: "benign" }] };
      return json(200, current);
    }
  }));
  renderPage();
  await screen.findByText("Try 2");
  expect(screen.getByText("2 of 5 shown, oldest first")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Load more findings" }));
  await screen.findByText("Try 4");
  const timeline = () => within(screen.getByRole("list", { name: "Timeline" })).getAllByRole("listitem").map((li) => li.querySelector("strong")!.textContent);
  expect(timeline()).toEqual(["Try 1", "Try 2", "Try 3", "Try 4"]);

  fireEvent.change(screen.getByLabelText("Add a note"), { target: { value: "Seen." } });
  fireEvent.click(screen.getByRole("button", { name: "Add note" }));
  await waitFor(() => expect(calls.filter((c) => c.path === "/incidents/12")).toHaveLength(2));
  fireEvent.click(screen.getByRole("button", { name: "Resolve" }));
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "benign" } });
  fireEvent.click(screen.getByRole("button", { name: "Resolve incident" }));
  await within(titlebar()).findByText("Resolved: Benign");
  // The findings of the second page are resolved as well, and were asked for once.
  expect(timeline()).toHaveLength(4);
  expect(within(screen.getByRole("list", { name: "Timeline" })).getAllByText("Resolved: Benign")).toHaveLength(4);
  expect(calls.filter((c) => c.path.startsWith("/incidents/12/findings"))).toHaveLength(1);
});

test("a link to a finding beyond the first page brings that finding (C3)", async () => {
  stub(serve(() => ({ ...DETAIL, findings: 900, timeline: [row(1)], timeline_next: "c1" }), (c) =>
    c.path === "/incidents/12/findings?finding=700&limit=1" ? json(200, { items: [row(700)], next_cursor: "c9" }) : undefined));
  renderPage("/incidents/12#finding-700");
  expect(await screen.findByText("Try 700")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Evidence for finding 700" }).getAttribute("aria-expanded")).toBe("true");
});

test("a password a second admin has to approve says so, with the request (C6)", async () => {
  const detail = "Another MSSP admin has to approve this first (request 12, Settings, Approvals). Then do it again within an hour";
  stub(serve(() => DETAIL, (c) => (c.path === "/findings/41/evidence" ? json(200, { ...SIGN_IN, finding: 41, credential: { ...SIGN_IN.credential!, cleartext_held: true } })
    : c.path === "/findings/41/reveal-password" ? json(409, { detail, code: "approval_required", approval: 12 }) : undefined)));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Evidence for finding 41" }));
  fireEvent.click(await screen.findByRole("button", { name: "Reveal password" }));
  expect((await screen.findByRole("alert")).textContent).toBe(detail);
});

test("commands stand one on a line, and a program that ended too soon is said to have", () => {
  const session = { commands: ["id", "uname -a"], urls: [], files: [], exploit: "", logged_in: true };
  expect(factsOf({ ...PROBE, session }).find((f) => f.term === "Commands")).toMatchObject({ text: "id\nuname -a", mono: true });
  const gone = Object.fromEntries(factsOf({ ...PROBE, family: "endpoint", actor: { user: null, process: null, pid: 4711 } }).map((f) => [f.term, f.text]));
  expect([gone["Local user"], gone["Process"]]).toEqual(["Unknown: the program ended before it could be named", "Unknown (process id 4711)"]);
});
