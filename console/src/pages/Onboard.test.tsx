import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { json, stub, type Call } from "../test/stub";
import { Onboard } from "./Onboard";

const CLIENT = { slug: "acme", name: "Acme Corp", archived: false, sites: 0, open_findings: 0, open_incidents: 0, coverage: 25 };
const ITEMS = [
  { id: "payroll", surface: "network", title: "Payroll summary", path: "/finance/payroll", text: "Quarterly payroll notes.", audience: "restricted" },
  { id: "vpn", surface: "network", title: "VPN guide", path: "/it/vpn", text: "How to connect.", audience: "public" },
  { id: "keys", surface: "network", title: "Key rotation", path: "/it/keys", text: "Rotate every 90 days.", audience: "restricted" },
];
const COVERAGE = [
  { surface: "network", status: "available" },
  { surface: "endpoint", status: "available" },
];
const STORED = { industry: "healthcare", size: "11-50", environment: ["m365"] };
const PLAN = { items: ITEMS, coverage: COVERAGE, saved: false };
const KIT = {
  site: "acme-hq",
  sensor: "acme-hq-net",
  files: { "sensor.toml": "name = 'x'", "sensor.key": "SECRETKEY123" },
  command: "docker run --rm sensor-image acme",
  try_path: "/finance/payroll",
};
const SENSOR = { name: "acme-hq-net", client: "acme", site: "acme-hq", group: "g", seen: null, retired: false, healthy: true };

function Where() {
  const l = useLocation();
  return <p data-testid="where">{l.pathname + l.search}</p>;
}

function renderAt(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Where />
        <Routes>
          <Route path="/clients/new" element={<Onboard />} />
          <Route path="/clients/:slug/onboard" element={<Onboard />} />
          <Route path="/clients/:slug" element={<p>client page</p>} />
          <Route path="/" element={<p>dashboard</p>} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

/** Server answers for a client in a given state; `over` answers first. */
function server(over: (c: Call) => Response | undefined = () => undefined, state: { client?: object; plan?: object; sensors?: object[]; profile?: object | null } = {}) {
  return (c: Call) => {
    const r = over(c);
    if (r) return r;
    if (c.path === "/clients/acme" && c.method === "GET") return json(200, state.client ?? CLIENT);
    if (c.path === "/clients/acme/profile" && c.method === "GET") return json(200, state.profile === undefined ? STORED : state.profile);
    if (c.path === "/clients/acme/plan" && c.method === "GET") return json(200, state.plan ?? PLAN);
    if (c.path === "/clients/acme/sites") return json(200, []);
    if (c.path.startsWith("/sensors")) return json(200, state.sensors ?? []);
  };
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  URL.createObjectURL = vi.fn(() => "blob:fake");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("resume: a client without a profile starts at the profile step", async () => {
  stub(server(undefined, { client: { ...CLIENT, coverage: 25 }, profile: null }));
  renderAt("/clients/acme/onboard");
  expect(await screen.findByRole("heading", { name: /Describe/ })).toBeTruthy();
  expect(screen.queryByLabelText("Slug")).toBeNull();
});

test("resume: a client with a profile starts at the install step, with the suggested decoys listed", async () => {
  const calls = stub(server());
  renderAt("/clients/acme/onboard");
  expect(await screen.findByRole("heading", { name: "Install on a machine" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Suggested decoys: 3 pages on port 18721" })).toBeTruthy();
  expect(screen.getByText("Payroll summary, VPN guide, Key rotation")).toBeTruthy();
  expect(calls.some((c) => c.method !== "GET")).toBe(false); // Looking at it saves nothing.
  // Editing them is a detour that comes back here.
  fireEvent.click(screen.getByRole("button", { name: "Review the decoys" }));
  expect(screen.getByDisplayValue("Payroll summary")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect(screen.getByRole("heading", { name: "Install on a machine" })).toBeTruthy();
});

test("resume: ?step is only a hint", async () => {
  stub(server(undefined, { plan: { ...PLAN, saved: true } }));
  renderAt("/clients/acme/onboard?step=profile");
  expect(await screen.findByRole("group", { name: "How do you want to install it?" })).toBeTruthy();
  cleanup();
  stub(server(undefined, { client: { ...CLIENT, coverage: 25 }, profile: null }));
  renderAt("/clients/acme/onboard?step=kit");
  expect(await screen.findByRole("heading", { name: /Describe/ })).toBeTruthy();
});

test("the identifier is made from the name and is a line to read until it needs changing; a bad one is refused before any request", async () => {
  const calls = stub(server());
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme & Sons, Inc." } });
  expect(screen.getByText("acme-sons-inc")).toBeTruthy();
  expect(screen.queryByLabelText("Identifier")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Change identifier" }));
  expect((screen.getByLabelText("Identifier") as HTMLInputElement).value).toBe("acme-sons-inc");
  fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "1-bad" } });
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Acme Sons" } });
  expect((screen.getByLabelText("Identifier") as HTMLInputElement).value).toBe("1-bad");
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "legal" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "11-50" } });
  fireEvent.click(screen.getByRole("button", { name: "Add client" }));
  expect(await screen.findByText(/starting with a letter/)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("Identifier"));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("a name no identifier can be made from asks for one", async () => {
  stub(server());
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "\u0639\u064a\u0627\u062f\u0629" } });
  expect(screen.getByLabelText("Identifier")).toBeTruthy();
});

test("creating a client posts name, slug and profile, then moves to the resumable route", async () => {
  let created = false;
  const calls = stub(
    server((c) => {
      if (c.method === "POST" && c.path === "/clients") {
        created = true;
        return json(201, { ...CLIENT, name: "Acme Corp", coverage: 25 });
      }
      if (c.path === "/clients/acme" && !created) return json(404, { detail: "Not found" });
    }),
  );
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme Corp" } });
  fireEvent.click(screen.getByRole("button", { name: "Change identifier" }));
  fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "acme" } });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "finance" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "51-250" } });
  fireEvent.click(screen.getByLabelText("Microsoft 365"));
  fireEvent.click(screen.getByLabelText("Windows Active Directory"));
  fireEvent.click(screen.getByRole("button", { name: "Add client" }));
  await screen.findByRole("heading", { name: "Install on a machine" });
  const post = calls.find((c) => c.method === "POST" && c.path === "/clients")!;
  expect(post.body).toEqual({ slug: "acme", name: "Acme Corp", profile: { industry: "finance", size: "51-250", environment: ["windows-ad", "m365"] } });
});

test("a failed creation shows the API's words and keeps the form", async () => {
  stub(server((c) => (c.method === "POST" ? json(400, { detail: "Client name is not available" }) : undefined)));
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme Corp" } });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "finance" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "51-250" } });
  fireEvent.click(screen.getByRole("button", { name: "Add client" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Client name is not available");
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Acme Corp");
});

test("an existing client without a profile updates it with PUT and moves to the install step", async () => {
  const calls = stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/profile" ? json(200, { industry: "healthcare", size: "1-10", environment: [] }) : undefined), { client: { ...CLIENT, coverage: 25 }, profile: null }));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /Describe/ });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "healthcare" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "1-10" } });
  fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
  await screen.findByRole("heading", { name: "Install on a machine" });
  expect(calls.find((c) => c.method === "PUT")).toMatchObject({ path: "/clients/acme/profile", body: { industry: "healthcare", size: "1-10", environment: [] } });
});

test("plan: edit, remove one item, save sends exactly the edited items", async () => {
  const calls = stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(200, { ...PLAN, saved: true }) : undefined)));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  expect(screen.getByRole("heading", { name: "Restricted documents" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Public documents" })).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "Payroll 2026" } });
  fireEvent.change(screen.getByLabelText("Text of vpn"), { target: { value: "New VPN text." } });
  fireEvent.click(screen.getByLabelText("Include keys"));
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  await screen.findByText("client page");
  const put = calls.find((c) => c.method === "PUT")!;
  expect(put.body).toEqual({
    items: [
      { ...ITEMS[0], title: "Payroll 2026" },
      { ...ITEMS[1], text: "New VPN text." },
    ],
  });
});

test("plan: an empty title is refused in place and removing every item is refused", async () => {
  const calls = stub(server());
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "" } });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  expect(await screen.findByText(/Enter a title/)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("Title of payroll"));
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "P" } });
  for (const id of ["payroll", "vpn", "keys"]) fireEvent.click(screen.getByLabelText(`Include ${id}`));
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  expect(await screen.findByText(/at least one/i)).toBeTruthy();
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("plan: Reset to suggested restores the template", async () => {
  stub(server());
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "Changed" } });
  fireEvent.click(screen.getByLabelText("Include vpn"));
  fireEvent.click(screen.getByRole("button", { name: "Reset to suggested" }));
  expect((screen.getByLabelText("Title of payroll") as HTMLInputElement).value).toBe("Payroll summary");
  expect((screen.getByLabelText("Include vpn") as HTMLInputElement).checked).toBe(true);
});

const FILE_ITEM = { id: "hr-notes", surface: "endpoint", title: "HR notes", filename: "HR notes.docx", location: "documents", text: "Salary bands.", audience: "restricted" };
const WITH_FILE = { plan: { ...PLAN, items: [...ITEMS, FILE_ITEM] } };
const PLAN_PUT = (c: Call) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(200, { ...PLAN, saved: true }) : undefined);

test("plan: items are grouped under Network decoys and Decoy files, with the file's place named", async () => {
  stub(server(undefined, WITH_FILE));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  expect(screen.getByRole("heading", { name: "Network decoys" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Decoy files" })).toBeTruthy();
  expect((screen.getByLabelText("File name of hr-notes") as HTMLInputElement).value).toBe("HR notes.docx");
  expect((screen.getByLabelText("Location of hr-notes") as HTMLSelectElement).selectedOptions[0].textContent).toBe("Public Documents");
  expect(screen.getByText(/in Public Documents/)).toBeTruthy();
});

test("plan: a decoy file is added with title, name, location, audience and text, and saved as an endpoint item", async () => {
  const calls = stub(server(PLAN_PUT));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.change(screen.getByLabelText("Title of file-1"), { target: { value: "Budget" } });
  fireEvent.change(screen.getByLabelText("File name of file-1"), { target: { value: "Budget 2027.xlsx" } });
  fireEvent.change(screen.getByLabelText("Location of file-1"), { target: { value: "shared" } });
  fireEvent.change(screen.getByLabelText("Audience of file-1"), { target: { value: "restricted" } });
  fireEvent.change(screen.getByLabelText("Text of file-1"), { target: { value: "Q1 numbers." } });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  await screen.findByText("client page");
  const items = calls.find((c) => c.method === "PUT")!.body.items;
  expect(items).toHaveLength(4);
  expect(items[3]).toEqual({ id: "file-1", surface: "endpoint", title: "Budget", filename: "Budget 2027.xlsx", location: "shared", audience: "restricted", text: "Q1 numbers." });
});

test.each([
  ["", /Enter a file name/],
  ["a/b.txt", /letters, digits/],
  [".hidden", /starting with a letter/],
  ["a..b.txt", /two dots/],
  ["notes.", /end in a dot or space/],
  ["notes ", /end in a dot or space/],
  ["con", /reserved/],
  ["NUL.txt", /reserved/],
  ["Lpt3.log", /reserved/],
  ["x".repeat(81), /1 to 80/],
])("plan: the file name %j is refused in place before any request", async (name, message) => {
  const calls = stub(server(PLAN_PUT, WITH_FILE));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.change(screen.getByLabelText("File name of hr-notes"), { target: { value: name } });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  expect(await screen.findByText(message)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("File name of hr-notes"));
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("plan: two files with the same name in one location are refused, in another location they are allowed", async () => {
  const calls = stub(server(PLAN_PUT, WITH_FILE));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.change(screen.getByLabelText("Title of file-1"), { target: { value: "Copy" } });
  fireEvent.change(screen.getByLabelText("Text of file-1"), { target: { value: "x" } });
  fireEvent.change(screen.getByLabelText("File name of file-1"), { target: { value: "hr NOTES.docx" } });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  expect(await screen.findByText(/Another file in this location/)).toBeTruthy();
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
  fireEvent.change(screen.getByLabelText("Location of file-1"), { target: { value: "shared" } });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  await screen.findByText("client page");
});

test("plan: a new file can be removed, and its id is not reused", async () => {
  stub(server());
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByRole("button", { name: "Remove file-1" }));
  expect(screen.queryByLabelText("Title of file-1")).toBeNull();
  expect(screen.getByLabelText("Title of file-2")).toBeTruthy();
});

test("plan: the server's 422 message about a file is shown", async () => {
  stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(422, { detail: [{ type: "value_error", loc: ["body", "items", 3], msg: "Value error, file name is reserved on Windows" }] }) : undefined), WITH_FILE));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/reserved on Windows/);
});

test("plan: adding a file focuses its title, and removing one returns focus to the add button", async () => {
  stub(server());
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  expect(document.activeElement).toBe(screen.getByLabelText("Title of file-1"));
  fireEvent.click(screen.getByRole("button", { name: "Remove file-1" }));
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Add a decoy file" }));
});

test("plan: adding is disabled at the server's 20 item cap, with a hint", async () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ ...ITEMS[0], id: `item-${i}`, path: `/p/${i}` }));
  stub(server(undefined, { plan: { ...PLAN, items: many } }));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  expect((screen.getByRole("button", { name: "Add a decoy file" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByText(/at most 20 items/)).toBeTruthy();
});

test("plan: an unchecked invalid file is skipped on save, and a network item's payload carries no file fields", async () => {
  const calls = stub(server(PLAN_PUT));
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByLabelText("Include file-1"));
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  await screen.findByText("client page");
  const items = calls.find((c) => c.method === "PUT")!.body.items;
  expect(items).toHaveLength(3);
  for (const item of items) expect(Object.keys(item)).not.toEqual(expect.arrayContaining(["filename"]));
  expect(items.some((i: object) => "location" in i)).toBe(false);
});

test("plan: the size error is shown in words", async () => {
  stub(
    server((c) =>
      c.method === "PUT" && c.path === "/clients/acme/plan"
        ? json(422, { detail: [{ type: "value_error", loc: ["body"], msg: "Value error, plan is larger than 100000 characters as JSON" }] })
        : undefined,
    ),
  );
  renderAt("/clients/acme/onboard?step=plan");
  await screen.findByRole("heading", { name: "Review the decoys" });
  fireEvent.click(screen.getByRole("button", { name: "Save the decoys" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(/too large/i);
  expect(alert.textContent).toMatch(/100,000/);
  expect(document.activeElement).toBe(alert);
});

const chooseDocker = () => fireEvent.click(screen.getByLabelText("Docker sensor"));
const saved = { plan: { ...PLAN, saved: true } };
const KIT_OK = (c: Call) => (c.method === "POST" && c.path === "/clients/acme/deployment" ? json(201, KIT) : undefined);
const waiting = { status: "waiting", sensor: null, observed: null, finding_id: null };
const fakeClock = () => vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
const settle = (ms = 0) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const AGENT_TOKEN = { token: "SECRETTOKEN", site: "acme-hq", expires: "2030-01-02T00:00:00Z", install: { linux: "curl L | sh", macos: "curl M | sh", windows: { state: "ready", command: "powershell -EncodedCommand W", script: "Write-Host S" } }, install_unavailable: null };
const TOKEN_OK = (c: Call) => (c.method === "POST" && c.path === "/clients/acme/enrollment-tokens" ? json(201, AGENT_TOKEN) : undefined);
const machine = (name: string, reporting: boolean, over: object = {}) => ({ name, client: "acme", site: "acme-hq", group: "agent", seen: "2030-05-05T10:00:00Z", retired: false, healthy: reporting, reporting, agent: { os: "linux" }, ...over });

test("kit: the key is shown once through downloads, never stored, and a double click sends one request", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls = stub(
    server((c) => {
      if (c.method === "POST" && c.path === "/clients/acme/deployment") return json(201, KIT);
    }, saved),
  );
  const real = globalThis.fetch;
  vi.stubGlobal("fetch", async (...a: Parameters<typeof fetch>) => {
    if ((a[1]?.method ?? "GET") === "POST") await gate;
    return real(...a);
  });
  renderAt("/clients/acme/onboard");
  await screen.findByLabelText("Docker sensor");
  chooseDocker();
  const button = await screen.findByRole("button", { name: "Get the deployment kit" });
  expect((screen.getByLabelText("Site name") as HTMLInputElement).value).not.toBe("");
  fireEvent.click(button);
  fireEvent.click(button);
  release();
  expect(await screen.findByDisplayValue(KIT.command)).toBeTruthy();
  expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: expect.any(String) });
  expect(screen.getByText(/shown once/i)).toBeTruthy();
  expect(screen.getByRole("link", { name: /sensor\.toml/ }).getAttribute("download")).toBe("sensor.toml");
  expect(screen.getByRole("link", { name: /sensor\.key/ }).getAttribute("download")).toBe("sensor.key");
    for (const store of [localStorage, sessionStorage]) {
    const dump = JSON.stringify(Object.entries(store));
    expect(dump).not.toContain("SECRETKEY123");
    expect(dump).not.toContain("docker run");
  }
});

test("kit revisit: the key cannot be shown again; a new kit needs a confirmation that says what happens", async () => {
  const calls = stub(
    server((c) => (c.method === "POST" && c.path === "/clients/acme/deployment" ? json(201, KIT) : undefined), { ...saved, sensors: [SENSOR] }),
  );
  renderAt("/clients/acme/onboard");
  await screen.findByLabelText("Docker sensor");
  chooseDocker();
  expect(await screen.findByText(/cannot be shown again/i)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Get the deployment kit" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Generate a new kit" }));
  const dialog = await screen.findByRole("alertdialog");
  expect(dialog.textContent).toMatch(/old key stops working at once/i);
  expect(dialog.textContent).toMatch(/sensor\.key/);
  expect(dialog.textContent).toMatch(/do not run the command again/i);
  expect(calls.some((c) => c.method === "POST")).toBe(false);
  fireEvent.click(within(dialog).getByRole("button", { name: "Generate new kit" }));
  await screen.findByRole("link", { name: /sensor\.key/ });
  expect(calls.find((c) => c.method === "POST")).toMatchObject({ path: "/clients/acme/deployment", body: { site: "hq", replace: true } });
  expect(screen.queryByDisplayValue(KIT.command)).toBeNull();
});

test("kit: an 'Already deployed' answer switches to the cannot-be-shown-again state", async () => {
  stub(server((c) => (c.method === "POST" ? json(400, { detail: "Already deployed; send replace=true to issue a new key" }) : undefined), saved));
  renderAt("/clients/acme/onboard");
  await screen.findByLabelText("Docker sensor");
  chooseDocker();
  fireEvent.click(await screen.findByRole("button", { name: "Get the deployment kit" }));
  expect(await screen.findByText(/cannot be shown again/i)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Generate a new kit" })).toBeTruthy();
});

/** The install step with a server whose sensors and trip answer the test changes as it goes. */
async function installing(over: (c: Call) => Response | undefined = () => undefined, state: Parameters<typeof server>[1] = saved, sensors: object[] = []) {
  fakeClock();
  vi.setSystemTime(new Date("2030-05-05T10:00:00Z"));
  const world = { sensors, trip: waiting as object };
  const calls = stub(server((c) => over(c) ?? TOKEN_OK(c) ?? KIT_OK(c) ?? (c.path.startsWith("/sensors?") ? json(200, world.sensors) : c.path === "/sensors/ws-9/status" ? json(200, { health: { addresses: ["fe80::1", "127.0.0.1", "10.0.0.9"] } }) : c.path.startsWith("/clients/acme/trip-test") ? json(200, world.trip) : undefined), state));
  const view = renderAt("/clients/acme/onboard");
  await settle();
  return { world, calls, view, trips: () => calls.filter((c) => c.path.startsWith("/clients/acme/trip-test")) };
}
const getCommand = async () => { fireEvent.click(screen.getByRole("button", { name: "Get the install command" })); await settle(); };

test("one screen from the command to a passed test: the machine connects, its own address is the one to open, the test passes", async () => {
  const { world, trips } = await installing(undefined, saved, [machine("old-1", true), machine("old-2", false)]);
  expect(screen.getByText(/Already here: old-1, old-2/)).toBeTruthy();
  expect((screen.getByLabelText("Agent") as HTMLInputElement).checked).toBe(true);
  await getCommand();
  expect(screen.getByDisplayValue("curl L | sh")).toBeTruthy();
  expect(screen.getByText("Waiting for the agent to connect")).toBeTruthy(); // Those that were there already do not count.
  expect(screen.queryByText(/18721\/finance/)).toBeNull();

  world.sensors = [...world.sensors, machine("ws-9", true)];
  await settle(3000);
  expect(screen.getByText("Connected:").parentElement!.textContent).toBe("Connected: ws-9");
  expect(screen.getByDisplayValue("http://10.0.0.9:18721/finance/payroll")).toBeTruthy();
  expect(screen.getByDisplayValue("curl L | sh")).toBeTruthy(); // The command stays in view.

  world.trip = { status: "passed", sensor: "ws-9", observed: "2030-05-05T10:00:05Z", finding_id: 4 };
  await settle(3000);
  expect(screen.getByText("Test passed:").parentElement!.textContent).toMatch(/request received from ws-9 at .*It raised a finding\./);
  const asked = trips().length;
  await settle(20000);
  expect(trips()).toHaveLength(asked); // Nothing left to ask.
  fireEvent.click(screen.getByRole("button", { name: "Finish" }));
  expect(screen.getByRole("heading", { name: "Acme Corp is watching" })).toBeTruthy();
  expect(screen.getByText(/Verified: ws-9 reported/)).toBeTruthy();
  expect(screen.getByRole("link", { name: "Open Acme Corp" }).getAttribute("href")).toBe("/clients/acme");
  expect(screen.getByRole("link", { name: "Add another client" }).getAttribute("href")).toBe("/clients/new");
  expect(JSON.stringify(Object.entries(sessionStorage)) + JSON.stringify(Object.entries(localStorage))).not.toContain("SECRETTOKEN");
});

test("the suggested decoys become the client's when they are installed, and not before", async () => {
  const { calls } = await installing((c) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(200, { ...PLAN, saved: true }) : undefined), {});
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
  await getCommand();
  const writes = calls.filter((c) => c.method !== "GET");
  expect(writes.map((c) => `${c.method} ${c.path}`)).toEqual(["PUT /clients/acme/plan", "POST /clients/acme/enrollment-tokens"]);
  expect(writes[0].body).toEqual({ items: ITEMS });
});

test("a plan that cannot be saved makes no command, and says why", async () => {
  const { calls } = await installing((c) => (c.method === "PUT" ? json(400, { detail: "Client is archived" }) : undefined), {});
  await getCommand();
  expect(screen.getByRole("alert").textContent).toContain("Client is archived");
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("a client that has an agent can add another, and is not offered a new key for it", async () => {
  await installing(undefined, saved, [machine("ws-1", true)]);
  expect(screen.getByRole("button", { name: "Get the install command" })).toBeTruthy();
  chooseDocker();
  expect(screen.getByRole("button", { name: "Get the deployment kit" })).toBeTruthy();
  expect(screen.queryByText(/already deployed/)).toBeNull();
});

test("the test uses the first restricted page, never a file or a public one", async () => {
  const { world } = await installing(undefined, { plan: { ...PLAN, items: [FILE_ITEM, ITEMS[1], ITEMS[0]], saved: true } });
  await getCommand();
  world.sensors = [machine("ws-9", true)];
  await settle(3000);
  expect(screen.getByDisplayValue("http://10.0.0.9:18721/finance/payroll")).toBeTruthy();
});

test("an agent that starts with nothing has only to connect", async () => {
  const { world, trips, calls } = await installing(undefined, {});
  fireEvent.change(screen.getByLabelText("Starts with"), { target: { value: "nothing" } });
  await getCommand();
  expect(calls.some((c) => c.method === "PUT")).toBe(false); // Nor does it need the plan.
  expect(trips()).toHaveLength(0);
  expect(screen.queryByText(/touch a decoy/)).toBeNull();
  world.sensors = [machine("ws-9", true)];
  await settle(3000);
  fireEvent.click(screen.getByRole("button", { name: "Finish" }));
  expect(screen.getByRole("heading", { name: "Connected, not tested yet" })).toBeTruthy();
});

test("finishing before anything connects says so, and installing later says that nothing is watched", async () => {
  await installing();
  await getCommand();
  expect(sessionStorage.getItem("df.trip.since.acme")).toBe("2030-05-05T10:00:00.000Z");
  fireEvent.click(screen.getByRole("button", { name: "Finish later" }));
  expect(screen.getByRole("heading", { name: "Acme Corp is added" })).toBeTruthy();
  expect(screen.getByText(/Not yet verified: nothing has connected so far/)).toBeTruthy();
  expect(sessionStorage.getItem("df.trip.since.acme")).toBeNull();
  cleanup();
  await installing();
  fireEvent.click(screen.getByRole("button", { name: "Install later" }));
  await settle();
  expect(screen.getByText(/Nothing is deployed yet, so nothing is watched/)).toBeTruthy();
});

test("the window opens with the command and the page asks every 3 seconds, until it is left", async () => {
  const { trips, view } = await installing();
  await getCommand();
  expect(trips()).toHaveLength(1);
  expect(trips()[0].path).toContain("since=" + encodeURIComponent("2030-05-05T10:00:00.000Z"));
  await settle(3000);
  await settle(3000);
  expect(trips()).toHaveLength(3);
  view.unmount();
  await settle(30000);
  expect(trips()).toHaveLength(3);
});

test("a machine that does not arrive within a minute gets advice", async () => {
  await installing();
  await getCommand();
  expect(screen.queryByText(/Nothing yet/)).toBeNull();
  for (let n = 0; n < 20; n++) await settle(3000);
  expect(screen.getByText(/check that the machine can reach this manager/)).toBeTruthy();
});

test("a failed check is said, and the next good one recovers", async () => {
  let fail = true;
  const { world } = await installing((c) => (fail && c.path.startsWith("/clients/acme/trip-test") ? json(500, { detail: "boom" }) : undefined));
  await getCommand();
  expect(screen.getByText(/last check failed/i)).toBeTruthy();
  fail = false;
  world.trip = { status: "passed", sensor: "ws-9", observed: null, finding_id: null };
  await settle(3000);
  expect(screen.queryByText(/last check failed/i)).toBeNull();
  expect(screen.getByText("Test passed:")).toBeTruthy();
});

test("a Docker sensor is awaited by its name, on the same screen as its kit", async () => {
  const { world } = await installing();
  chooseDocker();
  fireEvent.click(screen.getByRole("button", { name: "Get the deployment kit" }));
  await settle();
  expect(screen.getByDisplayValue(KIT.command)).toBeTruthy();
  world.sensors = [machine("other", true), machine("acme-hq-net", true, { agent: null })];
  await settle(3000);
  expect(screen.getByText("Connected:").parentElement!.textContent).toBe("Connected: acme-hq-net");
  expect(screen.getByText("/finance/payroll")).toBeTruthy(); // It reports no address: the path and the port.
});

test("a running Docker sensor can be tested without a new key; a new key restarts the window", async () => {
  sessionStorage.setItem("df.trip.since.acme", "2030-05-05T09:00:00.000Z");
  const { trips } = await installing(undefined, saved, [SENSOR]);
  chooseDocker();
  fireEvent.click(screen.getByRole("button", { name: "Test the running sensor" }));
  await settle();
  expect(trips()).toHaveLength(1);
  fireEvent.click(screen.getByRole("button", { name: "Install another way, or on another machine" }));
  await settle();
  chooseDocker();
  fireEvent.click(screen.getByRole("button", { name: "Generate a new kit" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Generate new kit" }));
  await settle();
  expect(sessionStorage.getItem("df.trip.since.acme")).toBe("2030-05-05T10:00:00.000Z");
});

test("choosing the RMM shows its form on the same screen", async () => {
  await installing();
  fireEvent.click(screen.getByLabelText("Your RMM"));
  expect(screen.getByRole("button", { name: "Get the script" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Get the install command" })).toBeNull();
});

test("a client that cannot be loaded says so", async () => {
  stub(server((c) => (c.path === "/clients/acme" ? json(404, { detail: "Not found" }) : undefined)));
  renderAt("/clients/acme/onboard");
  expect((await screen.findByRole("alert")).textContent).toMatch(/could not be found/);
});

test("single-organization mode says protected environment", async () => {
  stub(server(), { username: "boss", org_role: "mssp_admin", clients: {}, sites: {} }, { name: "Org", mode: "single", branding: {}, alert_channel: null, ai_provider: "none", sso_configured: false, setup_complete: true });
  renderAt("/clients/new");
  expect(await screen.findByRole("heading", { name: /protected environment/i })).toBeTruthy();
});

test("only organization administrators can add a client", async () => {
  stub(server(), { username: "v", org_role: null, clients: { acme: "client_admin" }, sites: {} });
  renderAt("/clients/new");
  expect((await screen.findByRole("alert")).textContent).toMatch(/administrator/i);
  await waitFor(() => expect(screen.queryByLabelText("Name")).toBeNull());
});

test("resume uses the stored profile, not coverage: a profile of null starts at the profile step even with coverage", async () => {
  stub(server(undefined, { profile: null }));
  renderAt("/clients/acme/onboard");
  expect(await screen.findByRole("heading", { name: /Describe/ })).toBeTruthy();
});

