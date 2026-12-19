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

test("resume: a profile without a saved plan starts at the plan step", async () => {
  stub(server());
  renderAt("/clients/acme/onboard");
  expect(await screen.findByRole("heading", { name: /decoy plan/i })).toBeTruthy();
  expect(screen.getByDisplayValue("Payroll summary")).toBeTruthy();
});

test("resume: a saved plan starts at the kit step, and ?step is only a hint", async () => {
  stub(server(undefined, { plan: { ...PLAN, saved: true } }));
  renderAt("/clients/acme/onboard?step=profile");
  expect(await screen.findByRole("group", { name: "How will you deploy?" })).toBeTruthy();
  cleanup();
  stub(server(undefined, { client: { ...CLIENT, coverage: 25 }, profile: null }));
  renderAt("/clients/acme/onboard?step=kit");
  expect(await screen.findByRole("heading", { name: /Describe/ })).toBeTruthy();
});

test("the slug is derived from the name and stays editable, and a bad slug is refused before any request", async () => {
  const calls = stub(server());
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme & Sons, Inc." } });
  expect((screen.getByLabelText("Identifier") as HTMLInputElement).value).toBe("acme-sons-inc");
  fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "1-bad" } });
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Acme Sons" } });
  expect((screen.getByLabelText("Identifier") as HTMLInputElement).value).toBe("1-bad");
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "legal" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "11-50" } });
  fireEvent.click(screen.getByRole("button", { name: "Save and continue" }));
  expect(await screen.findByText(/starting with a letter/)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("Identifier"));
  expect(calls.some((c) => c.method === "POST")).toBe(false);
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
  fireEvent.change(screen.getByLabelText("Identifier"), { target: { value: "acme" } });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "finance" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "51-250" } });
  fireEvent.click(screen.getByLabelText("Microsoft 365"));
  fireEvent.click(screen.getByLabelText("Windows Active Directory"));
  fireEvent.click(screen.getByRole("button", { name: "Save and continue" }));
  await screen.findByRole("heading", { name: /decoy plan/i });
  const post = calls.find((c) => c.method === "POST" && c.path === "/clients")!;
  expect(post.body).toEqual({ slug: "acme", name: "Acme Corp", profile: { industry: "finance", size: "51-250", environment: ["windows-ad", "m365"] } });
});

test("a failed creation shows the API's words and keeps the form", async () => {
  stub(server((c) => (c.method === "POST" ? json(400, { detail: "Client name is not available" }) : undefined)));
  renderAt("/clients/new");
  fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme Corp" } });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "finance" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "51-250" } });
  fireEvent.click(screen.getByRole("button", { name: "Save and continue" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Client name is not available");
  expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Acme Corp");
});

test("an existing client without a profile updates it with PUT and moves to the plan", async () => {
  const calls = stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/profile" ? json(200, { industry: "healthcare", size: "1-10", environment: [] }) : undefined), { client: { ...CLIENT, coverage: 25 }, profile: null }));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /Describe/ });
  fireEvent.change(screen.getByLabelText("Industry"), { target: { value: "healthcare" } });
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "1-10" } });
  fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
  await screen.findByRole("heading", { name: /decoy plan/i });
  expect(calls.find((c) => c.method === "PUT")).toMatchObject({ path: "/clients/acme/profile", body: { industry: "healthcare", size: "1-10", environment: [] } });
});

test("plan: edit, remove one item, save sends exactly the edited items; coverage is summarised", async () => {
  const calls = stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(200, { ...PLAN, saved: true }) : undefined)));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  expect(screen.getByRole("heading", { name: "Restricted documents" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Public documents" })).toBeTruthy();
  expect(screen.getByText(/Network: available/)).toBeTruthy();
  expect(screen.getByText(/Endpoints: available/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "Payroll 2026" } });
  fireEvent.change(screen.getByLabelText("Text of vpn"), { target: { value: "New VPN text." } });
  fireEvent.click(screen.getByLabelText("Include keys"));
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  await screen.findByRole("group", { name: "How will you deploy?" });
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
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "" } });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  expect(await screen.findByText(/Enter a title/)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("Title of payroll"));
  fireEvent.change(screen.getByLabelText("Title of payroll"), { target: { value: "P" } });
  for (const id of ["payroll", "vpn", "keys"]) fireEvent.click(screen.getByLabelText(`Include ${id}`));
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  expect(await screen.findByText(/at least one/i)).toBeTruthy();
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("plan: Reset to suggested restores the template", async () => {
  stub(server());
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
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
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  expect(screen.getByRole("heading", { name: "Network decoys" })).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Decoy files" })).toBeTruthy();
  expect((screen.getByLabelText("File name of hr-notes") as HTMLInputElement).value).toBe("HR notes.docx");
  expect((screen.getByLabelText("Location of hr-notes") as HTMLSelectElement).selectedOptions[0].textContent).toBe("Public Documents");
  expect(screen.getByText(/in Public Documents/)).toBeTruthy();
});

test("plan: a decoy file is added with title, name, location, audience and text, and saved as an endpoint item", async () => {
  const calls = stub(server(PLAN_PUT));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.change(screen.getByLabelText("Title of file-1"), { target: { value: "Budget" } });
  fireEvent.change(screen.getByLabelText("File name of file-1"), { target: { value: "Budget 2027.xlsx" } });
  fireEvent.change(screen.getByLabelText("Location of file-1"), { target: { value: "shared" } });
  fireEvent.change(screen.getByLabelText("Audience of file-1"), { target: { value: "restricted" } });
  fireEvent.change(screen.getByLabelText("Text of file-1"), { target: { value: "Q1 numbers." } });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  await screen.findByRole("group", { name: "How will you deploy?" });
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
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.change(screen.getByLabelText("File name of hr-notes"), { target: { value: name } });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  expect(await screen.findByText(message)).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByLabelText("File name of hr-notes"));
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
});

test("plan: two files with the same name in one location are refused, in another location they are allowed", async () => {
  const calls = stub(server(PLAN_PUT, WITH_FILE));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.change(screen.getByLabelText("Title of file-1"), { target: { value: "Copy" } });
  fireEvent.change(screen.getByLabelText("Text of file-1"), { target: { value: "x" } });
  fireEvent.change(screen.getByLabelText("File name of file-1"), { target: { value: "hr NOTES.docx" } });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  expect(await screen.findByText(/Another file in this location/)).toBeTruthy();
  expect(calls.some((c) => c.method === "PUT")).toBe(false);
  fireEvent.change(screen.getByLabelText("Location of file-1"), { target: { value: "shared" } });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  await screen.findByRole("group", { name: "How will you deploy?" });
});

test("plan: a new file can be removed, and its id is not reused", async () => {
  stub(server());
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByRole("button", { name: "Remove file-1" }));
  expect(screen.queryByLabelText("Title of file-1")).toBeNull();
  expect(screen.getByLabelText("Title of file-2")).toBeTruthy();
});

test("plan: the server's 422 message about a file is shown", async () => {
  stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/plan" ? json(422, { detail: [{ type: "value_error", loc: ["body", "items", 3], msg: "Value error, file name is reserved on Windows" }] }) : undefined), WITH_FILE));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/reserved on Windows/);
});

test("plan: the try path is the first restricted network item, never a file", async () => {
  fakeClock();
  stub(server((c) => TOKEN_OK(c) ?? (c.path.startsWith("/clients/acme/trip-test") ? json(200, waiting) : undefined), { plan: { ...WITH_FILE.plan, items: [FILE_ITEM, ...ITEMS], saved: true } }));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  expect(screen.getByText(/is installed and running on its host/).textContent).toContain("/finance/payroll");
});

test("plan: adding a file focuses its title, and removing one returns focus to the add button", async () => {
  stub(server());
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  expect(document.activeElement).toBe(screen.getByLabelText("Title of file-1"));
  fireEvent.click(screen.getByRole("button", { name: "Remove file-1" }));
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Add a decoy file" }));
});

test("plan: adding is disabled at the server's 20 item cap, with a hint", async () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ ...ITEMS[0], id: `item-${i}`, path: `/p/${i}` }));
  stub(server(undefined, { plan: { ...PLAN, items: many } }));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  expect((screen.getByRole("button", { name: "Add a decoy file" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getByText(/at most 20 items/)).toBeTruthy();
});

test("plan: an unchecked invalid file is skipped on save, and a network item's payload carries no file fields", async () => {
  const calls = stub(server(PLAN_PUT));
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Add a decoy file" }));
  fireEvent.click(screen.getByLabelText("Include file-1"));
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  await screen.findByRole("group", { name: "How will you deploy?" });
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
  renderAt("/clients/acme/onboard");
  await screen.findByRole("heading", { name: /decoy plan/i });
  fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toMatch(/too large/i);
  expect(alert.textContent).toMatch(/100,000/);
  expect(document.activeElement).toBe(alert);
});

const chooseDocker = () => {
  fireEvent.click(screen.getByLabelText("Docker sensor"));
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
};
const saved = { plan: { ...PLAN, saved: true } };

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
  const button = await screen.findByRole("button", { name: "Generate deployment kit" });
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
  expect(screen.getByText(KIT.try_path, { exact: false })).toBeTruthy();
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
  expect(await screen.findByText(/cannot be shown again/i)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Generate deployment kit" })).toBeNull();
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
  fireEvent.click(await screen.findByRole("button", { name: "Generate deployment kit" }));
  expect(await screen.findByText(/cannot be shown again/i)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Generate a new kit" })).toBeTruthy();
});

test("trip test: since is recorded with a time zone and kept in sessionStorage, polling is every 3 s and stops on unmount", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: false, toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
  vi.setSystemTime(new Date("2030-05-05T10:00:00Z"));
  const calls = stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? json(200, { status: "waiting", sensor: null, observed: null, finding_id: null }) : undefined), { ...saved, sensors: [SENSOR] }));
  const view = renderAt("/clients/acme/onboard");
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  const trips = () => calls.filter((c) => c.path.startsWith("/clients/acme/trip-test"));
  expect(trips()).toHaveLength(1);
  expect(trips()[0].path).toContain("since=" + encodeURIComponent("2030-05-05T10:00:00.000Z"));
  expect(sessionStorage.getItem("df.trip.since.acme")).toBe("2030-05-05T10:00:00.000Z");
  expect(screen.getByRole("status").textContent).toMatch(/still waiting/i);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(3000);
  });
  expect(trips()).toHaveLength(2);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(3000);
  });
  expect(trips()).toHaveLength(3);
  expect(screen.getByRole("status").textContent).toMatch(/3/);
  view.unmount();
  await act(async () => {
    await vi.advanceTimersByTimeAsync(30000);
  });
  expect(trips()).toHaveLength(3);
});

test("trip test: only the API's passed counts, polling stops there, and Done says verified", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
  let answer: object = { status: "waiting", sensor: null, observed: null, finding_id: null };
  const calls = stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? json(200, answer) : undefined), { ...saved, sensors: [SENSOR] }));
  sessionStorage.setItem("df.trip.since.acme", "2030-05-05T10:00:00.000Z");
  renderAt("/clients/acme/onboard");
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  expect(calls.find((c) => c.path.includes("trip-test"))!.path).toContain(encodeURIComponent("2030-05-05T10:00:00.000Z"));
  expect(screen.queryByText(/Trip received/)).toBeNull();
  answer = { status: "passed", sensor: "acme-hq-net", observed: "2030-05-05T10:00:05Z", finding_id: 4 };
  await act(async () => {
    await vi.advanceTimersByTimeAsync(3000);
  });
  expect(screen.getByText(/Trip received/)).toBeTruthy();
  const count = calls.filter((c) => c.path.includes("trip-test")).length;
  await act(async () => {
    await vi.advanceTimersByTimeAsync(20000);
  });
  expect(calls.filter((c) => c.path.includes("trip-test"))).toHaveLength(count);
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(screen.getByRole("heading", { name: "Setup complete" })).toBeTruthy();
  expect(screen.getByText(/verified/i).textContent).not.toMatch(/not yet verified/i);
  expect(screen.getByRole("link", { name: "Open the client page" }).getAttribute("href")).toBe("/clients/acme");
  expect(screen.getByRole("link", { name: "Go to the dashboard" }).getAttribute("href")).toBe("/");
});

test("trip test: Skip for now leads to a Done summary that says not yet verified", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
  stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? json(200, { status: "waiting", sensor: null, observed: null, finding_id: null }) : undefined), { ...saved, client: { ...CLIENT, sites: 1 }, sensors: [SENSOR] }));
  renderAt("/clients/acme/onboard");
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));
  expect(screen.getByRole("heading", { name: "Setup complete" })).toBeTruthy();
  expect(screen.getByText(/not yet verified/i)).toBeTruthy();
  expect(screen.getByText(/100% of surfaces supported/)).toBeTruthy();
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

const KIT_OK = (c: Call) => (c.method === "POST" && c.path === "/clients/acme/deployment" ? json(201, KIT) : undefined);
const waiting = { status: "waiting", sensor: null, observed: null, finding_id: null };
const fakeClock = () => vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(0); });

test("resume uses the stored profile, not coverage: a profile of null starts at the profile step even with coverage", async () => {
  stub(server(undefined, { profile: null }));
  renderAt("/clients/acme/onboard");
  expect(await screen.findByRole("heading", { name: /Describe/ })).toBeTruthy();
});

test("the plan step can go Back to the profile, which is prefilled, and says the saved plan is unchanged", async () => {
  const calls = stub(server((c) => (c.method === "PUT" && c.path === "/clients/acme/profile" ? json(200, { ...STORED, size: "51-250" }) : undefined), saved));
  renderAt("/clients/acme/onboard?step=plan");
  fireEvent.click(await screen.findByRole("button", { name: "Back to profile" }));
  await screen.findByRole("heading", { name: /Describe/ });
  expect((screen.getByLabelText("Industry") as HTMLSelectElement).value).toBe("healthcare");
  expect((screen.getByLabelText("Size") as HTMLSelectElement).value).toBe("11-50");
  expect((screen.getByLabelText("Microsoft 365") as HTMLInputElement).checked).toBe(true);
  expect(screen.getByText(/does not change the saved plan/i)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Size"), { target: { value: "51-250" } });
  fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
  await screen.findByRole("heading", { name: /decoy plan/i });
  expect(calls.find((c) => c.method === "PUT")!.body).toEqual({ industry: "healthcare", size: "51-250", environment: ["m365"] });
});

test("Back from the trip step keeps showing the generated kit (held in memory only)", async () => {
  fakeClock();
  stub(server((c) => KIT_OK(c) ?? (c.path.startsWith("/clients/acme/trip-test") ? json(200, waiting) : undefined), saved));
  renderAt("/clients/acme/onboard");
  await settle();
  chooseDocker();
  fireEvent.click(screen.getByRole("button", { name: "Generate deployment kit" }));
  await settle();
  expect(screen.getByDisplayValue(KIT.command)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  await settle();
  expect(screen.getByDisplayValue(KIT.command)).toBeTruthy();
  expect(screen.getByRole("link", { name: /sensor\.key/ })).toBeTruthy();
  expect(JSON.stringify(Object.entries(sessionStorage)) + JSON.stringify(Object.entries(localStorage))).not.toContain("SECRETKEY123");
});

test("since is set when the kit is generated, so a request made before opening the trip step counts; it is cleared on pass and on Done", async () => {
  fakeClock();
  vi.setSystemTime(new Date("2030-05-05T10:00:00Z"));
  let answer: object = waiting;
  const calls = stub(server((c) => KIT_OK(c) ?? (c.path.startsWith("/clients/acme/trip-test") ? json(200, answer) : undefined), saved));
  renderAt("/clients/acme/onboard");
  await settle();
  chooseDocker();
  fireEvent.click(screen.getByRole("button", { name: "Generate deployment kit" }));
  await settle();
  expect(sessionStorage.getItem("df.trip.since.acme")).toBe("2030-05-05T10:00:00.000Z");
  vi.setSystemTime(new Date("2030-05-05T10:20:00Z"));
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  expect(calls.find((c) => c.path.includes("trip-test"))!.path).toContain(encodeURIComponent("2030-05-05T10:00:00.000Z"));
  expect(screen.getByText(/once the sensor is installed/i)).toBeTruthy();
  answer = { status: "passed", sensor: "acme-hq-net", observed: "2030-05-05T10:05:00Z", finding_id: null };
  await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
  expect(sessionStorage.getItem("df.trip.since.acme")).toBeNull();
});

test("since is cleared when Done is reached by skipping", async () => {
  fakeClock();
  stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? json(200, waiting) : undefined), { ...saved, sensors: [SENSOR] }));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  expect(sessionStorage.getItem("df.trip.since.acme")).not.toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));
  expect(sessionStorage.getItem("df.trip.since.acme")).toBeNull();
});

test("a new kit (replace) restarts the trip window", async () => {
  fakeClock();
  vi.setSystemTime(new Date("2030-05-05T11:00:00Z"));
  sessionStorage.setItem("df.trip.since.acme", "2030-05-05T09:00:00.000Z");
  stub(server(KIT_OK, { ...saved, sensors: [SENSOR] }));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Generate a new kit" }));
  fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "Generate new kit" }));
  await settle();
  expect(sessionStorage.getItem("df.trip.since.acme")).toBe("2030-05-05T11:00:00.000Z");
});

test("trip test: an API error is said, polling goes on, and the next good answer recovers", async () => {
  fakeClock();
  let fail = true;
  stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? (fail ? json(500, { detail: "boom" }) : json(200, { status: "passed", sensor: "acme-hq-net", observed: "2030-05-05T10:05:00Z", finding_id: null })) : undefined), { ...saved, sensors: [SENSOR] }));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  expect(screen.getByRole("status").textContent).toMatch(/last check failed/i);
  fail = false;
  await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
  expect(screen.getByText(/Trip received/)).toBeTruthy();
});

test("Back from the trip step returns to the kit step", async () => {
  fakeClock();
  stub(server((c) => (c.path.startsWith("/clients/acme/trip-test") ? json(200, waiting) : undefined), { ...saved, sensors: [SENSOR] }));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Back" }));
  expect(screen.getByRole("heading", { name: "Deploy a sensor" })).toBeTruthy();
});

const AGENT_TOKEN = { token: "SECRETTOKEN", site: "acme-hq", expires: "2030-01-02T00:00:00Z", install: { linux: "curl L | sh", macos: "curl M | sh", windows: { state: "ready", command: "powershell -EncodedCommand W", script: "Write-Host S" } }, install_unavailable: null };
const TOKEN_OK = (c: Call) => (c.method === "POST" && c.path === "/clients/acme/enrollment-tokens" ? json(201, AGENT_TOKEN) : undefined);

test("kit: the agent is the default choice, and Docker still shows the kit form", async () => {
  stub(server(undefined, saved));
  renderAt("/clients/acme/onboard");
  expect((await screen.findByLabelText("Agent (recommended)") as HTMLInputElement).checked).toBe(true);
  expect((screen.getByLabelText("Docker sensor") as HTMLInputElement).checked).toBe(false);
  fireEvent.click(screen.getByLabelText("Docker sensor"));
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("button", { name: "Generate deployment kit" })).toBeTruthy();
});

test("kit: choosing Deploy with your RMM and Continue opens the RMM form", async () => {
  stub(server(undefined, saved));
  renderAt("/clients/acme/onboard");
  const rmm = (await screen.findByLabelText("Deploy with your RMM")) as HTMLInputElement;
  expect(rmm.checked).toBe(false);
  fireEvent.click(rmm);
  expect(rmm.checked).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("heading", { name: "Deploy with your RMM" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Generate script" })).toBeTruthy();
});

test("agent path: the first restricted path is the try path, the trip test names the agent, then the real sensor", async () => {
  fakeClock();
  let answer: object = waiting;
  stub(server((c) => TOKEN_OK(c) ?? (c.path.startsWith("/clients/acme/trip-test") ? json(200, answer) : undefined), saved));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  await settle();
  expect(screen.getByDisplayValue("curl L | sh")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  const intro = screen.getByText(/is installed and running on its host/);
  expect(intro.textContent).toMatch(/^Once the agent is installed/);
  expect(intro.textContent).toContain("/finance/payroll");
  expect(intro.textContent).toContain("on port 18721");
  answer = { status: "passed", sensor: "acme-hq-agent-1", observed: "2030-05-05T10:05:00Z", finding_id: null };
  await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
  expect(screen.getByText(/Trip received from acme-hq-agent-1/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(screen.getByRole("heading", { name: "Setup complete" })).toBeTruthy();
  expect(screen.getByText("acme-hq-agent-1")).toBeTruthy();
  expect(JSON.stringify(Object.entries(sessionStorage)) + JSON.stringify(Object.entries(localStorage))).not.toContain("SECRETTOKEN");
});

test("agent path: skipping the trip test shows 'the agent' as the sensor", async () => {
  fakeClock();
  stub(server((c) => TOKEN_OK(c) ?? (c.path.startsWith("/clients/acme/trip-test") ? json(200, waiting) : undefined), saved));
  renderAt("/clients/acme/onboard");
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(screen.getByRole("button", { name: "Generate install command" }));
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Continue to trip test" }));
  await settle();
  fireEvent.click(screen.getByRole("button", { name: "Skip for now" }));
  expect(screen.getByText("the agent")).toBeTruthy();
});
