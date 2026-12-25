import { cleanup, fireEvent, render as renderBare, screen, waitFor, within } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { json, stub, type Call } from "../../test/stub";
import type { Canary } from "../../api/types";
import { CanariesSection, createReducer, withKind, type Draft } from "./CanariesSection";
import { bodyOf } from "./canaryKinds";

const hit = (n: number, finding: number | null = null, incident: number | null = null) => ({ at: `2030-01-0${n}T00:00:00Z`, source: "203.0.113.9", folded: 0, preview: "", finding, incident });
const URL_TOKEN: Canary = { id: 1, site: "hq", kind: "url", label: "Payroll share", response: "gif", state: "active", trigger: "https://m.example/c/abc.gif", match: "", lure: {}, created: "2030-01-01T00:00:00Z", disabled_at: null, hits: 7, last_hit: "2030-01-05T00:00:00Z", recent: [hit(5, 42, 7), { ...hit(4), preview: "Slack" }, hit(3), hit(2), hit(1)] };

/** The section links hits to incidents, so it needs a router around it. */
const render = (ui: ReactElement) => renderBare(<MemoryRouter>{ui}</MemoryRouter>);

function data(over: (c: Call) => Response | undefined = () => undefined, items: Canary[] = [URL_TOKEN], zone: string | null = "canary.example.com") {
  return (c: Call) => over(c) ?? (c.path === "/clients/acme/canaries" && c.method === "GET" ? json(200, { dns_zone: zone, items }) : undefined);
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const draft: Draft = { kind: "url", site: "hq", label: "x", response: "gif", match: "", secret: "", tenant: "", expected: "", form: "runbook" };

test("illegal reducer events leave the state as it was", () => {
  const d = { kind: "draft" } as const;
  expect(createReducer(d, { type: "resolved", token: URL_TOKEN })).toBe(d);
  expect(createReducer(d, { type: "rejected", message: "no" })).toBe(d);
  const creating = { kind: "creating" } as const;
  expect(createReducer(creating, { type: "submit" })).toBe(creating);
  expect(createReducer(creating, { type: "reset" })).toBe(creating);
  const created = { kind: "created", token: URL_TOKEN } as const;
  expect(createReducer(created, { type: "submit" })).toBe(created);
  expect(createReducer(d, { type: "submit" })).toEqual(creating);
  expect(createReducer(creating, { type: "rejected", message: "no" })).toEqual({ kind: "failed", message: "no" });
  expect(createReducer({ kind: "failed", message: "no" }, { type: "reset" })).toEqual(d);
});

test("withKind clears the DNS response and restores gif for URL", () => {
  expect(withKind(draft, "dns")).toEqual({ ...draft, kind: "dns", response: null });
  expect(withKind({ ...draft, kind: "dns", response: null }, "url")).toEqual(draft);
});

test("creating posts site, kind, label and response and shows a copyable trigger", async () => {
  const created = { ...URL_TOKEN, id: 2, label: "New" };
  const calls = stub(data((c) => (c.method === "POST" && c.path === "/clients/acme/canaries" ? json(201, created) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq", "branch"]} />);
  await screen.findByText("Payroll share");
  fireEvent.change(screen.getByLabelText("Label"), { target: { value: "New" } });
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  const box = await screen.findByLabelText("Plant this link");
  expect((box as HTMLTextAreaElement).value).toBe("https://m.example/c/abc.gif");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq", kind: "url", label: "New", response: "gif" });
  expect(screen.getByRole("button", { name: "Copy" })).toBeTruthy();
});

test("a refused create shows the reason, focuses it and keeps the draft", async () => {
  stub(data((c) => (c.method === "POST" ? json(422, { detail: "Label is blank." }) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText("Payroll share");
  fireEvent.change(screen.getByLabelText("Label"), { target: { value: "  " } });
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Label is blank.");
  await waitFor(() => expect(document.activeElement).toBe(alert));
  expect((screen.getByLabelText("Label") as HTMLInputElement).value).toBe("  ");
});

test("DNS is disabled with the docs line when there is no delegated zone", async () => {
  stub(data(undefined, [], null));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText(/DNS tokens need a delegated zone/);
  expect(screen.getByText(/DF_CANARY_DNS_ZONE.*docs\/canaries.md/)).toBeTruthy();
  expect(screen.queryByRole("link", { name: /canaries/ })).toBeNull();
  expect((screen.getByRole("option", { name: "DNS name" }) as HTMLOptionElement).disabled).toBe(true);
});

test("with a zone it names it and DNS can be chosen, sending a null response", async () => {
  const calls = stub(data((c) => (c.method === "POST" ? json(201, { ...URL_TOKEN, kind: "dns", response: "", trigger: "abc.canary.example.com" }) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText("DNS tokens use canary.example.com");
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "dns" } });
  expect(screen.queryByLabelText("Answer")).toBeNull();
  fireEvent.change(screen.getByLabelText("Label"), { target: { value: "d" } });
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  await screen.findByLabelText("Plant this hostname");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq", kind: "dns", label: "d", response: null });
});

test("rows show hits, last hit and recent hits linking to the finding in its incident, with more and preview notes", async () => {
  stub(data());
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  const row = (await screen.findByText("Payroll share")).closest("tr")!;
  expect(within(row).getByText("7")).toBeTruthy();
  // A hit leads to its incident in the console, at the finding it raised; a hit that raised none has no link.
  expect(within(row).getAllByRole("link").map((a) => [a.textContent, a.getAttribute("href")])).toEqual([["INC-7", "/incidents/7#finding-42"]]);
  expect(within(row).getByText(/link preview by Slack/)).toBeTruthy();
  expect(within(row).getByText("+2 more")).toBeTruthy(); // 7 hits, 5 listed
});

test("Disable posts to the route and reloads", async () => {
  let disabled = false;
  const calls = stub(
    (c) =>
      c.method === "POST" && c.path === "/canaries/1/disable"
        ? ((disabled = true), json(200, { ...URL_TOKEN, state: "disabled" }))
        : c.path === "/clients/acme/canaries"
          ? json(200, { dns_zone: null, items: [{ ...URL_TOKEN, state: disabled ? "disabled" : "active" }] })
          : undefined,
  );
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Disable Payroll share" }));
  const enable = await screen.findByRole("button", { name: "Enable Payroll share" });
  expect(calls.filter((c) => c.path === "/clients/acme/canaries" && c.method === "GET").length).toBe(2);
  await waitFor(() => expect(document.activeElement).toBe(enable));
});

test("a refused disable shows the reason", async () => {
  stub(data((c) => (c.method === "POST" && c.path === "/canaries/1/disable" ? json(422, { detail: "Already disabled." }) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Disable Payroll share" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Already disabled.");
});

test("a viewer sees no section and asks for nothing", () => {
  const calls = stub(data());
  const { container } = render(<CanariesSection slug="acme" canAct={false} sites={["hq"]} />);
  expect(container.textContent).toBe("");
  expect(calls.length).toBe(0);
});

test("a refused DNS create shows the reason", async () => {
  stub(data((c) => (c.method === "POST" ? json(422, { detail: "DNS tokens need a delegated zone." }) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText("DNS tokens use canary.example.com");
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "dns" } });
  fireEvent.change(screen.getByLabelText("Label"), { target: { value: "d" } });
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  expect((await screen.findByRole("alert")).textContent).toBe("DNS tokens need a delegated zone.");
});

test("Enable posts to the route; a refusal shows at the row", async () => {
  const off = { ...URL_TOKEN, state: "disabled" as const };
  const calls = stub(data((c) => (c.method === "POST" && c.path === "/canaries/1/enable" ? json(422, { detail: "Cannot enable." }) : undefined), [off]));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  fireEvent.click(await screen.findByRole("button", { name: "Enable Payroll share" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe("Cannot enable.");
  expect(alert.closest("tr")).toBe(screen.getByText("Payroll share").closest("tr"));
  expect(calls.some((c) => c.path === "/canaries/1/enable")).toBe(true);
});

test("more hits counts only hits beyond the listed ones, folded included", async () => {
  stub(data(undefined, [{ ...URL_TOKEN, hits: 9, recent: [{ ...hit(5), folded: 3 }, hit(4)] }]));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  expect((await screen.findByText("Payroll share")).closest("tr")!.textContent).toContain("+4 more");
});

// Cloud and identity tripwires.

const LOG = { ...URL_TOKEN, response: "" as const, trigger: null, hits: 0, last_hit: null, recent: [] };
const AWS_TOKEN: Canary = { ...LOG, id: 5, kind: "aws_key", label: "Backup key", match: "AKIAIOSFODNN7EXAMPLE", lure: { access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "bait/secret", plant: "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = bait/secret\n", note: "Bait: this secret belongs to a principal with no permissions." } };
const AD_TOKEN: Canary = { ...LOG, id: 6, kind: "ad_user", label: "SQL service", match: "corp\\svc_sql", lure: { account: "CORP\\svc_sql", key: "hmac-signing-key", plant: "CORP\\svc_sql", ingest_url: "https://m.example/t/abc/event" } };
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

test("only the chosen kind's fields show, and the request carries nothing typed for another kind", async () => {
  const calls = stub(data((c) => (c.method === "POST" ? json(201, AWS_TOKEN) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText("Payroll share");
  expect(screen.queryByLabelText(/Application \(client\) id/)).toBeNull();
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "azure_app" } });
  expect(screen.queryByLabelText("Answer")).toBeNull();
  type(/Application \(client\) id/, "11111111-2222-3333-4444-555555555555");
  type(/Directory \(tenant\) id/, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
  type(/Client secret/, "azure-bait");
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "aws_key" } });
  expect(screen.queryByLabelText(/Directory \(tenant\) id/)).toBeNull();
  expect((screen.getByLabelText("Secret access key") as HTMLInputElement).value).toBe("");
  expect(screen.getByText(/This secret is bait: it is stored and shown/)).toBeTruthy();
  type("Label", "Backup key");
  type("Access key id", "AKIAIOSFODNN7EXAMPLE");
  type("Secret access key", "bait/secret");
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  await screen.findByLabelText("Plant this for Backup key");
  expect(calls.find((c) => c.method === "POST")!.body).toEqual({ site: "hq", kind: "aws_key", label: "Backup key", match: "AKIAIOSFODNN7EXAMPLE", secret: "bait/secret" });
});

test("the server's refusal of a log kind is shown word for word and the form keeps what was typed", async () => {
  const calls = stub(data((c) => (c.method === "POST" ? json(422, { detail: "Another token already watches this identifier" }) : undefined)));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  await screen.findByText("Payroll share");
  fireEvent.change(screen.getByLabelText("Kind"), { target: { value: "aws_key" } });
  type("Label", "Backup key");
  type("Access key id", "AKIAIOSFODNN7EXAMPLE");
  // A missing required field is caught here and nothing is sent.
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  expect((await screen.findByRole("alert")).textContent).toBe("Secret access key is needed.");
  expect(calls.some((c) => c.method === "POST")).toBe(false);
  type("Secret access key", "bait/secret");
  fireEvent.click(screen.getByRole("button", { name: "Create token" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("Another token already watches this identifier"));
  expect((screen.getByLabelText("Kind") as HTMLSelectElement).value).toBe("aws_key");
  expect((screen.getByLabelText("Access key id") as HTMLInputElement).value).toBe("AKIAIOSFODNN7EXAMPLE");
  expect((screen.getByLabelText("Secret access key") as HTMLInputElement).value).toBe("bait/secret");
});

test("a log kind's row shows its match, the text to plant under the bait note, and no link", async () => {
  stub(data(undefined, [AWS_TOKEN]));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  const row = (await screen.findByText("Backup key")).closest("tr")!;
  expect(within(row).getByText("AWS access key")).toBeTruthy();
  expect(within(row).getByText("AKIAIOSFODNN7EXAMPLE")).toBeTruthy();
  expect(within(row).queryByRole("link")).toBeNull();
  // The lure opens in a row of its own under the token's, the full width of the table, and closes again.
  const toggle = within(row).getByRole("button", { name: "What to plant for Backup key" });
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByLabelText("Plant this for Backup key")).toBeNull();
  fireEvent.click(toggle);
  const detail = row.nextElementSibling as HTMLElement;
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  expect(toggle.getAttribute("aria-controls")).toBe(detail.id);
  expect(detail.querySelector("td")!.colSpan).toBe(row.querySelectorAll("td").length);
  expect((within(detail).getByLabelText("Plant this for Backup key") as HTMLTextAreaElement).value).toBe(AWS_TOKEN.lure.plant);
  expect(within(detail).getByText(AWS_TOKEN.lure.note)).toBeTruthy();
  expect(within(detail).queryByRole("button", { name: /Download/ })).toBeNull();
  fireEvent.click(toggle);
  expect(screen.queryByLabelText("Plant this for Backup key")).toBeNull();
});

test("an AD account's script download asks the kit route with the SPN typed and saves the named file", async () => {
  const saved: { name: string; blob: Blob }[] = [];
  let blob: Blob | null = null;
  URL.createObjectURL = vi.fn((b: Blob | MediaSource) => ((blob = b as Blob), "blob:kit"));
  URL.revokeObjectURL = vi.fn();
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ name: this.download, blob: blob! });
  });
  const KIT = { account: { filename: "account.ps1", script: "# account" }, forwarder: { filename: "forwarder.ps1", script: "# forwarder" }, events: [4768, 4769] };
  const calls = stub(data((c) => (c.path.startsWith("/canaries/6/kit") ? json(200, KIT) : undefined), [AD_TOKEN]));
  render(<CanariesSection slug="acme" canAct sites={["hq"]} />);
  fireEvent.click(await screen.findByRole("button", { name: "What to plant for SQL service" }));
  const row = screen.getByText("SQL service").closest("tr")!.nextElementSibling as HTMLElement;
  type(/Service principal name/, "HTTP/files01:8080");
  fireEvent.click(within(row).getByRole("button", { name: "Download forwarder script" }));
  await within(row).findByText(/Security events 4768, 4769/);
  expect(calls.at(-1)!.path).toBe("/canaries/6/kit?spn=HTTP%2Ffiles01%3A8080");
  expect(saved.map((s) => s.name)).toEqual(["forwarder.ps1"]);
  expect(await saved[0].blob.text()).toBe("# forwarder");
  // The signing key the lure carries goes out only inside the forwarder script, never onto the page.
  expect(document.body.innerHTML).not.toContain("hmac-signing-key");
  click.mockRestore();
});

test("an AI-agent kind sends only its own fields: a form for a canary document, nothing else for the rest", () => {
  const typed = { ...draft, match: "AKIAX", secret: "s", tenant: "t", form: "skill" as const };
  expect(bodyOf({ ...typed, kind: "ai_doc", response: null }, "hq")).toEqual({ site: "hq", kind: "ai_doc", label: "x", form: "skill" });
  for (const kind of ["mcp_server", "llm_key", "agent_card"] as const)
    expect(bodyOf({ ...typed, kind, response: null }, "hq")).toEqual({ site: "hq", kind, label: "x" });
});

test("a bait secret or bucket sends its expected readers as a list, and no other kind does", () => {
  const typed = { ...draft, match: "acme-old-exports", expected: " scan@acme.example, audit@acme.example ," };
  expect(bodyOf({ ...typed, kind: "gcp_bucket", response: null }, "hq")).toEqual({ site: "hq", kind: "gcp_bucket", label: "x", match: "acme-old-exports", expected: ["scan@acme.example", "audit@acme.example"] });
  expect(bodyOf({ ...typed, kind: "gcp_key", response: null }, "hq")).not.toHaveProperty("expected");
});
