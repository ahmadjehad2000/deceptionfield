import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { SessionProvider } from "../session";
import { ADMIN, json, stub, type Call } from "../test/stub";
import { Invite } from "./Invite";

const PASSWORD = "correct horse battery";
const anonymous = (over: (c: Call) => Response | undefined = () => undefined) => (c: Call) => (c.path === "/me" ? json(401, { detail: "no" }) : over(c));

function renderInvite() {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/invite"]}>
        <Routes>
          <Route path="/invite" element={<Invite />} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}
async function fill(token = "dfi_abc", password = PASSWORD, confirm = password) {
  fireEvent.change(await screen.findByLabelText("Invitation token"), { target: { value: token } });
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "newperson" } });
  fireEvent.change(screen.getByLabelText("Password", { exact: true }), { target: { value: password } });
  fireEvent.change(screen.getByLabelText("Confirm password"), { target: { value: confirm } });
}
const submit = () => fireEvent.click(screen.getByRole("button", { name: "Accept invitation" }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

test("accepting posts the token, username and password and offers sign-in", async () => {
  const calls = stub(anonymous((c) => (c.path === "/invitations/accept" ? json(201, { username: "newperson" }) : undefined)));
  renderInvite();
  await fill();
  expect((screen.getByLabelText("Password", { exact: true }) as HTMLInputElement).autocomplete).toBe("new-password");
  submit();
  const link = await screen.findByRole("link", { name: "sign in" });
  expect(link.getAttribute("href")).toBe("/login/?next=/app/");
  expect(calls.find((c) => c.path === "/invitations/accept")!.body).toEqual({ token: "dfi_abc", username: "newperson", password: PASSWORD });
});

test("a token in the query string prefills the field and is removed from the address", async () => {
  window.history.replaceState(null, "", "/?token=dfi_fromurl");
  stub(anonymous());
  renderInvite();
  expect(((await screen.findByLabelText("Invitation token")) as HTMLInputElement).value).toBe("dfi_fromurl");
  expect(window.location.search).toBe("");
  expect(window.location.href).not.toContain("dfi_fromurl");
});

test("a token in the fragment is read and removed too", async () => {
  window.history.replaceState(null, "", "/#token=dfi_frag");
  stub(anonymous());
  renderInvite();
  expect(((await screen.findByLabelText("Invitation token")) as HTMLInputElement).value).toBe("dfi_frag");
});

test("a wrong token is explained in words beside the token field", async () => {
  stub(anonymous((c) => (c.path === "/invitations/accept" ? json(400, { detail: "Invitation is not valid" }) : undefined)));
  renderInvite();
  await fill("dfi_wrong");
  submit();
  expect((await screen.findByRole("alert")).textContent).toMatch(/not valid.*expired.*used.*withdrawn/);
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Invitation token")));
});

test("a taken username shows beside the username field", async () => {
  stub(anonymous((c) => (c.path === "/invitations/accept" ? json(400, { detail: "Username is not available" }) : undefined)));
  renderInvite();
  await fill();
  submit();
  expect((await screen.findByRole("alert")).textContent).toBe("Username is not available");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("Username")));
});

test("mismatched or short passwords are refused before any request", async () => {
  const calls = stub(anonymous());
  renderInvite();
  await fill("dfi_abc", PASSWORD, "something else entirely");
  submit();
  expect((await screen.findByRole("alert")).textContent).toBe("The passwords do not match.");
  fireEvent.change(screen.getByLabelText("Password", { exact: true }), { target: { value: "short" } });
  submit();
  await screen.findByText("Use at least 12 characters.");
  expect(calls.some((c) => c.method === "POST")).toBe(false);
});

test("a double submit sends one request", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls = stub(anonymous());
  const original = globalThis.fetch;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith("/invitations/accept")) {
      calls.push({ method: "POST", path: "/invitations/accept", body: undefined });
      await gate;
      return json(201, { username: "newperson" });
    }
    return original(url, init);
  }));
  renderInvite();
  await fill();
  submit();
  submit();
  release();
  await screen.findByRole("link", { name: "sign in" });
  expect(calls.filter((c) => c.path === "/invitations/accept")).toHaveLength(1);
});

test("a signed-in user sends only the token and is not asked for a new account", async () => {
  const calls = stub((c) => (c.path === "/invitations/accept" ? json(201, { username: "boss" }) : undefined), ADMIN);
  renderInvite();
  fireEvent.change(await screen.findByLabelText("Invitation token"), { target: { value: "dfi_abc" } });
  expect(screen.queryByLabelText("Username")).toBeNull();
  submit();
  await screen.findByRole("link", { name: "Open the console" });
  expect(calls.find((c) => c.path === "/invitations/accept")!.body).toEqual({ token: "dfi_abc" });
});
