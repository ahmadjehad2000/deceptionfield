import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { StepUp } from "../../components/StepUp";
import { RequireSession } from "../../components/RequireSession";
import { SessionProvider } from "../../session";
import { json, noContent, stub, type Handler } from "../../test/stub";
import { People } from "../settings/People";
import { Security } from "./Security";

const APP_FACTOR = { id: 1, kind: "totp", name: "Phone", created: "2026-12-01T10:00:00Z", last_used: null };
const KEY_FACTOR = { id: 2, kind: "passkey", name: "Desk key", created: "2026-12-02T10:00:00Z", last_used: "2026-12-03T10:00:00Z" };

function show(element: JSX.Element, handler: Handler) {
  const calls = stub(handler);
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={["/x"]}><Routes><Route element={<RequireSession />}><Route path="/x" element={element} /></Route></Routes></MemoryRouter>
    </SessionProvider>,
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("the password is changed with the current one and the new one twice", async () => {
  let session = "totp";
  const calls = show(<Security />, (c) => {
    if (c.path === "/me/mfa") return json(200, { factors: [APP_FACTOR], recovery_left: 7, session, password: true });
    if (c.path === "/me/password") return c.body.current === "old password 1" ? noContent() : json(400, { detail: "The current password is not right" });
    return undefined;
  });
  const fill = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label, { exact: true }), { target: { value } });
  await screen.findByRole("heading", { name: "Password" });
  const submit = () => fireEvent.click(screen.getByRole("button", { name: "Change password" }));
  fill("Current password", "wrong");
  fill("New password", "correct horse battery");
  fill("New password again", "correct horse batterx");
  submit();
  expect((await screen.findByRole("alert")).textContent).toBe("The two new passwords differ.");
  expect(calls.some((c) => c.path === "/me/password")).toBe(false);
  fill("New password again", "correct horse battery");
  submit();
  await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("The current password is not right"));
  fill("Current password", "old password 1");
  submit();
  expect(await screen.findByText(/Password changed/)).toBeTruthy();
  expect(calls.filter((c) => c.path === "/me/password").at(-1)?.body).toEqual({ current: "old password 1", new: "correct horse battery" });
  expect((screen.getByLabelText("New password", { exact: true }) as HTMLInputElement).value).toBe("");
  session = "sso";
  cleanup();
  show(<Security />, (c) => (c.path === "/me/mfa" ? json(200, { factors: [], recovery_left: 0, session, password: false }) : undefined));
  await screen.findByText(/identity provider/);
  expect(screen.queryByLabelText("Current password")).toBeNull();
});

// A session signed in a while ago gives its second factor again before it changes any, and what was asked goes on.
test("new recovery codes, a new app and a removal ask for the second factor when it is old", async () => {
  let recent = false;
  vi.stubGlobal("confirm", () => true);
  const calls = show(<><Security /><StepUp /></>, (c) => {
    if (c.path === "/me/mfa") return json(200, { factors: [APP_FACTOR, KEY_FACTOR], recovery_left: 7, session: "totp" });
    if (c.path === "/me/mfa/step-up") return (recent = true) && json(200, { until: 0 });
    if (!recent && c.method !== "GET") return json(403, { detail: "Confirm with your second factor", code: "step_up_required" });
    if (c.path === "/me/mfa/recovery-codes") return json(200, { codes: ["abcde-fghij"] });
    if (c.path === "/me/mfa/app") return json(200, { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://x", qr: "data:image/svg+xml;base64,AA" });
    return c.method === "DELETE" ? noContent() : undefined;
  });
  const steps: [() => void, () => Promise<unknown>][] = [
    [() => fireEvent.click(screen.getByRole("button", { name: "Make new recovery codes" })), () => screen.findByText("abcde-fghij")],
    [() => fireEvent.click(screen.getByRole("button", { name: "Add an authenticator app" })), () => screen.findByText("JBSWY3DPEHPK3PXP")],
    [() => fireEvent.click(screen.getAllByRole("button", { name: "Remove" })[0]), () => waitFor(() => expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(2))],
  ];
  await screen.findByText("Phone");
  for (const [ask, done] of steps) {
    recent = false;
    ask();
    await screen.findByRole("dialog", { name: "Confirm it is you" });
    fireEvent.change(screen.getByLabelText(/authenticator app, or a recovery code/), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await done();
  }
  expect(calls.filter((c) => c.path === "/me/mfa/step-up")).toHaveLength(3);
});

test("one factor cannot be removed; an authenticator app is added with its first code", async () => {
  let factors = [APP_FACTOR];
  const calls = show(<Security />, (c) => {
    if (c.path === "/me/mfa") return json(200, { factors, recovery_left: 7, session: "totp" });
    if (c.path === "/me/mfa/app") return json(200, { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://x", qr: "data:image/svg+xml;base64,AA" });
    if (c.path === "/me/mfa/app/confirm") {
      factors = [APP_FACTOR, { ...APP_FACTOR, id: 3, name: c.body.name }];
      return json(201, factors[1]);
    }
    return undefined;
  });
  expect(await screen.findByText("Phone")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
  expect(screen.getByText(/7 of 10 left/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /add an authenticator app/i }));
  expect((await screen.findByAltText(/QR code/)).getAttribute("src")).toMatch(/^data:image\/svg/);
  fireEvent.click(screen.getByRole("button", { name: "Add the app" }));  // No code yet: said in words, nothing sent (UI-192).
  expect(await screen.findByText("Enter the 6-digit code your app shows.")).toBeTruthy();
  expect(calls.some((c) => c.path === "/me/mfa/app/confirm")).toBe(false);
  fireEvent.change(screen.getByLabelText(/6-digit code/), { target: { value: "123 456" } });
  fireEvent.change(screen.getByLabelText(/name it/i), { target: { value: "Spare" } });
  fireEvent.click(screen.getByRole("button", { name: "Add the app" }));
  expect(await screen.findByText("Spare")).toBeTruthy();
  expect(calls.find((c) => c.path === "/me/mfa/app/confirm")?.body).toEqual({ code: "123456", name: "Spare" });
  expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(2);
});

test("removing a factor and making new codes ask first", async () => {
  vi.stubGlobal("confirm", vi.fn(() => true));
  const calls = show(<Security />, (c) => {
    if (c.path === "/me/mfa") return json(200, { factors: [APP_FACTOR, KEY_FACTOR], recovery_left: 10, session: "passkey" });
    if (c.path === "/me/mfa/2" && c.method === "DELETE") return noContent();
    if (c.path === "/me/mfa/recovery-codes") return json(200, { codes: ["aaaaa-bbbbb", "ccccc-ddddd"] });
    return undefined;
  });
  fireEvent.click((await screen.findAllByRole("button", { name: "Remove" }))[1]);
  await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/me/mfa/2")).toBe(true));
  fireEvent.click(screen.getByRole("button", { name: /make new recovery codes/i }));
  expect(await screen.findByText("ccccc-ddddd")).toBeTruthy();
});

test("a single sign-on session has nothing to set", async () => {
  show(<Security />, (c) => (c.path === "/me/mfa" ? json(200, { factors: [], recovery_left: 0, session: "sso" }) : undefined));
  expect(await screen.findByText(/identity provider asks for your second factor/)).toBeTruthy();
});

test("an MSSP admin resets someone else's second factor", async () => {
  vi.stubGlobal("confirm", vi.fn(() => true));
  const people = [
    { username: "boss", org_role: "mssp_admin", clients: 2, factors: 1, passkeys: 0, last_login: null, active: true },
    { username: "kim", org_role: null, clients: 1, factors: 2, passkeys: 1, last_login: "2026-12-01T10:00:00Z", active: true },
    { username: "new", org_role: null, clients: 1, factors: 0, passkeys: 0, last_login: null, active: true },
  ];
  const calls = show(<People />, (c) => {
    if (c.path === "/users") return json(200, people);
    if (c.path === "/users/kim/mfa/reset") return noContent();
    return undefined;
  });
  expect(await screen.findByText("None yet: set at next sign-in")).toBeTruthy();
  const resets = screen.getAllByRole("button", { name: /^reset .+ second factor$/i });
  expect(resets).toHaveLength(1); // Not your own; not someone with none.
  fireEvent.click(resets[0]);
  expect(await screen.findByRole("status")).toHaveProperty("textContent", "kim sets a new second factor at their next sign-in.");
  expect(calls.some((c) => c.method === "POST" && c.path === "/users/kim/mfa/reset")).toBe(true);
});
