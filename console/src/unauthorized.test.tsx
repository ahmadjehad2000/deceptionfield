import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { api, ApiError } from "./api/client";
import { ClientDetail } from "./pages/ClientDetail";
import { Dashboard } from "./pages/Dashboard";
import { Onboard } from "./pages/Onboard";
import { Progress } from "./pages/onboard/Progress";
import { SessionProvider } from "./session";
import { json, stub, type Call } from "./test/stub";

const NEXT = "/login/?next=" + encodeURIComponent("/app/clients/acme/onboard");
const CLIENT = { slug: "acme", name: "Acme Corp", archived: false, sites: 1, open_findings: 0, open_incidents: 0, coverage: 25 };
const PLAN = { items: [{ id: "a", title: "Payroll", path: "/p", text: "t", audience: "restricted" }], coverage: [{ surface: "network", status: "available" }], saved: false };

let assign: ReturnType<typeof vi.fn>;
beforeEach(() => {
  assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, pathname: "/app/clients/acme/onboard", search: "", assign });
  sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const unauth = (match: (c: Call) => boolean, rest: (c: Call) => Response | undefined = () => undefined) => (c: Call) =>
  match(c) ? json(401, { detail: "Authentication credentials were not provided." }) : rest(c);

function onboardServer(plan: object, deny: (c: Call) => boolean) {
  return unauth(deny, (c) => {
    if (c.path === "/clients/acme") return json(200, CLIENT);
    if (c.path === "/clients/acme/profile") return json(200, { industry: "legal", size: "11-50", environment: [] });
    if (c.path === "/clients/acme/plan" && c.method === "GET") return json(200, plan);
    if (c.path === "/clients/acme/sites") return json(200, []);
    if (c.path.startsWith("/sensors")) return json(200, []);
  });
}

const renderAt = (ui: React.ReactNode, path: string, route: string) =>
  render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={route} element={ui} />
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );

test("api: a 401 sends the user to sign in once, returns here afterwards, and still throws ApiError", async () => {
  stub(unauth((c) => c.path.startsWith("/clients")));
  const first = await api("GET", "/clients").catch((e: unknown) => e);
  const second = await api("GET", "/clients/acme").catch((e: unknown) => e);
  expect(first).toBeInstanceOf(ApiError);
  expect((second as ApiError).status).toBe(401);
  expect(assign).toHaveBeenCalledTimes(1);
  expect(assign).toHaveBeenCalledWith(NEXT);
});

test("api: the calls that expect a 401 do not redirect", async () => {
  stub(() => json(401, { detail: "no" }));
  for (const [method, path] of [["POST", "/setup/admin"], ["POST", "/invitations/accept"], ["GET", "/branding"], ["GET", "/setup"], ["GET", "/me"]]) {
    const error = await api(method, path, method === "POST" ? {} : undefined).catch((e: unknown) => e);
    expect((error as ApiError).status).toBe(401);
  }
  expect(assign).not.toHaveBeenCalled();
});

test("api: nothing redirects from the login page itself", async () => {
  vi.stubGlobal("location", { ...window.location, pathname: "/login/", search: "", assign });
  stub(() => json(401, { detail: "no" }));
  await api("GET", "/clients").catch(() => undefined);
  expect(assign).not.toHaveBeenCalled();
});

test("Save plan with an ended session goes to sign in", async () => {
  stub(onboardServer(PLAN, (c) => c.method === "PUT"));
  renderAt(<Onboard />, "/clients/acme/onboard?step=plan", "/clients/:slug/onboard");
  fireEvent.click(await screen.findByRole("button", { name: "Save the decoys" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith(NEXT));
});

test("Generate kit with an ended session goes to sign in", async () => {
  stub(onboardServer({ ...PLAN, saved: true }, (c) => c.method === "POST"));
  renderAt(<Onboard />, "/clients/acme/onboard", "/clients/:slug/onboard");
  fireEvent.click(await screen.findByLabelText("Docker sensor"));
  fireEvent.click(await screen.findByRole("button", { name: "Get the deployment kit" }));
  await waitFor(() => expect(assign).toHaveBeenCalledWith(NEXT));
});

test("the dashboard load with an ended session goes to sign in", async () => {
  stub(unauth((c) => c.path.startsWith("/monitoring")));
  renderAt(<Dashboard />, "/", "/");
  await waitFor(() => expect(assign).toHaveBeenCalled());
});

test("the client page with an ended session goes to sign in", async () => {
  stub(unauth((c) => c.path.startsWith("/clients/acme")));
  renderAt(<ClientDetail />, "/clients/acme", "/clients/:slug");
  await waitFor(() => expect(assign).toHaveBeenCalled());
});

test("the trip test stops polling on a 401", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
  const calls = stub(unauth((c) => c.path.startsWith("/clients/acme/trip-test"), (c) => (c.path.startsWith("/sensors") ? json(200, []) : undefined)));
  render(<Progress slug="acme" placed={{ kind: "agent", site: "acme-hq", sensor: null, tryPath: "/p" }} path="/p" onDone={() => undefined} />);
  await act(async () => {
    await vi.advanceTimersByTimeAsync(0);
  });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(30000);
  });
  expect(calls.filter((c) => c.path.includes("trip-test"))).toHaveLength(1);
  expect(assign).toHaveBeenCalledWith(NEXT);
  expect(screen.getByRole("alert").textContent).toMatch(/session has ended/i);
});
