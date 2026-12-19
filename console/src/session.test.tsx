import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { RequireSession } from "./components/RequireSession";
import { SessionProvider, useSession } from "./session";

function Probe() {
  const s = useSession();
  return (
    <div>
      <div data-testid="status">{s.status}</div>
      <div data-testid="org">{s.org ? "org" : "none"}</div>
      <button onClick={s.reload}>Retry</button>
    </div>
  );
}

const ME = { username: "a", org_role: "mssp_admin", clients: {}, sites: {} };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });

function stub(handler: (url: string) => Response | Promise<Response>) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: string) => handler(url)));
}

afterEach(() => vi.unstubAllGlobals());

test("401 yields anonymous without redirecting", async () => {
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign });
  stub(() => json(401, { detail: "no" }));
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("anonymous"));
  expect(assign).not.toHaveBeenCalled();
});

test("200 yields ready", async () => {
  stub((url) => (url.endsWith("/me") ? json(200, ME) : json(200, { name: "x" })));
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("ready"));
  expect(screen.getByTestId("org").textContent).toBe("org");
});

test("403 yields forbidden", async () => {
  stub(() => json(403, { detail: "no" }));
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("forbidden"));
});

test("a network failure yields failed and retry recovers", async () => {
  let up = false;
  stub((url) => {
    if (!up) throw new TypeError("network down");
    return url.endsWith("/me") ? json(200, ME) : json(200, { name: "x" });
  });
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("failed"));
  up = true;
  fireEvent.click(screen.getByText("Retry"));
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("ready"));
});

test("a 500 yields failed", async () => {
  stub(() => json(500, { detail: "Server error" }));
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("failed"));
});

test("an /org failure keeps the session ready with no org", async () => {
  stub((url) => (url.endsWith("/me") ? json(200, ME) : json(500, { detail: "Server error" })));
  render(<SessionProvider><Probe /></SessionProvider>);
  await waitFor(() => expect(screen.getByTestId("status").textContent).toBe("ready"));
  expect(screen.getByTestId("org").textContent).toBe("none");
});

function guarded(path: string) {
  return render(
    <SessionProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/setup" element={<p>setup page</p>} />
          <Route element={<RequireSession />}>
            <Route path="/clients" element={<p>clients page</p>} />
          </Route>
        </Routes>
      </MemoryRouter>
    </SessionProvider>,
  );
}

test("guard redirects an anonymous visitor on a protected route, carrying the path", async () => {
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, pathname: "/app/clients", search: "", assign });
  stub(() => json(401, { detail: "no" }));
  guarded("/clients");
  await waitFor(() => expect(assign).toHaveBeenCalledWith("/login/?next=" + encodeURIComponent("/app/clients")));
});

test("guard does not redirect on /setup", async () => {
  const assign = vi.fn();
  vi.stubGlobal("location", { ...window.location, assign });
  stub(() => json(401, { detail: "no" }));
  guarded("/setup");
  expect(screen.getByText("setup page")).toBeTruthy();
  await new Promise((r) => setTimeout(r, 50));
  expect(assign).not.toHaveBeenCalled();
});

test("guard shows a retryable alert when the session failed", async () => {
  stub(() => json(500, { detail: "x" }));
  guarded("/clients");
  expect((await screen.findByRole("alert")).textContent).toMatch(/could not load/i);
  expect(screen.getByText("Retry")).toBeTruthy();
});
