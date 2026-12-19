import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { api, ApiError } from "./client";

function respond(status: number, body: string | null, type = "application/json") {
  const fetchMock = vi.fn().mockResolvedValue(new Response(body, { status, headers: { "Content-Type": type } }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

beforeEach(() => {
  document.cookie = "csrftoken=tok123";
});
afterEach(() => vi.unstubAllGlobals());

test("GET sends no CSRF header and uses same-origin credentials", async () => {
  const f = respond(200, '{"a":1}');
  expect(await api("GET", "/me")).toEqual({ a: 1 });
  const [url, init] = f.mock.calls[0];
  expect(url).toBe("/api/v1/me");
  expect(init.credentials).toBe("same-origin");
  expect(new Headers(init.headers).has("X-CSRFToken")).toBe(false);
});

test("POST sends the CSRF token from the cookie and a JSON body", async () => {
  const f = respond(201, '{"ok":true}');
  await api("POST", "/clients", { slug: "acme" });
  const init = f.mock.calls[0][1];
  const headers = new Headers(init.headers);
  expect(headers.get("X-CSRFToken")).toBe("tok123");
  expect(headers.get("Content-Type")).toBe("application/json");
  expect(init.body).toBe('{"slug":"acme"}');
});

test("a 400 throws ApiError with status and detail", async () => {
  respond(400, '{"detail":"x"}');
  const err = await api("GET", "/x").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(400);
  expect((err as ApiError).detail).toBe("x");
});

test("a 204 resolves undefined", async () => {
  respond(204, null);
  expect(await api("DELETE", "/x")).toBeUndefined();
});

test("a non-JSON 502 body throws ApiError with a string detail", async () => {
  respond(502, "<html>Bad Gateway</html>", "text/html");
  const err = await api("GET", "/x").catch((e: unknown) => e);
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(502);
  expect(typeof (err as ApiError).detail).toBe("string");
});
