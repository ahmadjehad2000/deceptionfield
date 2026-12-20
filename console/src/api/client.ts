export class ApiError extends Error {
  // `body`: the whole JSON answer, for errors that carry more than `detail` (a detection's `line`).
  constructor(public status: number, public detail: unknown, public body?: unknown) {
    super(typeof detail === "string" ? detail : `Request failed (${status})`);
  }
}

export function csrfToken(): string {
  const match = document.cookie.split("; ").find((c) => c.startsWith("csrftoken="));
  return match ? decodeURIComponent(match.slice("csrftoken=".length)) : "";
}

let redirecting = false;

/** Sends the browser to sign in, then back to the page it is on. Once per page life, never from the login page. */
export function goToLogin(secondFactor = false) {
  if (redirecting || window.location.pathname.startsWith("/login")) return;
  redirecting = true;
  const path = window.location.pathname + window.location.search;
  window.location.assign((secondFactor ? "/login/verify/" : "/login/") + "?next=" + encodeURIComponent(path));
}

/** For tests: forget that a redirect was started. */
export function resetLoginRedirect() {
  redirecting = false;
}

// A 401 from these is an expected answer, not an ended session: the caller deals with it.
const OPEN_CALLS = [
  { method: "POST", path: "/setup/admin" },
  { method: "POST", path: "/setup/admin/app" },
  { method: "POST", path: "/invitations/accept" },
  { method: "GET", path: "/branding" },
  { method: "GET", path: "/setup" },
  { method: "GET", path: "/me" }, // the session provider turns this into "anonymous"
];
const isOpenCall = (method: string, path: string) => {
  const bare = path.split("?")[0];
  return OPEN_CALLS.some((c) => c.method === method && c.path === bare);
};

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method.toUpperCase() !== "GET") headers["X-CSRFToken"] = csrfToken();
  const response = await fetch("/api/v1" + path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  let data: unknown = text;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    // Not JSON (a proxy error page, say): keep the text.
  }
  if (!response.ok) {
    // A password session without its second factor yet (mfa_required) finishes signing in on /login/verify/.
    const secondFactor = !!data && typeof data === "object" && (data as { code?: unknown }).code === "mfa_required";
    if (response.status === 401 && (secondFactor || !isOpenCall(method.toUpperCase(), path))) goToLogin(secondFactor);
    const detail = data && typeof data === "object" && "detail" in data ? (data as { detail: unknown }).detail : data;
    throw new ApiError(response.status, typeof detail === "string" || (detail && typeof detail === "object") ? detail : response.statusText || `HTTP ${response.status}`, data);
  }
  return data as T;
}
