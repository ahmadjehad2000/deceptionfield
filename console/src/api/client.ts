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

// Install settings, second factors, tokens and admins change only within 15 minutes of a second factor (403 `step_up_required`). The console shell
// registers a prompt here (components/StepUp.tsx); while it is open, every refused change waits on the same one.
type StepUpPrompt = (reason: string) => Promise<boolean>;
let stepUpPrompt: StepUpPrompt | null = null;
let stepUpOpen: Promise<boolean> | null = null;

/** Register (or with null, remove) what asks for the second factor again. */
export function setStepUpPrompt(prompt: StepUpPrompt | null) {
  stepUpPrompt = prompt;
  stepUpOpen = null;
}

const isStepUp = (error: unknown) =>
  error instanceof ApiError && error.status === 403 && !!error.body && typeof error.body === "object" && (error.body as { code?: unknown }).code === "step_up_required";

/** A request to the manager; a change refused for want of a recent second factor asks for it once and is retried. */
export const api = <T>(method: string, path: string, body?: unknown): Promise<T> => confirmed(() => send<T>(method, path, body));

/** What a failed request says to a person: the manager's own reason when it gives one ("Another MSSP admin has to
 * approve this first (request 12, ...)"), else `fallback`. */
export const reason = (error: unknown, fallback: string) => (error instanceof ApiError && typeof error.detail === "string" && error.detail ? error.detail : fallback);

/** Fetches a file and hands it to the browser as `name`. A plain link to a file that is refused saves the refusal, or
 * nothing, and says no word about why. */
export async function download(path: string, name: string): Promise<void> {
  const file = await confirmed(async () => {
    const response = await fetch("/api/v1" + path, { method: "GET", credentials: "same-origin" });
    if (!response.ok) await read(response, "GET", path);
    return response.blob();
  });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

async function confirmed<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (!isStepUp(error) || !stepUpPrompt) throw error;
    if (!stepUpOpen) {
      stepUpOpen = stepUpPrompt((error as ApiError).message).finally(() => {
        stepUpOpen = null;
      });
    }
    if (!(await stepUpOpen)) throw error;
    return work();
  }
}

async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method.toUpperCase() !== "GET") headers["X-CSRFToken"] = csrfToken();
  const response = await fetch("/api/v1" + path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return (await read(response, method, path)) as T;
}

/** A response's JSON (or text); an ApiError when it is not a success. */
async function read(response: Response, method: string, path: string): Promise<unknown> {
  if (response.status === 204) return undefined;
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
  return data;
}
