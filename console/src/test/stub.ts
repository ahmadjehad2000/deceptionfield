import { vi } from "vitest";

export const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
export const noContent = () => new Response(null, { status: 204 });

export interface Call {
  method: string;
  path: string;
  body: any;
}
export type Handler = (call: Call) => Response | undefined;

export const ADMIN = { username: "boss", org_role: "mssp_admin", clients: {}, sites: {}, portal: false };
export const ORG = {
  name: "Acme",
  mode: "mssp",
  branding: {},
  alert_channel: null,
  ai_provider: "none",
  ai_providers: [] as { name: string; type: string; hosted: boolean }[],
  sso_configured: false,
  setup_complete: true,
};

/** Mocks fetch. The handler answers first; /me, /org and /branding have defaults. */
export function stub(handler: Handler, me: unknown = ADMIN, org: unknown = ORG) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const call = { method: init?.method ?? "GET", path: url.replace("/api/v1", ""), body: init?.body ? JSON.parse(init.body as string) : undefined };
      calls.push(call);
      const response = handler(call);
      if (response) return response;
      if (call.path === "/me") return json(200, me);
      if (call.path === "/org") return org ? json(200, org) : json(403, { detail: "Forbidden" });
      if (call.path === "/branding") return json(200, { display_name: null, primary: null, accent: null, logo: null });
      return json(404, { detail: "unhandled " + call.method + " " + call.path });
    }),
  );
  return calls;
}
