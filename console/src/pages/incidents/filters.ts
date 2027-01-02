import type { Incident, IncidentState, Me, Severity } from "../../api/types";

export const STATES: IncidentState[] = ["open", "acknowledged", "resolved"];
export const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];
const UNRESOLVED: IncidentState[] = ["open", "acknowledged"];

/** What the incident list shows, as the address says it: a link, a reload and the way back all bring it again (C7). */
export interface Filters {
  states: IncidentState[];
  severity: Severity | "";
  assignee: "" | "me" | "none";
  /** Only those with an AI agent likely behind them. */
  behind: "" | "ai";
  /** Of the list across clients; one client's own list has it in its path. */
  client: string;
  sort: "severity" | "latest";
}

export function readFilters(params: URLSearchParams): Filters {
  const asked = params.getAll("state");
  const severity = params.get("severity") as Severity;
  const assignee = params.get("assignee");
  return {
    states: asked.length ? STATES.filter((s) => asked.includes(s)) : UNRESOLVED,
    severity: SEVERITIES.includes(severity) ? severity : "",
    assignee: assignee === "me" || assignee === "none" ? assignee : "",
    behind: params.get("behind") === "ai" ? "ai" : "",
    client: params.get("client") ?? "",
    sort: params.get("sort") === "latest" ? "latest" : "severity",
  };
}

/** `params` with these filters in it; what the list shows anyway is left out. "state=none" is no state ticked. */
export function writeFilters(params: URLSearchParams, f: Filters): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const key of ["state", "severity", "assignee", "behind", "client", "sort"]) next.delete(key);
  if (f.states.length === 0) next.append("state", "none");
  else if (f.states.join() !== UNRESOLVED.join()) for (const s of f.states) next.append("state", s);
  if (f.severity) next.set("severity", f.severity);
  if (f.assignee) next.set("assignee", f.assignee);
  if (f.behind) next.set("behind", f.behind);
  if (f.client) next.set("client", f.client);
  if (f.sort !== "severity") next.set("sort", f.sort);
  return next;
}

/** The API's query for a filter. */
export function query(f: Filters, states = f.states): URLSearchParams {
  const q = new URLSearchParams();
  for (const s of states) q.append("state", s);
  if (f.severity) q.set("severity", f.severity);
  if (f.assignee) q.set("assignee", f.assignee);
  if (f.behind) q.set("behind", f.behind);
  return q;
}

export function listPath(client: string | undefined, f: Filters, cursor?: string): string {
  const q = query(f);
  if (!client && f.client) q.set("client", f.client);
  if (f.sort !== "severity") q.set("sort", f.sort);
  if (cursor) q.set("cursor", cursor);
  return `${client ? `/clients/${encodeURIComponent(client)}/incidents` : "/incidents"}?${q}`;
}

/** Whether `a` stands before `b` in the list, as the server orders it. */
export function before(a: Incident, b: Incident, sort: Filters["sort"]): boolean {
  const by = (sort === "severity" ? SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) : 0)
    || Date.parse(a.last_seen) - Date.parse(b.last_seen) || a.id - b.id;
  return by > 0;
}

const ACTING = ["analyst", "operator"];
export const actsSomewhere = (me: Me | null) => !!me && !me.portal && (!!me.org_role || Object.values(me.sites).some((r) => ACTING.includes(r)));
/** Whether to offer a person the moves of an incident; the server decides. */
export const mayAct = (me: Me | null, i: Pick<Incident, "site">) => !!me && !me.portal && (!!me.org_role || ACTING.includes(me.sites[i.site]));
