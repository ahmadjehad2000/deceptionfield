import { ClientFrame } from "../components/ClientFrame";
import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import { Empty } from "../components/Empty";
import { IncidentStateBadge, SeverityBadge } from "../components/Badge";
import { Table } from "../components/Table";
import { INCIDENT_STATE, SEVERITY, siteName, sourceOf } from "../labels";
import { useSession } from "../session";
import { SourceChip } from "../components/SourceChip";
import { sourcePath } from "./Sources";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";
import type { Client, Incident, IncidentPage, IncidentState, Severity } from "../api/types";
import { NotFound } from "../components/NotFound";

const STATES: IncidentState[] = ["open", "acknowledged", "resolved"];
const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];


type Mine = "" | "me" | "none";

function query(client: string | undefined, states: IncidentState[], severity: Severity | "", cursor?: string, assignee: Mine = "") {
  const q = new URLSearchParams();
  for (const s of states) q.append("state", s);
  if (severity) q.set("severity", severity);
  if (assignee) q.set("assignee", assignee);
  if (cursor) q.set("cursor", cursor);
  const prefix = client ? `/clients/${encodeURIComponent(client)}/incidents` : "/incidents";
  return `${prefix}?${q.toString()}`;
}

type Loaded = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; items: Incident[]; next: string | null; more: "idle" | "loading" | "failed" };

/** Incidents, most severe first and then latest activity first, as the server orders them. Without `client`, across every client. */
export function IncidentList({ client }: { client?: string }) {
  const [states, setStates] = useState<IncidentState[]>(["open", "acknowledged"]);
  const [severity, setSeverity] = useState<Severity | "">("");
  const [assignee, setAssignee] = useState<Mine>("");
  const [result, setResult] = useState<Loaded>({ state: "loading" });
  const path = query(client, states, severity, undefined, assignee);
  const latest = useRef(path);
  latest.current = path;

  useEffect(() => {
    setResult({ state: "loading" });
    api<IncidentPage>("GET", path).then(
      (page) => latest.current === path && setResult({ state: "ready", items: page.items, next: page.next_cursor, more: "idle" }),
      (e) => {
        if (latest.current !== path) return;
        // For one client a 404 means it has no site you can see: either it is new and has no incidents, or it is not yours.
        if (client && e instanceof ApiError && e.status === 404) setResult({ state: "ready", items: [], next: null, more: "idle" });
        else setResult({ state: "error", message: e instanceof ApiError && typeof e.detail === "string" && e.status !== 404 ? e.detail : "Incidents could not be loaded." });
      },
    );
  }, [path]);

  async function loadMore() {
    if (result.state !== "ready" || !result.next || result.more === "loading") return;
    const { items, next } = result;
    setResult({ ...result, more: "loading" });
    try {
      const page = await api<IncidentPage>("GET", query(client, states, severity, next, assignee));
      if (latest.current === path) setResult({ state: "ready", items: [...items, ...page.items.filter((n) => !items.some((o) => o.id === n.id))], next: page.next_cursor, more: "idle" });
    } catch {
      if (latest.current === path) setResult({ state: "ready", items, next, more: "failed" });
    }
  }

  const toggle = (s: IncidentState) => setStates((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : STATES.filter((x) => x === s || cur.includes(x))));
  const showClient = !client;

  return (
    <div>
      <div className="filters">
        <fieldset>
          <legend>State</legend>
          {STATES.map((s) => (
            <label key={s}>
              <input type="checkbox" checked={states.includes(s)} onChange={() => toggle(s)} /> {INCIDENT_STATE[s]}
            </label>
          ))}
        </fieldset>
        <div className="field">
          <label htmlFor="incident-severity">Severity</label>
          <select id="incident-severity" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY[s]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="incident-assignee">Assigned</label>
          <select id="incident-assignee" value={assignee} onChange={(e) => setAssignee(e.target.value as Mine)}>
            <option value="">Anyone</option>
            <option value="me">To me</option>
            <option value="none">To nobody</option>
          </select>
        </div>
      </div>

      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">{result.message}</p>}
      {result.state === "ready" &&
        (result.items.length ? (
          <>
            <Table label="Incidents">
              <thead>
                <tr>
                  <th>Incident</th><th>Severity</th><th>State</th>
                  {showClient && <th>Client</th>}
                  <th>Site</th><th>Source</th><th className="num">Findings</th><th>Assigned to</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {result.items.map((i) => (
                  <tr key={i.id}>
                    <td className="fit"><Link to={`/incidents/${i.id}`}>INC-{i.id}</Link></td>
                    <td className="fit"><SeverityBadge severity={i.severity} /></td>
                    <td className="fit"><IncidentStateBadge state={i.state} resolution={i.resolution} /></td>
                    {showClient && <td><Link to={`/clients/${encodeURIComponent(i.client)}`}>{i.client_name}</Link></td>}
                    <td className="site">{siteName(i.site, i.client)}</td>
                    <td><span className="source-cell">{i.source_kind === "peer" ? <Link className="mono" to={sourcePath(i.source)}>{sourceOf(i)}</Link> : <span>{sourceOf(i)}</span>}<SourceChip profile={i.source_profile} /></span></td>
                    <td className="num">{i.findings}</td>
                    <td>{i.assignee ?? <span className="muted">Nobody</span>}</td>
                    <td className="fit"><Time at={i.last_seen} /></td>
                  </tr>
                ))}
              </tbody>
            </Table>
            {result.more === "failed" && <p role="alert" className="fail">More incidents could not be loaded.</p>}
            {result.next && <button type="button" disabled={result.more === "loading"} onClick={loadMore}>{result.more === "loading" ? "Loading" : "Load more"}</button>}
          </>
        ) : (
          <Empty>{states.length ? (states.includes("resolved") && !severity && !assignee ? "No incidents yet." : "No incidents match these filters.") : "Choose at least one state to see incidents."}</Empty>
        ))}
    </div>
  );
}

/** /incidents (all clients) and /clients/:slug/incidents. */
export function Incidents() {
  const { slug } = useParams();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  // Only for the name in the heading; the slug stands in until it arrives or if it cannot be read.
  const client = useLoad<Client>(slug ? `/clients/${encodeURIComponent(slug)}` : null);
  const name = slug && client.result.state === "ready" ? client.result.data.name : slug;
  usePageTitle(slug ? `Incidents for ${name}` : "Incidents");
  // A client you cannot see is one page, never a heading made from the address with empty filters (UI-098).
  if (slug && client.result.state === "error" && client.result.status === 404)
    return <NotFound title="Client not found" back={{ to: "/incidents", label: "Back to incidents" }}>No client has this name, or you do not have access to it.</NotFound>;
  if (slug)
    return (
      <ClientFrame slug={slug} name={name ?? slug} tab="incidents" heading={heading}>
        <IncidentList key={slug} client={slug} />
      </ClientFrame>
    );
  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>Incidents</h1>
      <p className="lede">Ordered by severity, then by the latest activity.</p>
      <IncidentList key="all" />
    </div>
  );
}
