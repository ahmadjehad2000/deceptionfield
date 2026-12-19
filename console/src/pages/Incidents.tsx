import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import { SEVERITY, sourceOf, STATE, when } from "./incident/format";
import { useSession } from "../session";
import type { Incident, IncidentPage, IncidentState, Severity } from "../api/types";

const STATES: IncidentState[] = ["open", "acknowledged", "resolved"];
const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];


function query(client: string | undefined, states: IncidentState[], severity: Severity | "", cursor?: string) {
  const q = new URLSearchParams();
  for (const s of states) q.append("state", s);
  if (severity) q.set("severity", severity);
  if (cursor) q.set("cursor", cursor);
  const prefix = client ? `/clients/${encodeURIComponent(client)}/incidents` : "/incidents";
  return `${prefix}?${q.toString()}`;
}

type Loaded = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; items: Incident[]; next: string | null; more: "idle" | "loading" | "failed" };

/** Incidents, newest activity first as the server orders them. Without `client`, across every client. */
export function IncidentList({ client }: { client?: string }) {
  const [states, setStates] = useState<IncidentState[]>(["open", "acknowledged"]);
  const [severity, setSeverity] = useState<Severity | "">("");
  const [result, setResult] = useState<Loaded>({ state: "loading" });
  const path = query(client, states, severity);
  const latest = useRef(path);
  latest.current = path;

  useEffect(() => {
    setResult({ state: "loading" });
    api<IncidentPage>("GET", path).then(
      (page) => latest.current === path && setResult({ state: "ready", items: page.items, next: page.next_cursor, more: "idle" }),
      (e) => latest.current === path && setResult({ state: "error", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "Incidents could not be loaded." }),
    );
  }, [path]);

  async function loadMore() {
    if (result.state !== "ready" || !result.next || result.more === "loading") return;
    const { items, next } = result;
    setResult({ ...result, more: "loading" });
    try {
      const page = await api<IncidentPage>("GET", query(client, states, severity, next));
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
              <input type="checkbox" checked={states.includes(s)} onChange={() => toggle(s)} /> {STATE[s]}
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
      </div>

      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">{result.message}</p>}
      {result.state === "ready" &&
        (result.items.length ? (
          <>
            <table aria-label="Incidents">
              <thead>
                <tr>
                  <th>Incident</th><th>Severity</th><th>State</th>
                  {showClient && <th>Client</th>}
                  <th>Site</th><th>Source</th><th>Findings</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {result.items.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`}>INC-{i.id}</Link></td>
                    <td>{SEVERITY[i.severity]}</td>
                    <td>{STATE[i.state]}</td>
                    {showClient && <td>{i.client}</td>}
                    <td>{i.site}</td>
                    <td>{sourceOf(i)}</td>
                    <td>{i.findings}</td>
                    <td>{when(i.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {result.more === "failed" && <p role="alert" className="fail">More incidents could not be loaded.</p>}
            {result.next && <button type="button" disabled={result.more === "loading"} onClick={loadMore}>Load more</button>}
          </>
        ) : (
          <p className="muted">{states.length ? "No incidents match." : "Choose at least one state to see incidents."}</p>
        ))}
    </div>
  );
}

/** /incidents (all clients) and /clients/:slug/incidents. */
export function Incidents() {
  const { slug } = useParams();
  const { me } = useSession();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div>
      {slug && <p><Link to={`/clients/${encodeURIComponent(slug)}${me?.portal ? "/monitoring" : ""}`}>Back to client</Link></p>}
      <h1 ref={heading} tabIndex={-1}>{slug ? `Incidents for ${slug}` : "Incidents"}</h1>
      <IncidentList key={slug ?? "all"} client={slug} />
    </div>
  );
}
