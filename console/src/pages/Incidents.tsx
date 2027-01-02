import { ClientFrame } from "../components/ClientFrame";
import { useEffect, useRef, useState } from "react";
import { Link, useLocation, useParams, useSearchParams } from "react-router-dom";
import { Empty } from "../components/Empty";
import { IncidentStateBadge, SeverityBadge } from "../components/Badge";
import { Table } from "../components/Table";
import { INCIDENT_STATE, SEVERITY, siteName, hasAddress, sourceOf } from "../labels";
import { useSession } from "../session";
import { SourceChip } from "../components/SourceChip";
import { BehindTag } from "./incident/Behind";
import { sourcePath } from "./Sources";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";
import type { Client, IncidentState, Severity } from "../api/types";
import { NotFound } from "../components/NotFound";
import { actsSomewhere, listPath, mayAct, readFilters, SEVERITIES, STATES, writeFilters, type Filters } from "./incidents/filters";
import { ResolveMany } from "./incidents/ResolveMany";
import { useIncidentList, wasLeft } from "./incidents/useIncidentList";

/** Incidents, most severe first and then latest activity first, or by the latest activity alone. Without `client`,
 * across every client. */
export function IncidentList({ client }: { client?: string }) {
  const { me } = useSession();
  const [params, setParams] = useSearchParams();
  const filters = readFilters(params);
  const { result, fresh, loadMore, reload, opening } = useIncidentList(client, filters);
  const path = listPath(client, filters);
  const [ticked, setTicked] = useState<{ path: string; ids: ReadonlySet<number> }>({ path, ids: new Set() });
  const chosen = ticked.path === path ? ticked.ids : new Set<number>();
  const showClient = !client;
  const clients = useLoad<Client[]>(showClient && !me?.portal ? "/clients" : null);
  const set = (change: Partial<Filters>) => setParams(writeFilters(params, { ...filters, ...change }), { replace: true });
  const toggle = (s: IncidentState) => set({ states: STATES.filter((x) => (x === s ? !filters.states.includes(s) : filters.states.includes(x))) });
  const { states, severity, assignee } = filters;

  const items = result.state === "ready" ? result.items : [];
  const open = items.filter((i) => i.state !== "resolved" && mayAct(me, i)); // Those that can be ticked.
  const tick = (ids: number[], on: boolean) => {
    const next = new Set(chosen);
    for (const id of ids) if (on) next.add(id); else next.delete(id);
    setTicked({ path, ids: next });
  };
  const picked = open.filter((i) => chosen.has(i.id));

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
          <select id="incident-severity" value={severity} onChange={(e) => set({ severity: e.target.value as Severity | "" })}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY[s]}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="incident-assignee">Assigned</label>
          <select id="incident-assignee" value={assignee} onChange={(e) => set({ assignee: e.target.value as Filters["assignee"] })}>
            <option value="">Anyone</option>
            <option value="me">To me</option>
            <option value="none">To nobody</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="incident-behind">Behind it</label>
          <select id="incident-behind" value={filters.behind} onChange={(e) => set({ behind: e.target.value as Filters["behind"] })}>
            <option value="">Anyone</option>
            <option value="ai">An AI agent</option>
          </select>
        </div>
        {showClient && clients.result.state === "ready" && Array.isArray(clients.result.data) && (clients.result.data.length > 1 || filters.client) && (
          <div className="field">
            <label htmlFor="incident-client">Client</label>
            <select id="incident-client" value={filters.client} onChange={(e) => set({ client: e.target.value })}>
              <option value="">All clients</option>
              {clients.result.data.map((c) => <option key={c.slug} value={c.slug}>{c.name}</option>)}
              {filters.client && !clients.result.data.some((c) => c.slug === filters.client) && <option value={filters.client}>{filters.client}</option>}
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor="incident-sort">Order</label>
          <select id="incident-sort" value={filters.sort} onChange={(e) => set({ sort: e.target.value as Filters["sort"] })}>
            <option value="severity">Most severe first</option>
            <option value="latest">Latest activity first</option>
          </select>
        </div>
      </div>

      {actsSomewhere(me) && <ResolveMany client={client} filters={filters} path={path} ticked={picked} offered={open.length > 0} onDone={() => { setTicked({ path, ids: new Set() }); reload(); }} />}
      {fresh.count > 0 && (
        <p className="note fresh-rows" role="status">
          {fresh.count}{fresh.more ? " or more" : ""} new <button type="button" className="link-button" onClick={reload}>Show {fresh.count === 1 && !fresh.more ? "it" : "them"}</button>
        </p>
      )}
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">{result.message}</p>}
      {result.state === "ready" &&
        (items.length ? (
          <>
            <Table label="Incidents">
              <thead>
                <tr>
                  {open.length > 0 && (
                    <th className="fit"><input type="checkbox" aria-label="Tick every incident shown" checked={picked.length === open.length}
                      ref={(el) => { if (el) el.indeterminate = picked.length > 0 && picked.length < open.length; }}
                      onChange={(e) => tick(open.map((i) => i.id), e.target.checked)} /></th>
                  )}
                  <th>Incident</th><th>Severity</th><th>State</th>
                  {showClient && <th>Client</th>}
                  <th>Site</th><th>Source</th><th className="num">Findings</th><th>Assigned to</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {items.map((i) => (
                  <tr key={i.id}>
                    {open.length > 0 && (
                      <td className="fit">{open.includes(i) && <input type="checkbox" aria-label={`Tick INC-${i.id}`} checked={chosen.has(i.id)} onChange={(e) => tick([i.id], e.target.checked)} />}</td>
                    )}
                    <td className="fit"><Link id={`incident-${i.id}`} to={`/incidents/${i.id}`} onClick={() => opening(i.id)}>INC-{i.id}</Link></td>
                    <td className="fit"><SeverityBadge severity={i.severity} /></td>
                    <td className="fit"><IncidentStateBadge state={i.state} resolution={i.resolution} /></td>
                    {showClient && <td><Link to={`/clients/${encodeURIComponent(i.client)}`}>{i.client_name}</Link></td>}
                    <td className="site">{siteName(i.site, i.client)}</td>
                    <td><span className="source-cell">{hasAddress(i) ? <Link className="mono" to={sourcePath(i.source)}>{sourceOf(i)}</Link> : <span>{sourceOf(i)}</span>}<SourceChip profile={i.source_profile} /><BehindTag driver={i.driver} /></span></td>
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
          <Empty>{states.length ? (states.includes("resolved") && !severity && !assignee && !filters.behind && !filters.client ? "No incidents yet." : "No incidents match these filters.") : "Choose at least one state to see incidents."}</Empty>
        ))}
    </div>
  );
}

/** /incidents (all clients) and /clients/:slug/incidents. */
export function Incidents() {
  const { slug } = useParams();
  const heading = useRef<HTMLHeadingElement>(null);
  const { key } = useLocation();
  // Not on the way back to a list that was left: it puts its own place back (useIncidentList).
  const [returning] = useState(() => wasLeft(key));
  useEffect(() => {
    if (!returning) heading.current?.focus();
  }, [returning]);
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
      <p className="lede">Every incident you may see. A filtered list is an address: bookmark it, or send it on.</p>
      <IncidentList key="all" />
    </div>
  );
}
