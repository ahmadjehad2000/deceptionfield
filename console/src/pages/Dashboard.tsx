import { useEffect, useRef, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import type { Client, Overview, OverviewRow } from "../api/types";
import { Empty } from "../components/Empty";
import { monitoringPath, portalHome } from "../portal";
import { useLoad } from "../useLoad";
import { useSession } from "../session";
import { MonitoringView } from "./ClientMonitoring";
import { Insights } from "./insights/Insights";
import { Clients } from "./Clients";
import { Attention, SeverityBadge } from "../components/Badge";
import { Table } from "../components/Table";
import { DECOY_ATTENTION, DECOY_LABEL, DELIVERY_ATTENTION, DELIVERY_LABEL, SENSOR_ATTENTION, SENSOR_LABEL } from "../labels";
import { usePageTitle } from "../title";

/** The landing page. A portal user with one client goes straight to its monitoring page. */
export function Dashboard() {
  const { me } = useSession();
  if (me?.portal && portalHome(me) !== "/") return <Navigate to={portalHome(me)} replace />;
  return <Home />;
}

/**
 * The client every installation starts with, while nobody has used it: no plan, no incident, no decoy, and no
 * sensor that has ever reported (the installer's own sensor counts as "never seen" until someone runs it).
 * A provider adds its clients by name, so this one stays out of the ranking until it is given a plan or a sensor
 * reports. It is not deleted and its page still opens.
 */
export const isUnusedDefault = (r: OverviewRow) =>
  r.slug === "default" && r.coverage === null && r.open_incidents === 0 && Object.values(r.decoys).every((n) => !n) &&
  Object.entries(r.sensors).every(([state, n]) => state === "never" || !n);

/** The clients in the order the server ranked them; this table never sorts. */
function OverviewTable({ rows, portal }: { rows: OverviewRow[]; portal: boolean }) {
  return (
    <Table label="Clients by attention needed">
      <thead>
        <tr>
          <th>Client</th><th>Worst open severity</th><th className="num">Open incidents</th><th>Coverage</th>
          <th>Sensor issues</th><th>Decoy issues</th><th>Delivery issues</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.slug}>
            <td><Link to={portal ? monitoringPath(r.slug) : `/clients/${encodeURIComponent(r.slug)}`}>{r.name}</Link></td>
            <td><SeverityBadge severity={r.worst_severity} /></td>
            <td className="num">
              {r.open_incidents > 0 ? <Link to={`/clients/${encodeURIComponent(r.slug)}/incidents`} aria-label={`${r.open_incidents} open ${r.open_incidents === 1 ? "incident" : "incidents"} for ${r.name}`}>{r.open_incidents}</Link> : <span className="muted">0</span>}
            </td>
            <td className="nowrap">
              {r.coverage === null ? (
                <span className="muted">No plan yet</span>
              ) : (
                <span className="coverage">
                  <span className="bar" aria-hidden="true"><span style={{ width: `${Math.max(0, Math.min(100, r.coverage))}%` }} /></span>
                  <span>{r.coverage}%</span>
                </span>
              )}
            </td>
            <td><Attention counts={r.sensors} states={SENSOR_ATTENTION} labels={SENSOR_LABEL} /></td>
            <td><Attention counts={r.decoys} states={DECOY_ATTENTION} labels={DECOY_LABEL} /></td>
            <td><Attention counts={r.deliveries} states={DELIVERY_ATTENTION} labels={DELIVERY_LABEL} /></td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

const SEVERITY_ORDER = ["low", "medium", "high", "critical"];
const issues = (r: OverviewRow) =>
  r.open_incidents > 0 ||
  [[r.sensors, SENSOR_ATTENTION], [r.decoys, DECOY_ATTENTION], [r.deliveries, DELIVERY_ATTENTION]].some(([counts, states]) =>
    (states as readonly string[]).some((state) => ((counts as Record<string, number>)[state] ?? 0) > 0));

/** Search and narrow the ranked clients; the order stays the server's. */
function ClientFilter({ rows, portal }: { rows: OverviewRow[]; portal: boolean }) {
  const [text, setText] = useState("");
  const [severity, setSeverity] = useState("");
  const [onlyIssues, setOnlyIssues] = useState(false);
  const needle = text.trim().toLowerCase();
  const shown = rows.filter((r) =>
    (!needle || r.name.toLowerCase().includes(needle) || r.slug.includes(needle)) &&
    (!severity || (r.worst_severity !== null && SEVERITY_ORDER.indexOf(r.worst_severity) >= SEVERITY_ORDER.indexOf(severity))) &&
    (!onlyIssues || issues(r)));
  return (
    <>
      {rows.length > 1 && (
        <div className="filters">
          <div className="field">
            <label htmlFor="client-search">Search clients</label>
            <input id="client-search" type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Name" />
          </div>
          <div className="field">
            <label htmlFor="client-severity">Worst open severity</label>
            <select id="client-severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Any</option>
              <option value="medium">Medium or worse</option>
              <option value="high">High or worse</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <label className="check"><input type="checkbox" checked={onlyIssues} onChange={(e) => setOnlyIssues(e.target.checked)} /> Only with something to look at</label>
        </div>
      )}
      {shown.length ? <OverviewTable rows={shown} portal={portal} /> : <Empty>No client matches.</Empty>}
      {shown.length !== rows.length && <p className="muted small" role="status">{shown.length} of {rows.length} clients shown.</p>}
    </>
  );
}

function Home() {
  const { me, org } = useSession();
  const isAdmin = me?.org_role === "mssp_admin";
  const portal = me?.portal ?? false;
  // Without the organization (non-admins cannot read it) use the neutral client wording.
  const single = org?.mode === "single";
  const [archived, setArchived] = useState(false);
  // The client list serves the archived view and single mode; everything else is the ranked overview.
  const list = useLoad<Client[]>(archived ? "/clients?archived=true" : single ? "/clients" : null);
  const overview = useLoad<Overview>(archived || single ? null : "/monitoring/overview");
  const { result, reload } = archived || single ? list : overview;
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);

  const addLabel = single ? "Set up protection" : "Add client";
  const firstLabel = single ? "Set up protection" : "Add your first client";

  usePageTitle(single ? "Protected environment" : "Clients");
  const ranked = overview.result.state === "ready" ? overview.result.data.clients.filter((r) => !isUnusedDefault(r)) : [];
  const count = result.state !== "ready" ? 0 : Array.isArray(result.data) ? result.data.length : ranked.length;
  // Single mode allows one environment beside the default one; the API refuses more.
  const environment = single && !archived && list.result.state === "ready" ? (list.result.data.find((c) => c.slug !== "default") ?? list.result.data[0]) : undefined;
  const full = environment !== undefined && environment.slug !== "default";

  let body;
  if (result.state === "loading") body = <p role="status">Loading</p>;
  else if (result.state === "error")
    body = (
      <div role="alert">
        <p>{result.status === 403 ? "You do not have access to this list." : "The clients could not be loaded."}</p>
        <button onClick={reload}>Retry</button>
      </div>
    );
  else if (archived && list.result.state === "ready")
    body = <Clients clients={list.result.data} canRestore={isAdmin} onChanged={reload} empty="No archived clients." />;
  else if (!count)
    body = isAdmin ? (
      <Empty action={<Link className="button primary" to="/clients/new">{firstLabel}</Link>}>
        {single ? "Nothing is protected yet." : "No clients yet."}
      </Empty>
    ) : (
      <Empty>No clients are available to you yet. Ask an administrator to give you access.</Empty>
    );
  else if (environment)
    body = (
      <>
        <p className="links">
          <Link to={`/clients/${encodeURIComponent(environment.slug)}`}>{environment.name}</Link>
          <Link to={`/clients/${encodeURIComponent(environment.slug)}/incidents`}>
            {environment.open_incidents} open {environment.open_incidents === 1 ? "incident" : "incidents"}
          </Link>
        </p>
        <MonitoringView slug={environment.slug} />
      </>
    );
  else if (overview.result.state === "ready")
    body = (
      <>
        {overview.result.data.organization?.failing.length ? (
          // Once for the organization, not on every client's row (UI-179).
          <p role="status" className="org-banner">
            Organization destinations need attention: {overview.result.data.organization.failing.join(", ")}.{" "}
            <Link to="/destinations">Open destinations</Link>
          </p>
        ) : null}
        <section>
          <h2>Insights</h2>
          <Insights />
        </section>
        <section>
          <h2>Clients needing attention</h2>
          <ClientFilter rows={ranked} portal={portal} />
        </section>
      </>
    );

  return (
    <section>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>
          {single ? "Protected environment" : "Clients"}
        </h1>
        {isAdmin && !archived && count > 0 && !full && <Link className="button primary" to="/clients/new">{addLabel}</Link>}
      </div>
      {isAdmin && !archived && full && <p className="muted">This setup protects one environment. Switch to MSSP mode to add more clients.</p>}
      {isAdmin && (
        <label className="check">
          <input type="checkbox" checked={archived} onChange={(e) => setArchived(e.target.checked)} /> Show archived clients
        </label>
      )}
      {body}
    </section>
  );
}
