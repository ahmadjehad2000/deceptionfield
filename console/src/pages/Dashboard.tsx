import { useEffect, useRef, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import type { Client, Overview, OverviewRow } from "../api/types";
import { Empty } from "../components/Empty";
import { monitoringPath, portalHome } from "../portal";
import { useLoad } from "../useLoad";
import { useSession } from "../session";
import { MonitoringView } from "./ClientMonitoring";
import { Clients } from "./Clients";
import { Attention, DECOY_ATTENTION, DECOY_LABEL, DELIVERY_ATTENTION, DELIVERY_LABEL, SENSOR_ATTENTION, SENSOR_LABEL, SeverityBadge } from "./monitoring/states";

/** The landing page. A portal user with one client goes straight to its monitoring page. */
export function Dashboard() {
  const { me } = useSession();
  if (me?.portal && portalHome(me) !== "/") return <Navigate to={portalHome(me)} replace />;
  return <Home />;
}

/** The clients in the order the server ranked them; this table never sorts. */
function OverviewTable({ rows, portal }: { rows: OverviewRow[]; portal: boolean }) {
  return (
    <table aria-label="Clients by attention needed">
      <thead>
        <tr>
          <th>Client</th><th>Worst open severity</th><th className="num">Open incidents</th><th className="num">Coverage</th>
          <th>Sensor issues</th><th>Decoy issues</th><th>Delivery issues</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.slug}>
            <td><Link to={portal ? monitoringPath(r.slug) : `/clients/${encodeURIComponent(r.slug)}`}>{r.name}</Link></td>
            <td><SeverityBadge severity={r.worst_severity} /></td>
            <td className="num">{r.open_incidents}</td>
            <td className="num">{r.coverage === null ? <span className="muted">No plan yet</span> : `${r.coverage}%`}</td>
            <td><Attention counts={r.sensors} states={SENSOR_ATTENTION} labels={SENSOR_LABEL} /></td>
            <td><Attention counts={r.decoys} states={DECOY_ATTENTION} labels={DECOY_LABEL} /></td>
            <td><Attention counts={r.deliveries} states={DELIVERY_ATTENTION} labels={DELIVERY_LABEL} /></td>
          </tr>
        ))}
      </tbody>
    </table>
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

  const count = result.state !== "ready" ? 0 : Array.isArray(result.data) ? result.data.length : result.data.clients.length;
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
      <Empty action={<Link className="button" to="/clients/new">{firstLabel}</Link>}>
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
  else if (overview.result.state === "ready") body = <OverviewTable rows={overview.result.data.clients} portal={portal} />;

  return (
    <section>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>
          {single ? "Protected environment" : "Clients"}
        </h1>
        {isAdmin && !archived && count > 0 && !full && <Link className="button" to="/clients/new">{addLabel}</Link>}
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
