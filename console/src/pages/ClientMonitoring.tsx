import { ClientFrame } from "../components/ClientFrame";
import { useEffect, useRef } from "react";
import { Link, useParams } from "react-router-dom";
import type { Client, ClientMonitoring as Monitoring, DecoyHealth, DeliveryHealth, SensorHealth, SurfaceHealth } from "../api/types";
import { useSession } from "../session";
import { ReachSection } from "./client/ReachSection";
import { useLoad } from "../useLoad";
import { ReportsSection } from "./client/Reports";
import { Insights } from "./insights/Insights";
import { StateBadge } from "../components/Badge";
import { Table } from "../components/Table";
import {
  DECOY_ATTENTION, DECOY_LABEL, DECOY_TONE, DELIVERY_ATTENTION, DELIVERY_LABEL, DELIVERY_TONE, destinationType, SENSOR_ATTENTION, SENSOR_LABEL, SENSOR_TONE,
  siteName, SURFACE_LABEL, SURFACE_TONE,
} from "../labels";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { surface } from "../labels";
import { NotFound } from "../components/NotFound";

const KIND: Record<DecoyHealth["kind"], string> = { listener: "Listener", file: "File" };
const MODE: Record<SensorHealth["mode"], string> = { network: "Network", endpoint: "Endpoint" };
const SCOPE: Record<DeliveryHealth["scope"], string> = { org: "Organization", client: "Client", site: "Site" };
const dash = (value: string | null | undefined) => value || <span className="muted">—</span>;
/** Rows in a state that counts towards attention are marked; the state badge still says which. */
const mark = <S extends string>(state: S, attention: S[]) => (attention.includes(state) ? "attention" : undefined);

/** When someone last touched a decoy. "Never" is the usual answer, and says nothing about whether anybody could. */
const Touched = ({ at }: { at: string | null }) => (at ? <Time at={at} /> : <span className="muted">Never</span>);

function Surfaces({ coverage, rows }: { coverage: number | null; rows: SurfaceHealth[] }) {
  return (
    <section>
      <h2>Coverage</h2>
      {coverage === null ? (
        <p className="muted">No plan yet.</p>
      ) : (
        <p className="coverage">
          <span className="bar" aria-hidden="true">
            <span style={{ width: `${Math.max(0, Math.min(100, coverage))}%` }} />
          </span>
          <span>{coverage}% of surfaces have working decoys</span>
        </p>
      )}
      {rows.length > 0 && (
        <Table label="Coverage">
          <thead>
            <tr><th>Surface</th><th>State</th><th>Detail</th><th>Last touched</th></tr>
          </thead>
          <tbody>
            {rows.map((s) => (
              <tr key={s.surface}>
                <td>{surface(s.surface)}</td>
                <td><StateBadge state={s.state} labels={SURFACE_LABEL} tones={SURFACE_TONE} /></td>
                <td>{s.detail}</td>
                <td className="fit">{s.state === "planned" ? "" : <Touched at={s.touched} />}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </section>
  );
}

function Sensors({ rows, client }: { rows: SensorHealth[]; client: string }) {
  return (
    <section>
      <h2>Sensors</h2>
      {rows.length ? (
        <Table label="Sensors">
          <thead>
            <tr><th>Sensor</th><th>Site</th><th>State</th><th>Last seen</th><th>Mode</th><th>Version</th></tr>
          </thead>
          <tbody>
            {rows.map((s) => (
              <tr key={`${s.site}/${s.name}`} className={mark(s.state, SENSOR_ATTENTION)}>
                <td>{s.name}</td>
                <td>{siteName(s.site, client)}</td>
                <td><StateBadge state={s.state} labels={SENSOR_LABEL} tones={SENSOR_TONE} /></td>
                <td className="fit">{s.seen ? <Time at={s.seen} /> : <span className="muted">Not seen yet</span>}</td>
                <td>{MODE[s.mode]}</td>
                <td>{dash(s.version)}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <p className="muted">No sensors yet.</p>
      )}
    </section>
  );
}

function Decoys({ rows }: { rows: DecoyHealth[] }) {
  return (
    <section>
      <h2>Decoys</h2>
      {rows.length ? (
        <Table label="Decoys">
          <thead>
            <tr><th>Decoy</th><th>Kind</th><th>Sensor</th><th>State</th><th>Last touched</th><th>Reason</th></tr>
          </thead>
          <tbody>
            {rows.map((d) => (
              <tr key={`${d.sensor}/${d.kind}/${d.decoy}`} className={mark(d.state, DECOY_ATTENTION)}>
                <td>{d.decoy}</td>
                <td>{KIND[d.kind]}</td>
                <td>{d.sensor}</td>
                <td><StateBadge state={d.state} labels={DECOY_LABEL} tones={DECOY_TONE} /></td>
                <td className="fit"><Touched at={d.touched} /></td>
                <td>{dash(d.reason)}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <p className="muted">No decoys reported yet.</p>
      )}
    </section>
  );
}

function Deliveries({ rows }: { rows: DeliveryHealth[] }) {
  return (
    <section>
      <h2>Delivery</h2>
      {rows.length ? (
        <Table label="Delivery">
          <thead>
            <tr>
              <th>Destination</th><th>Type</th><th>Scope</th><th>State</th>
              <th className="num">Pending</th><th className="num">Delayed</th><th className="num">Rejected (24 h)</th>
              <th>Oldest pending</th><th>Last test</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((d, i) => (
              // The portal sees provider destinations by type only, so two rows can share scope and name.
              <tr key={`${d.scope}/${d.destination}/${i}`} className={mark(d.state, DELIVERY_ATTENTION)}>
                {/* For the portal the server names a provider's destination by its type id: both columns then say the type in words. */}
                <td>{d.destination === d.type ? destinationType(d.type) : d.destination}</td>
                <td>{destinationType(d.type)}</td>
                <td>{SCOPE[d.scope]}</td>
                <td><StateBadge state={d.state} labels={DELIVERY_LABEL} tones={DELIVERY_TONE} /></td>
                <td className="num">{d.pending}</td>
                <td className="num">{d.delayed}</td>
                <td className="num">{d.rejected_24h}</td>
                <td className="fit">{d.oldest_pending ? <Time at={d.oldest_pending} /> : <span className="muted">—</span>}</td>
                <td>{d.last_probe ?? <span className="muted">Never tested</span>}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <p className="muted">No destinations deliver for this client yet.</p>
      )}
    </section>
  );
}

/** One client's health as the server derives it: coverage, sensors, decoys and delivery. Read-only. */
export function MonitoringView({ slug }: { slug: string }) {
  const { result, reload } = useLoad<Monitoring>(`/clients/${encodeURIComponent(slug)}/monitoring`);
  if (result.state === "loading") return <p role="status">Loading</p>;
  if (result.state === "error")
    return (
      <div role="alert">
        <p>{result.status === 404 ? "This client could not be found." : "Monitoring could not be loaded."}</p>
        {result.status !== 404 && <button onClick={reload}>Retry</button>}
      </div>
    );
  const m = result.data;
  return (
    <>
      <section>
        <h2>Insights</h2>
        <Insights client={slug} />
      </section>
      <Surfaces coverage={m.coverage} rows={m.surfaces} />
      <ReachSection slug={slug} />
      <Sensors rows={m.sensors} client={slug} />
      <Decoys rows={m.decoys} />
      <Deliveries rows={m.deliveries} />
    </>
  );
}

/** /clients/:slug/monitoring. */
export function ClientMonitoring() {
  const { slug = "" } = useParams();
  return <Page key={slug} slug={slug} />;
}

function Page({ slug }: { slug: string }) {
  const { me } = useSession();
  const base = `/clients/${encodeURIComponent(slug)}`;
  // Only for the name in the heading; the slug stands in until it arrives or if it cannot be read.
  const client = useLoad<Client>(base);
  const name = client.result.state === "ready" ? client.result.data.name : slug;
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  usePageTitle(`Monitoring for ${name}`);
  const portal = me?.portal ?? false;

  if (client.result.state === "error" && client.result.status === 404)
    return <NotFound title="Client not found" back={{ to: "/", label: "Back to the start page" }}>No client has this name, or you do not have access to it.</NotFound>;
  return (
    <ClientFrame slug={slug} name={name} tab="monitoring" heading={heading}>
      <MonitoringView slug={slug} />
      {/* A portal user has no client page, so their reports (list and download only) are here. */}
      {portal && <ReportsSection slug={slug} canEdit={false} />}
    </ClientFrame>
  );
}
