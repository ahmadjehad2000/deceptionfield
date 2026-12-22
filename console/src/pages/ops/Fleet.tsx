import { sensorName } from "../../labels";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api } from "../../api/client";
import { CopyBox } from "../../components/CopyBox";
import { Empty } from "../../components/Empty";
import { Field } from "../../components/Field";
import { Table } from "../../components/Table";
import { useSession } from "../../session";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { deliveryPath, deploymentPath, enc, observationPath, OpsNav, Pager, type Paged, problem, Show } from "./shared";

type Destination = { name: string; type: string | null; pending?: number; oldest?: string | null; rejected?: number; verified?: string | null; acknowledged?: string | null };
type FleetRow = {
  name: string; site: string; group: string; seen: string | null; fresh: boolean; desired: number | null; retired: boolean;
  listeners: Record<string, { ready?: boolean; reason?: string }>; oldest_pending: string | null; receipt_fault: boolean;
  loss: { count?: number } | null; destinations: Destination[];
};

/** /ops/fleet: sensors with their listeners and, per destination, what is waiting or rejected; enrolment for operators. */
export function OpsFleet() {
  usePageTitle("Fleet");
  const [params, setParams] = useSearchParams();
  const term = params.get("q") ?? "";
  const page = params.get("page") ?? "1";
  const { result, reload } = useLoad<Paged<FleetRow>>(`/operations/fleet?q=${enc(term)}&page=${page}`);
  const [q, setQ] = useState(term);
  useEffect(() => setQ(term), [term]);
  return (
    <>
      <h1>Fleet</h1>
      <OpsNav />
      <form className="filters" role="search" onSubmit={(e) => { e.preventDefault(); setParams(q.trim() ? { q: q.trim() } : {}); }}>
        <Field label="Search">{(id) => <input id={id} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Sensor, site or group" />}</Field>
        <button type="submit">Search</button>
      </form>
      <Show result={result} what="fleet">
        {(p) => p.items.length === 0 ? <Empty>No sensors match.</Empty> : (
          <>
            <Table label="Fleet">
              <thead><tr><th>Sensor</th><th>Last report</th><th>Listeners</th><th>Destinations</th></tr></thead>
              <tbody>
                {p.items.map((s) => {
                  const listeners = Object.entries(s.listeners);
                  const down = listeners.filter(([, l]) => !l.ready);
                  return (
                    <tr key={s.name}>
                      <td><Link to={deploymentPath(s.name)}>{sensorName(s.name)}</Link><div className="muted small">{s.site}, group {s.group}{s.retired && ", retired"}</div></td>
                      <td>{s.seen ? <><Time at={s.seen} />{!s.fresh && <div className="tone-warn small">Stale</div>}</> : "Never"}{s.receipt_fault && <div className="tone-fail small">Receipt fault</div>}{(s.loss?.count ?? 0) > 0 && <div className="tone-fail small">{s.loss?.count} events lost</div>}</td>
                      <td>{listeners.length === 0 ? "None reported" : down.length === 0 ? `${listeners.length} ready` : down.map(([id, l]) => <div key={id} className="tone-fail small">{id}: {l.reason ?? "not ready"}</div>)}</td>
                      <td>
                        {s.destinations.length === 0 ? "None" : s.destinations.map((d) => (
                          <div key={d.name}>
                            <Link to={deliveryPath(s.name, d.name)}>{d.name}</Link> <span className="muted small">{d.type}</span>
                            {(d.pending ?? 0) > 0 && <span className="small"> · {d.pending} waiting</span>}
                            {(d.rejected ?? 0) > 0 && <span className="tone-fail small"> · {d.rejected} rejected</span>}
                          </div>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
            <Pager page={p.page} pages={p.pages} go={(n) => setParams({ ...(term ? { q: term } : {}), page: String(n) })} />
          </>
        )}
      </Show>
      <Enrol onDone={reload} />
    </>
  );
}

/** Enrol a Docker sensor: shown to operators of at least one site. Agents are enrolled from the client page. */
function Enrol({ onDone }: { onDone: () => void }) {
  const { me } = useSession();
  const sites = Object.entries(me?.sites ?? {}).filter(([, role]) => role === "operator").map(([site]) => site).sort();
  const [site, setSite] = useState("");
  const [name, setName] = useState("");
  const [group, setGroup] = useState("default");
  const [made, setMade] = useState<{ name: string; token: string } | null>(null);
  const [error, setError] = useState("");
  if (sites.length === 0) return null;
  async function enrol(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      setMade(await api<{ name: string; token: string }>("POST", "/operations/enrollment", { site: site || sites[0], name: name.trim(), group: group.trim() || "default" }));
      setName("");
      onDone();
    } catch (err) {
      setError(problem(err, "The sensor could not be enrolled."));
    }
  }
  return (
    <section>
      <h2>Enrol a Docker sensor</h2>
      <p className="muted">For an endpoint agent, use the client page's Agents section instead: it gives an install command.</p>
      <form className="form-grid" onSubmit={enrol}>
        <Field label="Site">{(id) => <select id={id} value={site || sites[0]} onChange={(e) => setSite(e.target.value)}>{sites.map((s) => <option key={s}>{s}</option>)}</select>}</Field>
        <Field label="Sensor ID">{(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} required pattern="[a-z0-9][a-z0-9-]*" placeholder="edge-2" />}</Field>
        <Field label="Group">{(id) => <input id={id} value={group} onChange={(e) => setGroup(e.target.value)} />}</Field>
        <button type="submit">Enrol</button>
      </form>
      {error && <p role="alert" className="fail">{error}</p>}
      {made && <CopyBox label={`Bootstrap key for ${made.name}: save it as ${made.name}.key. It is shown once.`} value={made.token} rows={1} focusOnMount />}
    </section>
  );
}

type DeliveryPage = Paged<{ id: number; observation: number; event_id: string; state: string; attempts: number; reason: string; replays: { actor: string; at: string }[] }> & {
  sensor: string; site: string; destination: string; operator: boolean;
  metrics: Record<string, unknown>;
  history: { minute: string; sample: { pending: number; completed: number; fresh: number; fresh_p95: number | null } | null }[];
};

/** /ops/fleet/:name/:destination: one sensor's records to one destination, with replay of rejected ones. */
export function OpsDelivery() {
  const { name = "", destination = "" } = useParams();
  usePageTitle(`${name} → ${destination}`);
  const [params, setParams] = useSearchParams();
  const cutoff = params.get("cutoff") ?? "";
  const page = params.get("page") ?? "1";
  const { result, reload } = useLoad<DeliveryPage>(`${`/operations/fleet/${enc(name)}/${enc(destination)}`}?cutoff=${enc(cutoff)}&page=${page}`);
  const [start, setStart] = useState(cutoff);
  const [error, setError] = useState("");
  async function replay(record: number) {
    setError("");
    try {
      await api("POST", `/operations/fleet/${enc(name)}/${enc(destination)}/replay`, { record });
      reload();
    } catch (e) {
      setError(problem(e, "The record could not be queued again."));
    }
  }
  return (
    <>
      <p className="crumbs"><Link to={`/ops/fleet?q=${enc(name)}`}>Fleet</Link></p>
      <h1>{name} → {destination}</h1>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); setParams(start ? { cutoff: start } : {}); }}>
        <Field label="Recovery since (UTC)">{(id) => <input id={id} type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />}</Field>
        <button type="submit">Measure</button>
      </form>
      {error && <p role="alert" className="fail">{error}</p>}
      <Show result={result} what="destination">
        {(p) => (
          <>
            <section>
              <h2>Recovery</h2>
              <dl className="facts">{Object.entries(p.metrics).map(([k, v]) => <div key={k}><dt>{k.replace(/_/g, " ")}</dt><dd>{v === null ? "—" : String(v)}</dd></div>)}</dl>
              <Table label="Last 15 minutes">
                <thead><tr><th>Minute</th><th>Waiting</th><th>Completed</th><th>Fresh</th><th>Freshness p95</th></tr></thead>
                <tbody>
                  {p.history.map((h) => (
                    <tr key={h.minute}><td><Time at={h.minute} /></td>{h.sample ? <><td>{h.sample.pending}</td><td>{h.sample.completed}</td><td>{h.sample.fresh}</td><td>{h.sample.fresh_p95 === null ? "—" : `${h.sample.fresh_p95.toFixed(1)} s`}</td></> : <td colSpan={4} className="muted">No sample</td>}</tr>
                  ))}
                </tbody>
              </Table>
            </section>
            <section>
              <h2>Records</h2>
              {p.items.length === 0 ? <p className="muted">None sent here yet.</p> : (
                <Table label="Records">
                  <thead><tr><th>Event</th><th>State</th><th>Attempts</th><th>Reason</th><th>Replays</th><th></th></tr></thead>
                  <tbody>
                    {p.items.map((r) => (
                      <tr key={r.id}>
                        <td><Link to={observationPath(r.observation)}><code>{r.event_id.slice(0, 8)}</code></Link></td>
                        <td>{r.state}</td><td>{r.attempts}</td><td>{r.reason || "—"}</td>
                        <td>{r.replays.map((x, i) => <div key={i} className="small">{x.actor} · <Time at={x.at} /></div>)}</td>
                        <td>{p.operator && r.state === "rejected" && <button type="button" onClick={() => replay(r.id)}>Send again</button>}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
              <Pager page={p.page} pages={p.pages} go={(n) => setParams({ ...(cutoff ? { cutoff } : {}), page: String(n) })} />
            </section>
          </>
        )}
      </Show>
    </>
  );
}
