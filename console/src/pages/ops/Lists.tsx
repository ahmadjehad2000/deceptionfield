import { Fragment, useState, type FormEvent } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { IncidentStateBadge, SeverityBadge } from "../../components/Badge";
import { sensorName } from "../../labels";
import { Empty } from "../../components/Empty";
import { Field } from "../../components/Field";
import { Table } from "../../components/Table";
import type { IncidentState, Severity } from "../../api/types";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { deliveryPath, deploymentPath, observationPath, OpsNav, Pager, type Paged, Show } from "./shared";

type Overview = {
  sites: string[]; active: number; stale_count: number; can_enroll: boolean;
  stale: { name: string; seen: string | null }[];
  failed: { name: string; seen: string | null; loss: number; receipt_fault: boolean }[];
  faults: { sensor: string; destination: string; state: string; total: number; oldest: string | null }[];
  checks: { id: number; sensor: string; placement: string; destination: string; issued: string; state: string }[];
  changes: { sensor: string; operation: string; actor: string; at: string; revision: number | null }[];
};

/** /ops: what needs attention on the sites you hold a role on. */
export function OpsOverview() {
  usePageTitle("Operations");
  const [params, setParams] = useSearchParams();
  const site = params.get("site") ?? "";
  const { result } = useLoad<Overview>(`/operations/overview${site ? `?site=${encodeURIComponent(site)}` : ""}`);
  return (
    <>
      <h1>Operations</h1>
      <OpsNav />
      <Show result={result} what="overview">
        {(o) => (
          <>
            {o.sites.length > 1 && (
              <p className="filters">
                <Field label="Site">{(id) => <select id={id} value={site} onChange={(e) => setParams(e.target.value ? { site: e.target.value } : {})}>
                    <option value="">Every site</option>
                    {o.sites.map((s) => <option key={s}>{s}</option>)}
                  </select>}</Field>
              </p>
            )}
            <div className="kpis">
              <div className="kpi"><div className="kpi-label">Active sensors</div><div className="kpi-value">{o.active}</div></div>
              <div className="kpi"><div className="kpi-label">Without a current report</div><div className="kpi-value">{o.stale_count}</div></div>
              <div className="kpi"><div className="kpi-label">Failing binds or losses</div><div className="kpi-value">{o.failed.length}</div></div>
              <div className="kpi"><div className="kpi-label">Delivery problems</div><div className="kpi-value">{o.faults.length}</div></div>
            </div>
            {o.sites.length === 0 && <Empty>You hold no role on a site. Site roles are granted by an administrator.</Empty>}
            {o.stale.length > 0 && (
              <section>
                <h2>Sensors without a current report</h2>
                <ul>{o.stale.map((s) => <li key={s.name}><Link to={deploymentPath(s.name)}>{s.name}</Link> · {s.seen ? <>last seen <Time at={s.seen} /></> : "never reported"}</li>)}</ul>
              </section>
            )}
            {o.failed.length > 0 && (
              <section>
                <h2>Failing binds, losses and receipt faults</h2>
                <ul>{o.failed.map((s) => <li key={s.name}><Link to={`/ops/fleet?q=${encodeURIComponent(s.name)}`}>{s.name}</Link>{s.loss > 0 && ` · ${s.loss} events lost`}{s.receipt_fault && " · receipt fault"}</li>)}</ul>
              </section>
            )}
            {o.faults.length > 0 && (
              <section>
                <h2>Delayed or rejected deliveries</h2>
                <Table label="Delivery problems">
                  <thead><tr><th>Sensor</th><th>Destination</th><th>State</th><th>Records</th><th>Oldest</th></tr></thead>
                  <tbody>
                    {o.faults.map((f) => (
                      <tr key={`${f.sensor}/${f.destination}/${f.state}`}>
                        <td>{f.sensor}</td><td><Link to={deliveryPath(f.sensor, f.destination)}>{f.destination}</Link></td>
                        <td>{f.state}</td><td>{f.total}</td><td>{f.oldest ? <Time at={f.oldest} /> : "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </section>
            )}
            <section>
              <h2>Latest trip tests</h2>
              {o.checks.length === 0 ? <p className="muted">No trip tests yet. Start one from a deployment.</p> : (
                <ul>{o.checks.map((c) => <li key={c.id}><Link to={`${deploymentPath(c.sensor)}/checks/${c.id}`}>{c.sensor} · {c.placement} → {c.destination}</Link> · {c.state} · <Time at={c.issued} /></li>)}</ul>
              )}
            </section>
            <section>
              <h2>Recent configuration changes</h2>
              {o.changes.length === 0 ? <p className="muted">No changes yet.</p> : (
                <ul>{o.changes.map((c, i) => <li key={i}><Link to={deploymentPath(c.sensor)}>{c.sensor}</Link>: {c.operation} by {c.actor} · <Time at={c.at} /></li>)}</ul>
              )}
            </section>
          </>
        )}
      </Show>
    </>
  );
}

type FindingRow = { id: number; title: string; rule: string; severity: Severity; disposition: string; incident: number | null; site: string; sensor: string; audience: string; placement: string; observed: string; received: string };
type FindingPage = Paged<FindingRow> & { choices: { site: string[]; audience: string[]; disposition: string[]; rule: string[] } };
const FINDING_FILTERS = ["q", "site", "audience", "rule", "disposition", "sort", "page"] as const;

/** /ops/findings: every finding on your sites, with filters that stay in the address. */
export function OpsFindings() {
  usePageTitle("Findings");
  const [params, setParams] = useSearchParams();
  const query = new URLSearchParams();
  for (const key of FINDING_FILTERS) if (params.get(key)) query.set(key, params.get(key)!);
  const { result } = useLoad<FindingPage>(`/operations/findings?${query}`);
  const [q, setQ] = useState(params.get("q") ?? "");
  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next);
  };
  return (
    <>
      <h1>Findings</h1>
      <OpsNav />
      <form className="filters" role="search" onSubmit={(e: FormEvent) => { e.preventDefault(); set("q", q.trim()); }}>
        <Field label="Search">{(id) => <input id={id} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Title, placement or DF-id" />}</Field>
        <button type="submit">Search</button>
        {result.state === "ready" && (["site", "audience", "rule", "disposition"] as const).map((key) => (
          <Field key={key} label={key[0].toUpperCase() + key.slice(1)}>
            {(id) => (
              <select id={id} value={params.get(key) ?? ""} onChange={(e) => set(key, e.target.value)}>
                <option value="">Any</option>
                {result.data.choices[key].map((v) => <option key={v}>{v}</option>)}
              </select>
            )}
          </Field>
        ))}
        <Field label="Order">{(id) => <select id={id} value={params.get("sort") ?? "observed"} onChange={(e) => set("sort", e.target.value === "observed" ? "" : e.target.value)}>
            <option value="observed">Newest observed</option>
            <option value="received">Newest received</option>
          </select>}</Field>
      </form>
      <Show result={result} what="findings">
        {(p) => p.items.length === 0 ? <Empty>No findings match.</Empty> : (
          <>
            <Table label="Findings">
              <thead><tr><th>Finding</th><th>Severity</th><th>State</th><th>Site and sensor</th><th>Placement</th><th>Observed</th><th></th></tr></thead>
              <tbody>
                {p.items.map((f) => (
                  <tr key={f.id}>
                    <td>{f.incident ? <Link to={`/incidents/${f.incident}`}>{f.title}</Link> : f.title}<div className="muted small">DF-{f.id}, {f.rule}</div></td>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td><IncidentStateBadge state={f.disposition as IncidentState} /></td>
                    <td>{sensorName(f.sensor)}<span className="sub">{f.site}</span></td>
                    <td className="ident">{f.placement || "—"}{f.audience && <span className="muted small"> ({f.audience})</span>}</td>
                    <td><Time at={f.observed} /></td>
                    <td className="fit"><Link to={`/ops/findings/${f.id}/intelligence`}>STIX handoff</Link></td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pager page={p.page} pages={p.pages} go={(n) => set("page", String(n))} />
          </>
        )}
      </Show>
    </>
  );
}

type ObservationRow = { id: number; event_id: string; observed: string; action: string; outcome: string; placement: string; sensor: string; peer: string };

/** /ops/observations: every observation, newest first. */
export function OpsObservations() {
  usePageTitle("Observations");
  const [params, setParams] = useSearchParams();
  const page = params.get("page") ?? "1";
  const term = params.get("q") ?? "";
  const { result } = useLoad<Paged<ObservationRow>>(`/operations/observations?q=${encodeURIComponent(term)}&page=${page}`);
  const [q, setQ] = useState(term);
  return (
    <>
      <h1>Observations</h1>
      <OpsNav />
      <form className="filters" role="search" onSubmit={(e) => { e.preventDefault(); setParams(q.trim() ? { q: q.trim() } : {}); }}>
        <Field label="Search">{(id) => <input id={id} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Event id, placement or action" />}</Field>
        <button type="submit">Search</button>
      </form>
      <Show result={result} what="observations">
        {(p) => p.items.length === 0 ? <Empty>No observations match.</Empty> : (
          <>
            <Table label="Observations">
              <thead><tr><th>Observed</th><th>Sensor</th><th>Peer</th><th>Action</th><th>Placement</th><th>Outcome</th></tr></thead>
              <tbody>
                {p.items.map((o) => (
                  <tr key={o.id}>
                    <td><Link to={observationPath(o.id)}><Time at={o.observed} /></Link></td>
                    <td>{sensorName(o.sensor)}</td><td><Link className="mono" to={`/sources/${encodeURIComponent(o.peer)}`}>{o.peer}</Link></td>
                    <td>{o.action}</td><td className="ident">{o.placement || "—"}</td><td>{o.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pager page={p.page} pages={p.pages} go={(n) => setParams({ ...(term ? { q: term } : {}), page: String(n) })} />
          </>
        )}
      </Show>
    </>
  );
}

type ObservationView = {
  id: number; event_id: string; action: string; outcome: string; observed: string; ingested: string; site: string; sensor: string;
  listener: string; revision: number; peer: string; topology: string | null; actor: string | null;
  placement: { id: string; title: string | null; owner: string | null } | null; exception: string | null;
  canary: { label: string | null; kind: string; rows: [string, string][]; folded: number | null; preview: string | null } | null;
  sent: [string, string][]; finding: { id: number; incident: number | null } | null;
};

/** /ops/observations/:id: one observation as the sensor sent it. */
export function OpsObservation() {
  const { id = "" } = useParams();
  usePageTitle(`Observation ${id}`);
  const { result } = useLoad<ObservationView>(`/operations/observations/${encodeURIComponent(id)}`);
  return (
    <>
      <p className="crumbs"><Link to="/ops/observations">Observations</Link></p>
      <Show result={result} what="observation">
        {(o) => (
          <>
            <h1>{o.action} {o.placement?.title ?? o.canary?.kind ?? o.placement?.id ?? ""}</h1>
            <dl className="facts">
              <dt>Event</dt><dd><code>{o.event_id}</code></dd>
              <dt>Observed</dt><dd><Time at={o.observed} /> (received <Time at={o.ingested} />)</dd>
              <dt>Where</dt><dd>{o.site} · <Link to={deploymentPath(o.sensor)}>{o.sensor}</Link> · listener {o.listener} · revision {o.revision}</dd>
              <dt>Peer</dt><dd><Link to={`/sources/${encodeURIComponent(o.peer)}`}>{o.peer}</Link>{o.topology && ` (${o.topology})`}</dd>
              <dt>Outcome</dt><dd>{o.outcome}</dd>
              {o.placement && <><dt>Placement</dt><dd>{o.placement.id}{o.placement.owner && ` · owner ${o.placement.owner}`}</dd></>}
              {o.exception && <><dt>Exception</dt><dd>{o.exception}</dd></>}
              <dt>Finding</dt><dd>{o.finding ? (o.finding.incident ? <Link to={`/incidents/${o.finding.incident}`}>DF-{o.finding.id}</Link> : `DF-${o.finding.id}`) : "None raised"}</dd>
            </dl>
            {o.canary && (
              <section>
                <h2>Canary token</h2>
                <p>{o.canary.kind}{o.canary.label ? `: ${o.canary.label}` : ""}{o.canary.folded ? ` · ${o.canary.folded} repeats folded in` : ""}</p>
                <dl className="facts">{o.canary.rows.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
                {o.canary.preview && <pre className="preview">{o.canary.preview}</pre>}
              </section>
            )}
            {o.sent.length > 0 && (
              <section>
                <h2>What the source sent</h2>
                <dl className="facts">{o.sent.map(([k, v], i) => <Fragment key={i}><dt>{k}</dt><dd><code>{v}</code></dd></Fragment>)}</dl>
              </section>
            )}
          </>
        )}
      </Show>
    </>
  );
}

type PlacementRow = {
  sensor: string; site: string; id: string; title: string | null; audience: string | null; owner: string | null; listener: string | null;
  valid_from: string | null; expires: string | null; current: boolean; findings: { id: number; incident: number | null }[];
};

/** /ops/placements: every placement your sensors have had, a page at a time, with the search in the address. */
export function OpsPlacements() {
  usePageTitle("Placements");
  const [params, setParams] = useSearchParams();
  const asked = params.get("q") ?? "";
  const page = params.get("page") ?? "1";
  const { result } = useLoad<Paged<PlacementRow>>(`/operations/placements?q=${encodeURIComponent(asked)}&page=${encodeURIComponent(page)}`);
  const [q, setQ] = useState(asked);
  return (
    <>
      <h1>Placements</h1>
      <OpsNav />
      <form className="filters" role="search" onSubmit={(e: FormEvent) => { e.preventDefault(); setParams(q.trim() ? { q: q.trim() } : {}); }}>
        <Field label="Search">{(id) => <input id={id} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Placement, sensor, site or owner" />}</Field>
        <button type="submit">Filter</button>
      </form>
      <Show result={result} what="placements">
        {({ items, page: at, pages, count }) => items.length === 0 ? <Empty>{asked ? "No placement matches this." : "No placements yet. A deployment's manifest defines them."}</Empty> : (
          <>
          <p className="muted">{count.toLocaleString("en-US")} placement{count === 1 ? "" : "s"}</p>
          <Table label="Placements">
            <thead><tr><th>Placement</th><th>Sensor</th><th>Audience</th><th>Owner</th><th>Valid</th><th>Findings</th></tr></thead>
            <tbody>
              {items.map((p) => (
                <tr key={`${p.sensor}/${p.id}`}>
                  <td>{p.title ?? p.id} <span className="muted small">{p.id}</span>{!p.current && <div className="muted small">No longer in the desired revision</div>}</td>
                  <td><Link to={deploymentPath(p.sensor)}>{p.sensor}</Link> <span className="muted small">{p.site}</span></td>
                  <td>{p.audience}</td><td>{p.owner ?? "—"}</td>
                  <td>{p.valid_from || p.expires ? <>{p.valid_from && <>From <Time at={p.valid_from} /> </>}{p.expires && <>until <Time at={p.expires} /></>}</> : "Always"}</td>
                  <td>{p.findings.length === 0 ? "None" : p.findings.map((f) => f.incident ? <Link key={f.id} to={`/incidents/${f.incident}`}>DF-{f.id} </Link> : <span key={f.id}>DF-{f.id} </span>)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pager page={at} pages={pages} words={["Back", "Next"]} go={(n) => setParams({ ...(asked ? { q: asked } : {}), page: String(n) })} />
          </>
        )}
      </Show>
    </>
  );
}
