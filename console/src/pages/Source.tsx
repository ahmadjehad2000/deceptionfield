import { useEffect, useRef } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import type { SourceDetail, SourceRange } from "../api/types";
import { BarList } from "../charts/BarList";
import { Figure, Key } from "../charts/Figure";
import { bucketLabel, count } from "../charts/format";
import { Heatmap, HeatScale } from "../charts/Heatmap";
import { OTHER, SERIES } from "../charts/palette";
import { TimeSeries, type Series } from "../charts/TimeSeries";
import { IncidentStateBadge, SeverityBadge } from "../components/Badge";
import { asLabel, CATEGORY, place, SourceChip } from "../components/SourceChip";
import { Table } from "../components/Table";
import { useSession } from "../session";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";
import { attackUrl } from "./incident/Evidence";
import { RANGES, sourcePath } from "./Sources";
import { NotFound } from "../components/NotFound";

const WHY = { password: "Same password", tool: "Same tool", network: "Same network", asn: "Same AS" } as const;
const PTR_STATE = { off: "Off", pending: "Pending (needs the fetch profile's Tor)", done: "None", failed: "Lookup failed" } as const;

/** /sources/:ip — everything one address touched at the clients you may see. */
export function Source() {
  const { ip = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const range = (params.get("range") as SourceRange) || "30d";
  const { result } = useLoad<SourceDetail>(`/sources/${encodeURIComponent(ip)}?range=${range}`);
  const { me } = useSession();
  usePageTitle(ip);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), [ip]);

  if (result.state === "loading") return <p role="status">Loading</p>;
  if (result.state === "error" && result.status === 404)
    return <NotFound title="Source not seen" back={{ to: "/sources", label: "Back to sources" }}>None of your decoys saw this address.</NotFound>;
  if (result.state === "error") {
    return (
      <div role="alert">
        <p className="crumbs"><Link to="/sources">Sources</Link></p>
        <p>{result.status === 404 ? "None of your decoys saw this address." : "This source could not be loaded."}</p>
      </div>
    );
  }
  const s = result.data;
  const p = s.profile;
  const many = !me?.portal;
  const clientName = Object.fromEntries(s.clients.map((c) => [c.client, c.client_name]));
  // Colour follows the client, ordered by name, so a range change never repaints a client.
  const order = [...s.clients].map((c) => c.client).sort();
  const series: Series[] = order.slice(0, SERIES.length).map((slug, i) => ({ key: slug, label: clientName[slug] ?? slug, color: SERIES[i] }));
  if (order.length > SERIES.length) series.push({ key: "__other", label: "Other clients", color: OTHER });
  const bucketTimes = s.timeline[0]?.points.map((pt) => pt.t) ?? [];
  const buckets = bucketTimes.map((t, i) => {
    const values: Record<string, number> = {};
    for (const row of s.timeline) {
      const key = order.indexOf(row.client) < SERIES.length ? row.client : "__other";
      values[key] = (values[key] ?? 0) + (row.points[i]?.n ?? 0);
    }
    return { t, values };
  });
  const incidentsTotal = s.clients.reduce((n, c) => n + c.incidents, 0);

  return (
    <div>
      <p className="crumbs"><Link to="/sources">Sources</Link> <span aria-hidden="true">/</span> <span className="mono">{s.ip}</span></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}><span className="mono">{s.ip}</span></h1>
        <SourceChip profile={p} />
        <div className="push field">
          <label htmlFor="source-range" className="visually-hidden">Range</label>
          <select id="source-range" value={range} onChange={(e) => setParams({ range: e.target.value }, { replace: true })}>
            {Object.entries(RANGES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
      </div>
      {(s.hosts ?? []).length > 0 && (
        <p className="note-ok">
          This address is one of your own hosts: the agent{" "}
          {(s.hosts ?? []).map((h, n) => (
            <span key={h.sensor}>{n > 0 && ", "}<Link to={`/clients/${encodeURIComponent(h.client)}/agents/${encodeURIComponent(h.sensor)}`}>{h.sensor}</Link> ({h.client})</span>
          ))}{" "}
          reports it.
        </p>
      )}

      <dl className="stats">
        {p?.scope === "public" ? (
          <>
            <div><dt>Location</dt><dd>{place(p) || "Unknown"}</dd></div>
            <div><dt>Network</dt><dd>{asLabel(p) || "Unknown"}{p.routed === false ? " (not routed)" : ""}</dd></div>
            <div><dt>Kind</dt><dd>{CATEGORY[p.category]}</dd></div>
            <div><dt>Reverse DNS</dt><dd>{p.ptr ? <span className="mono">{p.ptr}{p.ptr_confirmed ? "" : " (not confirmed)"}</span> : PTR_STATE[p.ptr_state]}</dd></div>
            <div><dt>Blocklists</dt><dd>{p.feeds.some((f) => f.category !== "tor-exit") ? p.feeds.filter((f) => f.category !== "tor-exit").map((f) => f.title).join(", ") : "On none"}</dd></div>
          </>
        ) : (
          <div><dt>Address</dt><dd>{p ? (p.scope === "private" ? "Internal: inside a client's own network" : "Reserved") : "Not profiled yet"}</dd></div>
        )}
        <div><dt>First seen</dt><dd>{s.first_seen ? <Time at={s.first_seen} /> : "Never"}</dd></div>
        <div><dt>Last seen</dt><dd>{s.last_seen ? <Time at={s.last_seen} /> : "Never"}</dd></div>
      </dl>

      <div className="kpis">
        {many && <Kpi label="Clients" value={s.clients.length} />}
        <Kpi label="Incidents" value={incidentsTotal} />
        <Kpi label="Hits" value={s.hits} />
        <Kpi label="Decoys touched" value={s.decoys_touched} />
        <Kpi label="Passwords tried" value={s.passwords} />
      </div>

      <Figure
        title={`Activity, ${RANGES[range].toLowerCase()}`}
        subtitle={many && s.clients.length > 1 ? "Hits per client" : "Hits"}
        legend={series.length > 1 ? series.map((x) => <Key key={x.key} color={x.color} label={x.label} />) : undefined}
        columns={[{ key: "t", label: "From" }, ...series.map((x) => ({ key: x.key, label: x.label, numeric: true }))]}
        rows={buckets.map((b) => ({ t: bucketLabel(b.t, s.bucket, false), ...Object.fromEntries(series.map((x) => [x.key, b.values[x.key] ?? 0])) }))}
      >
        <TimeSeries buckets={buckets} series={series} unit={s.bucket} label={`${s.hits} hits from ${s.ip}`} />
      </Figure>

      {many && s.clients.length > 1 && (
        <div className="viz-grid-2">
          <Figure
            title="Clients by day" subtitle="When it reached each client" legend={<HeatScale max={Math.max(0, ...s.timeline.flatMap((r) => r.points.map((pt) => pt.n)))} />}
            columns={[{ key: "client", label: "Client" }, { key: "hits", label: "Hits", numeric: true }]}
            rows={s.clients.map((c) => ({ client: c.client_name, hits: c.hits }))}
          >
            <Heatmap
              rows={s.timeline.map((row) => ({ key: row.client, label: clientName[row.client] ?? row.client, cells: row.points.map((pt) => pt.n) }))}
              columns={bucketTimes.map((t) => bucketLabel(t, s.bucket))}
              every={Math.max(1, Math.ceil(bucketTimes.length / 8))}
              labelWidth={150}
              label={`Hits per client per ${s.bucket}`}
              cellLabel={(row, c) => `${row.label}, ${bucketLabel(bucketTimes[c], s.bucket, false)}`}
            />
          </Figure>
          <Figure title="Decoys touched" subtitle={s.decoys_touched > s.decoys.length ? `The ${s.decoys.length} it touched most, of ${count(s.decoys_touched)}` : undefined} columns={[{ key: "decoy", label: "Decoy" }, { key: "hits", label: "Hits", numeric: true }]}
            rows={s.decoys.map((d) => ({ decoy: `${d.sensor} ${d.listener}`, hits: d.hits }))}>
            <BarList label="Decoys touched" items={s.decoys.slice(0, 10).map((d) => ({ key: `${d.sensor}/${d.listener}`, label: `${d.sensor} · ${d.protocol || d.listener}`, value: d.hits }))} />
          </Figure>
        </div>
      )}

      <section>
        <h2>Clients</h2>
        <Table label="Clients this source reached">
          <thead><tr><th>Client</th><th className="num">Incidents</th><th>Highest</th><th className="num">Hits</th><th>First seen</th><th>Last seen</th></tr></thead>
          <tbody>
            {s.clients.map((c) => (
              <tr key={c.client}>
                <td><Link to={`/clients/${encodeURIComponent(c.client)}`}>{c.client_name}</Link></td>
                <td className="num">{c.incidents}</td>
                <td className="fit">{c.severity ? <SeverityBadge severity={c.severity} /> : <span className="muted">None</span>}</td>
                <td className="num">{c.hits}</td>
                <td className="fit"><Time at={c.first_seen} /></td>
                <td className="fit"><Time at={c.last_seen} /></td>
              </tr>
            ))}
          </tbody>
        </Table>
      </section>

      {s.attack.length > 0 && (
        <section>
          <h2>ATT&amp;CK techniques</h2>
          <ul className="chips">
            {s.attack.map((t) => (
              <li key={t.technique}><a href={attackUrl(t.technique)} rel="noopener noreferrer">{t.technique}</a> <span className="muted">{count(t.findings)}</span></li>
            ))}
          </ul>
          <ul>{s.rules.map((r) => <li key={r.rule}>{r.title} <span className="muted">({r.findings})</span></li>)}</ul>
        </section>
      )}

      {(s.usernames.length > 0 || s.tools.length > 0) && (
        <div className="viz-grid-2">
          {s.usernames.length > 0 && (
            <Figure title="User names tried" subtitle={`By method: ${s.methods.map((m) => `${m.method} ${m.tries}`).join(", ")}`}
              columns={[{ key: "username", label: "User name" }, { key: "tries", label: "Tries", numeric: true }]} rows={s.usernames}>
              <BarList label="User names tried" items={s.usernames.slice(0, 10).map((u) => ({ key: u.username, label: u.username, value: u.tries }))} />
            </Figure>
          )}
          {s.tools.length > 0 && (
            <Figure title="Tools" subtitle="Client fingerprints, named where known"
              columns={[{ key: "tool", label: "Tool" }, { key: "fingerprint", label: "Fingerprint" }, { key: "hits", label: "Hits", numeric: true }]}
              rows={s.tools.map((t) => ({ tool: t.tool ?? "Unknown", fingerprint: t.fingerprint, hits: t.hits }))}>
              <BarList label="Tools" items={s.tools.map((t) => ({ key: t.fingerprint, label: t.tool ?? `Unknown (${t.fingerprint})`, value: t.hits }))} />
            </Figure>
          )}
        </div>
      )}

      {s.payloads.length > 0 && (
        <section>
          <h2>Payloads it served</h2>
          <Table label="Payloads">
            <thead><tr><th>SHA-256</th><th>Type</th><th className="num">Size</th><th>URL</th><th>Fetched</th></tr></thead>
            <tbody>
              {s.payloads.map((x) => (
                <tr key={x.sha256}>
                  <td className="mono">{x.sha256.slice(0, 16)}…</td>
                  <td>{x.kind}{x.arch ? ` (${x.arch})` : ""}</td>
                  <td className="num">{count(x.size)}</td>
                  <td className="mono">{x.url}</td>
                  <td className="fit">{x.fetched ? <Time at={x.fetched} /> : ""}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </section>
      )}

      {s.related.length > 0 && (
        <section>
          <h2>Related sources</h2>
          <Table label="Related sources">
            <thead><tr><th>Source</th><th>Why</th><th className="num">Hits</th></tr></thead>
            <tbody>
              {s.related.map((r) => (
                <tr key={`${r.ip}-${r.why}`}>
                  <td><span className="source-cell"><Link className="mono" to={sourcePath(r.ip)}>{r.ip}</Link><SourceChip profile={r.profile} /></span></td>
                  <td>{WHY[r.why]}</td>
                  <td className="num">{r.hits}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </section>
      )}

      <section>
        <h2>Incidents</h2>
        <Table label="Incidents from this source">
          <thead><tr><th>Incident</th><th>Severity</th><th>State</th>{many && <th>Client</th>}<th>Opened</th><th>Last seen</th></tr></thead>
          <tbody>
            {s.incidents.map((i) => (
              <tr key={i.id}>
                <td className="fit"><Link to={`/incidents/${i.id}`}>INC-{i.id}</Link></td>
                <td className="fit"><SeverityBadge severity={i.severity} /></td>
                <td className="fit"><IncidentStateBadge state={i.state} /></td>
                {many && <td>{i.client_name}</td>}
                <td className="fit"><Time at={i.opened} /></td>
                <td className="fit"><Time at={i.last_seen} /></td>
              </tr>
            ))}
          </tbody>
        </Table>
      </section>
      {p?.attribution && <p className="muted"><small><a href="https://db-ip.com" rel="noopener noreferrer">IP Geolocation by DB-IP</a></small></p>}
    </div>
  );
}

export function Kpi({ label, value, delta }: { label: string; value: number | string; delta?: React.ReactNode }) {
  return (
    <div className="kpi">
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{typeof value === "number" ? count(value) : value}</div>
      {delta && <div className="kpi-delta">{delta}</div>}
    </div>
  );
}
