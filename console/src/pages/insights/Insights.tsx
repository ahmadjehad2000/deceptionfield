import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import type { Client, Insights as Data, SourceRange } from "../../api/types";
import { AttackMatrix } from "../../charts/AttackMatrix";
import { BarList } from "../../charts/BarList";
import { Figure, Key } from "../../charts/Figure";
import { bucketLabel, count } from "../../charts/format";
import { Heatmap, HeatScale } from "../../charts/Heatmap";
import { Change, duration, Kpi } from "../../charts/Kpi";
import { SERIES, SEVERITY_FILL, SEVERITY_ORDER } from "../../charts/palette";
import { Sparkline } from "../../charts/Sparkline";
import { TimeSeries } from "../../charts/TimeSeries";
import { NotLookedUp } from "./NotLookedUp";
import { WorldMap } from "../../charts/WorldMap";
import { SourceChip } from "../../components/SourceChip";
import { SEVERITY } from "../../labels";
import { useSession } from "../../session";
import { useLoad } from "../../useLoad";
import { RANGES, sourcePath } from "../Sources";

const PERIOD: Record<SourceRange, string> = { "24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days" };
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const pct = (part: number, whole: number) => (whole ? Math.round((part / whole) * 100) : 0);

type Shown = { state: "loading" } | { state: "error" } | { state: "ready"; data: Data; refreshing: boolean };

/**
 * What the decoys saw over a range, across the clients you may see (or one, `client`): headline figures against
 * the range before, findings over time, where sources come from, the ATT&CK techniques and kill-chain stages
 * reached, and, for an MSSP, what reached more than one client. Every chart has a table view.
 */
export function Insights({ client }: { client?: string }) {
  const { me } = useSession();
  const [range, setRange] = useState<SourceRange>("7d");
  const [only, setOnly] = useState(client ?? "");
  const [shown, setShown] = useState<Shown>({ state: "loading" });
  const staff = !me?.portal && !client;
  const clients = useLoad<Client[]>(staff ? "/clients" : null);
  const query = `/insights?range=${range}${only ? `&client=${encodeURIComponent(only)}` : ""}`;

  useEffect(() => {
    let live = true;
    // Refetch keeps the frame: the old figures stay, dimmed, until the new ones arrive.
    setShown((s) => (s.state === "ready" ? { ...s, refreshing: true } : { state: "loading" }));
    api<Data>("GET", query).then((data) => live && setShown({ state: "ready", data, refreshing: false }), () => live && setShown({ state: "error" }));
    return () => {
      live = false;
    };
  }, [query]);

  const filters = (
    <div className="filters">
      <div className="field">
        <label htmlFor="insights-range">Range</label>
        <select id="insights-range" value={range} onChange={(e) => setRange(e.target.value as SourceRange)}>
          {Object.entries(RANGES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </div>
      {staff && (
        <div className="field">
          <label htmlFor="insights-client">Client</label>
          <select id="insights-client" value={only} onChange={(e) => setOnly(e.target.value)}>
            <option value="">All clients</option>
            {clients.result.state === "ready" && clients.result.data.map((c) => <option key={c.slug} value={c.slug}>{c.name}</option>)}
          </select>
        </div>
      )}
    </div>
  );

  if (shown.state === "loading") return <>{filters}<p role="status">Loading insights</p></>;
  if (shown.state === "error") return <>{filters}<p role="alert" className="fail">Insights could not be loaded.</p></>;
  const d = shown.data;
  const k = d.kpis;
  const period = PERIOD[d.range];
  const findings = d.timeline.reduce((n, p) => n + SEVERITY_ORDER.reduce((m, s) => m + p[s], 0), 0);
  const many = staff && !only;
  const series = [...SEVERITY_ORDER].map((s) => ({ key: s, label: SEVERITY[s], color: SEVERITY_FILL[s] }));
  const weekMax = Math.max(0, ...d.week.flat());
  const s = d.sources;
  const countriesOk = (d.lookup?.countries ?? "ok") === "ok";
  const listsOk = (d.lookup?.lists ?? "ok") === "ok";

  return (
    <div className="insights" style={{ opacity: shown.refreshing ? 0.6 : 1 }} aria-busy={shown.refreshing}>
      {filters}
      <div className="kpis">
        <Kpi label="Incidents opened" value={k.incidents.value ?? 0} change={<Change delta={k.incidents} upIs="bad" period={period} />} />
        <Kpi label="High or critical" value={k.serious.value ?? 0} change={<Change delta={k.serious} upIs="bad" period={period} />} />
        <Kpi label="Unresolved now" value={k.unresolved} />
        <Kpi label="Hits on decoys" value={k.hits.value ?? 0} change={<Change delta={k.hits} upIs="neutral" period={period} />} />
        <Kpi label="Sources" value={k.sources.value ?? 0} change={<Change delta={k.sources} upIs="neutral" period={period} />} />
        {many && <Kpi label="Clients with an incident" value={k.clients.value ?? 0} change={<Change delta={k.clients} upIs="bad" period={period} />} />}
        <Kpi label="Mean time to acknowledge" value={duration(k.mtta.value)} hint="From an incident opening to its acknowledgement, over the incidents opened in the range"
          change={<Change delta={k.mtta} upIs="bad" period={period} format={duration} />} />
        <Kpi label="Mean time to resolve" value={duration(k.mttr.value)}
          change={<Change delta={k.mttr} upIs="bad" period={period} format={duration} />} />
      </div>

      <Figure
        title="What the decoys raised"
        subtitle={`${count(findings)} findings by severity, ${count(k.hits.value ?? 0)} hits, ${RANGES[d.range].toLowerCase()}`}
        legend={series.map((x) => <Key key={x.key} color={x.color} label={x.label} />)}
        columns={[{ key: "t", label: "From" }, { key: "hits", label: "Hits", numeric: true }, { key: "incidents", label: "Incidents opened", numeric: true },
          ...series.map((x) => ({ key: x.key, label: x.label, numeric: true }))]}
        rows={d.timeline.map((p) => ({ ...p, t: bucketLabel(p.t, d.bucket, false) }))}
      >
        <TimeSeries buckets={d.timeline.map((p) => ({ t: p.t, values: { low: p.low, medium: p.medium, high: p.high, critical: p.critical } }))}
          series={series} unit={d.bucket} label={`${findings} findings over ${RANGES[d.range].toLowerCase()}, by severity`} />
      </Figure>

      <div className="viz-block">
        <Figure title="ATT&CK techniques reached" subtitle="Lighter is more findings. Each opens its MITRE page." legend={<HeatScale max={Math.max(0, ...d.attack.map((t) => t.findings))} />}
          columns={[{ key: "technique", label: "Technique" }, { key: "name", label: "Name" }, { key: "tactics", label: "Tactics" }, { key: "findings", label: "Findings", numeric: true }]}
          rows={d.attack.map((t) => ({ ...t, tactics: t.tactics.join(", ") }))}>
          <AttackMatrix tactics={d.tactics} techniques={d.attack} />
        </Figure>
      </div>
      <div className="viz-grid-2">
        <Figure title="How far they got" subtitle="Incidents that reached each stage"
          columns={[{ key: "label", label: "Stage" }, { key: "incidents", label: "Incidents", numeric: true }]} rows={d.funnel}>
          <BarList label="Incidents per kill-chain stage" items={d.funnel.map((f) => ({ key: f.stage, label: f.label, value: f.incidents }))} />
        </Figure>
        <Figure title="What deception sees that blocklists don't"
          subtitle="Public sources that no open blocklist lists: the ones only a decoy catches"
          columns={[{ key: "what", label: "Sources" }, { key: "n", label: "Count", numeric: true }]}
          rows={[{ what: "Public", n: s.public }, { what: "On no blocklist", n: s.unlisted }, { what: "Internal", n: s.internal }, { what: "New in this range", n: s.new }, { what: "Seen before", n: s.returning }]}>
          {listsOk ? (
            <div className="hero-stat"><strong>{pct(s.unlisted, s.public)}%</strong><span className="muted">of {count(s.public)} public sources were on no blocklist</span></div>
          ) : <NotLookedUp state={d.lookup!.lists} error={d.lookup!.error} staff={d.lookup!.staff} what="the blocklists" />}
          <div className="segbar" role="img" aria-label={`${s.new} new sources and ${s.returning} seen before`}>
            {s.new > 0 && <span style={{ flex: s.new, background: SERIES[0] }} />}
            {s.returning > 0 && <span style={{ flex: s.returning, background: SERIES[1] }} />}
          </div>
          <div className="viz-legend"><Key color={SERIES[0]} label={`${count(s.new)} new`} /><Key color={SERIES[1]} label={`${count(s.returning)} seen before`} /></div>
        </Figure>
      </div>

      <div className="viz-grid-2">
        <Figure title="Who is knocking" subtitle="The busiest sources"
          columns={[{ key: "peer", label: "Source" }, { key: "incidents", label: "Incidents", numeric: true }, { key: "hits", label: "Hits", numeric: true }]}
          rows={d.top_sources.map((r) => ({ peer: r.peer, incidents: r.incidents, hits: r.hits }))}
          actions={<Link className="viz-link" to="/sources">All sources</Link>}>
          {d.top_sources.length ? (
            <ol className="top-sources">
              {d.top_sources.map((r) => (
                <li key={r.peer}>
                  <span className="source-cell"><Link className="mono" to={sourcePath(r.peer)}>{r.peer}</Link><SourceChip profile={r.profile} /></span>
                  <Sparkline values={r.spark} label={`${r.hits} hits`} />
                  <span className="top-n">{count(r.hits)}</span>
                </li>
              ))}
            </ol>
          ) : <p className="muted">No source in this range.</p>}
        </Figure>
        <Figure title="Where they come from" subtitle={countriesOk ? `${count(s.public)} public and ${count(s.internal)} internal sources` : `${count(s.total)} sources, countries unknown`}
          legend={countriesOk ? <HeatScale max={Math.max(0, ...d.countries.map((c) => c.hits))} /> : undefined}
          columns={[{ key: "name", label: "Country" }, { key: "hits", label: "Hits", numeric: true }]} rows={d.countries}>
          {countriesOk ? (
            <>
              <WorldMap rows={d.countries} label={`Hits from ${d.countries.length} countries`} />
              <BarList label="Hits by country" items={d.countries.slice(0, 5).map((c) => ({ key: c.country, label: c.name, value: c.hits }))} />
            </>
          ) : <NotLookedUp state={d.lookup!.countries} error={d.lookup!.error} staff={d.lookup!.staff} what="the countries" />}
        </Figure>
      </div>

      <div className="viz-grid-2">
        <Figure title="When they act" subtitle={`Hits by weekday and hour (${d.time_zone})`} legend={<HeatScale max={weekMax} />}
          columns={[{ key: "day", label: "Day" }, ...Array.from({ length: 24 }, (_, h) => ({ key: String(h), label: `${h}:00`, numeric: true }))]}
          rows={d.week.map((hours, i) => ({ day: DAYS[i], ...Object.fromEntries(hours.map((n, h) => [String(h), n])) }))}>
          <Heatmap rows={d.week.map((hours, i) => ({ key: DAYS[i], label: DAYS[i], cells: hours }))} columns={Array.from({ length: 24 }, (_, h) => String(h).padStart(2, "0"))}
            every={3} labelWidth={44} label={`Hits by weekday and hour, ${d.time_zone}`} cellLabel={(row, h) => `${row.label} ${String(h).padStart(2, "0")}:00`} />
        </Figure>
        <Figure title="User names tried" columns={[{ key: "username", label: "User name" }, { key: "tries", label: "Tries", numeric: true }]} rows={d.top_usernames}>
          {d.top_usernames.length ? <BarList label="User names tried" items={d.top_usernames.map((u) => ({ key: u.username, label: u.username, value: u.tries }))} /> : <p className="muted">No sign-in tried in this range.</p>}
        </Figure>
      </div>

      <div className="viz-grid-2">
        <Figure title="Decoys hit most" columns={[{ key: "decoy", label: "Decoy" }, { key: "hits", label: "Hits", numeric: true }]}
          rows={d.top_decoys.map((x) => ({ decoy: `${x.sensor} ${x.protocol || x.listener}`, hits: x.hits }))}>
          <BarList label="Decoys hit most" items={d.top_decoys.map((x) => ({ key: `${x.sensor}/${x.listener}`, label: `${x.sensor} · ${x.protocol || x.listener}`, value: x.hits }))} />
        </Figure>
        <Figure title="Rules raised" columns={[{ key: "title", label: "Rule" }, { key: "findings", label: "Findings", numeric: true }]} rows={d.rules}>
          {d.rules.length ? <BarList label="Rules raised" items={d.rules.map((r) => ({ key: r.rule, label: r.title, value: r.findings }))} /> : <p className="muted">No finding in this range.</p>}
        </Figure>
      </div>

      {d.campaigns && (d.campaigns.sources.length > 0 || d.campaigns.passwords.length > 0) && (
        <section>
          <h2>Across clients</h2>
          <p className="muted">What reached two or more of your clients in this range: the same campaign, seen from several places.</p>
          <div className="viz-grid-2">
            <Figure title="Sources at several clients" columns={[{ key: "ip", label: "Source" }, { key: "clients", label: "Clients", numeric: true }, { key: "hits", label: "Hits", numeric: true }]}
              rows={d.campaigns.sources.map((r) => ({ ip: r.ip, clients: r.clients, hits: r.hits }))}>
              <ol className="top-sources">
                {d.campaigns.sources.map((r) => (
                  <li key={r.ip}>
                    <span className="source-cell"><Link className="mono" to={sourcePath(r.ip)}>{r.ip}</Link><SourceChip profile={r.profile} /></span>
                    <span className="muted">{r.clients} clients</span>
                    <span className="top-n">{count(r.hits)}</span>
                  </li>
                ))}
              </ol>
            </Figure>
            <Figure title="Passwords sprayed at several clients" subtitle="Matched by keyed digest; the password itself is never shown"
              columns={[{ key: "label", label: "Password" }, { key: "clients", label: "Clients", numeric: true }, { key: "sources", label: "Sources", numeric: true }, { key: "tries", label: "Tries", numeric: true }, { key: "usernames", label: "With user names" }]}
              rows={d.campaigns.passwords.map((p) => ({ ...p, usernames: p.usernames.join(", ") }))}>
              {d.campaigns.passwords.length ? (
                <ol className="top-sources">
                  {d.campaigns.passwords.map((p) => (
                    <li key={p.label}>
                      <span>{p.label}<span className="muted"> · {p.usernames.join(", ") || "no user name"}</span></span>
                      <span className="muted">{p.clients} clients, {p.sources} {p.sources === 1 ? "source" : "sources"}</span>
                      <span className="top-n">{count(p.tries)}</span>
                    </li>
                  ))}
                </ol>
              ) : <p className="muted">None in this range.</p>}
            </Figure>
          </div>
        </section>
      )}
    </div>
  );
}
