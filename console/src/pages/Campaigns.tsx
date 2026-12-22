import { useEffect, useRef } from "react";
import { Link, useSearchParams } from "react-router-dom";
import type { Severity } from "../api/types";
import { SeverityBadge } from "../components/Badge";
import { Empty } from "../components/Empty";
import { Table } from "../components/Table";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";
import { sourcePath } from "./Sources";

export interface Campaign {
  id: string;
  indicators: { kind: "tool" | "password"; value: string; tool: string | null }[];
  sources: { ip: string; hits: number }[];
  source_count: number;
  clients: string[];
  hits: number;
  first: string;
  last: string;
  severity: Severity | null;
}
export interface Campaigns { days: number; campaigns: Campaign[]; common: { kind: string; value: string; sources: number }[] }

const DAYS = [7, 30, 90] as const;
const SHOWN = 5;

const indicator = (i: Campaign["indicators"][number]) =>
  i.kind === "tool" ? `Tool ${i.tool ?? i.value}` : `Password ${i.value}`;

/**
 * /campaigns (MSSP roles): sources grouped across every client by a client tool or a password they shared. A
 * password is compared by its keyed digest, never as text.
 */
export function CampaignsPage() {
  usePageTitle("Campaigns");
  const [params, setParams] = useSearchParams();
  const days = Number(params.get("days")) || 30;
  const { result } = useLoad<Campaigns>(`/campaigns?days=${days}`);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  let body;
  if (result.state === "loading") body = <p role="status">Loading campaigns</p>;
  else if (result.state === "error") body = <p role="alert">Campaigns could not be loaded.</p>;
  else if (result.data.campaigns.length === 0)
    body = <Empty>No campaigns in the last {days} days: no two sources shared a tool or a password.</Empty>;
  else
    body = (
      <Table label="Campaigns">
        <thead>
          <tr><th scope="col">Shared</th><th scope="col">Sources</th><th scope="col">Clients</th><th scope="col">Hits</th><th scope="col">Severity</th><th scope="col">Seen</th></tr>
        </thead>
        <tbody>
          {result.data.campaigns.map((c) => (
            <tr key={c.id}>
              <td><ul className="plain">{c.indicators.map((i) => <li key={`${i.kind}:${i.value}`} className="mono">{indicator(i)}</li>)}</ul></td>
              <td>
                <ul className="plain">
                  {c.sources.slice(0, SHOWN).map((s) => <li key={s.ip}><Link className="mono" to={sourcePath(s.ip)}>{s.ip}</Link> <span className="muted">({s.hits})</span></li>)}
                </ul>
                {c.source_count > SHOWN && <span className="muted">and {c.source_count - SHOWN} more</span>}
              </td>
              <td>{c.clients.map((slug, n) => <span key={slug}>{n > 0 && ", "}<Link to={`/clients/${slug}`}>{slug}</Link></span>)}</td>
              <td>{c.hits.toLocaleString("en-US")}</td>
              <td><SeverityBadge severity={c.severity} /></td>
              <td><Time at={c.first} /> to <Time at={c.last} /></td>
            </tr>
          ))}
        </tbody>
      </Table>
    );
  return (
    <>
      <h1 ref={heading} tabIndex={-1}>Campaigns</h1>
      <p className="lede">Sources across every client that used the same tool or tried the same password. A password is compared by its keyed digest; the text is never compared or shown.</p>
      <label className="field">
        <span className="field-name">Window</span>
        <select value={days} onChange={(e) => setParams({ days: e.target.value })}>
          {DAYS.map((d) => <option key={d} value={d}>Last {d} days</option>)}
        </select>
      </label>
      {body}
      {result.state === "ready" && result.data.common.length > 0 && (
        <p className="muted">
          Too common to link anything: {result.data.common.map((c) => `${c.kind} ${c.value} (${c.sources} sources)`).join("; ")}. The limit is in Settings, Threat intel.
        </p>
      )}
    </>
  );
}
