import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, SourcePage, SourceProfile, SourceRange, SourceRow } from "../api/types";
import { SeverityBadge } from "../components/Badge";
import { Empty } from "../components/Empty";
import { SourceChip } from "../components/SourceChip";
import { Table } from "../components/Table";
import { Sparkline } from "../charts/Sparkline";
import { useSession } from "../session";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";

export const RANGES: Record<SourceRange, string> = { "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", "90d": "Last 90 days" };
const CATEGORIES: Record<SourceProfile["category"], string> = { "tor-exit": "Tor exits", hosting: "Hosting or cloud", other: "ISP or other", internal: "Internal" };
const FILTERS = ["range", "client", "country", "category", "listed", "q"] as const;
const PAGE = 50;

export const sourcePath = (ip: string) => `/sources/${encodeURIComponent(ip)}`;

type Shown = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; items: SourceRow[]; more: boolean; next: "idle" | "loading" | "failed" };

/**
 * /sources: every address the decoys saw in a range, the busiest first. An MSSP reader sees each address across
 * every client, which is how a campaign shows: one address, many clients. A client reader sees their own.
 */
export function Sources() {
  usePageTitle("Sources");
  const { me } = useSession();
  const [params, setParams] = useSearchParams();
  const range = (params.get("range") as SourceRange) || "7d";
  const query = new URLSearchParams();
  for (const key of FILTERS) {
    const value = key === "range" ? range : params.get(key);
    if (value) query.set(key, value);
  }
  const path = `/sources?${query}`;
  const [shown, setShown] = useState<Shown>({ state: "loading" });
  const [q, setQ] = useState(params.get("q") ?? "");
  const clients = useLoad<Client[]>(me?.portal ? null : "/clients");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);

  useEffect(() => {
    let live = true;
    setShown((s) => (s.state === "ready" ? s : { state: "loading" }));
    api<SourcePage>("GET", `${path}&limit=${PAGE}`).then(
      (page) => live && setShown({ state: "ready", items: page.items, more: page.more, next: "idle" }),
      (error) => live && setShown({ state: "error", message: error instanceof ApiError && error.status === 422 ? "Those filters are not valid." : "Sources could not be loaded." }),
    );
    return () => {
      live = false;
    };
  }, [path]);

  function set(key: (typeof FILTERS)[number], value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  async function loadMore() {
    if (shown.state !== "ready") return;
    setShown({ ...shown, next: "loading" });
    try {
      const page = await api<SourcePage>("GET", `${path}&limit=${PAGE}&offset=${shown.items.length}`);
      setShown({ state: "ready", items: [...shown.items, ...page.items], more: page.more, next: "idle" });
    } catch {
      setShown({ ...shown, next: "failed" });
    }
  }

  const showClients = !me?.portal;
  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>Sources</h1>
      <p className="lede">
        Every address the decoys saw, with what open data says of it. {showClients ? "One address at many clients is a campaign: open it to see everything it touched." : "Open one to see everything it touched."}
      </p>
      <form className="filters" role="search" onSubmit={(e) => { e.preventDefault(); set("q", q.trim()); }}>
        <div className="field">
          <label htmlFor="src-range">Range</label>
          <select id="src-range" value={range} onChange={(e) => set("range", e.target.value)}>
            {Object.entries(RANGES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        {showClients && (
          <div className="field">
            <label htmlFor="src-client">Client</label>
            <select id="src-client" value={params.get("client") ?? ""} onChange={(e) => set("client", e.target.value)}>
              <option value="">All clients</option>
              {clients.result.state === "ready" && clients.result.data.map((c) => <option key={c.slug} value={c.slug}>{c.name}</option>)}
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor="src-category">Network</label>
          <select id="src-category" value={params.get("category") ?? ""} onChange={(e) => set("category", e.target.value)}>
            <option value="">Any</option>
            {Object.entries(CATEGORIES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="src-listed">Blocklists</label>
          <select id="src-listed" value={params.get("listed") ?? ""} onChange={(e) => set("listed", e.target.value)}>
            <option value="">Any</option>
            <option value="true">On a blocklist</option>
            <option value="false">On none</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="src-country">Country</label>
          <input id="src-country" size={4} maxLength={2} value={params.get("country") ?? ""} placeholder="NL"
            onChange={(e) => set("country", e.target.value.toUpperCase().replace(/[^A-Z]/g, ""))} />
        </div>
        <div className="field">
          <label htmlFor="src-q">Address starts with</label>
          <input id="src-q" value={q} maxLength={45} onChange={(e) => setQ(e.target.value)} onBlur={() => set("q", q.trim())} />
        </div>
      </form>

      {shown.state === "loading" && <p role="status">Loading</p>}
      {shown.state === "error" && <p role="alert" className="fail">{shown.message}</p>}
      {shown.state === "ready" &&
        (shown.items.length ? (
          <>
            <Table label="Sources">
              <thead>
                <tr>
                  <th>Source</th><th className="num">Incidents</th><th>Highest</th><th className="num">Hits</th>
                  {showClients && <th className="num">Clients</th>}
                  <th>Activity</th><th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {shown.items.map((row) => (
                  <tr key={row.peer}>
                    <td>
                      <span className="source-cell">
                        <Link className="mono" to={sourcePath(row.peer)}>{row.peer}</Link>
                        <SourceChip profile={row.profile} />
                      </span>
                    </td>
                    <td className="num">{row.incidents}</td>
                    <td className="fit">{row.severity ? <SeverityBadge severity={row.severity} /> : <span className="muted">None</span>}</td>
                    <td className="num">{row.hits}</td>
                    {showClients && <td className="num">{row.clients}</td>}
                    <td className="fit"><Sparkline values={row.spark} label={`${row.hits} hits, ${RANGES[range].toLowerCase()}`} /></td>
                    <td className="fit"><Time at={row.last_seen} /></td>
                  </tr>
                ))}
              </tbody>
            </Table>
            {shown.next === "failed" && <p role="alert" className="fail">More sources could not be loaded.</p>}
            {shown.more && <button type="button" disabled={shown.next === "loading"} onClick={loadMore}>{shown.next === "loading" ? "Loading" : "Load more"}</button>}
          </>
        ) : (
          <Empty>No decoy saw an address matching these filters in this range.</Empty>
        ))}
    </div>
  );
}
