import { useEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Delivery, DeliveryPage, DeliveryState, Destination as DestinationRow } from "../api/types";
import { EVENT, isNoticeType, TYPE } from "../destination/fields";
import { useSession } from "../session";
import { useLoad } from "../useLoad";
import { when } from "./incident/format";

const STATES: DeliveryState[] = ["queued", "leased", "delayed", "written", "acknowledged", "rejected"];
const STATE: Record<DeliveryState, string> = { queued: "Queued", leased: "Sending", delayed: "Delayed", written: "Written", acknowledged: "Acknowledged", rejected: "Rejected" };

const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

type Loaded =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; items: Delivery[]; next: string | null; more: "idle" | "loading" | "failed" };

/** /destinations/:id (?client=<slug> for a client's destination): what was sent to it and what came of it. */
export function Destination() {
  const { id = "" } = useParams();
  const [search] = useSearchParams();
  return <Log key={id} id={id} client={search.get("client") ?? undefined} />;
}

function Log({ id, client }: { id: string; client?: string }) {
  const { me } = useSession();
  const canEdit = me?.org_role === "mssp_admin" || (!!client && me?.clients[client] === "client_admin");
  const listPath = client ? `/clients/${encodeURIComponent(client)}/destinations` : "/destinations";
  // The list names the destination; the log does not depend on it.
  const named = useLoad<DestinationRow[]>(client ? `/destinations?client=${encodeURIComponent(client)}` : "/destinations");
  const row = named.result.state === "ready" ? named.result.data.find((d) => String(d.id) === id) : undefined;

  const [state, setState] = useState<DeliveryState | "">("");
  const [result, setResult] = useState<Loaded>({ state: "loading" });
  const [replay, setReplay] = useState<{ busy: number | null; error: string }>({ busy: null, error: "" });
  const heading = useRef<HTMLHeadingElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  useEffect(() => heading.current?.focus(), []);
  useEffect(() => {
    if (replay.error) alert.current?.focus();
  }, [replay.error]);

  const query = (cursor?: string) => {
    const q = new URLSearchParams();
    if (state) q.set("state", state);
    if (cursor) q.set("cursor", cursor);
    const text = q.toString();
    return `/destinations/${encodeURIComponent(id)}/deliveries${text ? `?${text}` : ""}`;
  };
  const path = query();
  const latest = useRef(path);
  latest.current = path;

  useEffect(() => {
    setResult({ state: "loading" });
    api<DeliveryPage>("GET", path).then(
      (page) => latest.current === path && setResult({ state: "ready", items: page.items, next: page.next_cursor, more: "idle" }),
      (e) => latest.current === path && setResult({ state: "error", message: e instanceof ApiError && e.status === 404 ? "This destination could not be found." : words(e, "The delivery log could not be loaded.") }),
    );
  }, [path]);

  async function loadMore() {
    if (result.state !== "ready" || !result.next || result.more === "loading") return;
    const { items, next } = result;
    setResult({ ...result, more: "loading" });
    try {
      const page = await api<DeliveryPage>("GET", query(next));
      if (latest.current === path) setResult({ state: "ready", items: [...items, ...page.items.filter((n) => !items.some((o) => o.id === n.id))], next: page.next_cursor, more: "idle" });
    } catch {
      if (latest.current === path) setResult({ state: "ready", items, next, more: "failed" });
    }
  }

  async function replayOne(d: Delivery) {
    if (replay.busy !== null) return;
    setReplay({ busy: d.id, error: "" });
    try {
      await api("POST", `/deliveries/${d.id}/replay`);
    } catch (e) {
      setReplay({ busy: null, error: words(e, `Delivery ${d.id} could not be replayed.`) });
      return;
    }
    setReplay({ busy: null, error: "" });
    // The replayed delivery is queued again; the row says so without losing the pages already loaded.
    setResult((r) => (r.state === "ready" ? { ...r, items: r.items.map((x) => (x.id === d.id ? { ...x, state: "queued", replays: x.replays + 1 } : x)) } : r));
  }

  return (
    <div>
      <p><Link to={listPath}>{client ? `Destinations for ${client}` : "Destinations"}</Link></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{row ? `Deliveries to ${row.name}` : "Deliveries"}</h1>
        {row && isNoticeType(row.type) && <span className="tag">{TYPE[row.type]}</span>}
      </div>

      <div className="filters">
        <div className="field">
          <label htmlFor="delivery-state">State</label>
          <select id="delivery-state" value={state} onChange={(e) => setState(e.target.value as DeliveryState | "")}>
            <option value="">Any</option>
            {STATES.map((s) => <option key={s} value={s}>{STATE[s]}</option>)}
          </select>
        </div>
      </div>

      {replay.error && <p ref={alert} tabIndex={-1} role="alert" className="fail">{replay.error}</p>}
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">{result.message}</p>}
      {result.state === "ready" &&
        (result.items.length ? (
          <>
            <table aria-label="Deliveries">
              <thead>
                <tr><th>Delivery</th><th>Incident</th><th>Event</th><th>State</th><th>Attempts</th><th>Reason</th><th>Due</th><th>Replays</th>{canEdit && <th>Actions</th>}</tr>
              </thead>
              <tbody>
                {result.items.map((d) => (
                  <tr key={d.id}>
                    <td>{d.id}</td>
                    <td>{d.incident === null ? "" : <Link to={`/incidents/${d.incident}`}>INC-{d.incident}</Link>}</td>
                    <td>{d.event ? EVENT[d.event] ?? d.event : ""}</td>
                    <td>{STATE[d.state] ?? d.state}</td>
                    <td>{d.attempts}</td>
                    <td>{d.reason}</td>
                    <td>{when(d.due)}</td>
                    <td>{d.replays}</td>
                    {canEdit && (
                      <td>
                        {d.state === "rejected" && (
                          <button type="button" disabled={replay.busy !== null} aria-label={`Replay delivery ${d.id}`} onClick={() => void replayOne(d)}>Replay</button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            {result.more === "failed" && <p role="alert" className="fail">More deliveries could not be loaded.</p>}
            {result.next && <button type="button" disabled={result.more === "loading"} onClick={loadMore}>Load more</button>}
          </>
        ) : (
          <p className="muted">{state ? "No deliveries in this state." : "Nothing has been sent to this destination yet."}</p>
        ))}
    </div>
  );
}
