import { useEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Delivery, DeliveryPage, DeliveryState, Destination as DestinationRow } from "../api/types";
import { EVENT, isNoticeType, TYPE } from "../destination/fields";
import { useSession } from "../session";
import { useLoad } from "../useLoad";
import { Badge, StateBadge } from "../components/Badge";
import { Empty } from "../components/Empty";
import { Table } from "../components/Table";
import { DELIVERY_STATE as STATE, DELIVERY_STATE_TONE } from "../labels";
import { Time } from "../time";
import { usePageTitle } from "../title";

const STATES: DeliveryState[] = ["queued", "leased", "delayed", "written", "acknowledged", "rejected"];

const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

type Loaded =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; items: Delivery[]; next: string | null; more: "idle" | "loading" | "failed" };

/** /destinations/:id (?client=<slug> for a client's destination): what was sent to it and what came of it. */
// The states in which a delivery is still to be tried; only then does its next attempt mean anything.
const WAITING: Delivery["state"][] = ["queued", "leased", "delayed"];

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

  usePageTitle(row ? `Deliveries to ${row.name}` : "Deliveries");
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
      <p className="crumbs"><Link to={listPath}>{client ? "Back to the client's destinations" : "Destinations"}</Link></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{row ? `Deliveries to ${row.name}` : "Deliveries"}</h1>
        {row && isNoticeType(row.type) && <Badge tone="muted">{TYPE[row.type]}</Badge>}
        {row && !row.enabled && <Badge tone="warn">Disabled</Badge>}
      </div>
      {row && (
        // A test send is not a delivery, so the log below never lists it: its result is here (UI-178).
        <p className="muted small">
          Last test:{" "}
          {row.last_probe?.completed ? <>{row.last_probe.result} · <Time at={row.last_probe.completed} /></> : row.last_probe ? "waiting for the worker" : "never tested"}
        </p>
      )}
      <p className="lede">Every notice sent to this destination and what came of it. A rejected delivery can be sent again.</p>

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
            <Table label="Deliveries">
              <thead>
                <tr><th>Delivery</th><th>Incident</th><th>Event</th><th>State</th><th className="num">Attempts</th><th>Reason</th><th>Next attempt</th><th className="num">Replays</th>{canEdit && <th><span className="sr">Actions</span></th>}</tr>
              </thead>
              <tbody>
                {result.items.map((d) => (
                  <tr key={d.id}>
                    <td className="fit">{d.id}</td>
                    <td className="fit">{d.incident === null ? <span className="muted">Test</span> : <Link to={`/incidents/${d.incident}`}>INC-{d.incident}</Link>}</td>
                    <td>{d.event ? EVENT[d.event] ?? d.event : <span className="muted">—</span>}</td>
                    <td><StateBadge state={d.state} labels={STATE} tones={DELIVERY_STATE_TONE} /></td>
                    <td className="num">{d.attempts}</td>
                    <td>{d.reason || <span className="muted">—</span>}</td>
                    <td className="fit">{WAITING.includes(d.state) ? <Time at={d.due} /> : <span className="muted">—</span>}</td>
                    <td className="num">{d.replays}</td>
                    {canEdit && (
                      <td className="row-actions">
                        {d.state === "rejected" && (
                          <button type="button" disabled={replay.busy !== null} aria-label={`Replay delivery ${d.id}`} onClick={() => void replayOne(d)}>Replay</button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </Table>
            {result.more === "failed" && <p role="alert" className="fail">More deliveries could not be loaded.</p>}
            {result.next && <button type="button" disabled={result.more === "loading"} onClick={loadMore}>{result.more === "loading" ? "Loading" : "Load more"}</button>}
          </>
        ) : (
          <Empty>{state ? "No deliveries in this state." : "Nothing has been sent to this destination yet."}</Empty>
        ))}
    </div>
  );
}
