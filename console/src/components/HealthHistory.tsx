import type { HealthEvent } from "../api/types";
import { Time } from "../time";
import { useLoad } from "../useLoad";
import { Badge } from "./Badge";
import { Table } from "./Table";

const DAY = 86_400_000;

/** A state's tone: bad states are failing when they are the severe ones, warnings otherwise. */
export function tone(e: Pick<HealthEvent, "bad" | "state">): "ok" | "warn" | "fail" | "muted" {
  if (["off", "retired", "removed"].includes(e.state)) return "muted"; // Over: neither well nor ill.
  if (!e.bad) return "ok";
  return ["silent", "failed", "failing", "twice"].includes(e.state) ? "fail" : "warn";
}

type Span = { state: string; tone: "ok" | "warn" | "fail" | "muted" | "none"; from: number; to: number };

/** The spans of one subject's states over [start, end], oldest first, from its changes (newest first). */
export function spans(events: HealthEvent[], start: number, end: number): Span[] {
  const sorted = [...events].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const out: Span[] = [];
  let at = start;
  let current: Span["tone"] = "none";
  let state = "";
  for (const e of sorted) {
    const t = Math.max(start, Math.min(end, Date.parse(e.at)));
    if (t > at) out.push({ state, tone: current, from: at, to: t });
    at = t;
    current = tone(e);
    state = e.state;
  }
  if (end > at) out.push({ state, tone: current, from: at, to: end });
  return out;
}

/**
 * The health changes of a client, or of one of its sensors (`subject`) with its decoys, over the last `days`:
 * a strip per subject (oldest on the left) and the list of changes, newest first. The strip is a picture of the
 * list, so it is hidden from assistive technology; the list says everything it shows.
 */
export function HealthHistory({ client, subject, days = 7, now }: { client: string; subject?: string; days?: number; now?: number }) {
  const query = new URLSearchParams({ days: String(days), ...(subject ? { subject } : {}) });
  const { result: loaded } = useLoad<HealthEvent[]>(`/clients/${encodeURIComponent(client)}/health-history?${query}`);
  // Anything but a list is an answer this console does not understand: shown as a failed load.
  const result = loaded.state === "ready" && !Array.isArray(loaded.data) ? ({ state: "error" } as const) : loaded;
  const end = now ?? Date.now();
  const start = end - days * DAY;
  return (
    <section aria-labelledby="history-heading">
      <h2 id="history-heading">History, last {days} days</h2>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">The history could not be loaded.</p>}
      {result.state === "ready" && !result.data.length && <p className="muted">No changes recorded in this time.</p>}
      {result.state === "ready" && result.data.length > 0 && (
        <>
          <div className="health-strips" aria-hidden="true">
            {[...new Set(result.data.map((e) => e.subject))].sort().map((s) => (
              <div key={s} className="health-strip-row">
                <span className="mono small">{s}</span>
                <div className="health-strip">
                  {spans(result.data.filter((e) => e.subject === s), start, end).map((p, n) => (
                    <span key={n} className={`seg seg-${p.tone}`} style={{ flexGrow: p.to - p.from }} title={p.state || "Not recorded"} />
                  ))}
                </div>
              </div>
            ))}
          </div>
          <Table label="Health changes">
            <thead><tr><th>When</th><th>State</th><th>What changed</th><th>Notice</th></tr></thead>
            <tbody>
              {result.data.slice(0, 50).map((e) => (
                <tr key={`${e.subject}-${e.at}`}>
                  <td className="fit"><Time at={e.at} /></td>
                  <td><Badge tone={tone(e)}>{e.state}</Badge></td>
                  <td>{e.text}{e.previous && <span className="muted small"> (was {e.previous})</span>}</td>
                  <td>{e.notified ? <>Sent <Time at={e.notified} /></> : <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
    </section>
  );
}
