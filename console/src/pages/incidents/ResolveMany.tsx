import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import type { Incident, Matching, ResolvedMany, ResolveReason } from "../../api/types";
import { REASONS } from "../incident/actions";
import { query, type Filters } from "./filters";

const PER_CALL = 50; // incidents.AT_ONCE_MAX
type Wanted = Matching["incidents"];
type Step =
  | { step: "idle" }
  | { step: "counting" }
  | { step: "asking"; wanted: Wanted; what: string; readOnly: number }
  | { step: "running"; done: number; total: number }
  | { step: "done"; resolved: number; left: ResolvedMany["left"]; stopped: string };
const some = (n: number) => `${n.toLocaleString("en-US")} incident${n === 1 ? "" : "s"}`;

/** Resolve several incidents with one reason and one note: those ticked, or all that match the filters, whose number is
 * shown before anything happens (C13). */
export function ResolveMany({ client, filters, path, ticked, offered, onDone }: {
  client?: string; filters: Filters; path: string; ticked: Incident[]; /** Whether the list shows one that can be resolved. */ offered: boolean; onDone: () => void;
}) {
  const [state, setState] = useState<Step>({ step: "idle" });
  const [reason, setReason] = useState<ResolveReason | "">("");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const stop = useRef(false);
  const first = useRef<HTMLSelectElement>(null);
  const outcome = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (state.step === "asking") first.current?.focus();
    if (state.step === "done") outcome.current?.focus();
  }, [state.step]);
  // Other filters: what was counted is not what is on the screen any more. A run that has begun goes on.
  useEffect(() => setState((s) => (s.step === "running" ? s : { step: "idle" })), [path]);
  useEffect(() => () => { stop.current = true; }, []); // Leaving the page stops it after the call under way.
  const states = filters.states.filter((s) => s !== "resolved");

  async function all() {
    setError("");
    setState({ step: "counting" });
    stop.current = false;
    const q = query(filters, states);
    if (client ?? filters.client) q.set("client", client ?? filters.client);
    try {
      const found = await api<Matching>("GET", `/incidents/matching?${q}`);
      setState({ step: "asking", wanted: found.incidents, readOnly: found.read_only,
        what: found.count > found.incidents.length ? `the first ${some(found.incidents.length)} of ${found.count.toLocaleString("en-US")} that match these filters` : `all ${some(found.count)} that match these filters` });
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The incidents could not be counted.");
      setState({ step: "idle" });
    }
  }

  async function run(event: FormEvent) {
    event.preventDefault();
    if (state.step !== "asking" || !state.wanted.length) return;
    if (!reason) return setError("Choose a reason.");
    setError("");
    stop.current = false;
    const { wanted } = state;
    let resolved = 0;
    let stopped = "";
    const left: ResolvedMany["left"] = [];
    for (let at = 0; at < wanted.length; at += PER_CALL) {
      if (stop.current) {
        stopped = `Stopped: ${some(wanted.length - at)} not tried.`;
        break;
      }
      setState({ step: "running", done: at, total: wanted.length });
      try {
        const answer = await api<ResolvedMany>("POST", "/incidents/resolve", { incidents: wanted.slice(at, at + PER_CALL), reason, note: note.trim() });
        resolved += answer.resolved.length;
        left.push(...answer.left);
      } catch (e) {
        stopped = `${e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The manager did not answer."} ${some(wanted.length - at)} may still be open.`;
        break;
      }
    }
    setReason("");
    setNote("");
    setState({ step: "done", resolved, left, stopped });
    onDone();
  }

  if (state.step === "running")
    return (
      <div className="invite">
        <p role="status">Resolving {some(state.total)}: {state.done.toLocaleString("en-US")} done</p>
        <button type="button" onClick={() => { stop.current = true; }}>Stop</button>
      </div>
    );
  if (state.step === "asking")
    return (
      <form className="invite" aria-label="Resolve several incidents" onSubmit={run}>
        <p><strong>Resolve {state.what}.</strong> Each one is resolved with its findings, for the same reason, and is in the audit log on its own.
          {state.readOnly > 0 && ` ${some(state.readOnly)} more match${state.readOnly === 1 ? "es" : ""}, where you can only read.`}</p>
        {state.wanted.length > 0 && (
          <>
            <div className="field">
              <label htmlFor="many-reason">Reason</label>
              <select id="many-reason" ref={first} value={reason} onChange={(e) => setReason(e.target.value as ResolveReason | "")}>
                <option value="">Choose a reason</option>
                {REASONS.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
              </select>
            </div>
            <div className="field">
              <label htmlFor="many-note">Note on each (optional)</label>
              <textarea id="many-note" rows={2} maxLength={4000} value={note} onChange={(e) => setNote(e.target.value)} />
            </div>
            <p className="muted small">Tickets and pager alerts of each incident are closed as usual. A chat or mailbox that asks for resolved incidents gets one message per {PER_CALL}, not one each. An incident that gains a finding meanwhile stays open.</p>
          </>
        )}
        {error && <p role="alert" className="fail">{error}</p>}
        <p className="actions">
          {state.wanted.length > 0 && <button type="submit" className="primary">Resolve {some(state.wanted.length)}</button>}
          <button type="button" onClick={() => { setError(""); setState({ step: "idle" }); }}>Cancel</button>
        </p>
      </form>
    );
  return (
    <div className="many">
      <p className="actions">
        {offered && ticked.length > 0 && (
          <button type="button" className="primary" onClick={() => { setError(""); setState({ step: "asking", readOnly: 0, what: `the ${some(ticked.length)} you ticked`, wanted: ticked.map((i) => ({ id: i.id, findings: i.findings })) }); }}>
            Resolve {ticked.length} ticked
          </button>
        )}
        {offered && states.length > 0 && <button type="button" disabled={state.step === "counting"} onClick={() => void all()}>Resolve all that match</button>}
        {state.step === "counting" && <span role="status">Counting</span>}
      </p>
      {error && <p role="alert" className="fail">{error}</p>}
      {state.step === "done" && (
        <div role="status">
          <p ref={outcome} tabIndex={-1} className={state.stopped ? "fail" : "ok"}>{some(state.resolved)} resolved. {state.stopped}</p>
          {state.left.length > 0 && (
            <details>
              <summary>{some(state.left.length)} left as {state.left.length === 1 ? "it was" : "they were"}</summary>
              <ul>{state.left.map((l) => <li key={l.id}><a href={`/app/incidents/${l.id}`}>INC-{l.id}</a>: {l.why}</li>)}</ul>
            </details>
          )}
        </div>
      )}
    </div>
  );
}
