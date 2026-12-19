import { useEffect, useReducer, useRef, useState, type Dispatch } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { IncidentDetail, ResolveReason } from "../api/types";
import { useSession } from "../session";
import { useLoad } from "../useLoad";
import { ACTIONS, actionReducer, REASONS, type ActionEvent, type ActionState, type IncidentAction } from "./incident/actions";
import { ExplanationPanel } from "./incident/Explanation";
import { SEVERITY, sourceOf, STATE, when } from "./incident/format";

const REASON: Record<string, string> = Object.fromEntries(REASONS.map((r) => [r.value, r.label]));
const EVENT: Record<string, string> = { acknowledge: "Acknowledged", resolve: "Resolved", reopen: "Reopened" };

/** "T1021.002" links to attack.mitre.org/techniques/T1021/002/. */
const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

export function Incident() {
  const { id = "" } = useParams();
  return <IncidentPage key={id} id={id} />;
}

function IncidentPage({ id }: { id: string }) {
  const { me } = useSession();
  const { result, reload } = useLoad<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`);
  const [action, dispatch] = useReducer(actionReducer, { step: "idle" } as ActionState);
  const heading = useRef<HTMLHeadingElement>(null);
  // The last answer stays on screen while a reload runs, so an open alert is not lost.
  const [shown, setShown] = useState<IncidentDetail | null>(null);
  if (result.state === "ready" && result.data !== shown) setShown(result.data);
  const current = result.state === "ready" ? result.data : shown;

  // First time there is a page, focus its heading.
  const headed = shown !== null;
  useEffect(() => {
    if (headed) heading.current?.focus();
  }, [headed]);

  // The reload after a successful move: settled once an answer other than the one shown at the time arrives.
  useEffect(() => {
    if (action.step !== "settling") return;
    if (result === action.after || result.state === "loading") return;
    dispatch({ type: "settled" });
    if (result.state === "ready") heading.current?.focus(); // A failed reload leaves focus where it is.
  }, [action, result]);

  // A reloaded incident may no longer allow the action under way.
  useEffect(() => {
    if (shown) dispatch({ type: "sync", allowed: ACTIONS[shown.state] });
  }, [shown]);

  if (!current && result.state === "loading") return <p role="status">Loading</p>;
  if (!current && result.state === "error")
    return (
      <p role="alert">
        {result.status === 404 ? "This incident could not be found." : "The incident could not be loaded."} <Link to="/incidents">Back to incidents</Link>
      </p>
    );
  const i = current!;
  return (
    <div>
      <p><Link to="/incidents">Incidents</Link> · <Link to={`/clients/${encodeURIComponent(i.client)}/incidents`}>{i.client}</Link></p>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>INC-{i.id}</h1>
        <span className="tag">{SEVERITY[i.severity]}</span>
        <span className="tag">{STATE[i.state]}{i.state === "resolved" && i.resolution ? `: ${REASON[i.resolution] ?? i.resolution}` : ""}</span>
      </div>
      <dl>
        <dt>Client</dt><dd><Link to={`/clients/${encodeURIComponent(i.client)}`}>{i.client}</Link>, site {i.site}</dd>
        <dt>Source</dt><dd>{sourceOf(i)}</dd>
        <dt>Opened</dt><dd>{when(i.opened)}</dd>
        <dt>Last seen</dt><dd>{when(i.last_seen)}</dd>
        <dt>Reopened</dt><dd>{i.reopened === 0 ? "Never" : i.reopened === 1 ? "Once" : `${i.reopened} times`}</dd>
      </dl>

      {i.can_act && <Actions incident={i} state={action} dispatch={dispatch} reload={reload} seen={result} />}

      <ExplanationPanel incident={i.id} stamp={`${i.state}/${i.findings}/${i.last_seen}`} portal={me?.portal ?? false} />

      <section>
        <h2>ATT&amp;CK techniques</h2>
        {i.attack.length ? (
          <ul>{i.attack.map((t) => <li key={t}><a href={attackUrl(t)} rel="noopener noreferrer">{t}</a></li>)}</ul>
        ) : (
          <p className="muted">No techniques are mapped to this incident.</p>
        )}
      </section>

      <section>
        <h2>Timeline</h2>
        <ol aria-label="Timeline">
          {i.timeline.map((f) => (
            <li key={f.id}>
              <strong>{f.title}</strong> ({SEVERITY[f.severity]}, {STATE[f.disposition]}) at {when(f.observed)}, sensor {f.sensor}{" "}
              <a href={f.evidence} aria-label={`Evidence for finding ${f.id}`}>Evidence</a>{" "}
              <a href={f.packet} aria-label={`Handoff packet for finding ${f.id}`}>Packet</a>
            </li>
          ))}
        </ol>
      </section>

      <section>
        <h2>Moves</h2>
        {i.moves.length ? (
          <ul>
            {i.moves.map((m, n) => (
              <li key={n}>{when(m.at)}: {EVENT[m.event] ?? m.event} by {m.actor}{m.reason ? ` (${REASON[m.reason] ?? m.reason})` : ""}</li>
            ))}
          </ul>
        ) : (
          <p className="muted">No one has acted on this incident.</p>
        )}
      </section>
    </div>
  );
}

function Actions({ incident, state, dispatch, reload, seen }: { seen: object; incident: IncidentDetail; state: ActionState; dispatch: Dispatch<ActionEvent>; reload: () => void }) {
  const allowed = ACTIONS[incident.state];
  const alert = useRef<HTMLParagraphElement>(null);
  const reasonSelect = useRef<HTMLSelectElement>(null);
  const resolveButton = useRef<HTMLButtonElement>(null);
  const message = state.step === "failed" ? state.message : state.step === "choosing" ? state.error : undefined;
  const returnToTrigger = state.step === "idle" && state.focus === "trigger";

  useEffect(() => {
    if (message) alert.current?.focus();
    else if (state.step === "choosing") reasonSelect.current?.focus();
  }, [state.step, message]);
  useEffect(() => {
    if (returnToTrigger) resolveButton.current?.focus();
  }, [returnToTrigger]);

  async function run(event: IncidentAction, body?: { reason: ResolveReason }) {
    try {
      await api("POST", `/incidents/${incident.id}/${event}`, body);
    } catch (e) {
      dispatch({ type: "failed", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The incident could not be updated." });
      if (e instanceof ApiError && e.status === 422) reload(); // The incident may have moved under us; the alert stays.
      return;
    }
    dispatch({ type: "done", after: seen });
    reload(); // The page settles on the new state and focus returns to its heading.
  }

  const saving = state.step === "saving" || state.step === "settling";
  const choosing = state.step === "choosing";
  const failed = message ? "incident-error" : undefined;
  return (
    <section>
      <h2>Actions</h2>
      {allowed.length === 0 && <p className="muted">A resolved incident reopens when a later finding arrives.</p>}
      {message && <p ref={alert} tabIndex={-1} role="alert" id="incident-error" className="fail">{message}</p>}
      {!choosing && allowed.length > 0 && (
        <p>
          {allowed.includes("acknowledge") && (
            <button type="button" disabled={saving} aria-describedby={failed} onClick={() => { dispatch({ type: "acknowledge" }); void run("acknowledge"); }}>Acknowledge</button>
          )}{" "}
          {allowed.includes("resolve") && (
            <button ref={resolveButton} type="button" disabled={saving} aria-describedby={failed} onClick={() => dispatch({ type: "startResolve" })}>Resolve</button>
          )}
          {saving && <span role="status"> Saving</span>}
        </p>
      )}
      {choosing && (
        <div className="field">
          <label htmlFor="incident-reason">Reason</label>
          <select
            id="incident-reason"
            ref={reasonSelect}
            value={state.reason}
            aria-describedby={failed}
            onChange={(e) => dispatch({ type: "pick", reason: e.target.value as ResolveReason | "" })}
          >
            <option value="">Choose a reason</option>
            {REASONS.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
          </select>{" "}
          <button
            type="button"
            disabled={state.reason === ""}
            onClick={() => {
              if (state.reason === "") return;
              const reason = state.reason;
              dispatch({ type: "confirm" });
              void run("resolve", { reason });
            }}
          >
            Resolve incident
          </button>{" "}
          <button type="button" onClick={() => dispatch({ type: "cancel" })}>Cancel</button>
        </div>
      )}
    </section>
  );
}
