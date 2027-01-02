import { useEffect, useReducer, useRef, useState, type Dispatch } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { IncidentDetail, ResolveReason } from "../api/types";
import { useSession } from "../session";
import { useLoad } from "../useLoad";
import { ACTIONS, actionReducer, REASONS, type ActionEvent, type ActionState, type IncidentAction } from "./incident/actions";
import { attackUrl, EvidencePanel, SeenBy } from "./incident/Evidence";
import { ExplanationPanel } from "./incident/Explanation";
import { BehindPanel } from "./incident/Behind";
import { PacksPanel } from "./incident/Packs";
import { useFindings } from "./incident/useFindings";
import { Assignee, MarkExpected, Notes, techniqueLabel } from "./incident/Workflow";
import { IncidentStateBadge, SeverityBadge } from "../components/Badge";
import { useHashScroll } from "../hash";
import { RESOLVE_REASON, siteName, hasAddress, sourceOf } from "../labels";
import { SourceChip } from "../components/SourceChip";
import { sourcePath } from "./Sources";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { NotFound } from "../components/NotFound";

const EVENT: Record<string, string> = { acknowledge: "Acknowledged", resolve: "Resolved", reopen: "Reopened" };

/** The finding an address names ("#finding-42"), or null. */
const findingIn = (hash: string): number | null => {
  const found = /^#finding-(\d+)$/.exec(hash);
  return found ? Number(found[1]) : null;
};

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
  // The findings whose evidence is open. A link to one finding (#finding-<id>) opens it.
  const { hash } = useLocation();
  const [open, setOpen] = useState<ReadonlySet<number>>(() => new Set());
  const findings = useFindings(current, findingIn(hash));
  useEffect(() => {
    const named = findingIn(hash);
    if (named !== null) setOpen((was) => (was.has(named) ? was : new Set(was).add(named)));
  }, [hash]);
  const toggle = (finding: number) =>
    setOpen((was) => {
      const next = new Set(was);
      if (!next.delete(finding)) next.add(finding);
      return next;
    });

  usePageTitle(`INC-${id}`);
  // First time there is a page, focus its heading; a link to one finding (#finding-<id>) then brings it into view.
  const headed = shown !== null;
  useEffect(() => {
    if (headed) heading.current?.focus();
  }, [headed]);
  useHashScroll(headed);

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
  if (!current && result.state === "error" && result.status === 404)
    return <NotFound title="Incident not found" back={{ to: "/incidents", label: "Back to incidents" }}>It may have been removed by retention, or you may not have access to it.</NotFound>;
  if (!current && result.state === "error")
    return (
      <p role="alert">
        The incident could not be loaded. <Link to="/incidents">Back to incidents</Link>
      </p>
    );
  const i = current!;
  return (
    <div>
      <nav className="crumbs" aria-label="Breadcrumb"><Link to="/incidents">Incidents</Link> <span aria-hidden="true">/</span> <Link to={`/clients/${encodeURIComponent(i.client)}/incidents`}>{i.client_name}</Link> <span aria-hidden="true">/</span> <span>INC-{i.id}</span></nav>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>INC-{i.id}</h1>
        <SeverityBadge severity={i.severity} />
        <IncidentStateBadge state={i.state} resolution={i.resolution} />
      </div>
      <div className="with-rail">
        <aside className="rail" aria-label="This incident">
          {i.can_act && <Actions incident={i} state={action} dispatch={dispatch} reload={reload} seen={result} />}
          <dl className="facts-panel">
            <div><dt>Assigned to</dt><dd><Assignee incident={i} reload={reload} /></dd></div>
            <div><dt>Source</dt><dd className="source-cell">{hasAddress(i) ? <Link className="mono" to={sourcePath(i.source)}>{sourceOf(i)}</Link> : <span>{sourceOf(i)}</span>}<SourceChip profile={i.source_profile} detail /></dd></div>
            <div><dt>Client</dt><dd><Link to={`/clients/${encodeURIComponent(i.client)}`}>{i.client_name}</Link></dd></div>
            <div><dt>Site</dt><dd>{siteName(i.site, i.client)}</dd></div>
            <div><dt>Opened</dt><dd><Time at={i.opened} /></dd></div>
            <div><dt>Last seen</dt><dd><Time at={i.last_seen} /></dd></div>
            <div><dt>Findings</dt><dd>{i.findings}</dd></div>
            <div><dt>Reopened</dt><dd>{i.reopened === 0 ? "Never" : i.reopened === 1 ? "Once" : `${i.reopened} times`}</dd></div>
          </dl>
          {i.can_act && hasAddress(i) && <div className="expected-action"><MarkExpected incident={i} reload={reload} /></div>}
          <section>
            <h2>ATT&amp;CK techniques</h2>
            {i.attack.length ? (
              <ul className="chips">{i.attack.map((t) => <li key={t}><a href={attackUrl(t)} rel="noopener noreferrer">{techniqueLabel(t, i.attack_names)}</a></li>)}</ul>
            ) : (
              <p className="muted">No techniques are mapped to this incident.</p>
            )}
          </section>
        </aside>
        <div>
      <ExplanationPanel incident={i.id} stamp={`${i.state}/${i.findings}/${i.last_seen}`} portal={me?.portal ?? false} />

      <BehindPanel driver={i.driver} />

      <section>
        <h2>Timeline</h2>
        <ol aria-label="Timeline" className="timeline">
          {findings.items.map((f) => (
            <li key={f.id} id={`finding-${f.id}`}>
              <div className="head">
                <strong>{f.title}</strong>
                <SeverityBadge severity={f.severity} />
                <IncidentStateBadge state={f.disposition} resolution={f.resolution} />
              </div>
              <div className="meta">
                <Time at={f.observed} />
                <SeenBy sensor={f.sensor} canary={f.canary} token={f.token} elsewhere={f.elsewhere} />
                <button type="button" className="disclosure" aria-expanded={open.has(f.id)} aria-controls={`evidence-${f.id}`} aria-label={`Evidence for finding ${f.id}`} onClick={() => toggle(f.id)}>Evidence</button>
              </div>
              {open.has(f.id) && <EvidencePanel finding={f.id} incident={i.id} packet={f.packet} canReveal={me?.org_role === "mssp_admin"} />}
            </li>
          ))}
        </ol>
        {findings.left > 0 && (
          <p className="actions">
            <button type="button" disabled={findings.state === "loading"} onClick={() => void findings.more()}>{findings.state === "loading" ? "Loading" : "Load more findings"}</button>
            <span role="status" className="muted">{findings.items.length.toLocaleString("en-US")} of {i.findings.toLocaleString("en-US")} shown, oldest first</span>
          </p>
        )}
        {findings.state === "failed" && <p role="alert" className="fail">More findings could not be loaded.</p>}
      </section>

      <PacksPanel incident={i.id} stamp={`${i.state}/${i.findings}/${i.last_seen}/${i.severity}`} />

      <Notes incident={i} reload={reload} />

      <section>
        <h2>Activity</h2>
        {i.moves.length ? (
          <ul className="rows">
            {i.moves.map((m, n) => (
              <li key={n}>
                <span>{EVENT[m.event] ?? m.event} by {m.actor}{m.reason ? ` (${RESOLVE_REASON[m.reason as ResolveReason] ?? m.reason})` : ""}</span>
                <span className="muted push"><Time at={m.at} /></span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">No one has acted on this incident yet.</p>
        )}
      </section>
        </div>
      </div>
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
      <h2>Respond</h2>
      {allowed.includes("reopen") && <p className="muted">It also reopens by itself when a later finding from the same source arrives within 24 hours.</p>}
      {message && <p ref={alert} tabIndex={-1} role="alert" id="incident-error" className="fail">{message}</p>}
      {!choosing && allowed.length > 0 && (
        <p className="links">
          {allowed.includes("acknowledge") && (
            <button type="button" className="primary" disabled={saving} aria-describedby={failed} onClick={() => { dispatch({ type: "acknowledge" }); void run("acknowledge"); }}>Acknowledge</button>
          )}
          {allowed.includes("resolve") && (
            <button ref={resolveButton} type="button" className={allowed.includes("acknowledge") ? undefined : "primary"} disabled={saving} aria-describedby={failed} onClick={() => dispatch({ type: "startResolve" })}>Resolve</button>
          )}
          {allowed.includes("reopen") && (
            <button type="button" disabled={saving} aria-describedby={failed} onClick={() => { dispatch({ type: "reopen" }); void run("reopen"); }}>Reopen</button>
          )}
          {saving && <span role="status">Saving</span>}
        </p>
      )}
      {choosing && (
        <div className="invite" role="group" aria-label="Resolve this incident">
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
          </select>
          </div>
          <button
            type="button"
            className="primary"
            disabled={state.reason === ""}
            onClick={() => {
              if (state.reason === "") return;
              const reason = state.reason;
              dispatch({ type: "confirm" });
              void run("resolve", { reason });
            }}
          >
            Resolve incident
          </button>
          <button type="button" onClick={() => dispatch({ type: "cancel" })}>Cancel</button>
        </div>
      )}
    </section>
  );
}
