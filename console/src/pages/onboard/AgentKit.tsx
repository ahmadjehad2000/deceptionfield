import { useEffect, useReducer, useRef, useState, type KeyboardEvent } from "react";
import { api } from "../../api/client";
import type { EnrollmentToken, Install } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import { Field } from "../../components/Field";
import { useStepFocus } from "../setup/stepKit";
import type { Placed } from "./KitStep";
import { PLAN_START, StartFields, startBody, startProblem } from "./StartFields";
import { startTrip } from "./trip";
import { apiMessage } from "./words";

/** Every state of the agent path, and the only ways to move between them. The token lives here, in memory only. */
export type AgentState =
  | { kind: "site" }
  | { kind: "issuing" }
  | { kind: "issued"; token: EnrollmentToken & { install: Install } }
  | { kind: "unavailable"; reason: string }
  | { kind: "failed"; message: string };

export type AgentEvent =
  | { type: "submit" }
  | { type: "resolved"; token: EnrollmentToken }
  | { type: "rejected"; message: string };

export function agentReducer(state: AgentState, event: AgentEvent): AgentState {
  switch (event.type) {
    case "submit":
      return state.kind === "site" || state.kind === "failed" ? { kind: "issuing" } : state;
    case "resolved":
      if (state.kind !== "issuing") return state;
      return event.token.install
        ? { kind: "issued", token: { ...event.token, install: event.token.install } }
        : { kind: "unavailable", reason: event.token.install_unavailable ?? "Install commands are not available on this server." };
    case "rejected":
      return state.kind === "issuing" ? { kind: "failed", message: event.message } : state;
  }
}

const TABS = ["Linux", "Windows", "macOS"] as const;
type Tab = (typeof TABS)[number];

function Commands({ install }: { install: Install }) {
  const [tab, setTab] = useState<Tab>("Linux");
  const tabs = useRef<Record<string, HTMLButtonElement | null>>({});
  function move(e: KeyboardEvent, from: number) {
    const to = e.key === "ArrowRight" ? (from + 1) % TABS.length : e.key === "ArrowLeft" ? (from + TABS.length - 1) % TABS.length : e.key === "Home" ? 0 : e.key === "End" ? TABS.length - 1 : null;
    if (to === null) return;
    e.preventDefault();
    setTab(TABS[to]);
    tabs.current[TABS[to]]?.focus();
  }
  return (
    <div>
      <div role="tablist" aria-label="Operating system">
        {TABS.map((t, i) => (
          <button key={t} ref={(el) => { tabs.current[t] = el; }} type="button" role="tab" id={`agent-tab-${t}`} aria-selected={tab === t} aria-controls="agent-panel" tabIndex={tab === t ? 0 : -1} onClick={() => setTab(t)} onKeyDown={(e) => move(e, i)}>
            {t}
          </button>
        ))}
      </div>
      <div role="tabpanel" id="agent-panel" aria-labelledby={`agent-tab-${tab}`}>
        {tab === "Linux" && (
          <>
            <p>Run as root.</p>
            <CopyBox label="Linux install command" value={install.linux} />
          </>
        )}
        {tab === "macOS" && (
          <>
            <p>Run as root.</p>
            <CopyBox label="macOS install command" value={install.macos} />
          </>
        )}
        {tab === "Windows" && (
          <>
            <p>Run in an elevated PowerShell.</p>
            <CopyBox label="Paste into an elevated PowerShell" value={install.windows.script} rows={8} />
            {install.windows.state === "ready" ? (
              <CopyBox label="Or, from an elevated Command Prompt" value={install.windows.command} />
            ) : (
              <p>{install.windows.reason}</p>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export function AgentKit({ slug, tryPath, onPlaced, onNext, onBack }: { slug: string; tryPath: string | null; onPlaced: (p: Placed) => void; onNext: () => void; onBack: () => void }) {
  const [state, dispatch] = useReducer(agentReducer, { kind: "site" });
  const [site, setSite] = useState("hq");
  const [start, setStart] = useState(PLAN_START);
  const startWrong = startProblem(start);
  const { heading, root, problem } = useStepFocus();
  // The heading changes when the state does, and the button that had focus is gone: move focus to the new heading.
  useEffect(() => {
    if (state.kind === "issued" || state.kind === "unavailable") heading.current?.focus();
  }, [state.kind, heading]);
  const problemWith = (value: string) => {
    if (!/^[a-z][a-z0-9-]*$/.test(value)) return "Use lowercase letters, digits and hyphens, starting with a letter.";
    if (`${slug}-${value}`.length > 50) return "Too long: the site name, client-site, can have at most 50 characters.";
    return null;
  };

  async function issue() {
    if (state.kind !== "site" && state.kind !== "failed") return;
    dispatch({ type: "submit" });
    const since = new Date().toISOString();
    try {
      const token = await api<EnrollmentToken>("POST", `/clients/${encodeURIComponent(slug)}/enrollment-tokens`, { site, ...startBody(start) });
      dispatch({ type: "resolved", token });
      if (token.install) {
        startTrip(slug, since);
        onPlaced({ kind: "agent", site: token.site, sensor: null, tryPath });
      }
    } catch (e) {
      dispatch({ type: "rejected", message: apiMessage(e, "The install command could not be generated.") });
      problem();
    }
  }

  if (state.kind === "issued")
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Install the agent</h2>
        <p>Site <strong>{state.token.site}</strong>.</p>
        <Commands install={state.token.install} />
        <p role="alert" className="fail">The command works once and expires in 24 hours. It is shown only now.</p>
        {start.with !== "plan" && <p>It starts with {start.with === "nothing" ? "no decoys, so there is nothing to trip yet" : "the manifest you gave"}. You can finish setup without the trip test.</p>}
        {tryPath && start.with === "plan" && <p>Then request <code>{tryPath}</code> on the agent host. The next step waits for it.</p>}
        <div className="actions">
          <button type="button" onClick={onNext}>Continue to trip test</button>
        </div>
      </div>
    );

  if (state.kind === "unavailable")
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Install the agent</h2>
        <p role="alert">{state.reason}</p>
        <div className="actions">
          <button type="button" onClick={onBack}>Back to the choice</button>
        </div>
      </div>
    );

  const issuing = state.kind === "issuing";
  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Install the agent</h2>
      <p>The install command contains a one-time enrolment token. It is shown once.</p>
      <Field label="Site name" hint={`The site will be named ${slug}-${site || "…"}.`} error={site ? problemWith(site) ?? undefined : undefined}>
        {(id) => <input id={id} value={site} disabled={issuing} onChange={(e) => setSite(e.target.value.toLowerCase())} autoComplete="off" spellCheck={false} />}
      </Field>
      <StartFields start={start} disabled={issuing} onChange={setStart} />
      {startWrong && start.group && <p className="fail" role="alert">{startWrong}</p>}
      {state.kind === "failed" && <p role="alert" className="fail" tabIndex={-1} data-problem>{state.message}</p>}
      <div className="actions">
        <button type="button" onClick={onBack} disabled={issuing}>Back</button>
        <button type="button" className="primary" onClick={issue} disabled={issuing || !!problemWith(site) || !!startWrong}>Generate install command</button>
      </div>
    </div>
  );
}
