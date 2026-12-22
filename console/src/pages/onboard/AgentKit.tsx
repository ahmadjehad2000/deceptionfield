import { useEffect, useReducer, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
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

/** `ready` runs before the command is made: it saves the suggested plan the machine will serve. `after` is what the
 * page shows once there is a command, given the decoy to test with (null when the machine starts without the plan). */
export function AgentKit({ slug, tryPath, ready, onPlaced, after }: { slug: string; tryPath: string | null; ready?: () => Promise<void>; onPlaced: (p: Placed) => void; after?: ReactNode }) {
  const [state, dispatch] = useReducer(agentReducer, { kind: "site" });
  const [site, setSite] = useState("hq");
  const [start, setStart] = useState(PLAN_START);
  const startWrong = startProblem(start);
  const { root, problem } = useStepFocus();
  const heading = useRef<HTMLHeadingElement>(null);
  // The button that had focus is gone once there is a command: focus moves to its heading.
  useEffect(() => {
    if (state.kind === "issued" || state.kind === "unavailable") heading.current?.focus();
  }, [state.kind]);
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
      if (start.with === "plan") await ready?.();
      const token = await api<EnrollmentToken>("POST", `/clients/${encodeURIComponent(slug)}/enrollment-tokens`, { site, ...startBody(start) });
      dispatch({ type: "resolved", token });
      if (token.install) {
        startTrip(slug, since);
        onPlaced({ kind: "agent", site: token.site, sensor: null, tryPath: start.with === "plan" ? tryPath : null });
      }
    } catch (e) {
      dispatch({ type: "rejected", message: apiMessage(e, "The install command could not be generated.") });
      problem();
    }
  }

  if (state.kind === "issued")
    return (
      <div ref={root}>
        <h3 ref={heading} tabIndex={-1}>Run this on the machine</h3>
        <Commands install={state.token.install} />
        <p className="muted">It works once, expires in 24 hours and is shown only now. The machine joins site {state.token.site}.</p>
        {after}
      </div>
    );

  if (state.kind === "unavailable")
    return (
      <div ref={root}>
        <h3 ref={heading} tabIndex={-1}>No install command</h3>
        <p role="alert">{state.reason}</p>
      </div>
    );

  const issuing = state.kind === "issuing";
  const siteWrong = problemWith(site);
  return (
    <div ref={root}>
      <StartFields start={start} site={`${slug}-${site || "…"}`} siteProblem={siteWrong} disabled={issuing} onChange={setStart}>
        <Field label="Site name" hint={`The site will be named ${slug}-${site || "…"}.`} error={site ? siteWrong ?? undefined : undefined}>
          {(id) => <input id={id} value={site} disabled={issuing} onChange={(e) => setSite(e.target.value.toLowerCase())} autoComplete="off" spellCheck={false} />}
        </Field>
      </StartFields>
      {startWrong && start.group && <p className="fail" role="alert">{startWrong}</p>}
      {state.kind === "failed" && <p role="alert" className="fail" tabIndex={-1} data-problem>{state.message}</p>}
      <div className="actions">
        <button type="button" className="primary" onClick={issue} disabled={issuing || !!siteWrong || !!startWrong}>Get the install command</button>
      </div>
    </div>
  );
}
