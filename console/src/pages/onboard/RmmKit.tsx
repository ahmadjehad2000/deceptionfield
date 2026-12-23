import { useEffect, useReducer, useRef, useState, type ReactNode } from "react";
import { api } from "../../api/client";
import type { AgentOs, EnrollmentToken, RmmName, RmmScript } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import { Field } from "../../components/Field";
import { useStepFocus } from "../setup/stepKit";
import type { Placed } from "./KitStep";
import { PLAN_START, StartFields, startBody, startProblem } from "./StartFields";
import { exactTime } from "../../time";
import { startTrip } from "./trip";
import { apiMessage } from "./words";

/** The RMMs and the systems each has a script for (mirrors the server's matrix). */
export const RMM_OSES: Record<RmmName, AgentOs[]> = {
  ninjaone: ["windows", "macos", "linux"],
  automate: ["windows"],
  datto: ["windows", "macos", "linux"],
  ncentral: ["windows"],
  kaseya: ["windows", "macos", "linux"],
  intune: ["windows", "macos"],
};
export const RMM_LABELS: Record<RmmName, string> = { ninjaone: "NinjaOne", automate: "ConnectWise Automate", datto: "Datto RMM", ncentral: "N-able N-central", kaseya: "Kaseya VSA", intune: "Microsoft Intune" };
const OS_LABELS: Record<AgentOs, string> = { windows: "Windows", macos: "macOS", linux: "Linux" };
const RMMS = Object.keys(RMM_OSES) as RmmName[];

export interface RmmDraft {
  site: string;
  rmm: RmmName;
  os: AgentOs;
  uses: number;
  days: number;
}

/** Choosing an RMM keeps the OS if it offers it, and otherwise falls back to its first. */
export function withRmm(draft: RmmDraft, rmm: RmmName): RmmDraft {
  const oses = RMM_OSES[rmm];
  return { ...draft, rmm, os: oses.includes(draft.os) ? draft.os : oses[0] };
}

/** Every state of the RMM path, and the only ways to move between them. The token lives here, in memory only. */
export type RmmState =
  | { kind: "form" }
  | { kind: "issuing" }
  | { kind: "issued"; token: EnrollmentToken & { rmm: RmmScript } }
  | { kind: "failed"; message: string };

export type RmmEvent = { type: "submit" } | { type: "resolved"; token: EnrollmentToken } | { type: "rejected"; message: string };

export function rmmReducer(state: RmmState, event: RmmEvent): RmmState {
  switch (event.type) {
    case "submit":
      return state.kind === "form" || state.kind === "failed" ? { kind: "issuing" } : state;
    case "resolved":
      if (state.kind !== "issuing") return state;
      return event.token.rmm ? { kind: "issued", token: { ...event.token, rmm: event.token.rmm } } : { kind: "failed", message: "The server did not return a script for this RMM." };
    case "rejected":
      return state.kind === "issuing" ? { kind: "failed", message: event.message } : state;
  }
}

const whole = (n: number, max: number) => Number.isInteger(n) && n >= 1 && n <= max;

function Download({ script }: { script: RmmScript }) {
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    const made = URL.createObjectURL(new Blob([script.script], { type: "text/plain" }));
    setUrl(made);
    return () => URL.revokeObjectURL(made);
  }, [script.script]);
  return url ? <a href={url} download={script.filename}>Download {script.filename}</a> : null;
}

export function RmmKit({ slug, tryPath, ready, onPlaced, after }: { slug: string; tryPath: string | null; ready?: () => Promise<void>; onPlaced: (p: Placed) => void; after?: ReactNode }) {
  const [state, dispatch] = useReducer(rmmReducer, { kind: "form" });
  const [draft, setDraft] = useState<RmmDraft>({ site: "hq", rmm: "ninjaone", os: "windows", uses: 100, days: 7 });
  const { root, problem } = useStepFocus();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (state.kind === "issued") heading.current?.focus();
  }, [state.kind]);
  const siteProblem = (() => {
    if (!/^[a-z][a-z0-9-]*$/.test(draft.site)) return "Use lowercase letters, digits and hyphens, starting with a letter.";
    if (`${slug}-${draft.site}`.length > 50) return "Too long: the site name, client-site, can have at most 50 characters.";
    return null;
  })();
  const usesProblem = whole(draft.uses, 1000) ? null : "Use a whole number from 1 to 1000.";
  const daysProblem = whole(draft.days, 30) ? null : "Use a whole number from 1 to 30.";

  const [start, setStart] = useState(PLAN_START);
  const startWrong = startProblem(start);

  async function issue() {
    if (state.kind !== "form" && state.kind !== "failed") return;
    dispatch({ type: "submit" });
    const since = new Date().toISOString();
    try {
      if (start.with === "plan") await ready?.();
      const token = await api<EnrollmentToken>("POST", `/clients/${encodeURIComponent(slug)}/enrollment-tokens`, { site: draft.site, kind: "fleet", max_uses: draft.uses, days: draft.days, rmm: { rmm: draft.rmm, os: draft.os }, ...startBody(start) });
      dispatch({ type: "resolved", token });
      if (token.rmm) {
        startTrip(slug, since);
        onPlaced({ kind: "agent", many: true, site: token.site, sensor: null, tryPath: start.with === "plan" ? tryPath : null });
      } else problem();
    } catch (e) {
      dispatch({ type: "rejected", message: apiMessage(e, "The script could not be generated.") });
      problem();
    }
  }

  if (state.kind === "issued") {
    const { token } = state;
    const script = token.rmm;
    return (
      <div ref={root}>
        <h3 ref={heading} tabIndex={-1}>Run this script from your RMM</h3>
        <p>Site <strong>{token.site}</strong>, {RMM_LABELS[script.rmm]} on {OS_LABELS[script.os]}.</p>
        <CopyBox label="Script" value={script.script} rows={10} />
        <p><Download script={script} /></p>
        {script.token_source === "variable" && script.variable && (
          <>
            <p>Store this token in the RMM as <code>{script.variable}</code>. The script reads it from there.</p>
            <CopyBox label={script.variable} value={token.token} rows={2} />
          </>
        )}
        <ol>
          {script.steps.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
        <p className="muted">
          The token and script are shown only now. The token works for {token.max_uses} uses and expires {exactTime(token.expires)}.
        </p>
        {after}
      </div>
    );
  }

  const issuing = state.kind === "issuing";
  const oses = RMM_OSES[draft.rmm];
  return (
    <div ref={root}>
      <p className="muted">The script enrols every machine it runs on with one shared token, for as many uses as you allow. The token is shown once. The RMM products are not available to test against, so try the script on one machine first.</p>
      <div className="form-grid">
      <Field label="RMM">
        {(id) => (
          <select id={id} value={draft.rmm} disabled={issuing} onChange={(e) => setDraft(withRmm(draft, e.target.value as RmmName))}>
            {RMMS.map((r) => (
              <option key={r} value={r}>{RMM_LABELS[r]}</option>
            ))}
          </select>
        )}
      </Field>
      <Field label="Operating system">
        {(id) => (
          <select id={id} value={draft.os} disabled={issuing} onChange={(e) => setDraft({ ...draft, os: e.target.value as AgentOs })}>
            {oses.map((o) => (
              <option key={o} value={o}>{OS_LABELS[o]}</option>
            ))}
          </select>
        )}
      </Field>
      <Field label="Uses" hint="How many machines can enrol with this token." error={usesProblem ?? undefined}>
        {(id) => <input id={id} type="number" min={1} max={1000} value={Number.isNaN(draft.uses) ? "" : draft.uses} disabled={issuing} onChange={(e) => setDraft({ ...draft, uses: e.target.valueAsNumber })} />}
      </Field>
      <Field label="Expires after (days)" error={daysProblem ?? undefined}>
        {(id) => <input id={id} type="number" min={1} max={30} value={Number.isNaN(draft.days) ? "" : draft.days} disabled={issuing} onChange={(e) => setDraft({ ...draft, days: e.target.valueAsNumber })} />}
      </Field>
      </div>
      <StartFields start={start} site={`${slug}-${draft.site || "…"}`} siteProblem={siteProblem} disabled={issuing} onChange={setStart}>
        <Field label="Site name" hint={`The site will be named ${slug}-${draft.site || "…"}.`} error={draft.site ? siteProblem ?? undefined : undefined}>
          {(id) => <input id={id} value={draft.site} disabled={issuing} onChange={(e) => setDraft({ ...draft, site: e.target.value.toLowerCase() })} autoComplete="off" spellCheck={false} />}
        </Field>
      </StartFields>
      {startWrong && start.group && <p className="fail" role="alert">{startWrong}</p>}
      {state.kind === "failed" && <p role="alert" className="fail" tabIndex={-1} data-problem>{state.message}</p>}
      <div className="actions">
        <button type="button" className="primary" onClick={issue} disabled={issuing || !!siteProblem || !!usesProblem || !!daysProblem || !!startWrong}>Get the script</button>
      </div>
    </div>
  );
}
