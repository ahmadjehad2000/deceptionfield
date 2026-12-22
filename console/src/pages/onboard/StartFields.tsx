import { useState, type ReactNode } from "react";
import { Field } from "../../components/Field";

/** What the agents of an enrolment token start with, and the group they join. */
export interface Start {
  with: "plan" | "nothing" | "manifest";
  manifest: string;
  group: string;
}
export const PLAN_START: Start = { with: "plan", manifest: "", group: "" };

/** The request fields: none for the defaults, so such a request reads as it always did. */
export function startBody(s: Start) {
  return {
    ...(s.with === "plan" ? {} : { start: s.with }),
    ...(s.with === "manifest" ? { manifest: s.manifest } : {}),
    ...(s.group ? { group: s.group } : {}),
  };
}
export function startProblem(s: Start): string | null {
  if (s.group && !/^[a-z][a-z0-9-]{0,49}$/.test(s.group)) return "Use lowercase letters, digits and hyphens for the group, starting with a letter.";
  if (s.with === "manifest" && !s.manifest.trim()) return "Paste the manifest the agents start with.";
  return null;
}

/** The choices most installs never need, closed until asked for. */
export function StartFields({ start, site, siteProblem, disabled, onChange, children }: { start: Start; site: string; siteProblem: string | null; disabled: boolean; onChange: (s: Start) => void; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="more" open={open || !!siteProblem} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Site {site}, starts with {start.with === "plan" ? "the client's plan" : start.with === "nothing" ? "nothing" : "its own manifest"}{start.group && `, group ${start.group}`} <span className="link-button">Change</span></summary>
      {children}
      <Field label="Starts with" hint={start.with === "nothing" ? "No port opens and no file is written until you give it something: bait aimed at it, or a manifest." : start.with === "manifest" ? "The agent serves this and not the client's plan." : "The client's decoy plan: its ports open and its files are written at once."}>
        {(id) => (
          <select id={id} value={start.with} disabled={disabled} onChange={(e) => onChange({ ...start, with: e.target.value as Start["with"] })}>
            <option value="plan">The client's plan</option>
            <option value="nothing">Nothing</option>
            <option value="manifest">A manifest of its own</option>
          </select>
        )}
      </Field>
      {start.with === "manifest" && (
        <Field label="Manifest (YAML)" hint="Its site and sensor name are filled in when an agent enrols. It is checked now.">
          {(id) => <textarea id={id} rows={8} value={start.manifest} disabled={disabled} spellCheck={false} placeholder={"listeners:\n  - {id: db, protocol: mysql, port: 3306}\nassets: {}\nplacements: []"} onChange={(e) => onChange({ ...start, manifest: e.target.value })} />}
        </Field>
      )}
      <Field label="Group" hint="Optional. Bait can be aimed at a group of agents.">
        {(id) => <input id={id} value={start.group} disabled={disabled} placeholder="agent" autoComplete="off" spellCheck={false} onChange={(e) => onChange({ ...start, group: e.target.value.toLowerCase() })} />}
      </Field>
    </details>
  );
}
