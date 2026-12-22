import type { ReactNode } from "react";
import type { Counts, IncidentState, ResolveReason, Severity } from "../api/types";
import { INCIDENT_STATE, INCIDENT_STATE_TONE, RESOLVE_REASON, SEVERITY, SEVERITY_TONE, type Tone } from "../labels";

/** Words with a tone, which only adds emphasis: the words always say it. A `state` is a dot and a word, a `tag` says
 * what something is, and only a `severity` is framed, so that it is what the eye finds first in a row (pages.css). */
export function Badge({ tone, solid = false, kind = "state", children }: { tone: Tone; solid?: boolean; kind?: "state" | "tag" | "severity"; children: ReactNode }) {
  return <span className={`badge is-${kind} tone-${tone}${solid ? " solid" : ""}`}>{children}</span>;
}

/** A state of a closed set as a badge, from that set's label and tone tables (labels.ts). */
export function StateBadge<S extends string>({ state, labels, tones }: { state: S; labels: Record<S, string>; tones: Record<S, Tone> }) {
  return <Badge tone={tones[state]}>{labels[state]}</Badge>;
}

/** A severity, the same on every page. Critical is the only filled badge. `severity` null: nothing is open. */
export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (!severity) return <span className="muted">None open</span>;
  return <Badge kind="severity" tone={SEVERITY_TONE[severity]} solid={severity === "critical"}>{SEVERITY[severity]}</Badge>;
}

/** An incident's or a finding's state; a resolved one says why when the reason is known. */
export function IncidentStateBadge({ state, resolution = "" }: { state: IncidentState; resolution?: ResolveReason | "" | string }) {
  const reason = state === "resolved" && resolution ? `: ${RESOLVE_REASON[resolution as ResolveReason] ?? resolution}` : "";
  return <Badge tone={INCIDENT_STATE_TONE[state]}>{INCIDENT_STATE[state]}{reason}</Badge>;
}

/** The counts that need attention in words ("2 silent, 1 stale"), or "None". */
export function Attention<S extends string>({ counts, states, labels }: { counts: Counts<S>; states: S[]; labels: Record<S, string> }) {
  const parts = states.filter((s) => (counts[s] ?? 0) > 0).map((s) => `${counts[s]} ${labels[s].toLowerCase()}`);
  return parts.length ? <span className="tone-warn">{parts.join(", ")}</span> : <span className="muted">None</span>;
}
