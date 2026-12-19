import type { ConnectorState, Counts, DecoyState, DeliveryHealthState, ReportState, SensorState, Severity, SurfaceState } from "../../api/types";
import { SEVERITY } from "../incident/format";

// One label and one tone per state of each closed set. A state the server adds fails the type check here,
// so no page decides wording or emphasis from a raw state string.

export type Tone = "ok" | "warn" | "fail" | "muted";

export const SENSOR_LABEL: Record<SensorState, string> = { healthy: "Healthy", stale: "Stale", silent: "Silent", never: "Never seen", retired: "Retired" };
export const SENSOR_TONE: Record<SensorState, Tone> = { healthy: "ok", stale: "warn", silent: "fail", never: "muted", retired: "muted" };

export const DECOY_LABEL: Record<DecoyState, string> = {
  ok: "OK",
  starting: "Starting",
  drifted: "Drifted",
  restoring: "Restoring",
  absent: "Absent",
  failed: "Failed",
  unknown: "Unknown (sensor not reporting)",
};
export const DECOY_TONE: Record<DecoyState, Tone> = { ok: "ok", starting: "muted", drifted: "warn", restoring: "warn", absent: "fail", failed: "fail", unknown: "muted" };

export const SURFACE_LABEL: Record<SurfaceState, string> = { protected: "Protected", degraded: "Degraded", unprotected: "Unprotected", planned: "Planned" };
export const SURFACE_TONE: Record<SurfaceState, Tone> = { protected: "ok", degraded: "warn", unprotected: "fail", planned: "muted" };

export const DELIVERY_LABEL: Record<DeliveryHealthState, string> = { ok: "OK", backlog: "Backlog", failing: "Failing", idle: "Idle" };
export const DELIVERY_TONE: Record<DeliveryHealthState, Tone> = { ok: "ok", backlog: "warn", failing: "fail", idle: "muted" };

export const CONNECTOR_LABEL: Record<ConnectorState, string> = { new: "Not polled yet", ok: "OK", failing: "Failing", disabled: "Disabled" };
export const CONNECTOR_TONE: Record<ConnectorState, Tone> = { new: "muted", ok: "ok", failing: "fail", disabled: "muted" };

export const SEVERITY_TONE: Record<Severity, Tone> = { low: "muted", medium: "warn", high: "warn", critical: "fail" };

// The states the server counts towards a client's `attention`, worst first (docs/monitoring.md).
export const SENSOR_ATTENTION: SensorState[] = ["silent", "stale"];
export const DECOY_ATTENTION: DecoyState[] = ["failed", "absent", "drifted"];
export const DELIVERY_ATTENTION: DeliveryHealthState[] = ["failing", "backlog"];

/** A state as a badge: always its words, the tone only adds emphasis. */
export function StateBadge<S extends string>({ state, labels, tones }: { state: S; labels: Record<S, string>; tones: Record<S, Tone> }) {
  return <span className={`badge tone-${tones[state]}`}>{labels[state]}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (!severity) return <span className="muted">None open</span>;
  return <span className={`badge tone-${SEVERITY_TONE[severity]}`}>{SEVERITY[severity]}</span>;
}

/** The counts that need attention in words ("2 silent, 1 stale"), or "None". */
export function Attention<S extends string>({ counts, states, labels }: { counts: Counts<S>; states: S[]; labels: Record<S, string> }) {
  const parts = states.filter((s) => (counts[s] ?? 0) > 0).map((s) => `${counts[s]} ${labels[s].toLowerCase()}`);
  return parts.length ? <span className="tone-warn">{parts.join(", ")}</span> : <span className="muted">None</span>;
}

export const REPORT_LABEL: Record<ReportState, string> = { queued: "Queued", rendering: "Rendering", ready: "Ready", failed: "Failed" };
export const REPORT_TONE: Record<ReportState, Tone> = { queued: "muted", rendering: "muted", ready: "ok", failed: "fail" };
