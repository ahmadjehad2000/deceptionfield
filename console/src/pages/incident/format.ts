import type { Incident, IncidentState, Severity } from "../../api/types";

export const when = (iso: string) => new Date(iso).toLocaleString();
export const SEVERITY: Record<Severity, string> = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
export const STATE: Record<IncidentState, string> = { open: "Open", acknowledged: "Acknowledged", resolved: "Resolved" };

/** The place an incident came from: a network peer, or a sensor's host and its user. */
export const sourceOf = (i: Pick<Incident, "source" | "source_user">) => (i.source_user ? `${i.source} (${i.source_user})` : i.source);
