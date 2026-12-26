import type {
  ClientRole, ConnectorState, ConnectorType, DecoyState, DeliveryHealthState, DeliveryState, DestinationType, IncidentState, ReportState,
  ResolveReason, SensorState, Severity, SurfaceState, TokenState,
} from "./api/types";

// The words and the emphasis for every closed set the server sends, in one place. Each table is a Record over
// the set, so a value the server adds fails the type check here and no page shows a raw id.

export type Tone = "ok" | "warn" | "fail" | "muted" | "info";

export const SEVERITY: Record<Severity, string> = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
export const SEVERITY_TONE: Record<Severity, Tone> = { low: "muted", medium: "warn", high: "fail", critical: "fail" };

export const INCIDENT_STATE: Record<IncidentState, string> = { open: "Open", acknowledged: "Acknowledged", resolved: "Resolved" };
export const INCIDENT_STATE_TONE: Record<IncidentState, Tone> = { open: "info", acknowledged: "ok", resolved: "muted" };

export const RESOLVE_REASON: Record<ResolveReason, string> = {
  benign: "Benign", expected: "Expected", contained: "Contained", "false-positive": "False positive", duplicate: "Duplicate",
};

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

// The surfaces a plan and the coverage figure are counted over; one this console does not know is shown as sent.
const SURFACE: Record<string, string> = { network: "Network", endpoint: "Endpoints", tokens: "Canary tokens", identity: "Identity", cloud: "Cloud", ai: "AI agents" };
export const surface = (id: string) => SURFACE[id] ?? id;

export const SURFACE_LABEL: Record<SurfaceState, string> = { protected: "Decoys up", degraded: "Decoys down", unprotected: "No decoys", planned: "Planned" };
export const SURFACE_TONE: Record<SurfaceState, Tone> = { protected: "ok", degraded: "warn", unprotected: "fail", planned: "muted" };

export const DELIVERY_LABEL: Record<DeliveryHealthState, string> = { ok: "OK", backlog: "Backlog", failing: "Failing", idle: "Idle" };
export const DELIVERY_TONE: Record<DeliveryHealthState, Tone> = { ok: "ok", backlog: "warn", failing: "fail", idle: "muted" };

/** One delivery (a row of a destination's log), as against a destination's health above. */
export const DELIVERY_STATE: Record<DeliveryState, string> = { queued: "Queued", leased: "Sending", delayed: "Delayed", written: "Written", acknowledged: "Delivered", rejected: "Rejected" };
export const DELIVERY_STATE_TONE: Record<DeliveryState, Tone> = { queued: "muted", leased: "muted", delayed: "warn", written: "ok", acknowledged: "ok", rejected: "fail" };

export const CONNECTOR_LABEL: Record<ConnectorState, string> = { new: "Not polled yet", ok: "OK", failing: "Failing", disabled: "Disabled" };
export const CONNECTOR_TONE: Record<ConnectorState, Tone> = { new: "muted", ok: "ok", failing: "fail", disabled: "muted" };
export const CONNECTOR_TYPE: Record<ConnectorType, string> = { aws: "AWS", azure: "Azure", gcp: "GCP" };

export const REPORT_LABEL: Record<ReportState, string> = { queued: "Queued", rendering: "Rendering", ready: "Ready", failed: "Failed" };
export const REPORT_TONE: Record<ReportState, Tone> = { queued: "muted", rendering: "muted", ready: "ok", failed: "fail" };

export const TOKEN_STATE: Record<TokenState, string> = { unused: "Unused", used: "Used", active: "Active", exhausted: "Exhausted", expired: "Expired", revoked: "Revoked" };
export const TOKEN_STATE_TONE: Record<TokenState, Tone> = { unused: "info", used: "muted", active: "ok", exhausted: "muted", expired: "muted", revoked: "muted" };

export const CANARY_STATE = { active: "Active", disabled: "Disabled" } as const;
export const CANARY_STATE_TONE: Record<keyof typeof CANARY_STATE, Tone> = { active: "ok", disabled: "muted" };

export const ENABLED = { on: "Enabled", off: "Disabled" } as const;
export const ENABLED_TONE: Record<keyof typeof ENABLED, Tone> = { on: "ok", off: "muted" };

export const DESTINATION_TYPE: Record<DestinationType, string> = {
  webhook: "Webhook", slack: "Slack", teams: "Microsoft Teams", email: "Email", pagerduty: "PagerDuty", opsgenie: "Opsgenie",
  syslog: "Syslog", splunk_hec: "Splunk HEC", connectwise: "ConnectWise", autotask: "Autotask", halopsa: "HaloPSA", sentinel: "Microsoft Sentinel",
};
/** A destination type as the server names it, in words; a type this console does not know is shown as sent. */
export const destinationType = (type: string): string => (type in DESTINATION_TYPE ? DESTINATION_TYPE[type as DestinationType] : type);

/** What an agent can do, in words; a capability this console does not know is shown as the agent sent it. */
const CAPABILITY: Record<string, string> = {
  http: "HTTP decoys", "tcp-banner": "TCP banners", "file-decoy": "Decoy files",
  "file-read-windows": "File-read detection", "file-read-linux": "File-read detection", "file-read-macos": "File-read detection",
};
export const capability = (id: string): string => CAPABILITY[id] ?? id;

export const CLIENT_ROLE: Record<ClientRole, string> = { client_admin: "Client admin", client_viewer: "Viewer" };

// The states the server counts towards a client's `attention`, worst first (docs/monitoring.md).
export const SENSOR_ATTENTION: SensorState[] = ["silent", "stale"];
export const DECOY_ATTENTION: DecoyState[] = ["failed", "absent", "drifted"];
export const DELIVERY_ATTENTION: DeliveryHealthState[] = ["failing", "backlog"];

/** A sensor's name for people: the stand-in a site's canary tokens belong to has an id for a name. */
export const sensorName = (name: string): string => (/^canary-[0-9a-f]{24}$/.test(name) ? "Canary tokens" : name);

const NO_ADDRESS = "0.0.0.0"; // What the server keeps for a provider's log that names no address.

/** Whether an incident came from a network address, which has a page of its own. */
export const hasAddress = (i: { source_kind: string; source: string }): boolean => i.source_kind === "peer" && i.source !== NO_ADDRESS;

/** The place an incident came from: a network peer, a sensor's host and its user, or only the account a cloud log names. */
export const sourceOf = (i: { source: string; source_user: string }) => {
  if (i.source === NO_ADDRESS) return i.source_user ? `${i.source_user} (no address in the log)` : "No address in the log";
  return i.source_user ? `${i.source} (${i.source_user})` : i.source;
};

/**
 * A site as its client knows it. The server names a site "<client>-<site>" so that names are unique across
 * clients; beside the client's name the prefix only repeats it.
 */
export const siteName = (site: string, client: string): string => (client && site.startsWith(`${client}-`) && site.length > client.length + 1 ? site.slice(client.length + 1) : site);
