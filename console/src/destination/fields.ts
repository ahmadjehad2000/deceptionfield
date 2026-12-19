import type { Destination, DestinationOptions, DestinationType, NoticeEvent, RoutingMode, Severity } from "../api/types";
import type { Draft } from "./editor";

export type FieldKind = "text" | "number" | "list" | "checkbox";
export interface FieldSpec {
  key: string;
  label: string;
  kind: FieldKind;
  required?: boolean;
  hint?: string;
  initial?: string | boolean;
}

const CLOSE: FieldSpec = { key: "close_on_resolve", label: "Close the ticket when the incident is resolved", kind: "checkbox", initial: true };

/** The options each type takes beyond the filter (deceptionfield/destconfig.py). */
export const FIELDS: Record<DestinationType, FieldSpec[]> = {
  webhook: [],
  slack: [],
  teams: [],
  email: [{ key: "to", label: "Recipients", kind: "list", required: true, hint: "One to ten addresses, separated by commas." }],
  pagerduty: [],
  opsgenie: [],
  syslog: [],
  splunk_hec: [
    { key: "index", label: "Index", kind: "text", hint: "Empty uses the token's default index." },
    { key: "sourcetype", label: "Source type", kind: "text", required: true, initial: "deceptionfield:ocsf" },
  ],
  connectwise: [
    { key: "board_id", label: "Board ID", kind: "number", required: true },
    { key: "company", label: "Company identifier", kind: "text", required: true },
    { key: "close_status", label: "Closed status name", kind: "text", required: true },
    { key: "reopen_status", label: "Reopened status name", kind: "text", required: true },
    CLOSE,
  ],
  autotask: [
    { key: "queue_id", label: "Queue ID", kind: "number", required: true },
    { key: "company_id", label: "Company ID", kind: "number", required: true },
    { key: "priority", label: "Priority ID", kind: "number", required: true },
    { key: "close_status", label: "Closed status ID", kind: "number", required: true },
    { key: "reopen_status", label: "Reopened status ID", kind: "number", required: true },
    CLOSE,
  ],
  halopsa: [
    { key: "tickettype_id", label: "Ticket type ID", kind: "number", required: true },
    { key: "client_id", label: "Customer ID", kind: "number", required: true },
    { key: "close_status", label: "Closed status ID", kind: "number", required: true },
    { key: "reopen_status", label: "Reopened status ID", kind: "number", required: true },
    CLOSE,
  ],
};

export const NOTICE_TYPES = Object.keys(FIELDS) as DestinationType[];
export const TYPE: Record<DestinationType, string> = {
  webhook: "Webhook", slack: "Slack", teams: "Microsoft Teams", email: "Email", pagerduty: "PagerDuty", opsgenie: "Opsgenie",
  syslog: "Syslog", splunk_hec: "Splunk HEC", connectwise: "ConnectWise", autotask: "Autotask", halopsa: "HaloPSA",
};
export const isNoticeType = (type: string): type is DestinationType => type in FIELDS;

export const NOTICE_EVENTS: NoticeEvent[] = ["opened", "raised", "reopened", "acknowledged", "resolved"];
export const EVENT: Record<NoticeEvent, string> = { opened: "Opened", raised: "Severity raised", reopened: "Reopened", acknowledged: "Acknowledged", resolved: "Resolved" };
export const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];
export const MODES: RoutingMode[] = ["inherit", "override", "off"];

/** Paging and ticket types mirror every move of the incident; the rest hear only that something needs attention. */
const MIRRORING: DestinationType[] = ["pagerduty", "opsgenie", "connectwise", "autotask", "halopsa"];
export const defaultEvents = (type: DestinationType): NoticeEvent[] => (MIRRORING.includes(type) ? [...NOTICE_EVENTS] : ["opened", "raised", "reopened"]);

/** A test to these creates a real alert at the vendor (resolved straight after). */
export const TEST_ALERTS: DestinationType[] = ["pagerduty", "opsgenie"];

const initialValues = (type: DestinationType) => Object.fromEntries(FIELDS[type].map((f) => [f.key, f.initial ?? (f.kind === "checkbox" ? false : "")]));

export const newDraft = (): Draft => ({ previous: 0, name: "", profile: "", type: "", enabled: true, min_severity: "low", events: [], clients: "", values: {} });

/** The part of a draft that follows its type: chosen with the profile of a new destination. */
export const typeDefaults = (type: DestinationType): Pick<Draft, "type" | "events" | "values"> => ({ type, events: defaultEvents(type), values: initialValues(type) });

/** The draft that edits `d`: its options as the form shows them. */
export function draftOf(d: Destination): Draft {
  const values = initialValues(d.type);
  for (const f of FIELDS[d.type]) {
    const held = d.options[f.key];
    if (held === undefined || held === null) {
      if (f.kind !== "checkbox") values[f.key] = ""; // An option left out is empty, not the default of a new one.
      continue;
    }
    values[f.key] = f.kind === "checkbox" ? held === true : Array.isArray(held) ? held.join(", ") : String(held);
  }
  const filter = d.options.filter ?? {};
  return {
    previous: d.id, name: d.name, profile: d.profile, type: d.type, enabled: d.enabled,
    min_severity: filter.min_severity ?? "low", events: filter.events ?? defaultEvents(d.type), clients: (filter.clients ?? []).join(", "), values,
  };
}

const items = (text: string) => text.split(/[\s,]+/).filter(Boolean);

/** What stops a draft being sent, in words; empty when it can be. The server still decides. */
export function problems(draft: Draft): string[] {
  const found: string[] = [];
  if (!draft.name.trim()) found.push("Name is required.");
  if (!draft.type) return [...found, "Choose a profile."];
  if (!draft.events.length) found.push("Choose at least one event.");
  for (const f of FIELDS[draft.type]) {
    const text = String(draft.values[f.key] ?? "").trim();
    if (f.kind === "checkbox") continue;
    if (!text) {
      if (f.required) found.push(`${f.label} is required.`);
    } else if (f.kind === "number" && !/^\d{1,10}$/.test(text)) found.push(`${f.label} is a whole number.`);
  }
  return found;
}

/** The options a draft asks for: the filter and the fields of its type only, an empty optional field left out. */
export function toOptions(draft: Draft): DestinationOptions {
  const options: DestinationOptions = {
    filter: { min_severity: draft.min_severity, events: NOTICE_EVENTS.filter((e) => draft.events.includes(e)), clients: items(draft.clients) },
  };
  if (!draft.type) return options;
  for (const f of FIELDS[draft.type]) {
    const held = draft.values[f.key];
    if (f.kind === "checkbox") options[f.key] = held === true;
    else {
      const text = String(held ?? "").trim();
      if (!text) continue;
      options[f.key] = f.kind === "number" ? Number(text) : f.kind === "list" ? items(text) : text;
    }
  }
  return options;
}
