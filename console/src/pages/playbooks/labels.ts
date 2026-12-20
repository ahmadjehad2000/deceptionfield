import type { PackOutcome } from "../../api/types";
import type { Tone } from "../../labels";

export const WHO: Record<string, string> = { analyst: "Analyst", engineer: "Engineer", client: "Client", "mssp-admin": "MSSP admin" };
export const OUTCOME: Record<PackOutcome, string> = { done: "Done", would: "Would do", skipped: "Skipped", limited: "Over the hourly limit", failed: "Failed" };
export const OUTCOME_TONE: Record<PackOutcome, Tone> = { done: "ok", would: "info", skipped: "muted", limited: "warn", failed: "fail" };
export const ACTION: Record<string, string> = {
  "raise-severity": "Raise severity", notify: "Notify", webhook: "Webhook", "psa-ticket": "PSA ticket", tag: "Tag",
  "add-note": "Note", "auto-acknowledge": "Acknowledge if low", "suppress-repeats": "Hold repeat notices",
};

export function actionText(a: { do: string; to?: string | null; tags?: string[]; hours?: number | null }): string {
  const base = ACTION[a.do] ?? a.do;
  if (a.do === "raise-severity" && a.to) return `${base} to ${a.to}`;
  if (a.do === "tag" && a.tags?.length) return `${base}: ${a.tags.join(", ")}`;
  if (a.do === "suppress-repeats" && a.hours) return `${base} ${a.hours} h`;
  return base;
}
