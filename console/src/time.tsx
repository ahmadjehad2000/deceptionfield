import type { Preferences } from "./api/types";

// One way to show a moment everywhere: short on the page, exact in the tooltip. Both follow what the reader set under
// their own settings (time zone, clock, exact times), and the browser where they set nothing.

/** What the reader's choices make of a format: nothing at all for someone who chose nothing. */
type Zoned = { timeZone?: string; hourCycle?: "h12" | "h23" };
let zoned: Zoned = {};
let exactAlways = false;

/** Whether this browser knows the zone: one saved from another browser may be missing here. */
export function zoneKnown(name: string): boolean {
  try {
    new Intl.DateTimeFormat("en", { timeZone: name });
    return true;
  } catch {
    return false;
  }
}

/** Shows times by these preferences from now on; the session calls it before any page is drawn. */
export function showTimesAs(p?: Partial<Preferences>) {
  zoned = {
    ...(p?.timezone && zoneKnown(p.timezone) ? { timeZone: p.timezone } : {}),
    ...(p?.clock === "12" ? { hourCycle: "h12" as const } : p?.clock === "24" ? { hourCycle: "h23" as const } : {}),
  };
  exactAlways = p?.times === "exact";
}
export const chosen = (): Zoned => zoned;
const yearOf = (at: Date) => at.toLocaleString("en", { year: "numeric", timeZone: zoned.timeZone });

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** The exact moment in the reader's locale, with seconds and the year: the tooltip and the text for assistive names. */
export const exactTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium", ...zoned });

/** The exact moment with its time zone, for evidence: what a reader copies into a ticket must not be ambiguous. */
export const zonedTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long", ...zoned });

/**
 * A moment in few words. Within the last day it is relative ("12 min ago", "3 h ago"); anything older, and anything
 * in the future, is a date and time. The year is left out only when it is the current year, so a date without one
 * is never ambiguous. Someone who chose exact times always gets the date and time.
 */
export function shortTime(iso: string, now: Date = new Date()): string {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return iso;
  const ago = now.getTime() - at.getTime();
  if (exactAlways) return short(at, now);
  if (ago >= 0 && ago < MINUTE) return "Just now";
  if (ago >= 0 && ago < HOUR) return `${Math.floor(ago / MINUTE)} min ago`;
  if (ago >= 0 && ago < DAY) return `${Math.floor(ago / HOUR)} h ago`;
  return short(at, now);
}

function short(at: Date, now: Date): string {
  const sameYear = yearOf(at) === yearOf(now);
  return at.toLocaleString(undefined, { month: "short", day: "numeric", year: sameYear ? undefined : "numeric", hour: "numeric", minute: "2-digit", ...zoned });
}

/** A moment as `shortTime`, in a <time> whose tooltip is the exact moment. It never wraps. */
export function Time({ at, now }: { at: string; now?: Date }) {
  return <time dateTime={at} title={exactTime(at)}>{shortTime(at, now)}</time>;
}
