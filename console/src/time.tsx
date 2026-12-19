// One way to show a moment everywhere: short on the page, exact in the tooltip.

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/** The exact moment in the reader's locale, with seconds and the year: the tooltip and the text for assistive names. */
export const exactTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });

/** The exact moment with its time zone, for evidence: what a reader copies into a ticket must not be ambiguous. */
export const zonedTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long" });

/**
 * A moment in few words. Within the last day it is relative ("12 min ago", "3 h ago"); anything older, and anything
 * in the future, is a date and time. The year is left out only when it is the current year, so a date without one
 * is never ambiguous.
 */
export function shortTime(iso: string, now: Date = new Date()): string {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return iso;
  const ago = now.getTime() - at.getTime();
  if (ago >= 0 && ago < MINUTE) return "Just now";
  if (ago >= 0 && ago < HOUR) return `${Math.floor(ago / MINUTE)} min ago`;
  if (ago >= 0 && ago < DAY) return `${Math.floor(ago / HOUR)} h ago`;
  const sameYear = at.getFullYear() === now.getFullYear();
  return at.toLocaleString(undefined, { month: "short", day: "numeric", year: sameYear ? undefined : "numeric", hour: "numeric", minute: "2-digit" });
}

/** A moment as `shortTime`, in a <time> whose tooltip is the exact moment. It never wraps. */
export function Time({ at, now }: { at: string; now?: Date }) {
  return <time dateTime={at} title={exactTime(at)}>{shortTime(at, now)}</time>;
}
