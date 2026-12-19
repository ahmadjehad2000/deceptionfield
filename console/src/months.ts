// Months as the API writes them: "YYYY-MM", in UTC like the server's usage days and report months.

const pad = (n: number) => String(n).padStart(2, "0");

/** The month `back` months before the one `now` falls in (0 is the current month). */
export function monthBack(now: Date, back: number): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1));
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}`;
}

/** The `count` most recent finished months, newest first. The current month is never among them. */
export const finishedMonths = (now: Date, count: number): string[] => Array.from({ length: count }, (_, i) => monthBack(now, i + 1));

/** "2026-11" (or a date in that month) as "November 2026". */
export function monthLabel(month: string): string {
  const [y, m] = month.split("-").map(Number);
  if (!y || !m) return month;
  return new Date(Date.UTC(y, m - 1, 1)).toLocaleDateString(undefined, { month: "long", year: "numeric", timeZone: "UTC" });
}
