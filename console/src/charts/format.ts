import { chosen } from "../time";

/** Numbers and times for chart labels: full below 10,000, compact above; one style per axis. */
const compact = new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 });
const full = new Intl.NumberFormat("en");

export const count = (n: number) => (Math.abs(n) >= 10000 ? compact.format(n) : full.format(n));

/** Clean axis ticks from 0 to at least `max`: 1, 2 or 5 times a power of ten, about `want` of them. */
export function ticks(max: number, want = 4): number[] {
  if (max <= 0) return [0, 1];
  const raw = max / want;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw) ?? power * 10;
  const top = Math.ceil(max / step) * step;
  const out: number[] = [];
  for (let v = 0; v <= top + step / 2; v += step) out.push(Math.round(v * 1e6) / 1e6);
  return out;
}

/** Chart labels in English and on a 24 hour clock, unless the reader chose a zone or a clock of their own. */
const format = (parts: Intl.DateTimeFormatOptions) => new Intl.DateTimeFormat("en", { hourCycle: "h23", ...parts, ...chosen() });
const DAY = { month: "short", day: "numeric" } as const;
const HOUR = { hour: "2-digit", minute: "2-digit" } as const;

/** A bucket's start as an axis label (`short`) or a tooltip heading. */
export function bucketLabel(iso: string, unit: "hour" | "day", short = true): string {
  const at = new Date(iso);
  if (unit === "day") return new Intl.DateTimeFormat("en", { ...DAY, timeZone: chosen().timeZone }).format(at);
  if (!short) return format({ ...DAY, ...HOUR }).format(at);
  const midnight = Number(new Intl.DateTimeFormat("en", { hour: "numeric", hourCycle: "h23", timeZone: chosen().timeZone }).format(at)) === 0;
  return format(midnight ? DAY : HOUR).format(at);
}
