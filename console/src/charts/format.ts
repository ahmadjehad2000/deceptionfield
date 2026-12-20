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

const day = new Intl.DateTimeFormat("en", { month: "short", day: "numeric" });
const hour = new Intl.DateTimeFormat("en", { hour: "2-digit", minute: "2-digit", hour12: false });
const dayHour = new Intl.DateTimeFormat("en", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });

/** A bucket's start as an axis label (`short`) or a tooltip heading. */
export function bucketLabel(iso: string, unit: "hour" | "day", short = true): string {
  const at = new Date(iso);
  if (unit === "day") return day.format(at);
  return short ? (at.getHours() === 0 ? day.format(at) : hour.format(at)) : dayHour.format(at);
}
