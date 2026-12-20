import type { ReactNode } from "react";
import { count } from "./format";

export type Delta = { value: number | null; previous: number | null };

/** Seconds as the unit a person would say: "45 s", "12 min", "3.4 h", "2.1 d". */
export function duration(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 90 * 60) return `${Math.round(seconds / 60)} min`;
  if (seconds < 36 * 3600) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

/**
 * The change against the range before, as words and an arrow, never colour alone. `upIs` says whether a rise is
 * good, bad or neither; the tone follows (`neutral` stays muted).
 */
export function Change({ delta, upIs, period, format = count }: { delta: Delta; upIs: "good" | "bad" | "neutral"; period: string; format?: (n: number) => string }) {
  const { value, previous } = delta;
  if (value === null || previous === null) return <span>{previous === null ? `None the ${period} before` : "None now"}</span>;
  const diff = value - previous;
  if (diff === 0) return <span>Same as the {period} before</span>;
  const up = diff > 0;
  const tone = upIs === "neutral" ? "" : (up === (upIs === "good") ? "better" : "worse");
  return (
    <span className={tone}>
      <span aria-hidden="true">{up ? "▲" : "▼"} </span>
      {up ? "Up" : "Down"} {format(Math.abs(diff))} on the {period} before
    </span>
  );
}

/** A stat tile: its label, the value, and optionally the change. */
export function Kpi({ label, value, change, hint }: { label: string; value: number | string; change?: ReactNode; hint?: string }) {
  return (
    <div className="kpi" title={hint}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{typeof value === "number" ? count(value) : value}</div>
      {change && <div className="kpi-delta">{change}</div>}
    </div>
  );
}
