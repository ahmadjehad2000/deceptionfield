/**
 * Chart colours for the console's one (dark) surface, #191B22. Each set was checked with the dataviz validator
 * against that surface: the categorical slots pass every adjacent-pair check (CVD ΔE ≥ 10.1, normal ≥ 21.1,
 * contrast ≥ 3:1); severity and heat are one-hue ordinal ramps, monotone in lightness with visible steps.
 * Text never wears these colours: labels, values and legends use the text tokens (--df-text, --df-muted).
 */
import type { Severity } from "../api/types";

/** Identity, in this order and never cycled: a ninth series folds into "Other". */
export const SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"] as const;
export const OTHER = "#5b6070";

/** Severity is ordered, so it is one hue stepping lighter (more visible on the dark surface) as it rises. */
export const SEVERITY_FILL: Record<Severity, string> = { low: "#8c4a3a", medium: "#b85c45", high: "#e5774f", critical: "#ffb08f" };
export const SEVERITY_ORDER: Severity[] = ["low", "medium", "high", "critical"];

/** Magnitude: five steps of one blue; zero is the raised surface, not the lightest step. */
export const HEAT = ["#1757ac", "#2370cd", "#338ced", "#6aabf1", "#b6d5f8"] as const;
export const HEAT_ZERO = "var(--df-raised)";

/** The step of `value` in 0..max (HEAT_ZERO for 0): steps split the range evenly, so equal colours mean similar counts. */
export function heat(value: number, max: number): string {
  if (!value || max <= 0) return HEAT_ZERO;
  const index = Math.min(HEAT.length - 1, Math.floor((value / max) * HEAT.length - 1e-9));
  return HEAT[Math.max(0, index)];
}

/** The colour of the series at `index` of a fixed order; past the eighth, Other. */
export const seriesColor = (index: number) => (index < SERIES.length ? SERIES[index] : OTHER);
