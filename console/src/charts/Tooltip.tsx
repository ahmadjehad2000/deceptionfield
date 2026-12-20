import type { ReactNode } from "react";

export type TipRow = { color?: string; label: string; value: string };
export type Tip = { x: number; y: number; title: string; rows: TipRow[] } | null;

/** One tooltip per chart, placed inside its plot: the value leads, the name follows, keyed by a short line. */
export function Tooltip({ tip, width }: { tip: Tip; width: number }) {
  if (!tip) return null;
  const left = tip.x > width - 200 ? tip.x - 12 : tip.x + 12;
  const style = { left, top: tip.y, transform: tip.x > width - 200 ? "translateX(-100%)" : undefined };
  return (
    <div className="viz-tip" role="status" style={style}>
      <div className="viz-tip-title">{tip.title}</div>
      {tip.rows.map((row) => (
        <div className="viz-tip-row" key={row.label}>
          {row.color && <span className="viz-tip-key" style={{ background: row.color }} aria-hidden="true" />}
          <strong>{row.value}</strong>
          <span>{row.label}</span>
        </div>
      ))}
    </div>
  );
}

export const Plot = ({ children }: { children: ReactNode }) => <div className="viz-plot">{children}</div>;
