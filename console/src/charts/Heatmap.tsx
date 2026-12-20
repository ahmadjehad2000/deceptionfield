import { useState } from "react";
import { count } from "./format";
import { HEAT, heat } from "./palette";
import { Tooltip, type Tip } from "./Tooltip";
import { useWidth } from "./useWidth";

export type HeatRow = { key: string; label: string; cells: number[] };

/**
 * Counts on a grid (rows × columns), one blue stepping lighter as the count rises; an empty cell is the raised
 * surface. Each cell is its own hover and focus target.
 */
export function Heatmap({ rows, columns, label, cellLabel, labelWidth = 120, every = 1 }: {
  rows: HeatRow[];
  columns: string[];
  label: string;
  cellLabel: (row: HeatRow, column: number) => string;
  labelWidth?: number;
  every?: number;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [tip, setTip] = useState<Tip>(null);
  const max = Math.max(0, ...rows.flatMap((r) => r.cells));
  const cell = Math.max(6, Math.min(28, Math.floor((width - labelWidth - 8) / Math.max(1, columns.length))));
  const gap = cell >= 12 ? 2 : 1;
  const height = rows.length * cell + 22;
  return (
    <div className="viz-plot" ref={ref} onPointerLeave={() => setTip(null)}>
      <svg width={labelWidth + columns.length * cell + 8} height={height} role="img" aria-label={label}>
        {rows.map((row, r) => (
          <g key={row.key}>
            <text x={labelWidth - 8} y={r * cell + cell / 2} dy="0.32em" textAnchor="end" className="viz-tick">
              {row.label.length > 18 ? `${row.label.slice(0, 17)}…` : row.label}
            </text>
            {row.cells.map((v, c) => (
              <rect key={c} x={labelWidth + c * cell} y={r * cell} width={cell - gap} height={cell - gap} rx={2}
                fill={heat(v, max)} tabIndex={-1} aria-label={cellLabel(row, c)}
                onPointerMove={(e) => {
                  const box = e.currentTarget.ownerSVGElement!.getBoundingClientRect();
                  setTip({ x: e.clientX - box.left, y: e.clientY - box.top, title: cellLabel(row, c), rows: [{ label: "", value: count(v) }] });
                }} />
            ))}
          </g>
        ))}
        {columns.map((name, c) => c % every === 0 && (
          <text key={c} x={labelWidth + c * cell + cell / 2} y={rows.length * cell + 14} textAnchor="middle" className="viz-tick">{name}</text>
        ))}
      </svg>
      <Tooltip tip={tip} width={width} />
    </div>
  );
}

/** The scale of a Heatmap: its steps from fewest to most, with the top count. */
export function HeatScale({ max }: { max: number }) {
  return (
    <span className="viz-scale" aria-label={`Lighter is more, up to ${count(max)}`}>
      <span className="muted">Fewer</span>
      {HEAT.map((c) => <span key={c} className="viz-scale-step" style={{ background: c }} aria-hidden="true" />)}
      <span className="muted">More ({count(max)})</span>
    </span>
  );
}
