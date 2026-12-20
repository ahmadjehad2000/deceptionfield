import { useState } from "react";
import { bucketLabel, count, ticks } from "./format";
import { Tooltip, type Tip, type TipRow } from "./Tooltip";
import { useWidth } from "./useWidth";

export type Series = { key: string; label: string; color: string };
export type Bucket = { t: string; values: Record<string, number> };

const H = 220;
const M = { top: 8, right: 8, bottom: 24, left: 44 };

/**
 * Counts over time as stacked columns: one column per bucket, a 2px surface gap between segments, the top
 * segment's data end rounded. Hovering anywhere over a bucket shows every series at it.
 */
export function TimeSeries({ buckets, series, unit, label, height = H }: {
  buckets: Bucket[];
  series: Series[];
  unit: "hour" | "day";
  label: string;
  height?: number;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [tip, setTip] = useState<Tip>(null);
  const [hover, setHover] = useState<number | null>(null);
  const totals = buckets.map((b) => series.reduce((sum, s) => sum + (b.values[s.key] ?? 0), 0));
  const axis = ticks(Math.max(1, ...totals));
  const top = axis[axis.length - 1];
  const plotW = Math.max(60, width - M.left - M.right);
  const plotH = height - M.top - M.bottom;
  const band = plotW / Math.max(1, buckets.length);
  const barW = Math.max(1, Math.min(24, band - 2));
  const y = (v: number) => M.top + plotH - (v / top) * plotH;
  const every = Math.max(1, Math.ceil(buckets.length / Math.max(2, Math.floor(plotW / 72))));

  function show(i: number, clientX: number, clientY: number, rect: DOMRect) {
    setHover(i);
    const b = buckets[i];
    setTip({
      x: clientX - rect.left, y: clientY - rect.top, title: bucketLabel(b.t, unit, false),
      rows: [
        ...[...series].reverse().map((s): TipRow => ({ color: s.color, label: s.label, value: count(b.values[s.key] ?? 0) })),
        ...(series.length > 1 ? [{ label: "Total", value: count(totals[i]) }] : []),
      ],
    });
  }

  return (
    <div className="viz-plot" ref={ref} onPointerLeave={() => { setTip(null); setHover(null); }}>
      <svg width={width} height={height} role="img" aria-label={label}>
        {axis.map((v) => (
          <g key={v}>
            <line x1={M.left} x2={M.left + plotW} y1={y(v)} y2={y(v)} className={v === 0 ? "viz-base" : "viz-grid"} />
            <text x={M.left - 6} y={y(v)} dy="0.32em" textAnchor="end" className="viz-tick">{count(v)}</text>
          </g>
        ))}
        {buckets.map((b, i) => {
          const x = M.left + i * band + (band - barW) / 2;
          let base = 0;
          const parts = series.map((s) => ({ s, v: b.values[s.key] ?? 0 })).filter((p) => p.v > 0);
          return (
            <g key={b.t} opacity={hover === null || hover === i ? 1 : 0.55}>
              {parts.map((p, j) => {
                const y0 = y(base);
                base += p.v;
                const y1 = y(base);
                const h = Math.max(0, y0 - y1 - (j > 0 ? 2 : 0));
                const isTop = j === parts.length - 1;
                const r = isTop ? Math.min(4, barW / 2, h) : 0;
                return <path key={p.s.key} d={column(x, y1, barW, h, r)} fill={p.s.color} />;
              })}
              {i % every === 0 && (
                <text x={x + barW / 2} y={height - 6} textAnchor="middle" className="viz-tick">{bucketLabel(b.t, unit)}</text>
              )}
            </g>
          );
        })}
        {buckets.map((b, i) => (
          <rect key={`hit-${b.t}`} x={M.left + i * band} y={M.top} width={band} height={plotH} fill="transparent"
            onPointerMove={(e) => show(i, e.clientX, e.clientY, e.currentTarget.ownerSVGElement!.getBoundingClientRect())} />
        ))}
      </svg>
      <Tooltip tip={tip} width={width} />
    </div>
  );
}

/** A column from (x, top) of width w and height h, its top corners rounded by r, square at the baseline. */
function column(x: number, top: number, w: number, h: number, r: number): string {
  if (h <= 0) return "";
  if (r <= 0) return `M${x},${top}h${w}v${h}h${-w}z`;
  return `M${x},${top + h}V${top + r}Q${x},${top} ${x + r},${top}H${x + w - r}Q${x + w},${top} ${x + w},${top + r}V${top + h}z`;
}
