import { count } from "./format";

export type BarItem = { key: string; label: string; value: number; note?: string };

/** A ranked list as horizontal bars: name on the left, the bar, its one number at the tip. */
export function BarList({ items, label, color = "#338ced", max }: { items: BarItem[]; label: string; color?: string; max?: number }) {
  const top = max ?? Math.max(1, ...items.map((i) => i.value));
  return (
    <ol className="viz-barlist" aria-label={label}>
      {items.map((item) => (
        <li key={item.key}>
          <span className="viz-barlist-label" title={item.note ?? item.label}>{item.label}</span>
          <span className="viz-barlist-track">
            <span className="viz-barlist-bar" style={{ width: item.value > 0 ? `${Math.max(1, (item.value / top) * 100)}%` : 0, background: color }} />
          </span>
          <span className="viz-barlist-value">{count(item.value)}</span>
        </li>
      ))}
    </ol>
  );
}
