import { useId, useState, type ReactNode } from "react";

export type Column = { key: string; label: string; numeric?: boolean };
export type Row = Record<string, string | number | null>;

/**
 * A chart's frame: its title, an optional subtitle and legend, the chart, and its table view (the same numbers
 * as a table, one button away) so nothing is readable only by sight or hover.
 */
export function Figure({ title, subtitle, legend, columns, rows, children, actions }: {
  title: string;
  subtitle?: ReactNode;
  legend?: ReactNode;
  columns: Column[];
  rows: Row[];
  children: ReactNode;
  actions?: ReactNode;
}) {
  const [table, setTable] = useState(false);
  const id = useId();
  return (
    <figure className="viz" aria-labelledby={`${id}-title`}>
      <figcaption className="viz-head">
        <div>
          <h3 id={`${id}-title`} className="viz-title">{title}</h3>
          {subtitle && <p className="viz-sub">{subtitle}</p>}
        </div>
        <div className="viz-actions">
          {actions}
          <button type="button" className="viz-toggle" aria-pressed={table} onClick={() => setTable((t) => !t)}>
            {table ? "Chart" : "Table"}
          </button>
        </div>
      </figcaption>
      {legend && !table && <div className="viz-legend">{legend}</div>}
      {table ? (
        <div className="viz-table">
          <table>
            <thead>
              <tr>{columns.map((c) => <th key={c.key} className={c.numeric ? "num" : undefined}>{c.label}</th>)}</tr>
            </thead>
            <tbody>
              {rows.map((row, i) => (
                <tr key={i}>{columns.map((c) => <td key={c.key} className={c.numeric ? "num" : undefined}>{row[c.key] ?? ""}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        children
      )}
    </figure>
  );
}

/** A legend entry: the mark's swatch beside its name; the name in text ink, never the series colour. */
export function Key({ color, label, shape = "rect" }: { color: string; label: string; shape?: "rect" | "line" }) {
  return (
    <span className="viz-key">
      <span className={`viz-swatch ${shape}`} style={{ background: color }} aria-hidden="true" />
      {label}
    </span>
  );
}
