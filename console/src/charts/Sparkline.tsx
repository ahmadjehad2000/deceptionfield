/** A trend in a table cell: one 2px line, a dot at the latest value; its words are in `label`. */
export function Sparkline({ values, label, width = 96, height = 24, color = "#338ced" }: {
  values: number[];
  label: string;
  width?: number;
  height?: number;
  color?: string;
}) {
  if (!values.length) return null;
  const max = Math.max(1, ...values);
  const pad = 4;
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;
  const y = (v: number) => height - pad - (v / max) * (height - pad * 2);
  const points = values.map((v, i) => `${pad + i * step},${y(v)}`).join(" ");
  const last = values.length - 1;
  return (
    <svg className="viz-spark" width={width} height={height} role="img" aria-label={label}>
      <polyline points={points} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={pad + last * step} cy={y(values[last])} r={3} fill={color} stroke="var(--df-surface)" strokeWidth={2} />
    </svg>
  );
}
