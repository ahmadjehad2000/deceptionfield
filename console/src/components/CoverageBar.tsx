/**
 * How much of the client's surface the decoys support, as a bar and as words, so the figure never depends on colour.
 * Without a site nothing is deployed, so no percentage is shown (the plan alone protects nothing).
 */
export function CoverageBar({ value, sites }: { value: number | null; sites: number }) {
  if (sites === 0) return <span className="muted">Not deployed</span>;
  if (value === null) return <span className="muted">No plan yet</span>;
  return (
    <span className="coverage">
      <span className="bar" aria-hidden="true">
        <span style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
      </span>
      <span>{value}% of surfaces supported</span>
    </span>
  );
}
