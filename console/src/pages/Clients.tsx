import { Link } from "react-router-dom";
import type { Client } from "../api/types";
import { CoverageBar } from "../components/CoverageBar";
import { ArchiveControl } from "../components/ArchiveControl";
import { Empty } from "../components/Empty";

/** Most open findings first, then lowest coverage (not deployed, then no plan, count as lowest), then name. */
export function rank(clients: Client[]): Client[] {
  const cover = (c: Client) => (c.sites === 0 ? -2 : c.coverage ?? -1);
  return [...clients].sort((a, b) => b.open_findings - a.open_findings || cover(a) - cover(b) || a.name.localeCompare(b.name));
}

export function Clients({ clients, empty, canRestore, onChanged }: { clients: Client[]; empty: React.ReactNode; canRestore?: boolean; onChanged?: () => void }) {
  if (!clients.length) return <Empty>{empty}</Empty>;
  return (
    <ul className="clients">
      {rank(clients).map((c) => (
        <li key={c.slug}>
          <span>
            {c.archived ? <strong>{c.name}</strong> : <Link to={`/clients/${c.slug}`}>{c.name}</Link>} {c.archived && <span className="tag">Archived</span>}
          </span>
          <span className="muted">
            {c.sites} {c.sites === 1 ? "site" : "sites"}
          </span>
          <span>
            {c.open_findings} open {c.open_findings === 1 ? "finding" : "findings"}
          </span>
          <CoverageBar value={c.coverage} sites={c.sites} />
          {c.archived && canRestore && <ArchiveControl client={c} onChanged={() => onChanged?.()} />}
        </li>
      ))}
    </ul>
  );
}
