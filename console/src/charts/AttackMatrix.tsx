import { count } from "./format";
import { HEAT, heat } from "./palette";

export type Tactic = { id: string; short: string; name: string };
export type TechniqueCount = { technique: string; name: string; tactics: string[]; findings: number };

const url = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

/**
 * The techniques seen, under their ATT&CK tactics in kill-chain order: one column per tactic that has any, each
 * technique a cell coloured by its finding count (lighter is more) and linked to MITRE. A technique of several
 * tactics shows under each.
 */
export function AttackMatrix({ tactics, techniques }: { tactics: Tactic[]; techniques: TechniqueCount[] }) {
  const max = Math.max(0, ...techniques.map((t) => t.findings));
  const columns = tactics
    .map((tactic) => ({ tactic, cells: techniques.filter((t) => t.tactics.includes(tactic.short)).sort((a, b) => b.findings - a.findings) }))
    .filter((column) => column.cells.length);
  if (!columns.length) return <p className="muted">No technique seen in this range.</p>;
  return (
    <div className="attack-matrix" role="list" aria-label="ATT&CK techniques by tactic">
      {columns.map(({ tactic, cells }) => (
        <div className="attack-col" role="listitem" key={tactic.id}>
          <div className="attack-tactic" title={tactic.id}>{tactic.name}</div>
          {cells.map((t) => {
            const fill = heat(t.findings, max);
            // Near-black on the three lighter steps, white on the two darker: each clears 4.5:1.
            const dark = HEAT.indexOf(fill as (typeof HEAT)[number]) >= 2;
            return (
              <a key={t.technique} className="attack-cell" href={url(t.technique)} rel="noopener noreferrer"
                style={{ background: fill, color: dark ? "#0b0b0b" : "#ffffff" }}
                title={`${t.technique} ${t.name}: ${count(t.findings)} ${t.findings === 1 ? "finding" : "findings"}`}>
                <span className="attack-id">{t.technique}</span>
                <span className="attack-name">{t.name}</span>
                <span className="attack-n">{count(t.findings)}</span>
              </a>
            );
          })}
        </div>
      ))}
    </div>
  );
}
