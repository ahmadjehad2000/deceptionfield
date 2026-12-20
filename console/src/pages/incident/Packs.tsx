import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { IncidentPacks } from "../../api/types";
import { Badge } from "../../components/Badge";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";
import { actionText, OUTCOME, OUTCOME_TONE, WHO } from "../playbooks/labels";
import { useSaving } from "../setup/stepKit";

/** The checklists of the playbook packs that apply to an incident, and what their actions did. Nothing when none applies. */
export function PacksPanel({ incident, stamp }: { incident: number; stamp: string }) {
  const { result, reload } = useLoad<IncidentPacks>(`/incidents/${incident}/packs?seen=${encodeURIComponent(stamp)}`);
  const [held, setHeld] = useState<IncidentPacks | null>(null);
  const { busy, run } = useSaving();
  const [error, setError] = useState("");
  const data = held ?? (result.state === "ready" ? result.data : null);
  if (!data || (data.packs.length === 0 && data.tags.length === 0)) return null;

  async function tick(pack: string, step: number, checked: boolean) {
    setError("");
    await run(async () => {
      try {
        setHeld(await api<IncidentPacks>("PUT", `/incidents/${incident}/packs/${pack}/steps/${step}`, { checked }));
      } catch (e) {
        setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The step could not be saved.");
        reload();
      }
    });
  }

  return (
    <section aria-labelledby="playbook-heading">
      <h2 id="playbook-heading">Playbook</h2>
      {data.tags.length > 0 && (
        <p className="chips" aria-label="Tags">{data.tags.map((t) => <span key={t} className="tag">{t}</span>)}</p>
      )}
      {data.packs.map((pack) => {
        const done = pack.steps.filter((s) => s.checked_by).length;
        return (
          <div key={pack.id} className="incident-pack">
            <h3>
              {pack.title} <span className="muted small">{done} of {pack.steps.length} done</span>
              {pack.dry_run && <> <Badge tone="info">Dry run</Badge></>}
            </h3>
            <p className="muted">{pack.summary}</p>
            <ol className="checklist">
              {pack.steps.map((s) => (
                <li key={s.index} className={s.checked_by ? "checked" : undefined}>
                  <label>
                    <input type="checkbox" checked={!!s.checked_by} disabled={!data.can_act || busy}
                      onChange={(e) => tick(pack.id, s.index, e.target.checked)} />
                    <span>
                      {s.text} <span className="muted small">({WHO[s.who] ?? s.who}{s.evidence.length ? `; read ${s.evidence.join(", ")}` : ""})</span>
                      {s.checked_by && s.checked_at && <span className="muted small"> Done by {s.checked_by}, <Time at={s.checked_at} />.</span>}
                    </span>
                  </label>
                </li>
              ))}
            </ol>
            {pack.runs.length > 0 && (
              <ul className="pack-runs" aria-label={`What ${pack.title} did`}>
                {pack.runs.map((r, n) => (
                  <li key={n}>
                    <Badge tone={OUTCOME_TONE[r.outcome]}>{OUTCOME[r.outcome]}</Badge> <strong>{actionText({ do: r.kind })}</strong>
                    {r.detail && <>: {r.detail}</>} <span className="muted small"><Time at={r.at} /></span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
