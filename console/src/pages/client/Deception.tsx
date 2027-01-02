import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Deception as Status } from "../../api/types";
import { useLoad } from "../../useLoad";

const SHOWN = 12;

/** Trails from decoy to decoy, and the intranet without an end: two switches for a client's admins, two sentences for
 * the rest, and where the trails lead. */
export function Deception({ slug, canAct }: { slug: string; canAct: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/deception`;
  const { result, reload } = useLoad<Status>(path);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [all, setAll] = useState(false);
  if (result.state !== "ready" || typeof result.data?.trails !== "boolean") return null;
  const d = result.data;
  async function set(change: Partial<Pick<Status, "trails" | "maze">>) {
    setBusy(true);
    setError("");
    try {
      await api<Status>("PUT", path, change);
      reload();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403 ? "Only an administrator can change this." : "The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  const leads = all ? d.leads : d.leads.slice(0, SHOWN);
  return (
    <section aria-labelledby="deception">
      <h2 id="deception">When somebody gets into a decoy</h2>
      {canAct ? (
        <label className="check">
          <input type="checkbox" checked={d.trails} disabled={busy} onChange={(e) => void set({ trails: e.target.checked })} />
          What lies in one decoy leads to the next
        </label>
      ) : <p>What lies in one decoy {d.trails ? "leads" : "does not lead"} to the next.</p>}
      <p className="small muted">
        Notes, scripts and settings in a decoy name another decoy of the same site, with a password that exists nowhere else. Whoever uses it has read
        and understood it, as a person or an AI agent does and a scanner does not. SSH decoys then open to such a password, into a shell that runs nothing.
      </p>
      {d.trails && (d.leads.length ? (
        <>
          <ul className="trail-list" aria-label="Where the trails lead">
            {leads.map((l) => (
              <li key={`${l.sensor}/${l.decoy}/${l.to_sensor}/${l.to_decoy}`}><span className="ident">{l.decoy}</span> on {l.sensor} leads to <span className="ident">{l.to_decoy}</span> on {l.to_sensor === l.sensor ? "the same machine" : l.to_sensor}</li>
            ))}
          </ul>
          {d.leads.length > SHOWN && <button type="button" className="link-button" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${d.leads.length}`}</button>}
        </>
      ) : <p className="small">There is no trail yet. It takes two decoys at one site, one that somebody can get into and one that asks for a sign-in, on agents of 0.2.8 or later.</p>)}
      {canAct ? (
        <label className="check">
          <input type="checkbox" checked={d.maze} disabled={busy} onChange={(e) => void set({ maze: e.target.checked })} />
          Web decoys go on without an end
        </label>
      ) : <p>Web decoys {d.maze ? "go on without an end" : "show their own pages only"}.</p>}
      <p className="small muted">
        An intranet of folders and files, each leading to more, costs a program that reads everything its time. It is easier to recognise as a decoy than a few good pages are.
      </p>
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
