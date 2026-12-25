import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Site } from "../../api/types";
import { Badge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { siteName, type Tone } from "../../labels";

const STATE: Record<Site["state"], [string, Tone]> = { ok: ["Has room", "ok"], filling: ["Filling up", "warn"], full: ["Full", "fail"] };

/** How full each site is, and for how many days it keeps what its decoys recorded. */
export function KeepSection({ slug, sites, canSet, onSaved }: { slug: string; sites: Site[]; canSet: boolean; onSaved: () => void }) {
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  async function save(e: React.FormEvent, site: Site) {
    e.preventDefault();
    if (busy) return;
    const text = (draft[site.name] ?? "").trim();
    setBusy(site.name);
    setError("");
    try {
      await api("PUT", `/clients/${encodeURIComponent(slug)}/sites/${encodeURIComponent(site.name)}/keep`, { keep_days: text === "" ? null : Number(text) });
      setDraft(({ [site.name]: _, ...rest }) => rest);
      onSaved();
    } catch (err) {
      setError(err instanceof ApiError && typeof err.detail === "string" ? err.detail : "It was not saved. Give a whole number of days, or leave it empty.");
    } finally {
      setBusy("");
    }
  }
  return (
    <section id="keep">
      <h2>How long hits are kept</h2>
      <p className="muted">A full site never refuses a new hit. It forgets its oldest and least important ones first: those that raised no finding, then low, medium, high and critical. Give a number of days to drop older hits before that.</p>
      {sites.length === 0 ? <p className="muted">No sites yet.</p> : (
        <Table label="How long hits are kept">
          <thead><tr><th>Site</th><th>State</th><th className="num">Hits kept</th><th>Keep for</th></tr></thead>
          <tbody>
            {sites.map((s) => (
              <tr key={s.name}>
                <td>{siteName(s.name, slug)}</td>
                <td>
                  <Badge tone={STATE[s.state][1]}>{STATE[s.state][0]}</Badge>
                  {s.forgotten > 0 && <span className="small muted"> forgot {s.forgotten.toLocaleString()} in 7 days</span>}
                </td>
                <td className="num">{s.retained.toLocaleString()} of {s.quota.toLocaleString()} ({s.percent}%)</td>
                <td>
                  {canSet ? (
                    <form className="keep" onSubmit={(e) => void save(e, s)}>
                      <input aria-label={`Days ${siteName(s.name, slug)} keeps hits`} type="number" min={1} max={3650} placeholder="until full" value={draft[s.name] ?? s.keep_days ?? ""} onChange={(e) => setDraft({ ...draft, [s.name]: e.target.value })} /> days{" "}
                      {draft[s.name] !== undefined && draft[s.name] !== String(s.keep_days ?? "") && <button type="submit" disabled={busy === s.name}>Save</button>}
                    </form>
                  ) : s.keep_days ? `${s.keep_days} days` : "Until it is full"}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
