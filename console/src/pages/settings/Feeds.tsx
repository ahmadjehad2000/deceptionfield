import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { CopyBox } from "../../components/CopyBox";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

export type BlocklistView = {
  slug: string; clients: string[] | null; min_severity: string; days: number; limit: number; min_sensors: number; count: number;
  created_by: string; updated: string;
};
export type FeedToken = { id: number; name: string; user: string; created: string; last_used: string | null;
  expires: string | null; revoked: string | null };

const SEVERITIES = ["low", "medium", "high", "critical"];
const LIMIT_MAX = 50_000;  // feeds.LIMIT_MAX
const FRESH = { slug: "", min_severity: "high", days: 30, limit: 10_000, min_sensors: 1, clients: "" };

/** Pull-only exports (docs/feeds.md): the blocklists firewalls read, the tokens they read with, and where each export is. */
export function Feeds() {
  const lists = useLoad<BlocklistView[]>("/feeds/settings/blocklists");
  const tokens = useLoad<FeedToken[]>("/feeds/settings/tokens");
  const [draft, setDraft] = useState(FRESH);
  const [editing, setEditing] = useState<string | null>(null); // The list the form changes; null while it makes one.
  const [tokenName, setTokenName] = useState("");
  const [issued, setIssued] = useState<{ id: number; token: string } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const base = `${window.location.origin}/api/v1/feeds`;

  async function run(action: () => Promise<unknown>, after: () => void) {
    setBusy(true);
    setError("");
    try {
      await action();
      after();
    } catch (e) {
      // The manager's own reason names the field (an unknown client, the name's rule): it beats a guess (UI-150).
      setError(e instanceof ApiError && e.status === 409 ? "A blocklist has this name."
        : e instanceof ApiError && e.status === 422 && typeof e.detail === "string" ? e.detail
          : "The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  const clients = draft.clients.trim() ? draft.clients.split(/[\s,]+/).filter(Boolean) : null;

  return (
    <section id="feeds">
      <h2>Feeds</h2>
      <p className="small muted">
        Firewalls, MISP and Prometheus pull these with a feed token, which reads them and nothing else. Nothing is
        pushed. They list only public addresses: never private ones, the manager's own, addresses under
        <em> Never list these addresses</em>, a client's expected sources, or incidents resolved as harmless.
      </p>
      <ul className="small">
        <li>MISP feed: <code>{base}/misp/manifest.json</code></li>
        <li>Suricata rules: <code>{base}/suricata.rules</code></li>
        <li>Prometheus: <code>{base}/metrics</code></li>
      </ul>

      <h3>Blocklists</h3>
      {lists.result.state === "ready" && lists.result.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Lowest severity</th><th>Days</th><th>Clients</th><th>Seen by</th><th>Addresses now</th><th>At most</th><th>URL</th><th /></tr></thead>
            <tbody>
              {lists.result.data.map((b) => (
                <tr key={b.slug}>
                  <td>{b.slug}</td><td>{b.min_severity}</td><td>{b.days}</td>
                  <td>{b.clients ? b.clients.join(", ") : "All"}</td><td>{b.min_sensors > 1 ? `${b.min_sensors} agents` : "One agent"}</td><td>{b.count}</td><td>{b.limit}</td>
                  <td className="fit"><code>{base}/blocklist/{b.slug}.txt</code></td>
                  <td><button type="button" disabled={busy} aria-label={`Edit blocklist ${b.slug}`}
                    onClick={() => { setEditing(b.slug); setError(""); setDraft({ slug: b.slug, min_severity: b.min_severity, days: b.days, limit: b.limit, min_sensors: b.min_sensors ?? 1, clients: (b.clients ?? []).join(", ") }); }}>Edit</button>{" "}
                    <button type="button" disabled={busy} aria-label={`Delete blocklist ${b.slug}`}
                    onClick={() => window.confirm(`Delete the blocklist ${b.slug}? Firewalls reading it get 404 from now on.`)
                      && void run(() => api("DELETE", `/feeds/settings/blocklists/${b.slug}`), lists.reload)}>Delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <form className="inline" noValidate onSubmit={(e) => {
        e.preventDefault();
        if (!Number.isInteger(draft.days) || draft.days < 1 || draft.days > 365) {
          setError("Days: a whole number from 1 to 365.");  // Said here, not only by the browser's bubble.
          return;
        }
        if (!Number.isInteger(draft.limit) || draft.limit < 1 || draft.limit > LIMIT_MAX) {
          setError(`At most: a whole number from 1 to ${LIMIT_MAX.toLocaleString("en-US")}.`);
          return;
        }
        const body = { min_severity: draft.min_severity, days: draft.days, limit: draft.limit, min_sensors: draft.min_sensors, clients };
        void run(() => (editing ? api("PUT", `/feeds/settings/blocklists/${editing}`, body) : api("POST", "/feeds/settings/blocklists", { slug: draft.slug, ...body })),
          () => { setDraft(editing ? FRESH : { ...draft, slug: "" }); setEditing(null); lists.reload(); });
      }}>
        <label>Name<input value={draft.slug} disabled={editing !== null} required maxLength={40} onChange={(e) => setDraft({ ...draft, slug: e.target.value })} /></label>
        <label>Lowest severity
          <select value={draft.min_severity} onChange={(e) => setDraft({ ...draft, min_severity: e.target.value })}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>Days<input type="number" min={1} max={365} value={draft.days}
          onChange={(e) => setDraft({ ...draft, days: Number(e.target.value) })} /></label>
        <label>At most (addresses)<input type="number" min={1} max={LIMIT_MAX} value={draft.limit}
          onChange={(e) => setDraft({ ...draft, limit: Number(e.target.value) })} /></label>
        <label>Seen by
          <select value={draft.min_sensors} onChange={(e) => setDraft({ ...draft, min_sensors: Number(e.target.value) })}>
            {[...new Set([1, 2, 3, draft.min_sensors])].sort((a, b) => a - b).map((n) => <option key={n} value={n}>{n === 1 ? "One agent" : `${n} agents`}</option>)}
          </select>
        </label>
        <label>Clients<input value={draft.clients} placeholder="All" onChange={(e) => setDraft({ ...draft, clients: e.target.value })} /></label>
        <button type="submit" disabled={busy || !draft.slug}>{editing ? `Save ${editing}` : "Add blocklist"}</button>
        {editing && <button type="button" disabled={busy} onClick={() => { setEditing(null); setDraft(FRESH); setError(""); }}>Cancel</button>}
      </form>

      <h3>Feed tokens</h3>
      {issued && (
        <>
          <p role="status">Copy this token now; it is not shown again.</p>
          <CopyBox label="New feed token" value={issued.token} rows={1} />
        </>
      )}
      {tokens.result.state === "ready" && tokens.result.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Made by</th><th>Last used</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {tokens.result.data.map((t) => (
                <tr key={t.id}>
                  <td>{t.name}</td><td>{t.user}</td><td>{t.last_used ? <Time at={t.last_used} /> : "Never"}</td>
                  <td>{t.revoked ? "Revoked" : t.expires ? <Time at={t.expires} /> : "Never"}</td>
                  <td>{!t.revoked && <button type="button" disabled={busy} aria-label={`Revoke feed token ${t.name}`}
                    onClick={() => window.confirm(`Revoke the feed token ${t.name}? Whatever reads with it stops at once.`)
                      && void run(() => api("DELETE", `/feeds/settings/tokens/${t.id}`), () => {
                        if (issued?.id === t.id) setIssued(null);  // Never leave a revoked token on screen (UI-157).
                        tokens.reload();
                      })}>Revoke</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <form className="inline" onSubmit={(e) => {
        e.preventDefault();
        void run(async () => {
          const made = await api<{ id: number; token: string }>("POST", "/feeds/settings/tokens", { name: tokenName, days: 365 });
          setIssued({ id: made.id, token: made.token });
        }, () => { setTokenName(""); tokens.reload(); });
      }}>
        <label>Token name<input value={tokenName} required maxLength={80} onChange={(e) => setTokenName(e.target.value)} /></label>
        <button type="submit" disabled={busy || !tokenName}>Make a feed token</button>
      </form>
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
