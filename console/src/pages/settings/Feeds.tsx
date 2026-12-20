import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { useLoad } from "../../useLoad";

export type BlocklistView = {
  slug: string; clients: string[] | null; min_severity: string; days: number; limit: number; count: number;
  created_by: string; updated: string;
};
export type FeedToken = { id: number; name: string; user: string; created: string; last_used: string | null;
  expires: string | null; revoked: string | null };

const SEVERITIES = ["low", "medium", "high", "critical"];

/** Pull-only exports (docs/feeds.md): the blocklists firewalls read, the tokens they read with, and where each export is. */
export function Feeds() {
  const lists = useLoad<BlocklistView[]>("/feeds/settings/blocklists");
  const tokens = useLoad<FeedToken[]>("/feeds/settings/tokens");
  const [draft, setDraft] = useState({ slug: "", min_severity: "high", days: 30, clients: "" });
  const [tokenName, setTokenName] = useState("");
  const [issued, setIssued] = useState("");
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
      setError(e instanceof ApiError && e.status === 409 ? "A blocklist has this name."
        : e instanceof ApiError && e.status === 422 ? "Check the name (lower-case letters, digits, hyphens) and the clients."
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
        <table>
          <thead><tr><th>Name</th><th>Lowest severity</th><th>Days</th><th>Clients</th><th>Addresses now</th><th>URL</th><th /></tr></thead>
          <tbody>
            {lists.result.data.map((b) => (
              <tr key={b.slug}>
                <td>{b.slug}</td><td>{b.min_severity}</td><td>{b.days}</td>
                <td>{b.clients ? b.clients.join(", ") : "All"}</td><td>{b.count}</td>
                <td><code>{base}/blocklist/{b.slug}.txt</code></td>
                <td><button type="button" disabled={busy}
                  onClick={() => void run(() => api("DELETE", `/feeds/settings/blocklists/${b.slug}`), lists.reload)}>Delete</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form className="inline" onSubmit={(e) => {
        e.preventDefault();
        void run(() => api("POST", "/feeds/settings/blocklists", { slug: draft.slug, min_severity: draft.min_severity,
          days: draft.days, clients }), () => { setDraft({ ...draft, slug: "" }); lists.reload(); });
      }}>
        <label>Name<input value={draft.slug} required maxLength={40} onChange={(e) => setDraft({ ...draft, slug: e.target.value })} /></label>
        <label>Lowest severity
          <select value={draft.min_severity} onChange={(e) => setDraft({ ...draft, min_severity: e.target.value })}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>Days<input type="number" min={1} max={365} value={draft.days}
          onChange={(e) => setDraft({ ...draft, days: Number(e.target.value) })} /></label>
        <label>Clients<input value={draft.clients} placeholder="All" onChange={(e) => setDraft({ ...draft, clients: e.target.value })} /></label>
        <button type="submit" disabled={busy || !draft.slug}>Add blocklist</button>
      </form>

      <h3>Feed tokens</h3>
      {issued && (
        <p role="status">Copy this token now; it is not shown again: <code>{issued}</code></p>
      )}
      {tokens.result.state === "ready" && tokens.result.data.length > 0 && (
        <table>
          <thead><tr><th>Name</th><th>Made by</th><th>Last used</th><th>Expires</th><th /></tr></thead>
          <tbody>
            {tokens.result.data.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td><td>{t.user}</td><td>{t.last_used ?? "Never"}</td>
                <td>{t.revoked ? "Revoked" : t.expires ?? "Never"}</td>
                <td>{!t.revoked && <button type="button" disabled={busy}
                  onClick={() => void run(() => api("DELETE", `/feeds/settings/tokens/${t.id}`), tokens.reload)}>Revoke</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form className="inline" onSubmit={(e) => {
        e.preventDefault();
        void run(async () => {
          const made = await api<{ token: string }>("POST", "/feeds/settings/tokens", { name: tokenName, days: 365 });
          setIssued(made.token);
        }, () => { setTokenName(""); tokens.reload(); });
      }}>
        <label>Token name<input value={tokenName} required maxLength={80} onChange={(e) => setTokenName(e.target.value)} /></label>
        <button type="submit" disabled={busy || !tokenName}>Make a feed token</button>
      </form>
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
