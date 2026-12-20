import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { BreadcrumbKind, FileItem, Plan } from "../../api/types";
import { Table } from "../../components/Table";
import { useLoad } from "../../useLoad";

const KINDS: Record<BreadcrumbKind, { label: string; decoy: string; port: number }> = {
  filezilla: { label: "FileZilla site list (sitemanager.xml)", decoy: "FTP", port: 21 },
  mysql: { label: "MySQL options (my.cnf)", decoy: "MySQL", port: 3306 },
  smb: { label: "File share credentials (CIFS)", decoy: "SMB", port: 445 },
  git: { label: "Git stored credentials", decoy: "HTTP", port: 80 },
  redis: { label: "Application environment (Redis URL)", decoy: "Redis", port: 6379 },
};

/**
 * Credential files on the client's agents that lead an intruder to a protocol decoy. Each agent's copy has its own
 * password, so a sign-in with one names the host it was read on (breadcrumb-followed, critical).
 */
export function BreadcrumbsSection({ slug, canAct }: { slug: string; canAct: boolean }) {
  const plan = useLoad<Plan>(`/clients/${encodeURIComponent(slug)}/plan`);
  const [kind, setKind] = useState<BreadcrumbKind>("mysql");
  const [target, setTarget] = useState("");
  const [port, setPort] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const crumbs = plan.result.state === "ready" ? ((plan.result.data.items ?? []).filter((i) => i.surface === "endpoint" && (i as FileItem).breadcrumb) as FileItem[]) : [];

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !target.trim()) return;
    setBusy(true);
    setMessage(null);
    try {
      const made = await api<{ placed: string[] }>("POST", `/clients/${encodeURIComponent(slug)}/breadcrumbs`, { kind, target: target.trim(), ...(port.trim() ? { port: Number(port) } : {}) });
      setMessage({ ok: true, text: made.placed.length ? `Placed on ${made.placed.length} agent${made.placed.length === 1 ? "" : "s"}. The rest get it with the plan.` : "Added to the plan. Agents place it with the plan's files." });
      setTarget("");
      setPort("");
      plan.reload();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The breadcrumb could not be added." });
    } finally {
      setBusy(false);
    }
  }

  async function remove(item: FileItem) {
    if (busy) return;
    setBusy(true);
    try {
      await api<void>("DELETE", `/clients/${encodeURIComponent(slug)}/breadcrumbs/${encodeURIComponent(item.id)}`);
      plan.reload();
    } catch {
      setMessage({ ok: false, text: `${item.filename} could not be removed.` });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section id="breadcrumbs">
      <h2>Breadcrumbs</h2>
      <p className="lede">Credential files on this client's agents that lead an intruder to a protocol decoy. Every agent's copy has its own password: a sign-in with one is critical and names the host it was read on.</p>
      {plan.result.state === "error" && <p className="muted">Breadcrumbs could not be loaded.</p>}
      {crumbs.length > 0 ? (
        <Table label="Breadcrumbs">
          <thead>
            <tr><th>File</th><th>Leads to</th><th>Account</th>{canAct && <th><span className="sr">Actions</span></th>}</tr>
          </thead>
          <tbody>
            {crumbs.map((c) => (
              <tr key={c.id}>
                <td><code>{c.filename}</code> <span className="muted">in {c.location}</span></td>
                <td>{KINDS[c.breadcrumb!.kind]?.decoy ?? c.breadcrumb!.protocol} at <code>{c.breadcrumb!.target}:{c.breadcrumb!.port}</code></td>
                <td>{c.breadcrumb!.user ? <code>{c.breadcrumb!.user}</code> : <span className="muted">password only</span>}</td>
                {canAct && <td className="row-actions"><button type="button" className="danger" aria-disabled={busy} aria-label={`Remove breadcrumb ${c.filename}`} onClick={() => remove(c)}>Remove</button></td>}
              </tr>
            ))}
          </tbody>
        </Table>
      ) : plan.result.state === "ready" ? (
        <p className="muted">No breadcrumbs yet.</p>
      ) : null}
      {canAct && (
        <form className="invite" onSubmit={add} aria-label="Add a breadcrumb">
          <div className="field">
            <label htmlFor="crumb-kind">File</label>
            <select id="crumb-kind" value={kind} onChange={(e) => setKind(e.target.value as BreadcrumbKind)}>
              {(Object.keys(KINDS) as BreadcrumbKind[]).map((k) => <option key={k} value={k}>{KINDS[k].label}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="crumb-target">{KINDS[kind].decoy} decoy host</label>
            <input id="crumb-target" value={target} placeholder="10.20.0.5" spellCheck={false} onChange={(e) => setTarget(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="crumb-port">Port</label>
            <input id="crumb-port" inputMode="numeric" value={port} placeholder={String(KINDS[kind].port)} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} />
          </div>
          <button type="submit" aria-disabled={busy || !target.trim()}>Add breadcrumb</button>
        </form>
      )}
      {message && <p role={message.ok ? "status" : "alert"} className={message.ok ? "muted" : "fail"}>{message.text}</p>}
    </section>
  );
}
