import { Fragment, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { BreadcrumbKind, BreadcrumbVia, FileItem, Plan } from "../../api/types";
import { Table } from "../../components/Table";
import { useLoad } from "../../useLoad";
import { AimFields, EVERY_ACCOUNT, EVERY_AGENT, WhoseFields, aimBody, aimOf, aimText, aimed, whoseOf, type Aim, type Whose } from "./Aim";

const KINDS: Record<BreadcrumbKind, { label: string; decoy: string; port: number; profile?: boolean }> = {
  filezilla: { label: "FileZilla site list (sitemanager.xml)", decoy: "FTP", port: 21 },
  mysql: { label: "MySQL options (my.cnf)", decoy: "MySQL", port: 3306 },
  smb: { label: "File share credentials (CIFS)", decoy: "SMB", port: 445 },
  git: { label: "Git stored credentials", decoy: "HTTP", port: 80 },
  redis: { label: "Application environment (Redis URL)", decoy: "Redis", port: 6379 },
  rdp: { label: "Remote desktop connection (.rdp)", decoy: "RDP", port: 3389 },
  history: { label: "Shell history lines (each user)", decoy: "SSH", port: 22, profile: true },
  "ssh-config": { label: "SSH host entry in ~/.ssh/config (each user)", decoy: "SSH", port: 22, profile: true },
  putty: { label: "PuTTY saved session (each Windows user)", decoy: "SSH", port: 22, profile: true },
  winscp: { label: "WinSCP saved session with password (each Windows user)", decoy: "SSH", port: 22, profile: true },
};

const VIA: Record<BreadcrumbVia, { decoy: string; port: number }> = {
  ssh: { decoy: "SSH", port: 22 }, mysql: { decoy: "MySQL", port: 3306 }, smb: { decoy: "SMB", port: 445 },
  ftp: { decoy: "FTP", port: 21 }, redis: { decoy: "Redis", port: 6379 },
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
  const [via, setVia] = useState<BreadcrumbVia>("ssh");
  const [aim, setAim] = useState<Aim>(EVERY_AGENT);
  const [whose, setWhose] = useState<Whose>(EVERY_ACCOUNT);
  const [moving, setMoving] = useState<{ id: string; aim: Aim; whose: Whose } | null>(null);
  const mine = KINDS[kind].profile ? whose : EVERY_ACCOUNT;
  const ready = !!target.trim() && aimed(aim, mine);
  const leads = kind === "history" ? VIA[via] : KINDS[kind];
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const crumbs = plan.result.state === "ready" ? ((plan.result.data.items ?? []).filter((i) => i.surface === "endpoint" && (i as FileItem).breadcrumb) as FileItem[]) : [];

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !ready) return;
    setBusy(true);
    setMessage(null);
    try {
      const made = await api<{ placed: string[] }>("POST", `/clients/${encodeURIComponent(slug)}/breadcrumbs`, { kind, target: target.trim(), ...(kind === "history" ? { via } : {}), ...(port.trim() ? { port: Number(port) } : {}), ...aimBody(aim, mine) });
      const count = `${made.placed.length} agent${made.placed.length === 1 ? "" : "s"}`;
      setMessage({ ok: true, text: made.placed.length ? (aim.to === "all" ? `Placed on ${count}. The rest get it with the plan.` : `Placed on ${count}.`) : aim.to === "all" ? "Added to the plan. Agents place it with the plan's files." : "Added to the plan. No agent it goes on could take it yet." });
      setTarget("");
      setPort("");
      plan.reload();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The breadcrumb could not be added." });
    } finally {
      setBusy(false);
    }
  }

  async function move(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !moving || !aimed(moving.aim, moving.whose)) return;
    setBusy(true);
    setMessage(null);
    try {
      const made = await api<{ placed: string[]; withdrawn: string[] }>("PUT", `/clients/${encodeURIComponent(slug)}/plan/items/${encodeURIComponent(moving.id)}/agents`, aimBody(moving.aim, moving.whose));
      const parts = [made.placed.length && `placed on ${made.placed.join(", ")}`, made.withdrawn.length && `taken off ${made.withdrawn.join(", ")}`].filter(Boolean).join("; ");
      setMessage({ ok: true, text: parts ? `Saved: ${parts}.` : "Saved. No agent had to change." });
      setMoving(null);
      plan.reload();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The change was not saved." });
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
            <tr><th>File</th><th>Leads to</th><th>Account</th><th>Goes on</th>{canAct && <th><span className="sr">Actions</span></th>}</tr>
          </thead>
          <tbody>
            {crumbs.map((c) => (
              <Fragment key={c.id}>
              <tr>
                <td>{c.location === "profile" ? <>{KINDS[c.breadcrumb!.kind]?.label ?? c.breadcrumb!.kind}</> : <><code>{c.filename}</code> <span className="muted">in {c.location}</span></>}</td>
                <td>{c.breadcrumb!.protocol.toUpperCase()} at <code>{c.breadcrumb!.target}:{c.breadcrumb!.port}</code></td>
                <td>{c.breadcrumb!.user ? <code>{c.breadcrumb!.user}</code> : <span className="muted">password only</span>}</td>
                <td>{aimText(c)}</td>
                {canAct && <td className="row-actions"><button type="button" aria-expanded={moving?.id === c.id} aria-label={`Change where ${c.filename} goes`} onClick={() => setMoving(moving?.id === c.id ? null : { id: c.id, aim: aimOf(c), whose: whoseOf(c.accounts) })}>Change</button>{" "}<button type="button" className="danger" aria-disabled={busy} aria-label={`Remove breadcrumb ${c.filename}`} onClick={() => remove(c)}>Remove</button></td>}
              </tr>
              {moving?.id === c.id && (
                <tr className="detail">
                  <td colSpan={5}>
                    <form className="invite" onSubmit={move} aria-label={`Where ${c.filename} goes`}>
                      <AimFields id="move" slug={slug} aim={moving.aim} onChange={(next) => setMoving({ ...moving, aim: next })} />
                      {c.location === "profile" && <WhoseFields id="move" whose={moving.whose} onChange={(next) => setMoving({ ...moving, whose: next })} />}
                      <button type="submit" aria-disabled={busy || !aimed(moving.aim, moving.whose)}>Save</button>
                      <button type="button" onClick={() => setMoving(null)}>Cancel</button>
                    </form>
                  </td>
                </tr>
              )}
              </Fragment>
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
          {kind === "history" && (
            <div className="field">
              <label htmlFor="crumb-via">Signs in over</label>
              <select id="crumb-via" value={via} onChange={(e) => setVia(e.target.value as BreadcrumbVia)}>
                {(Object.keys(VIA) as BreadcrumbVia[]).map((v) => <option key={v} value={v}>{VIA[v].decoy}</option>)}
              </select>
            </div>
          )}
          <div className="field">
            <label htmlFor="crumb-target">{leads.decoy} decoy host</label>
            <input id="crumb-target" value={target} placeholder="10.20.0.5" spellCheck={false} onChange={(e) => setTarget(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="crumb-port">Port</label>
            <input id="crumb-port" inputMode="numeric" value={port} placeholder={String(leads.port)} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} />
          </div>
          <AimFields id="crumb" slug={slug} aim={aim} onChange={setAim} />
          {KINDS[kind].profile && <WhoseFields id="crumb" whose={whose} onChange={setWhose} />}
          <button type="submit" aria-disabled={busy || !ready}>Add breadcrumb</button>
        </form>
      )}
      {canAct && KINDS[kind].profile && (
        <p className="small muted">Added to each user's own files or registry on agents of this release. The agent records what it adds and removes exactly that when you remove the breadcrumb; nothing in the file says where it came from. Saved sessions reach users who are signed in. A Linux agent installed without <code>DF_AGENT_PROFILES=1</code> may not write in home folders and gets none of these.</p>
      )}
      {message && <p role={message.ok ? "status" : "alert"} className={message.ok ? "muted" : "fail"}>{message.text}</p>}
    </section>
  );
}
