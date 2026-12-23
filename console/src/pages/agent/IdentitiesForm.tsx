import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Identities, Identity } from "../../api/types";
import { Table } from "../../components/Table";

interface Draft { key: number; id: string; addresses: string; listeners: string[]; windows_name: string; linux_name: string; domain: string; os: string }

const words = (text: string) => [...new Set(text.split(/[\s,]+/).filter(Boolean))];
let next = 0;
const draftOf = (row: Identity): Draft => ({ key: next++, id: row.id, addresses: (row.addresses ?? []).join(", "), listeners: row.listeners ?? [], windows_name: row.windows_name ?? "", linux_name: row.linux_name ?? "", domain: row.domain ?? "", os: row.os ?? "" });

/** contracts.SYSTEMS */
const SYSTEMS: [string, string][] = [["windows-2022", "Windows Server 2022"], ["windows-2019", "Windows Server 2019"], ["windows-2016", "Windows Server 2016"],
  ["ubuntu-24.04", "Ubuntu 24.04"], ["ubuntu-22.04", "Ubuntu 22.04"], ["debian-12", "Debian 12"], ["rocky-9", "Rocky Linux 9"]];

/** The request row of a draft: only what was filled in. */
export function identityOf(d: Draft): Identity {
  const addresses = words(d.addresses);
  return {
    id: d.id,
    ...(addresses.length ? { addresses } : {}),
    ...(d.listeners.length ? { listeners: d.listeners } : {}),
    ...(d.windows_name ? { windows_name: d.windows_name } : {}),
    ...(d.linux_name ? { linux_name: d.linux_name } : {}),
    ...(d.domain ? { domain: d.domain } : {}),
    ...(d.os ? { os: d.os } : {}),
  };
}

/** One agent, several servers: which addresses and listeners are a server of their own, and who each says it is. */
export function IdentitiesForm({ sensor, value, canAct, onSaved }: { sensor: string; value: Identities; canAct: boolean; onSaved: () => void }) {
  const [each, setEach] = useState(value.per_address);
  const [rows, setRows] = useState<Draft[]>(() => value.identities.map(draftOf));
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const set = (key: number, change: Partial<Draft>) => setRows(rows.map((r) => (r.key === key ? { ...r, ...change } : r)));
  const unnamed = rows.some((r) => !/^[a-z][a-z0-9-]*$/.test(r.id) || (!words(r.addresses).length && !r.listeners.length));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (busy || unnamed) return;
    setBusy(true);
    setMessage(null);
    try {
      await api("PUT", `/sensors/${encodeURIComponent(sensor)}/identities`, { per_address: each, identities: rows.map(identityOf) });
      setMessage({ ok: true, text: "Saved. The agent changes at its next sync." });
      onSaved();
    } catch (err) {
      setMessage({ ok: false, text: err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The identities were not saved." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="identities-heading">
      <h2 id="identities-heading">Servers it pretends to be</h2>
      <p className="muted">By default every decoy of an agent says it is the same host. With several addresses, give each its own system, versions, names and certificates, so a scan sees several servers.{value.listeners_max && ` It has ${value.listeners.length} of at most ${value.listeners_max} decoys.`}</p>
      {!value.supported && <p className="note">This agent is older than 0.2.4 and stays one server until it is updated.</p>}
      {value.reported.length > 0 && (
        <Table label="Who it says it is">
          <thead><tr><th>Server</th><th>System</th><th>Windows name</th><th>Linux name</th></tr></thead>
          <tbody>
            {value.reported.map((r) => (
              <tr key={r.id || r.address}><td className="mono">{r.id || r.address}</td><td>{r.os}</td><td className="mono">{r.domain}\{r.host}</td><td className="mono">{r.linux_host}</td></tr>
            ))}
          </tbody>
        </Table>
      )}
      {canAct && (
        <form onSubmit={save} aria-label="Servers it pretends to be">
          <label className="check"><input type="checkbox" checked={each} disabled={busy} onChange={(e) => setEach(e.target.checked)} />Every address is a server of its own</label>
          {rows.map((r) => (
            <fieldset key={r.key}>
              <legend>{r.id || "New server"}</legend>
              <div className="form-grid">
                <div className="field"><label htmlFor={`id-${r.key}`}>Label</label><input id={`id-${r.key}`} value={r.id} placeholder="files" autoComplete="off" spellCheck={false} onChange={(e) => set(r.key, { id: e.target.value.toLowerCase() })} /></div>
                <div className="field"><label htmlFor={`ad-${r.key}`}>Addresses</label><input id={`ad-${r.key}`} value={r.addresses} placeholder="10.0.0.5, 10.0.0.6" autoComplete="off" spellCheck={false} onChange={(e) => set(r.key, { addresses: e.target.value })} /></div>
                <div className="field"><label htmlFor={`wn-${r.key}`}>Windows name</label><input id={`wn-${r.key}`} value={r.windows_name} maxLength={15} placeholder="drawn" autoComplete="off" spellCheck={false} onChange={(e) => set(r.key, { windows_name: e.target.value })} /></div>
                <div className="field"><label htmlFor={`ln-${r.key}`}>Linux name</label><input id={`ln-${r.key}`} value={r.linux_name} maxLength={63} placeholder="drawn" autoComplete="off" spellCheck={false} onChange={(e) => set(r.key, { linux_name: e.target.value.toLowerCase() })} /></div>
                <div className="field"><label htmlFor={`dm-${r.key}`}>Domain</label><input id={`dm-${r.key}`} value={r.domain} maxLength={15} placeholder="the client's" autoComplete="off" spellCheck={false} onChange={(e) => set(r.key, { domain: e.target.value })} /></div>
                {(value.systems || r.os) && (
                  <div className="field">
                    <label htmlFor={`os-${r.key}`}>System</label>
                    <select id={`os-${r.key}`} value={r.os} onChange={(e) => set(r.key, { os: e.target.value })}>
                      <option value="">Drawn at random</option>
                      {SYSTEMS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                    </select>
                  </div>
                )}
              </div>
              {value.listeners.length > 0 && (
                <div role="group" aria-label={`Only for these decoys of ${r.id || "the new server"}`}>
                  <p className="small muted">Only for these decoys (none ticked: all of them):</p>
                  <div className="check-grid">{value.listeners.map((l) => (
                    <label key={l} className="check"><input type="checkbox" checked={r.listeners.includes(l)} onChange={(e) => set(r.key, { listeners: e.target.checked ? [...r.listeners, l] : r.listeners.filter((x) => x !== l) })} />{l}</label>
                  ))}</div>
                </div>
              )}
              <button type="button" className="danger" onClick={() => setRows(rows.filter((x) => x.key !== r.key))}>Remove server</button>
            </fieldset>
          ))}
          <div className="actions">
            <button type="button" onClick={() => setRows([...rows, draftOf({ id: "" })])}>Add a server</button>
            <button type="submit" className="primary" aria-disabled={busy || unnamed}>Save</button>
          </div>
          {unnamed && <p className="small muted">Each server needs a label (lowercase letters, digits, hyphens) and an address or a decoy.</p>}
        </form>
      )}
      {message && <p role={message.ok ? "status" : "alert"} className={message.ok ? "muted" : "fail"}>{message.text}</p>}
    </section>
  );
}
