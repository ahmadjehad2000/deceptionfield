import { sensorName } from "../../labels";
import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Persona as PersonaData } from "../../api/types";
import { useLoad } from "../../useLoad";

const SHOWN: [string, string][] = [["os", "OS"], ["host", "Windows name"], ["linux_host", "Linux name"], ["ssh", "OpenSSH"],
  ["http", "Web server"], ["mysql", "MySQL"], ["postgres", "PostgreSQL"], ["redis", "Redis"]];

/** Who this client's decoys say they are: the NetBIOS domain, a reroll, and what each sensor drew. */
export function PersonaSection({ slug, canAct }: { slug: string; canAct: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/persona`;
  const { result, reload } = useLoad<PersonaData>(path);
  const [domain, setDomain] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (result.state !== "ready" || !Array.isArray(result.data?.sensors)) return null;
  const p = result.data;
  async function save(body: { domain?: string; reroll?: boolean }) {
    setBusy(true);
    setError("");
    try {
      await api<PersonaData>("PUT", path, body);
      setDomain(null);
      reload();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403 ? "Only an administrator can change this."
        : e instanceof ApiError && e.status === 422 ? "A domain is up to 15 letters, digits and hyphens."
          : "The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  const editing = domain ?? p.domain;
  return (
    <section id="persona">
      <h2>Decoy identity</h2>
      <p className="small muted">
        Each sensor's decoys claim their own OS, versions and names, so no two deployments answer alike. They take a
        change at their next sync.
      </p>
      {canAct ? (
        <form onSubmit={(e) => { e.preventDefault(); void save({ domain: editing }); }} className="invite">
          <label className="field">
            Windows domain
            <input value={editing} maxLength={15} disabled={busy} onChange={(e) => setDomain(e.target.value)}
              placeholder="Made from the client's name" />
          </label>
          <button type="submit" disabled={busy || domain === null}>Save</button>
          {p.domain_set && <button type="button" disabled={busy} onClick={() => void save({ domain: "" })}>Use the client's name</button>}
          <button type="button" disabled={busy} onClick={() => void save({ reroll: true })}>Draw new identities</button>
        </form>
      ) : (
        <p>Windows domain: {p.domain || "chosen by each sensor"}.</p>
      )}
      {p.domain_generic && <p className="note">These decoys say their domain is {p.domain}. No real network is called that, so it gives them away. {canAct ? "Type your own domain above." : "Ask an administrator to set one."}</p>}
      {error && <p role="alert" className="fail">{error}</p>}
      {p.sensors.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Sensor</th>{SHOWN.map(([, label]) => <th key={label}>{label}</th>)}</tr></thead>
            <tbody>
              {p.sensors.map((s) => (
                <tr key={s.sensor}>
                  <td>{sensorName(s.sensor)}</td>
                  {s.persona
                    ? SHOWN.map(([key]) => <td key={key}>{s.persona?.[key] ?? ""}</td>)
                    : <td colSpan={SHOWN.length} className="muted">Not reported yet</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
