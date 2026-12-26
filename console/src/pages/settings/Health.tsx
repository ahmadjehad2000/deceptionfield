import { Fragment, useState } from "react";
import { api, ApiError } from "../../api/client";
import { Table } from "../../components/Table";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";
import { Updates } from "./Updates";

type Service = { service: string; profile: string | null; state: "ok" | "stale" | "missing" | "off"; version: string | null; host: string | null; at: string | null };
type Backups = {
  state: "ok" | "stale" | "failed" | "none" | "unavailable"; dir: string;
  last: { at: string; ok: boolean; file: string; bytes: number; error: string; keep: number } | null;
  files: { name: string; bytes: number; encrypted?: boolean }[];
  requested: { id: number; actor: string; requested: string } | null;
};
export type HealthView = {
  version: string; services: Service[]; migrations: string[];
  disks: { label: string; path: string; total: number; free: number; state: string }[];
  queue: { waiting: number; lag_s: number; state: string };
  certificate: { state: string; detail: string; tested: string } | null;
  backups: Backups; problems: { level: "fail" | "warn"; text: string }[];
};

const SERVICE_STATE: Record<Service["state"], string> = { ok: "Running", stale: "Not reporting", missing: "Never reported", off: "Not started (optional)" };
const TONE: Record<string, string> = { ok: "tone-ok", stale: "tone-fail", missing: "tone-fail", off: "tone-muted", warn: "tone-warn", fail: "tone-fail" };
const BACKUP: Record<Backups["state"], string> = {
  ok: "The last backup is less than a day old.", stale: "No backup in the last day.", failed: "The last backup failed.",
  none: "No backup yet.", unavailable: "The backups folder is not mounted in the manager.",
};
const size = (n: number) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.ceil(n / 1e3)} kB`);

/** Settings, Health and backups: the install as a whole, a backup on demand and the diagnostics bundle. */
export function Health() {
  const { result, reload } = useLoad<HealthView>("/settings/health");
  const [note, setNote] = useState("");
  async function backupNow() {
    setNote("");
    try {
      await api("POST", "/settings/backups/now");
      setNote("Asked for a backup. The backup service takes it within a minute.");
      reload();
    } catch (e) {
      setNote(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The backup could not be requested.");
    }
  }
  if (result.state === "loading") return <p role="status">Loading health</p>;
  if (result.state === "error") return <p role="alert" className="fail">Health could not be loaded.</p>;
  const h = result.data;
  const b = h.backups;
  return (
    <>
      <Updates />
      <section aria-labelledby="health-head" className="settings-section">
        <h2 id="health-head">Install health</h2>
        {h.problems.length === 0 ? <p className="note-ok">Everything is running. Version {h.version}.</p> : (
          <ul className="problems">{h.problems.map((p, i) => <li key={i} className={TONE[p.level]}>{p.text}</li>)}</ul>
        )}
        <Table label="Services">
          <thead><tr><th>Service</th><th>State</th><th>Version</th><th>Last heard</th></tr></thead>
          <tbody>
            {h.services.map((s) => (
              <tr key={s.service}>
                <td>{s.service}{s.profile && <span className="muted small"> (profile {s.profile})</span>}</td>
                <td className={TONE[s.state]}>{SERVICE_STATE[s.state]}</td>
                <td>{s.version ?? "—"}</td>
                <td>{s.at ? <Time at={s.at} /> : "—"}</td>
              </tr>
            ))}
          </tbody>
        </Table>
        <dl className="facts">
          <dt>Database</dt><dd>{h.migrations.length === 0 ? "Up to date" : `${h.migrations.length} migrations not applied: run migrate`}</dd>
          <dt>Delivery queue</dt><dd className={TONE[h.queue.state]}>{h.queue.waiting} waiting{h.queue.lag_s > 0 && `, the oldest for ${Math.round(h.queue.lag_s / 60)} min`}</dd>
          <dt>Certificate</dt><dd className={h.certificate ? TONE[h.certificate.state] : undefined}>{h.certificate ? h.certificate.detail : "Not checked yet: run the self-test under Reachability"}</dd>
          {h.disks.map((d) => <Fragment key={d.path}><dt>{d.label}</dt><dd className={TONE[d.state]}>{size(d.free)} free of {size(d.total)}</dd></Fragment>)}
        </dl>
      </section>
      <section aria-labelledby="backup-head" className="settings-section">
        <h2 id="backup-head">Backups</h2>
        <p className={TONE[b.state === "ok" ? "ok" : b.state === "failed" ? "fail" : "warn"]}>
          {BACKUP[b.state]}{b.last && <> Last: <Time at={b.last.at} />{b.last.ok ? `, ${b.last.file} (${size(b.last.bytes)})` : `: ${b.last.error}`}.</>}
        </p>
        <p className="muted small">Each backup holds the database and the manager's configuration and secrets, in DF_HOME/backups on the host. Copy them off the host too. Restore with <code>docker compose run --rm backup restore FILE</code>.</p>
        <p>
          <button type="button" onClick={backupNow} disabled={!!b.requested || b.state === "unavailable"}>{b.requested ? "Backup requested…" : "Back up now"}</button>{" "}
          <a className="button" href="/api/v1/settings/diagnostics" download>Download diagnostics</a>
        </p>
        <p className="muted small">The diagnostics bundle holds versions, health, settings without secret values and recent warnings, to attach to a support request.</p>
        {note && <p role="status">{note}</p>}
        {b.files.length > 0 && (
          <details>
            <summary>{b.files.length} backups on disk</summary>
            <ul>{b.files.map((f) => <li key={f.name}><code>{f.name}</code> {size(f.bytes)}{f.encrypted && ", encrypted"}</li>)}</ul>
          </details>
        )}
      </section>
    </>
  );
}
