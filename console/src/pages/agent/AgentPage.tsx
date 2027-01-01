import { useEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { CaptureLevel, Client, SensorOut, SensorStatus } from "../../api/types";
import { Badge } from "../../components/Badge";
import { clientPath } from "../../components/ClientFrame";
import { HealthHistory } from "../../components/HealthHistory";
import { Table } from "../../components/Table";
import { capability, siteName } from "../../labels";
import { useSession } from "../../session";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { bytes, forbidden, skew, uptime } from "./format";
import { IdentitiesForm } from "./IdentitiesForm";
import { CaptureSettings, CaptureSetup } from "./PacketCapture";

const TABS = [["status", "Status"], ["settings", "Settings"], ["setup", "Setup"]] as const;
type Tab = (typeof TABS)[number][0];
const STATE: Record<SensorStatus["state"], [string, "ok" | "warn" | "fail" | "muted"]> = {
  healthy: ["Reporting", "ok"], stale: ["Late", "warn"], silent: ["Silent", "fail"], never: ["Never reported", "muted"], retired: ["Retired", "muted"],
};
const DECOY_TONE: Record<string, "ok" | "warn" | "fail" | "muted"> = { ok: "ok", starting: "muted", drifted: "warn", restoring: "warn", absent: "warn", failed: "fail", unknown: "muted" };
export const agentPath = (client: string, name: string) => `/clients/${encodeURIComponent(client)}/agents/${encodeURIComponent(name)}`;

/** One agent: its status (the default tab), its settings and its setup. */
export function AgentPage() {
  const { slug = "", name = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const tab: Tab = (TABS.find(([id]) => id === params.get("tab"))?.[0] ?? "status") as Tab;
  const { result, reload } = useLoad<SensorStatus>(`/sensors/${encodeURIComponent(name)}/status`);
  const client = useLoad<Client>(`/clients/${encodeURIComponent(slug)}`);
  const clientName = client.result.state === "ready" && client.result.data?.name ? client.result.data.name : slug;
  usePageTitle(name);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  useEffect(() => {
    if (tab !== "status") return;
    const timer = window.setInterval(reload, 15000);
    return () => window.clearInterval(timer);
  }, [tab, reload]);

  return (
    <div>
      <nav className="crumbs" aria-label="Breadcrumb">
        <Link to="/">Clients</Link> <span aria-hidden="true">/</span> <Link to={clientPath(slug)}>{clientName}</Link> <span aria-hidden="true">/</span> <Link to={clientPath(slug, "agents")}>Agents</Link> <span aria-hidden="true">/</span> <span>{name}</span>
      </nav>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>{name}</h1>
        {result.state === "ready" && <Badge tone={STATE[result.data.state][1]}>{STATE[result.data.state][0]}</Badge>}
      </div>
      <div role="tablist" aria-label="Agent" className="tabs page-tabs">
        {TABS.map(([id, label]) => (
          <button key={id} type="button" role="tab" id={`tab-${id}`} aria-selected={tab === id} aria-controls={`panel-${id}`}
            className={tab === id ? "active" : undefined} onClick={() => setParams(id === "status" ? {} : { tab: id }, { replace: true })}>
            {label}
          </button>
        ))}
      </div>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">{result.status === 404 ? "No such agent." : "The agent could not be loaded."}</p>}
      {result.state === "ready" && (
        <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
          {tab === "status" && <Status status={result.data} />}
          {tab === "settings" && <Settings sensor={result.data.sensor} reload={reload} status={result.data} />}
          {tab === "setup" && <CaptureSetup status={result.data} />}
        </div>
      )}
    </div>
  );
}

function Status({ status }: { status: SensorStatus }) {
  const h = status.health;
  const s = status.sensor;
  return (
    <>
      <section aria-labelledby="problems-heading">
        <h2 id="problems-heading">Problems</h2>
        {status.problems.length === 0 ? (
          <p className="tone-ok">None. {status.state === "healthy" ? "Everything it reports is in order." : ""}</p>
        ) : (
          <ul className="problems">
            {status.problems.map((p) => (
              <li key={p.code + p.text}><Badge tone={p.level === "fail" ? "fail" : "warn"}>{p.level === "fail" ? "Failing" : "Warning"}</Badge> {p.text}</li>
            ))}
          </ul>
        )}
      </section>
      <section aria-labelledby="agent-heading">
        <h2 id="agent-heading">Agent</h2>
        <dl className="stats">
          <div><dt>Site</dt><dd>{siteName(s.site, s.client)}</dd></div>
          <div><dt>Last report</dt><dd>{status.seen ? <Time at={status.seen} /> : "Never"}</dd></div>
          {status.left && <div><dt>Stopped on its host</dt><dd className="tone-warn"><Time at={status.left} /></dd></div>}
          {status.addresses && status.addresses.length > 0 && (
            <div><dt>Reports from</dt><dd><span className="mono">{status.addresses[0].address}</span>
              {status.addresses.length > 1 && <span className="muted small"> (before: {status.addresses.slice(1).map((a) => a.address).join(", ")})</span>}
            </dd></div>
          )}
          <div><dt>OS</dt><dd>{status.agent ? `${status.agent.os}/${status.agent.arch}` : "Unknown"}</dd></div>
          <div><dt>Version</dt><dd className="mono">{status.agent?.version ?? "Unknown"}</dd></div>
          <div><dt>Up for</dt><dd>{h ? uptime(h.uptime_s) : "Unknown"}</dd></div>
          <div><dt>Memory</dt><dd>{h ? bytes(h.memory_bytes) : "Unknown"}</dd></div>
          <div><dt>Free for its state</dt><dd>{h ? bytes(h.disk_free_bytes) : "Unknown"}</dd></div>
          <div><dt>Clock</dt><dd>{skew(status.clock_skew_s)}</dd></div>
          <div><dt>Events waiting</dt><dd>{status.backlog ?? "Unknown"}{status.oldest_pending && <> (oldest <Time at={status.oldest_pending} />)</>}</dd></div>
          {status.service && (
            <div><dt>Service</dt><dd className={status.service.limited ? undefined : "tone-warn"}>
              {status.service.limited ? `Limited to its decoys${status.service.profiles ? " and users' profiles" : ""}` : <>Root without limits. Run <code>deceptionfield-agent service install</code> on the host</>}
            </dd></div>
          )}
          {status.apart && (
            <div><dt>Decoys</dt><dd className={status.apart.on ? undefined : "tone-warn"}>
              {status.apart.on ? "In a process without rights on the host" : `With the agent's own rights: ${status.apart.reason}`}
            </dd></div>
          )}
          {status.limits && (
            <div><dt>Connections by its decoys</dt><dd className={status.limits.connects && status.agent?.os === "linux" ? "tone-warn" : undefined}>
              {status.limits.connects ? `Not blocked: ${status.limits.connects}` : "Blocked: they only answer"}
            </dd></div>
          )}
          {status.limits?.hit_log && (
            <div><dt>Hits are also written</dt><dd>{status.limits.hit_log === "system" ? "To this machine's own log" : "To a syslog server set on this machine"}</dd></div>
          )}
          {status.limits && forbidden(status.limits).length > 0 && (
            <div><dt>Forbidden by this machine</dt><dd>{forbidden(status.limits).join("; ")}</dd></div>
          )}
          {status.loss && <div><dt>Events lost</dt><dd className="tone-warn">{status.loss.count}</dd></div>}
          {status.update && (
            <div><dt>Last update</dt><dd className={status.update.state === "updated" ? undefined : "tone-warn"}>
              {status.update.state === "updated" ? "Updated" : status.update.state === "rolled-back" ? "Put back" : "Failed"} from{" "}
              <span className="mono">{status.update.from_version}</span> to <span className="mono">{status.update.to_version}</span>, <Time at={status.update.at} />
            </dd></div>
          )}
        </dl>
        {!h && status.state !== "never" && <p className="muted">This agent sends no health block: it is older than this manager, or the manager has not answered it since an upgrade.</p>}
        {h && h.addresses.length > 0 && <p className="small">Addresses: <span className="mono">{h.addresses.join(", ")}</span></p>}
        {status.agent && <p className="small muted">Capabilities: {status.agent.capabilities.map(capability).filter((c, n, all) => all.indexOf(c) === n).join(", ")}</p>}
      </section>
      <section aria-labelledby="decoys-heading">
        <h2 id="decoys-heading">Decoys it serves</h2>
        {status.listeners.length === 0 && status.files.length === 0 ? (
          <p className="muted">None in its last report.</p>
        ) : (
          <Table label="Decoys">
            <thead><tr><th>Decoy</th><th>Kind</th><th className="num">Port</th><th>State</th><th>Last touched</th></tr></thead>
            <tbody>
              {status.listeners.map((l) => (
                <tr key={`l-${l.id}`}>
                  <td className="mono">{l.id}</td><td>Listener</td><td className="num">{l.port ?? ""}</td>
                  <td><Badge tone={DECOY_TONE[l.state] ?? "muted"}>{l.state === "ok" ? "Serving" : l.state}</Badge>{l.reason && <span className="small fail"> {l.reason}</span>}</td>
                  <td>{l.reached ? <Time at={l.reached} /> : <span className="muted">Never</span>}</td>
                </tr>
              ))}
              {status.files.map((f) => (
                <tr key={`f-${f.id}`}>
                  <td className="mono">{f.id}</td><td>File</td><td />
                  <td><Badge tone={DECOY_TONE[f.state] ?? "muted"}>{f.state === "ok" ? "Placed" : f.state}</Badge>{f.reason && <span className="small fail"> {f.reason}</span>}</td>
                  <td>{f.reached ? <Time at={f.reached} /> : <span className="muted">Never</span>}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        {status.watch && <p className="small">File access watching: {status.watch.state}{status.watch.reason ? ` (${status.watch.reason})` : ""}</p>}
      </section>
      <section aria-labelledby="capture-heading">
        <h2 id="capture-heading">Packet capture</h2>
        {h?.capture ? (
          <dl className="stats">
            <div><dt>State</dt><dd>{h.capture.enabled ? h.capture.state : "Off"}</dd></div>
            <div><dt>Backend</dt><dd>{h.capture.backend === "none" ? "None available" : h.capture.backend}</dd></div>
            <div><dt>Packets</dt><dd>{h.capture.packets.toLocaleString()}</dd></div>
            <div><dt>Dropped</dt><dd>{h.capture.dropped.toLocaleString()}</dd></div>
            <div><dt>Ring</dt><dd>{bytes(h.capture.ring_bytes)}</dd></div>
          </dl>
        ) : (
          <p className="muted">Not reported. See the Settings and Setup tabs.</p>
        )}
        {h?.capture?.last_error && <p className="fail small">{h.capture.last_error}</p>}
      </section>
      <HealthHistory client={s.client} subject={s.name} />
    </>
  );
}

const LEVEL: [string, string][] = [["", "Host default"], ["research", "Research"], ["standard", "Standard"]];

function Settings({ sensor, status, reload }: { sensor: SensorOut; status: SensorStatus; reload: () => void }) {
  const { me } = useSession();
  const admin = me?.org_role === "mssp_admin";
  const mayPlan = admin || me?.clients[sensor.client] === "client_admin";
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function choose(value: string) {
    setBusy(true);
    setError("");
    try {
      await api<SensorOut>("PUT", `/sensors/${encodeURIComponent(sensor.name)}/capture`, { capture: value || null });
      reload();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The capture level could not be changed.");
    } finally {
      setBusy(false);
    }
  }
  async function silence(value: string) {
    setBusy(true);
    setError("");
    try {
      await api<SensorOut>("PUT", `/sensors/${encodeURIComponent(sensor.name)}/silence`, { minutes: value ? Number(value) : null });
      reload();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The time could not be changed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {status.identities && sensor.agent && <IdentitiesForm sensor={sensor.name} value={status.identities} canAct={mayPlan && !sensor.retired} onSaved={reload} />}
      <section aria-labelledby="research-heading">
        <h2 id="research-heading">What its decoys keep</h2>
        <p className="muted">
          Research capture keeps passwords sent in clear (encrypted, revealed only through an audited action) and the commands typed into a
          decoy; standard keeps the user name and the password&rsquo;s length and shape. Now: <strong>{sensor.capture === "research" ? "Research" : "Standard"}</strong>
          {sensor.capture_own === null && " (the host default)"}.
        </p>
        {admin && (
          <div className="field">
            <label htmlFor="capture-level">Capture level</label>
            <select id="capture-level" value={sensor.capture_own ?? ""} disabled={busy} onChange={(e) => choose(e.target.value as CaptureLevel | "")}>
              {LEVEL.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </div>
        )}
      </section>
      <CaptureSettings status={status} reload={reload} />
      <section aria-labelledby="silence-heading">
        <h2 id="silence-heading">Silence</h2>
        <p className="muted">
          How long this agent may say nothing before that is a failure and sends a notice. More suits a laptop that sleeps; less, a machine that matters.
        </p>
        <div className="field">
          <label htmlFor="silent-after">It may be silent for</label>
          <select id="silent-after" value={status.silent_after ?? ""} disabled={busy || !mayPlan || sensor.retired} onChange={(e) => silence(e.target.value)}>
            {[...new Set([5, 30, 60, 240, 720, 1440, ...(status.silent_after ? [status.silent_after] : [])])].sort((a, b) => a - b).map((m) => (
              <option key={m} value={m}>{m % 60 === 0 ? `${m / 60} hour${m === 60 ? "" : "s"}` : `${m} minutes`}</option>
            ))}
            <option value="">15 minutes (the default)</option>
          </select>
        </div>
      </section>
      {error && <p role="alert" className="fail">{error}</p>}
    </>
  );
}
