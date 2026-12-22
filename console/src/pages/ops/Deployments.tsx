import { sensorName } from "../../labels";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../../api/client";
import { CopyBox } from "../../components/CopyBox";
import { Empty } from "../../components/Empty";
import { Field } from "../../components/Field";
import { Table } from "../../components/Table";
import { shortTime, Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { deploymentPath, enc, observationPath, OpsNav, problem, Show } from "./shared";

type DeploymentRow = { name: string; site: string; group: string; desired: number | null; generation: number; retired: boolean; seen: string | null; fresh: boolean };
export type Deployment = DeploymentRow & {
  role: string; ops: string[]; source: string; can_commission: boolean;
  listeners: { id: string; requested: { protocol: string; port: number | null } | null; state: { ready?: boolean; reason?: string; actual?: number } | null }[];
  revisions: { id: number; created: string }[];
  changes: { operation: string; actor: string; at: string; revision: number | null }[];
};
type Preview = { diff: string; ticket: string | null; analysis: Record<string, unknown> | null };

/** /ops/deployments: every sensor's deployment on your sites. */
export function OpsDeployments() {
  usePageTitle("Deployments");
  const { result } = useLoad<DeploymentRow[]>("/operations/deployments");
  return (
    <>
      <h1>Deployments</h1>
      <OpsNav />
      <Show result={result} what="deployments">
        {(rows) => rows.length === 0 ? <Empty action={<Link to="/ops/fleet">Enrol a sensor</Link>}>No sensors on your sites yet.</Empty> : (
          <Table label="Deployments">
            <thead><tr><th>Sensor</th><th>Site</th><th>Group</th><th>Revision</th><th>Last report</th></tr></thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.name}>
                  <td><Link to={deploymentPath(d.name)}>{sensorName(d.name)}</Link>{d.retired && <span className="muted"> (retired)</span>}</td>
                  <td>{d.site}</td><td>{d.group}</td><td>{d.desired ?? "None yet"}</td>
                  <td>{d.seen ? <><Time at={d.seen} />{!d.fresh && <span className="muted"> · stale</span>}</> : "Never"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Show>
    </>
  );
}

const SIMULATIONS = { "": "Preview the change", "compare-scenarios": "Compare scenarios", "test-exceptions": "Test exceptions" } as const;
type Simulation = keyof typeof SIMULATIONS;

/** /ops/deployments/:name: the manifest editor (preview, then apply with the preview's ticket), reset, retire,
 * rollback, simulations against the draft, listeners as reported, revisions and changes. */
export function OpsDeployment() {
  const { name = "" } = useParams();
  usePageTitle(`Deployment ${name}`);
  const { result, reload } = useLoad<Deployment>(`/operations/deployments/${enc(name)}`);
  const [shown, setShown] = useState<Deployment | null>(null);
  const [draft, setDraft] = useState("");
  const [simulation, setSimulation] = useState<Simulation>("");
  const [scenarios, setScenarios] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [rollback, setRollback] = useState("");

  useEffect(() => {
    if (result.state === "ready") {
      setShown(result.data);
      setDraft(result.data.source);
      setPreview(null);
    }
  }, [result]);

  if (!shown) return <><p className="crumbs"><Link to="/ops/deployments">Deployments</Link></p><Show result={result} what="deployment">{() => null}</Show></>;
  const d = shown;
  const can = (op: string) => d.ops.includes(op);

  async function run<T>(work: () => Promise<T>, fallback: string) {
    setBusy(true);
    setError("");
    try {
      return await work();
    } catch (e) {
      setError(problem(e, fallback));
      return undefined;
    } finally {
      setBusy(false);
    }
  }

  const previewDraft = () =>
    run(async () => {
      const body = { source: draft, generation: d.generation, simulation: simulation || null, scenarios: simulation === "compare-scenarios" ? scenarios : "", cases: simulation === "test-exceptions" ? scenarios : "" };
      setPreview(await api<Preview>("POST", `/operations/deployments/${enc(name)}/preview`, body));
    }, "The preview failed.");

  const act = (operation: string, extra: Record<string, unknown> = {}) =>
    run(async () => {
      const next = await api<Deployment>("POST", `/operations/deployments/${enc(name)}/actions/${operation}`, { generation: d.generation, ...extra });
      setShown(next);
      setDraft(next.source);
      setPreview(null);
    }, `The ${operation} failed.`);

  const confirmAct = (operation: string, question: string) => {
    if (window.confirm(question)) void act(operation);
  };

  return (
    <>
      <p className="crumbs"><Link to="/ops/deployments">Deployments</Link></p>
      <h1>{d.name}</h1>
      <p className="lede">
        Site {d.site} · group {d.group} · revision {d.desired ?? "none"} · generation {d.generation} · your role: {d.role}
        {d.retired && " · retired"}
      </p>
      <nav className="subnav" aria-label="This sensor">
        <Link to={`${deploymentPath(d.name)}/checks`}>Trip tests</Link>
        <Link to={`/ops/sensors/${enc(d.name)}/runtime`}>Runtime settings</Link>
        <Link to={`/ops/fleet?q=${enc(d.name)}`}>Fleet and delivery</Link>
      </nav>
      {error && <p role="alert" className="fail">{error}</p>}

      <section>
        <h2>Manifest</h2>
        {d.ops.length === 0 ? (
          <>
            <p className="muted">Your role can read this deployment but not change it.</p>
            <pre className="preview">{d.source || "No manifest yet."}</pre>
          </>
        ) : (
          <>
            {d.role === "engineer" && <p className="muted">As an engineer you may change placements and exceptions; other changes are refused.</p>}
            <label htmlFor="manifest">Manifest (YAML)</label>
            <textarea id="manifest" className="code-editor" rows={18} spellCheck={false} value={draft} onChange={(e) => { setDraft(e.target.value); setPreview(null); }} />
            <p className="filters">
              <Field label="Run">{(id) => <select id={id} value={simulation} onChange={(e) => { setSimulation(e.target.value as Simulation); setPreview(null); }}>
                  {Object.entries(SIMULATIONS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select>}</Field>
            </p>
            {simulation && (
              <>
                <label htmlFor="scenarios">{simulation === "compare-scenarios" ? "Scenarios (YAML, schema_version: 1, 2–20 scenarios)" : "Test cases (YAML; empty uses the recent observations)"}</label>
                <textarea id="scenarios" className="code-editor" rows={8} spellCheck={false} value={scenarios} onChange={(e) => setScenarios(e.target.value)} />
              </>
            )}
            <p className="actions">
              <button type="button" disabled={busy} onClick={previewDraft}>{SIMULATIONS[simulation]}</button>
              {preview?.ticket && can("apply") && (
                <button type="button" className="primary" disabled={busy} onClick={() => act("apply", { ticket: preview.ticket })}>Apply this change</button>
              )}
            </p>
            {preview && (
              <section aria-label="Preview">
                <h3>{preview.analysis ? "Result" : "What would change"}</h3>
                <pre className="preview">{preview.diff}</pre>
                {preview.analysis && <pre className="preview">{JSON.stringify(preview.analysis, null, 2)}</pre>}
                {!preview.ticket && !preview.analysis && <p className="muted">Your role may preview but not apply this change.</p>}
              </section>
            )}
          </>
        )}
      </section>

      {(can("reset") || can("retire") || can("rollback")) && (
        <section>
          <h2>Other actions</h2>
          <p className="actions">
            {can("reset") && <button type="button" disabled={busy} onClick={() => confirmAct("reset", `Reset ${d.name}? The sensor re-applies its desired revision from scratch.`)}>Reset</button>}
            {can("retire") && <button type="button" disabled={busy} onClick={() => confirmAct("retire", `Retire ${d.name}? It stops serving decoys and its credential stops working.`)}>Retire</button>}
          </p>
          {can("rollback") && d.revisions.length > 1 && (
            <p className="filters">
              <Field label="Roll back to">{(id) => <select id={id} value={rollback} onChange={(e) => setRollback(e.target.value)}>
                  <option value="">Choose a revision</option>
                  {d.revisions.filter((r) => r.id !== d.desired).map((r) => <option key={r.id} value={r.id}>Revision {r.id} · {shortTime(r.created)}</option>)}
                </select>}</Field>
              <button type="button" disabled={busy || !rollback} onClick={() => act("rollback", { revision: Number(rollback) })}>Roll back</button>
            </p>
          )}
        </section>
      )}

      <section>
        <h2>Listeners</h2>
        {d.listeners.length === 0 ? <p className="muted">None requested or reported.</p> : (
          <Table label="Listeners">
            <thead><tr><th>Listener</th><th>Requested</th><th>Reported</th></tr></thead>
            <tbody>
              {d.listeners.map((l) => (
                <tr key={l.id}>
                  <td>{l.id}</td>
                  <td>{l.requested ? `${l.requested.protocol}${l.requested.port ? ` on ${l.requested.port}` : ""}` : "No longer requested"}</td>
                  <td>{!l.state ? "No report" : l.state.ready ? `Ready (revision ${l.state.actual ?? "?"})` : `Not ready${l.state.reason ? `: ${l.state.reason}` : ""}`}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </section>

      <section>
        <h2>Changes</h2>
        {d.changes.length === 0 ? <p className="muted">No changes yet.</p> : (
          <ul>{d.changes.map((c, i) => <li key={i}>{c.operation} by {c.actor}{c.revision ? ` (revision ${c.revision})` : ""} · <Time at={c.at} /></li>)}</ul>
        )}
        <button type="button" className="link-button" onClick={reload}>Reload</button>
      </section>
    </>
  );
}

type Checks = {
  capable: boolean; operator: boolean; choices: { id: string; title: string }[]; destinations: string[];
  recent: { id: number; placement: string; destination: string; issued: string; state: string }[];
};
type Issued = { id: number; path: string; tokenized: boolean; marker: string; expires: string };

/** /ops/deployments/:name/checks: start a trip test and see the latest ten. */
export function OpsChecks() {
  const { name = "" } = useParams();
  usePageTitle(`Trip tests · ${name}`);
  const { result, reload } = useLoad<Checks>(`/operations/deployments/${enc(name)}/checks`);
  const [placement, setPlacement] = useState("");
  const [destination, setDestination] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [error, setError] = useState("");
  async function start() {
    setError("");
    try {
      setIssued(await api<Issued>("POST", `/operations/deployments/${enc(name)}/checks`, { placement, destination }));
      reload();
    } catch (e) {
      setError(problem(e, "The trip test could not start."));
    }
  }
  return (
    <>
      <p className="crumbs"><Link to={deploymentPath(name)}>{name}</Link></p>
      <h1>Trip tests</h1>
      <p className="lede">A trip test fetches a restricted placement from the client network and follows the observation it raises to the destination. Each one expires after ten minutes.</p>
      <Show result={result} what="sensor">
        {(c) => (
          <>
            {c.operator && (
              !c.capable ? <p className="muted">The sensor must be reporting now, with contract 3, before a trip test can start.</p> : (
                <section>
                  <h2>Start one</h2>
                  <p className="filters">
                    <Field label="Placement">{(id) => <select id={id} value={placement} onChange={(e) => setPlacement(e.target.value)}><option value="">Choose</option>{c.choices.map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}</select>}</Field>
                    <Field label="Destination">{(id) => <select id={id} value={destination} onChange={(e) => setDestination(e.target.value)}><option value="">Choose</option>{c.destinations.map((x) => <option key={x}>{x}</option>)}</select>}</Field>
                    <button type="button" disabled={!placement || !destination} onClick={start}>Start trip test</button>
                  </p>
                  {error && <p role="alert" className="fail">{error}</p>}
                  {issued && (
                    <div className="note">
                      <p>From a host on the client network, before <Time at={issued.expires} />, fetch:</p>
                      <CopyBox label="Request path" value={`${issued.path}?df_check=${issued.marker}`} rows={1} />
                      {issued.tokenized && <p className="muted">This placement is tokenized: send the token as the placement expects.</p>}
                      <p><Link to={`${deploymentPath(name)}/checks/${issued.id}`}>Follow this trip test</Link></p>
                    </div>
                  )}
                </section>
              )
            )}
            <section>
              <h2>Latest</h2>
              {c.recent.length === 0 ? <p className="muted">None yet.</p> : (
                <ul>{c.recent.map((r) => <li key={r.id}><Link to={`${deploymentPath(name)}/checks/${r.id}`}>{r.placement} → {r.destination}</Link> · {r.state} · <Time at={r.issued} /></li>)}</ul>
              )}
            </section>
          </>
        )}
      </Show>
    </>
  );
}

type Trace = {
  id: number; sensor: string; placement: string; title: string | null; destination: string; actor: string; issued: string; expires: string;
  expired: boolean; ready: boolean; kind: string | null; operator: boolean;
  observation: { id: number; event_id: string; exception: string | null; finding: { id: number; incident: number | null } | null } | null;
  delivery: { state: string; verified: string | null; reason: string } | null;
  search: { result: string; completed: string | null } | null;
};

/** /ops/deployments/:name/checks/:id: each step of one trip test, refreshed every five seconds while it waits. */
export function OpsTrace() {
  const { name = "", id = "" } = useParams();
  usePageTitle(`Trip test ${id}`);
  const { result, reload } = useLoad<Trace>(`/operations/deployments/${enc(name)}/checks/${enc(id)}`);
  const [error, setError] = useState("");
  const waiting = result.state === "ready" && !result.data.expired && result.data.delivery?.state !== "acknowledged";
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(reload, 5000);
    return () => window.clearInterval(timer);
  }, [waiting, reload]);
  async function search() {
    setError("");
    try {
      await api("POST", `/operations/deployments/${enc(name)}/checks/${enc(id)}/search`);
      reload();
    } catch (e) {
      setError(problem(e, "The search could not be queued."));
    }
  }
  const step = (done: boolean, text: string) => <li className={done ? "tone-ok" : "tone-muted"}>{done ? "✓" : "…"} {text}</li>;
  return (
    <>
      <p className="crumbs"><Link to={`${deploymentPath(name)}/checks`}>Trip tests of {name}</Link></p>
      <Show result={result} what="trip test">
        {(t) => (
          <>
            <h1>{t.title ?? t.placement} → {t.destination}</h1>
            <p className="lede">Started by {t.actor} · <Time at={t.issued} /> · {t.expired ? "expired" : <>expires <Time at={t.expires} /></>}</p>
            <ol className="steps">
              {step(t.ready, "Listener ready on the requested revision")}
              {step(!!t.observation, t.observation ? `Observation committed (${t.observation.event_id})` : "Observation committed")}
              {step(!!t.observation?.finding || !!t.observation?.exception, t.observation?.exception ? `Matched exception: ${t.observation.exception}` : "Finding raised")}
              {step(t.delivery?.state === "acknowledged", t.delivery ? `Delivery ${t.delivery.state}${t.delivery.reason ? `: ${t.delivery.reason}` : ""}` : "Delivered to the destination")}
              {t.kind === "elastic" && step(!!t.search?.completed, t.search ? `Search: ${t.search.result || "waiting"}` : "Found in Elasticsearch")}
            </ol>
            {t.observation && <p><Link to={observationPath(t.observation.id)}>The observation</Link>{t.observation.finding?.incident && <> · <Link to={`/incidents/${t.observation.finding.incident}`}>its incident</Link></>}</p>}
            {t.operator && t.kind === "elastic" && t.delivery?.state === "acknowledged" && <button type="button" onClick={search}>Search Elasticsearch for it</button>}
            {error && <p role="alert" className="fail">{error}</p>}
          </>
        )}
      </Show>
    </>
  );
}
