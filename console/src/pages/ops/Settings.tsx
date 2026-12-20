import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../../api/client";
import { Empty } from "../../components/Empty";
import { Field } from "../../components/Field";
import { Table } from "../../components/Table";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { deploymentPath, enc, OpsNav, problem, Show } from "./shared";

/** The runtime profile's fields, their limits and units (contracts.RuntimeProfile). */
const FIELDS = [
  { key: "interval", label: "Sync interval (seconds)", min: 0.1, max: 15, step: 0.1 },
  { key: "max_events", label: "Events per batch", min: 1, max: 2000000, step: 1 },
  { key: "max_bytes", label: "Bytes per batch", min: 262144, max: 4294967296, step: 1 },
  { key: "recovery_fresh_slots", label: "Fresh slots during recovery", min: 0, max: 50, step: 1 },
  { key: "preferred_collector", label: "Preferred collector", min: 0, max: 31, step: 1 },
] as const;

type Runtime = {
  name: string; site: string; group: string; report: { effective?: Record<string, number>; applied?: number; reason?: string };
  latest: { id: number; profile: Record<string, number> } | null; values: Record<string, number>; collectors: number; editable: boolean;
  revisions: { id: number; actor: string; created: string }[];
};

/** /ops/sensors/:name/runtime: how fast and how much the sensor sends, per sensor and rolled out to its group. */
export function OpsRuntime() {
  const { name = "" } = useParams();
  usePageTitle(`Runtime · ${name}`);
  const { result, reload } = useLoad<Runtime>(`/operations/sensors/${enc(name)}/runtime`);
  const [values, setValues] = useState<Record<string, string>>({});
  const [group, setGroup] = useState<{ members: [string, number][]; ticket: string } | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    if (result.state === "ready") setValues(Object.fromEntries(FIELDS.map((f) => [f.key, String(result.data.values[f.key] ?? "")])));
  }, [result]);

  async function send(body: Record<string, unknown>, done: string) {
    if (result.state !== "ready") return;
    setError("");
    setNote("");
    try {
      const answer = await api<{ members: [string, number][]; ticket: string }>("POST", `/operations/sensors/${enc(name)}/runtime`, { previous: result.data.latest?.id ?? 0, ...body });
      setNote(done);
      if (body.op === "preview-group") setGroup(answer);
      else {
        setGroup(null);
        reload();
      }
    } catch (e) {
      setError(problem(e, "The settings were not saved."));
    }
  }

  return (
    <>
      <p className="crumbs"><Link to={deploymentPath(name)}>{name}</Link></p>
      <h1>Runtime settings</h1>
      <Show result={result} what="sensor">
        {(r) => (
          <>
            <p className="lede">
              {r.report.applied ? `The sensor reports revision ${r.report.applied} applied.` : "The sensor has not reported runtime settings."}
              {r.report.reason && ` ${r.report.reason}`}
            </p>
            {!r.editable && <p className="muted">Only an operator of {r.site} can change these, and only while the sensor reports runtime settings.</p>}
            <form className="form-grid" onSubmit={(e) => {
              e.preventDefault();
              void send({ op: "set", profile: Object.fromEntries(FIELDS.map((f) => [f.key, Number(values[f.key])])) }, "Requested. The sensor applies it at its next sync.");
            }}>
              {FIELDS.map((f) => (
                <Field key={f.key} label={f.label} hint={r.report.effective?.[f.key] !== undefined ? `In effect: ${r.report.effective[f.key]}` : undefined}>
                  {(id) => <input id={id} type="number" min={f.min} max={f.key === "preferred_collector" ? Math.max(0, r.collectors - 1) : f.max} step={f.step} disabled={!r.editable}
                    value={values[f.key] ?? ""} onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} required />}
                </Field>
              ))}
              {r.editable && <button type="submit">Request these settings</button>}
            </form>
            {r.editable && r.latest && r.report.applied === r.latest.id && (
              <section>
                <h2>Roll out to group {r.group}</h2>
                {!group ? <button type="button" onClick={() => send({ op: "preview-group" }, "")}>Preview the rollout</button> : group.members.length === 0 ? <p className="muted">Every reporting sensor of the group already has these settings.</p> : (
                  <>
                    <p>{group.members.map(([m]) => m).join(", ")} will get revision {r.latest.id}'s settings.</p>
                    <button type="button" onClick={() => send({ op: "apply-group", ticket: group.ticket }, "Rolled out to the group.")}>Roll out</button>
                  </>
                )}
              </section>
            )}
            {note && <p role="status" className="note-ok">{note}</p>}
            {error && <p role="alert" className="fail">{error}</p>}
            <section>
              <h2>Revisions</h2>
              {r.revisions.length === 0 ? <p className="muted">None yet: the sensor runs its defaults.</p> : (
                <ul>
                  {r.revisions.map((v) => (
                    <li key={v.id}>
                      Revision {v.id} by {v.actor} · <Time at={v.created} />
                      {r.editable && v.id !== r.latest?.id && <> <button type="button" className="link-button" onClick={() => send({ op: "restore", revision: v.id }, `Restored revision ${v.id}.`)}>Restore</button></>}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </Show>
    </>
  );
}

type SiteDestinations = {
  destinations: { id: number; site: string; name: string; type: string | null; profile: string | null; actor: string; enabled: boolean; operator: boolean }[];
  installation: string[]; profiles: string[]; sites: string[];
  probes: { site: string; name: string; revision: number; result: string; requested: string; actor: string }[];
};

/** /ops/destinations: where each site's observation records go, from profiles the administrator approved. */
export function OpsSiteDestinations() {
  usePageTitle("Site destinations");
  const { result, reload } = useLoad<SiteDestinations>("/operations/destinations");
  const [error, setError] = useState("");
  const [site, setSite] = useState("");
  const [name, setName] = useState("");
  const [profile, setProfile] = useState("");
  async function change(body: Record<string, unknown>) {
    setError("");
    try {
      await api("POST", "/operations/destinations", body);
      reload();
    } catch (e) {
      setError(problem(e, "The destination was not changed."));
    }
  }
  return (
    <>
      <h1>Site destinations</h1>
      <OpsNav />
      <p className="lede">Observation records of a site go to its destinations. An operator enables one from a profile the administrator approved in Settings → Destinations; incident notices are routed on the Destinations page.</p>
      {error && <p role="alert" className="fail">{error}</p>}
      <Show result={result} what="site destinations">
        {(d) => (
          <>
            {d.destinations.length === 0 ? <Empty>No site destinations yet.</Empty> : (
              <Table label="Site destinations">
                <thead><tr><th>Site</th><th>Name</th><th>Type</th><th>Profile</th><th>State</th><th>Last test</th><th></th></tr></thead>
                <tbody>
                  {d.destinations.map((x) => {
                    const probe = d.probes.find((p) => p.site === x.site && p.name === x.name);
                    return (
                      <tr key={x.id}>
                        <td>{x.site}</td><td>{x.name}</td><td>{x.type}</td><td>{x.profile ?? "—"}</td>
                        <td>{x.enabled ? "Enabled" : "Disabled"} <span className="muted small">by {x.actor}</span></td>
                        <td>{probe ? <>{probe.result || "Waiting"} · <Time at={probe.requested} /></> : "Never"}</td>
                        <td>
                          {x.operator && (
                            <span className="actions">
                              <button type="button" onClick={() => change({ site: x.site, name: x.name, previous: x.id, op: "probe" })}>Test</button>
                              {x.enabled
                                ? <button type="button" onClick={() => change({ site: x.site, name: x.name, previous: x.id, op: "disable" })}>Disable</button>
                                : x.profile && <button type="button" onClick={() => change({ site: x.site, name: x.name, previous: x.id, op: "save", profile: x.profile })}>Enable</button>}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </Table>
            )}
            {d.installation.length > 0 && <p className="muted">Set for every site in manager.toml: {d.installation.join(", ")}.</p>}
            {d.sites.length > 0 && (
              d.profiles.length === 0 ? <p className="muted">No approved profile is open to your sites yet. An administrator adds one in Settings → Destinations.</p> : (
                <section>
                  <h2>Add one</h2>
                  <form className="form-grid" onSubmit={(e) => {
                    e.preventDefault();
                    const chosen = site || d.sites[0];
                    const existing = d.destinations.find((x) => x.site === chosen && x.name === name.trim());
                    void change({ site: chosen, name: name.trim(), previous: existing?.id ?? 0, op: "save", profile: profile || d.profiles[0] });
                  }}>
                    <Field label="Site">{(id) => <select id={id} value={site || d.sites[0]} onChange={(e) => setSite(e.target.value)}>{d.sites.map((s) => <option key={s}>{s}</option>)}</select>}</Field>
                    <Field label="Name">{(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} required pattern="[a-z0-9][a-z0-9-]*" />}</Field>
                    <Field label="Profile">{(id) => <select id={id} value={profile || d.profiles[0]} onChange={(e) => setProfile(e.target.value)}>{d.profiles.map((p) => <option key={p}>{p}</option>)}</select>}</Field>
                    <button type="submit">Enable</button>
                  </form>
                </section>
              )
            )}
          </>
        )}
      </Show>
    </>
  );
}

type Intelligence = {
  finding: number; incident: number | null; title: string; analysis: Record<string, unknown> | string | null; attribution: unknown;
  chronology: { id: number; event_id: string; observed: string; action: string; outcome: string }[]; truncated: boolean;
  receiver: string | null; receiver_problem: string | null;
  approval: { actor: string; approved: string; state: string; detail: string } | null; bundle: unknown; ticket: string | null;
};

/** /ops/findings/:id/intelligence: review the exact STIX 2.1 bundle, then approve it to the site's TAXII collection. */
export function OpsIntelligence() {
  const { id = "" } = useParams();
  usePageTitle(`STIX handoff DF-${id}`);
  const { result } = useLoad<Intelligence>(`/operations/findings/${enc(id)}/intelligence`);
  const [shown, setShown] = useState<Intelligence | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    if (result.state === "ready") setShown(result.data);
  }, [result]);
  async function approve(ticket: string) {
    setError("");
    try {
      setShown(await api<Intelligence>("POST", `/operations/findings/${enc(id)}/intelligence`, { ticket }));
    } catch (e) {
      setError(problem(e, "The bundle was not approved."));
    }
  }
  return (
    <>
      <p className="crumbs"><Link to="/ops/findings">Findings</Link></p>
      {!shown ? <Show result={result} what="finding">{() => null}</Show> : (
        <>
          <h1>STIX handoff: DF-{shown.finding} {shown.title}</h1>
          {shown.incident && <p><Link to={`/incidents/${shown.incident}`}>The incident</Link></p>}
          <dl className="facts">
            <dt>TAXII collection</dt><dd>{shown.receiver ?? (shown.receiver_problem ? `Not set: ${shown.receiver_problem}` : "Not set for this site")}</dd>
            <dt>Approval</dt><dd>{shown.approval ? `${shown.approval.state} · approved by ${shown.approval.actor}${shown.approval.detail ? ` · ${shown.approval.detail}` : ""}` : "Not approved"}</dd>
          </dl>
          {error && <p role="alert" className="fail">{error}</p>}
          {shown.ticket && <button type="button" className="primary" onClick={() => approve(shown.ticket!)}>Approve and send this bundle</button>}
          {!shown.ticket && !shown.approval && shown.receiver && <p className="muted">An analyst or operator of the site approves the handoff.</p>}
          <section>
            <h2>Chronology{shown.truncated && " (latest only)"}</h2>
            <ul>{shown.chronology.map((c) => <li key={c.id}><Link to={`/ops/observations/${c.id}`}><Time at={c.observed} /></Link> · {c.action} · {c.outcome}</li>)}</ul>
          </section>
          {shown.analysis && <section><h2>Assessment</h2><pre className="preview">{typeof shown.analysis === "string" ? shown.analysis : JSON.stringify(shown.analysis, null, 2)}</pre></section>}
          {shown.bundle !== null && <section><h2>The bundle</h2><pre className="preview">{JSON.stringify(shown.bundle, null, 2)}</pre></section>}
        </>
      )}
    </>
  );
}
