import { useEffect, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Reach, ReachOutcome } from "../../api/types";
import { Badge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { useSession } from "../../session";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

/** What an outcome means for whoever has to fix it. */
const WHY: Record<ReachOutcome, string> = {
  timeout: "Nothing answered: a firewall drops it, or the machine's own outbound rules",
  refused: "The machine answered that nothing listens on this port",
  unreachable: "There is no route to that address",
  blocked: "This machine's own firewall forbids it",
  error: "It could not be tried",
  "no answer": "The agent did not report in time",
};

type Failed = NonNullable<Reach["last"]>["sources"][number]["failed"];
/** The failures of one agent by machine and reason: a firewall usually stops many ports for the same one. */
function byReason(failed: Failed): [string, ReachOutcome, Failed][] {
  const groups = new Map<string, [string, ReachOutcome, Failed]>();
  for (const f of failed) {
    const where = `${f.sensor} (${f.address})`;
    const group = groups.get(`${where}/${f.outcome}`);
    if (group) group[2].push(f);
    else groups.set(`${where}/${f.outcome}`, [where, f.outcome, [f]]);
  }
  return [...groups.values()];
}

/** Whether the client's machines can reach its decoys: a decoy nobody can touch looks just like a quiet network. */
export function ReachSection({ slug }: { slug: string }) {
  const { me } = useSession();
  const canAct = me?.org_role === "mssp_admin" || me?.clients[slug] === "client_admin";
  const path = `/clients/${encodeURIComponent(slug)}/reach`;
  const { result, reload } = useLoad<Reach>(path);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const data = result.state === "ready" ? result.data : null;
  const running = data?.last?.running ?? false;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(reload, 5000);
    return () => clearInterval(timer);
  }, [running, reload]);
  if (!data) return result.state === "error" ? <section><h2>Can anyone reach them?</h2><p role="alert" className="fail">The last check could not be loaded.</p></section> : null;
  async function check() {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await api("POST", path);
      reload();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The check could not be started.");
    } finally {
      setBusy(false);
    }
  }
  const last = data.last;
  return (
    <section id="reach">
      <h2>Can anyone reach them?</h2>
      <p className="muted">The client's agents open a connection to each other's decoys and send nothing, so no alert is raised. Your own firewall or IDS may notice.</p>
      {canAct && data.ready && <p><button type="button" aria-disabled={busy || running} onClick={() => !running && void check()}>{running ? "Checking" : "Check reach"}</button></p>}
      {!data.ready && <p className="note">Nothing can be checked now: it takes an agent of 0.2.5 or later that is reporting on one machine, and a working decoy on another.</p>}
      {error && <p role="alert" className="fail">{error}</p>}
      {last && (
        <>
          <p className="small muted" role="status">{running ? "Checking now; this takes a minute or two." : <>Last check, by {last.made_by}: <Time at={last.at} /></>}</p>
          <Table label="Can anyone reach them?">
            <thead><tr><th>From</th><th>Reaches</th><th>Does not reach</th></tr></thead>
            <tbody>
              {last.sources.map((s) => (
                <tr key={s.sensor}>
                  <td className="fit">{s.sensor}</td>
                  <td className="fit"><Badge tone={s.waiting ? "muted" : s.reached === s.asked ? "ok" : s.reached ? "warn" : "fail"}>{s.reached} of {s.asked} decoys</Badge></td>
                  <td>
                    {s.failed.length === 0 ? <span className="muted">{s.waiting ? "Waiting for the agent" : ""}</span> : (
                      <details>
                        <summary>{s.failed.length} {s.failed.length === 1 ? "decoy" : "decoys"}</summary>
                        {byReason(s.failed).map(([where, outcome, decoys]) => (
                          <div key={`${where}/${outcome}`} className="reach">
                            <p>{WHY[outcome]}.</p>
                            <p className="small muted">{where}: <span className="mono">{decoys.map((f) => `${f.decoy} ${f.port}`).join(", ")}</span></p>
                          </div>
                        ))}
                      </details>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
      {(data.unchecked.length > 0 || data.without.length > 0) && (
        <details className="small">
          <summary>What is not checked</summary>
          <ul className="reach">
            {data.unchecked.map((u) => <li key={`${u.sensor}/${u.decoy}`}><span className="mono">{u.sensor}/{u.decoy}</span> <span className="muted">{u.why}</span></li>)}
            {data.without.length > 0 && <li>From these agents, which are older than 0.2.5 or have it switched off: {data.without.join(", ")}</li>}
            <li>From machines without an agent</li>
          </ul>
        </details>
      )}
    </section>
  );
}
