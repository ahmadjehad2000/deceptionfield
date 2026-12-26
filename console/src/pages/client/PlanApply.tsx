import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { PlanAgent, PlanAgents, PlanApplied, PlannedDecoy } from "../../api/types";

const PER_CALL = 50;
const differs = (a: PlanAgent) => a.add.length + a.change.length + a.remove.length > 0;
const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const problem = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

/** What happens to one agent, in one line. */
export function inWords(a: PlanAgent): string {
  if (!differs(a)) return a.cannot.length ? "Nothing that can be applied" : "As the plan says";
  if (a.starts) return `Serves nothing yet: gets the whole plan (${a.add.length})`;
  return [a.add.length && `${a.add.length} new`, a.change.length && `${a.change.length} changed`, a.remove.length && `${a.remove.length} taken away`].filter(Boolean).join(", ");
}

function Decoys({ title, rows, note }: { title: string; rows: PlannedDecoy[]; note?: string }) {
  if (!rows.length) return null;
  return (
    <div>
      <h4 className="minor">{title}</h4>
      {note && <p className="muted small">{note}</p>}
      <ul>{rows.map((r) => <li key={r.id}>{r.title} <code>{r.where}</code>{"why" in r && <span className="muted">: {String(r.why)}</span>}</li>)}</ul>
    </div>
  );
}

function Agent({ row, picked, pick, busy }: { row: PlanAgent; picked: boolean; pick: (on: boolean) => void; busy: boolean }) {
  const id = `plan-${row.sensor}`;
  return (
    <li className="plan-agent">
      <label className="check" htmlFor={id}>
        <input id={id} type="checkbox" checked={picked} disabled={busy || !differs(row)} onChange={(e) => pick(e.target.checked)} />
        <strong>{row.sensor}</strong> <span className={differs(row) ? undefined : "muted"}>{inWords(row)}</span>
      </label>
      {(differs(row) || row.cannot.length > 0 || row.keep.length > 0) && (
        <details>
          <summary>What exactly on {row.sensor}</summary>
          <Decoys title="New" rows={row.add} />
          {row.change.length > 0 && (
            <div>
              <h4 className="minor">Changed</h4>
              <p className="muted small">What the agent has now is replaced, also where somebody changed it on the agent itself.</p>
              {row.change.map((c) => (
                <div key={c.id}>
                  <p>{c.title} <code>{c.where}</code></p>
                  <dl className="plan-diff">
                    {c.differs.map((d) => (
                      <div key={d.name}>
                        <dt>{d.name}</dt>
                        {d.before === "" && d.after === "" ? <dd>Changes. It holds a password or a key of its own, so it is not shown.</dd> : (
                          <><dd><span className="muted small">Now</span><pre className="block" tabIndex={0} aria-label={`${d.name} of ${c.id} now`}>{d.before || "Nothing"}</pre></dd>
                            <dd><span className="muted small">Then</span><pre className="block" tabIndex={0} aria-label={`${d.name} of ${c.id} then`}>{d.after || "Nothing"}</pre></dd></>
                        )}
                      </div>
                    ))}
                  </dl>
                </div>
              ))}
            </div>
          )}
          <Decoys title="Taken away" rows={row.remove} note="They came from an earlier plan and are not in this one." />
          <Decoys title="Its own, kept" rows={row.keep} note="Put on this agent alone. Its other listeners, ports and servers stay as well." />
          <Decoys title="Cannot be applied" rows={row.cannot} />
        </details>
      )}
    </li>
  );
}

/** The client's decoy plan: what it is, and taking a changed one over to the agents that already run (C2). */
export function PlanSection({ slug }: { slug: string }) {
  const [state, setState] = useState<{ step: "idle" } | { step: "loading" } | { step: "shown"; found: PlanAgents }>({ step: "idle" });
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState<PlanApplied | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const path = `/clients/${encodeURIComponent(slug)}/plan/agents`;
  const shown = state.step === "shown";
  useEffect(() => {
    if (shown) heading.current?.focus();
  }, [shown]);

  async function look() {
    try {
      const found = await api<PlanAgents>("GET", path);
      setPicked(new Set());
      setState({ step: "shown", found });
    } catch (e) {
      setError(problem(e, "The agents could not be compared with the plan."));
      setState((s) => (s.step === "loading" ? { step: "idle" } : s));
    }
  }

  async function apply() {
    if (state.step !== "shown") return;
    setBusy(true);
    setError("");
    const rows = state.found.sensors.filter((s) => picked.has(s.sensor));
    const all: PlanApplied = { applied: [], left: [] };
    try {
      for (let at = 0; at < rows.length; at += PER_CALL) {
        const answer = await api<PlanApplied>("POST", path, { plan: state.found.plan, sensors: rows.slice(at, at + PER_CALL).map((s) => ({ sensor: s.sensor, generation: s.generation })) });
        all.applied.push(...answer.applied);
        all.left.push(...answer.left);
      }
    } catch (e) {
      setError(problem(e, "The plan could not be applied."));
    }
    if (all.applied.length || all.left.length) setDone(all);
    await look();
    setBusy(false);
  }

  const agents = shown ? state.found.sensors : [];
  const open = agents.filter(differs);
  return (
    <section id="plan" className={shown ? undefined : "strip"}>
      <div>
        <h2>Decoy plan</h2>
        <p className="muted">The documents and files a new agent of this client starts with. An agent that already runs keeps what it has until you apply the plan to it.</p>
      </div>
      <p className="actions">
        <Link className="button" to={`/clients/${encodeURIComponent(slug)}/onboard?step=plan`}>Edit the plan</Link>
        {!shown && <button type="button" disabled={state.step === "loading"} onClick={() => { setError(""); setDone(null); setState({ step: "loading" }); void look(); }}>{state.step === "loading" ? "Comparing" : "Apply to agents"}</button>}
      </p>
      {shown && (
        <div className="plan-apply">
          <h3 ref={heading} tabIndex={-1}>Apply the plan to agents</h3>
          {done && done.applied.length > 0 && <p role="status" className="ok">Applied to {done.applied.join(", ")}. An agent takes it over at its next report, within a minute or so.</p>}
          {done && done.left.length > 0 && <p role="alert" className="fail">Not applied: {done.left.map((l) => `${l.sensor} (${l.why})`).join("; ")}.</p>}
          {agents.length === 0 ? <p className="muted">This client has no agents yet. New ones start with the plan.</p> : (
            <>
              <p>{open.length === 0 ? "Every agent has what the plan says, as far as it can be applied." : `${count(open.length, "agent differs", "agents differ")} from the plan. Nothing changes until you tick agents and apply.`}</p>
              {open.length > 1 && (
                <label className="check"><input type="checkbox" checked={picked.size === open.length} disabled={busy}
                  onChange={(e) => setPicked(new Set(e.target.checked ? open.map((a) => a.sensor) : []))} /> All {open.length}</label>
              )}
              <ul className="plan-agents">
                {agents.map((a) => (
                  <Agent key={a.sensor} row={a} busy={busy} picked={picked.has(a.sensor)} pick={(on) => {
                    const next = new Set(picked);
                    if (on) next.add(a.sensor); else next.delete(a.sensor);
                    setPicked(next);
                  }} />
                ))}
              </ul>
            </>
          )}
          <p className="actions">
            {open.length > 0 && <button type="button" className="primary" disabled={busy || picked.size === 0} onClick={() => void apply()}>{busy ? "Applying" : picked.size ? `Apply to ${count(picked.size, "agent", "agents")}` : "Apply"}</button>}
            <button type="button" disabled={busy} onClick={() => { setState({ step: "idle" }); setDone(null); setError(""); }}>Close</button>
          </p>
        </div>
      )}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
