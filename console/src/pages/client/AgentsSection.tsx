import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { EnrollmentTokenRow, SensorOut } from "../../api/types";
import { Badge, StateBadge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { capability, siteName, TOKEN_STATE, TOKEN_STATE_TONE } from "../../labels";
import { exactTime, Time } from "../../time";
import { useLoad, type Loaded } from "../../useLoad";
import { Link } from "react-router-dom";
import { agentPath } from "../agent/AgentPage";
import { AgentGroup } from "./AgentGroup";
import { AgentUpdates } from "./AgentUpdates";

const KIND = { single: "Single", fleet: "Fleet" } as const;

/** What a revoke acts on. */
type Target = { kind: "agent"; name: string } | { kind: "token"; id: number; site: string; created: string };

/** One revoke flow for the whole section, so only one dialog can be open: exactly one of these at any time. */
/** Where focus goes when the flow returns to idle: the trigger after Cancel, the list heading after success. */
type Flow = { step: "idle"; focus?: "trigger" | "agents" | "tokens" } | { step: "confirming"; target: Target } | { step: "revoking"; target: Target } | { step: "failed"; message: string };

export const isAgent = (s: SensorOut) => s.group === "agent" || !!s.agent;

/** How many problems its last report shows, failing ones first; nothing when there are none. */
function ProblemCount({ sensor }: { sensor: SensorOut }) {
  const problems = sensor.problems ?? [];
  if (!problems.length) return null;
  const failing = problems.some((p) => p.level === "fail");
  return <> <Badge tone={failing ? "fail" : "warn"}>{problems.length} problem{problems.length === 1 ? "" : "s"}</Badge></>;
}

const describe = (t: Target) => (t.kind === "agent" ? `agent ${t.name}` : `the token for ${t.site} created ${exactTime(t.created)}`);

export function AgentsSection({
  slug,
  canAct,
  sensors,
  reloadSensors,
}: {
  slug: string;
  canAct: boolean;
  sensors: Loaded<SensorOut[]>;
  reloadSensors: () => void;
}) {
  const base = `/clients/${encodeURIComponent(slug)}`;
  // The token list is for client admins; a viewer never asks for it.
  const tokens = useLoad<EnrollmentTokenRow[]>(canAct ? `${base}/enrollment-tokens` : null);
  const [flow, setFlow] = useState<Flow>({ step: "idle" });
  const dialog = useRef<HTMLDivElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const agentsHeading = useRef<HTMLHeadingElement>(null);
  const tokensHeading = useRef<HTMLHeadingElement>(null);
  const open = flow.step === "confirming" || flow.step === "revoking";

  useEffect(() => {
    if (open) {
      if (!dialog.current?.contains(document.activeElement)) dialog.current?.querySelector<HTMLElement>("button")?.focus();
      return;
    }
    if (flow.step === "failed") alert.current?.focus();
    else if (flow.step === "idle" && flow.focus === "trigger") trigger.current?.focus();
    else if (flow.step === "idle" && flow.focus === "agents") agentsHeading.current?.focus();
    else if (flow.step === "idle" && flow.focus === "tokens") tokensHeading.current?.focus();
  }, [open, flow]);

  function ask(target: Target, el: HTMLElement) {
    trigger.current = el;
    setFlow({ step: "confirming", target });
  }
  function cancel() {
    if (flow.step !== "confirming") return;
    setFlow({ step: "idle", focus: "trigger" });
  }
  async function confirm() {
    if (flow.step !== "confirming") return;
    const target = flow.target;
    setFlow({ step: "revoking", target });
    try {
      if (target.kind === "agent") await api<void>("POST", `/sensors/${encodeURIComponent(target.name)}/revoke`);
      else await api<void>("DELETE", `${base}/enrollment-tokens/${target.id}`);
    } catch (e) {
      const fallback = target.kind === "agent" ? "The agent could not be revoked." : "The token could not be revoked.";
      setFlow({ step: "failed", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback });
      return;
    }
    // The row is gone after the refresh, so focus goes to the list heading.
    setFlow({ step: "idle", focus: target.kind === "agent" ? "agents" : "tokens" });
    if (target.kind === "agent") reloadSensors();
    else tokens.reload();
  }

  const busy = flow.step === "revoking";
  const agents = sensors.state === "ready" ? sensors.data.filter((s) => !s.retired && isAgent(s)) : [];
  const dialogTarget = open ? flow.target : null;

  return (
    <section id="agents">
      <h2>{canAct ? "Agents and tokens" : "Agents"}</h2>

      <h3 ref={agentsHeading} tabIndex={-1}>Agents</h3>
      <AgentUpdates slug={slug} canAct={canAct} />
      {sensors.state === "loading" && <p role="status">Loading</p>}
      {sensors.state === "error" && <p role="alert" className="fail">Agents could not be loaded.</p>}
      {sensors.state === "ready" &&
        (agents.length ? (
          <Table label="Agents">
            <thead>
              <tr>
                <th>Name</th><th>Site</th><th>Group</th><th>OS</th><th>Version</th><th>Capabilities</th><th>State</th><th>Last seen</th>
                {canAct && <th><span className="sr">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {agents.map((s) => (
                <tr key={s.name}>
                  <td><Link to={agentPath(s.client, s.name)}>{s.name}</Link></td>
                  <td className="site">{siteName(s.site, slug)}</td>
                  <td>{canAct ? <AgentGroup agent={s} onSaved={reloadSensors} /> : s.group}</td>
                  <td className="nowrap">{s.agent ? `${s.agent.os}/${s.agent.arch}` : ""}</td>
                  <td className="nowrap">{s.agent?.version ?? ""}</td>
                  <td>{s.agent?.capabilities.map(capability).filter((c, n, all) => all.indexOf(c) === n).join(", ") ?? ""}</td>
                  <td>{!s.seen ? <Badge tone="muted">Never seen</Badge> : s.healthy ? <Badge tone="ok">Healthy</Badge> : <Badge tone="warn">Not healthy</Badge>}<ProblemCount sensor={s} /></td>
                  <td className="fit">{s.seen ? <Time at={s.seen} /> : <span className="muted">Not seen yet</span>}</td>
                  {canAct && (
                    <td className="row-actions">
                      <button type="button" className="danger" aria-disabled={busy} aria-label={`Revoke agent ${s.name}`} onClick={(e) => !busy && ask({ kind: "agent", name: s.name }, e.currentTarget)}>Revoke</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        ) : (
          <p className="muted">No agents yet.</p>
        ))}

      {canAct && (
        <>
          <h3 ref={tokensHeading} tabIndex={-1}>Enrolment tokens</h3>
          {tokens.result.state === "loading" && <p role="status">Loading</p>}
          {tokens.result.state === "error" && <p role="alert" className="fail">Enrolment tokens could not be loaded.</p>}
          {tokens.result.state === "ready" &&
            (tokens.result.data.length ? (
              <Table label="Enrolment tokens">
                <thead>
                  <tr><th>Site</th><th>Kind</th><th className="num">Uses</th><th>Starts with</th><th>State</th><th>Created</th><th>Expires</th><th>Sensor</th><th><span className="sr">Actions</span></th></tr>
                </thead>
                <tbody>
                  {tokens.result.data.map((t) => (
                    <tr key={t.id}>
                      <td className="site">{siteName(t.site, slug)}</td>
                      <td>{KIND[t.kind] ?? t.kind}</td>
                      <td className="num">{t.uses} / {t.max_uses}</td>
                      <td>{t.start === "nothing" ? "Nothing" : t.start === "manifest" ? "Its own manifest" : "The plan"}{t.group && t.group !== "agent" && <span className="sub">group {t.group}</span>}</td>
                      <td><StateBadge state={t.state} labels={TOKEN_STATE} tones={TOKEN_STATE_TONE} /></td>
                      <td className="fit"><Time at={t.created} />{t.made_by && <div className="small muted">by {t.made_by}</div>}</td>
                      <td className="fit"><Time at={t.expires} /></td>
                      <td>{t.sensor ?? <span className="muted">—</span>}</td>
                      <td className="row-actions">
                        {(t.state === "unused" || t.state === "active") && (
                          <button type="button" className="danger" aria-disabled={busy} aria-label={`Revoke token for ${t.site} created ${exactTime(t.created)}`} onClick={(e) => !busy && ask({ kind: "token", id: t.id, site: t.site, created: t.created }, e.currentTarget)}>Revoke</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            ) : (
              <p className="muted">No enrolment tokens yet. Setup creates one when you choose to deploy agents.</p>
            ))}
        </>
      )}

      {dialogTarget && (
        <div role="alertdialog" aria-labelledby="revoke-q" ref={dialog} className="confirm">
          <p id="revoke-q">
            Revoke {describe(dialogTarget)}? {dialogTarget.kind === "agent" ? "Its key stops working at once and it can no longer report." : "It can no longer be used to enrol an agent. Agents already enrolled keep working."}
          </p>
          <button type="button" aria-disabled={busy} onClick={cancel}>Cancel</button>{" "}
          <button type="button" className="danger" aria-disabled={busy} onClick={confirm}>{dialogTarget.kind === "agent" ? "Revoke agent" : "Revoke token"}</button>
        </div>
      )}
      {flow.step === "failed" && <p ref={alert} tabIndex={-1} role="alert" className="fail">{flow.message}</p>}
    </section>
  );
}
