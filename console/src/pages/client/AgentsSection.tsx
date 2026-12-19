import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { EnrollmentTokenRow, SensorOut } from "../../api/types";
import { useLoad, type Loaded } from "../../useLoad";

const when = (iso: string) => new Date(iso).toLocaleString();
const KIND = { single: "Single", fleet: "Fleet" } as const;
const STATE: Record<string, string> = { unused: "Unused", used: "Used", active: "Active", exhausted: "Exhausted", expired: "Expired", revoked: "Revoked" };

/** What a revoke acts on. */
type Target = { kind: "agent"; name: string } | { kind: "token"; id: number; site: string; created: string };

/** One revoke flow for the whole section, so only one dialog can be open: exactly one of these at any time. */
/** Where focus goes when the flow returns to idle: the trigger after Cancel, the list heading after success. */
type Flow = { step: "idle"; focus?: "trigger" | "agents" | "tokens" } | { step: "confirming"; target: Target } | { step: "revoking"; target: Target } | { step: "failed"; message: string };

export const isAgent = (s: SensorOut) => s.group === "agent" || !!s.agent;

const describe = (t: Target) => (t.kind === "agent" ? `agent ${t.name}` : `the token for ${t.site} created ${when(t.created)}`);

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
    <section>
      <h2>Agents and tokens</h2>

      <h3 ref={agentsHeading} tabIndex={-1}>Agents</h3>
      {sensors.state === "loading" && <p role="status">Loading</p>}
      {sensors.state === "error" && <p role="alert" className="fail">Agents could not be loaded.</p>}
      {sensors.state === "ready" &&
        (agents.length ? (
          <table aria-label="Agents">
            <thead>
              <tr>
                <th>Name</th><th>Site</th><th>OS</th><th>Version</th><th>Capabilities</th><th>Last seen</th><th>Healthy</th>
                {canAct && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {agents.map((s) => (
                <tr key={s.name}>
                  <td>{s.name}</td>
                  <td>{s.site}</td>
                  <td>{s.agent ? `${s.agent.os}/${s.agent.arch}` : ""}</td>
                  <td>{s.agent?.version ?? ""}</td>
                  <td>{s.agent?.capabilities.join(", ") ?? ""}</td>
                  <td>{s.seen ? when(s.seen) : "Not seen yet"}</td>
                  <td>{s.healthy ? "Yes" : "No"}</td>
                  {canAct && (
                    <td>
                      <button type="button" aria-disabled={busy} aria-label={`Revoke agent ${s.name}`} onClick={(e) => !busy && ask({ kind: "agent", name: s.name }, e.currentTarget)}>Revoke</button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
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
              <table aria-label="Enrolment tokens">
                <thead>
                  <tr><th>Site</th><th>Kind</th><th>Uses</th><th>Created</th><th>Expires</th><th>State</th><th>Sensor</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {tokens.result.data.map((t) => (
                    <tr key={t.id}>
                      <td>{t.site}</td>
                      <td>{KIND[t.kind] ?? t.kind}</td>
                      <td>{t.uses} / {t.max_uses}</td>
                      <td>{when(t.created)}</td>
                      <td>{when(t.expires)}</td>
                      <td>{STATE[t.state] ?? t.state}</td>
                      <td>{t.sensor ?? ""}</td>
                      <td>
                        {(t.state === "unused" || t.state === "active") && (
                          <button type="button" aria-disabled={busy} aria-label={`Revoke token for ${t.site} created ${when(t.created)}`} onClick={(e) => !busy && ask({ kind: "token", id: t.id, site: t.site, created: t.created }, e.currentTarget)}>Revoke</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="muted">No enrolment tokens yet.</p>
            ))}
        </>
      )}

      {dialogTarget && (
        <div role="alertdialog" aria-labelledby="revoke-q" ref={dialog} className="confirm">
          <p id="revoke-q">
            Revoke {describe(dialogTarget)}? {dialogTarget.kind === "agent" ? "Its key stops working at once and it can no longer report." : "It can no longer be used to enrol an agent. Agents already enrolled keep working."}
          </p>
          <button type="button" aria-disabled={busy} onClick={cancel}>Cancel</button>{" "}
          <button type="button" aria-disabled={busy} onClick={confirm}>{dialogTarget.kind === "agent" ? "Revoke agent" : "Revoke token"}</button>
        </div>
      )}
      {flow.step === "failed" && <p ref={alert} tabIndex={-1} role="alert" className="fail">{flow.message}</p>}
    </section>
  );
}
