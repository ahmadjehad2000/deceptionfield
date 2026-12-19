import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { DestinationType, Routing as RoutingAnswer, RoutingMode } from "../api/types";
import { useSaving } from "../pages/setup/stepKit";
import { useLoad } from "../useLoad";
import { Table as DataTable } from "../components/Table";
import { MODES, NOTICE_TYPES, TYPE } from "./fields";

const MODE: Record<RoutingMode, string> = {
  inherit: "Organization and client destinations",
  override: "Client destinations only",
  off: "Off",
};

type Modes = Record<DestinationType, RoutingMode>;
const full = (answer: RoutingAnswer): Modes => Object.fromEntries(NOTICE_TYPES.map((t) => [t, answer.modes[t] ?? "inherit"])) as Modes;

/** Which destinations each notice type reaches for one client. Only an MSSP admin changes it. */
export function Routing({ slug, canEdit }: { slug: string; canEdit: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/routing`;
  const { result } = useLoad<RoutingAnswer>(path);
  return (
    <section>
      <h2>Routing</h2>
      <p className="muted">For each kind of destination: whether this client's incidents reach the organization's destinations, only the client's own, or none.</p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">Routing could not be loaded.</p>}
      {result.state === "ready" && <Table path={path} initial={full(result.data)} canEdit={canEdit} />}
    </section>
  );
}

function Table({ path, initial, canEdit }: { path: string; initial: Modes; canEdit: boolean }) {
  const [saved, setSaved] = useState(initial);
  const [modes, setModes] = useState(initial);
  const [note, setNote] = useState<{ kind: "saved" | "failed"; text: string } | null>(null);
  const { busy, run } = useSaving();
  const alert = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (note?.kind === "failed") alert.current?.focus();
  }, [note]);
  const changed = NOTICE_TYPES.some((t) => modes[t] !== saved[t]);

  async function save() {
    setNote(null);
    await run(async () => {
      try {
        const answer = await api<RoutingAnswer | undefined>("PUT", path, { modes });
        const held = answer?.modes ? full(answer) : modes;
        setSaved(held);
        setModes(held);
        setNote({ kind: "saved", text: "Routing saved." });
      } catch (e) {
        setNote({ kind: "failed", text: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "Routing could not be saved." });
      }
    });
  }

  return (
    <>
      <DataTable label="Routing">
        <thead>
          <tr><th>Destination type</th><th>Incidents reach</th></tr>
        </thead>
        <tbody>
          {NOTICE_TYPES.map((t) => (
            <tr key={t}>
              <th scope="row">{TYPE[t]}</th>
              <td>
                {canEdit ? (
                  <select aria-label={`Routing for ${TYPE[t]}`} value={modes[t]} disabled={busy} onChange={(e) => { setNote(null); setModes({ ...modes, [t]: e.target.value as RoutingMode }); }}>
                    {MODES.map((m) => <option key={m} value={m}>{MODE[m]}</option>)}
                  </select>
                ) : (
                  MODE[modes[t]]
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </DataTable>
      {note?.kind === "failed" && <p ref={alert} tabIndex={-1} role="alert" className="fail">{note.text}</p>}
      {note?.kind === "saved" && <p role="status">{note.text}</p>}
      {canEdit ? (
        <div className="actions">
          <button type="button" className="primary" disabled={busy || !changed} onClick={save}>Save routing</button>
        </div>
      ) : (
        <p className="muted">Only an organization admin can change routing.</p>
      )}
    </>
  );
}
