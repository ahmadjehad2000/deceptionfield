import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { useSession } from "../../session";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

type Value = string | string[] | null;
export type Approval = {
  id: number; what: string; changes?: { field: string; before: Value; after: Value }[]; asked_by: string; asked: string; state: "waiting" | "approved" | "refused" | "used" | "expired";
  decided_by: string; decided: string | null;
};
const STATE: Record<Approval["state"], string> = { waiting: "Waiting", approved: "Approved, not used yet", refused: "Refused", used: "Approved and done", expired: "Expired" };

/** A value as it is now or would be. A list is shown whole, with what the other side does not have first and marked. */
function Shown({ value, other, mark }: { value: Value; other: Value; mark: string }) {
  if (value === null || value.length === 0) return <span className="muted">{value === null ? "Not set" : "Empty"}</span>;
  if (typeof value === "string") return <>{value}</>;
  const differs = (item: string) => !(Array.isArray(other) && other.includes(item));
  return (
    <ul>
      {[...value.filter(differs), ...value.filter((item) => !differs(item))].map((item, n) => (
        <li key={n}>{differs(item) ? <><strong>{item}</strong> ({mark})</> : item}</li>
      ))}
    </ul>
  );
}

/** What a request changes, before and after: the one who approves agrees to this, not to a title. */
function Changes({ of }: { of: Approval }) {
  return (
    <>
      {(of.changes ?? []).map((c) => (
        <dl key={c.field} className="change" aria-label={c.field}>
          <div><dt>{c.field} now</dt><dd><Shown value={c.before} other={c.after} mark="goes" /></dd></div>
          <div><dt>After</dt><dd><Shown value={c.after} other={c.before} mark="new" /></dd></div>
        </dl>
      ))}
    </>
  );
}

/** Settings, Approvals: what one MSSP admin asked for and another has to agree to. */
export function Approvals() {
  const { me } = useSession();
  const { result, reload } = useLoad<Approval[]>("/approvals");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (result.state === "loading") return <p role="status">Loading</p>;
  if (result.state === "error") return <p role="alert" className="fail">The requests could not be loaded.</p>;
  async function answer(id: number, verb: "approve" | "refuse") {
    setBusy(true);
    setError("");
    try {
      await api("POST", `/approvals/${id}/${verb}`);
      reload();
      window.dispatchEvent(new Event("df:approvals")); // The header counts what waits (Layout).
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "That did not work. Try again.");
    } finally {
      setBusy(false);
    }
  }
  const open = result.data.filter((r) => r.state === "waiting");
  const past = result.data.filter((r) => r.state !== "waiting");
  return (
    <section aria-labelledby="approvals" className="settings-section">
      <h2 id="approvals">Requests</h2>
      {error && <p role="alert" className="fail">{error}</p>}
      {open.length === 0 ? <p className="muted">Nothing waits for an answer.</p> : (
        <ul className="approvals">
          {open.map((r) => (
            <li key={r.id} className="panel">
              <p><strong>{r.what}</strong></p>
              <Changes of={r} />
              <p className="muted"><Time at={r.asked} />: {r.asked_by === me?.username ? <>you asked (request {r.id}). Another MSSP admin has to answer.</> : <>{r.asked_by} asked (request {r.id}). Talk to them before you agree: this is the check on a stolen account.</>}</p>
              <div className="actions">
                {r.asked_by === me?.username
                  ? <button type="button" disabled={busy} onClick={() => void answer(r.id, "refuse")}>Take it back</button>
                  : <><button type="button" disabled={busy} onClick={() => void answer(r.id, "approve")}>Approve</button>
                    <button type="button" className="quiet" disabled={busy} onClick={() => void answer(r.id, "refuse")}>Refuse</button></>}
              </div>
            </li>
          ))}
        </ul>
      )}
      {past.length > 0 && (
        <div className="table-scroll" tabIndex={0} role="region" aria-label="Earlier requests">
          <table>
            <thead><tr><th scope="col">Request</th><th scope="col">Asked by</th><th scope="col">Answer</th></tr></thead>
            <tbody>
              {past.map((r) => (
                <tr key={r.id}><td>{r.what}</td><td>{r.asked_by}, <Time at={r.asked} /></td>
                  <td>{STATE[r.state]}{r.decided_by && <> ({r.decided_by})</>}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
