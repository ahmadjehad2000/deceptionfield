import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { useSession } from "../../session";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

export type Approval = {
  id: number; what: string; asked_by: string; asked: string; state: "waiting" | "approved" | "refused" | "used" | "expired";
  decided_by: string; decided: string | null;
};
const STATE: Record<Approval["state"], string> = { waiting: "Waiting", approved: "Approved, not used yet", refused: "Refused", used: "Approved and done", expired: "Expired" };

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
