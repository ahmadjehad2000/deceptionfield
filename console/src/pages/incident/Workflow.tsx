import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import type { IncidentDetail } from "../../api/types";
import { useSession } from "../../session";
import { Time } from "../../time";

const problem = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

/** Who works on the incident: a picker of everyone who can act on its site, and "Take it". */
export function Assignee({ incident, reload }: { incident: IncidentDetail; reload: () => void }) {
  const { me } = useSession();
  const [people, setPeople] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!incident.can_act) return;
    api<string[]>("GET", `/incidents/${incident.id}/assignees`).then(setPeople, () => setPeople([]));
  }, [incident.id, incident.can_act]);
  async function give(username: string | null) {
    setBusy(true);
    setError("");
    try {
      await api("POST", `/incidents/${incident.id}/assign`, { username });
      reload();
    } catch (e) {
      setError(problem(e, "The incident could not be assigned."));
    } finally {
      setBusy(false);
    }
  }
  if (!incident.can_act) return <>{incident.assignee ?? "Nobody"}</>;
  return (
    <span className="inline-field assignee">
      <label htmlFor="assignee" className="visually-hidden">Assigned to</label>
      <select id="assignee" value={incident.assignee ?? ""} disabled={busy || people === null} onChange={(e) => void give(e.target.value || null)}>
        <option value="">Nobody</option>
        {(people ?? []).concat(incident.assignee && !(people ?? []).includes(incident.assignee) ? [incident.assignee] : []).map((p) => (
          <option key={p} value={p}>{p === me?.username ? `${p} (you)` : p}</option>
        ))}
      </select>
      {incident.assignee !== me?.username && <button type="button" className="link-button small" disabled={busy} onClick={() => void give("me")}>Take it</button>}
      {error && <span role="alert" className="fail small">{error}</span>}
    </span>
  );
}

/** Notes for the next analyst and the handoff packet; assignments and expected marks are listed with them. */
export function Notes({ incident, reload }: { incident: IncidentDetail; reload: () => void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function add(event: FormEvent) {
    event.preventDefault();
    if (!text.trim()) return setError("Write the note first.");
    setBusy(true);
    setError("");
    try {
      await api("POST", `/incidents/${incident.id}/notes`, { text: text.trim() });
      setText("");
      reload();
    } catch (e) {
      setError(problem(e, "The note could not be saved."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="notes">
      <h2 id="notes">Notes</h2>
      {incident.notes.length ? (
        <ul className="rows notes">
          {incident.notes.map((n) => (
            <li key={n.id} className={`note-${n.kind}`}>
              <span><strong>{n.author}</strong>{n.kind === "note" ? ": " : " "}<bdi className="note-text">{n.text}</bdi></span>
              <span className="muted push"><Time at={n.created} /></span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">No notes yet.</p>
      )}
      {incident.can_act && (
        <form onSubmit={add} className="note-form">
          <label htmlFor="note">Add a note</label>
          <textarea id="note" rows={3} maxLength={4000} value={text} onChange={(e) => setText(e.target.value)} placeholder="What you checked, who you called, what is next." />
          {error && <p role="alert" className="fail small">{error}</p>}
          <button type="submit" disabled={busy}>Add note</button>
        </form>
      )}
    </section>
  );
}

/** Mark the incident's source address as expected (a scanner, an audit) and resolve the incident. */
export function MarkExpected({ incident, reload }: { incident: IncidentDetail; reload: () => void }) {
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState<"site" | "client">("site");
  const [duration, setDuration] = useState("7d");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  if (!incident.can_act || incident.source_kind !== "peer") return null;
  const active = incident.expected?.active ? incident.expected : null;
  async function withdraw() {
    if (!active) return;
    setBusy(true);
    setError("");
    try {
      await api("DELETE", `/expected-sources/${active.id}`);
      reload();
    } catch (e) {
      setError(problem(e, "The mark could not be withdrawn."));
    } finally {
      setBusy(false);
    }
  }
  // One mark at a time (UI-124): while one covers this source, it is shown with Withdraw instead of a second mark.
  if (active) {
    return (
      <div className="expected-mark">
        <p>
          <strong>Expected source</strong> {active.site ? "on this site" : `on every site of ${incident.client_name}`},{" "}
          {active.until ? <>until <Time at={active.until} /></> : "until withdrawn"}. Marked by {active.created_by}: <bdi>{active.reason}</bdi>{" "}
          <button type="button" className="link-button small" disabled={busy} onClick={() => void withdraw()}>Withdraw</button>
        </p>
        {error && <p role="alert" className="fail small">{error}</p>}
      </div>
    );
  }
  async function mark(event: FormEvent) {
    event.preventDefault();
    if (!reason.trim()) return setError("Say why this source is expected.");
    setBusy(true);
    setError("");
    try {
      await api("POST", `/incidents/${incident.id}/expected`, { scope, duration, reason: reason.trim() });
      setOpen(false);
      setReason("");
      reload();
    } catch (e) {
      setError(problem(e, "The source could not be marked."));
    } finally {
      setBusy(false);
    }
  }
  if (!open) return <button type="button" onClick={() => setOpen(true)}>Mark source as expected</button>;
  return (
    <form className="invite expected-form" onSubmit={mark} aria-label="Mark source as expected">
      <p className="muted small">{incident.source} stops raising findings {scope === "site" ? "on this site" : "on every site of this client"} until the mark ends. The incident is resolved as expected.</p>
      <div className="field">
        <label htmlFor="expected-scope">Where</label>
        <select id="expected-scope" value={scope} onChange={(e) => setScope(e.target.value as "site" | "client")}>
          <option value="site">This site</option>
          {incident.can_expect && <option value="client">Every site of {incident.client_name}</option>}
        </select>
      </div>
      <div className="field">
        <label htmlFor="expected-duration">For</label>
        <select id="expected-duration" value={duration} onChange={(e) => setDuration(e.target.value)}>
          <option value="24h">24 hours</option>
          <option value="7d">7 days</option>
          <option value="30d">30 days</option>
          <option value="permanent">Until withdrawn</option>
        </select>
      </div>
      <div className="field">
        <label htmlFor="expected-reason">Why</label>
        <input id="expected-reason" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Quarterly vulnerability scan" />
      </div>
      {error && <p role="alert" className="fail small">{error}</p>}
      <button type="submit" className="primary" disabled={busy}>Mark as expected</button>
      <button type="button" onClick={() => setOpen(false)}>Cancel</button>
    </form>
  );
}

/** "T1021.002 SMB/Windows Admin Shares": the id, then its name when it is known. */
export function techniqueLabel(id: string, names?: Record<string, string>) {
  const name = names?.[id];
  return name && name !== id ? `${id} ${name}` : id;
}
