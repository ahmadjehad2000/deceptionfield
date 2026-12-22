import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { SensorOut } from "../../api/types";

/** An agent's group, and the form that changes it. Bait aimed at a group follows its agents. */
export function AgentGroup({ agent, onSaved }: { agent: SensorOut; onSaved: () => void }) {
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (draft === null)
    return <><span>{agent.group}</span>{" "}<button type="button" className="link-button" aria-label={`Change the group of ${agent.name}`} onClick={() => setDraft(agent.group)}>Change</button></>;
  const fine = /^[a-z][a-z0-9-]{0,49}$/.test(draft);
  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !fine) return;
    setBusy(true);
    setError("");
    try {
      await api("PUT", `/sensors/${encodeURIComponent(agent.name)}/group`, { group: draft });
      setDraft(null);
      onSaved();
    } catch (err) {
      setError(err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The group was not saved.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={save} aria-label={`Group of ${agent.name}`}>
      <input aria-label={`Group for ${agent.name}`} value={draft} aria-invalid={!fine} autoComplete="off" spellCheck={false} onChange={(e) => setDraft(e.target.value.toLowerCase())} />{" "}
      <button type="submit" aria-disabled={busy || !fine}>Save</button>{" "}
      <button type="button" onClick={() => setDraft(null)}>Cancel</button>
      {error && <p role="alert" className="fail">{error}</p>}
    </form>
  );
}
