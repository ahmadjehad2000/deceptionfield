import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Canary } from "../../api/types";
import { AimFields, EVERY_AGENT, aimBody, aimed, type Aim } from "./Aim";

/** Put a token's own file (a cloud key, an agent lure) on the client's agents, so opening it raises a finding as using it does. */
export function PlaceToken({ slug, token, onPlaced }: { slug: string; token: Canary; onPlaced: () => void }) {
  const [aim, setAim] = useState<Aim>(EVERY_AGENT);
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!token.file || token.state !== "active") return null;
  if (token.placed) return <p className="muted"><code>{token.file}</code> is in the decoy plan. Opening it on an agent raises a finding. Disabling the token takes it away.</p>;
  async function place(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !aimed(aim)) return;
    setBusy(true);
    setError("");
    try {
      await api("POST", `/canaries/${token.id}/decoy-file`, { ...aimBody(aim), ...(folder ? { location: folder } : {}) });
      onPlaced();
    } catch (err) {
      setError(err instanceof ApiError && typeof err.detail === "string" ? err.detail : "The file could not be placed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="invite" onSubmit={place} aria-label={`Place ${token.label} on agents`}>
      <p>Place it on agents as <code>{token.file}</code>: opening the file then raises a finding as well.</p>
      <AimFields id={`place-${token.id}`} slug={slug} aim={aim} onChange={setAim} />
      <div className="field">
        <label htmlFor={`place-${token.id}-folder`}>Folder</label>
        <select id={`place-${token.id}-folder`} value={folder} onChange={(e) => setFolder(e.target.value)}>
          <option value="">The usual one for this file</option>
          <option value="shared">The agent's shared folder</option>
          <option value="documents">Public documents</option>
        </select>
      </div>
      <button type="submit" aria-disabled={busy || !aimed(aim)}>Place on agents</button>
      {error && <p role="alert" className="fail">{error}</p>}
    </form>
  );
}
