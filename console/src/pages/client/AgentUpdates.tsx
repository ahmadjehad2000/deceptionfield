import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { AgentUpdates as Updates } from "../../api/types";
import { useLoad } from "../../useLoad";

/** Whether this client's agents follow the manager's version: a switch for its admins, a sentence for the rest. */
export function AgentUpdates({ slug, canAct }: { slug: string; canAct: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/agent-updates`;
  const { result, reload } = useLoad<Updates>(path);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (result.state !== "ready" || typeof result.data?.on !== "boolean") return null;
  const u = result.data;
  async function set(on: boolean) {
    setBusy(true);
    setError("");
    try {
      await api<Updates>("PUT", path, { on });
      reload();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403 ? "Only an administrator can change this." : "The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  const target = u.bundled ? `version ${u.bundled}` : "this manager's version";
  return (
    <div className="agent-updates">
      {canAct ? (
        <label className="check">
          <input type="checkbox" checked={u.on} disabled={busy || !u.everywhere} onChange={(e) => void set(e.target.checked)} />
          Update agents automatically to {target}
        </label>
      ) : (
        <p>Agents {u.on && u.everywhere ? `update automatically to ${target}` : "do not update automatically"}.</p>
      )}
      <p className="small muted">
        {!u.everywhere
          ? "Automatic updates are off for every client in Settings, Agents."
          : !u.bundled
            ? "This manager is a development build and offers no update."
            : "An agent that does not sync after an update puts its previous version back and reports it here."}
      </p>
      {error && <p role="alert" className="fail">{error}</p>}
    </div>
  );
}
