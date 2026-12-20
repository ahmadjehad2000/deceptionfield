import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type { LlmReplies as Replies } from "../../api/types";
import { useLoad } from "../../useLoad";

/** Whether this client's decoys answer with the self-hosted model: a switch for its admins, a sentence for the rest. */
export function LlmReplies({ slug, canAct }: { slug: string; canAct: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/llm-replies`;
  const { result, reload } = useLoad<Replies>(path);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (result.state !== "ready" || typeof result.data?.on !== "boolean") return null;
  const r = result.data;
  async function set(on: boolean) {
    setBusy(true);
    setError("");
    try {
      await api<Replies>("PUT", path, { on });
      reload();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403 ? "Only an administrator can change this." : "The change was not saved.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="llm-replies">
      {canAct ? (
        <label className="check">
          <input type="checkbox" checked={r.on} disabled={busy} onChange={(e) => void set(e.target.checked)} />
          Decoys answer with the self-hosted model
        </label>
      ) : (
        <p>Decoys {r.active ? "answer with the self-hosted model" : "answer from their scripts"}.</p>
      )}
      <p className="small muted">
        {r.active
          ? `With research capture, unknown shell commands, unknown web pages, mailbox messages and AI decoy completions are written by ${r.provider}. Nothing is sent to a hosted provider.`
          : r.reason || "Decoys answer from their scripts."}
      </p>
      {error && <p role="alert" className="fail">{error}</p>}
    </div>
  );
}
