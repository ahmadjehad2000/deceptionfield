import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { AiState } from "../../api/types";
import { useSaving } from "../setup/stepKit";

// One sentence per state for people who can see the setting but not change it.
const READ_ONLY: Record<AiState, string> = {
  on: "AI summaries are on for this client.",
  off: "AI summaries are off for this client.",
};
const NEXT: Record<AiState, AiState> = { on: "off", off: "on" };

/**
 * The client's AI opt-in. Shown only when the organization has an AI provider (`offered`); an MSSP admin
 * or the client's admin (`canEdit`) gets the switch, everyone else the state in words.
 */
export function AiSection({ slug, state, offered, canEdit }: { slug: string; state: AiState; offered: boolean; canEdit: boolean }) {
  const [current, setCurrent] = useState<AiState>(state);
  const [error, setError] = useState("");
  const { busy, run } = useSaving();
  const alertRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => setCurrent(state), [state]);
  useEffect(() => {
    if (error) alertRef.current?.focus();
  }, [error]);

  if (!offered) return null;

  async function flip() {
    setError("");
    await run(async () => {
      try {
        const saved = await api<{ state: AiState }>("PUT", `/clients/${encodeURIComponent(slug)}/ai`, { state: NEXT[current] });
        setCurrent(saved.state);
      } catch (e) {
        if (e instanceof ApiError && e.status === 403) setError("You do not have permission to change AI for this client.");
        else setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The AI setting could not be saved.");
      }
    });
  }

  return (
    <section id="ai">
      <h2>AI summaries</h2>
      {canEdit ? (
        <>
          <label className="check">
            <input type="checkbox" checked={current === "on"} disabled={busy} onChange={flip} /> Allow AI summaries of this client's incidents
          </label>
          <p className="muted">Off by default. Incidents are always explained from playbooks; this adds a summary on request.</p>
        </>
      ) : (
        <p>{READ_ONLY[current]}</p>
      )}
      {error && <p ref={alertRef} tabIndex={-1} role="alert" className="fail">{error}</p>}
    </section>
  );
}
