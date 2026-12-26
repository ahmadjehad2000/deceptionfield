import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

export type Rollout = {
  version: string; started: string; due: string; everyone: boolean; by: string; held: string;
  first: { sensor: string; done: boolean; failed: boolean }[]; total: number; done: number;
  waiting?: { client: string; why: string }[]; released?: boolean; failed?: number;
};

/** Settings, Agents: how an agent version goes out, a few machines first. Nothing while there is none to make. */
export function AgentUpdates() {
  const { result, reload } = useLoad<Rollout | null>("/settings/agent-updates");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const r = result.state === "ready" ? result.data : null;
  if (!r) return null;
  async function everyone() {
    setBusy(true);
    setError("");
    try {
      await api("POST", "/settings/agent-updates/everyone");
      reload();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "That did not work. Try again.");
    } finally {
      setBusy(false);
    }
  }
  const finished = r.done >= r.total;
  const waiting = r.waiting ?? [];
  const failed = r.failed ?? 0;
  return (
    <section aria-labelledby="agent-updates" className="settings-section">
      <h2 id="agent-updates">Update to {r.version}</h2>
      <p>{r.done.toLocaleString("en")} of {r.total.toLocaleString("en")} agents run it.{" "}
        {finished ? null : waiting.length > 0 ? (
          <><strong className="tone-warn">{waiting.map((w) => `The agents of ${w.client} wait: ${w.why}.`).join(" ")}</strong>{r.released ? " The other clients' agents follow as they report." : ""}</>
        ) : r.held ? <strong className="tone-warn">The others wait: {r.held}.</strong>
          : r.everyone ? <>The others follow as they report{r.by ? `; ${r.by} let it go on` : ""}.</>
          : <>These get it first; the others follow <Time at={r.due} /> if none of them puts it back:</>}</p>
      {!finished && !r.everyone && <ul>{r.first.map((f) => <li key={f.sensor}><code>{f.sensor}</code>: {f.done ? "runs it" : f.failed ? <span className="tone-warn">did not keep it</span> : "not yet"}</li>)}</ul>}
      {!finished && failed > 0 && <p>{failed === 1 ? "One agent put it back and tries" : `${failed.toLocaleString("en")} agents put it back and try`} again after a day, or when you update everyone now.</p>}
      {!finished && (!r.everyone || failed > 0) && <button type="button" className="quiet" disabled={busy} onClick={() => void everyone()}>Update everyone now</button>}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
