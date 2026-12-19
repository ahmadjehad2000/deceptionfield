import { useState } from "react";
import { useSaving, useStepFocus } from "./stepKit";

export function FinishStep({ complete, single, onBack, onDone }: { complete: () => Promise<string | null>; single: boolean; onBack: () => void; onDone: (to: string) => void }) {
  const [error, setError] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  // Setup has to be closed first, or the shell would send the user straight back here.
  async function finish(to: string) {
    await run(async () => {
      const failure = await complete();
      setError(failure);
      if (failure) problem();
      else onDone(to);
    });
  }

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>You are set up</h2>
      <p>{single ? "Set up protection for your environment now, or do it later from the dashboard." : "Add the first client now, or do it later from the dashboard."}</p>
      {error && <p role="alert" className="fail" tabIndex={-1} data-problem>{error}</p>}
      <div className="actions">
        <button type="button" onClick={onBack} disabled={busy}>Back</button>
        <button type="button" className="primary" onClick={() => finish("/clients/new")} disabled={busy}>{single ? "Set up protection" : "Add your first client"}</button>
        <button type="button" onClick={() => finish("/")} disabled={busy}>Finish later</button>
      </div>
    </div>
  );
}
