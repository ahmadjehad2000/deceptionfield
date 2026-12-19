import { useState } from "react";
import type { Org } from "../../api/types";
import { useSaving, useStepFocus } from "./stepKit";

export function ModeStep({ org, save, onNext }: { org: Org; save: (patch: Record<string, unknown>) => Promise<string | null>; onNext: () => void }) {
  const [mode, setMode] = useState<Org["mode"]>(org.mode);
  const [error, setError] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  async function next() {
    await run(async () => {
      const failure = await save({ mode });
      setError(failure);
      if (failure) problem();
      else onNext();
    });
  }

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>How will you use it?</h2>
      <div role="radiogroup" aria-label="Mode">
        <label>
          <input type="radio" name="mode" checked={mode === "single"} onChange={() => setMode("single")} /> Single organization
        </label>
        <label>
          <input type="radio" name="mode" checked={mode === "mssp"} onChange={() => setMode("mssp")} /> MSSP (several clients)
        </label>
      </div>
      <p className="muted">Single sign-on: {org.sso_configured ? "configured" : "not configured"}. It is set in manager.toml, not here.</p>
      {error && <p role="alert" className="fail" tabIndex={-1} data-problem>{error}</p>}
      <div className="actions">
        <button type="button" className="primary" onClick={next} disabled={busy}>Next</button>
      </div>
    </div>
  );
}
