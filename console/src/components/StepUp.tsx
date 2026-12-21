import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, setStepUpPrompt } from "../api/client";
import { getPasskey, passkeysAvailable } from "../passkey";

type Pending = { reason: string; resolve: (confirmed: boolean) => void };

/** Asks for the second factor again when an install-settings change needs one (403 `step_up_required`), then
 * lets api/client.ts retry the change. Cancelling leaves the change refused with the manager's reason. */
export function StepUp() {
  const [pending, setPending] = useState<Pending | null>(null);
  useEffect(() => {
    setStepUpPrompt((reason) => new Promise<boolean>((resolve) => setPending({ reason, resolve })));
    return () => setStepUpPrompt(null);
  }, []);
  if (!pending) return null;
  const finish = (confirmed: boolean) => {
    pending.resolve(confirmed);
    setPending(null);
  };
  return <StepUpDialog reason={pending.reason} onDone={finish} />;
}

function StepUpDialog({ reason, onDone }: { reason: string; onDone: (confirmed: boolean) => void }) {
  const title = useId();
  const input = useId();
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => field.current?.focus(), []);

  const confirm = async (body: Record<string, unknown>) => {
    setBusy(true);
    setError("");
    try {
      await api("POST", "/me/mfa/step-up", body);
      onDone(true);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "That did not work. Try again.");
      setBusy(false);
    }
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (code.trim()) void confirm({ code: code.trim() });
  };
  const passkey = async () => {
    try {
      const options = await api<Record<string, unknown>>("POST", "/me/mfa/step-up/options");
      await confirm({ credential: await getPasskey(options) });
    } catch (e) {
      setError(e instanceof Error && e.name === "NotAllowedError" ? "The passkey request was cancelled or timed out." : e instanceof Error ? e.message : "The passkey could not be used.");
      setBusy(false);
    }
  };

  return (
    <div className="stepup-backdrop">
      <div className="stepup panel" role="dialog" aria-modal="true" aria-labelledby={title} onKeyDown={(e) => e.key === "Escape" && !busy && onDone(false)}>
        <h2 id={title}>Confirm it is you</h2>
        <p className="muted">{reason}</p>
        <form onSubmit={submit}>
          <div className="field">
            <label htmlFor={input}>Code from your authenticator app, or a recovery code</label>
            <input id={input} ref={field} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="text" maxLength={12} disabled={busy} />
          </div>
          {error && <p role="alert" className="fail">{error}</p>}
          <div className="actions">
            <button type="submit" disabled={busy || !code.trim()}>Confirm</button>
            {passkeysAvailable() && <button type="button" onClick={() => void passkey()} disabled={busy}>Use a passkey</button>}
            <button type="button" onClick={() => onDone(false)} disabled={busy}>Cancel</button>
          </div>
        </form>
      </div>
    </div>
  );
}
