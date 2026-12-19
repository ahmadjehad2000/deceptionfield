import { useState } from "react";
import type { Org } from "../../api/types";
import { Field } from "../../components/Field";
import { useSaving, useStepFocus } from "./stepKit";

type Kind = "none" | "email" | "slack" | "teams" | "webhook";
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function problemWith(kind: Kind, target: string): string | null {
  if (kind === "none") return null;
  const value = target.trim();
  if (!value) return kind === "email" ? "Enter an email address." : "Enter an https:// URL.";
  if (value.length > 500) return "Use at most 500 characters.";
  if (kind === "email") return EMAIL.test(value) ? null : "Enter one email address.";
  try {
    return new URL(value).protocol === "https:" ? null : "Use an https:// URL.";
  } catch {
    return "Use an https:// URL.";
  }
}

export function AlertStep({ org, save, onNext, onBack }: { org: Org; save: (patch: Record<string, unknown>) => Promise<string | null>; onNext: () => void; onBack: () => void }) {
  const [kind, setKind] = useState<Kind>(org.alert_channel?.type ?? "none");
  const [target, setTarget] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  async function next() {
    await run(async () => {
      const found = problemWith(kind, target);
      setError(found);
      setForm(null);
      if (found) return problem();
      if (kind === "none" && !org.alert_channel) return onNext();
      const failure = await save({ alert_channel: kind === "none" ? null : { type: kind, target: target.trim() } });
      if (failure) {
        setForm(failure);
        return problem();
      }
      setTarget("");
      onNext();
    });
  }

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Where should alerts go?</h2>
      <p className="muted">Alerts are not delivered yet; the channel is stored for when they are.</p>
      {org.alert_channel && (
        <p>
          A channel is saved ({org.alert_channel.type}, {org.alert_channel.target_hint}). Enter a new target to replace it, or skip. Choose None yet and Next to clear it.
        </p>
      )}
      <Field label="Channel type">
        {(id) => (
          <select id={id} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            <option value="none">None yet</option>
            <option value="email">Email</option>
            <option value="slack">Slack</option>
            <option value="teams">Teams</option>
            <option value="webhook">Webhook</option>
          </select>
        )}
      </Field>
      {kind !== "none" && (
        <Field label={kind === "email" ? "Target email" : "Target URL"} error={error ?? undefined}>
          {(id) => <input id={id} value={target} onChange={(e) => setTarget(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />}
        </Field>
      )}
      {form && <p role="alert" className="fail" tabIndex={-1} data-problem>{form}</p>}
      <div className="actions">
        <button type="button" onClick={onBack} disabled={busy}>Back</button>
        <button type="button" onClick={onNext} disabled={busy}>Skip for now</button>
        <button type="button" className="primary" onClick={next} disabled={busy}>Next</button>
      </div>
    </div>
  );
}
