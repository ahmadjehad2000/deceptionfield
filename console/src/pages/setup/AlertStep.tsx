import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { Org } from "../../api/types";
import { Field } from "../../components/Field";
import { useSaving, useStepFocus } from "./stepKit";

type Kind = "none" | "slack" | "teams" | "other";
type Section = { name: string; editable: boolean; value: Record<string, unknown> | null };
const LABEL = { slack: "Slack", teams: "Microsoft Teams" } as const;

function problemWith(kind: Kind, url: string): string | null {
  if (kind !== "slack" && kind !== "teams") return null;
  const value = url.trim();
  if (!value) return "Paste the channel's incoming webhook URL.";
  if (value.length > 500) return "Use at most 500 characters.";
  try {
    return new URL(value).protocol === "https:" ? null : "Use an https:// URL.";
  } catch {
    return "Use an https:// URL.";
  }
}

/** Alerts go out through destinations (UI-023): for Slack or Teams, whose webhook URL is all a destination needs,
 * this step makes the profile and an organization destination that every client's incidents reach; anything else
 * is set under Settings and Destinations. Nothing is stored that is not delivered. */
export function AlertStep({ org, save, onNext, onBack }: { org: Org; save: (patch: Record<string, unknown>) => Promise<string | null>; onNext: () => void; onBack: () => void }) {
  const [kind, setKind] = useState<Kind>("none");
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  async function create(type: "slack" | "teams") {
    const settings = await api<{ sections: Section[] }>("GET", "/settings");
    const section = settings.sections.find((s) => s.name === "destination_profiles");
    if (!section?.editable) throw new Error("Destination profiles are set in manager.toml on this install: add one there, then a destination under Destinations.");
    const current = section.value ?? {};
    let name = `alerts-${type}`;
    for (let n = 2; name in current; n++) name = `alerts-${type}-${n}`;
    await api("PUT", "/settings/sections/destination_profiles", { value: { ...current, [name]: { type, url_file: { secret: url.trim() } } } });
    await api("POST", "/destinations", { scope: "org", name, profile: name, options: {}, enabled: true, previous: 0 });
    // A channel stored by an earlier version was never delivered to: the destination takes its place.
    if (org.alert_channel) await save({ alert_channel: null });
  }

  async function next() {
    await run(async () => {
      const found = problemWith(kind, url);
      setError(found);
      setForm(null);
      if (found) return problem();
      if (kind === "slack" || kind === "teams") {
        try {
          await create(kind);
        } catch (e) {
          setForm(e instanceof ApiError && typeof e.detail === "string" ? e.detail : e instanceof Error && !(e instanceof ApiError) ? e.message : "The destination could not be made. Try again, or set it up later under Destinations.");
          return problem();
        }
        setUrl("");
      }
      onNext();
    });
  }

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Where should alerts go?</h2>
      <p className="muted">Incidents are sent to destinations. Add a Slack or Teams channel here; it gets every client's incidents. Email, a SIEM, paging and PSA tickets are set up under Settings and Destinations.</p>
      <Field label="Send alerts to">
        {(id) => (
          <select id={id} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            <option value="none">Nowhere yet</option>
            <option value="slack">A Slack channel</option>
            <option value="teams">A Microsoft Teams channel</option>
            <option value="other">Something else</option>
          </select>
        )}
      </Field>
      {(kind === "slack" || kind === "teams") && (
        <Field label={`${LABEL[kind]} incoming webhook URL`} error={error ?? undefined}>
          {(id) => <input id={id} value={url} onChange={(e) => setUrl(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />}
        </Field>
      )}
      {(kind === "slack" || kind === "teams") && <p className="muted small">The URL is stored encrypted, as a secret. You can send a test from the destination's page afterwards.</p>}
      {kind === "other" && (
        <p>
          Add a destination profile under <Link to="/settings?tab=destinations">Settings, Destinations</Link>, then the destination under <Link to="/destinations">Destinations</Link>. Finish setup first; both stay in the menu.
        </p>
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
