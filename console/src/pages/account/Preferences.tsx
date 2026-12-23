import { useState, type FormEvent } from "react";
import { ApiError } from "../../api/client";
import type { Me, Preferences as Values } from "../../api/types";
import { Field } from "../../components/Field";
import { useSession } from "../../session";
import { zoneKnown } from "../../time";

export const DEFAULTS: Values = { timezone: "", clock: "auto", times: "relative", start: "clients", hide_update: "" };
const here = () => Intl.DateTimeFormat().resolvedOptions().timeZone;
const zones = (): string[] => {
  const known = typeof Intl.supportedValuesOf === "function" ? Intl.supportedValuesOf("timeZone") : [];
  return ["UTC", ...known.filter((z) => z !== "UTC")];
};
const STARTS: [Values["start"], string, (me: Me) => boolean][] = [
  ["clients", "Clients", () => true],
  ["incidents", "Incidents", () => true],
  ["sources", "Sources", () => true],
  ["operations", "Operations", (me) => Object.keys(me.sites).length > 0],
];

/** How this moment reads with the choices as they stand, saved or not. */
function sample(v: Values, now = new Date()): string {
  return now.toLocaleString(undefined, {
    dateStyle: "medium", timeStyle: "short", ...(v.timezone && zoneKnown(v.timezone) ? { timeZone: v.timezone } : {}),
    ...(v.clock === "auto" ? {} : { hourCycle: v.clock === "12" ? ("h12" as const) : ("h23" as const) }),
  });
}

/** How the console looks to this person alone: times, and the page they start on. */
export function Preferences() {
  const { me, prefer } = useSession();
  const saved = { ...DEFAULTS, ...me?.preferences };
  const [draft, setDraft] = useState<Values>(saved);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fields = ["timezone", "clock", "times", "start"] as const;
  const changed = fields.filter((k) => draft[k] !== saved[k]);
  const set = (patch: Partial<Values>) => { setDraft({ ...draft, ...patch }); setNote(""); };
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!changed.length) return;
    setBusy(true);
    setError("");
    try {
      await prefer(Object.fromEntries(changed.map((k) => [k, draft[k]])));
      setNote("Saved.");
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "Your settings could not be saved.");
    } finally {
      setBusy(false);
    }
  }
  const missing = draft.timezone !== "" && !zoneKnown(draft.timezone);
  return (
    <form onSubmit={save} className="panel-grid">
      <section>
        <h2>Dates and times</h2>
        <Field label="Time zone" hint={missing ? `This browser does not know ${draft.timezone}, so it uses its own zone.` : "For every time in the console. Records, reports and exports stay in UTC."}>
          {(id) => (
            <select id={id} value={draft.timezone} onChange={(e) => set({ timezone: e.target.value })}>
              <option value="">This browser's ({here()})</option>
              {missing && <option value={draft.timezone}>{draft.timezone}</option>}
              {zones().map((z) => <option key={z} value={z}>{z.replaceAll("_", " ")}</option>)}
            </select>
          )}
        </Field>
        <Field label="Clock">
          {(id) => (
            <select id={id} value={draft.clock} onChange={(e) => set({ clock: e.target.value as Values["clock"] })}>
              <option value="auto">As your language has it</option>
              <option value="24">24 hours (14:05)</option>
              <option value="12">12 hours (2:05 PM)</option>
            </select>
          )}
        </Field>
        <Field label="Recent times" hint="The exact time is always in the tooltip.">
          {(id) => (
            <select id={id} value={draft.times} onChange={(e) => set({ times: e.target.value as Values["times"] })}>
              <option value="relative">How long ago (3 h ago)</option>
              <option value="exact">Date and time</option>
            </select>
          )}
        </Field>
        <p className="muted">Now: <strong>{sample(draft)}</strong></p>
      </section>
      {me && !me.portal && (
        <section>
          <h2>Start page</h2>
          <Field label="Open after signing in" hint="A link you were sent still opens what it links to.">
            {(id) => (
              <select id={id} value={draft.start} onChange={(e) => set({ start: e.target.value as Values["start"] })}>
                {STARTS.filter(([, , may]) => may(me)).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            )}
          </Field>
        </section>
      )}
      <div className="span plain">
        {error && <p role="alert" className="fail">{error}</p>}
        <button type="submit" className={changed.length ? "primary" : "quiet"} disabled={busy || !changed.length}>Save</button>{" "}
        <span role="status" className="muted">{note}</span>
      </div>
    </form>
  );
}
