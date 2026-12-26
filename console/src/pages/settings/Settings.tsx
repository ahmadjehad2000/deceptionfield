import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import { useSession } from "../../session";
import { usePageTitle } from "../../title";
import { useDraft } from "../../useDraft";
import { useLoad } from "../../useLoad";
import { AiProviderChoice } from "../AiSettings";
import { People } from "./People";
import { Reachability } from "./Reachability";
import { Feeds } from "./Feeds";
import { Health } from "./Health";
import { Approvals } from "./Approvals";
import { AgentUpdates } from "./AgentUpdates";
import { listText, mapText, readAddresses, readList, readMap, Typed, TypedSecret } from "./typed";

export type FieldSpec = { name: string; kind: string; required: boolean; default: unknown; choices: string[] };
export type Form =
  | { shape: "typed"; types: Record<string, FieldSpec[]>; extra: FieldSpec[] }
  | { shape: "single" | "named"; fields: FieldSpec[] }
  | { shape: "addresses" }
  | { shape: "readonly" };
export type KeyView = {
  key: string; label: string; kind: string; help: string; choices: string[]; low: number | null; high: number | null;
  value: unknown; source: "host" | "console" | "default"; editable: boolean; restart: string; tab: string;
  /** What applies, where that is more than the value set (built-in proxies, host names from the public address). */
  effective?: string[] | null;
  /** While manager.toml pins the key: the console value it hides, which applies again once the pin goes. */
  shadowed?: { value?: unknown; set?: boolean } | null;
};
export type SectionView = {
  name: string; label: string; tab: string; source: "host" | "console" | "default"; editable: boolean; named: boolean;
  value: Record<string, unknown>; form: Form;
  /** Entries saved here that do not apply, because manager.toml has the table. */
  hidden?: string[];
};
type Loaded = { tabs: { id: string; label: string }[]; keys: KeyView[]; sections: SectionView[] };
type Item = Record<string, unknown>;

const SOURCE: Record<KeyView["source"], string> = { host: "Set in manager.toml", console: "Set here", default: "Default" };
const shownValue = (value: unknown) => (Array.isArray(value) ? value.join(", ") || "none" : typeof value === "boolean" ? (value ? "on" : "off") : String(value ?? "none"));
const problem = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);
// A field as people read it: a secret file is just its secret, and short names are spelled out (UI-174). The
// manager names fields the same way in its errors (destconfig.FIELD_LABELS).
const WORDS: Record<string, string> = { url: "URL", ca: "CA certificate", dce: "DCE", dcr: "DCR", api: "API" };
const label = (name: string) => {
  const bare = name.replace(/_file$/, "");
  return WORDS[bare] ?? bare.replace(/[_.]/g, " ").replace(/^./, (c) => c.toUpperCase());
};

/** A label inside a sentence: its first letter small, but not that of an acronym ("TAXII", "AI"). */
const lower = (text: string) => (/^[A-Z][a-z ]/.test(text) ? text[0].toLowerCase() + text.slice(1) : text);

/** Install settings, for MSSP admins: every value the manager reads at run time, by tab. */
export function Settings() {
  const { me } = useSession();
  if (me?.org_role !== "mssp_admin") return <Navigate to="/" replace />;
  return <SettingsPage />;
}

function SettingsPage() {
  usePageTitle("Settings");
  const { result, reload } = useLoad<Loaded>("/settings");
  // The last answer stays: a reload that fails after a save must not take the page, and what is typed in it, away.
  const [shown, setShown] = useState<Loaded | null>(null);
  if (result.state === "ready" && result.data !== shown) setShown(result.data);
  const loaded = result.state === "ready" ? result.data : shown;
  const [params, setParams] = useSearchParams();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  if (!loaded && result.state === "loading") return <p role="status">Loading</p>;
  if (!loaded) return <p role="alert" className="fail">The settings could not be loaded.</p>;
  const { tabs, keys, sections } = loaded;
  const tab = tabs.find((t) => t.id === params.get("tab"))?.id ?? tabs[0].id;
  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>Settings</h1>
      <p className="lede">
        Everything the manager reads while it runs. A value set in <code>manager.toml</code> wins and is shown here, locked; remove it there to manage it here.
        Secrets are stored encrypted and never shown again. Every change is in the audit log.
      </p>
      <div className="side-layout">
      <div role="tablist" aria-label="Settings" aria-orientation="vertical" className="side-tabs">
        {grouped(tabs).map(([group, members]) => (
          <div key={group} role="presentation" className="side-group">
            <p className="side-head" aria-hidden="true">{group}</p>
            {members.map((t) => (
              <button key={t.id} type="button" role="tab" aria-selected={t.id === tab} className={t.id === tab ? "active" : undefined}
                onClick={() => setParams(t.id === tabs[0].id ? {} : { tab: t.id }, { replace: true })}>{t.label}</button>
            ))}
          </div>
        ))}
      </div>
      <div role="tabpanel" aria-label={tabs.find((t) => t.id === tab)?.label}>
        <h2 className="side-title">{tabs.find((t) => t.id === tab)?.label}</h2>
        {tab === "ai" && (
          <section aria-labelledby="ai-choice"><h2 id="ai-choice">Provider in use</h2><AiProviderChoice /></section>
        )}
        {tab === "organization" && <p className="muted">Its name, colours and logo are under <Link to="/account?tab=branding">your settings, Branding</Link>.</p>}
        {tab === "maintenance" && <Health />}
        {tab === "agents" && <AgentUpdates />}
        {keys.filter((k) => k.tab === tab).length > 0 && (
          <dl className="setting-list">
            {keys.filter((k) => k.tab === tab).map((k) => <KeyRow key={k.key} view={k} reload={reload} />)}
          </dl>
        )}
        {sections.filter((s) => s.tab === tab).map((s) => <SectionEditor key={s.name} view={s} reload={reload} />)}
        {tab === "signin" && <People />}
        {tab === "reachability" && <Reachability />}
        {tab === "intel" && <Feeds />}
        {tab === "approvals" && <Approvals />}
      </div>
      </div>
    </div>
  );
}

// The tabs by what they are about. One this list does not know (a newer manager) stands under the last.
const GROUPS: [string, string[]][] = [
  ["This install", ["organization", "signin", "approvals", "reachability", "maintenance"]],
  ["Decoys", ["capture", "fetch", "ai", "agents"]],
  ["What you know of a source", ["enrich", "intel", "cloud"]],
  ["What goes out", ["destinations", "reports"]],
];
function grouped<T extends { id: string }>(tabs: T[]): [string, T[]][] {
  const known = new Set(GROUPS.flatMap(([, ids]) => ids));
  return GROUPS.map(([name, ids], n): [string, T[]] => [name, [
    ...ids.flatMap((id) => tabs.filter((t) => t.id === id)), ...(n === GROUPS.length - 1 ? tabs.filter((t) => !known.has(t.id)) : []),
  ]]).filter(([, members]) => members.length > 0);
}

function KeyRow({ view, reload }: { view: KeyView; reload: () => void }) {
  const [draft, setDraft, settled] = useDraft<unknown>(view.value, (value) => (view.kind === "secret" ? "" : view.kind === "list" ? listText(value) : value));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const id = `setting-${view.key.replace(/\W/g, "-")}`;

  async function send(method: "PUT" | "DELETE", value?: unknown) {
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      if (method === "PUT") await api("PUT", `/settings/keys/${encodeURIComponent(view.key)}`, { value });
      else await api("DELETE", `/settings/keys/${encodeURIComponent(view.key)}`);
      setSaved(true);
      settled();
      reload();
    } catch (e) {
      setError(problem(e, "The setting could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  async function upload(file: File | undefined) {
    if (!file) return;
    const data = await new Promise<string>((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(",", 2)[1] ?? "");
      reader.readAsDataURL(file);
    });
    await send("PUT", { name: file.name, data });
  }

  const locked = !view.editable;
  let control;
  if (view.kind === "bool") {
    control = <input id={id} type="checkbox" checked={Boolean(draft)} disabled={locked || busy} onChange={(e) => send("PUT", e.target.checked)} />;
  } else if (view.kind === "choice") {
    control = (
      <select id={id} value={String(draft ?? "")} disabled={locked || busy} onChange={(e) => send("PUT", e.target.value)}>
        {view.choices.map((c) => <option key={c} value={c}>{c}</option>)}
      </select>
    );
  } else if (view.kind === "file") {
    const name = (view.value as { name?: string } | null)?.name;
    control = (
      <span className="inline-field">
        <span>{name ?? "None"}</span>
        {!locked && <input id={id} type="file" accept=".ttf,font/ttf" disabled={busy} onChange={(e) => upload(e.target.files?.[0])} />}
      </span>
    );
  } else if (view.kind === "certificate") {
    control = (
      <form className="inline-field certificate" onSubmit={(e) => { e.preventDefault(); send("PUT", String(draft ?? "")); }}>
        <textarea id={id} rows={4} spellCheck={false} className="mono" value={String(draft ?? "")} disabled={locked || busy}
          placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => setDraft(e.target.value)} />
        {!locked && <button type="submit" className={String(draft ?? "") !== String(view.value ?? "") ? undefined : "quiet"} disabled={busy}>Save</button>}
      </form>
    );
  } else if (view.kind === "path") {
    control = <code id={id}>{String(view.value ?? "")}</code>;
  } else {
    const isList = view.kind === "list";
    const isSecret = view.kind === "secret";
    const text = String(draft ?? "");  // Of a list too: it is read when it is saved.
    const stored = isSecret ? "" : isList ? listText(view.value) : String(view.value ?? "");
    const changed = text !== stored;
    control = (
      <form className="inline-field" noValidate onSubmit={(e) => {
        e.preventDefault();
        const value = view.kind === "int" ? Number(text) : isList ? (readList(text).length ? readList(text) : null) : text;
        // The same inline alert as the manager's refusals, not the browser's bubble (UI-139).
        if (view.kind === "int" && (!Number.isInteger(value) || (view.low !== null && (value as number) < view.low) || (view.high !== null && (value as number) > view.high))) {
          setSaved(false);
          setError(`Use a whole number${view.low !== null && view.high !== null ? ` from ${view.low} to ${view.high}` : ""}.`);
          return;
        }
        send("PUT", value);
      }}>
        <input id={id} type={isSecret ? "password" : view.kind === "int" ? "number" : "text"} value={text} disabled={locked || busy}
          min={view.low ?? undefined} max={view.high ?? undefined} autoComplete="off"
          placeholder={isSecret ? ((view.value as { set?: boolean })?.set ? "Stored; type to replace" : "Not set") : undefined}
          onChange={(e) => setDraft(e.target.value)} />
        {/* Orange only once there is something to save: a page of ten settings is not ten calls to act. */}
        {!locked && <button type="submit" className={changed ? undefined : "quiet"} disabled={busy}>Save</button>}
      </form>
    );
  }
  return (
    <div className="setting">
      <dt><label htmlFor={id}>{view.label}</label></dt>
      <dd>
        {control}
        <span className={`badge is-tag small source-${view.source}`}>{SOURCE[view.source]}</span>
        {view.source === "console" && !locked && <button type="button" className="link-button small" disabled={busy} onClick={() => send("DELETE")}>Reset</button>}
        {view.help && <p className="muted small">{view.help}{view.restart ? ` Applies after the ${view.restart} restarts.` : ""}</p>}
        {Array.isArray(view.effective) && <p className="muted small">In effect: {view.effective.length ? view.effective.join(", ") : "none"}</p>}
        {view.shadowed && (
          <p className="muted small">
            A value set here earlier ({view.shadowed.set ? "a stored secret" : shownValue(view.shadowed.value)}) applies again if manager.toml stops setting this.{" "}
            <button type="button" className="link-button small" disabled={busy} onClick={() => send("DELETE")}>Drop it</button>
          </p>
        )}
        {saved && <span role="status" className="ok small">Saved</span>}
        {error && <p role="alert" className="fail small">{error}</p>}
      </dd>
    </div>
  );
}

/** One section of manager.toml as a form: named entries of a type (providers, connectors, profiles), a single block
 * (single sign-on), or addresses per site. */
export function SectionEditor({ view, reload }: { view: SectionView; reload: () => void }) {
  const [draft, setDraft, settled] = useDraft<Record<string, unknown>>(view.value);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const locked = !view.editable;

  const form = view.form;
  const fieldsOf = (item: Item): FieldSpec[] =>
    form.shape === "named" || form.shape === "single" ? form.fields : form.shape === "typed" ? [...(form.types[String(item.type)] ?? []), ...form.extra] : [];

  async function save() {
    setError("");
    setSaved(false);
    let next: Record<string, unknown>;
    try {
      next = form.shape === "single" ? readFields(fieldsOf(draft), draft)
        : Object.fromEntries(Object.entries(draft).map(([name, item]) => [name,
          form.shape === "addresses" ? (item instanceof Typed ? readAddresses(item.text) : item) : readFields(fieldsOf(item as Item), item as Item, `${name}, `)]));
    } catch (e) {
      setError((e as Error).message);
      return;
    }
    setBusy(true);
    try {
      await api("PUT", `/settings/sections/${view.name}`, { value: next });
      setSaved(true);
      settled();
      reload();
    } catch (e) {
      setError(problem(e, "The section could not be saved."));
    } finally {
      setBusy(false);
    }
  }

  let body;
  if (form.shape === "single") {
    body = <Fields fields={form.fields} item={draft} locked={locked} onChange={setDraft} prefix={view.name} />;
  } else if (form.shape === "addresses") {
    body = <Entries value={draft} locked={locked} onChange={setDraft} prefix={view.name} entryLabel="Site"
      render={(item, change, id) => {
        const value = item as unknown;  // Addresses, or in manager.toml the name of a file of them (C9).
        if (typeof value === "string") return <p>The addresses in <code>{value}</code>, beside manager.toml on the host.</p>;
        return (
          <div className="field">
            <label htmlFor={id}>Addresses, one per line</label>
            <textarea id={id} rows={3} disabled={locked} spellCheck={false} value={value instanceof Typed ? value.text : Array.isArray(value) ? value.join("\n") : ""}
              onChange={(e) => change(new Typed(e.target.value) as unknown as Item)} />
          </div>
        );
      }} blank={() => [] as unknown as Item} />;
  } else if (form.shape === "readonly") {
    body = <pre className="block">{JSON.stringify(view.value, null, 2)}</pre>;
  } else {
    body = <Entries value={draft} locked={locked} onChange={setDraft} prefix={view.name} entryLabel="Name"
      blank={() => (form.shape === "typed" ? { type: Object.keys(form.types)[0] } : {})}
      render={(item, change, id) => (
        <>
          {form.shape === "typed" && (
            <div className="field">
              <label htmlFor={`${id}-type`}>Type</label>
              <select id={`${id}-type`} value={String(item.type ?? "")} disabled={locked} onChange={(e) => change({ type: e.target.value })}>
                {Object.keys(form.types).map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          )}
          <Fields fields={fieldsOf(item)} item={item} locked={locked} onChange={change} prefix={id} />
        </>
      )} />;
  }
  return (
    <section className="settings-section" aria-labelledby={`section-${view.name}`}>
      <h2 id={`section-${view.name}`}>{view.label} <span className={`badge is-tag small source-${view.source}`}>{SOURCE[view.source]}</span></h2>
      {locked && view.source === "host" && <p className="muted small">Set in manager.toml: remove the table there to manage it here.</p>}
      {(view.hidden?.length ?? 0) > 0 && (
        <p className="note"><strong>Saved here, but not in use: {view.hidden!.join(", ")}.</strong> While manager.toml has a table for this, only what stands there applies. Take that table out of the file and restart the manager and the workers, or add these to it.</p>
      )}
      {body}
      {!locked && (
        <div className="actions">
          <button type="button" className="primary" disabled={busy} onClick={() => void save()}>Save {lower(view.label)}</button>
          {view.source === "console" && (
            <button type="button" disabled={busy} onClick={async () => {
              setBusy(true);
              try { await api("DELETE", `/settings/sections/${view.name}`); settled(); reload(); } catch (e) { setError(problem(e, "Could not reset.")); } finally { setBusy(false); }
            }}>Reset</button>
          )}
        </div>
      )}
      {saved && <p role="status" className="ok small">Saved</p>}
      {error && <p role="alert" className="fail small">{error}</p>}
    </section>
  );
}

function Entries({ value, locked, onChange, prefix, entryLabel, render, blank }: {
  value: Record<string, unknown>; locked: boolean; onChange: (v: Record<string, unknown>) => void; prefix: string; entryLabel: string;
  render: (item: Item, change: (item: Item) => void, id: string) => ReactNode; blank: () => Item;
}) {
  const [name, setName] = useState("");
  const names = Object.keys(value);
  return (
    <div className="entries">
      {names.length === 0 && <p className="muted">None yet.</p>}
      {names.map((n) => {
        const id = `${prefix}-${n}`.replace(/\W/g, "-");
        return (
          <fieldset key={n} className="entry">
            <legend>{n}</legend>
            {render(value[n] as Item, (item) => onChange({ ...value, [n]: item }), id)}
            {!locked && <button type="button" className="link-button small danger-text" onClick={() => { const next = { ...value }; delete next[n]; onChange(next); }}>Remove {n}</button>}
          </fieldset>
        );
      })}
      {!locked && (
        <form className="inline-field" onSubmit={(e) => {
          e.preventDefault();
          const clean = name.trim();
          if (!clean || clean in value) return;
          onChange({ ...value, [clean]: blank() });
          setName("");
        }}>
          <label htmlFor={`${prefix}-new`}>{entryLabel}</label>
          <input id={`${prefix}-new`} value={name} onChange={(e) => setName(e.target.value)} pattern="[A-Za-z0-9_.\-]{1,64}" />
          <button type="submit" className="quiet">Add</button>
        </form>
      )}
    </div>
  );
}

/** An entry's fields as they are sent: lists and maps read from what was typed. Throws a sentence naming the field. */
function readFields(fields: FieldSpec[], item: Item, where = ""): Item {
  const out: Item = {};
  for (const [name, value] of Object.entries(item)) {
    if (value instanceof TypedSecret) {
      out[name] = { secret: value.text };
      continue;
    }
    if (!(value instanceof Typed)) {
      out[name] = value;
      continue;
    }
    if (fields.find((f) => f.name === name)?.kind === "map") {
      let read: Record<string, string>;
      try {
        read = readMap(value.text);
      } catch (e) {
        throw new Error(`${where}${label(name)}: ${(e as Error).message}`);
      }
      if (Object.keys(read).length) out[name] = read;
    } else {
      const read = readList(value.text);
      if (read.length) out[name] = read;
    }
  }
  return out;
}

function Fields({ fields, item, locked, onChange, prefix }: { fields: FieldSpec[]; item: Item; locked: boolean; onChange: (item: Item) => void; prefix: string }) {
  return (
    <div className="setting-fields">
      {fields.filter((f) => f.kind !== "const").map((f) => {
        const id = `${prefix}-${f.name}`.replace(/\W/g, "-");
        const current = item[f.name];
        const set = (v: unknown) => {
          const next = { ...item };
          if (v === "" || v === undefined || (Array.isArray(v) && v.length === 0)) delete next[f.name];
          else next[f.name] = v;
          onChange(next);
        };
        let input;
        if (f.kind === "bool") {
          input = <input id={id} type="checkbox" disabled={locked} checked={Boolean(current ?? f.default)} onChange={(e) => set(e.target.checked)} />;
        } else if (f.kind === "secret" || f.kind === "certificate") {
          // What was there before anything was typed: a secret typed and taken back leaves the stored one.
          const was = current instanceof TypedSecret ? current.was : current;
          const stored = typeof was === "string" && was.startsWith("db:");
          const typed = current instanceof TypedSecret ? current.text : "";
          const change = (text: string) => set(text ? new TypedSecret(text, was) : was);
          input = f.kind === "certificate" ? (
            <textarea id={id} rows={4} spellCheck={false} className="mono" disabled={locked} value={typed}
              placeholder={stored ? "Stored; paste another to replace it" : typeof was === "string" ? `Host file ${was}` : "-----BEGIN CERTIFICATE-----"}
              onChange={(e) => change(e.target.value)} />
          ) : <input id={id} type="password" autoComplete="off" disabled={locked} value={typed}
            placeholder={stored ? "Stored; type to replace" : typeof was === "string" ? `Host file ${was}` : "Not set"}
            onChange={(e) => change(e.target.value)} />;
        } else if (f.kind === "list") {
          input = <input id={id} disabled={locked} value={listText(current)} onChange={(e) => set(new Typed(e.target.value))} />;
        } else if (f.kind === "map") {
          input = <textarea id={id} rows={3} disabled={locked} placeholder="key = value, one per line"
            value={mapText(current)} onChange={(e) => set(new Typed(e.target.value))} />;
        } else if (f.kind === "choice") {
          input = <select id={id} disabled={locked} value={String(current ?? f.default ?? "")} onChange={(e) => set(e.target.value)}>
            {f.choices.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>;
        } else {
          input = <input id={id} type={f.kind === "int" ? "number" : "text"} disabled={locked} value={String(current ?? "")}
            placeholder={f.default !== null && f.default !== undefined ? String(f.default) : undefined}
            onChange={(e) => set(f.kind === "int" ? (e.target.value === "" ? "" : Number(e.target.value)) : e.target.value)} />;
        }
        return (
          <div className="field" key={f.name}>
            <label htmlFor={id}>{label(f.name)}{f.required ? "" : " (optional)"}</label>
            {input}
          </div>
        );
      })}
    </div>
  );
}
