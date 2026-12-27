import { ClientFrame } from "../components/ClientFrame";
import { useCallback, useEffect, useReducer, useRef, useState, type Dispatch } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { Client, Destination, DestinationIn, DestinationProbe, DestinationProfile, DestinationScope, NoticeEvent, Severity } from "../api/types";
import { Field } from "../components/Field";
import { editorReducer, type Draft, type EditorEvent, type EditorState } from "../destination/editor";
import { draftOf, EVENT, FIELDS, isNoticeType, newDraft, NOTICE_EVENTS, problems, SEVERITIES, TEST_ALERTS, toOptions, TYPE, typeDefaults } from "../destination/fields";
import { Routing } from "../destination/Routing";
import { useSession } from "../session";
import { useLoad, type Loaded } from "../useLoad";
import { Badge } from "../components/Badge";
import { Table } from "../components/Table";
import { SEVERITY } from "../labels";
import { Time } from "../time";
import { usePageTitle } from "../title";
import { useSaving } from "./setup/stepKit";

const POLL_MS = 2000; // A test is run by the worker: its result is read from the list until it arrives.
const POLLS = 15;

/** A refusal in words: the server's sentence, or the fields a validation error names. */
function words(e: unknown, fallback: string): string {
  if (!(e instanceof ApiError)) return fallback;
  if (typeof e.detail === "string") return e.detail;
  if (Array.isArray(e.detail)) {
    const parts = e.detail.map((p: { loc?: unknown[]; msg?: unknown }) => (typeof p?.msg === "string" ? `${Array.isArray(p.loc) && p.loc.length ? `${p.loc[p.loc.length - 1]}: ` : ""}${p.msg}` : "")).filter(Boolean);
    if (parts.length) return parts.join("; ");
  }
  return fallback;
}

type Test = { step: "waiting" | "done" | "failed"; text: string };

/** What a destination is sent, in a few words: the lowest severity and, when it is not every client, how many. */
function sends(d: Destination): string {
  const filter = d.options.filter ?? {};
  const floor = filter.min_severity && filter.min_severity !== "low" ? `${SEVERITY[filter.min_severity]} and above` : "Every severity";
  const only = filter.clients?.length ?? 0;
  return only ? `${floor}, ${only} ${only === 1 ? "client" : "clients"}` : floor;
}

/** /destinations (the organization's) and /clients/:slug/destinations (one client's, with its routing). */
export function Destinations() {
  const { slug } = useParams();
  return <Page key={slug ?? "org"} client={slug} />;
}

function Page({ client }: { client?: string }) {
  const { me } = useSession();
  const scope: DestinationScope = client ? "client" : "org";
  const isOrgAdmin = me?.org_role === "mssp_admin";
  const canEdit = isOrgAdmin || (!!client && me?.clients[client] === "client_admin");
  const path = client ? `/destinations?client=${encodeURIComponent(client)}` : "/destinations";
  const [rows, setRows] = useState<Loaded<Destination[]>>({ state: "loading" });
  const profiles = useLoad<DestinationProfile[]>(canEdit ? `/destination-profiles?scope=${scope}${client ? `&client=${encodeURIComponent(client)}` : ""}` : null);
  const [editor, dispatch] = useReducer(editorReducer, { step: "idle" } as EditorState);
  const [tests, setTests] = useState<Record<string, Test>>({});
  const live = useRef(true);
  const heading = useRef<HTMLHeadingElement>(null);

  const mine = useCallback((all: Destination[]) => all.filter((d) => d.scope === scope && (scope === "org" || d.client === client) && isNoticeType(d.type)), [scope, client]);
  /** Fetch the list again without blanking the one on screen. */
  const refresh = useCallback(async () => {
    const all = mine(await api<Destination[]>("GET", path));
    if (live.current) setRows({ state: "ready", data: all });
    return all;
  }, [path, mine]);

  useEffect(() => {
    live.current = true;
    heading.current?.focus();
    refresh().catch((e) => live.current && setRows({ state: "error", status: e instanceof ApiError ? e.status : null, message: words(e, "Destinations could not be loaded.") }));
    return () => {
      live.current = false;
    };
  }, [refresh]);

  async function sendTest(d: Destination) {
    const note = (test: Test) => live.current && setTests((t) => ({ ...t, [d.name]: test }));
    note({ step: "waiting", text: "Sending a test" });
    let probe: DestinationProbe;
    try {
      probe = (await api<{ probe: DestinationProbe }>("POST", `/destinations/${d.id}/probe`)).probe;
    } catch (e) {
      note({ step: "failed", text: words(e, "The test could not be requested.") });
      return;
    }
    for (let n = 0; !probe.completed && n < POLLS && live.current; n++) {
      await new Promise((r) => setTimeout(r, POLL_MS));
      const seen = (await refresh().catch(() => [])).find((x) => x.name === d.name)?.last_probe;
      if (seen && seen.id === probe.id) probe = seen;
    }
    note(probe.completed ? { step: "done", text: probe.result } : { step: "failed", text: "The test is queued; the worker has not run it yet. Reload this page to see its result." });
  }

  // Only for the name in the heading; the slug stands in until it arrives or if it cannot be read.
  const named = useLoad<Client>(client ? `/clients/${encodeURIComponent(client)}` : null);
  const clientName = client && named.result.state === "ready" ? named.result.data.name : client;
  usePageTitle(client ? `Destinations for ${clientName}` : "Destinations");
  const editing = editor.step !== "idle";
  const profileList = profiles.result.state === "ready" ? profiles.result.data.filter((p) => isNoticeType(p.type)) : [];

  const page = (
    <>
      {!client && <h1 ref={heading} tabIndex={-1}>Destinations</h1>}
      <p className="lede">
        {client
          ? "Where this client's incident notices go, besides the organization's destinations."
          : "Where incident notices go for every client: chat, paging, email, webhooks, SIEM and ticketing."}
      </p>

      <section>
        <h2>{client ? "Client destinations" : "Organization destinations"}</h2>
        {rows.state === "loading" && <p role="status">Loading</p>}
        {rows.state === "error" && <p role="alert" className="fail">{rows.status === 404 ? "This client could not be found." : rows.status === 403 ? "You do not have permission to see these destinations." : rows.message}</p>}
        {rows.state === "ready" &&
          (rows.data.length ? (
            <Table label="Destinations">
              <thead>
                <tr><th>Name</th><th>Type</th><th>Profile</th><th>Sends</th><th>Status</th><th>Last test</th>{canEdit && <th><span className="sr">Actions</span></th>}</tr>
              </thead>
              <tbody>
                {rows.data.map((d) => {
                  const test = tests[d.name];
                  return (
                    <tr key={d.name}>
                      <td><Link to={`/destinations/${d.id}${client ? `?client=${encodeURIComponent(client)}` : ""}`} aria-label={`Delivery log for ${d.name}`}>{d.name}</Link></td>
                      <td>{TYPE[d.type]}</td>
                      <td>{d.profile}</td>
                      <td>{sends(d)}</td>
                      <td>{d.enabled ? <Badge tone="ok">Enabled</Badge> : <Badge tone="muted">Disabled</Badge>}</td>
                      <td>
                        {test ? (
                          <span role={test.step === "failed" ? "alert" : "status"} className={test.step === "failed" ? "fail" : undefined}>{test.text}</span>
                        ) : d.last_probe ? (
                          d.last_probe.completed ? (
                            <>
                              {d.last_probe.result} <span className="muted">· <Time at={d.last_probe.completed} />{d.last_probe.revision !== undefined && d.last_probe.revision !== d.id ? " · before the last change" : ""}</span>
                            </>
                          ) : "Waiting for the worker"
                        ) : (
                          <span className="muted">Never tested</span>
                        )}
                      </td>
                      {canEdit && (
                        <td className="row-actions">
                          <button type="button" disabled={editing} aria-label={`Edit ${d.name}`} onClick={() => dispatch({ type: "edit", draft: draftOf(d) })}>Edit</button>
                          <button type="button" disabled={!d.enabled || test?.step === "waiting"} aria-label={`Send test to ${d.name}`} aria-describedby={TEST_ALERTS.includes(d.type) ? "test-alert-note" : undefined} onClick={() => void sendTest(d)}>Send test</button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          ) : (
            <p className="muted">{client ? "This client has no destinations of its own. Its incidents still reach the organization's destinations, as the routing below says." : "No destinations yet. Until one is added, incidents are only shown in this console."}</p>
          ))}
        {canEdit && rows.state === "ready" && rows.data.some((d) => TEST_ALERTS.includes(d.type)) && (
          <p id="test-alert-note" className="muted">A test to {[...new Set(rows.data.filter((d) => TEST_ALERTS.includes(d.type)).map((d) => TYPE[d.type]))].join(" or ")} creates a real alert there, resolved straight after.</p>
        )}

        {canEdit && !editing && rows.state === "ready" && (
          <div className="actions">
            <button type="button" className="primary" onClick={() => dispatch({ type: "edit", draft: newDraft() })}>Add a destination</button>
          </div>
        )}
        {!canEdit && rows.state === "ready" && <p className="muted">{client ? "Only a client admin or an organization admin can change these." : "Only an organization admin can change these."}</p>}
        {editor.step !== "idle" && (
          <Editor state={editor} dispatch={dispatch} scope={scope} client={client ?? null} profiles={profileList} profilesState={profiles.result.state} refresh={refresh} />
        )}
      </section>

      {client && <Routing slug={client} canEdit={isOrgAdmin} />}
    </>
  );
  return client ? <ClientFrame slug={client} name={clientName ?? client} tab="destinations" heading={heading}>{page}</ClientFrame> : page;
}

function Editor({ state, dispatch, scope, client, profiles, profilesState, refresh }: {
  state: Exclude<EditorState, { step: "idle" }>;
  dispatch: Dispatch<EditorEvent>;
  scope: DestinationScope;
  client: string | null;
  profiles: DestinationProfile[];
  profilesState: "loading" | "ready" | "error";
  refresh: () => Promise<unknown>;
}) {
  const { me } = useSession();
  const { draft } = state;
  const isNew = draft.previous === 0;
  const saving = state.step === "saving";
  const { run } = useSaving();
  const title = useRef<HTMLHeadingElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  const message = state.step === "failed" ? state.message : "";
  useEffect(() => title.current?.focus(), []);
  useEffect(() => {
    if (message) alert.current?.focus();
  }, [message]);

  const change = (patch: Partial<Draft>) => dispatch({ type: "change", patch });
  const setValue = (key: string, value: string | boolean) => change({ values: { ...draft.values, [key]: value } });
  // An existing destination keeps its type: only profiles of that type can replace its profile.
  const choices = isNew ? profiles : profiles.filter((p) => p.type === draft.type);
  const listed = choices.some((p) => p.name === draft.profile);

  function pickProfile(name: string) {
    const chosen = profiles.find((p) => p.name === name);
    if (!chosen) change({ profile: "", type: "", events: [], values: {} });
    else if (chosen.type === draft.type) change({ profile: name });
    else change({ profile: name, ...typeDefaults(chosen.type) });
  }

  async function save() {
    await run(async () => {
      dispatch({ type: "save" });
      const found = problems(draft);
      if (found.length) {
        dispatch({ type: "failed", message: found.join(" ") });
        return;
      }
      const body: DestinationIn = { scope, client, name: draft.name.trim(), profile: draft.profile, options: toOptions(draft), enabled: draft.enabled, previous: draft.previous };
      try {
        await api<Destination>("POST", "/destinations", body);
      } catch (e) {
        const fallback = e instanceof ApiError && e.status === 409 ? "This destination changed while you were editing it, or its name is already used. Cancel and edit it again." : "The destination could not be saved.";
        dispatch({ type: "failed", message: words(e, fallback) });
        if (e instanceof ApiError && e.status === 409) void refresh().catch(() => {}); // Show what is there now; the draft stays.
        return;
      }
      await refresh().catch(() => {});
      dispatch({ type: "saved" });
    });
  }

  return (
    <form
      className="confirm"
      aria-label={isNew ? "New destination" : `Edit ${draft.name}`}
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <h3 ref={title} tabIndex={-1}>{isNew ? "New destination" : `Edit ${draft.name}`}</h3>
      {message && <p ref={alert} tabIndex={-1} role="alert" className="fail">{message}</p>}
      <fieldset className="plain" disabled={saving}>
        <legend>Destination</legend>
        <Field label="Name" hint={isNew ? "A lowercase letter, then lowercase letters, digits and hyphens. It cannot be changed later." : undefined}>
          {(id) => <input id={id} value={draft.name} readOnly={!isNew} maxLength={50} onChange={(e) => change({ name: e.target.value })} />}
        </Field>
        <Field label="Profile" hint="A profile holds the endpoint and its secret. An MSSP admin approves profiles in Settings, Destinations (or the host in manager.toml).">
          {(id) => (
            <select id={id} value={draft.profile} onChange={(e) => pickProfile(e.target.value)}>
              {isNew && <option value="">Choose a profile</option>}
              {!isNew && !listed && <option value={draft.profile}>{draft.profile}</option>}
              {choices.map((p) => <option key={p.name} value={p.name}>{p.name} ({TYPE[p.type]})</option>)}
            </select>
          )}
        </Field>
        {profilesState === "loading" && <p role="status">Loading profiles</p>}
        {profilesState === "error" && <p role="alert" className="fail">Profiles could not be loaded.</p>}
        {profilesState === "ready" && isNew && profiles.length === 0 && (
          <p className="muted">
            No profile is approved for these destinations yet.{" "}
            {me?.org_role === "mssp_admin" ? <Link to="/settings?tab=destinations">Add one in Settings, Destinations.</Link> : "An MSSP admin adds profiles in Settings."}
          </p>
        )}

        {draft.type && (
          <>
            {FIELDS[draft.type].map((f) =>
              f.kind === "checkbox" ? (
                <label key={f.key} className="check">
                  <input type="checkbox" checked={draft.values[f.key] === true} onChange={(e) => setValue(f.key, e.target.checked)} /> {f.label}
                </label>
              ) : (
                <Field key={f.key} label={f.label} hint={f.hint}>
                  {(id) => <input id={id} inputMode={f.kind === "number" ? "numeric" : undefined} required={f.required} value={String(draft.values[f.key] ?? "")} onChange={(e) => setValue(f.key, e.target.value)} />}
                </Field>
              ),
            )}
            <Field label="Minimum severity">
              {(id) => (
                <select id={id} value={draft.min_severity} onChange={(e) => change({ min_severity: e.target.value as Severity })}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY[s]}</option>)}
                </select>
              )}
            </Field>
            <fieldset>
              <legend>Send when an incident is</legend>
              {NOTICE_EVENTS.map((ev: NoticeEvent) => (
                <label key={ev} className="check">
                  <input type="checkbox" checked={draft.events.includes(ev)} onChange={(e) => change({ events: e.target.checked ? [...draft.events, ev] : draft.events.filter((x) => x !== ev) })} /> {EVENT[ev]}
                </label>
              ))}
            </fieldset>
            {scope === "org" && (
              <Field label="Only these clients" hint="Client identifiers separated by commas. A client's identifier is the last part of its page address, such as acme-dental. Empty means every client.">
                {(id) => <input id={id} value={draft.clients} onChange={(e) => change({ clients: e.target.value })} />}
              </Field>
            )}
            <label className="check">
              <input type="checkbox" checked={draft.enabled} onChange={(e) => change({ enabled: e.target.checked })} /> Enabled
            </label>
            {!draft.enabled && <p className="muted">Nothing is sent to it any more, also not what waits already. You can send that again from its deliveries once it is on.</p>}
          </>
        )}
      </fieldset>
      <div className="actions">
        <button type="submit" disabled={saving}>Save destination</button>
        <button type="button" disabled={saving} onClick={() => dispatch({ type: "cancel" })}>Cancel</button>
        {saving && <span role="status">Saving</span>}
      </div>
    </form>
  );
}
