import { useEffect, useReducer, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { Canary, CanaryForm, CanaryKind, CanaryList, CanaryResponse, Connector } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import { useLoad } from "../../useLoad";
import { bodyOf, EMPTY, FORM, HAS_FORM, KIND, KIND_FIELDS, KIND_GROUPS, KIND_HELP, problemOf, READER, withKind, type Draft, type FieldSpec } from "./canaryKinds";
import { AdKitDownloads, Plant } from "./Tripwires";

export { withKind, type Draft };

const when = (iso: string) => new Date(iso).toLocaleString();
const words = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);
const STATE = { active: "Active", disabled: "Disabled" } as const;

export type CreateState = { kind: "draft" } | { kind: "creating" } | { kind: "created"; token: Canary } | { kind: "failed"; message: string };
export type CreateEvent = { type: "submit" } | { type: "resolved"; token: Canary } | { type: "rejected"; message: string } | { type: "reset" };

/** Events the current state does not allow leave it as it was. */
export function createReducer(s: CreateState, e: CreateEvent): CreateState {
  switch (e.type) {
    case "submit":
      return s.kind === "draft" || s.kind === "failed" ? { kind: "creating" } : s;
    case "resolved":
      return s.kind === "creating" ? { kind: "created", token: e.token } : s;
    case "rejected":
      return s.kind === "creating" ? { kind: "failed", message: e.message } : s;
    case "reset":
      return s.kind === "created" || s.kind === "failed" ? { kind: "draft" } : s;
  }
}

/** Disable and Enable share one flow, so only one row is saving at a time. */
export type RowAction = { step: "idle" } | { step: "saving"; id: number } | { step: "failed"; id: number; message: string };

/** Hits older than the listed ones; each listed hit stands for itself plus the later hits folded into it. */
const unseen = (t: Canary) => t.hits - t.recent.slice(0, 5).reduce((n, h) => n + 1 + h.folded, 0);

/** `connectors` is the client's cloud connectors once known; with them a token nothing would read is pointed out. */
export function CanariesSection({ slug, canAct, sites, connectors = null }: { slug: string; canAct: boolean; sites: string[]; connectors?: Connector[] | null }) {
  const base = `/clients/${encodeURIComponent(slug)}/canaries`;
  // Canary tokens are for client admins; a viewer never asks for them.
  const list = useLoad<CanaryList>(canAct ? base : null);
  const [create, dispatch] = useReducer(createReducer, { kind: "draft" } as CreateState);
  const [draft, setDraft] = useState<Draft>({ kind: "url", site: sites[0] ?? "", label: "", response: "gif", form: "runbook", ...EMPTY });
  const [row, setRow] = useState<RowAction>({ step: "idle" });
  const createAlert = useRef<HTMLParagraphElement>(null);
  const rowAlert = useRef<HTMLParagraphElement>(null);
  const labelInput = useRef<HTMLInputElement>(null);
  const refocus = useRef<number | null>(null);
  const ready = list.result.state === "ready";

  useEffect(() => {
    if (create.kind === "failed") createAlert.current?.focus();
  }, [create]);
  useEffect(() => {
    if (row.step === "failed") rowAlert.current?.focus();
  }, [row]);
  useEffect(() => {
    // After a Disable or Enable the same button is now the opposite action; keep focus on that row.
    if (ready && refocus.current !== null) {
      document.querySelector<HTMLElement>(`[data-canary-action="${refocus.current}"]`)?.focus();
      refocus.current = null;
    }
  }, [ready, list.result]);

  if (!canAct) return null;

  const zone = list.result.state === "ready" ? list.result.data.dns_zone : null;
  const busy = create.kind === "creating";
  const site = draft.site || sites[0] || "";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !site) return;
    dispatch({ type: "submit" });
    const problem = problemOf(draft);
    if (problem) return dispatch({ type: "rejected", message: problem });
    try {
      const token = await api<Canary>("POST", base, bodyOf(draft, site));
      dispatch({ type: "resolved", token });
      list.reload();
    } catch (err) {
      dispatch({ type: "rejected", message: words(err, "The token could not be created.") });
    }
  }
  function another() {
    dispatch({ type: "reset" });
    setDraft((d) => ({ ...d, ...EMPTY, label: "" }));
    setTimeout(() => labelInput.current?.focus(), 0);
  }
  async function move(t: Canary, verb: "disable" | "enable") {
    if (row.step === "saving") return;
    setRow({ step: "saving", id: t.id });
    try {
      await api<Canary>("POST", `/canaries/${t.id}/${verb}`);
    } catch (err) {
      setRow({ step: "failed", id: t.id, message: words(err, `The token could not be ${verb}d.`) });
      return;
    }
    setRow({ step: "idle" });
    refocus.current = t.id;
    list.reload();
  }

  const showForm = create.kind !== "created";
  const errorId = "canary-create-error";
  const reader = READER[draft.kind];
  // Said only once the connectors are known: a cloud or Entra token nothing reads would never fire.
  const unread = reader !== null && connectors !== null && !connectors.some((c) => c.type === reader && c.state !== "disabled");

  function field(f: FieldSpec) {
    const id = `canary-${f.name}`;
    const shared = {
      id,
      value: draft[f.name],
      placeholder: f.placeholder,
      "aria-describedby": `${id}-hint`,
      "aria-required": f.required,
      spellCheck: false,
      autoComplete: "off",
      onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setDraft({ ...draft, [f.name]: e.target.value }),
    };
    return (
      <div className="field" key={`${draft.kind}-${f.name}`}>
        <label htmlFor={id}>{f.label}{f.required ? "" : " (optional)"}</label>
        {f.input === "textarea" ? <textarea {...shared} rows={4} /> : <input {...shared} type={f.input} />}
        <p id={`${id}-hint`} className="muted">{f.hint}</p>
      </div>
    );
  }

  return (
    <section>
      <h2>Canary tokens</h2>
      <p className="muted">
        {list.result.state === "ready" &&
          (zone ? (
            `DNS tokens use ${zone}`
          ) : (
            <>DNS tokens need a delegated zone. Set DF_CANARY_DNS_ZONE to a delegated subdomain, see docs/canaries.md in the Deceptionfield repository.</>
          ))}
      </p>

      {showForm && (
        <form onSubmit={submit} aria-describedby={create.kind === "failed" ? errorId : undefined}>
          <div className="field">
            <label htmlFor="canary-kind">Kind</label>
            <select id="canary-kind" value={draft.kind} onChange={(e) => setDraft(withKind(draft, e.target.value as CanaryKind))}>
              {KIND_GROUPS.map((g) => (
                <optgroup key={g.label} label={g.label}>
                  {g.kinds.map((k) => <option key={k} value={k} disabled={k === "dns" && !zone}>{KIND[k]}</option>)}
                </optgroup>
              ))}
            </select>
            {KIND_HELP[draft.kind] && <p className="muted">{KIND_HELP[draft.kind]}</p>}
            {unread && <p className="tone-warn">No {reader === "aws" ? "AWS" : reader === "azure" ? "Azure" : "GCP"} connector reads this client's logs yet, so this token cannot fire until one is configured on the manager host.</p>}
          </div>
          <div className="field">
            <label htmlFor="canary-site">Site</label>
            <select id="canary-site" value={site} onChange={(e) => setDraft({ ...draft, site: e.target.value })}>
              {sites.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="canary-label">Label</label>
            <input id="canary-label" ref={labelInput} value={draft.label} maxLength={80} aria-invalid={create.kind === "failed"} aria-describedby={create.kind === "failed" ? errorId : undefined} onChange={(e) => setDraft({ ...draft, label: e.target.value })} />
          </div>
          {draft.kind === "url" && (
            <div className="field">
              <label htmlFor="canary-answer">Answer</label>
              <select id="canary-answer" value={draft.response ?? "gif"} onChange={(e) => setDraft({ ...draft, response: e.target.value as CanaryResponse })}>
                <option value="gif">A one pixel image</option>
                <option value="notfound">Not found</option>
              </select>
            </div>
          )}
          {KIND_FIELDS[draft.kind].map(field)}
          {HAS_FORM[draft.kind] && (
            <div className="field">
              <label htmlFor="canary-form">Form</label>
              <select id="canary-form" value={draft.form} onChange={(e) => setDraft({ ...draft, form: e.target.value as CanaryForm })}>
                {(Object.keys(FORM) as CanaryForm[]).map((f) => <option key={f} value={f}>{FORM[f]}</option>)}
              </select>
            </div>
          )}
          <button type="submit" aria-disabled={busy || !site}>Create token</button>
          {busy && <p role="status">Creating</p>}
          {create.kind === "failed" && <p id={errorId} ref={createAlert} tabIndex={-1} role="alert" className="fail">{create.message}</p>}
        </form>
      )}

      {create.kind === "created" && (
        <div>
          <p>Token created. Plant it where an intruder would look. It is shown in the table below as well.</p>
          {create.token.lure.plant ? (
            <>
              <Plant token={create.token} focusOnMount />
              {create.token.kind === "ad_user" && <p className="muted">Its two scripts are on the token's row below, under What to plant.</p>}
            </>
          ) : create.token.trigger ? (
            <CopyBox label={create.token.kind === "dns" ? "Plant this hostname" : "Plant this link"} value={create.token.trigger} rows={1} focusOnMount />
          ) : (
            <p className="muted">This token has no address yet because no DNS zone is set.</p>
          )}
          <button type="button" onClick={another}>Create another</button>
        </div>
      )}

      {list.result.state === "loading" && <p role="status">Loading</p>}
      {list.result.state === "error" && <p role="alert" className="fail">Canary tokens could not be loaded.</p>}
      {list.result.state === "ready" &&
        (list.result.data.items.length ? (
          <table aria-label="Canary tokens">
            <thead>
              <tr><th>Label</th><th>Kind</th><th>Site</th><th>State</th><th>Hits</th><th>Last hit</th><th>Recent hits</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {list.result.data.items.map((t) => (
                <tr key={t.id}>
                  <td>{t.label}</td>
                  <td>
                    {KIND[t.kind]}
                    {t.match && <div className="muted"><code>{t.match}</code></div>}
                  </td>
                  <td>{t.site}</td>
                  <td>{STATE[t.state]}</td>
                  <td>{t.hits}</td>
                  <td>{t.last_hit ? when(t.last_hit) : "Never"}</td>
                  <td>
                    {t.recent.length > 0 && (
                      <ul>
                        {t.recent.slice(0, 5).map((h, i) => (
                          <li key={`${h.at}-${i}`}>
                            {when(h.at)} from {h.source}
                            {h.folded > 0 && ` (+${h.folded} folded)`}
                            {h.preview && ` (link preview by ${h.preview})`}
                            {h.finding !== null && <> <a href={`/?q=RF-${h.finding}#inspector`}>RF-{h.finding}</a></>}
                          </li>
                        ))}
                      </ul>
                    )}
                    {unseen(t) > 0 && <span className="muted">+{unseen(t)} more</span>}
                  </td>
                  <td>
                    <button type="button" data-canary-action={t.id} aria-disabled={row.step === "saving"} aria-label={`${t.state === "active" ? "Disable" : "Enable"} ${t.label}`} onClick={() => move(t, t.state === "active" ? "disable" : "enable")}>
                      {t.state === "active" ? "Disable" : "Enable"}
                    </button>
                    {row.step === "failed" && row.id === t.id && <p ref={rowAlert} tabIndex={-1} role="alert" className="fail">{row.message}</p>}
                    {t.lure.plant && (
                      <details>
                        <summary>What to plant</summary>
                        <Plant token={t} />
                        {t.kind === "ad_user" && <AdKitDownloads token={t} />}
                      </details>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="muted">No canary tokens yet.</p>
        ))}
    </section>
  );
}
