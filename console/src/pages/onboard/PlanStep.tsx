import { useEffect, useState, type ReactNode } from "react";
import { api } from "../../api/client";
import type { FileItem, FileLocation, NetworkItem, Plan, PlanItem, PlanRecommendation } from "../../api/types";
import { Field } from "../../components/Field";
import { useSaving, useStepFocus } from "../setup/stepKit";
import { apiMessage } from "./words";

/** One editor row per plan item; the kind says which fields it has. */
type Row = { kind: "network"; item: NetworkItem; on: boolean } | { kind: "file"; item: FileItem; on: boolean };
type RowError = { title?: string; text?: string; filename?: string };
type Errors = Record<string, RowError>;
type NetworkRow = Extract<Row, { kind: "network" }>;
type FileRow = Extract<Row, { kind: "file" }>;
const isNetwork = (r: Row): r is NetworkRow => r.kind === "network";
const isFile = (r: Row): r is FileRow => r.kind === "file";
/** Where focus goes after the rows change: into a new row, or back to the add button after a removal. */
type Focus = { to: "title"; id: string } | { to: "add" } | null;
const MAX_ITEMS = 20;
// What is said about who ordered the items: nothing for the template, so the step reads the same without AI.
const ADVISER: Record<PlanRecommendation["source"], string> = { template: "", ai: " The order was suggested by AI; check it before saving." };
/** Where each recommended item stands (1 is first) and why. */
type Advice = Record<string, { rank: number; reason: string }>;

/** The rows in the recommended order; rows the recommendation does not name keep their order, after the rest. */
export function reorder<T extends { item: { id: string } }>(rows: T[], ids: string[]): T[] {
  const place = new Map(ids.map((id, n) => [id, n]));
  const at = (r: T) => place.get(r.item.id) ?? ids.length;
  return rows.map((r, n) => ({ r, n })).sort((a, b) => at(a.r) - at(b.r) || a.n - b.n).map((x) => x.r);
}

const GROUPS: { audience: PlanItem["audience"]; title: string; hint: string }[] = [
  { audience: "restricted", title: "Restricted documents", hint: "Look like internal documents." },
  { audience: "public", title: "Public documents", hint: "Look like documents meant for anyone." },
];
const LOCATIONS: { value: FileLocation; label: string }[] = [
  { value: "documents", label: "Public Documents" },
  { value: "shared", label: "Shared folder" },
];
const locationLabel = (l: FileLocation) => LOCATIONS.find((x) => x.value === l)?.label ?? l;
const RESERVED = new Set(["CON", "PRN", "AUX", "NUL", ...Array.from({ length: 9 }, (_, i) => `COM${i + 1}`), ...Array.from({ length: 9 }, (_, i) => `LPT${i + 1}`)]);

/** The server's file name rules, so a bad name is refused before the request. */
export function fileNameProblem(name: string): string | undefined {
  if (!name) return "Enter a file name.";
  if (!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$/.test(name)) return "Use 1 to 80 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit.";
  if (name.includes("..")) return "A file name must not contain two dots in a row.";
  if (/[. ]$/.test(name)) return "A file name must not end in a dot or space.";
  if (RESERVED.has(name.split(".")[0].replace(/ +$/, "").toUpperCase())) return "This name is reserved on Windows.";
  return undefined;
}

const rowOf = (item: PlanItem): Row => (item.surface === "endpoint" ? { kind: "file", item: { ...item }, on: true } : { kind: "network", item: { ...item }, on: true });
const rowsOf = (items: PlanItem[]): Row[] => items.map(rowOf);
const fileKey = (i: FileItem) => `${i.location}/${i.filename.toLowerCase()}`;
const nextId = (rows: Row[]) => {
  const taken = new Set(rows.map((r) => r.item.id));
  let n = 1;
  while (taken.has(`file-${n}`)) n++;
  return `file-${n}`;
};

/** One decoy as a line: in or out, what it is called and where it stands. Its words open under it. */
function PlanItemRow({ open, off, include, title, place, where, children }: { open: boolean; off: boolean; include: ReactNode; title: string; place: string; where?: string; children: ReactNode }) {
  return (
    <div className={off ? "plan-row off" : "plan-row"}>
      {include}
      <details open={open || undefined}>
        <summary><span>{title}</span> <code>{place}</code>{where && <span className="muted small"> in {where}</span>}</summary>
        {children}
      </details>
    </div>
  );
}

/** The plan as returned by the API, editable by title and text, with decoy files that can be added; removing an item leaves it out of the saved plan. */
export function PlanStep({ slug, plan, template, onSaved, onBack }: { slug: string; plan: Plan; template: PlanItem[] | null; onSaved: (plan: Plan) => void; onBack: () => void }) {
  const [rows, setRows] = useState<Row[]>(() => rowsOf(plan.items));
  const [errors, setErrors] = useState<Errors>({});
  const [form, setForm] = useState<string | null>(null);
  const [focus, setFocus] = useState<Focus>(null);
  const [added, setAdded] = useState<string | null>(null);
  const [advice, setAdvice] = useState<Advice | null>(null);
  const [adviser, setAdviser] = useState<PlanRecommendation["source"]>("template");
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  const edit = (id: string, fn: (r: Row) => Row) => setRows((cur) => cur.map((r) => (r.item.id === id ? fn(r) : r)));
  const setOn = (id: string, on: boolean) => edit(id, (r) => ({ ...r, on }));
  // title and text exist on both kinds, so the patch keeps either kind valid.
  const setWords = (id: string, patch: { title: string } | { text: string }) => edit(id, (r) => ({ ...r, item: { ...r.item, ...patch } }) as Row);
  const setFile = (id: string, patch: Partial<Pick<FileItem, "filename" | "location" | "audience">>) => edit(id, (r) => (r.kind === "file" ? { ...r, item: { ...r.item, ...patch } } : r));
  const addFile = () => {
    const id = nextId(rows);
    setRows([...rows, { kind: "file", on: true, item: { id, surface: "endpoint", title: "", text: "", audience: "public", filename: "", location: "documents" } }]);
    setAdded(id);
    setFocus({ to: "title", id });
  };
  const dropFile = (id: string) => {
    setRows(rows.filter((r) => r.item.id !== id));
    setFocus({ to: "add" });
  };
  useEffect(() => {
    if (!focus) return;
    const target = focus.to === "add" ? root.current?.querySelector<HTMLElement>("[data-add]") : root.current?.querySelector<HTMLElement>(`[data-title="${focus.id}"]`);
    target?.focus();
    setFocus(null);
  }, [focus, root]);

  function reset() {
    setRows(rowsOf(template ?? plan.items));
    setAdvice(null);
    setErrors({});
    setForm(null);
  }

  async function recommend() {
    await run(async () => {
      setForm(null);
      try {
        const answer = await api<PlanRecommendation>("POST", `/clients/${encodeURIComponent(slug)}/plan/recommend`);
        setRows((cur) => reorder(cur, answer.items.map((i) => i.id)));
        setAdviser(answer.source);
        setAdvice(Object.fromEntries(answer.items.map((i, n) => [i.id, { rank: n + 1, reason: i.reason }])));
      } catch (e) {
        setForm(apiMessage(e, "The order could not be recommended."));
        problem();
      }
    });
  }

  async function save() {
    await run(async () => {
      const kept = rows.filter((r) => r.on);
      const found: Errors = {};
      const seen = new Set<string>();
      for (const r of kept) {
        const { item } = r;
        const e: RowError = {};
        if (!item.title.trim()) e.title = "Enter a title.";
        else if (item.title.length > 120) e.title = "Use at most 120 characters.";
        if (!item.text.trim()) e.text = "Enter the document text.";
        else if (item.text.length > 8192) e.text = "Use at most 8,192 characters.";
        if (r.kind === "file") {
          e.filename = fileNameProblem(r.item.filename);
          if (!e.filename) {
            const key = fileKey(r.item);
            if (seen.has(key)) e.filename = "Another file in this location has this name.";
            seen.add(key);
          }
        }
        if (e.title || e.text || e.filename) found[item.id] = e;
      }
      setErrors(found);
      setForm(null);
      if (!kept.length) {
        setForm("Keep at least one item in the plan.");
        return problem();
      }
      if (Object.keys(found).length) return problem();
      try {
        const saved = await api<Plan>("PUT", `/clients/${encodeURIComponent(slug)}/plan`, { items: kept.map((r) => r.item) });
        onSaved(saved);
      } catch (e) {
        const said = apiMessage(e, "The plan could not be saved.");
        setForm(/larger than/i.test(said) ? "The plan is too large: it can hold at most 100,000 characters in all. Shorten some of the text or remove items." : said);
        problem();
      }
    });
  }

  const words = ({ item, on }: Row) => (
    <>
      <Field label={`Title of ${item.id}`} error={on ? errors[item.id]?.title : undefined}>
        {(id) => <input id={id} value={item.title} disabled={!on} data-title={item.id} onChange={(e) => setWords(item.id, { title: e.target.value })} aria-invalid={on && errors[item.id]?.title ? true : undefined} />}
      </Field>
      <Field label={`Text of ${item.id}`} error={on ? errors[item.id]?.text : undefined}>
        {(id) => <textarea id={id} rows={5} value={item.text} disabled={!on} onChange={(e) => setWords(item.id, { text: e.target.value })} aria-invalid={on && errors[item.id]?.text ? true : undefined} />}
      </Field>
    </>
  );
  const include = ({ item, on }: Row) => (
    <>
      <label className="check">
        <input type="checkbox" checked={on} onChange={(e) => setOn(item.id, e.target.checked)} /><span className="sr"> Include {item.id}</span>
      </label>
    </>
  );

  const reason = ({ item }: Row) => advice?.[item.id] && <p className="muted" data-advice={item.id}>Recommended {advice[item.id].rank} of {Object.keys(advice).length}: {advice[item.id].reason}</p>;

  const included = rows.filter((r) => r.on).length;
  const files = rows.filter(isFile).filter((r) => r.item.location !== "profile"); // Profile edits are managed under Breadcrumbs.
  const full = rows.length >= MAX_ITEMS;
  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Review the decoys</h2>
      <p className="muted">
        {plan.saved ? "These are the saved decoys." : "These are suggested for the industry."} {included} of {rows.length} included. Untick one to leave it out, or open it to change its words. Machines already installed keep what they have until you apply the plan to them, on the client's Decoys tab.
      </p>
      <p>
        <button type="button" onClick={recommend} disabled={busy}>Recommend order</button>{" "}
        {advice && <span role="status" className="muted">The items are in the recommended order, each with its reason.{ADVISER[adviser]}</span>}
      </p>
      <section>
        <h3>Network decoys</h3>
        {GROUPS.map((g) => {
          const group = rows.filter(isNetwork).filter((r) => r.item.audience === g.audience);
          if (!group.length) return null;
          return (
            <div key={g.audience}>
              <h4>{g.title}</h4>
              <p className="muted">{g.hint}</p>
              {group.map((r) => (
                <PlanItemRow key={r.item.id} open={!!errors[r.item.id]} off={!r.on} include={include(r)} title={r.item.title} place={r.item.path}>
                  {reason(r)}
                  {words(r)}
                </PlanItemRow>
              ))}
            </div>
          );
        })}
      </section>
      <section>
        <h3>Decoy files</h3>
        <p className="muted">Files the agent places on each machine it runs on. They look like documents; opening one raises a finding.</p>
        {files.map((r) => {
          const { item, on } = r;
          const err = on ? errors[item.id]?.filename : undefined;
          return (
            <PlanItemRow key={item.id} open={!!errors[item.id] || item.id === added} off={!on} include={include(r)} title={item.title || "New decoy file"} place={item.filename || "no name yet"} where={locationLabel(item.location)}>
              {reason(r)}
                  {words(r)}
              <Field label={`File name of ${item.id}`} error={err}>
                {(id) => <input id={id} value={item.filename} disabled={!on} onChange={(e) => setFile(item.id, { filename: e.target.value })} aria-invalid={err ? true : undefined} />}
              </Field>
              <Field label={`Location of ${item.id}`}>
                {(id) => (
                  <select id={id} value={item.location} disabled={!on} onChange={(e) => setFile(item.id, { location: e.target.value as FileLocation })}>
                    {LOCATIONS.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
                  </select>
                )}
              </Field>
              <Field label={`Audience of ${item.id}`}>
                {(id) => (
                  <select id={id} value={item.audience} disabled={!on} onChange={(e) => setFile(item.id, { audience: e.target.value as FileItem["audience"] })}>
                    <option value="restricted">Restricted</option>
                    <option value="public">Public</option>
                  </select>
                )}
              </Field>
              <button type="button" className="danger" onClick={() => dropFile(item.id)} disabled={busy}>Remove {item.id}</button>
            </PlanItemRow>
          );
        })}
        <button type="button" data-add onClick={addFile} disabled={busy || full}>Add a decoy file</button>
        {full && <p className="muted">A plan holds at most {MAX_ITEMS} items. Remove one to add another.</p>}
      </section>
      {form && <p role="alert" className="fail" tabIndex={-1} data-problem>{form}</p>}
      <div className="actions">
        <button type="button" onClick={onBack} disabled={busy}>Back</button>
        <button type="button" onClick={reset} disabled={busy}>{template ? "Reset to suggested" : "Discard changes"}</button>
        <button type="button" className="primary" onClick={save} disabled={busy}>Save the decoys</button>
      </div>
    </div>
  );
}
