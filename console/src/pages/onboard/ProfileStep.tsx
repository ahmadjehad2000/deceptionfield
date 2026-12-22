import { useState } from "react";
import { api } from "../../api/client";
import type { Client, Industry, Profile, Size, Surface } from "../../api/types";
import { Field } from "../../components/Field";
import { useSaving, useStepFocus } from "../setup/stepKit";
import { apiMessage, deriveSlug, SLUG_PATTERN } from "./words";

const INDUSTRIES: [Industry, string][] = [
  ["healthcare", "Healthcare"],
  ["finance", "Finance"],
  ["legal", "Legal"],
  ["manufacturing", "Manufacturing"],
  ["education", "Education"],
  ["technology", "Technology"],
  ["other", "Other"],
];
const SIZES: Size[] = ["1-10", "11-50", "51-250", "251+"];
const SURFACES: [Surface, string][] = [
  ["windows-ad", "Windows Active Directory"],
  ["m365", "Microsoft 365"],
  ["google-workspace", "Google Workspace"],
  ["aws", "AWS"],
  ["azure", "Azure"],
  ["gcp", "Google Cloud"],
  ["rmm", "An RMM"],
  ["ai-tools", "AI tools"],
];

interface Errors {
  name?: string;
  slug?: string;
  industry?: string;
  size?: string;
}

/** Creates the client with its profile, or (for a client without one) saves the profile. */
export function ProfileStep({ client, initial, planSaved, single, onCreated, onSaved }: { client: Client | null; initial: Profile | null; planSaved: boolean; single: boolean; onCreated: (slug: string) => void; onSaved: (profile: Profile) => void }) {
  const creating = client === null;
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [slugEdited, setSlugEdited] = useState(false);
  const [slugOpen, setSlugOpen] = useState(false);
  const [industry, setIndustry] = useState<Industry | "">(initial?.industry ?? "");
  const [size, setSize] = useState<Size | "">(initial?.size ?? "");
  const [environment, setEnvironment] = useState<Surface[]>(initial?.environment ?? []);
  const [replies, setReplies] = useState(true);
  const [errors, setErrors] = useState<Errors>({});
  const [form, setForm] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();
  const what = single ? "protected environment" : "client";

  function changeName(value: string) {
    setName(value);
    if (!slugEdited) setSlug(deriveSlug(value));
  }
  const toggle = (s: Surface) => setEnvironment((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]));

  async function save() {
    await run(async () => {
      const found: Errors = {};
      if (creating) {
        if (!name.trim()) found.name = "Enter a name.";
        else if (name.trim().length > 120) found.name = "Use at most 120 characters.";
        if (!SLUG_PATTERN.test(slug)) found.slug = "Use lowercase letters, digits and hyphens, starting with a letter, at most 50 characters.";
      }
      if (!industry) found.industry = "Choose an industry.";
      if (!size) found.size = "Choose a size.";
      setErrors(found);
      if (found.slug) setSlugOpen(true);
      setForm(null);
      if (Object.keys(found).length) return problem();
      const profile = { industry, size, environment: SURFACES.map(([s]) => s).filter((s) => environment.includes(s)) };
      try {
        if (creating) {
          await api("POST", "/clients", { slug, name: name.trim(), profile });
          if (!replies) await api("PUT", `/clients/${encodeURIComponent(slug)}/llm-replies`, { on: false });
          onCreated(slug);
        } else {
          onSaved(await api<Profile>("PUT", `/clients/${encodeURIComponent(client.slug)}/profile`, profile));
        }
      } catch (e) {
        setSlugOpen(true); // The name it was made from may be taken: show what can be changed.
        setForm(apiMessage(e, `The ${what} could not be saved.`));
        problem();
      }
    });
  }

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>{single ? "Describe the protected environment" : "Describe the client"}</h2>
      <p className="muted">
        {planSaved ? "The decoy plan is already saved. Changing the profile does not change the saved plan." : "The industry chooses the decoys to start with. Everything but the identifier can be changed later."}
      </p>
      {creating ? (
        <>
          <Field label="Name" error={errors.name}>
            {(id) => <input id={id} value={name} onChange={(e) => changeName(e.target.value)} autoComplete="off" aria-invalid={errors.name ? true : undefined} />}
          </Field>
          {/* Made from the name, and right as it is for most: a line to read, not a field to fill. */}
          {slugOpen || (name.trim() !== "" && slug === "") ? (
            <Field label="Identifier" hint="A short name made from the name above, used in site and sensor names and in addresses. It cannot be changed later." error={errors.slug}>
              {(id) => (
                <input
                  id={id}
                  value={slug}
                  onChange={(e) => {
                    setSlug(e.target.value);
                    setSlugEdited(true);
                  }}
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={errors.slug ? true : undefined}
                />
              )}
            </Field>
          ) : slug && (
            <p className="muted small">Identifier <code>{slug}</code>, used in sensor names and addresses. <button type="button" className="link-button" onClick={() => setSlugOpen(true)}>Change identifier</button></p>
          )}
        </>
      ) : (
        <p><strong>{client.name}</strong></p>
      )}
      <div className="form-grid">
      <Field label="Industry" error={errors.industry}>
        {(id) => (
          <select id={id} value={industry} onChange={(e) => setIndustry(e.target.value as Industry)} aria-invalid={errors.industry ? true : undefined}>
            <option value="">Choose</option>
            {INDUSTRIES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        )}
      </Field>
      <Field label="Size" hint="Number of people" error={errors.size}>
        {(id) => (
          <select id={id} value={size} onChange={(e) => setSize(e.target.value as Size)} aria-invalid={errors.size ? true : undefined}>
            <option value="">Choose</option>
            {SIZES.map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
        )}
      </Field>
      </div>
      <fieldset className="chip-choice">
        <legend>What they use <span className="muted">(optional)</span></legend>
        {SURFACES.map(([value, label]) => (
          <label key={value} className="check">
            <input type="checkbox" checked={environment.includes(value)} onChange={() => toggle(value)} /> {label}
          </label>
        ))}
      </fieldset>
      {creating && (
        <details className="more">
        <summary>Decoy replies: {replies ? "allowed" : "off"}</summary>
        <label className="check">
          <input type="checkbox" checked={replies} onChange={(e) => setReplies(e.target.checked)} /> Decoys may answer with a
          self-hosted model (Settings, AI). Never a hosted one. Only with research capture.
        </label>
        </details>
      )}
      {form && <p role="alert" className="fail" tabIndex={-1} data-problem>{form}</p>}
      <div className="actions">
        <button type="button" className="primary" onClick={save} disabled={busy}>{creating ? "Add client" : "Save profile"}</button>
      </div>
    </div>
  );
}
