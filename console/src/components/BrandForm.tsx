import { useState, type ChangeEvent } from "react";
import type { Org } from "../api/types";
import { DEFAULT_NAME } from "../brand";
import { Field } from "./Field";
import { useSaving, useStepFocus } from "../pages/setup/stepKit";

const HEX = /^#[0-9a-fA-F]{6}$/;
const MAX_LOGO = 100 * 1024;

function readAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

/** The organization's name, colours and logo, with a preview: in the setup wizard and on an administrator's own
 * settings. `title` is the wizard's heading, which takes the focus there; `action` names the button. */
export function BrandForm({ org, save, onSaved, onBack, title, action }: { org: Org; save: (patch: Record<string, unknown>) => Promise<string | null>; onSaved: () => void; onBack?: () => void; title: string; action: string }) {
  const [name, setName] = useState(org.branding.display_name ?? (org.name === "Default organization" ? "" : org.name));
  const [primary, setPrimary] = useState(org.branding.primary ?? "");
  const [accent, setAccent] = useState(org.branding.accent ?? "");
  const [logo, setLogo] = useState<string | null>(org.branding.logo ?? null);
  // A refused file is only a notice: it never blocks saving, and the logo already chosen stays.
  const [logoNote, setLogoNote] = useState<string | undefined>();
  const [errors, setErrors] = useState<{ name?: string; primary?: string; accent?: string; form?: string }>({});
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();

  async function pickLogo(event: ChangeEvent<HTMLInputElement>) {
    const input = event.target;
    const file = input.files?.[0];
    if (!file) return setLogoNote(undefined); // dialog cancelled
    const refuse = (reason: string) => {
      setLogoNote(`Not used: ${reason} ${logo ? "Keeping the previous logo." : "No logo is set."}`);
      input.value = "";
    };
    if (file.type !== "image/png") return refuse("the logo must be a PNG file.");
    if (file.size > MAX_LOGO) return refuse("the logo must be under 100 KiB.");
    try {
      setLogo(await readAsDataUrl(file));
      setLogoNote(undefined);
    } catch {
      refuse("that file could not be read.");
    }
  }

  async function next() {
    await run(async () => {
      const found: typeof errors = {};
      const trimmed = name.trim();
      if (!trimmed) found.name = "Enter a display name.";
      else if (trimmed.length > 80) found.name = "Use at most 80 characters.";
      if (primary && !HEX.test(primary)) found.primary = "Use a colour like #rrggbb.";
      if (accent && !HEX.test(accent)) found.accent = "Use a colour like #rrggbb.";
      setErrors(found);
      if (Object.keys(found).length) return problem();

      // branding replaces the whole object on the server, so keep the keys we do not edit (domain).
      const branding: Record<string, string> = { ...org.branding, display_name: trimmed };
      for (const [key, value] of [["primary", primary], ["accent", accent], ["logo", logo ?? ""]] as const) {
        if (value) branding[key] = value;
        else delete branding[key];
      }
      const failure = await save({ name: trimmed, branding });
      if (failure) {
        setErrors({ form: failure });
        return problem();
      }
      window.dispatchEvent(new Event("df:branding"));
      onSaved();
    });
  }

  const swatch = (value: string) => (HEX.test(value) ? value : "transparent");

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>{title}</h2>
      <Field label="Display name" error={errors.name}>
        {(id) => <input id={id} value={name} onChange={(e) => setName(e.target.value)} maxLength={80} aria-invalid={errors.name ? true : undefined} />}
      </Field>
      <Field label="Primary colour" hint="Hex, for example #1a3c5e." error={errors.primary}>
        {(id) => (
          <span className="colour">
            <input id={id} value={primary} onChange={(e) => setPrimary(e.target.value)} spellCheck={false} aria-invalid={errors.primary ? true : undefined} />
            <span className="swatch" aria-hidden="true" style={{ background: swatch(primary) }} />
          </span>
        )}
      </Field>
      <Field label="Accent colour" hint="Hex, for example #e8a33d." error={errors.accent}>
        {(id) => (
          <span className="colour">
            <input id={id} value={accent} onChange={(e) => setAccent(e.target.value)} spellCheck={false} aria-invalid={errors.accent ? true : undefined} />
            <span className="swatch" aria-hidden="true" style={{ background: swatch(accent) }} />
          </span>
        )}
      </Field>
      <Field label="Logo (PNG)" hint="Optional. A PNG under 100 KiB." error={logoNote}>
        {(id) => (
          <>
            <input id={id} type="file" accept="image/png" onChange={pickLogo} />
            {logo && (
              <button type="button" onClick={() => { setLogo(null); setLogoNote(undefined); }}>Remove logo</button>
            )}
          </>
        )}
      </Field>
      <div className="preview" data-testid="preview" style={{ borderTop: `3px solid ${swatch(primary)}` }}>
        {logo ? <img src={logo} alt="" height={32} /> : <strong>{name.trim() || DEFAULT_NAME}</strong>}
        <span className="preview-accent" style={{ background: swatch(accent) }} />
      </div>
      {errors.form && <p role="alert" className="fail" tabIndex={-1} data-problem>{errors.form}</p>}
      <div className="actions">
        {onBack && <button type="button" onClick={onBack} disabled={busy}>Back</button>}
        <button type="button" className="primary" onClick={next} disabled={busy}>{action}</button>
      </div>
    </div>
  );
}
