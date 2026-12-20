import { useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import { Field } from "../../components/Field";
import { messageOf } from "./useSetup";
import { useSaving, useStepFocus } from "./stepKit";

// Mirrors firstrun.INVALID_CODE: every refused code is this one message.
const INVALID_CODE = "Setup code is not valid";
type Errors = { code?: string; username?: string; password?: string; confirm?: string; mfa?: string; form?: string };
type App = { secret: string; uri: string; qr: string };
// Mirrors api/setup.MFA_REFUSED.
const MFA_REFUSED = "The authenticator app code does not match";

/** Routes an API failure to a field: the code check has one fixed 400; other 400s are about the username; 422 names its field. */
function route(error: unknown): Errors {
  const text = messageOf(error);
  if (error instanceof ApiError) {
    if (error.status === 400 && error.detail === INVALID_CODE) return { code: text };
    if (error.status === 400 && error.detail === MFA_REFUSED) return { mfa: "That code does not match. Check the time on your phone and enter the newest code." };
    if (error.status === 400 && typeof error.detail === "string") return { username: text };
    if (error.status === 422 && Array.isArray(error.detail)) {
      const first = error.detail[0] as { loc?: unknown[]; msg?: string } | undefined;
      const field = first?.loc?.[first.loc.length - 1];
      if (first?.msg && (field === "code" || field === "username" || field === "password")) return { [field]: first.msg };
    }
  }
  return { form: error instanceof ApiError && typeof error.detail !== "string" ? "The manager refused those values. Check them and try again." : text };
}

export function AdminStep({ onDone }: { onDone: () => void }) {
  const [code, setCode] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [app, setApp] = useState<App | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [mode, setMode] = useState<"single" | "mssp">("single");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [errors, setErrors] = useState<Errors>({});
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();
  const bad = (message?: string) => (message ? true : undefined);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next: Errors = {};
    if (!code.trim()) next.code = "Enter the setup code.";
    if (!username.trim()) next.username = "Choose a username.";
    if (password.length < 12) next.password = "Use at least 12 characters.";
    else if (password.length > 128) next.password = "Use at most 128 characters.";
    else if (password !== confirm) next.confirm = "The passwords do not match.";
    if (Object.keys(next).length) {
      setErrors(next);
      return problem();
    }
    if (!app) {
      // First the second factor: every account signs in with one (an authenticator app here; passkeys later).
      await run(async () => {
        try {
          setApp(await api<App>("POST", "/setup/admin/app", { username: username.trim() }));
          setErrors({});
        } catch (error) {
          setErrors(route(error));
          problem();
        }
      });
      return;
    }
    if (!/^\d{6}$/.test(mfaCode.replace(/\s/g, ""))) {
      setErrors({ mfa: "Enter the 6-digit code your authenticator app shows." });
      return problem();
    }
    await run(async () => {
      try {
        const made = await api<{ codes: string[] }>("POST", "/setup/admin", { code: code.trim(), username: username.trim(), password, mfa_code: mfaCode.replace(/\s/g, ""), mode });
        setCodes(made.codes);
      } catch (error) {
        setErrors(route(error));
        problem();
      }
    });
  }

  if (codes) {
    return (
      <div ref={root}>
        <h2 ref={heading} tabIndex={-1}>Save your recovery codes</h2>
        <p>Each code signs you in once if you lose your phone. Keep them apart from it; they are shown only now.</p>
        <ol className="codes" aria-label="Recovery codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol>
        <button type="button" className="primary" onClick={onDone}>I saved these codes; continue</button>
      </div>
    );
  }

  return (
    <div ref={root}>
      <form onSubmit={submit} noValidate>
        <h2 ref={heading} tabIndex={-1}>Create the administrator</h2>
        <p className="muted">Run <code>deceptionfield setup-code</code> on the manager and enter the code it prints.</p>
        <Field label="Setup code" error={errors.code}>
          {(id) => <input id={id} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={bad(errors.code)} />}
        </Field>
        <Field label="Username" error={errors.username}>
          {(id) => <input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" aria-invalid={bad(errors.username)} />}
        </Field>
        <Field label="Password" hint="12 to 128 characters." error={errors.password}>
          {(id) => <input id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" aria-invalid={bad(errors.password)} />}
        </Field>
        <Field label="Confirm password" error={errors.confirm}>
          {(id) => <input id={id} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" aria-invalid={bad(errors.confirm)} />}
        </Field>
        <fieldset>
          <legend>How will you use it?</legend>
          <label>
            <input type="radio" name="mode" checked={mode === "single"} onChange={() => setMode("single")} /> For one organization
          </label>
          <label>
            <input type="radio" name="mode" checked={mode === "mssp"} onChange={() => setMode("mssp")} /> As an MSSP, for several clients
          </label>
          <small className="muted">You can change this later in Settings.</small>
        </fieldset>
        {app && (
          <fieldset className="mfa-setup">
            <legend>Your second factor</legend>
            <p className="muted">Every account signs in with a password and a second factor. Scan this with an authenticator app, then enter the code it shows. You can add passkeys later from your account page.</p>
            <img className="qr" src={app.qr} width={200} height={200} alt="QR code of the secret for your authenticator app" />
            <p>Or type the secret: <code className="secret">{app.secret}</code></p>
            <Field label="Code from the app" error={errors.mfa}>
              {(id) => <input id={id} value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" aria-invalid={bad(errors.mfa)} />}
            </Field>
          </fieldset>
        )}
        {errors.form && <p role="alert" className="fail" tabIndex={-1} data-problem>{errors.form}</p>}
        <button type="submit" disabled={busy}>{app ? "Create the administrator" : "Next: second factor"}</button>
      </form>
    </div>
  );
}
