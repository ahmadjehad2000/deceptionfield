import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { Field } from "../components/Field";
import { useSession } from "../session";
import { usePageTitle } from "../title";
import { messageOf } from "./setup/useSetup";
import { useSaving, useStepFocus } from "./setup/stepKit";

type Errors = { token?: string; username?: string; password?: string; confirm?: string; form?: string };

/** The token may arrive as ?token= or #token=; it is read once and the address bar is cleaned. */
function takeToken(): string {
  const url = new URL(window.location.href);
  const found = url.searchParams.get("token") ?? new URLSearchParams(url.hash.replace(/^#/, "")).get("token") ?? "";
  if (found) {
    url.searchParams.delete("token");
    window.history.replaceState(window.history.state, "", url.pathname + (url.searchParams.size ? "?" + url.searchParams : ""));
  }
  return found;
}

function route(error: unknown): Errors {
  if (error instanceof ApiError) {
    if (error.status === 400 && error.detail === "Invitation is not valid")
      return { token: "This invitation is not valid. It may have expired, been used already or been withdrawn. Ask the person who invited you for a new one." };
    if (error.status === 400 && typeof error.detail === "string") return { username: error.detail };
    if (error.status === 422 && Array.isArray(error.detail)) {
      const first = error.detail[0] as { loc?: unknown[]; msg?: string } | undefined;
      const field = first?.loc?.[first.loc.length - 1];
      if (first?.msg && (field === "token" || field === "username" || field === "password")) return { [field]: first.msg };
    }
    if (typeof error.detail !== "string") return { form: "The manager refused those values. Check them and try again." };
  }
  return { form: messageOf(error) };
}

/** Public page where an invited person turns a token into an account (or, when signed in, a role). */
export function Invite() {
  const session = useSession();
  usePageTitle("Accept your invitation");
  const signedIn = session.status === "ready";
  const [token, setToken] = useState(takeToken);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [errors, setErrors] = useState<Errors>({});
  const [done, setDone] = useState<string | null>(null);
  const { busy, run } = useSaving();
  const { heading, root, problem } = useStepFocus();
  const bad = (message?: string) => (message ? true : undefined);

  useEffect(() => {
    if (done) heading.current?.focus();
  }, [done, heading]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const next: Errors = {};
    if (!token.trim()) next.token = "Enter the invitation token.";
    if (!signedIn) {
      if (!username.trim()) next.username = "Choose a username.";
      if (password.length < 12) next.password = "Use at least 12 characters.";
      else if (password.length > 128) next.password = "Use at most 128 characters.";
      else if (password !== confirm) next.confirm = "The passwords do not match.";
    }
    if (Object.keys(next).length) {
      setErrors(next);
      return problem();
    }
    await run(async () => {
      try {
        const body = signedIn ? { token: token.trim() } : { token: token.trim(), username: username.trim(), password };
        const made = await api<{ username: string }>("POST", "/invitations/accept", body);
        setToken("");
        setPassword("");
        setConfirm("");
        setDone(made?.username ?? username.trim());
      } catch (error) {
        setErrors(route(error));
        problem();
      }
    });
  }

  if (session.status === "loading") return <p role="status">Loading</p>;
  if (done !== null)
    return (
      <div ref={root}>
        <h1 ref={heading} tabIndex={-1}>{signedIn ? "Access added" : "Your account is ready"}</h1>
        {signedIn ? (
          <p role="status">The invitation was added to your account. <a href="/app/">Open the console</a>.</p>
        ) : (
          <p role="status">
            The account <strong>{done}</strong> was created. You can now <a href="/login/?next=/app/">sign in</a>.
          </p>
        )}
      </div>
    );

  return (
    <div ref={root} className="wizard">
      <form onSubmit={submit} noValidate>
        <h1 ref={heading} tabIndex={-1}>Accept your invitation</h1>
        {signedIn ? (
          <p className="muted">You are signed in as {session.me?.username}. The invitation will be added to this account.</p>
        ) : (
          <p className="muted">Choose a username and password for your account.</p>
        )}
        <Field label="Invitation token" error={errors.token}>
          {(id) => <input id={id} value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} aria-invalid={bad(errors.token)} />}
        </Field>
        {!signedIn && (
          <>
            <Field label="Username" error={errors.username}>
              {(id) => <input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" aria-invalid={bad(errors.username)} />}
            </Field>
            <Field label="Password" hint="12 to 128 characters." error={errors.password}>
              {(id) => <input id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" aria-invalid={bad(errors.password)} />}
            </Field>
            <Field label="Confirm password" error={errors.confirm}>
              {(id) => <input id={id} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" aria-invalid={bad(errors.confirm)} />}
            </Field>
          </>
        )}
        {errors.form && <p role="alert" className="fail" tabIndex={-1} data-problem>{errors.form}</p>}
        <button type="submit" disabled={busy}>Accept invitation</button>
      </form>
    </div>
  );
}
