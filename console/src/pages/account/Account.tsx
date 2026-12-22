import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import { useSession } from "../../session";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";
import { createPasskey, passkeysAvailable } from "../../passkey";

type Factor = { id: number; kind: "totp" | "passkey"; name: string; created: string; last_used: string | null };
type Factors = { factors: Factor[]; recovery_left: number; session: string | null; password: boolean };
type App = { secret: string; uri: string; qr: string };

const KIND: Record<Factor["kind"], string> = { totp: "Authenticator app", passkey: "Passkey" };
// The console's one date format (UI-148).
const when = (iso: string | null) => (iso ? <Time at={iso} /> : "Never");
const problem = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);

/** The signed-in person's own account: their second factors and recovery codes. */
export function Account() {
  usePageTitle("Your account");
  const { me } = useSession();
  const { result, reload } = useLoad<Factors>("/me/mfa");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div className="account-page">
      <h1 ref={heading} tabIndex={-1}>Your account</h1>
      <p className="lede">Signed in as <strong>{me?.username}</strong>.</p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">Your second factors could not be loaded.</p>}
      {result.state === "ready" && result.data.session === "sso" && (
        <p className="muted">You signed in through your organization. Its identity provider asks for your second factor; nothing to set here.</p>
      )}
      {result.state === "ready" && result.data.session !== "sso" && (
        <div className="panel-grid">
          <FactorList data={result.data} reload={reload} />
          {result.data.password && <Password username={me?.username ?? ""} />}
        </div>
      )}
    </div>
  );
}

const MIN = 12;

/** The person's own password: the current one, the new one twice. The console asks for the second factor when it was
 * given more than 15 minutes ago (StepUp). */
function Password({ username }: { username: string }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  async function change(event: FormEvent) {
    event.preventDefault();
    setDone(false);
    if (!current) return setError("Enter the password you have now.");
    if (next.length < MIN) return setError(`Use at least ${MIN} characters for the new password.`);
    if (next !== again) return setError("The two new passwords differ.");
    setBusy(true);
    setError("");
    try {
      await api("POST", "/me/password", { current, new: next });
      setCurrent("");
      setNext("");
      setAgain("");
      setDone(true);
    } catch (e) {
      setError(problem(e, "The password could not be changed."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="add-factor" onSubmit={change}>
      <h2>Password</h2>
      <p className="muted">Changing it signs you out everywhere else. API tokens keep working.</p>
      <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
      <label htmlFor="password-current">Current password</label>
      <input id="password-current" type="password" autoComplete="current-password" maxLength={128} value={current} onChange={(e) => setCurrent(e.target.value)} />
      <label htmlFor="password-new">New password</label>
      <input id="password-new" type="password" autoComplete="new-password" maxLength={128} value={next} onChange={(e) => setNext(e.target.value)} aria-describedby="password-rule" />
      <p id="password-rule" className="muted small">12 to 128 characters.</p>
      <label htmlFor="password-again">New password again</label>
      <input id="password-again" type="password" autoComplete="new-password" maxLength={128} value={again} onChange={(e) => setAgain(e.target.value)} />
      {error && <p role="alert" className="fail">{error}</p>}
      {done && <p role="status">Password changed. Your other sessions have ended.</p>}
      <p><button type="submit" disabled={busy}>Change password</button></p>
    </form>
  );
}

function FactorList({ data, reload }: { data: Factors; reload: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  async function remove(f: Factor) {
    if (!window.confirm(`Remove ${f.name}? You will no longer sign in with it.`)) return;
    setBusy(true);
    setError("");
    try {
      await api("DELETE", `/me/mfa/${f.id}`);
      reload();
    } catch (e) {
      setError(problem(e, "It could not be removed."));
    } finally {
      setBusy(false);
    }
  }
  async function newCodes() {
    if (!window.confirm("Make ten new recovery codes? The ones you have stop working.")) return;
    setBusy(true);
    setError("");
    try {
      setCodes((await api<{ codes: string[] }>("POST", "/me/mfa/recovery-codes")).codes);
      reload();
    } catch (e) {
      setError(problem(e, "New codes could not be made."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <section className="span">
      <h2>Second factors</h2>
      <div className="table-wrap">
        <table className="table">
          <caption className="visually-hidden">Your second factors</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">Kind</th><th scope="col">Added</th><th scope="col">Last used</th><th scope="col"><span className="visually-hidden">Actions</span></th></tr></thead>
          <tbody>
            {data.factors.map((f) => (
              <tr key={f.id}>
                <td>{f.name}</td><td>{KIND[f.kind]}</td><td>{when(f.created)}</td><td>{when(f.last_used)}</td>
                <td>{data.factors.length > 1 && <button type="button" className="link-button small" disabled={busy} onClick={() => remove(f)}>Remove</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.factors.length === 1 && <p className="muted small">Add a second one (a spare key, or another phone) before removing this one.</p>}
      {error && <p role="alert" className="fail">{error}</p>}
      <AddApp onAdded={reload} />
      <AddPasskey onAdded={reload} />
      </section>
      <section>
      <h2>Recovery codes</h2>
      <p>{data.recovery_left} of 10 left. Each signs you in once if you lose your phone or key.</p>
      <button type="button" disabled={busy} onClick={newCodes}>Make new recovery codes</button>
      {codes && <Codes codes={codes} />}
      </section>
    </>
  );
}

export function Codes({ codes }: { codes: string[] }) {
  return (
    <div className="codes-box" role="status">
      <p>Keep these somewhere safe, apart from your phone or key. They are shown only now.</p>
      <ol className="codes" aria-label="Recovery codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ol>
    </div>
  );
}

function AddApp({ onAdded }: { onAdded: () => void }) {
  const [app, setApp] = useState<App | null>(null);
  const [code, setCode] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function begin() {
    setError("");
    try {
      setApp(await api<App>("POST", "/me/mfa/app"));
    } catch (e) {
      setError(problem(e, "Could not start."));
    }
  }
  async function confirm(event: FormEvent) {
    event.preventDefault();
    // Said in words before asking the server, whose answer to an empty code is its validator's text (UI-192).
    if (!/^\d{6}$/.test(code.replace(/\s/g, ""))) return setError("Enter the 6-digit code your app shows.");
    setBusy(true);
    setError("");
    try {
      await api("POST", "/me/mfa/app/confirm", { code: code.replace(/\s/g, ""), name: name.trim() });
      setApp(null);
      setCode("");
      setName("");
      onAdded();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 422 ? "That code does not match. Enter the 6-digit code your app shows now." : problem(e, "That code does not match."));
    } finally {
      setBusy(false);
    }
  }
  if (!app) return (
    <p><button type="button" onClick={begin}>Add an authenticator app</button>{error && <span role="alert" className="fail small"> {error}</span>}</p>
  );
  return (
    <form className="add-factor" onSubmit={confirm}>
      <h3>Add an authenticator app</h3>
      <img className="qr" src={app.qr} width={200} height={200} alt="QR code of the secret for your authenticator app" />
      <p>Or type the secret: <code className="secret">{app.secret}</code></p>
      <label htmlFor="app-code">Enter the 6-digit code it shows</label>
      <input id="app-code" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" />
      <label htmlFor="app-name">Name it (optional)</label>
      <input id="app-name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="My phone" />
      {error && <p role="alert" className="fail">{error}</p>}
      <p><button type="submit" className="primary" disabled={busy}>Add the app</button> <button type="button" className="link-button small" onClick={() => setApp(null)}>Cancel</button></p>
    </form>
  );
}

function AddPasskey({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  if (!passkeysAvailable()) return <p className="muted small">Passkeys need this console on HTTPS (or localhost).</p>;
  async function add() {
    setBusy(true);
    setError("");
    try {
      const options = await api<Record<string, unknown>>("POST", "/me/mfa/passkey/options");
      const credential = await createPasskey(options);
      await api("POST", "/me/mfa/passkey", { credential, name: name.trim() });
      setName("");
      onAdded();
    } catch (e) {
      setError(e instanceof DOMException && e.name === "NotAllowedError" ? "The passkey request was cancelled or timed out." : problem(e, "The passkey could not be added."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="inline-field add-factor">
      <label htmlFor="passkey-name">Passkey name (optional)</label>
      <input id="passkey-name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="My security key" />
      <button type="button" disabled={busy} onClick={add}>Add a passkey</button>
      {error && <p role="alert" className="fail small">{error}</p>}
    </div>
  );
}
