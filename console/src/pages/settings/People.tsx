import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { useSession } from "../../session";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

type Person = { username: string; org_role: string | null; clients: number; factors: number; passkeys: number; last_login: string | null; active: boolean };

/** Settings, Sign-in: everyone with access and their second factors; an MSSP admin resets a lost one. */
export function People() {
  const { me } = useSession();
  const { result, reload } = useLoad<Person[]>("/users");
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  async function reset(p: Person) {
    if (!window.confirm(`Reset ${p.username}'s second factor? Their factors and recovery codes are removed and they are signed out; their next sign-in sets a new one.`)) return;
    try {
      await api("POST", `/users/${encodeURIComponent(p.username)}/mfa/reset`);
      setMessage({ ok: true, text: `${p.username} sets a new second factor at their next sign-in.` });
      reload();
    } catch (e) {
      setMessage({ ok: false, text: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The reset failed." });
    }
  }
  async function setActive(p: Person, active: boolean) {
    if (!active && !window.confirm(`Deactivate ${p.username}? They are signed out, cannot sign in, and their API tokens stop working. Their roles are kept for when you turn the account back on.`)) return;
    try {
      await api("POST", `/users/${encodeURIComponent(p.username)}/${active ? "activate" : "deactivate"}`);
      setMessage({ ok: true, text: active ? `${p.username} can sign in again, with the roles they had.` : `${p.username} is deactivated.` });
      reload();
    } catch (e) {
      setMessage({ ok: false, text: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The change failed." });
    }
  }
  return (
    <section aria-labelledby="people">
      <h2 id="people">People and second factors</h2>
      <p className="muted">Every account with a password signs in with a second factor: an authenticator app or a passkey. Single sign-on accounts use their identity provider's. API tokens are not affected.</p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">The people could not be loaded.</p>}
      {result.state === "ready" && (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th scope="col">Username</th><th scope="col">Role</th><th scope="col">Second factor</th><th scope="col">Last sign-in</th><th scope="col"><span className="visually-hidden">Actions</span></th></tr></thead>
            <tbody>
              {result.data.map((p) => (
                <tr key={p.username}>
                  <td>{p.username}{!p.active && <span className="muted"> (deactivated)</span>}</td>
                  <td>{p.org_role ?? `${p.clients} client${p.clients === 1 ? "" : "s"}`}</td>
                  <td>{p.factors ? `${p.factors} (${p.passkeys} passkey${p.passkeys === 1 ? "" : "s"})` : "None yet: set at next sign-in"}</td>
                  <td>{p.last_login ? <Time at={p.last_login} /> : "Never"}</td>
                  <td className="links">
                    {p.factors > 0 && p.username !== me?.username && <button type="button" className="link-button small" aria-label={`Reset ${p.username}'s second factor`} onClick={() => reset(p)}>Reset second factor</button>}
                    {p.username !== me?.username && (
                      <button type="button" className="link-button small" aria-label={`${p.active ? "Deactivate" : "Activate"} ${p.username}`} onClick={() => setActive(p, !p.active)}>{p.active ? "Deactivate" : "Activate"}</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {message && <p role={message.ok ? "status" : "alert"} className={message.ok ? "ok" : "fail"}>{message.text}</p>}
    </section>
  );
}
