import { useState, type FormEvent } from "react";
import { api, ApiError } from "../../api/client";
import { CopyBox } from "../../components/CopyBox";
import { Empty } from "../../components/Empty";
import { Field } from "../../components/Field";
import { Table } from "../../components/Table";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

type Token = { id: number; name: string; created: string; last_used: string | null; expires: string | null; revoked: string | null };
const said = (e: unknown, fallback: string) => (e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback);
const over = (t: Token) => t.revoked !== null || (t.expires !== null && new Date(t.expires) < new Date());

/** The person's own API tokens. Making one asks for the second factor again when it was given a while ago (StepUp). */
export function Tokens() {
  const { result, reload } = useLoad<Token[]>("/me/tokens");
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [made, setMade] = useState<{ name: string; token: string } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function make(event: FormEvent) {
    event.preventDefault();
    if (!name.trim()) return setError("Say what the token is for.");
    setBusy(true);
    setError("");
    try {
      const { token } = await api<{ token: string }>("POST", "/me/tokens", { name: name.trim(), expires_days: days ? Number(days) : null });
      setMade({ name: name.trim(), token });
      setName("");
      reload();
    } catch (e) {
      setError(said(e, "The token could not be made."));
    } finally {
      setBusy(false);
    }
  }
  async function revoke(t: Token) {
    if (!window.confirm(`Revoke ${t.name}? Whatever uses it is refused from now on.`)) return;
    setError("");
    try {
      await api("DELETE", `/me/tokens/${t.id}`);
      reload();
    } catch (e) {
      setError(said(e, "The token could not be revoked."));
    }
  }
  const live = result.state === "ready" ? result.data.filter((t) => !over(t)) : [];
  const old = result.state === "ready" ? result.data.length - live.length : 0;
  return (
    <>
      <p className="lede">For scripts and other tools. A token can do what you can and needs no second factor, so treat it like a password and give it an end date.</p>
      {made && (
        <div className="made-token">
          <CopyBox label={`Token ${made.name}`} value={made.token} rows={1} focusOnMount />
          <p className="note">It is shown only now. Copy it before you leave this page.</p>
        </div>
      )}
      <form className="inline" onSubmit={make}>
        <Field label="What it is for">{(id) => <input id={id} value={name} maxLength={80} autoComplete="off" placeholder="Monthly export" onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Works for">
          {(id) => (
            <select id={id} value={days} onChange={(e) => setDays(e.target.value)}>
              <option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="">No end</option>
            </select>
          )}
        </Field>
        <button type="submit" disabled={busy}>Make a token</button>
      </form>
      {error && <p role="alert" className="fail">{error}</p>}
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">Your tokens could not be loaded.</p>}
      {result.state === "ready" && (live.length === 0 ? <Empty>No working tokens.</Empty> : (
        <Table label="Your API tokens">
          <thead><tr><th>For</th><th>Made</th><th>Last used</th><th>Ends</th><th><span className="sr">Actions</span></th></tr></thead>
          <tbody>
            {live.map((t) => (
              <tr key={t.id}>
                <td>{t.name}</td><td><Time at={t.created} /></td><td>{t.last_used ? <Time at={t.last_used} /> : "Never"}</td>
                <td>{t.expires ? <Time at={t.expires} /> : <span className="tone-warn">Never</span>}</td>
                <td className="fit"><button type="button" className="danger" aria-label={`Revoke ${t.name}`} onClick={() => void revoke(t)}>Revoke</button></td>
              </tr>
            ))}
          </tbody>
        </Table>
      ))}
      {old > 0 && <p className="muted small">{old} revoked or expired {old === 1 ? "token is" : "tokens are"} not shown.</p>}
    </>
  );
}
