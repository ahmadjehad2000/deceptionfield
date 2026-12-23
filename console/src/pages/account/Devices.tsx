import { useState } from "react";
import { api, ApiError } from "../../api/client";
import { Badge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

type Session = { id: string; current: boolean; complete: boolean; agent: string; address: string; since: string | null; seen: string | null };

const BROWSERS: [RegExp, string][] = [[/Edg\w*\//, "Edge"], [/OPR\/|Opera/, "Opera"], [/Firefox\/|FxiOS/, "Firefox"], [/Chrome\/|CriOS|Chromium/, "Chrome"], [/Safari\//, "Safari"]];
const SYSTEMS: [RegExp, string][] = [[/iPhone|iPad/, "iOS"], [/Android/, "Android"], [/Windows/, "Windows"], [/Mac OS X|Macintosh/, "macOS"], [/CrOS/, "ChromeOS"], [/Linux|X11/, "Linux"]];
/** What a browser says of itself, in words. It is a claim and no proof: the whole of it is in the tooltip. */
export function deviceName(agent: string): string {
  const browser = BROWSERS.find(([is]) => is.test(agent))?.[1];
  const system = SYSTEMS.find(([is]) => is.test(agent))?.[1];
  return browser && system ? `${browser} on ${system}` : browser ?? system ?? (agent ? agent.slice(0, 40) : "Unknown device");
}

/** Where the person is signed in. One they do not know is a reason to end it and change the password. */
export function Devices() {
  const { result, reload } = useLoad<Session[]>("/me/sessions");
  const [note, setNote] = useState("");
  const [error, setError] = useState("");
  async function end(path: string, method: string, done: string) {
    setNote("");
    setError("");
    try {
      await api(method, path);
      setNote(done);
    } catch (e) {
      // Gone already is what was wanted.
      if (!(e instanceof ApiError && e.status === 404)) return setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "It could not be signed out.");
    }
    reload();
  }
  if (result.state === "loading") return <p role="status">Loading</p>;
  if (result.state === "error") return <p role="alert" className="fail">Your devices could not be loaded.</p>;
  const others = result.data.filter((s) => !s.current);
  return (
    <>
      <div className="titlebar">
        <p className="lede">Where you are signed in. If you do not recognise one, sign it out and change your password.</p>
        {others.length > 0 && <button type="button" onClick={() => window.confirm("Sign out everywhere but here?") && void end("/me/sessions/end-others", "POST", "You are signed in only here now.")}>Sign out everywhere else</button>}
      </div>
      {error && <p role="alert" className="fail">{error}</p>}
      <p role="status" className="muted">{note}</p>
      <Table label="Your devices">
        <thead><tr><th>Device</th><th>Address</th><th>Signed in</th><th>Last active</th><th><span className="sr">Actions</span></th></tr></thead>
        <tbody>
          {result.data.map((s) => (
            <tr key={s.id}>
              <td><span title={s.agent || undefined}>{deviceName(s.agent)}</span>{!s.complete && <span className="sub tone-warn">Password given, no second factor</span>}</td>
              <td className="mono">{s.address || "—"}</td>
              <td>{s.since ? <Time at={s.since} /> : "—"}</td>
              <td>{s.current ? <Badge tone="ok">This device</Badge> : s.seen ? <Time at={s.seen} /> : "—"}</td>
              <td className="fit">{!s.current && <button type="button" aria-label={`Sign out ${deviceName(s.agent)}${s.address && `, ${s.address}`}`} onClick={() => void end(`/me/sessions/${s.id}`, "DELETE", "Signed out.")}>Sign out</button>}</td>
            </tr>
          ))}
        </tbody>
      </Table>
      <p className="muted small">API tokens are not devices: they have a page of their own.</p>
    </>
  );
}
