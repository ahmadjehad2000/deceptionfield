import { useEffect, useState } from "react";
import { api, ApiError } from "../../api/client";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

export type Check = { id: string; label: string; state: "ok" | "warn" | "fail" | "skip"; detail: string; fix: string };
export type ReachabilityView = {
  entry: { mode: "caddy" | "tunnel" | "none"; host: string };
  public_url: string | null;
  dns_zone: string | null;
  latest: { id: number; actor: string; requested: string; completed: string | null; ok: boolean | null; target: string; checks: Check[] } | null;
};

const ENTRY: Record<ReachabilityView["entry"]["mode"], string> = {
  caddy: "Caddy on ports 80 and 443, with automatic HTTPS",
  tunnel: "A Cloudflare Tunnel: no open ports, and every hit passes through Cloudflare",
  none: "None bundled: put your own HTTPS proxy in front of the manager, or reinstall with DF_PUBLIC_HOST or DF_TUNNEL=1",
};
const MARK: Record<Check["state"], string> = { ok: "✓", warn: "!", fail: "✗", skip: "–" };
const TONE: Record<Check["state"], string> = { ok: "tone-ok", warn: "tone-warn", fail: "tone-fail", skip: "tone-muted" };

/** Settings, Reachability: how the internet reaches the tokens, and a self-test the worker runs over its own egress. */
export function Reachability() {
  const { result, reload } = useLoad<ReachabilityView>("/settings/reachability");
  const [error, setError] = useState("");
  const running = result.state === "ready" && result.data.latest !== null && result.data.latest.completed === null;
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(reload, 3000);
    return () => window.clearInterval(timer);
  }, [running, reload]);

  async function start() {
    setError("");
    try {
      await api("POST", "/settings/reachability/test");
      reload();
    } catch (e) {
      setError(e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The self-test could not be queued.");
    }
  }

  if (result.state !== "ready") return result.state === "error" ? <p role="alert" className="fail">Reachability could not be loaded.</p> : null;
  const r = result.data;
  return (
    <section aria-labelledby="reach-head" className="settings-section">
      <h2 id="reach-head">Can the internet reach your tokens?</h2>
      <dl className="facts">
        <dt>Entry point</dt><dd>{ENTRY[r.entry.mode]}{r.entry.host && ` (${r.entry.host})`}</dd>
        <dt>Tokens point at</dt><dd>{r.public_url ?? "Nothing yet: set the public address below"}</dd>
        <dt>DNS tokens</dt><dd>{r.dns_zone ?? "Off (no canary DNS zone)"}</dd>
      </dl>
      <p>
        <button type="button" onClick={start} disabled={running}>{running ? "Running the self-test…" : "Run the self-test"}</button>
      </p>
      <p className="muted small">The worker fetches a token path at the public address over this host's own internet connection, checks the certificate and asks a public resolver for a name in the DNS zone. Nothing it does raises a finding.</p>
      {error && <p role="alert" className="fail">{error}</p>}
      {r.latest && r.latest.completed && (
        <>
          <p role="status" className={r.latest.ok ? "note-ok" : "fail"}>
            {r.latest.ok ? "Reachable." : "Not reachable yet: fix what is marked ✗."} Tested <Time at={r.latest.completed} /> by {r.latest.actor}{r.latest.target && ` against ${r.latest.target}`}.
          </p>
          <ul className="checklist">
            {r.latest.checks.map((c) => (
              <li key={c.id} className={TONE[c.state]}>
                <strong>{MARK[c.state]} {c.label}</strong>: {c.detail}
                {c.fix && c.state !== "ok" && <div className="muted small">{c.fix}</div>}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
