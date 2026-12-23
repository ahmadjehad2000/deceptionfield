import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { SensorOut, TripTest } from "../../api/types";
import { CopyBox } from "../../components/CopyBox";
import type { Placed } from "./KitStep";
import { exactTime } from "../../time";
import { clearTrip, sinceFor } from "./trip";

const EVERY_MS = 3000;
const SLOW = 20; // Checks (a minute) without a connection before the page says what to look at.

/** The address to ask of those an agent reported: the first IPv4 one another machine could reach. */
export const reachable = (addresses: string[]) => addresses.find((a) => /^\d+\.\d+\.\d+\.\d+$/.test(a) && !/^(127|169\.254)\./.test(a)) ?? null;

/** What happens after the install command is run, as it happens: the machine connects, then a test request reaches a
 * decoy. `path` is the decoy to ask for, null when the machine starts with none and connecting is all there is to see. */
export function Progress({ slug, placed, path, onDone }: { slug: string; placed: Placed; path: string | null; onDone: (verified: boolean, sensor?: string) => void }) {
  const [since] = useState(() => sinceFor(slug));
  const [checks, setChecks] = useState(0);
  const [trouble, setTrouble] = useState(false);
  const [ended, setEnded] = useState(false);
  const [joined, setJoined] = useState<string[]>([]);
  const [address, setAddress] = useState<string | null>(null);
  const [passed, setPassed] = useState<TripTest | null>(null);
  // The machines that reported before the command could be run: only another one is the new one.
  const before = useRef<Set<string> | null>(null);
  const known = placed.sensor;
  const agent = placed.kind === "agent";
  const many = placed.kind === "agent" && !!placed.many;

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let asked: string | null = null;
    async function check() {
      try {
        const [sensors, trip] = await Promise.all([
          api<SensorOut[]>("GET", `/sensors?client=${encodeURIComponent(slug)}`),
          path === null ? null : api<TripTest>("GET", `/clients/${encodeURIComponent(slug)}/trip-test?since=${encodeURIComponent(since)}`),
        ]);
        if (!live) return;
        const reporting = sensors.filter((s) => !s.retired && s.reporting).map((s) => s.name);
        before.current ??= new Set(known ? [] : reporting);
        const fresh = known ? reporting.filter((n) => n === known) : reporting.filter((n) => !before.current!.has(n));
        if (fresh.length) setJoined(fresh);
        if (agent && fresh.length && asked === null) {
          const found = await api<{ health: { addresses?: string[] } | null }>("GET", `/sensors/${encodeURIComponent(fresh[0])}/status`).then((s) => reachable(s.health?.addresses ?? []), () => null);
          if (!live) return;
          if (found) {
            asked = found;
            setAddress(found);
          }
        }
        setChecks((n) => n + 1);
        setTrouble(false);
        if (trip?.status === "passed") {
          setPassed(trip);
          if (trip.sensor) setJoined((j) => (j.length ? j : [trip.sensor!]));
          clearTrip(slug);
          return;
        }
        if (path === null && fresh.length && !many) return; // Nothing more to wait for.
      } catch (error) {
        if (!live) return;
        if (error instanceof ApiError && error.status === 401) {
          setEnded(true); // the api client is sending the browser to sign in; stop polling
          return;
        }
        setChecks((n) => n + 1);
        setTrouble(true);
      }
      timer = setTimeout(check, EVERY_MS);
    }
    void check();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [slug, since, path, known, agent, many]);

  const what = agent ? "agent" : "sensor";
  const connected = joined.length > 0;
  const finished = path === null ? connected : passed !== null;
  return (
    <section aria-labelledby="progress" className="progress">
      <h3 id="progress">Then watch it arrive</h3>
      <ol>
        <li data-state={connected ? "done" : "now"}>
          <p role="status">
            {connected ? <><strong>Connected:</strong> {joined.slice(0, 5).join(", ")}{joined.length > 5 && ` and ${joined.length - 5} more`}</> : <strong>Waiting for the {what} to connect</strong>}
          </p>
          {!connected && !ended && <p className="muted">It appears here within seconds of the command finishing. You can also leave and come back later.</p>}
          {!connected && checks >= SLOW && (
            <p className="note">Nothing yet. If the command ended with an error, its last line says why. If it finished well, check that the machine can reach this manager and that its clock is right.</p>
          )}
        </li>
        {path !== null && (
          <li data-state={passed ? "done" : connected ? "now" : "next"}>
            <p role="status">
              {passed ? (
                <><strong>Test passed:</strong> request received from {passed.sensor}{passed.observed ? ` at ${exactTime(passed.observed)}` : ""}.{passed.finding_id !== null ? " It raised a finding." : ""}</>
              ) : (
                <strong>{connected ? "Now touch a decoy, as an intruder would" : "Then touch a decoy, as an intruder would"}</strong>
              )}
            </p>
            {!passed && connected && (address
              ? <CopyBox label="Open this address from another machine on that network" value={`http://${address}:18721${path}`} rows={1} />
              : <p>Open <code>{path}</code> on port 18721 of that machine, in a browser or with curl.</p>)}
            {!passed && !connected && <p className="muted">The address to open appears here when it has connected.</p>}
          </li>
        )}
      </ol>
      {ended && <p role="alert">Your session has ended. Sign in again to keep checking.</p>}
      {trouble && !ended && <p className="muted small">The last check failed; trying again.</p>}
      <div className="actions">
        <button type="button" className={finished ? "primary" : undefined} onClick={() => { clearTrip(slug); onDone(passed !== null, joined[0] ?? undefined); }}>
          {finished ? "Finish" : connected ? "Finish without the test" : "Finish later"}
        </button>
      </div>
    </section>
  );
}
