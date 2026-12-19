import { useEffect, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { TripTest } from "../../api/types";
import { useStepFocus } from "../setup/stepKit";
import type { Placed } from "./KitStep";
import { clearTrip, sinceFor } from "./trip";

const EVERY_MS = 3000;
/** `placed` is null when nothing was placed in this visit. */
export function TripStep({ slug, placed, tryPath, onDone, onBack }: { slug: string; placed: Placed | null; tryPath: string | null; onDone: (verified: boolean, sensor?: string) => void; onBack: () => void }) {
  const [since] = useState(() => sinceFor(slug));
  const [checks, setChecks] = useState(0);
  const [trouble, setTrouble] = useState(false);
  const [ended, setEnded] = useState(false);
  const [passed, setPassed] = useState<TripTest | null>(null);
  const { heading, root } = useStepFocus();

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function check() {
      try {
        const result = await api<TripTest>("GET", `/clients/${encodeURIComponent(slug)}/trip-test?since=${encodeURIComponent(since)}`);
        if (!live) return;
        setChecks((n) => n + 1);
        setTrouble(false);
        if (result.status === "passed") {
          setPassed(result);
          clearTrip(slug);
          return;
        }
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
    check();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [slug, since]);

  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Trip test</h2>
      <p>
        Once {placed?.kind === "agent" ? "the agent" : "the sensor"} is installed and running on its host, request {tryPath ? <code>{tryPath}</code> : "the try path shown with the kit"} on port 18721, from a browser or with curl. This page checks every 3 seconds for an observation received since {new Date(since).toLocaleString()}.
      </p>
      {passed ? (
        <p role="status">
          Trip received from {passed.sensor}
          {passed.observed ? ` at ${new Date(passed.observed).toLocaleString()}` : ""}.
          {passed.finding_id !== null ? " It raised a finding." : ""}
        </p>
      ) : ended ? (
        <p role="alert">Your session has ended. Sign in again to keep checking.</p>
      ) : (
        <p role="status">
          Still waiting for the trip. Checked {checks} {checks === 1 ? "time" : "times"}.{trouble ? " The last check failed; trying again." : ""}
        </p>
      )}
      <div className="actions">
        <button type="button" onClick={onBack}>Back</button>
        {passed ? (
          <button type="button" className="primary" onClick={() => onDone(true, passed.sensor ?? undefined)}>Continue</button>
        ) : (
          <button type="button" onClick={() => onDone(false)}>Skip for now</button>
        )}
      </div>
    </div>
  );
}
