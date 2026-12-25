import type { LookupState } from "../../api/types";

const DOCS = "https://github.com/ahmadjehad2000/deceptionfield/blob/main/docs/enrichment.md";

/** What each fault means for whoever can mend it. */
const WHY: Record<Exclude<LookupState, "ok">, string> = {
  off: "Looking sources up is switched off: Settings, Enrichment.",
  stopped: "The service that looks sources up, enrich-worker, is not running on the manager's host.",
  "no-data": "The service runs, but never got its data. A manager without internet can be given it by hand.",
  waiting: "The sources are being looked up. This takes a minute or two.",
};

/** In place of a figure that would read as "none": the sources were never looked up, and why. */
export function NotLookedUp({ state, error, staff, what }: { state: LookupState; error: string; staff: boolean; what: string }) {
  if (state === "ok") return null;
  return (
    <div className="note" role="status">
      <p><strong>{state === "waiting" ? `Looking up ${what}` : `The lookup of ${what} has not run`}</strong></p>
      {staff ? (
        <>
          <p>{WHY[state]}</p>
          {error && <p className="small mono">{error}</p>}
          {state !== "waiting" && state !== "off" && <p><a href={`${DOCS}#when-nothing-is-looked-up`} target="_blank" rel="noreferrer">How to mend it</a></p>}
        </>
      ) : state !== "waiting" && <p>This says nothing about your sources. Your provider can see why.</p>}
    </div>
  );
}
