import { Link } from "react-router-dom";
import { clientPath } from "../../components/ClientFrame";
import { Checklist } from "../client/Checklist";
import { useStepFocus } from "../setup/stepKit";
import type { Placed } from "./KitStep";

/** What was set up, how far it is proven, and what is worth doing next. */
export function DoneStep({ slug, name, placed, verified, canAdd }: { slug: string; name: string; placed: Placed | null; verified: boolean; canAdd: boolean }) {
  const { heading, root } = useStepFocus();
  const sensor = placed?.sensor;
  return (
    <div ref={root} className="done-step">
      <h2 ref={heading} tabIndex={-1}>{verified ? `${name} is watching` : sensor ? "Connected, not tested yet" : `${name} is added`}</h2>
      <p role="status">
        {verified
          ? `Verified: ${sensor ?? "the decoy"} reported the test request, so an intruder's would arrive the same way.`
          : sensor
            ? `${sensor} reports to this manager. Nobody has touched a decoy yet, so the way from a decoy to an incident is not proven.`
            : placed
              ? "Not yet verified: nothing has connected so far. The command keeps working until it expires, and the machine appears under Agents once it does."
              : "Nothing is deployed yet, so nothing is watched. Continue setup from the client page when you are ready."}
      </p>
      <Checklist slug={slug} canAct />
      <div className="actions">
        <Link className="button primary" to={clientPath(slug)}>Open {name}</Link>
        {canAdd && <Link className="button" to="/clients/new">Add another client</Link>}
        <Link to={`${clientPath(slug, "settings")}#members`}>Invite someone from {name}</Link>
      </div>
    </div>
  );
}
