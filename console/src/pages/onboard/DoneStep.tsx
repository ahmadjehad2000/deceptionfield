import { Link } from "react-router-dom";
import { CoverageBar } from "../../components/CoverageBar";
import { useStepFocus } from "../setup/stepKit";
import type { Placed } from "./KitStep";

export function DoneStep({ slug, name, placed, coverage, sites, verified }: { slug: string; name: string; placed: Placed | null; coverage: number | null; sites: number; verified: boolean }) {
  const { heading, root } = useStepFocus();
  return (
    <div ref={root}>
      <h2 ref={heading} tabIndex={-1}>Setup complete</h2>
      <dl>
        <dt>Client</dt>
        <dd>{name}</dd>
        <dt>Site</dt>
        <dd>{placed?.site ?? "None deployed in this visit"}</dd>
        <dt>Sensor</dt>
        <dd>{placed ? placed.sensor ?? "the agent" : "None deployed in this visit"}</dd>
        <dt>Coverage</dt>
        <dd><CoverageBar value={coverage} sites={sites} /></dd>
      </dl>
      <p role="status">
        {verified ? "Verified: the sensor reported the test request." : "Not yet verified: the trip test was skipped, so nothing shows that the sensor can reach the manager."}
      </p>
      <div className="actions">
        <Link className="button" to="/">Go to the dashboard</Link>
        <Link className="button" to={`/clients/${encodeURIComponent(slug)}`}>Open the client page</Link>
      </div>
    </div>
  );
}
