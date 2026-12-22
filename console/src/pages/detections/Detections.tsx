import { useEffect, useRef } from "react";
import { Link, Navigate } from "react-router-dom";
import type { Detection, Detections as DetectionsData } from "../../api/types";
import { Badge, SeverityBadge } from "../../components/Badge";
import { Empty } from "../../components/Empty";
import { Table } from "../../components/Table";
import { useSession } from "../../session";
import { Time } from "../../time";
import { usePageTitle } from "../../title";
import { useLoad } from "../../useLoad";

export const detectionPath = (slug: string) => `/detections/${encodeURIComponent(slug)}`;

/** Custom detections, for organization members; the MSSP admin edits them. */
export function Detections() {
  const { me } = useSession();
  if (me && !me.org_role) return <Navigate to="/" replace />;
  return <DetectionsPage />;
}

export function DetectionState({ detection }: { detection: Detection }) {
  if (detection.enabled) return <Badge tone="ok">On</Badge>;
  if (detection.problem) return <Badge tone="fail">Turned off</Badge>;
  return <Badge tone="muted">Off</Badge>;
}

function DetectionsPage() {
  const { result } = useLoad<DetectionsData>("/detections");
  usePageTitle("Detections");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <div>
      <div className="titlebar">
        <h1 ref={heading} tabIndex={-1}>Detections</h1>
        {result.state === "ready" && result.data.can_edit && <Link className="button primary" to="/detections/new">New detection</Link>}
      </div>
      <p className="lede">
        Your own rules over what the decoys see, written as YAML. The worker runs them on every new observation, beside the built-in rules; a
        match raises a finding in the source's incident, with the same notices, records and tickets.{" "}
        <a href="https://github.com/ahmadjehad2000/deceptionfield/blob/main/docs/detections.md">Syntax reference</a>
      </p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && <p role="alert" className="fail">The detections could not be loaded.</p>}
      {result.state === "ready" && <Lists data={result.data} />}
    </div>
  );
}

function Lists({ data }: { data: DetectionsData }) {
  return (
    <>
      <section>
        <h2>Custom detections</h2>
        {data.items.length === 0 ? (
          <Empty action={data.can_edit ? <Link to="/detections/new">Write the first one</Link> : undefined}>
            No custom detections yet. Detections in files are added with <code>deceptionfield detections sync</code>.
          </Empty>
        ) : (
          <Table label="Custom detections">
            <thead>
              <tr>
                <th>Detection</th><th>Severity</th><th>Techniques</th><th>State</th><th>Edited in</th>
                <th className="num">Findings</th><th>Last finding</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((d) => (
                <tr key={d.slug}>
                  <td>
                    <Link to={detectionPath(d.slug)}>{d.title}</Link>
                    <div className="muted mono small">{d.rule}</div>
                  </td>
                  <td><SeverityBadge severity={d.severity} /></td>
                  <td className="mono small">{d.attack.join(", ") || <span className="muted">None</span>}</td>
                  <td>
                    <DetectionState detection={d} />
                    {d.problem && <div className="small fail">{d.problem}</div>}
                  </td>
                  <td>{d.source === "file" ? "Files" : "Console"}</td>
                  <td className="num">{d.findings}</td>
                  <td>{d.last_finding ? <Time at={d.last_finding} /> : <span className="muted">Never</span>}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </section>
      <section>
        <h2>Built-in rules</h2>
        <p className="muted">The decoys&rsquo; own rules always run. Each is shown as a detection would read, for reference: what it raises, not how it matches.</p>
        <div className="rule-list">
        {data.builtin.map((rule) => (
          <details key={rule.rule} className="rule-ref">
            <summary>
              <SeverityBadge severity={rule.severity} /> <span>{rule.title}</span> <span className="muted mono small">{rule.rule}</span>
            </summary>
            <pre className="block">{rule.yaml}</pre>
          </details>
        ))}
        </div>
      </section>
    </>
  );
}
