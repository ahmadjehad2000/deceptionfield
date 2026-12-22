import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../../api/client";
import type { ExpectedSource } from "../../api/types";
import { Table } from "../../components/Table";
import { siteName } from "../../labels";
import { Time } from "../../time";
import { useLoad } from "../../useLoad";

/**
 * Addresses the client expects to touch its decoys (a vulnerability scanner, an audit), marked from an incident.
 * While a mark is active, observations from that address there raise no finding. Who could make one withdraws it.
 */
export function ExpectedSection({ slug, canWithdraw }: { slug: string; canWithdraw: boolean }) {
  const { result, reload } = useLoad<ExpectedSource[]>(`/clients/${encodeURIComponent(slug)}/expected-sources`);
  const [error, setError] = useState("");
  async function withdraw(row: ExpectedSource) {
    if (!window.confirm(`Withdraw the mark on ${row.address}? It raises findings again.`)) return;
    setError("");
    try {
      await api("DELETE", `/expected-sources/${row.id}`);
      reload();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 403 ? "Only someone who could make this mark can withdraw it." : "The mark could not be withdrawn.");
    }
  }
  return (
    <section id="expected-sources">
      <h2>Expected sources</h2>
      <p className="muted">Mark a source as expected from its incident. While the mark lasts, that address raises no finding on these decoys.</p>
      {result.state === "loading" && <p role="status">Loading</p>}
      {result.state === "error" && (result.status === 404 ? <p className="muted">None yet.</p> : <p role="alert" className="fail">The expected sources could not be loaded.</p>)}
      {result.state === "ready" && (result.data.length === 0 ? <p className="muted">None yet.</p> : (
        <Table label="Expected sources">
          <thead><tr><th>Address</th><th>Where</th><th>Why</th><th>Until</th><th>By</th><th><span className="visually-hidden">Actions</span></th></tr></thead>
          <tbody>
            {result.data.map((r) => (
              <tr key={r.id} className={r.active ? undefined : "muted"}>
                <td className="mono">{r.address}</td>
                <td>{r.site ? siteName(r.site, slug) : "Every site"}</td>
                <td>{r.reason}{r.incident && <> (<Link to={`/incidents/${r.incident}`}>INC-{r.incident}</Link>)</>}</td>
                <td>{!r.active ? "Ended" : r.until ? <Time at={r.until} /> : "Until withdrawn"}</td>
                <td>{r.created_by}</td>
                <td>{r.active && canWithdraw && <button type="button" className="link-button small" onClick={() => void withdraw(r)}>Withdraw</button>}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      ))}
      {error && <p role="alert" className="fail">{error}</p>}
    </section>
  );
}
