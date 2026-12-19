import { useEffect, useRef, useState } from "react";
import type { UsageRow } from "../api/types";
import { monthBack, monthLabel } from "../months";
import { Badge } from "../components/Badge";
import { Empty } from "../components/Empty";
import { Table } from "../components/Table";
import { usePageTitle } from "../title";
import { useLoad } from "../useLoad";

const CHOICES = 24;
const range = (from: string, to: string) => `from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;
export const csvUrl = (from: string, to: string) => `/api/v1/usage.csv?${range(from, to)}`;

/**
 * /usage: events and peak sensors, decoys and tokens per client per month, with the same range as a CSV.
 * The server scopes the rows: MSSP roles get every client, a client admin only their own.
 */
export function Usage({ now }: { now?: Date }) {
  // The current month can be chosen (its figures are provisional); the default is the last three finished months.
  const [months] = useState(() => Array.from({ length: CHOICES }, (_, i) => monthBack(now ?? new Date(), i)));
  const [from, setFrom] = useState(months[3]);
  const [to, setTo] = useState(months[1]);
  const ordered = from <= to;
  const { result, reload } = useLoad<UsageRow[]>(ordered ? `/usage?${range(from, to)}` : null);
  usePageTitle("Usage");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);

  const pick = (id: string, label: string, value: string, set: (m: string) => void) => (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => set(e.target.value)}>
        {months.map((m) => <option key={m} value={m}>{monthLabel(m)}</option>)}
      </select>
    </div>
  );

  return (
    <div>
      <h1 ref={heading} tabIndex={-1}>Usage</h1>
      <p className="lede">Events received and the highest daily count of sensors, decoys and canary tokens, per client per month (UTC).</p>
      <div className="filters">
        {pick("usage-from", "From", from, setFrom)}
        {pick("usage-to", "To", to, setTo)}
        {ordered && <a className="button" href={csvUrl(from, to)} download>Download CSV</a>}
      </div>
      {!ordered && <p role="alert" className="fail">The first month must not be after the last.</p>}
      {ordered && result.state === "loading" && <p role="status">Loading</p>}
      {ordered && result.state === "error" && (
        <div role="alert">
          <p>{result.status === 403 ? "You do not have access to usage." : result.status === 422 ? result.message : "Usage could not be loaded."}</p>
          {result.status !== 403 && <button onClick={reload}>Retry</button>}
        </div>
      )}
      {ordered && result.state === "ready" &&
        (result.data.length ? (
          <Table label="Usage">
            <thead>
              <tr>
                <th>Client</th><th>Month</th>
                <th className="num">Events</th><th className="num">Peak sensors</th><th className="num">Peak decoys</th><th className="num">Peak tokens</th>
              </tr>
            </thead>
            <tbody>
              {result.data.map((u) => (
                <tr key={`${u.client}/${u.month}`}>
                  <td>{u.client_name || u.client}</td>
                  <td>
                    {monthLabel(u.month)}
                    {!u.complete && <> <Badge tone="muted">Provisional</Badge></>}
                  </td>
                  <td className="num">{u.events.toLocaleString()}</td>
                  <td className="num">{u.peak_sensors}</td>
                  <td className="num">{u.peak_decoys}</td>
                  <td className="num">{u.peak_tokens}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : (
          <Empty>No usage recorded in this range.</Empty>
        ))}
      {ordered && result.state === "ready" && result.data.some((u) => !u.complete) && (
        <p className="muted">Provisional months are not finished or not yet closed: their figures can still rise.</p>
      )}
    </div>
  );
}
