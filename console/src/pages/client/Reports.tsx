import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../../api/client";
import type { ClientReport, ReportMail, ReportRequest, ReportState } from "../../api/types";
import { finishedMonths, monthLabel } from "../../months";
import { useLoad, type Loaded } from "../../useLoad";
import { StateBadge } from "../../components/Badge";
import { Table } from "../../components/Table";
import { REPORT_LABEL, REPORT_TONE } from "../../labels";
import { Time } from "../../time";
import { useSaving } from "../setup/stepKit";

export type ReportControl = "download" | "regenerate" | "retry";

// What each report state offers: to everyone who can see the report, and on top of that to people who may
// request reports. A state the server adds fails the type check here, so no row guesses its controls.
const CONTROLS: Record<ReportState, { all: ReportControl[]; editor: ReportControl[] }> = {
  queued: { all: [], editor: [] },
  rendering: { all: [], editor: [] },
  ready: { all: ["download"], editor: ["regenerate"] },
  failed: { all: [], editor: ["retry"] },
};

/** The one place that decides a report row's controls. */
export function controlsFor(state: ReportState, canEdit: boolean): ReportControl[] {
  const { all, editor } = CONTROLS[state];
  return canEdit ? [...all, ...editor] : all;
}

/** States the worker still has to move on from: the list is asked again while any row is in one. */
const PENDING: Record<ReportState, boolean> = { queued: true, rendering: true, ready: false, failed: false };
export const POLL_MS = 5000;
const CHOICES = 12;

const monthOf = (r: ClientReport) => r.month.slice(0, 7);
export const pdfUrl = (id: number) => `/api/v1/reports/${id}/pdf`;

type Action = { step: "idle" } | { step: "failed"; message: string };

/**
 * A client's monthly reports. Everyone who can see the client sees the list and downloads what is ready;
 * `canEdit` (an MSSP admin or the client's admin) adds Request, Retry and Regenerate.
 */
export function ReportsSection({ slug, canEdit, now }: { slug: string; canEdit: boolean; now?: Date }) {
  const base = `/clients/${encodeURIComponent(slug)}/reports`;
  const [list, setList] = useState<Loaded<ClientReport[]>>({ state: "loading" });
  const [action, setAction] = useState<Action>({ step: "idle" });
  const [months] = useState(() => finishedMonths(now ?? new Date(), CHOICES));
  const [month, setMonth] = useState(months[0]);
  const { busy, run } = useSaving();
  const live = useRef(true);
  const alertRef = useRef<HTMLParagraphElement>(null);

  // A refresh that fails keeps the rows already shown: a missed poll must not blank the list.
  const refresh = useCallback(
    () =>
      api<ClientReport[]>("GET", base).then(
        (data) => live.current && setList({ state: "ready", data }),
        (e) => live.current && setList((held) => (held.state === "ready" ? held : { state: "error", status: e instanceof ApiError ? e.status : null, message: "" })),
      ),
    [base],
  );
  useEffect(() => {
    live.current = true;
    void refresh();
    return () => {
      live.current = false;
    };
  }, [refresh]);

  const waiting = list.state === "ready" && list.data.some((r) => PENDING[r.state]);
  useEffect(() => {
    if (!waiting) return;
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [waiting, refresh]);

  useEffect(() => {
    if (action.step === "failed") alertRef.current?.focus();
  }, [action]);

  async function send(body: ReportRequest, fallback: string) {
    setAction({ step: "idle" });
    await run(async () => {
      try {
        const row = await api<ClientReport>("POST", base, body);
        if (!live.current) return;
        setList((held) => (held.state === "ready" ? { state: "ready", data: [row, ...held.data.filter((r) => r.id !== row.id)] } : held));
      } catch (e) {
        if (!live.current) return;
        if (e instanceof ApiError && e.status === 403) setAction({ step: "failed", message: "You do not have permission to request reports for this client." });
        else setAction({ step: "failed", message: e instanceof ApiError && typeof e.detail === "string" ? e.detail : fallback });
      }
    });
  }

  function control(r: ClientReport, c: ReportControl) {
    const label = monthLabel(monthOf(r));
    switch (c) {
      case "download":
        return <a key={c} className="button" href={pdfUrl(r.id)} download aria-label={`Download report for ${label}`}>Download</a>;
      case "regenerate":
        return <button key={c} disabled={busy} onClick={() => send({ month: monthOf(r), regenerate: true }, "The report could not be regenerated.")} aria-label={`Regenerate report for ${label}`}>Regenerate</button>;
      case "retry":
        return <button key={c} disabled={busy} onClick={() => send({ month: monthOf(r) }, "The report could not be retried.")} aria-label={`Retry report for ${label}`}>Retry</button>;
    }
  }

  return (
    <section id="reports">
      <h2>Reports</h2>
      {list.state === "loading" && <p role="status">Loading</p>}
      {list.state === "error" && <p role="alert" className="fail">Reports could not be loaded.</p>}
      {list.state === "ready" &&
        (list.data.length ? (
          <Table label="Reports">
            <thead>
              <tr><th>Month</th><th>State</th><th>Requested by</th><th>Rendered</th><th><span className="sr">Actions</span></th></tr>
            </thead>
            <tbody>
              {[...list.data].sort((a, b) => monthOf(b).localeCompare(monthOf(a))).map((r) => (
                <tr key={r.id}>
                  <td>{monthLabel(monthOf(r))}</td>
                  <td>
                    <StateBadge state={r.state} labels={REPORT_LABEL} tones={REPORT_TONE} />
                    {r.state === "failed" && r.reason ? ` ${r.reason}` : ""}
                  </td>
                  <td>{r.requested_by || "Scheduled"}</td>
                  <td className="fit">
                    {r.rendered ? <Time at={r.rendered} /> : <span className="muted">—</span>}
                    {r.emailed && <div className="small muted">Emailed <Time at={r.emailed} />{r.email_result && r.email_result !== "Sent" ? `: ${r.email_result}` : ""}</div>}
                  </td>
                  <td className="row-actions">{controlsFor(r.state, canEdit).map((c) => control(r, c))}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        ) : (
          <p className="muted">No reports yet. A report for each finished month is prepared at the start of the next.</p>
        ))}
      {waiting && <p role="status" className="muted">A report is being prepared. This list updates by itself.</p>}

      {action.step === "failed" && <p ref={alertRef} tabIndex={-1} role="alert" className="fail">{action.message}</p>}

      {canEdit && list.state === "ready" && (
        <div className="invite">
          <div className="field">
            <label htmlFor="report-month">Month</label>
            <select id="report-month" value={month} onChange={(e) => setMonth(e.target.value)}>
              {months.map((m) => <option key={m} value={m}>{monthLabel(m)}</option>)}
            </select>
          </div>
          <button className="primary" disabled={busy} onClick={() => send({ month }, "The report could not be requested.")}>Request report</button>
        </div>
      )}
      <ReportEmail slug={slug} canEdit={canEdit} />
    </section>
  );
}

/** Who gets each scheduled report by email: one address per line, at most ten; admins edit, others read. */
export function ReportEmail({ slug, canEdit }: { slug: string; canEdit: boolean }) {
  const path = `/clients/${encodeURIComponent(slug)}/reports/email`;
  const { result, reload } = useLoad<ReportMail>(path);
  const [text, setText] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const { busy, run } = useSaving();
  if (result.state !== "ready" || !Array.isArray(result.data?.recipients)) return null;
  const mail = result.data;
  const value = text ?? mail.recipients.join("\n");
  async function save() {
    setMessage(null);
    await run(async () => {
      try {
        const recipients = value.split(/[\n,;]+/).map((v) => v.trim()).filter(Boolean);
        await api<ReportMail>("PUT", path, { recipients });
        setText(null);
        setMessage({ ok: true, text: "Saved." });
        reload();
      } catch (e) {
        setMessage({ ok: false, text: e instanceof ApiError && typeof e.detail === "string" ? e.detail : "The recipients were not saved." });
      }
    });
  }
  return (
    <div className="report-email">
      <h3>Email</h3>
      {!mail.destination && <p className="small muted">No report is emailed until an administrator names an email destination in Settings, Reports.</p>}
      {canEdit ? (
        <>
          <div className="field">
            <label htmlFor="report-recipients">Send each monthly report to</label>
            <textarea id="report-recipients" rows={3} value={value} placeholder="one address per line" onChange={(e) => setText(e.target.value)} />
          </div>
          <button disabled={busy} onClick={() => void save()}>Save recipients</button>
          {message && <p role={message.ok ? "status" : "alert"} className={message.ok ? "tone-ok" : "fail"}>{message.text}</p>}
        </>
      ) : (
        <p>{mail.recipients.length ? `Each scheduled monthly report is emailed to ${mail.recipients.join(", ")}.` : "Reports are not emailed."}</p>
      )}
    </div>
  );
}
